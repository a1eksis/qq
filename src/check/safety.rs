mod capture;
pub(super) mod closure_flow;
pub(super) mod cursor;
pub(super) mod globals;
pub(super) mod lambda_flow;
mod loops;
pub(super) mod intra;
pub(super) mod intra_sum;
pub(super) mod projection;
pub(super) mod self_store;
mod store;
pub(super) mod thread;

use super::{collect::Checker, implicit::Binding, stmt::IfParts};
use super::fx::*;
use super::safety_defer::{merge_ret_snap, new_sctx};
use super::lambda::{is_par_mod, send_container_args};
use super::safety_state::*;
use super::safety_sum::*;
use super::safety_util::*;
use super::*;
pub(super) use loops::WriteIndex;

struct LoopParts<'b> {
    sid: StmtId,
    cond: Option<ExprId>,
    vars: [Option<&'b str>; 2],
    v0_esc: bool,
    v0_pa: bool,
    v0_owners: OwnerPair,
    filter: Option<ExprId>,
    invs: &'b [ExprId],
    body: &'b [StmtId],
}

impl Checker<'_> {
    pub(super) fn check_safety(&mut self, arena: &Arena, start: usize, sum: SafetySummaries) -> bool {
        self.legacy_safety_runs += 1;
        if start == 0 { self.closure_capture_arena.clear(); self.closure_capture_borrows.clear(); self.closure_capture_intra.clear(); }
        if !self.diags.has_errors() { self.check_erased_retention(&sum); }
        let end = self.fn_bodies.len();
        let facts = super::validate_facts::from_legacy(self, &sum);
        if start == 0 { self.validate_globals(arena, &facts); }
        let mut seen = Vec::new();
        for gi in 0..if start == 0 { self.globals.len() } else { 0 } {
            let (gt, init, gspan, gmod) = { let g = &self.globals[gi]; (g.ty, g.init, g.span, g.module) };
            seen.clear();
            let esc_init = is_escape_ty(&self.types, gt, &mut seen);
            let mut sc = new_sctx(esc_init, false, is_sync_mod(self.mod_meta(), gmod) || is_par_mod(self.mod_meta(), gmod) || thread::is_cell_mod(self.mod_meta(), gmod));
            sc.cur_global = Some(gi);
            self.check_chan_send(gt, gspan, &mut sc);
            if let Some(ie) = init {
                let mut st = State::default();
                self.check_temp_owner_view(arena, ie, gt, &sum, &mut sc);
                let val_esc = self.safety_expr(arena, ie, &sum, &mut sc, &mut st, Dest::Move);
                if esc_init && !st.diverged && !sc.in_trust {
                    let esc = val_esc || self.owner_view_escapes(arena, ie, gt, &sum, &sc, &st)
                        || (self.types.is_slice_like(self.types.unwrap_opts(gt)) && self.temp_array_slice(arena, ie, &sc))
                        || (!st.intra.is_empty() && self.intra_expr_escapes(arena, ie, &sc, &st));
                    if esc {
                        self.emit_e122(&mut sc, arena.get_expr(ie).1, "cannot store reference to local or temporary storage in a global variable".into());
                    }
                }
            }
        }
        for bi in start..end {
            // Compiler-generated adapters transfer ownership with explicit operations.
            // Their source arguments and each concrete closure body are checked normally.
            if self.erased.generated.contains(&self.fn_bodies[bi].0) { continue; }
            let fi = self.fn_bodies[bi].0.0 as usize;
            seen.clear();
            let (ret, fn_has_mem, skip_send, sig_span, has_recv) = {
                let s = &self.fns[fi];
                let mm = self.mod_meta();
                let eff = if s.is_test { s.inferred_effects } else { s.declared_effects };
                (s.ret, eff.0 & Effects::MEM.0 != 0, is_sync_mod(mm, s.module) || is_par_mod(mm, s.module) || thread::is_cell_mod(mm, s.module), s.span, s.recv.is_some() || s.recv_enum.is_some())
            };
            let esc_ret = is_escape_ty(&self.types, ret, &mut seen);
            let mut sc = new_sctx(esc_ret, fn_has_mem, skip_send);
            if !self.globals.is_empty() { sc.glob_names = self.globals.iter().map(|g| g.name.clone()).collect(); }
            sc.auto.caller = Some(self.fns[fi].id);
            if has_recv {
                let sv = sc.def_var((0, 0), "self");
                sc.self_vid = Some(sv);
                sc.params.insert(sv, 2);
            }
            if let Some(caps) = self.fn_captures.get(&self.fns[fi].id).cloned() {
                for (ci, (cn, ct, _)) in caps.iter().enumerate() {
                    let cv = sc.intern_vid((u32::MAX - 1, ci as u32), cn);
                    sc.cap_vids.push(cv);
                    sc.set_var_ty(cv, *ct);
                }
            }
            let mut st = State::default();
            self.restore_capture_edges(self.fns[fi].id, &sc, &mut st);
            let plist: Vec<(String, TyId)> = self.fns[fi].params.iter().map(|(n, t, _)| (n.clone(), *t)).collect();
            for (pi, (pn, pt)) in plist.iter().enumerate() {
                let pv = sc.def_var((0, pi as u32 + 1), pn);
                sc.set_var_ty(pv, *pt);
                seen.clear();
                let kind = self.param_kind(&sum, *pt, &mut seen);
                sc.params.insert(pv, kind);
                if kind >= 2 && self.vec_has_mut_ptr(*pt) { st.retained.insert(pv); }
                self.track_local(&mut sc, &mut st, &sum, Binding::Param(self.fns[fi].id, pi), pv, *pt, sig_span, true);
                if kind >= 2 { self.track_enum_param(&sum, &mut st, pv, *pt); }
                if matches!(self.types.struct_id_of(*pt), Some((_, true))) { st.seed_pointer_param(pv); }
                if kind == 2 && matches!(self.types.get(*pt), Ty::Bytes | Ty::Slice { .. }) {
                    let table = matches!(*self.types.get(*pt), Ty::Slice { inner: t, .. } if self.copied_row(t) && is_escape_ty(&self.types, t, &mut seen));
                    st.borrows.entry(pv).or_default().insert(SLICE_PARAM | pv | if table { ROW_TABLE } else { 0 });
                }
                self.note_const_view(pv, *pt, &mut st);
                self.check_chan_send(*pt, sig_span, &mut sc);
            }
            self.check_chan_send(ret, sig_span, &mut sc);
            let body = std::mem::take(&mut self.fn_bodies[bi].4);
            // A const diagnostic takes precedence over a dependent owner mutation.
            let fid = self.fn_bodies[bi].0;
            let locals = self.validate_body(arena, fid, &body, &facts);
            self.safety_block(arena, &body, &sum, &mut sc, &mut st, if ret == self.types.void { Dest::Statement } else { Dest::Return });
            self.validate_frame(fid, locals);
            self.fn_bodies[bi].4 = body;
        }
        !self.globals.is_empty() && self.drops.implicit.owners.iter()
            .any(|o| o.method.is_some_and(|f| sum.globals.fn_mut_mask(f) != 0))
    }

    // Join skipped paths only at the end. Later operands see every mutation
    // made by earlier operands on the path that actually reaches them.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn lazy_operands(&mut self, arena: &Arena, args: &[ExprId], required: usize, sum: &SafetySummaries,
                                sc: &mut SCtx, st: &mut State, dest: Dest) -> bool {
        let mut skipped = None;
        let mut escapes = false;
        for (i, &id) in args.iter().enumerate() {
            if i >= required && (dest.takes() || super::fstr::may_exit(arena, id)) {
                State::merge_into(&mut skipped, st.clone());
            }
            escapes |= self.safety_expr(arena, id, sum, sc, st, dest);
        }
        if let Some(prev) = skipped {
            if st.diverged { *st = prev; } else { st.union_from(&prev); }
        }
        escapes
    }

    pub(super) fn safety_place(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) -> bool {
        match arena.get_expr(id).0 {
            Expr::Ident(_) => {
                self.safety_expr(arena, id, sum, sc, st, Dest::Read);
                match self.expr_res.get(&id) {
                    Some(ExprRes::Local(n)) => {
                        if let Some(v) = sc.lookup(n) { self.take_local_address(sc, st, v, self.expr_ty[id.0 as usize]); }
                        true
                    }
                    Some(ExprRes::WithField(wn, ..)) => sc.with_roots.get(wn).is_some_and(|w| w.is_local_esc),
                    _ => false,
                }
            }
            Expr::Deref(p) => self.safety_expr(arena, *p, sum, sc, st, Dest::Read),
            Expr::Field { base, .. } => {
                if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) { self.safety_expr(arena, *base, sum, sc, st, Dest::Read) }
                else if self.is_ty(*base, |t| matches!(t, Ty::Struct(_))) { self.safety_place(arena, *base, sum, sc, st) }
                else { self.safety_expr(arena, *base, sum, sc, st, Dest::Read) }
            }
            Expr::Index { base, idx, .. } => {
                let bt = self.expr_ty[base.0 as usize];
                let b_esc = if bt != NO_TY && matches!(self.types.get(bt), Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Str | Ty::Bytes) {
                    self.safety_expr(arena, *base, sum, sc, st, Dest::Read)
                } else if bt != NO_TY && self.vec_buf_elem(bt).is_some() {
                    let e = self.safety_expr(arena, *base, sum, sc, st, Dest::Read);
                    e || (!matches!(self.types.get(bt), Ty::Ptr { .. }) && self.local_root_vid(arena, *base, sc).is_some_and(|v| !sc.is_ref_param(v)))
                } else {
                    self.safety_place(arena, *base, sum, sc, st)
                };
                self.check_index_arg(arena, *base, *idx, sum, sc, st);
                b_esc
            }
            _ => { self.safety_expr(arena, id, sum, sc, st, Dest::Read); true }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_block(&mut self, arena: &Arena, stmts: &[StmtId], sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, dest: Dest) -> bool {
        let depth = sc.scopes.len();
        sc.splits.depth += 1;
        sc.scopes.push(FxMap::default());
        sc.cleanups.push(std::mem::take(&mut sc.auto.bindings));
        let saved_rd = (!st.raii.is_empty() || !st.deferred.is_empty() || !st.deferred_paths.is_empty()
            || stmts.iter().any(|s| matches!(arena.get_stmt(*s).0, Stmt::UseBind { .. } | Stmt::Defer(_))))
            .then(|| (st.raii.clone(), st.deferred.clone(), st.deferred_paths.clone()));
        let arm_vt = std::mem::replace(&mut sc.arm_view_ty, NO_TY);
        let mut last = false;
        for (i, &sid) in stmts.iter().enumerate() {
            if st.diverged { break; }
            let is_t = i + 1 == stmts.len();
            if is_t { sc.arm_view_ty = arm_vt; }
            if dest == Dest::Return && is_t { sc.ret_snap = None; }
            last = self.safety_stmt(arena, sid, sum, sc, st, if is_t { dest } else { Dest::Statement });
        }
        sc.arm_view_ty = arm_vt;
        let d = sc.cleanups.len() - 1;
        if !st.diverged {
            let snap = if dest == Dest::Return { sc.ret_snap.clone() } else if dest.discards() { None } else {
                // Resolve branch-local names while their declarations are still in scope.
                self.snapshot_arm_owners(arena, stmts, arm_vt, sum, sc, st);
                if sc.cleanups[d].is_empty() { None } else { self.scope_result(arena, stmts, sum, sc, st) }
            };
            self.run_cleanups_checking_ret(arena, d, snap.as_ref(), sum, sc, st);
        }
        sc.arm_view_ty = arm_vt;
        sc.cleanups.pop();
        if let Some((r, d, dp)) = saved_rd { (st.raii, st.deferred, st.deferred_paths) = (r, d, dp); }
        sc.scopes.truncate(depth);
        sc.splits.leave_block(&mut st.split_facts);
        last && !st.diverged
    }

    #[allow(clippy::too_many_arguments)]
    fn safety_stmt(&mut self, arena: &Arena, sid: StmtId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, dest: Dest) -> bool {
        let (node, span) = arena.get_stmt(sid);
        match node {
            Stmt::Expr(e) => return self.safety_tail_expr(arena, *e, sum, sc, st, dest),
            Stmt::DeclVar { name, value, .. } => {
                let vt = self.stmt_var_ty.get(&sid).copied().unwrap_or(NO_TY);
                let (mut esc, pa, own) = if let Some(v) = value {
                    let pa = self.is_param_alias_expr(arena, *v, sum, sc, st);
                    self.move_views(sc, st, *v, vt, (2, sid.0), name);
                    if name != "_" { self.check_temp_owner_view(arena, *v, vt, sum, sc); }
                    let e = self.safety_expr(arena, *v, sum, sc, st, self.view_dest(*v, vt, sum));
                    (e, pa, self.binding_owners(arena, *v, vt, sum, sc, st))
                } else {
                    (false, false, Default::default())
                };
                if let Some(v) = value { esc = self.stored_escape(arena, *v, vt, esc, sum, sc, st); }
                let vid = self.def_local(arena, (2, sid.0), name, *value, sum, sc, st);
                sc.set_var_ty(vid, vt);
                self.check_binding_send(arena, *value, vt, span, sc);
                st.raii.remove(&vid); st.deferred.remove(&vid);
                st.bind(vid, esc, pa, own); self.note_const_view(vid, vt, st);
                self.track_local(sc, st, sum, Binding::Local(sid, 0), vid, vt, span, value.is_some());
                if let Some(v) = value { self.bind_checked_value(arena, vid, *v, sum, sc, st); }
            }
            Stmt::UseBind { name, value } => {
                let pa = self.is_param_alias_expr(arena, *value, sum, sc, st);
                self.move_views(sc, st, *value, self.expr_ty[value.0 as usize], (3, sid.0), name);
                let esc = self.safety_expr(arena, *value, sum, sc, st, Dest::Move);
                let own = self.expr_owners(arena, *value, sum, sc, st);
                let vid = self.def_local(arena, (3, sid.0), name, Some(*value), sum, sc, st);
                if let Some(&vt) = self.stmt_var_ty.get(&sid) { sc.set_var_ty(vid, vt); self.check_binding_send(arena, Some(*value), vt, span, sc); }
                st.bind(vid, esc, pa, own);
                self.bind_checked_value(arena, vid, *value, sum, sc, st);
                st.raii.insert(vid);
                self.register_raii(arena, sid, vid, *value, span, sum, sc, st);
            }
            Stmt::Unpack { names, value, shadow } => self.safety_unpack(arena, sid, names, *value, *shadow, span, sum, sc, st),
            Stmt::Assign { target, op, value } => self.safety_assign(arena, sid, *target, *op, *value, span, sum, sc, st),
            Stmt::IncDec { target, .. } => {
                self.safety_expr(arena, *target, sum, sc, st, Dest::Place);
                self.arm_write(arena, *target, sid, sc, st);
                self.invalidate_target(arena, sum, sc, st, *target, target.0 | (1 << 30), span);
                if !sc.in_trust && (self.in_ar_place(arena, &sum.is_ar, *target) || self.ty_has_ar_expr(&sum.has_ar, *target)) { self.invalidate_target_arena(arena, sum, sc, st, *target, span); }
            }
            Stmt::With(target) => {
                self.check_with_temp(arena, *target, sum, sc);
                let is_val_copy = !self.is_ty(*target, |t| matches!(t, Ty::Ptr { .. }));
                let is_p = !is_val_copy && self.escape_store_target(arena, *target, sum, sc, st, true).is_some();
                let (vid, is_c) = (self.local_root_vid(arena, *target, sc), self.is_const_rooted(arena, *target, sum, sc));
                let e_esc = self.safety_expr(arena, *target, sum, sc, st, Dest::Read);
                let is_l = e_esc || is_val_copy;
                if let Some((key, _)) = self.stmt_with_key.get(&sid) {
                    let place = self.with_place(arena, *target, sc);
                    let aliases = self.with_aliases(arena, *target, place.as_ref(), sum, sc, st);
                    let (owner, named) = self.with_owner(arena, *target, sc);
                    sc.with_roots.insert(key.clone(), WithRoot { is_param_esc: is_p, is_local_esc: is_l, is_const: is_c, val_esc: e_esc, vid, place, aliases, owner, named });
                }
            }
            Stmt::Return(val) => { self.function_exit(arena, *val, sum, sc, st); st.diverged = true; }
            Stmt::Fail(_) => { self.function_exit(arena, arena.fail_payloads.get(&sid).copied(), sum, sc, st); st.diverged = true; }
            Stmt::Break => { self.loop_jump(arena, true, sum, sc, st); st.diverged = true; }
            Stmt::Continue => { self.loop_jump(arena, false, sum, sc, st); st.diverged = true; }
            Stmt::Guard { cond, action } => {
                self.safety_expr(arena, *cond, sum, sc, st, Dest::Read);
                match action {
                    GuardAction::Return(v) => {
                        let mut gs = st.clone();
                        self.function_exit(arena, *v, sum, sc, &mut gs);
                    }
                    GuardAction::Fail(_) => { let mut gs = st.clone(); self.function_exit(arena, arena.fail_payloads.get(&sid).copied(), sum, sc, &mut gs); }
                    GuardAction::Break | GuardAction::Continue => { let mut gs = st.clone(); self.loop_jump(arena, matches!(action, GuardAction::Break), sum, sc, &mut gs); }
                }
            }
            Stmt::If { cond_bind, cond, then_body, elifs, else_body } =>
                return self.safety_if(arena, &IfParts { cond_bind, cond: *cond, then_body, elifs, else_body }, sum, sc, st, dest),
            Stmt::Match { scrut, arms } => return self.safety_match(arena, *scrut, arms, sum, sc, st, dest),
            Stmt::While { bind, cond, invs, body } => {
                self.safety_loop(arena, &LoopParts { sid, cond: Some(*cond), vars: [bind.as_deref(), None], v0_esc: false, v0_pa: false, v0_owners: Default::default(), filter: None, invs, body }, sum, sc, st);
            }
            Stmt::ForRange { var, start, end, filter, invs, body, .. } => {
                self.safety_expr(arena, *start, sum, sc, st, Dest::Read);
                self.safety_expr(arena, *end, sum, sc, st, Dest::Read);
                self.safety_loop(arena, &LoopParts { sid, cond: None, vars: [Some(var), None], v0_esc: false,
                    v0_pa: false, v0_owners: Default::default(), filter: *filter, invs, body }, sum, sc, st);
            }
            Stmt::ForIter { idx_var, var, iter, filter, invs, body } => {
                let ipa = self.is_param_alias_expr(arena, *iter, sum, sc, st);
                let ie = self.safety_expr(arena, *iter, sum, sc, st, Dest::Read);
                let elem = self.stmt_var_ty.get(&sid).copied();
                if let Some(et) = elem && sum.is_move_ty(&self.types, et) {
                    self.emit_e123(sc, *iter, span, "cannot move owning element out of iterator in 'for' (use '.iter_ref()' to borrow, '.into_iter()' to consume, or index with '&')".into());
                }
                let mark = sc.iter_owners.len();
                let iown = self.element_owners(arena, (*iter, span), elem, sum, sc, st);
                self.safety_loop(arena, &LoopParts { sid, cond: None, vars: [Some(var), idx_var.as_deref()], v0_esc: ie, v0_pa: ipa, v0_owners: iown, filter: *filter, invs, body }, sum, sc, st);
                sc.iter_owners.truncate(mark);
            }
            Stmt::Defer(body) => self.register_defer(arena, sid, body, sum, sc, st),
            Stmt::Trust { body, .. } => {
                let prev = sc.in_trust; sc.in_trust = true;
                let r = self.safety_block(arena, body, sum, sc, st, dest);
                sc.in_trust = prev;
                return r;
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn safety_assign(&mut self, arena: &Arena, sid: StmtId, target: ExprId, op: AssignOp, value: ExprId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        let (te, tt) = (arena.get_expr(target).0, self.expr_ty[target.0 as usize]);
        if op == AssignOp::Set && matches!(te, Expr::Deref(_)) { self.plan_deref(arena, target, sc, sum); }
        let (mark, indirect) = (sc.index_roots.len(), indirect_target(arena, target));
        let reserved = target_first(arena, indirect);
        if reserved { self.safety_expr(arena, target, sum, sc, st, Dest::Place); }
        if indirect.is_some() && self.needs_index_reservation(arena, value, sum) {
            let base = match *te { Expr::Index { base, .. } => base, _ => target };
            self.reserve_address(arena, target, base, sum, sc, st);
        }
        let is_store = matches!(op, AssignOp::Set | AssignOp::QQ);
        let pa = if is_store { self.is_param_alias_expr(arena, value, sum, sc, st) } else { false };
        let mut incoming = Vec::new();
        if !st.fields.is_empty() && op == AssignOp::Set && let Some(ExprRes::Local(name)) = self.expr_res.get(&target) {
            match sc.lookup(name) {
                Some(dst) => incoming = self.take_moved_views(sc, st, value, tt, Some(dst)),
                None => self.move_views(sc, st, value, tt, (1, sid.0), name),
            }
        }
        let dest = if matches!(te, Expr::Ident(n) if n == "_") { Dest::Discard }
            else if is_store { self.view_dest(value, tt, sum) } else { Dest::Read };
        if is_store && dest != Dest::Discard { self.check_temp_owner_view(arena, value, tt, sum, sc); }
        let mut val_esc = if op == AssignOp::QQ && dest != Dest::Discard { self.lazy_operands(arena, &[value], 0, sum, sc, st, dest) }
            else { self.safety_expr(arena, value, sum, sc, st, dest) };
        let own = if is_store { self.binding_owners(arena, value, tt, sum, sc, st) } else { Default::default() };
        sc.index_roots.truncate(mark);

        if is_store { val_esc = self.stored_escape(arena, value, tt, val_esc, sum, sc, st); }
        if op == AssignOp::Set && let Expr::Ident(n) = te && self.is_local_expr(target) {
            self.check_binding_send(arena, Some(value), tt, span, sc);
            let vid = match sc.lookup(n) {
                Some(v) => {
                    if st.raii.contains(&v) || st.deferred.contains(&v) { self.emit_e123(sc, target, span, format!("cannot reassign '{n}' while managed by 'use'/'defer'")); }
                    let owning = sum.is_owning_ty(&self.types, tt);
                    if owning && (own.0.contains(&v) || own.1.contains(&v) || self.self_intra_rebind(arena, v, value, sum, sc, st)) {
                        self.emit_e130(sc, target.0, span, "replacement value borrows from the record being updated".into(), None, None);
                    }
                    let range = self.replace_slice(arena, sc, st, v, tt, value);
                    self.drop_local(arena, sc, st, sum, v, Some(Binding::Local(sid, 0)));
                    self.invalidate_owner(sc, st, v, Some(v), target.0 | (1 << 30), span);
                    if !sc.in_trust && owning { self.invalidate_arena_owner(st, v, Some(v), Some(span)); }
                    if let Some(r) = range { sc.remember_split(st, v, sc.splits.depth_of(v), r); }
                    v
                }
                None => {
                    let v = self.def_local(arena, (1, sid.0), n, Some(value), sum, sc, st);
                    self.track_local(sc, st, sum, Binding::Local(sid, 0), v, tt, span, true);
                    v
                }
            };
            st.bind(vid, val_esc, pa, own); sc.set_var_ty(vid, tt); self.note_const_view(vid, tt, st);
            if !incoming.is_empty() { st.attach_moved_views(vid, incoming); }
            self.bind_checked_value(arena, vid, value, sum, sc, st);
            return;
        }
        let owning = op == AssignOp::Set && sum.is_owning_expr(&self.types, &self.expr_ty, target);
        let restored = owning && matches!(te, Expr::Deref(p) if self.restore_param(*p, sc, st));
        let mut reinit = restored || (op == AssignOp::Set && !owning && matches!(te, Expr::Deref(p) if self.revive_closed_deref(arena, *p, sc, st)));
        let shorthand = matches!(self.expr_res.get(&target), Some(ExprRes::WithField(..)));
        if !reserved && !reinit && (op != AssignOp::Set || !matches!(te, Expr::Ident(_)) || shorthand) {
            if op == AssignOp::Set && (matches!(te, Expr::Field { .. }) || shorthand) && !st.closed_paths.is_empty()
                && let Some((v, p)) = self.extract_var_path(arena, target, sc)
                && !p.is_empty() && !st.closed.contains(&v) && !st.freed.contains(&v) && !st.moved.contains(&v) && st.is_path_closed(v, &p)
            {
                reinit = true;
                if let Expr::Field { base, .. } = te { self.safety_expr(arena, *base, sum, sc, st, Dest::Read); }
            } else {
                self.safety_expr(arena, target, sum, sc, st, Dest::Place);
            }
        }
        if owning && !restored && dest != Dest::Discard {
            self.replace_field(arena, sid, target, reinit, &own, sum, sc, st);
        }
        self.arm_write(arena, target, sid, sc, st);
        self.invalidate_target(arena, sum, sc, st, target, target.0 | (1 << 30), span);
        if !sc.in_trust && ((owning && !restored) || self.in_ar_place(arena, &sum.is_ar, target) || self.ty_has_ar_expr(&sum.has_ar, target)) { self.invalidate_target_arena(arena, sum, sc, st, target, span); }
        if op == AssignOp::Set && let Some((v, p)) = self.extract_var_path(arena, target, sc) { st.revive_path(v, &p); }
        if is_store {
            if self.is_escape_expr_ty(target) && self.escape_store_target(arena, target, sum, sc, st, false) == Some("global variable") { self.check_global_view_escape(&own, arena.get_expr(value).1, sum, sc); }
            let root = self.store_owners(arena, target, sum, sc, st, &own);
            if op == AssignOp::QQ && let Expr::Ident(n) = te && self.is_local_expr(target) && let Some(v) = sc.lookup(n) {
                if pa { st.param_alias.insert(v); }
                self.note_const_view(v, tt, st);
                let mut gs = FxSet::default();
                if !self.globals.is_empty() { self.expr_globals(arena, value, sc, st, &mut gs); }
                if !gs.is_empty() { st.glob_alias.entry(v).or_default().extend(gs); }
                self.sync_glob_alias(v, st); self.intra_record_local(arena, v, value, sum, sc, st);
            }
            if pa && let Some(v) = root { self.retain_vec_param(arena, target, v, value, sum, sc, st); }
            if op == AssignOp::Set { self.write_pointer(arena, target, value, sum, sc, st); self.intra_record_assign(arena, target, value, sum, sc, st); }
            else { self.intra_record_store(arena, target, value, false, false, sum, sc, st); }
        }
        if val_esc {
            if let Expr::Ident(n) = te && self.is_local_expr(target) && matches!(op, AssignOp::QQ | AssignOp::Add | AssignOp::Sub) {
                if let Some(v) = sc.lookup(n) { st.alias.insert(v); }
            } else { self.taint_assign_escape(arena, target, value, sum, sc, st); }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_if(&mut self, arena: &Arena, p: &IfParts<'_>, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, dest: Dest) -> bool {
        let (mut acc, has_else, mut esc, mut rsnap) = (None, !p.else_body.is_empty(), false, None);
        let mut branch = |cond: ExprId, bind: Option<&str>, body: &[StmtId], cur: &mut State| {
            let arg = self.binding_dest(arena, cond, bind.is_some(), sum);
            let alias = bind.is_some() && self.is_param_alias_expr(arena, cond, sum, sc, cur);
            let escaped = self.safety_expr(arena, cond, sum, sc, cur, arg);
            let mut arm = cur.clone();
            let mark = sc.match_owners.len();
            sc.scopes.push(FxMap::default());
            if let Some(name) = bind {
                if name != "_" { self.check_temp_owner_view(arena, cond, self.expr_ty[cond.0 as usize], sum, sc); }
                let v = self.bind_condition(arena, cond, (name, escaped, alias), sum, sc, &mut arm);
                sc.set_var_ty(v, self.types.unwrap_opt(self.expr_ty[cond.0 as usize]).unwrap_or(self.expr_ty[cond.0 as usize]));
                self.note_const_view(v, self.expr_ty[cond.0 as usize], &mut arm);
            }
            sc.ret_snap = None;
            let out = if has_else { dest } else { Dest::Statement };
            esc |= self.safety_arm(arena, body, sum, sc, &mut arm, out) && has_else;
            if out == Dest::Return && !arm.diverged { merge_ret_snap(&mut rsnap, sc.ret_snap.take()); }
            sc.scopes.pop(); sc.match_owners.truncate(mark); State::merge_into(&mut acc, arm);
        };
        branch(p.cond, p.cond_bind.as_deref(), p.then_body, st);
        let mut cur = st.clone();
        for (bind, cond, body) in p.elifs {
            branch(*cond, bind.as_deref(), body, &mut cur);
        }
        if has_else {
            sc.ret_snap = None;
            esc |= self.safety_arm(arena, p.else_body, sum, sc, &mut cur, dest);
            if dest == Dest::Return && !cur.diverged { merge_ret_snap(&mut rsnap, sc.ret_snap.take()); }
        }
        if dest == Dest::Return { sc.ret_snap = rsnap; }
        State::merge_into(&mut acc, cur);
        let (raii, deferred) = (std::mem::take(&mut st.raii), std::mem::take(&mut st.deferred));
        *st = acc.unwrap_or(State { diverged: true, ..Default::default() });
        (st.raii, st.deferred) = (raii, deferred);
        esc
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_match(&mut self, arena: &Arena, scrut: ExprId, arms: &[MatchArm], sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, dest: Dest) -> bool {
        let spa = self.is_param_alias_expr(arena, scrut, sum, sc, st);
        let binding = self.binding_dest(arena, scrut, true, sum);
        let se = self.safety_expr(arena, scrut, sum, sc, st, binding);
        let sown = self.expr_owners(arena, scrut, sum, sc, st);
        let root = if spa && sown.0.is_empty() { self.local_root_vid(arena, scrut, sc) } else { None };
        let st_ty = self.expr_ty[scrut.0 as usize];
        let (mut acc, mut esc, mut rsnap) = (None, false, None);
        for (i, a) in arms.iter().enumerate() {
            let mut sa = st.clone();
            sc.scopes.push(FxMap::default());
            let mark = sc.match_owners.len();
            self.bind_pat(arena, (scrut, i), a, st_ty, sum, sc, &mut sa, se, spa, &sown, root);
            sc.ret_snap = None;
            esc |= self.safety_arm(arena, &a.body, sum, sc, &mut sa, dest);
            if dest == Dest::Return && !sa.diverged { merge_ret_snap(&mut rsnap, sc.ret_snap.take()); }
            sc.match_owners.truncate(mark);
            sc.scopes.pop();
            State::merge_into(&mut acc, sa);
        }
        if dest == Dest::Return { sc.ret_snap = rsnap; }
        if st_ty == NO_TY || !match_is_exhaustive(&self.types, st_ty, arms) {
            if binding == Dest::Move && (st_ty == NO_TY || !matches!(self.types.get(st_ty), Ty::Enum(_))) {
                self.emit_e123(sc, scrut, arena.get_expr(scrut).1, "match on an owning temporary requires a wildcard".into());
            }
            State::merge_into(&mut acc, st.clone());
        }
        let (raii, deferred) = (std::mem::take(&mut st.raii), std::mem::take(&mut st.deferred));
        *st = acc.unwrap_or(State { diverged: true, ..Default::default() });
        (st.raii, st.deferred) = (raii, deferred);
        esc
    }
}
