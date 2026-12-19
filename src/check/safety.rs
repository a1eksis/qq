use super::collect::Checker;
use super::fx::*;
use super::safety_defer::{merge_ret_snap, new_sctx};
use super::lambda::is_par_mod;
use super::safety_state::*;
use super::safety_sum::*;
use super::safety_util::*;
use super::stmt::IfParts;
use super::*;

struct LoopParts<'b> {
    sid: StmtId,
    cond: Option<ExprId>,
    vars: [Option<&'b str>; 2],
    v0_esc: bool,
    v0_pa: bool,
    v0_owners: OwnerPair,
    consume_cond: bool,
    filter: Option<ExprId>,
    invs: &'b [ExprId],
    body: &'b [StmtId],
}

impl Checker<'_> {
    pub(super) fn check_safety(&mut self, arena: &Arena) {
        let sum = self.compute_summaries(arena);
        let mut seen = Vec::new();
        for gi in 0..self.globals.len() {
            let (gt, init, gspan, gmod, gname) = {
                let g = &self.globals[gi];
                (g.ty, g.init, g.span, g.module, g.name.clone())
            };
            let mut sc = new_sctx(false, false, is_sync_mod(self.mod_meta(), gmod) || is_par_mod(self.mod_meta(), gmod), false);
            if init.is_none() {
                if has_nonnull_default(&self.types, self.mod_meta(), gt, &mut Vec::new()) {
                    self.diags.error("E133", gspan, format!("uninitialized global '{gname}' contains non-null pointer, interface, or fn pointer '{}'", self.types.display(gt)));
                } else if self.ty_has_no_empty(gmod, gt, &mut Vec::new()) {
                    self.diags.error("E105", gspan, format!("uninitialized global '{gname}' contains resource handle '{}'", self.types.display(gt)));
                }
            }
            self.check_chan_send(gt, gspan, &mut sc);
            if let Some(ie) = init {
                let mut st = State::default();
                self.safety_expr(arena, ie, &sum, &mut sc, &mut st, false, false);
            }
        }
        for bi in 0..self.fn_bodies.len() {
            let fi = self.fn_bodies[bi].0.0 as usize;
            seen.clear();
            let (ret, fn_has_mem, is_main, skip_send, sig_span, has_recv) = {
                let s = &self.fns[fi];
                let mm = self.mod_meta();
                (s.ret, s.declared_effects.0 & Effects::MEM.0 != 0, s.recv.is_none() && s.recv_enum.is_none() && s.name == "main", is_sync_mod(mm, s.module) || is_par_mod(mm, s.module), s.span, s.recv.is_some() || s.recv_enum.is_some())
            };
            let esc_ret = is_escape_ty(&self.types, ret, &mut seen);
            let mut sc = new_sctx(esc_ret, fn_has_mem, skip_send, self.warn_leaks && !is_main);
            if has_recv {
                let sv = sc.def_var((0, 0), "self");
                sc.self_vid = Some(sv);
                sc.params.insert(sv, true);
            }
            if let Some(caps) = self.fn_captures.get(&self.fns[fi].id).cloned() {
                for (ci, (cn, _, _)) in caps.iter().enumerate() {
                    let cv = sc.intern_vid((u32::MAX - 1, ci as u32), cn);
                    sc.cap_vids.push(cv);
                }
            }
            let mut st = State::default();
            let plist: Vec<(String, TyId)> = self.fns[fi].params.iter().map(|(n, t, _)| (n.clone(), *t)).collect();
            for (pi, (pn, pt)) in plist.iter().enumerate() {
                let pv = sc.def_var((0, pi as u32 + 1), pn);
                seen.clear();
                let is_ref = is_escape_ty(&self.types, *pt, &mut seen) || sum.is_owning_ty(&self.types, *pt);
                sc.params.insert(pv, is_ref);
                if is_ref { self.track_enum_param(&sum, &mut st, pv, *pt); }
                if matches!(self.types.struct_id_of(*pt), Some((_, true))) { st.seed_pointer_param(pv); }
                self.check_chan_send(*pt, sig_span, &mut sc);
            }
            self.check_chan_send(ret, sig_span, &mut sc);
            let body = std::mem::take(&mut self.fn_bodies[bi].4);
            let mut frame_est = 0u64;
            self.safety_block(arena, &body, &sum, &mut sc, &mut st, ret != self.types.void, ret != self.types.void, &mut frame_est);
            if frame_est > MAX_TYPE_BYTES {
                let nm = self.fns[fi].display_name(&self.types);
                self.diags.error("E117", sig_span, format!("function '{nm}' local stack size exceeds 1 GiB"));
            }
            self.fn_bodies[bi].4 = body;
        }
    }

    // A field chain reads the final place. A closed sibling must not block access through its parent.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_expr(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, ret_pos: bool, consume: bool) -> bool {
        self.read_expr(arena, id, sum, sc, st, ret_pos, consume, false)
    }

    pub(super) fn safety_place(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, _fe: &mut u64) -> bool {
        match arena.get_expr(id).0 {
            Expr::Ident(_) => {
                self.safety_expr(arena, id, sum, sc, st, false, false);
                match self.expr_res.get(&id) {
                    Some(ExprRes::Local(_)) => true,
                    Some(ExprRes::WithField(wn, ..)) => sc.with_roots.get(wn).is_some_and(|w| w.is_local_esc),
                    _ => false,
                }
            }
            Expr::Deref(p) => self.safety_expr(arena, *p, sum, sc, st, false, false),
            Expr::Field { base, .. } => {
                if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) { self.safety_expr(arena, *base, sum, sc, st, false, false) }
                else if self.is_ty(*base, |t| matches!(t, Ty::Struct(_))) { self.safety_place(arena, *base, sum, sc, st, _fe) }
                else { self.safety_expr(arena, *base, sum, sc, st, false, false) }
            }
            Expr::Index { base, idx, .. } => {
                let bt = self.expr_ty[base.0 as usize];
                let b_esc = if bt != NO_TY && matches!(self.types.get(bt), Ty::Ptr { .. } | Ty::Slice(_) | Ty::Str | Ty::Bytes) {
                    self.safety_expr(arena, *base, sum, sc, st, false, false)
                } else if bt != NO_TY && self.vec_buf_elem(bt).is_some() {
                    let e = self.safety_expr(arena, *base, sum, sc, st, false, false);
                    e || (!matches!(self.types.get(bt), Ty::Ptr { .. }) && self.local_root_vid(arena, *base, sc).is_some_and(|v| !sc.params.contains_key(&v)))
                } else {
                    self.safety_place(arena, *base, sum, sc, st, _fe)
                };
                self.check_index_arg(arena, *base, *idx, sum, sc, st);
                b_esc
            }
            _ => { self.safety_expr(arena, id, sum, sc, st, false, false); true }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_block(&mut self, arena: &Arena, stmts: &[StmtId], sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, tail_ret: bool, consume_tail: bool, fe: &mut u64) -> bool {
        sc.scopes.push(FxMap::default());
        sc.cleanups.push(Vec::new());
        let saved_rd = (!st.raii.is_empty() || !st.deferred.is_empty() || !st.deferred_paths.is_empty()
            || stmts.iter().any(|s| matches!(arena.get_stmt(*s).0, Stmt::UseBind { .. } | Stmt::Defer(_))))
            .then(|| (st.raii.clone(), st.deferred.clone(), st.deferred_paths.clone()));
        if sc.warn_leaks { sc.owned_scopes.push(Vec::new()); }
        let mut last = false;
        for (i, &sid) in stmts.iter().enumerate() {
            if st.diverged { break; }
            let is_t = i + 1 == stmts.len();
            if tail_ret && is_t { sc.ret_snap = None; }
            last = self.safety_stmt(arena, sid, sum, sc, st, tail_ret && is_t, consume_tail && is_t, fe);
        }
        let d = sc.cleanups.len() - 1;
        if !st.diverged {
            let snap = if tail_ret { sc.ret_snap.clone() } else {
                // Resolve branch-local names while their declarations are still in scope.
                if let Some(&s) = stmts.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 && self.is_escape_expr_ty(*e) {
                    let own = self.expr_owners(arena, *e, sum, sc, st);
                    sc.tail_owners.insert(*e, own);
                }
                if sc.cleanups[d].is_empty() { None } else { self.scope_result(arena, stmts, sum, sc, st) }
            };
            self.run_cleanups_checking_ret(arena, d, snap.as_ref(), sum, sc, st, fe);
        }
        sc.cleanups.pop();
        if sc.warn_leaks && let Some(scope) = sc.owned_scopes.pop() {
            if !st.diverged {
                let mut seen = std::mem::take(&mut sc.seen_e131);
                self.warn_unclosed_slice(&scope, st, sc, &mut seen);
                sc.seen_e131 = seen;
            }
            for (v, _) in scope { sc.seen_owned.remove(&v); }
        }
        if let Some((r, d, dp)) = saved_rd { (st.raii, st.deferred, st.deferred_paths) = (r, d, dp); }
        sc.scopes.pop();
        last && !st.diverged
    }

    #[allow(clippy::too_many_arguments)]
    fn safety_stmt(&mut self, arena: &Arena, sid: StmtId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, is_tail: bool, consume_tail: bool, fe: &mut u64) -> bool {
        let (node, span) = arena.get_stmt(sid);
        match node {
            Stmt::Expr(e) => {
                let r = self.safety_expr(arena, *e, sum, sc, st, is_tail, consume_tail);
                if is_tail && !st.diverged && !matches!(arena.get_expr(*e).0, Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Trust { .. }) {
                    sc.ret_snap = self.capture_ret_snap(arena, *e, sum, sc, st);
                }
                return r;
            }
            Stmt::DeclVar { name, value, .. } => {
                let vt = self.stmt_var_ty.get(&sid).copied().unwrap_or(NO_TY);
                if vt != NO_TY { *fe = fe.saturating_add(self.types.layout(vt).size.max(1)); }
                let (mut esc, pa, own) = match value {
                    Some(v) => {
                        let pa = self.is_param_alias_expr(arena, *v, sum, sc, st);
                        self.move_views(sc, st, *v, vt, (2, sid.0), name);
                        let e = self.safety_expr(arena, *v, sum, sc, st, false, true);
                        let o = self.expr_owners(arena, *v, sum, sc, st);
                        (e, pa, o)
                    }
                    None => {
                        if !sc.in_trust && !sc.fn_has_mem && vt != NO_TY && has_nonnull_default(&self.types, self.mod_meta(), vt, &mut Vec::new()) {
                            self.diags.error("E133", span, format!("uninitialized variable '{name}' contains non-null pointer, interface, or fn pointer '{}'", self.types.display(vt)));
                        }
                        (false, false, Default::default())
                    }
                };
                let vt_in = if vt != NO_TY { self.types.unwrap_opts(vt) } else { NO_TY };
                if let Some(v) = value && matches!(arena.get_expr(*v).0, Expr::ArrayLit(_)) && vt_in != NO_TY && self.types.is_slice_like(vt_in) { esc = true; }
                let vid = sc.def_var((2, sid.0), name);
                if vt != NO_TY { self.check_chan_send(vt, span, sc); self.track_owned_local(vid, name, vt, span, sum, sc); }
                st.raii.remove(&vid); st.deferred.remove(&vid);
                st.bind(vid, esc, pa, own);
                if let Some(v) = value { self.bind_checked_value(arena, vid, *v, sum, sc, st); }
            }
            Stmt::UseBind { name, value } => {
                let pa = self.is_param_alias_expr(arena, *value, sum, sc, st);
                self.move_views(sc, st, *value, self.expr_ty[value.0 as usize], (3, sid.0), name);
                let esc = self.safety_expr(arena, *value, sum, sc, st, false, true);
                let own = self.expr_owners(arena, *value, sum, sc, st);
                let vid = sc.def_var((3, sid.0), name);
                if let Some(&vt) = self.stmt_var_ty.get(&sid) { self.check_chan_send(vt, span, sc); }
                st.bind(vid, esc, pa, own);
                self.bind_checked_value(arena, vid, *value, sum, sc, st);
                st.raii.insert(vid);
                self.register_raii(arena, sid, vid, *value, span, sum, sc, st);
            }
            Stmt::Unpack { names, value } => self.safety_unpack(arena, sid, names, *value, span, sum, sc, st, fe),
            Stmt::Assign { target, op, value } => self.safety_assign(arena, sid, *target, *op, *value, span, sum, sc, st, fe),
            Stmt::IncDec { target, .. } => {
                self.safety_expr(arena, *target, sum, sc, st, false, false);
                self.invalidate_target(arena, sum, sc, st, *target, target.0 | (1 << 30), span);
                if !sc.in_trust && (self.in_ar_place(arena, &sum.is_ar, *target) || self.ty_has_ar_expr(&sum.has_ar, *target)) { self.invalidate_target_arena(arena, sum, sc, st, *target); }
            }
            Stmt::With(target) => {
                let is_p = self.escape_store_target(arena, *target, sum, sc, st, true).is_some();
                let vid = self.local_root_vid(arena, *target, sc);
                let e_esc = self.safety_expr(arena, *target, sum, sc, st, false, false);
                let is_l = e_esc || (!self.is_ty(*target, |t| matches!(t, Ty::Ptr { .. })) && vid.is_some());
                if let Some((key, _)) = self.stmt_with_key.get(&sid) {
                    sc.with_roots.insert(key.clone(), WithRoot { is_param_esc: is_p, is_local_esc: is_l, vid });
                }
            }
            Stmt::Return(val) => {
                let snap = val.and_then(|v| { self.safety_expr(arena, v, sum, sc, st, true, true); self.capture_ret_snap(arena, v, sum, sc, st) });
                self.run_cleanups_checking_ret(arena, 0, snap.as_ref(), sum, sc, st, fe);
                self.warn_all_leaks(st, sc);
                st.diverged = true;
            }
            Stmt::Fail(_) => { self.run_cleanups_to(arena, 0, sum, sc, st, fe); st.diverged = true; }
            Stmt::Break => { self.loop_jump(arena, true, sum, sc, st, fe); st.diverged = true; }
            Stmt::Continue => { self.loop_jump(arena, false, sum, sc, st, fe); st.diverged = true; }
            Stmt::Guard { cond, action } => {
                self.safety_expr(arena, *cond, sum, sc, st, false, false);
                match action {
                    GuardAction::Return(v) => {
                        let mut gs = st.clone();
                        let snap = v.and_then(|e| { self.safety_expr(arena, e, sum, sc, &mut gs, true, true); self.capture_ret_snap(arena, e, sum, sc, &gs) });
                        self.run_cleanups_checking_ret(arena, 0, snap.as_ref(), sum, sc, &mut gs, fe);
                        self.warn_all_leaks(&gs, sc);
                    }
                    GuardAction::Fail(_) => { let mut gs = st.clone(); self.run_cleanups_to(arena, 0, sum, sc, &mut gs, fe); }
                    GuardAction::Break | GuardAction::Continue => { let mut gs = st.clone(); self.loop_jump(arena, matches!(action, GuardAction::Break), sum, sc, &mut gs, fe); }
                }
            }
            Stmt::If { cond_bind, cond, then_body, elifs, else_body } =>
                return self.safety_if(arena, &IfParts { cond_bind, cond: *cond, then_body, elifs, else_body }, sum, sc, st, is_tail, consume_tail, fe),
            Stmt::Match { scrut, arms } => return self.safety_match(arena, *scrut, arms, sum, sc, st, is_tail, consume_tail, fe),
            Stmt::While { bind, cond, invs, body } => {
                let cc = bind.is_some() && self.stmt_var_ty.get(&sid).is_some_and(|&t| sum.is_owning_ty(&self.types, t));
                self.safety_loop(arena, &LoopParts { sid, cond: Some(*cond), vars: [bind.as_deref(), None], v0_esc: false, v0_pa: false, v0_owners: Default::default(), consume_cond: cc, filter: None, invs, body }, sum, sc, st, fe);
            }
            Stmt::ForRange { var, start, end, invs, body, .. } => {
                self.safety_expr(arena, *start, sum, sc, st, false, false);
                self.safety_expr(arena, *end, sum, sc, st, false, false);
                self.safety_loop(arena, &LoopParts { sid, cond: None, vars: [Some(var), None], v0_esc: false, v0_pa: false, v0_owners: Default::default(), consume_cond: false, filter: None, invs, body }, sum, sc, st, fe);
            }
            Stmt::ForIter { idx_var, var, iter, filter, invs, body } => {
                let ipa = self.is_param_alias_expr(arena, *iter, sum, sc, st);
                let ie = self.safety_expr(arena, *iter, sum, sc, st, false, false);
                let mut iown = self.expr_owners(arena, *iter, sum, sc, st);
                if self.is_ty(*iter, |t| matches!(t, Ty::Array { .. }))
                    || self.expr_ty[iter.0 as usize] != NO_TY && self.vec_buf_elem(self.expr_ty[iter.0 as usize]).is_some()
                {
                    self.collect_place_owners(arena, *iter, sum, sc, st, &mut iown.0);
                }
                if self.stmt_var_ty.get(&sid).is_some_and(|&t| sum.is_owning_ty(&self.types, t)) {
                    self.emit_e123(sc, *iter, span, "cannot move owning element out of iterator in 'for'; index with '&' instead".into());
                }
                sc.iter_owners.push(iown.0.clone());
                self.safety_loop(arena, &LoopParts { sid, cond: None, vars: [Some(var), idx_var.as_deref()], v0_esc: ie, v0_pa: ipa, v0_owners: iown, consume_cond: false, filter: *filter, invs, body }, sum, sc, st, fe);
                sc.iter_owners.pop();
            }
            Stmt::Defer(body) => self.register_defer(arena, sid, body, sc, st),
            Stmt::Trust { body, .. } => {
                let prev = sc.in_trust; sc.in_trust = true;
                let r = self.safety_block(arena, body, sum, sc, st, is_tail, consume_tail, fe);
                sc.in_trust = prev;
                return r;
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn safety_assign(&mut self, arena: &Arena, sid: StmtId, target: ExprId, op: AssignOp, value: ExprId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, fe: &mut u64) {
        let mut idx_roots = FxSet::default();
        if expr_has_indirect_target(arena, target) { self.collect_place_owners(arena, target, sum, sc, st, &mut idx_roots); }
        let pushed = !idx_roots.is_empty();
        if pushed { sc.index_roots.push(idx_roots); }
        let pa = if op == AssignOp::Set { self.is_param_alias_expr(arena, value, sum, sc, st) } else { false };
        if !st.fields.is_empty() && op == AssignOp::Set && let Some(ExprRes::Local(name)) = self.expr_res.get(&target) && sc.lookup(name).is_none() {
            self.move_views(sc, st, value, self.expr_ty[target.0 as usize], (1, sid.0), name);
        }
        let mut val_esc = self.safety_expr(arena, value, sum, sc, st, false, op == AssignOp::Set);
        let own = if op == AssignOp::Set { self.expr_owners(arena, value, sum, sc, st) } else { Default::default() };
        if pushed { sc.index_roots.pop(); }

        let te = arena.get_expr(target).0;
        let tt = self.expr_ty[target.0 as usize];
        let tt_in = if tt != NO_TY { self.types.unwrap_opts(tt) } else { NO_TY };
        if op == AssignOp::Set && matches!(arena.get_expr(value).0, Expr::ArrayLit(_)) && tt_in != NO_TY && self.types.is_slice_like(tt_in) { val_esc = true; }
        if op == AssignOp::Set && let Expr::Ident(n) = te && self.is_local_expr(target) {
            self.check_chan_send(tt, span, sc);
            let vid = match sc.lookup(n) {
                Some(v) => {
                    if st.raii.contains(&v) || st.deferred.contains(&v) {
                        self.emit_e123(sc, target, span, format!("cannot reassign '{n}' while managed by 'use'/'defer'"));
                    }
                    self.invalidate_owner(sc, st, v, Some(v), target.0 | (1 << 30), span);
                    v
                }
                None => {
                    if tt != NO_TY { *fe = fe.saturating_add(self.types.layout(tt).size.max(1)); }
                    sc.def_var((1, sid.0), n)
                }
            };
            self.track_owned_local(vid, n, tt, span, sum, sc);
            st.bind(vid, val_esc, pa, own);
            self.bind_checked_value(arena, vid, value, sum, sc, st);
            return;
        }
        if op != AssignOp::Set || !matches!(te, Expr::Ident(_)) {
            if op == AssignOp::Set && let Expr::Deref(inner) = te && self.revive_closed_deref(arena, *inner, sc, st) {
                // Whole-pointee overwrite of closed (non-freed) pointer reinitializes it.
            } else if op == AssignOp::Set && let Expr::Field { base, .. } = te
                && let Some((v, p)) = self.extract_var_path(arena, target, sc)
                && !p.is_empty() && !st.closed.contains(&v) && !st.freed.contains(&v) && !st.moved.contains(&v) && st.is_path_closed(v, &p)
            {
                self.safety_expr(arena, *base, sum, sc, st, false, false);
            } else {
                self.safety_expr(arena, target, sum, sc, st, false, false);
            }
        }
        self.invalidate_target(arena, sum, sc, st, target, target.0 | (1 << 30), span);
        if !sc.in_trust && (self.in_ar_place(arena, &sum.is_ar, target) || self.ty_has_ar_expr(&sum.has_ar, target)) { self.invalidate_target_arena(arena, sum, sc, st, target); }
        if op == AssignOp::Set && let Some((v, p)) = self.extract_var_path(arena, target, sc) { st.revive_path(v, &p); }
        if op == AssignOp::Set {
            if let Some(root) = self.local_root_vid(arena, target, sc) { st.add_owners(root, &own); }
            self.write_pointer(arena, target, value, sum, sc, st);
        }
        if val_esc {
            if let Expr::Ident(n) = te && self.is_local_expr(target) && matches!(op, AssignOp::QQ | AssignOp::Add | AssignOp::Sub) {
                if let Some(v) = sc.lookup(n) { st.alias.insert(v); }
            } else if self.is_escape_expr_ty(target) && let Some(kind) = self.escape_store_target(arena, target, sum, sc, st, false) {
                self.emit_e122(sc, arena.get_expr(value).1, format!("cannot store reference to local stack variable into {kind} (dangling pointer)"));
            } else if let Some(root) = self.local_root_vid(arena, target, sc) {
                st.alias.insert(root);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_if(&mut self, arena: &Arena, p: &IfParts<'_>, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, is_tail: bool, consume_tail: bool, fe: &mut u64) -> bool {
        let cpa = self.is_param_alias_expr(arena, p.cond, sum, sc, st);
        let ce = self.safety_expr(arena, p.cond, sum, sc, st, false, false);
        let cown = self.expr_owners(arena, p.cond, sum, sc, st);
        let (mut acc, has_else, mut esc, mut rsnap) = (None, !p.else_body.is_empty(), false, None);
        let mut s_then = st.clone();
        sc.scopes.push(FxMap::default());
        if let Some(b) = p.cond_bind {
            if self.is_ty(p.cond, |t| matches!(t, Ty::Opt(i) if sum.is_owning_ty(&self.types, *i))) { self.consume_place(arena, p.cond, sum, sc, &mut s_then); }
            let bv = sc.def_var((4, p.cond.0), b);
            s_then.bind(bv, ce, cpa, cown);
        }
        sc.ret_snap = None;
        esc |= self.safety_block(arena, p.then_body, sum, sc, &mut s_then, is_tail && has_else, consume_tail && has_else, fe) && has_else;
        if is_tail && has_else && !s_then.diverged { merge_ret_snap(&mut rsnap, sc.ret_snap.take()); }
        sc.scopes.pop();
        State::merge_into(&mut acc, s_then);
        let mut cur = st.clone();
        for (eb, ec, ebody) in p.elifs {
            let epa = self.is_param_alias_expr(arena, *ec, sum, sc, &cur);
            let ece = self.safety_expr(arena, *ec, sum, sc, &mut cur, false, false);
            let eown = self.expr_owners(arena, *ec, sum, sc, &cur);
            let mut se = cur.clone();
            sc.scopes.push(FxMap::default());
            if let Some(b) = eb {
                if self.is_ty(*ec, |t| matches!(t, Ty::Opt(i) if sum.is_owning_ty(&self.types, *i))) { self.consume_place(arena, *ec, sum, sc, &mut se); }
                let bv = sc.def_var((4, ec.0), b);
                se.bind(bv, ece, epa, eown);
            }
            sc.ret_snap = None;
            esc |= self.safety_block(arena, ebody, sum, sc, &mut se, is_tail && has_else, consume_tail && has_else, fe) && has_else;
            if is_tail && has_else && !se.diverged { merge_ret_snap(&mut rsnap, sc.ret_snap.take()); }
            sc.scopes.pop();
            State::merge_into(&mut acc, se);
        }
        if has_else {
            sc.ret_snap = None;
            esc |= self.safety_block(arena, p.else_body, sum, sc, &mut cur, is_tail, consume_tail, fe);
            if is_tail && !cur.diverged { merge_ret_snap(&mut rsnap, sc.ret_snap.take()); }
        }
        if is_tail { sc.ret_snap = rsnap; }
        State::merge_into(&mut acc, cur);
        let (raii, deferred) = (std::mem::take(&mut st.raii), std::mem::take(&mut st.deferred));
        *st = acc.unwrap_or(State { diverged: true, ..Default::default() });
        (st.raii, st.deferred) = (raii, deferred);
        esc
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_match(&mut self, arena: &Arena, scrut: ExprId, arms: &[MatchArm], sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, is_tail: bool, consume_tail: bool, fe: &mut u64) -> bool {
        let spa = self.is_param_alias_expr(arena, scrut, sum, sc, st);
        let se = self.safety_expr(arena, scrut, sum, sc, st, false, false);
        let sown = self.expr_owners(arena, scrut, sum, sc, st);
        let root = if spa && sown.0.is_empty() { self.local_root_vid(arena, scrut, sc) } else { None };
        let st_ty = self.expr_ty[scrut.0 as usize];
        let (mut acc, mut esc, mut rsnap) = (None, false, None);
        for a in arms {
            let mut sa = st.clone();
            sc.scopes.push(FxMap::default());
            let mark = sc.match_owners.len();
            let mut binds_own = false;
            self.bind_pat(&a.pat, st_ty, a.span, sum, sc, &mut sa, se, spa, &sown, root, &mut binds_own);
            if binds_own { self.consume_place(arena, scrut, sum, sc, &mut sa); }
            sc.ret_snap = None;
            esc |= self.safety_block(arena, &a.body, sum, sc, &mut sa, is_tail, consume_tail, fe);
            if is_tail && !sa.diverged { merge_ret_snap(&mut rsnap, sc.ret_snap.take()); }
            sc.match_owners.truncate(mark);
            sc.scopes.pop();
            State::merge_into(&mut acc, sa);
        }
        if is_tail { sc.ret_snap = rsnap; }
        if st_ty == NO_TY || !match_is_exhaustive(&self.types, st_ty, arms) { State::merge_into(&mut acc, st.clone()); }
        let (raii, deferred) = (std::mem::take(&mut st.raii), std::mem::take(&mut st.deferred));
        *st = acc.unwrap_or(State { diverged: true, ..Default::default() });
        (st.raii, st.deferred) = (raii, deferred);
        esc
    }

    fn safety_loop(&mut self, arena: &Arena, lp: &LoopParts<'_>, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, fe: &mut u64) {
        let mut cur = st.clone();
        let mut brk = State::default();
        let mut converged = false;
        let sw = sc.warn_leaks;
        for iter in 0..16 {
            sc.warn_leaks = sw && iter == 0;
            let mut ls = cur.clone();
            sc.scopes.push(FxMap::default());
            let (v0e, v0pa, v0o) = match lp.cond {
                Some(c) => {
                    let pa = self.is_param_alias_expr(arena, c, sum, sc, &ls);
                    let e = self.safety_expr(arena, c, sum, sc, &mut ls, false, false);
                    let o = self.expr_owners(arena, c, sum, sc, &ls);
                    if lp.consume_cond { self.consume_place(arena, c, sum, sc, &mut ls); }
                    (e, pa, o)
                }
                None => (lp.v0_esc, lp.v0_pa, lp.v0_owners.clone()),
            };
            for (k, v) in lp.vars.into_iter().enumerate() {
                if let Some(vn) = v {
                    let vid = sc.def_var((if lp.cond.is_some() { 5 } else { 6 + k as u32 }, lp.sid.0), vn);
                    ls.bind(vid, k == 0 && v0e, k == 0 && v0pa, if k == 0 { v0o.clone() } else { Default::default() });
                }
            }
            if let Some(f) = lp.filter { self.safety_expr(arena, f, sum, sc, &mut ls, false, false); }
            for &iv in lp.invs { self.safety_expr(arena, iv, sum, sc, &mut ls, false, false); }
            sc.loops.push(LoopEdges { cleanup_depth: sc.cleanups.len(), ..Default::default() });
            let mut lfe = *fe;
            self.safety_block(arena, lp.body, sum, sc, &mut ls, false, false, if iter == 0 { fe } else { &mut lfe });
            let mut edges = sc.loops.pop().unwrap();
            sc.scopes.pop();
            if edges.has_brk { brk.union_from(&edges.brk); }
            if !ls.diverged { edges.cont.union_from(&ls); edges.has_cont = true; }
            if !edges.has_cont { converged = true; break; }
            let before = cur.clone();
            cur.union_from(&edges.cont);
            if cur == before { converged = true; break; }
        }
        sc.warn_leaks = sw;
        if !converged { sc.saturate_state(&mut cur); }
        let (raii, deferred) = (std::mem::take(&mut st.raii), std::mem::take(&mut st.deferred));
        *st = cur;
        st.union_from(&brk);
        (st.raii, st.deferred) = (raii, deferred);
    }
}
