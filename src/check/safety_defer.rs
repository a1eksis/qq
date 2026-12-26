//! Scoped `defer` (LIFO) and snapshotted `use` RAII cleanup execution for safety analysis.

mod bindings;
pub(super) use bindings::PendingCleanupNote;

use super::collect::Checker;
use super::fx::*;
use super::safety_state::*;
use super::safety_sum::SafetySummaries;
use super::safety_util::{contains_mut_ptr, peel_casts};
use super::*;

pub(super) const RET_SENTINEL: VarId = u32::MAX;
pub(super) type RetSnap = (Span, ExprId, OwnerPair, Vec<VarId>, Option<usize>);

pub(super) enum Cleanup {
    Implicit(VarId),
    Pending(ExprId, bool),
    Raii { cid: ExprId, bind_vid: VarId, ty: TyId, targets: Vec<(VarId, String)>, span: Span },
    Defer { sid: StmtId, depth: usize, in_trust: bool, managed: Vec<VarId>, managed_paths: Vec<(VarId, String)> },
}

pub(super) fn new_sctx(esc_ret: bool, fn_has_mem: bool, skip_send: bool) -> SCtx {
    SCtx {
        splits: Default::default(), retaining_call: Default::default(),
        auto: Default::default(), decl_vids: FxMap::default(), vid_name: Vec::new(), glob_names: Vec::new(), vid_ty: Vec::new(), scopes: vec![FxMap::default()],
        self_vid: None, cap_vids: Vec::new(), params: FxMap::default(), with_roots: FxMap::default(),
        cur_global: None, esc_ret, in_trust: false, fn_has_mem, skip_send,
        loops: Vec::new(), iter_owners: Vec::new(), match_owners: Vec::new(), index_roots: Vec::new(), cleanups: Vec::new(),
        tail_owners: FxMap::default(), ret_snap: None, defer_base: 0, arm_view_ty: NO_TY, reserving: false,
        pending_cleanup_notes: Vec::new(),
        seen_e122: FxSet::default(), seen_e123: FxSet::default(),
        seen_e130: FxSet::default(), seen_e131: FxSet::default(), seen_e132: FxSet::default(), seen_e134: FxSet::default(),
    }
}

pub(super) fn merge_ret_snap(dst: &mut Option<RetSnap>, src: Option<RetSnap>) {
    let Some((sp, eid, own, vids, field)) = src else { return };
    match dst {
        None => *dst = Some((sp, eid, own, vids, field)),
        Some((_, _, do_, dv, df)) => {
            *df = if do_.0 == own.0 { df.zip(field).and_then(|(a, b)| super::safety_field::join_slot(a, b)) } else { None };
            do_.0.extend(own.0);
            do_.1.extend(own.1);
            for v in vids { if !dv.contains(&v) { dv.push(v); } }
        }
    }
}

impl Checker<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn register_raii(&mut self, arena: &Arena, sid: StmtId, bind_vid: VarId, value: ExprId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &State) {
        if !self.stmt_close.contains_key(&sid) { return; }
        let ptr = self.is_ty(value, |t| matches!(t, Ty::Ptr { .. }));
        let targets = if ptr { self.snapshot_raii_targets(arena, value, sum, sc, st) } else { Vec::new() };
        if targets.len() > 1 { self.check_close_roots(sc, st, value, span, targets.iter().map(|t| t.0)); }
        if (!ptr || !targets.is_empty()) && let Some(top) = sc.cleanups.last_mut() {
            // Transfer responsibility as soon as the initializer succeeds.
            top.push(Cleanup::Raii { cid: value, bind_vid, ty: self.expr_ty[value.0 as usize], targets, span });
        }
    }

    fn snapshot_raii_targets(&self, arena: &Arena, target: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> Vec<(VarId, String)> {
        if let Some(ExprRes::Capture(ci, _)) = self.expr_res.get(&target) && let Some(&v) = sc.cap_vids.get(*ci) {
            return vec![(v, String::new())];
        }
        if !st.live.is_empty() && self.is_ty(target, |t| matches!(t, Ty::Ptr { .. })) {
            let roots = self.pointer_values(arena, target, sum, sc, st, false);
            if !roots.is_empty() {
                let mut targets = Vec::new();
                for (v, _, via) in roots {
                    let item = (v, via.map_or_else(String::new, |p| p.path.clone()));
                    if !targets.contains(&item) { targets.push(item); }
                }
                return targets;
            }
        }
        if let Some((vid, path)) = self.extract_var_path(arena, target, sc) {
            let is_ptr = path.is_empty() && self.is_ty(target, |t| matches!(t, Ty::Ptr { .. }));
            if is_ptr && let Some(bs) = st.borrows.get(&vid) && !bs.is_empty() {
                return bs.iter().map(|&o| (o, String::new())).collect();
            }
            return vec![(vid, path)];
        }
        let mut out = Vec::new();
        match arena.get_expr(target).0 {
            Expr::AddrOf(i) | Expr::Try(i) | Expr::Cast { inner: i, .. } => return self.snapshot_raii_targets(arena, *i, sum, sc, st),
            Expr::StructLit { fields, .. } => for f in fields {
                let ft = self.expr_ty[f.value.0 as usize];
                if ft != NO_TY && contains_mut_ptr(&self.types, ft, &mut Vec::new()) {
                    out.extend(self.snapshot_raii_targets(arena, f.value, sum, sc, st));
                }
            },
            Expr::ArrayLit(es) => for &e in es {
                let et = self.expr_ty[e.0 as usize];
                if et != NO_TY && contains_mut_ptr(&self.types, et, &mut Vec::new()) {
                    out.extend(self.snapshot_raii_targets(arena, e, sum, sc, st));
                }
            },
            Expr::Call { .. } | Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Trust { .. } | Expr::Catch { .. } => {
                for o in self.expr_owners(arena, target, sum, sc, st).0 { out.push((o, String::new())); }
            }
            _ => {}
        }
        out
    }

    // Writing the protected value does not replace or release the guard.
    pub(super) fn guard_receiver(&self, sc: &SCtx, call: ExprId) -> Option<VarId> {
        let ExprRes::MethodCall { recv, func } = self.expr_res.get(&call)? else { return None };
        let ExprRes::Local(n) = self.expr_res.get(recv)? else { return None };
        if self.fns[func.0 as usize].name != "as_mut" || !self.is_lock_guard(self.expr_ty[recv.0 as usize]) { return None; }
        sc.lookup(n)
    }

    // Mutating the protected pointee preserves its guard, not sibling views.
    pub(super) fn guard_update(&self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, target: ExprId, key: u32) -> bool {
        !sc.in_trust && sc.defer_base == 0 && self.guard_call_update(arena, ExprId(key ^ (1 << 30)), target, sum)
    }

    // A named pointer may write the protected value while the guard remains
    // borrowed. Keep the edge itself so closing the guard invalidates the pointer.
    pub(super) fn write_guard(sc: &mut SCtx, st: &State, pointer: VarId) -> Option<VarId> {
        if sc.in_trust || sc.defer_base != 0 { return None; }
        let &(_, guard) = sc.auto.guard_views.iter().find(|&&(p, _)| p == pointer)?;
        if !st.borrows.get(&pointer)?.contains(&guard) { return None; }
        sc.auto.proof_uses += 1;
        Some(guard)
    }

    fn run_cleanup_item(&mut self, arena: &Arena, item: &Cleanup, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        match item {
            Cleanup::Pending(id, trusted) => {
                self.check_temp_cleanup(arena, sc, st, sum, *id);
                self.drop_temp(arena, sc, *id, *trusted, super::implicit::Temp::ArgGuard);
                self.invalidate_temp(arena, *id, sum, sc, st);
            }
            Cleanup::Implicit(v) => self.drop_local(arena, sc, st, sum, *v, None),
            Cleanup::Raii { cid, bind_vid, ty, targets, span } => {
                st.raii.remove(bind_vid);
                let inner = match *self.types.get(*ty) { Ty::Ptr { inner, .. } => inner, _ => *ty };
                if self.partial_drop(st, *bind_vid, "", inner) {
                    self.emit_e123(sc, *cid, *span, format!("double-close of a field during cleanup of '{}'", sc.name_of(*bind_vid)));
                }
                self.check_cleanup_borrow(arena, sc, st, *bind_vid, *ty, *cid, *span, sum, true);
                if targets.is_empty() {
                    // A local's own scope ends after its loops. Still invalidate any returned views.
                    let active = std::mem::take(&mut sc.iter_owners);
                    self.invalidate_owner(sc, st, *bind_vid, None, cid.0 | (1 << 30), *span);
                    sc.iter_owners = active;
                    self.invalidate_arena_owner(st, *bind_vid, None, Some(*span));
                }
                for (vid, path) in targets { self.close_vid(*cid, *vid, path, *span, sc, st, "close", cid.0 | (1 << 30), None); }
                if let Some(cf) = self.known_close_fn(inner) { self.invalidate_globals(sc, st, self.close_globals_mask(sum, cf), None, cid.0 | (1 << 30), *span); }
            }
            Cleanup::Defer { sid, in_trust, managed, managed_paths, .. } => {
                for v in managed { st.deferred.remove(v); }
                for mp in managed_paths { st.deferred_paths.remove(mp); }
                let trust = std::mem::replace(&mut sc.in_trust, *in_trust);
                let diverged = std::mem::take(&mut st.diverged);
                let outer = std::mem::replace(&mut sc.defer_base, sc.cleanups.len());
                if let Stmt::Defer(body) = arena.get_stmt(*sid).0 {
                    self.safety_block(arena, body, sum, sc, st, Dest::Statement);
                }
                sc.defer_base = outer;
                (sc.in_trust, st.diverged) = (trust, diverged);
            }
        }
    }

    pub(super) fn run_cleanups_to(&mut self, arena: &Arena, from_depth: usize, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        // An invalid exit inside a defer must not re-enter the active cleanup.
        if from_depth < sc.defer_base || from_depth >= sc.cleanups.len() { return; }
        let mut later = Vec::new();
        for fi in (from_depth..sc.cleanups.len()).rev() {
            let frame = std::mem::take(&mut sc.cleanups[fi]);
            for (i, item) in frame.iter().enumerate().rev() {
                if let Cleanup::Defer { depth, .. } = item { later.extend(sc.scopes.drain(*depth..).rev()); }
                let mark = sc.pending_cleanup_notes.len();
                self.run_cleanup_item(arena, item, sum, sc, st);
                if mark != sc.pending_cleanup_notes.len() {
                    self.finish_cleanup_notes(arena, sc, mark, &frame[..i]);
                }
            }
            sc.cleanups[fi] = frame;
        }
        sc.scopes.extend(later.into_iter().rev());
    }

    fn collect_ret_vids(&self, arena: &Arena, id: ExprId, aggregate: ExprId, sc: &SCtx, out: &mut Vec<VarId>, d: u32) {
        if d > 32 || !self.is_escape_expr_ty(id) { return; }
        match arena.get_expr(id).0 {
            // A rejected move does not return its base. Its implicit drop would produce a second, misleading E123.
            Expr::Ident(_) | Expr::Field { .. } if sc.seen_e123.contains(&id.0) => {}
            Expr::Ident(n) if self.is_local_expr(id) => self.drops.implicit.ret_local(sc, n, id, aggregate, out),
            Expr::Cast { inner, .. } => if !self.owner_view(*inner, self.expr_ty[id.0 as usize]) { self.collect_ret_vids(arena, *inner, aggregate, sc, out, d + 1); },
            Expr::Field { base, .. } => self.collect_ret_vids(arena, *base, id, sc, out, d + 1),
            Expr::Try(x) | Expr::AddrOf(x) | Expr::Index { base: x, .. } | Expr::Slice { base: x, .. } =>
                self.collect_ret_vids(arena, *x, *x, sc, out, d + 1),
            Expr::StructLit { fields, .. } => for f in fields { self.collect_ret_vids(arena, f.value, id, sc, out, d + 1); },
            Expr::ArrayLit(es) => for &e in es { self.collect_ret_vids(arena, e, id, sc, out, d + 1); },
            Expr::Coalesce { lhs, rhs } => for &e in [lhs, rhs] { self.collect_ret_vids(arena, e, e, sc, out, d + 1); },
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                for b in [then_body.as_slice(), else_body.as_slice()] { self.collect_tail_ret_vids(arena, b, sc, out, d + 1); }
                for (_, _, b) in elifs { self.collect_tail_ret_vids(arena, b, sc, out, d + 1); }
            }
            Expr::MatchExpr { arms, .. } => for a in arms { self.collect_tail_ret_vids(arena, &a.body, sc, out, d + 1); },
            Expr::Catch { inner, arms, .. } => {
                self.collect_ret_vids(arena, *inner, *inner, sc, out, d + 1);
                for a in arms { self.collect_tail_ret_vids(arena, &a.body, sc, out, d + 1); }
            }
            Expr::Trust { body, .. } => self.collect_tail_ret_vids(arena, body, sc, out, d + 1),
            _ => {}
        }
    }

    fn collect_tail_ret_vids(&self, arena: &Arena, body: &[StmtId], sc: &SCtx, out: &mut Vec<VarId>, d: u32) {
        if let Some(&s) = body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { self.collect_ret_vids(arena, *e, *e, sc, out, d); }
    }

    pub(super) fn capture_ret_snap(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> Option<RetSnap> {
        let vt = if sc.arm_view_ty != NO_TY { sc.arm_view_ty } else { sc.auto.caller.map_or(NO_TY, |f| self.fns[f.0 as usize].ret) };
        if !self.is_escape_expr_ty(id) && !self.owner_view(id, vt) { return None; }
        let own = self.binding_owners(arena, id, vt, sum, sc, st);
        let mut vids = Vec::new();
        if !self.owner_view(id, vt) { self.collect_ret_vids(arena, id, id, sc, &mut vids, 0); }
        if own.0.is_empty() && own.1.is_empty() && vids.is_empty() { return None; }
        let field = if own.0.len() == 1 && own.1.is_empty() {
            self.view_slot(arena, id, *own.0.iter().next().unwrap(), sum, sc, st)
        } else { None };
        Some((arena.get_expr(id).1, id, own, vids, field))
    }

    pub(super) fn scope_result(&self, arena: &Arena, body: &[StmtId], sum: &SafetySummaries, sc: &SCtx, st: &State) -> Option<RetSnap> {
        let &sid = body.last()?;
        let (last, span) = arena.get_stmt(sid);
        if let Stmt::Expr(id) = last { return self.capture_ret_snap(arena, *id, sum, sc, st); }
        let mut own = OwnerPair::default();
        self.collect_tail_owners(arena, body, sc.arm_view_ty, sum, sc, st, &mut own);
        if own.0.is_empty() && own.1.is_empty() { return None; }
        Some((span, ExprId(sid.0 | (1 << 27)), own, Vec::new(), None))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_cleanups_checking_ret(&mut self, arena: &Arena, from_depth: usize, snap: Option<&RetSnap>, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if from_depth >= sc.cleanups.len() || sc.cleanups[from_depth..].iter().all(Vec::is_empty) { return; }
        // A move can invalidate a view already packed with its owner. No cleanup ran to invalidate it.
        if snap.is_some() && sc.cleanups[from_depth..].iter().flatten().all(|c| {
            matches!(c, Cleanup::Implicit(v) if st.live.get(v).is_none_or(|bits| bits & super::implicit::LIVE == 0))
        }) {
            return self.run_cleanups_to(arena, from_depth, sum, sc, st);
        }
        // A nested defer may itself contain a value-producing block.
        let sent = RET_SENTINEL - sc.defer_base as VarId;
        let mut prior = FxMap::default();
        if let Some((_, _, own, vids, field)) = snap {
            // A view already packed with its moved owner can coexist with an
            // unrelated defer. Only invalidations caused by this cleanup count.
            if !st.invalidated.is_empty() {
                prior.extend(vids.iter().filter_map(|v| st.invalidated.get(v).map(|inv| (*v, inv.own))));
            }
            if !own.0.is_empty() { st.borrows.insert(sent, own.0.clone()); }
            if !own.1.is_empty() { st.arena_borrows.insert(sent, own.1.clone()); }
            if let Some(&root) = own.0.iter().next() && let Some(f) = field {
                st.fields.insert((sent, root), *f);
                if root < 64 && super::safety_field::param_vec(*f) { st.param_roots |= 1 << root; st.param_views |= 1 << root; }
            }
        }
        self.run_cleanups_to(arena, from_depth, sum, sc, st);
        if let Some((span, eid, own, vids, field)) = snap {
            let sent_inv = st.invalidated.remove(&sent);
            st.borrows.remove(&sent);
            st.arena_borrows.remove(&sent);
            if field.is_some() && let Some(&root) = own.0.iter().next() { st.fields.remove(&(sent, root)); }
            if let Some(&v) = vids.iter().find(|v| st.closed.contains(v)) {
                let nm = sc.name_of(v).to_string();
                self.emit_e123(sc, ExprId(eid.0 | (1 << 28)), *span, format!("returned value '{nm}' is closed by 'defer'/'use' before returning"));
            } else if let Some(Invalidation { own, reported, mutation }) = sent_inv.or_else(|| {
                vids.iter().find_map(|v| st.invalidated.get(v).filter(|inv| prior.get(v) != Some(&inv.own)).copied())
            })
                && !sc.seen_e122.contains(&(span.file.0, span.start)) {
                let msg = Self::invalidation_msg(sc.name_of(reported), None);
                let view = match vids.as_slice() {
                    [v] if matches!(arena.get_expr(*eid).0, Expr::Ident(_) | Expr::Field { .. })
                        && st.invalidated.get(v).is_some_and(|p| p.own == own)
                        && self.local_root_vid(arena, *eid, sc) == Some(*v) => Some((arena, *v)),
                    _ => None,
                };
                self.emit_e130(sc, eid.0 | (1 << 28), *span, msg, mutation, view);
            }
        }
    }

    // A bare owner can move. Literals and non-owning names only need their normal read checks.
    pub(super) fn needs_index_reservation(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries) -> bool {
        match arena.get_expr(id).0 {
            Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Char(_) | Expr::Str(_) | Expr::None => false,
            Expr::Ident(_) => sum.is_move_expr(&self.types, &self.expr_ty, id),
            _ => true,
        }
    }

    pub(super) fn consume_place(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        self.consume_at(arena, id, id, sum, sc, st);
    }

    pub(super) fn consume_at(&mut self, arena: &Arena, id: ExprId, site: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        const FIELD_MOVE: &str = "cannot move owning field out of struct. Use '.take()' if available or borrow with '&'";
        let sp = arena.get_expr(site).1;
        match arena.get_expr(id).0 {
            Expr::Ident(n) if self.is_local_expr(id) => if let Some(v) = sc.lookup(n) {
                let (raii, deferred) = (st.raii.contains(&v), st.deferred.contains(&v));
                if raii || deferred {
                    self.report_managed_move(arena, (id, sp), sc, v, raii, deferred);
                }
                if self.partial_drop(st, v, "", self.expr_ty[id.0 as usize]) {
                    self.emit_e123(sc, id, sp, format!("cannot move '{n}' with a closed field"));
                }
                self.drops.implicit.take(sc, st, v, site);
                st.moved.insert(v);
                self.invalidate_owner(sc, st, v, None, id.0 | (1 << 30), sp);
                self.invalidate_arena_owner(st, v, None, Some(sp));
            },
            Expr::Ident(n) if matches!(self.expr_res.get(&id), Some(ExprRes::Capture(..))) => {
                self.emit_e123(sc, id, sp, format!("cannot move captured owning variable '{n}' out of closure"));
            }
            _ if matches!(self.expr_res.get(&id), Some(ExprRes::Global(_))) => self.emit_e123(sc, id, sp, "cannot move a global owning value, borrow with '&' instead".into()),
            Expr::Ident(_) if matches!(self.expr_res.get(&id), Some(ExprRes::SelfField(..) | ExprRes::WithField(..))) =>
                self.emit_e123(sc, id, sp, FIELD_MOVE.into()),
            Expr::Field { .. } if !matches!(self.expr_res.get(&id), Some(ExprRes::EnumVal(..))) => self.emit_e123(sc, id, sp, FIELD_MOVE.into()),
            Expr::Index { .. } | Expr::Deref(_) => self.emit_e123(sc, id, sp, "cannot move owning value out of indexed/dereferenced place; borrow with '&' instead".into()),
            Expr::Cast { inner, .. } if sum.is_move_expr(&self.types, &self.expr_ty, *inner) => self.consume_place(arena, *inner, sum, sc, st),
            _ => {}
        }
    }

    pub(super) fn loop_jump(&mut self, arena: &Arena, is_break: bool, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        let Some((depth, split_depth)) = sc.loops.last().map(|l| (l.cleanup_depth, l.split_depth)) else { return };
        self.run_cleanups_to(arena, depth, sum, sc, st);
        sc.splits.leave_loop(&mut st.split_facts, split_depth);
        if let Some(l) = sc.loops.last_mut() {
            if is_break {
                if l.has_brk { l.brk.union_from(st); } else { l.brk = st.clone(); l.has_brk = true; }
            } else if l.has_cont { l.cont.union_from(st); } else { l.cont = st.clone(); l.has_cont = true; }
        }
    }
    fn capture_root_name<'a>(&self, arena: &'a Arena, mut id: ExprId) -> Option<&'a str> {
        loop {
            if matches!(self.expr_res.get(&id), Some(ExprRes::Capture(..))) {
                return Some(match arena.get_expr(id).0 { Expr::Ident(n) => n.as_str(), _ => "?" });
            }
            match arena.get_expr(id).0 {
                Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base)
                | Expr::AddrOf(base) | Expr::Cast { inner: base, .. } => id = *base,
                _ => return None,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn affect_pointers(&mut self, arena: &Arena, target: ExprId, key: u32, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, close: Option<(ExprId, &str)>) {
        let mut id = target;
        loop {
            if let Some((cid, kind)) = close && matches!(self.expr_res.get(&id), Some(ExprRes::WithField(..)))
                && !self.is_ty(id, |t| matches!(t, Ty::Ptr { .. } | Ty::Iface(_))) {
                self.close_with_aliases(arena, target, id, (cid, kind, span), sc, st);
                return;
            }
            if self.is_ty(id, |t| matches!(t, Ty::Ptr { .. } | Ty::Iface(_))) {
                let roots = self.pointer_values(arena, id, sum, sc, st, close.is_none());
                if let Some((cid, kind)) = close {
                    let root = self.extract_var_path(arena, id, sc);
                    let mut suffix = String::new();
                    if id != target {
                        let Some((_, path)) = self.extract_var_path(arena, target, sc) else { return };
                        let Some((_, prefix)) = &root else { return };
                        let Some(rest) = path.strip_prefix(prefix) else { return };
                        suffix.push_str(rest);
                    }
                    let skip = self.pointer_borrower(arena, id, sc);
                    let mut seen = FxSet::default();
                    for (v, _, origin) in roots {
                        if root.as_ref().is_some_and(|p| p.0 == v) { continue; }
                        let elem_ct = origin.is_some() && self.elem_container_owner(v, sc);
                        if (origin.is_none() || elem_ct) && self.reject_container_elem_close(cid, self.expr_ty[id.0 as usize], v, span, sum, sc, kind, elem_ct, elem_ct) { return; }
                        let mut path = origin.map_or_else(String::new, |p| p.path.clone());
                        path.push_str(&suffix);
                        seen.insert((v, path));
                    }
                    if seen.is_empty() && self.reject_borrowed_elem_close(cid, self.expr_ty[id.0 as usize], &root, st, span, sum, sc, kind) { return; }
                    if seen.len() > 1 && self.check_close_roots(sc, st, cid, span, seen.iter().map(|r| r.0)) { return; }
                    if seen.is_empty() && !sc.in_trust && self.indirect_slot(arena, id) {
                        self.emit_e123(sc, cid, span, "cannot determine the owner of this cleanup target".into());
                    }
                    for (v, path) in seen { self.close_vid(cid, v, &path, span, sc, st, kind, key, skip); }
                    return;
                }
                for (v, _, _) in roots {
                    self.invalidate_owner(sc, st, v, self.pointer_root(arena, id, sc), key, span);
                }
            }
            if let Expr::Deref(inner) = arena.get_expr(id).0 { id = *inner; continue; }
            let Expr::Field { base, .. } = arena.get_expr(id).0 else { break };
            id = *base;
            if close.is_none() && !matches!(arena.get_expr(id).0, Expr::Field { .. }) && !self.pointer_alias(id, sc, st) { break; }
        }
    }

    pub(super) fn indirect_slot(&self, arena: &Arena, id: ExprId) -> bool {
        self.is_ty(id, |t| matches!(t, Ty::Iface(_))
            || (matches!(t, Ty::Ptr { .. }) && matches!(arena.get_expr(id).0, Expr::Index { .. })))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn close_target(&mut self, arena: &Arena, call_id: ExprId, target: ExprId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, kind: &str) {
        if let Some(cn) = self.capture_root_name(arena, target) {
            self.emit_e123(sc, call_id, span, format!("cannot close captured variable '{cn}' inside closure"));
            return;
        }
        if self.check_opt_try_place(arena, target, sum, sc, true) { return; }
        if self.reject_indexed_close(arena, call_id, target, span, sum, sc, st, kind) { return; }
        let key = call_id.0 | (1 << 30);
        if let Some((vid, path)) = self.extract_var_path(arena, target, sc) {
            let nm = sc.name_of(vid).to_string();
            let tt = self.expr_ty[target.0 as usize];
            let whole = matches!(self.expr_res.get(&target), Some(ExprRes::Local(_)));
            // A field reached through an invalidated pointer has stale storage even
            // when its own type contains no references.
            if !whole && let Some(&Invalidation { reported, mutation, .. }) = st.invalidated.get(&vid)
                && self.local_root_vid(arena, target, sc).is_none() {
                let msg = Self::invalidation_msg(sc.name_of(reported), Some(format_args!("cleanup of '{nm}{path}'")));
                self.emit_e130(sc, call_id.0, span, msg, mutation, Some((arena, vid)));
                return;
            }
            // Closing a stored alias consumes the pointee, never its table or wrapper.
            if !whole && kind == "close" && self.indirect_slot(arena, target) {
                self.check_cleanup_borrow(arena, sc, st, vid, tt, call_id, span, sum, false);
                self.affect_pointers(arena, target, key, span, sum, sc, st, Some((call_id, kind)));
                return;
            }
            let is_ptr = path.is_empty() && tt != NO_TY && !sum.is_owning_ty(&self.types, tt) && (matches!(self.types.get(tt), Ty::Ptr { .. }) || super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), tt, &mut Vec::new()));
            let owner = if is_ptr && whole && kind == "close" { self.close_pointee(sc, st, vid, tt) } else { None };
            if is_ptr && owner.is_none() && let Some(bs) = st.borrows.get(&vid) && bs.len() > 1
                && self.check_close_roots(sc, st, call_id, span, bs.iter().copied()) { return; }
            self.check_cleanup_borrow(arena, sc, st, vid, tt, call_id, span, sum, whole);
            if is_ptr {
                if st.moved.contains(&vid) { self.emit_e123(sc, call_id, span, format!("use of moved owning value '{nm}'")); }
                else if st.closed.contains(&vid) { self.emit_e123(sc, call_id, span, format!("double-{kind} of already-closed variable '{nm}'")); }
                if let Some((o, ty)) = owner {
                    self.check_cleanup_borrow(arena, sc, st, o, ty, call_id, span, sum, true);
                    self.close_vid(call_id, o, "", span, sc, st, kind, key, Some(vid));
                    record_invalidation(&mut st.invalidated, vid, o, Some(span), None);
                    return;
                }
                if let Some(bs) = st.borrows.get(&vid).cloned() && !bs.is_empty() {
                    for o in bs {
                        let paths = self.close_paths(st, vid, o);
                        if self.reject_container_ptr_close(call_id, tt, o, &paths, span, sum, sc, kind) { return; }
                        if paths.len() > 1 && self.check_close_roots(sc, st, call_id, span, paths.iter().map(|_| o)) { return; }
                        for p in paths { self.close_vid(call_id, o, &p, span, sc, st, kind, key, Some(vid)); }
                        if o != vid { record_invalidation(&mut st.invalidated, vid, o, Some(span), None); }
                    }
                    return;
                }
            }
            if !path.is_empty() {
                self.affect_pointers(arena, target, key, span, sum, sc, st, Some((call_id, kind)));
                if !st.intra.is_empty() { self.intra_invalidate_target(arena, target, true, sum, sc, st, span); }
                if !st.arena_borrows.is_empty() && self.mutates_storage(arena, target) {
                    self.invalidate_target_arena(arena, sum, sc, st, target, span);
                }
            }
            self.close_vid(call_id, vid, &path, span, sc, st, kind, key, None);
        } else {
            if let Some(gid) = self.global_root(arena, target) {
                return self.invalidate_globals(sc, st, super::safety::globals::global_bit(gid), None, key, span);
            }
            match arena.get_expr(target).0 {
                Expr::AddrOf(inner) | Expr::Deref(inner) | Expr::Try(inner) | Expr::Cast { inner, .. } => self.close_target(arena, call_id, *inner, span, sum, sc, st, kind),
                Expr::Field { .. } | Expr::Index { .. } => self.affect_pointers(arena, target, key, span, sum, sc, st, Some((call_id, kind))),
                Expr::StructLit { fields, .. } => for f in fields {
                    if self.expr_ty[f.value.0 as usize] != NO_TY && contains_mut_ptr(&self.types, self.expr_ty[f.value.0 as usize], &mut Vec::new()) {
                        self.close_target(arena, call_id, f.value, span, sum, sc, st, kind);
                    }
                },
                Expr::ArrayLit(es) => for &e in es {
                    if self.expr_ty[e.0 as usize] != NO_TY && contains_mut_ptr(&self.types, self.expr_ty[e.0 as usize], &mut Vec::new()) {
                        self.close_target(arena, call_id, e, span, sum, sc, st, kind);
                    }
                },
                Expr::Call { .. } | Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Trust { .. } | Expr::Catch { .. } => {
                    let owners = self.expr_owners(arena, target, sum, sc, st).0;
                    if owners.len() > 1 { self.check_close_roots(sc, st, call_id, span, owners.iter().copied()); }
                    for o in owners { self.close_vid(call_id, o, "", span, sc, st, kind, key, None); }
                }
                _ => {}
            }
        }
    }
}
