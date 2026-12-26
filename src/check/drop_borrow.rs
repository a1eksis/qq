//! Check borrowed views and cleanup targets before a close can invalidate them.
use super::{collect::Checker, implicit::LIVE, safety_state::{Invalidation, SCtx, State, VarId}, safety_sum::SafetySummaries, *};

pub(super) fn borrowed_cleanup_msg(name: &str) -> String {
    format!("cleanup may also close borrowed owner '{name}' (close only owned fields or take ownership)")
}

impl Checker<'_> {
    // An omitted default argument still makes this an ordinary receiver call.
    pub(super) fn is_receiver_cleanup(&self, callee: &Expr, args: &[CallArg], res: Option<&ExprRes>) -> bool {
        if !args.is_empty() || !matches!(callee, Expr::Field { name, .. } if name == "close") { return false; }
        match res {
            Some(ExprRes::MethodCall { func, .. }) => self.fns[func.0 as usize].params.is_empty(),
            Some(ExprRes::IfaceCall { iface, method, .. }) => self.types.ifaces[iface.0 as usize].methods[*method].params.is_empty(),
            _ => false,
        }
    }

    // Dropping inline buffers and resetting borrowed fields never reads a stale view.
    fn shallow_close(&self, arena: &Arena, sid: StructId, sum: &SafetySummaries) -> bool {
        let Some(fid) = self.method_map[sid.0 as usize].get("close") else { return false };
        let (_, _, reqs, ens, body) = &self.fn_bodies[fid.0 as usize];
        if !reqs.is_empty() || !ens.is_empty() || body.is_empty() { return false; }
        let field = |id| matches!(self.expr_res.get(&id), Some(ExprRes::SelfField(s, _)) if *s == sid);
        body.iter().all(|&s| match arena.get_stmt(s).0 {
            Stmt::Assign { target, op: AssignOp::Set, value } => field(*target) && matches!(arena.get_expr(*value).0, Expr::Str(_)),
            Stmt::Expr(e) => {
                let Some(ExprRes::MethodCall { recv, func }) = self.expr_res.get(e) else { return false };
                field(*recv) && self.fns[func.0 as usize].name == "close"
                    && matches!(arena.get_expr(*e).0, Expr::Call { args, .. } if args.is_empty())
                    && self.vec_buf_elem(self.expr_ty[recv.0 as usize]).is_some_and(|(_, ptr, et)| !ptr && !sum.is_owning_ty(&self.types, et))
            }
            _ => false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_cleanup_borrow(&mut self, arena: &Arena, sc: &mut SCtx, st: &mut State, vid: VarId, ty: TyId, id: ExprId, span: Span, sum: &SafetySummaries, whole: bool) {
        if whole && self.closes_borrow(sum, ty) && let Some(owners) = st.borrows.get(&vid) {
            self.check_live_borrow(sc, st, id, span, owners.iter().copied().filter(|o| *o != vid));
        }
        if whole { self.drop_retained(st, vid, ty, sum, ((id.0 as usize) < arena.exprs.len()).then_some(span)); }
        if let Some(&Invalidation { own: owner, reported, mutation }) = st.invalidated.get(&vid) {
            if whole && self.drops_no_views(ty) { return; }
            if super::safety_util::is_send_ty(&self.types, self.mod_meta(), ty, &mut Vec::new()) { return; }
            // Freeing a Vec of views does not dereference the views.
            if let Some((_, false, et)) = self.vec_buf_elem(ty) && !sum.is_owning_ty(&self.types, et) { return; }
            if let Ty::Struct(sid) = *self.types.get(ty) {
                if self.shallow_close(arena, sid, sum) { return; }
                // Concurrent readers and permits can mutate counters while the owner is live.
                let si = &self.types.structs[sid.0 as usize];
                if matches!(si.name.as_str(), "RwReadGuard" | "SemGuard") && super::safety_util::is_sync_mod(self.mod_meta(), si.module)
                    && !st.closed.contains(&owner) && !st.moved.contains(&owner) { return; }
            }
            let closed = matches!(self.types.get(ty), Ty::Ptr { .. }) && (st.closed.contains(&owner) || st.moved.contains(&owner));
            let msg = Self::invalidation_msg(sc.name_of(if closed { owner } else { reported }), Some(format_args!("cleanup of '{}'", sc.name_of(vid))));
            if closed {
                self.emit_e123(sc, id, span, msg);
            } else {
                self.emit_e130(sc, id.0, span, msg, mutation, Some((arena, vid)));
            }
        }
    }

    // A borrowed field can have an independent lexical cleanup in this scope.
    pub(super) fn check_live_borrow(&mut self, sc: &mut SCtx, st: &State, id: ExprId, span: Span, mut owners: impl Iterator<Item = VarId>) {
        if let Some(v) = owners.find(|v| st.live.get(v).is_some_and(|flags| flags & LIVE != 0)) {
            self.emit_e123(sc, id, span, borrowed_cleanup_msg(sc.name_of(v)));
        }
    }

    // A may-alias set does not identify which owner actually lost its cleanup.
    pub(super) fn check_close_roots(&mut self, sc: &mut SCtx, st: &State, id: ExprId, span: Span, mut roots: impl Iterator<Item = VarId>) -> bool {
        if !roots.any(|v| st.live.contains_key(&v)) { return false; }
        self.emit_e123(sc, id, span, "ambiguous cleanup target, close each owner in its own branch".into());
        true
    }
}
