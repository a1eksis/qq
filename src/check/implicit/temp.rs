//! Register temporary owners and their cleanup storage at the same site.
use super::*;

impl Checker<'_> {
    // Until dispatch, a later operand can return through the receiver's
    // cleanup. Its close may invalidate a global read by an outer defer.
    pub(in crate::check) fn pending_receiver(&self, sc: &mut SCtx, owner: ExprId, sum: &SafetySummaries) -> Option<(ExprId, usize)> {
        let &(method, Temp::Pending) = self.drops.implicit.temps.get(&owner)? else { return None };
        if self.close_globals_mask(sum, method) == 0 { return None; }
        let scope = sc.cleanups.last_mut()?;
        let depth = scope.len();
        scope.push(Cleanup::Pending(owner, sc.in_trust));
        Some((owner, depth))
    }

    pub(in crate::check) fn check_temp_cleanup(&mut self, arena: &Arena, sc: &mut SCtx, st: &State, sum: &SafetySummaries, id: ExprId) {
        if self.closes_borrow(sum, self.expr_ty[id.0 as usize]) {
            let owners = self.expr_owners(arena, id, sum, sc, st).0;
            self.check_live_borrow(sc, st, id, arena.get_expr(id).1, owners.into_iter());
        }
    }

    pub(in crate::check) fn invalidate_temp(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if let Some(&(method, _)) = self.drops.implicit.temps.get(&id) {
            self.invalidate_globals(sc, st, self.close_globals_mask(sum, method), None, id.0 | (1 << 30), arena.get_expr(id).1);
        }
    }

    pub(in crate::check) fn drop_temp(&mut self, arena: &Arena, sc: &SCtx, id: ExprId, trusted: bool, when: Temp) -> bool {
        if self.drops.implicit.temps.contains_key(&id) { return false; }
        let Some((_, method)) = self.temp_owner(arena, sc, self.expr_ty[id.0 as usize], arena.get_expr(id).1, trusted) else { return false };
        self.drops.implicit.temps.insert(id, (method, when));
        true
    }

    pub(in crate::check) fn drop_scoped_temp(&mut self, arena: &Arena, sc: &SCtx, owner: ExprId, when: Temp, left: Option<ExprId>) {
        if !self.drop_temp(arena, sc, owner, sc.in_trust, when) { return; }
        let slots = self.drops.implicit.frame_slots.entry(sc.auto.caller.unwrap()).or_default();
        slots.push(self.expr_ty[owner.0 as usize]);
        if let Some(id) = left { slots.push(self.expr_ty[id.0 as usize]); }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::check) fn drop_ignored(&mut self, arena: &Arena, sc: &mut SCtx, st: &mut State, sum: &SafetySummaries,
                              site: Binding, ty: TyId, span: Span) {
        let idx = if let Some(&i) = self.drops.implicit.by_site.get(&site) { i } else {
            let Some((i, _)) = self.temp_owner(arena, sc, ty, span, sc.in_trust) else { return };
            self.drops.implicit.by_site.insert(site, i);
            i
        };
        self.invalidate_drop(sc, st, sum, idx, idx as u32 | (1 << 28), span);
    }

    pub(super) fn invalidate_drop(&mut self, sc: &mut SCtx, st: &mut State, sum: &SafetySummaries, idx: usize, key: u32, span: Span) {
        if let Some(method) = self.drops.implicit.owners[idx].method {
            self.invalidate_globals(sc, st, self.close_globals_mask(sum, method), None, key, span);
        }
    }

    fn temp_owner(&mut self, arena: &Arena, sc: &SCtx, ty: TyId, span: Span, trusted: bool) -> Option<(usize, FnId)> {
        let caller = sc.auto.caller?;
        let method = self.lookup_close_fn(arena, ty, span, true)?;
        let owners = &mut self.drops.implicit.owners;
        let index = owners.len();
        owners.push(Owner { method: Some(method), exits: LIVE, trusted, ..Owner::new(caller, span, ty) });
        Some((index, method))
    }
}
