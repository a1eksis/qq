use super::*;
use super::super::{implicit::LIVE, safety::cursor, safety_field::param_vec};

impl State {
    pub(in super::super) fn attach_moved_views(&mut self, dst: VarId, links: Vec<(VarId, usize)>) {
        for (view, field) in links {
            let Some(roots) = self.borrows.get_mut(&view) else { continue };
            if roots.insert(dst) {
                self.fields.insert((view, dst), field);
            } else if self.fields.get(&(view, dst)) != Some(&field) {
                self.fields.remove(&(view, dst));
            }
        }
    }
}

impl Checker<'_> {
    // A fresh binding can take the allocation's views immediately.
    pub(in super::super) fn move_views(
        &self, sc: &mut SCtx, st: &mut State, value: ExprId, ty: TyId, key: (u32, u32), name: &str,
    ) {
        let links = self.take_moved_views(sc, st, value, ty, None);
        if !links.is_empty() { st.attach_moved_views(sc.intern_vid(key, name), links); }
    }

    fn can_rehome_views(&self, sc: &SCtx, st: &State, src: VarId, dst: VarId, ty: TyId) -> bool {
        let local_owner = |v: VarId| {
            !sc.params.contains_key(&v)
                && !st.borrows.contains_key(&v)
                && !st.arena_borrows.contains_key(&v)
                && !st.glob_alias.contains_key(&v)
        };
        // Replacement handles vacant and conditionally live destinations too.
        src != dst && st.live.get(&src) == Some(&LIVE) && st.live.contains_key(&dst)
            && local_owner(src) && local_owner(dst) && self.isolated_storage(ty, &mut 32)
    }

    // On replacement, detach only single-root views until the old destination
    // has been invalidated. All other borrows still observe both invalidations.
    pub(in super::super) fn take_moved_views(
        &self, sc: &SCtx, st: &mut State, value: ExprId, ty: TyId, replacing: Option<VarId>,
    ) -> Vec<(VarId, usize)> {
        let mut links = Vec::new();
        if st.fields.is_empty() || self.expr_ty[value.0 as usize] != ty { return links; }
        let Some(ExprRes::Local(n)) = self.expr_res.get(&value) else { return links };
        let Some(src) = sc.lookup(n) else { return links };
        if let Some(dst) = replacing && !self.can_rehome_views(sc, st, src, dst, ty) {
            return links;
        }
        st.fields.retain(|&(view, owner), field| {
            if owner != src || *field == cursor::VIEW || param_vec(*field) || view as usize >= sc.vid_name.len() {
                return true;
            }
            let Some(roots) = st.borrows.get_mut(&view) else { return false };
            if replacing.is_some() {
                if roots.len() != 1 || !roots.contains(&src) { return true; }
                if st.invalidated.contains_key(&view) || st.arena_borrows.contains_key(&view)
                    || st.glob_alias.contains_key(&view) { return true; }
            }
            roots.remove(&src);
            links.push((view, *field));
            false
        });
        links
    }

    // Inline arrays copy their elements. A slice also borrows the storage itself.
    pub(in super::super) fn stored_escape(&self, arena: &Arena, id: ExprId, dst: TyId, escapes: bool) -> bool {
        if dst == NO_TY || (!escapes && !matches!(arena.get_expr(id).0, Expr::ArrayLit(_))) { return escapes; }
        let inner = self.types.unwrap_opts(dst);
        if self.types.is_slice_like(inner) { return true; }
        escapes && !(inner == self.expr_ty[id.0 as usize] && matches!(self.types.get(inner), Ty::Array { .. }) && !self.is_escape_expr_ty(id))
    }

    fn descriptor(&self, id: ExprId) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        self.is_ty(id, |t| matches!(t, Ty::Str | Ty::Bytes | Ty::Slice { .. } | Ty::Ptr { .. }))
            || self.copied_row(ty) && !self.explicit_close(ty)
    }

    pub(in super::super) fn descriptor_local(&self, id: ExprId, sc: &SCtx) -> Option<VarId> {
        let ExprRes::Local(name) = self.expr_res.get(&id)? else { return None };
        if !self.descriptor(id) { return None; }
        sc.lookup(name)
    }

    // A load through a fresh &local copies its value, not the address of the slot.
    // Pointee proofs expire on rebind or address-taking, including on conditional paths.
    pub(in super::super) fn view_source(&self, arena: &Arena, id: ExprId, sc: &SCtx) -> Option<VarId> {
        if let Some(ExprRes::Local(name)) = self.expr_res.get(&id) { return sc.lookup(name); }
        if let Expr::AddrOf(place) = arena.get_expr(id).0 && self.is_ty(*place, |t| matches!(t, Ty::Str)) {
            return self.descriptor_local(*place, sc);
        }
        let Expr::Deref(ptr) = arena.get_expr(id).0 else { return None };
        if let Expr::AddrOf(place) = arena.get_expr(*ptr).0 { return self.descriptor_local(*place, sc); }
        if sc.in_trust || !sc.loops.is_empty() || sc.defer_base != 0 || !self.descriptor(id) { return None; }
        let ExprRes::Local(name) = self.expr_res.get(ptr)? else { return None };
        sc.auto.pointees.get(&sc.lookup(name)?).copied()
    }

    pub(in super::super) fn deref_escapes(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State) -> bool {
        // A proven slot load has the same escape bit as reading the local directly.
        // Borrow and arena dependencies are collected independently.
        self.is_escape_expr_ty(id) && self.view_source(arena, id, sc).is_none_or(|v| st.alias.contains(&v))
    }

    // As in index_owners, a flat row copy retains the table's lifetime, not its slot.
    // Require a single proven origin. Other payloads keep all mutable dependencies.
    fn copied_param_row(&self, id: ExprId, ptr: ExprId, sc: &SCtx, st: &State) -> Option<VarId> {
        if st.param_roots == 0 || !self.copied_row(self.expr_ty[id.0 as usize]) { return None; }
        let ExprRes::Local(n) = self.expr_res.get(&ptr)? else { return None };
        let v = sc.lookup(n)?;
        let roots = st.borrows.get(&v)?;
        let root = *roots.iter().next()?;
        if roots.len() != 1 || !param_vec(*st.fields.get(&(v, root))?) { return None; }
        (!st.alias.contains(&root) && !st.param_alias.contains(&root)
            && !st.borrows.contains_key(&root) && !st.arena_borrows.contains_key(&root)
            && !st.glob_alias.contains_key(&root)).then_some(root)
    }

    pub(super) fn deref_owners(&self, arena: &Arena, (id, ptr): (ExprId, ExprId), sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut OwnerPair) {
        // Loading an element directly is the same projection as indexing by value.
        if let Expr::AddrOf(place) = arena.get_expr(ptr).0 && matches!(arena.get_expr(*place).0, Expr::Index { .. })
            && self.copied_row(self.expr_ty[id.0 as usize]) {
            return self.collect_owners(arena, *place, sum, sc, st, out);
        }
        if let Some(root) = self.copied_param_row(id, ptr, sc, st) {
            out.1.insert(root);
        } else {
            self.collect_place_owners(arena, id, sum, sc, st, &mut out.0);
        }
        self.collect_place_arena(arena, ptr, sum, sc, st, &mut out.1);
    }
}
