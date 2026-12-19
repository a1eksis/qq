//! Projection information for a borrow directly into a local's inline Buf or numeric Vec.
use super::fx::NO_TY;
use super::collect::Checker;
use super::safety_state::{OwnerPair, SCtx, State, VarId};
use super::*;

// Distinct from direct fields and standalone buffers. This projection may
// survive a scalar sibling write but never moves with a copied pointer.
pub(super) const PARAM_VEC: usize = usize::MAX - 1;

impl State {
    // Stop proving disjointness on an indirect write. If the proof was already
    // used, even a derived view that lost its projection must be invalidated.
    pub(super) fn invalidate_param_views(&mut self, owner: Option<VarId>) {
        if self.param_views == 0 && self.fields.is_empty() { return; }
        let mut active = self.param_views;
        self.fields.retain(|&(_, root), field| {
            if *field != PARAM_VEC { return true; }
            if root < 64 && owner.is_some_and(|v| self.param_alias.contains(&v)) { active |= 1 << root; }
            false
        });
        if active == 0 { return; }
        for (&src, roots) in &self.borrows {
            if Some(src) == owner { continue; }
            if let Some(&root) = roots.iter().find(|&&r| r < 64 && active & (1 << r) != 0) {
                self.invalidated.insert(src, owner.unwrap_or(root));
            }
        }
    }

    pub(super) fn add_owners(&mut self, vid: VarId, owners: &OwnerPair) {
        if !owners.0.is_empty() || !owners.1.is_empty() { self.independent.remove(&vid); }
        if !self.fields.is_empty() { for &o in &owners.0 { self.fields.remove(&(vid, o)); } }
        if !owners.0.is_empty() { self.borrows.entry(vid).or_default().extend(owners.0.iter().copied()); }
        if !owners.1.is_empty() { self.arena_borrows.entry(vid).or_default().extend(owners.1.iter().copied()); }
    }

    /// A join can retain a field only if all incoming borrows from that root agree.
    pub(super) fn merge_fields(&mut self, other: &Self) {
        self.param_views |= other.param_views;
        self.independent.retain(|v, mask| {
            *mask &= other.independent.get(v).copied().unwrap_or(0);
            *mask != 0
        });
        if self.fields.is_empty() && other.fields.is_empty() { return; }
        self.fields.retain(|&(v, root), field| {
            !other.borrows.get(&v).is_some_and(|s| s.contains(&root))
                || other.fields.get(&(v, root)) == Some(field)
        });
        for (&(v, root), &field) in &other.fields {
            if !self.borrows.get(&v).is_some_and(|s| s.contains(&root)) {
                self.fields.insert((v, root), field);
            }
        }
    }
}

impl Checker<'_> {
    fn parameter_root(&self, id: ExprId, sc: &SCtx, st: &State) -> Option<VarId> {
        let Some(ExprRes::Local(n)) = self.expr_res.get(&id) else { return None };
        let root = sc.lookup(n)?;
        (root < 64 && sc.params.contains_key(&root) && !st.param_alias.contains(&root) && !st.alias.contains(&root)
            && !st.borrows.contains_key(&root) && !st.arena_borrows.contains_key(&root)
            && !st.glob_alias.contains_key(&root) && self.is_ty(id, |t| matches!(t, Ty::Ptr { .. }))).then_some(root)
    }

    fn parameter_view(&self, arena: &Arena, value: ExprId, root: VarId, sc: &SCtx, st: &State) -> Option<usize> {
        let Expr::Index { base, .. } = arena.get_expr(value).0 else { return None };
        let ty = self.expr_ty[base.0 as usize];
        if ty == NO_TY { return None; }
        let (_, false, elem) = self.vec_buf_elem(ty)? else { return None };
        let Ty::Struct(sid) = *self.types.get(elem) else { return None };
        if !self.types.structs[sid.0 as usize].fields.iter().all(|f|
            f.ty != NO_TY && matches!(self.types.get(f.ty), Ty::Int { .. } | Ty::Bool | Ty::Float { .. } | Ty::Str)
        ) { return None; }
        let mut cur = *base;
        while let Expr::Field { base, .. } = arena.get_expr(cur).0 {
            if !matches!(self.expr_res.get(&cur), Some(ExprRes::FieldAccess(..))) { return None; }
            cur = *base;
        }
        (self.parameter_root(cur, sc, st)? == root).then_some(PARAM_VEC)
    }

    /// Scalar fields and inline numeric buffers have no mutable interior alias.
    pub(super) fn inline_field(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State) -> Option<(VarId, usize)> {
        let Expr::Field { base, .. } = arena.get_expr(id).0 else { return None };
        let Some(&ExprRes::FieldAccess(_, field)) = self.expr_res.get(&id) else { return None };
        let Some(ExprRes::Local(name)) = self.expr_res.get(base) else { return None };
        let root = sc.lookup(name)?;
        if st.borrows.contains_key(&root) || st.arena_borrows.contains_key(&root) || st.glob_alias.contains_key(&root) {
            return None;
        }
        let scalar = self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. }))
            && self.is_ty(id, |t| matches!(t, Ty::Int { .. } | Ty::Bool | Ty::Float { .. }));
        (scalar || (self.is_ty(*base, |t| matches!(t, Ty::Struct(_))) && self.scalar_storage(id))).then_some((root, field))
    }

    fn scalar_storage(&self, id: ExprId) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        ty != NO_TY && self.vec_buf_elem(ty).is_some_and(|(_, ptr, elem)| {
            !ptr && matches!(self.types.get(elem), Ty::Int { .. } | Ty::Bool | Ty::Float { .. })
        })
    }

    /// A plain move to a fresh binding preserves a Buf/Vec allocation. Re-root
    /// its direct views before consume_place invalidates all remaining borrows.
    pub(super) fn move_views(&self, sc: &mut SCtx, st: &mut State, value: ExprId, ty: TyId, key: (u32, u32), name: &str) {
        if st.fields.is_empty() || self.expr_ty[value.0 as usize] != ty { return; }
        let Some(ExprRes::Local(n)) = self.expr_res.get(&value) else { return };
        let Some(src) = sc.lookup(n) else { return };
        let mut transfers = Vec::new();
        st.fields.retain(|&(v, owner), field| {
            if owner != src || *field == PARAM_VEC || v as usize >= sc.vid_name.len() { return true; }
            transfers.push((v, *field));
            false
        });
        if transfers.is_empty() { return; }
        let dst = sc.intern_vid(key, name);
        for (v, f) in transfers {
            let Some(roots) = st.borrows.get_mut(&v) else { continue };
            roots.remove(&src);
            if roots.insert(dst) { st.fields.insert((v, dst), f); }
            else if st.fields.get(&(v, dst)) != Some(&f) { st.fields.remove(&(v, dst)); }
        }
    }

    // Only by-value standard storage with no links to existing borrows.
    fn independent_storage(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY { return false; }
        let Some((sid, false, elem)) = self.vec_buf_elem(ty) else { return false };
        if !matches!(self.types.get(elem), Ty::Int { .. } | Ty::Bool | Ty::Float { .. } | Ty::Str) { return false; }
        if let Some(ExprRes::Local(name)) = self.expr_res.get(&id) {
            let Some(v) = sc.lookup(name) else { return false };
            return st.moved.contains(&v) && !sc.params.contains_key(&v) && !st.alias.contains(&v)
                && !st.param_alias.contains(&v) && !st.borrows.contains_key(&v) && !st.arena_borrows.contains_key(&v)
                && !st.glob_alias.contains_key(&v) && !st.borrows.values().any(|refs| refs.contains(&v));
        }
        let Expr::Call { callee, .. } = arena.get_expr(id).0 else { return false };
        let Some(ExprRes::Fn(fid)) = self.expr_res.get(callee) else { return false };
        let f = &self.fns[fid.0 as usize];
        f.module == self.types.structs[sid.0 as usize].module &&
            matches!(f.name.split('$').next(), Some("new" | "with_cap" | "buf_new" | "buf_with_cap"))
    }

    /// The direct field path still participates in alias checking. Only inherited
    /// owners from unrelated fields are excluded, never a pointer projection.
    pub(super) fn independent_receiver(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State) -> bool {
        if st.independent.is_empty() { return false; }
        let Expr::Field { base, .. } = arena.get_expr(id).0 else { return false };
        let Some(&ExprRes::FieldAccess(_, slot)) = self.expr_res.get(&id) else { return false };
        let Some(ExprRes::Local(name)) = self.expr_res.get(base) else { return false };
        slot < 64 && self.is_ty(*base, |t| matches!(t, Ty::Struct(_))) &&
            sc.lookup(name).and_then(|v| st.independent.get(&v)).is_some_and(|mask| mask & (1 << slot) != 0)
    }

    pub(super) fn bind_field(&self, arena: &Arena, vid: VarId, value: ExprId, sc: &SCtx, st: &mut State) {
        let Some(roots) = st.borrows.get(&vid) else { return };
        if st.arena_borrows.contains_key(&vid) { return; }
        if let Expr::StructLit { fields, .. } = arena.get_expr(value).0
            && self.expr_ty[value.0 as usize] != NO_TY
            && let Ty::Struct(sid) = *self.types.get(self.expr_ty[value.0 as usize])
        {
            let si = &self.types.structs[sid.0 as usize];
            let mut mask = 0;
            for (i, f) in fields.iter().enumerate() {
                let slot = match &f.name { Some(n) => si.field_index(n), None => Some(i) };
                if let Some(k) = slot && k < 64
                    && si.fields.get(k).is_some_and(|fd| fd.ty == self.expr_ty[f.value.0 as usize])
                    && self.independent_storage(arena, f.value, sc, st)
                {
                    mask |= 1 << k;
                }
            }
            if mask != 0 { st.independent.insert(vid, mask); }
        }
        for &root in roots {
            if let Some(f) = self.view_slot(arena, value, root, sc, st) {
                st.fields.insert((vid, root), f);
            }
        }
    }

    pub(super) fn view_slot(&self, arena: &Arena, value: ExprId, root: VarId, sc: &SCtx, st: &State) -> Option<usize> {
        if let Some(ExprRes::Local(name)) = self.expr_res.get(&value) {
            return st.fields.get(&(sc.lookup(name)?, root)).copied();
        }
        let base = match arena.get_expr(value).0 {
            Expr::AddrOf(i) => return self.parameter_view(arena, *i, root, sc, st),
            Expr::Slice { base, .. } => *base,
            Expr::Call { args, .. } if args.is_empty() => {
                let Some(ExprRes::MethodCall { recv, func }) = self.expr_res.get(&value) else { return None };
                if !matches!(self.fns[func.0 as usize].name.as_str(), "as_str" | "as_slice") { return None; }
                *recv
            }
            _ => return None,
        };
        // usize::MAX denotes the complete allocation of a standalone Buf or Vec.
        let pair = match self.expr_res.get(&base) {
            Some(ExprRes::Local(n)) if self.scalar_storage(base) => sc.lookup(n).map(|v| (v, usize::MAX)),
            _ => self.inline_field(arena, base, sc, st),
        };
        pair.and_then(|(src, field)| (src == root).then_some(field))
    }
}
