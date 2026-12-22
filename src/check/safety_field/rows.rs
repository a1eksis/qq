//! Field identity for borrows into record vectors on parameters.
use super::*;

impl Checker<'_> {
    pub(in super::super) fn cursor_row(&self, elem: TyId) -> bool {
        self.flat_fields(elem, true, true).is_some()
    }

    pub(super) fn flat_record(&self, elem: TyId, strings: bool) -> bool {
        self.flat_fields(elem, strings, !strings).is_some()
    }

    // Count the strings while ruling out fields with inline or mutable storage.
    pub(in super::super) fn flat_fields(&self, elem: TyId, strings: bool, plain_enums: bool) -> Option<usize> {
        if elem == NO_TY { return None; }
        let Ty::Struct(sid) = *self.types.get(elem) else { return None };
        let mut count = 0;
        for f in &self.types.structs[sid.0 as usize].fields {
            if f.ty == NO_TY { return None; }
            match self.types.get(f.ty) {
                Ty::Int { .. } | Ty::Bool | Ty::Float { .. } => {}
                Ty::Str if strings => count += 1,
                Ty::Enum(e) if plain_enums && !self.types.enums[e.0 as usize].is_tagged => {}
                _ => return None,
            }
        }
        Some(count)
    }

    pub(in super::super) fn parameter_root(&self, id: ExprId, sc: &SCtx, st: &State) -> Option<VarId> {
        let Some(ExprRes::Local(n)) = self.expr_res.get(&id) else { return None };
        if !self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) { return None; }
        Self::direct_param(sc, st, sc.lookup(n)?)
    }

    pub(in super::super) fn direct_param(sc: &SCtx, st: &State, root: VarId) -> Option<VarId> {
        (root < 64 && sc.params.contains_key(&root) && !st.param_alias.contains(&root) && !st.alias.contains(&root)
            && !st.borrows.contains_key(&root) && !st.arena_borrows.contains_key(&root)
            && !st.glob_alias.contains_key(&root)).then_some(root)
    }

    pub(super) fn parameter_row(&self, arena: &Arena, base: ExprId, sc: &SCtx, st: &State) -> Option<(VarId, usize)> {
        let ty = self.expr_ty[base.0 as usize];
        if ty == NO_TY { return None; }
        let (_, false, elem) = self.vec_buf_elem(ty)? else { return None };
        if !self.flat_record(elem, true) { return None; }
        if let Some(&ExprRes::SelfField(_, f)) = self.expr_res.get(&base) {
            return Some((Self::direct_param(sc, st, sc.self_vid?)?, PARAM_VEC | (f + 1)));
        }
        let (mut cur, mut slot) = (base, 0);
        while let Expr::Field { base: parent, .. } = arena.get_expr(cur).0 {
            let Some(&ExprRes::FieldAccess(_, f)) = self.expr_res.get(&cur) else { return None };
            slot = if cur == base { f + 1 } else { 0 };
            cur = *parent;
        }
        Some((self.parameter_root(cur, sc, st)?, PARAM_VEC | slot))
    }

    // A numeric store through a row pointer cannot retarget that pointer.
    pub(in super::super) fn keeps_row(&self, st: &State, v: VarId, key: u32) -> bool {
        let id = ExprId(key ^ (1 << 30));
        matches!(self.expr_res.get(&id), Some(ExprRes::FieldAccess(..)))
            && self.number(id)
            && st.sole_owner(v).is_some()
    }

    pub(in super::super) fn write_slot(&self, arena: &Arena, id: ExprId, indexed: Option<ExprId>, sum: &SafetySummaries, sc: &SCtx, st: &State) -> Option<(VarId, usize)> {
        if indexed.is_none() && let Some(field) = self.inline_field(arena, id, sc, st, false) { return Some(field); }
        if st.param_roots == 0 { return None; }
        let (root, field) = self.parameter_row(arena, indexed.unwrap_or(id), sc, st)?;
        let ty = self.expr_ty[id.0 as usize];
        let elem = if indexed.is_some() { ty } else {
            // Growth can replace the allocation. An indirect sibling could still alias it.
            let &(ExprRes::FieldAccess(sid, _) | ExprRes::SelfField(sid, _)) = self.expr_res.get(&id)? else { return None };
            if !self.isolated_fields(sid, &mut 31, true, false) { return None; }
            self.vec_buf_elem(ty)?.2
        };
        if sum.is_owning_ty(&self.types, elem) { return None; }
        if field == PARAM_VEC || st.param_views & !(1 << root) != 0 { return None; }
        // A different pointer parameter might alias this one.
        let mut sibling = false;
        for (&(_, owner), &tag) in &st.fields {
            if !param_vec(tag) { continue; }
            if owner != root { return None; }
            sibling |= disjoint(field, tag);
        }
        sibling.then_some((root, field))
    }
}
