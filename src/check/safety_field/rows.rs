//! Field identity for borrows into record vectors on parameters.
use super::*;

impl Checker<'_> {
    pub(in super::super) fn cursor_row(&self, elem: TyId) -> bool {
        self.cursor_fields(elem).is_some()
    }

    pub(in super::super) fn cursor_record(&self, sum: &SafetySummaries, recv: ExprId, func: FnId) -> bool {
        let Ty::Struct(sid) = *self.types.get(self.expr_ty[recv.0 as usize]) else { return false };
        self.cursor_record_struct(sum, sid, func)
    }

    pub(in super::super) fn cursor_record_self(&self, sum: &SafetySummaries, func: FnId) -> bool {
        let Some(sid) = self.fns[func.0 as usize].recv else { return false };
        self.cursor_record_struct(sum, sid, func)
    }

    fn cursor_record_struct(&self, sum: &SafetySummaries, recv_sid: StructId, func: FnId) -> bool {
        let i = func.0 as usize;
        let f = &self.fns[i];
        if sum.fn_ret_borrows[i] != 1 || sum.fn_ret_arena[i] != 0
            || f.ret == NO_TY || (f.declared_effects.0 | f.inferred_effects.0) & Effects::MEM.0 != 0
            || !f.params.iter().all(|(_, ty, _)| self.numeric_element(*ty, false)) {
            return false;
        }
        if !sum.scalar_receiver(func) {
            let Some((fid, _, reqs, ens, body)) = self.fn_bodies.get(i) else { return false };
            if *fid != func || body.is_empty() || !reqs.is_empty() || !ens.is_empty()
                || f.has_trust || f.has_arena_trust || sum.fn_mutates_param[i] != 0
                || !Self::preserves_storage(sum, i) { return false; }
        }
        let result = self.types.unwrap_opt(f.ret).unwrap_or(f.ret);
        self.cursor_struct_fields(recv_sid).is_some() && !sum.owning[recv_sid.0 as usize]
            && self.cursor_row(result) && !sum.is_owning_ty(&self.types, result)
    }

    pub(super) fn flat_record(&self, elem: TyId, strings: bool) -> bool {
        self.flat_fields(elem, strings, !strings).is_some()
    }

    fn cursor_fields(&self, elem: TyId) -> Option<usize> {
        if elem == NO_TY { return None; }
        let Ty::Struct(sid) = *self.types.get(elem) else { return None };
        self.cursor_struct_fields(sid)
    }

    fn cursor_struct_fields(&self, sid: StructId) -> Option<usize> {
        let mut count = 0;
        for f in &self.types.structs[sid.0 as usize].fields {
            if f.ty == NO_TY { return None; }
            match self.types.get(f.ty) {
                Ty::Int { .. } | Ty::Bool | Ty::Float { .. } => {}
                Ty::Str => count += 1,
                Ty::Slice { is_const: true, inner } if *inner == self.types.u8_ => count += 1,
                Ty::Enum(e) if !self.types.enums[e.0 as usize].is_tagged => {}
                _ => return None,
            }
        }
        Some(count)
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
