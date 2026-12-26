//! Keep a fresh array owner alive through an independent projection.
use super::*;

impl Checker<'_> {
    pub(super) fn plan_array_field(&mut self, arena: &Arena, sc: &mut SCtx, sum: &SafetySummaries, (read, base, root): (ExprId, ExprId, ExprId), dest: Dest) -> Option<ExprId> {
        if dest == Dest::Place || !matches!(self.expr_res.get(&read), Some(ExprRes::FieldAccess(..)))
            || !self.is_ty(base, |t| matches!(t, Ty::Struct(_))) || !self.independent_scalar(self.expr_ty[read.0 as usize]) { return None; }
        self.plan_array_projection(arena, sc, sum, root, true, None)
    }

    pub(super) fn plan_array_receiver(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, func: FnId, recv: ExprId) -> Option<ExprId> {
        let root = self.field_root(arena, recv);
        if !matches!(arena.get_expr(root).0, Expr::Index { .. }) || sum.mutates_receiver(func) { return None; }
        let f = &self.fns[func.0 as usize];
        // A fallible call keeps its original error path. Only use receivers
        // and arguments that need no saved output storage in C11.
        if f.fallible && (super::super::safety_util::contains_mut_ptr(&self.types, self.expr_ty[recv.0 as usize], &mut Vec::new())
            || f.params.iter().any(|p| !self.independent_scalar(p.1))) { return None; }
        self.plan_array_projection(arena, sc, sum, root, !f.fallible, None)
    }

    pub(in crate::check) fn indexed_array_root(&self, arena: &Arena, place: ExprId) -> Option<ExprId> {
        let mut id = self.field_root(arena, place);
        loop {
            let Expr::Index { base, checked: false, .. } = *arena.get_expr(id).0 else { return None; };
            if !self.is_ty(base, |t| matches!(t, Ty::Array { .. })) { return None; }
            id = self.field_root(arena, base);
            if !matches!(arena.get_expr(id).0, Expr::Index { .. }) { return Some(id); }
        }
    }

    pub(super) fn plan_array_projection(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, place: ExprId, scoped: bool, left: Option<ExprId>) -> Option<ExprId> {
        sc.auto.caller?;
        let id = self.indexed_array_root(arena, place)?;
        if !sum.is_owning_expr(&self.types, &self.expr_ty, id) || !self.fresh_base(arena, id, false, sum) { return None; }
        if scoped { self.drop_scoped_temp(arena, sc, id, Temp::Pending, left); }
        else { self.drop_temp(arena, sc, id, sc.in_trust, Temp::Pending); }
        matches!(self.drops.implicit.temps.get(&id), Some((_, Temp::Pending))).then_some(id)
    }
}
