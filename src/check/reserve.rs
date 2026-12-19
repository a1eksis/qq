// E132 reservation only concerns an earlier argument versus a later mutation.
// Simultaneous borrows, indexed reads and arena storage remain independently checked.
use super::collect::Checker;
use super::safety_state::{SCtx, State, VarId};
use super::safety_sum::SafetySummaries;
use super::*;

impl Checker<'_> {
    fn scalar_leaf(&self, arena: &Arena, mut e: ExprId) -> bool {
        if !self.is_ty(e, |t| matches!(t, Ty::Int { .. } | Ty::Bool | Ty::Float { .. })) { return false; }
        while let Expr::Field { base, .. } = arena.get_expr(e).0 { e = *base; }
        matches!(arena.get_expr(e).0, Expr::Ident(_) | Expr::Int(_) | Expr::Float(_) | Expr::Bool(_))
    }

    // A direct call with one pointer, evaluated first. Only the outer receiver
    // may descend through inline records. Indexes and pointer fields can move.
    fn reservation_head(&self, arena: &Arena, id: ExprId, skip: usize, sc: &SCtx, st: &State) -> Option<(VarId, FnId, usize, Option<ExprId>)> {
        let Expr::Call { args, .. } = arena.get_expr(id).0 else { return None };
        let (f, mut head, slot) = match *self.expr_res.get(&id)? {
            ExprRes::MethodCall { recv, func } => (func, recv, 0),
            ExprRes::Fn(f) => {
                let sig = &self.fns[f.0 as usize];
                if sig.recv.is_some() || sig.recv_enum.is_some() { return None; }
                let p = self.call_arg_order.get(&id).and_then(|o| o.first().copied()).unwrap_or(0);
                let first = args.first()?.value;
                if sig.params.get(p)?.1 != self.expr_ty[first.0 as usize] { return None; }
                (f, first, p + 1)
            }
            _ => return None,
        };
        let mut nested = None;
        for (idx, a) in args.iter().enumerate() {
            let group = idx + usize::from(slot == 0);
            if group == 0 { continue; }
            if group == skip { nested = Some(a.value); }
            else if !self.scalar_leaf(arena, a.value) { return None; }
        }
        if slot == 0 && skip != 0 {
            while let Expr::Field { base, .. } = arena.get_expr(head).0 {
                if !matches!(self.expr_res.get(&head), Some(ExprRes::FieldAccess(..))) || !self.is_ty(head, |t| matches!(t, Ty::Struct(_))) { return None; }
                head = *base;
            }
        }
        let root = self.parameter_root(head, sc, st)?;
        (sc.self_vid != Some(root)).then_some((root, f, slot, nested))
    }

    // A method can reserve an address within a record. Require the nested
    // operation to touch only scalar values, without replacing any containers.
    fn scalar_update(&self, arena: &Arena, f: FnId) -> bool {
        let Some((fid, _, req, ens, body)) = self.fn_bodies.get(f.0 as usize) else { return false };
        if *fid != f || body.is_empty() || !req.is_empty() || !ens.is_empty() { return false; }
        body.iter().all(|&s| match *arena.get_stmt(s).0 {
            Stmt::IncDec { target, .. } | Stmt::Expr(target) | Stmt::Return(Some(target)) => self.scalar_leaf(arena, target),
            Stmt::Assign { target, value, .. } => self.scalar_leaf(arena, target) && self.scalar_leaf(arena, value),
            _ => false,
        })
    }

    pub(super) fn can_reserve(&self, ctx: (&Arena, &SafetySummaries, &State), sc: &SCtx, id: ExprId, i: usize, j: usize) -> bool {
        if i != 0 || j == 0 { return false; }
        let (arena, sum, st) = ctx;
        let Some((root, _, head_slot, Some(inner))) = self.reservation_head(arena, id, j, sc, st) else { return false };
        if !self.is_ty(inner, |t| matches!(t, Ty::Int { .. } | Ty::Bool | Ty::Float { .. })) { return false; }
        let Some((other, f, slot, _)) = self.reservation_head(arena, inner, 0, sc, st) else { return false };
        let sig = &self.fns[f.0 as usize];
        let effects = sig.declared_effects.0 | sig.inferred_effects.0;
        root == other && slot < 16 && !sig.fallible && !sig.has_trust && !sig.has_arena_trust
            && effects & !(Effects::MEM.0 | Effects::DIV.0) == 0
            && (head_slot != 0 || (effects & Effects::MEM.0 == 0 && self.scalar_update(arena, f)))
            && !sum.closes_slot(f, slot) && !sum.arena_mutates_slot(f, slot)
            && !sum.stores_to_global(f, slot) && !sum.stores_into(f, slot, slot)
    }
}
