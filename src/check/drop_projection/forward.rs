use super::super::safety_state::OwnerPair;
use super::*;

impl Checker<'_> {
    // Slots beyond the mask normally may store globally. A single return of
    // the unchanged parameter can only forward its borrow to the result.
    pub(in crate::check) fn wide_forward(&mut self, arena: &Arena, call: ExprId, arg: ExprId, owners: &OwnerPair, sum: &SafetySummaries, sc: &mut SCtx) -> bool {
        if owners.0.is_empty() && owners.1.is_empty() || !self.forward_view(arg) { return false; }
        let Some(ExprRes::Fn(f)) = self.expr_res.get(&call) else { return false };
        if self.single_body(arena, *f).is_none() || self.forwarded_arg(arena, call, None) != Some(arg) { return false; }
        if !sc.in_trust && !sc.fn_has_mem && !self.stable_source(arena, arg, sum, 0) {
            self.emit_e122(sc, arena.get_expr(call).1, "cannot forward a view without a stable owner (bind the owner first)".into());
        }
        true
    }

    fn forward_view(&self, id: ExprId) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        ty != NO_TY && matches!(self.types.get(self.types.unwrap_opts(ty)), Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Str | Ty::Bytes)
    }

    // Owners at a join are a union. A tracked owner on one path does not
    // prove a view on another path survives the enclosing expression.
    fn stable_source(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, depth: u8) -> bool {
        if depth > 64 || self.temporary_owner(arena, id, sum).is_some() { return false; }
        let root = projection_source(arena, id);
        let next = depth + 1;
        match arena.get_expr(root).0 {
            Expr::Ident(_) | Expr::Str(_) | Expr::None => true,
            Expr::Slice { base, .. } | Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::AddrOf(base)
            | Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs: base, .. } => self.stable_source(arena, *base, sum, next),
            Expr::IfExpr { .. } | Expr::MatchExpr { .. } => self.stable_values(arena, &Stmt::Expr(root), sum, next),
            Expr::Coalesce { lhs, rhs } => self.stable_source(arena, *lhs, sum, next) && self.stable_source(arena, *rhs, sum, next),
            Expr::Catch { inner, arms, .. } => self.stable_source(arena, *inner, sum, next) && arms.iter().all(|a| {
                let Some((&last, prefix)) = a.body.split_last() else { return false };
                self.stmts_diverge(arena, prefix) || self.stable_values(arena, arena.get_stmt(last).0, sum, next)
            }),
            Expr::Call { args, .. } if self.forward_view(root) => {
                let (func, recv) = match self.expr_res.get(&root) {
                    Some(ExprRes::Fn(f)) => (*f, None),
                    Some(ExprRes::MethodCall { recv, func }) => (*func, Some(*recv)),
                    _ => return false,
                };
                let fi = func.0 as usize;
                let mask = sum.fn_ret_borrows[fi] | sum.fn_ret_arena[fi];
                if mask & 1 != 0 && !recv.is_some_and(|r| self.stable_source(arena, r, sum, next)) { return false; }
                args.iter().enumerate().all(|(ai, arg)| {
                    let pi = self.call_arg_order.get(&root).and_then(|o| o.get(ai)).copied().unwrap_or(ai);
                    pi < 63 && (mask & (1u64 << (pi + 1)) == 0 || self.stable_source(arena, arg.value, sum, next))
                })
            }
            _ => false,
        }
    }

    fn stable_values(&mut self, arena: &Arena, stmt: &Stmt, sum: &SafetySummaries, depth: u8) -> bool {
        let mut safe = true;
        self.projection_values(arena, stmt, &mut |this, tail| safe &= this.stable_source(arena, tail, sum, depth));
        safe
    }
}
