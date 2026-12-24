//! Temporary receiver calls require an executable cleanup plan.
use super::*;
use super::super::summary::{call_store_edges, resolved_call};

fn projection_source(c: &Checked, mut id: ExprId) -> ExprId {
    // Only identity casts preserve the cleanup owner across both lowering paths.
    loop {
        id = match *c.program.arena.get_expr(id).0 {
            Expr::Try(inner) => inner,
            Expr::Cast { inner, .. } if c.ty_of(id) == c.ty_of(inner) => inner,
            _ => return id,
        };
    }
}

fn temporary_root(c: &Checked, facts: &Facts, mut id: ExprId) -> Option<ExprId> {
    loop {
        let source = projection_source(c, id);
        let ty = c.ty_of(source);
        if ty != crate::check::fx::NO_TY && facts.owns(ty)
            && matches!(c.program.arena.get_expr(source).0,
                Expr::Call { .. } | Expr::ArrayLit(_) | Expr::StructLit { .. } | Expr::FStr(_)
                | Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Trust { .. }
                | Expr::Catch { .. } | Expr::Coalesce { .. }) {
            return Some(id);
        }
        id = match *c.program.arena.get_expr(source).0 {
            Expr::Field { base, .. } if c.ty_of(base) != crate::check::fx::NO_TY
                && matches!(c.types.get(c.ty_of(base)), Ty::Struct(_)) => base,
            Expr::Index { base, .. } if c.ty_of(base) != crate::check::fx::NO_TY
                && (matches!(c.types.get(c.ty_of(base)), Ty::Array { .. })
                || c.vec_buf_elem(c.ty_of(base)).is_some()) => base,
            _ => return None,
        };
    }
}

pub(super) fn unplanned(c: &Checked, facts: &Facts, sum: &Summary, op: ScfgOp) -> bool {
    if op.subkind != 0 || op.flags & 1 != 0 { return false; }
    let recv = match c.expr_res.get(&ExprId(op.origin_expr)).or_else(|| resolved_call(c, op.origin_expr)) {
        Some(ExprRes::MethodCall { recv, .. } | ExprRes::PushFStr { recv: Some(recv), .. }) => *recv,
        _ => return false,
    };
    let Some(owner) = temporary_root(c, facts, recv) else { return false };
    // The solver's temporary drops describe lifetimes. Code generation uses this plan.
    if c.drops.implicit.temps.contains_key(&owner)
        || matches!(c.expr_res.get(&owner), Some(ExprRes::FStr { mode, .. }) if *mode != crate::check::FStrMode::Owned) { return false; }
    let effects = call_summary(c, sum, op.origin_expr);
    (effects.mut_p | effects.scalar_mut | effects.close_p) & 1 != 0
        || !call_store_edges(c, sum, op.origin_expr).is_empty()
}
