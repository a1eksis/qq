//! An indexed descriptor reads its vector table only in the enclosing call.
use super::*;
use crate::ast::{Stmt, StmtId};
use crate::check::scfg::summary::{VecOp, direct_call_id, vec_op};

pub(in super::super) fn slice_call(c: &Checked, id: u32) -> bool {
    direct_call_id(c, id).is_some_and(|fid| vec_op(c, &c.fns[fid as usize]) == VecOp::Slice)
}

// A block can end in a statement that supplies its result to the enclosing call.
fn tail(c: &Checked, body: &[StmtId], read: &mut impl FnMut(ExprId)) {
    let Some(&last) = body.last() else { return };
    match c.program.arena.get_stmt(last).0 {
        Stmt::Expr(value) => visit(c, *value, read),
        Stmt::If {
            then_body,
            elifs,
            else_body,
            ..
        } => branches(c, then_body, elifs, else_body, read),
        Stmt::Match { arms, .. } => {
            for arm in arms {
                tail(c, &arm.body, read);
            }
        }
        Stmt::Trust { body, .. } => tail(c, body, read),
        _ => {}
    }
}

fn branches(
    c: &Checked,
    first: &[StmtId],
    elifs: &[(Option<String>, ExprId, Vec<StmtId>)],
    last: &[StmtId],
    read: &mut impl FnMut(ExprId),
) {
    tail(c, first, read);
    for (_, _, body) in elifs {
        tail(c, body, read);
    }
    tail(c, last, read);
}

// Follow the value of the operand. A condition, bound or prior statement
// cannot supply its descriptor. Named values stop the walk.
fn visit(c: &Checked, id: ExprId, read: &mut impl FnMut(ExprId)) {
    let arena = &c.program.arena;
    let expr = arena.get_expr(id).0;
    if matches!(expr, Expr::Ident(_) | Expr::Call { .. } | Expr::Str(_))
        || is_scalar_ty(c, c.ty_of(id))
    {
        return;
    }
    match expr {
        Expr::Index { base, .. } if matches!(arena.get_expr(*base).0, Expr::Call { .. }) => {
            if slice_call(c, base.0) {
                read(*base);
            }
        }
        Expr::Field { base, .. }
        | Expr::Slice { base, .. }
        | Expr::Index { base, .. }
        | Expr::Cast { inner: base, .. }
        | Expr::Try(base) => visit(c, *base, read),
        Expr::StructLit { fields, .. } => {
            for field in fields {
                visit(c, field.value, read);
            }
        }
        Expr::ArrayLit(items) => {
            for &item in items {
                visit(c, item, read);
            }
        }
        Expr::IfExpr {
            then_body,
            elifs,
            else_body,
            ..
        } => {
            branches(c, then_body, elifs, else_body, read);
        }
        Expr::MatchExpr { arms, .. } => {
            for arm in arms {
                tail(c, &arm.body, read);
            }
        }
        Expr::Trust { body, .. } => tail(c, body, read),
        Expr::Catch { inner, arms, .. } => {
            for arm in arms {
                tail(c, &arm.body, read);
            }
            visit(c, *inner, read);
        }
        Expr::Coalesce { lhs, rhs } => {
            visit(c, *lhs, read);
            visit(c, *rhs, read);
        }
        _ => {}
    }
}

// Alias checks read the evaluated slice even across a branch. Use the same
// places for liveness so a rebound receiver cannot change the table identity.
pub(in super::super) fn places(
    c: &Checked,
    cfg: &Scfg,
    before: usize,
    id: ExprId,
    mut read: impl FnMut(u32),
) {
    visit(c, id, &mut |base| {
        if let Some(call) = cfg
            .ops
            .iter()
            .take(before)
            .rev()
            .find(|o| o.kind == SC_CALL && o.origin_expr == base.0)
        {
            read(call.dst);
        }
    });
}

pub(super) fn reads(
    c: &Checked,
    cfg: &Scfg,
    st: &State,
    id: ExprId,
    group: usize,
    out: &mut Vec<AliasPlace>,
) {
    places(c, cfg, st.current_op as usize, id, |dst| {
        let table = place_key(cfg, dst);
        for d in st
            .deps
            .iter()
            .filter(|d| d.place == table && d.kind == TABLE && d.physical())
        {
            out.push(AliasPlace {
                key: d.target,
                group,
                mutable: false,
                expr: Some(id),
                slot_address: false,
            });
        }
    });
}
