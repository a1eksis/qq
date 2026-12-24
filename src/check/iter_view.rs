use super::{collect::Checker, *};

fn self_view_place(checker: &Checker<'_>, a: &Arena, id: ExprId) -> bool {
    if matches!(checker.expr_res.get(&id), Some(ExprRes::SelfField(..))) { return true; }
    match a.get_expr(id).0 {
        Expr::Ident(name) if name == "self" => true,
        Expr::Field { base, .. } | Expr::Slice { base, .. } | Expr::Index { base, .. }
            if matches!(checker.expr_res.get(&id), Some(ExprRes::FieldAccess(..)))
                || matches!(a.get_expr(id).0, Expr::Slice { .. } | Expr::Index { .. }) => self_view_place(checker, a, *base),
        Expr::Cast { inner, .. } | Expr::Try(inner) => self_view_place(checker, a, *inner),
        _ => false,
    }
}

fn self_view_expr(checker: &Checker<'_>, a: &Arena, id: ExprId, seen: &mut Vec<FnId>) -> bool {
    if let Some(recv) = checker.view_getter(id) { return self_view_place(checker, a, recv); }
    match a.get_expr(id).0 {
        // Delegated helper calls remain unresolved here. Direct receiver-backed
        // getters are handled by `view_getter` above.
        Expr::Call { .. } => false,
        Expr::Slice { base, .. } if matches!(checker.types.get(checker.expr_ty[base.0 as usize]), Ty::Array { .. })
            => self_view_place(checker, a, *base),
        Expr::Cast { inner, .. } | Expr::Try(inner) => self_view_expr(checker, a, *inner, seen),
        Expr::IfExpr { then_body, elifs, else_body, .. } => {
            block_returns_self_view(checker, a, then_body, seen)
                || elifs.iter().any(|(_, _, b)| block_returns_self_view(checker, a, b, seen))
                || block_returns_self_view(checker, a, else_body, seen)
        }
        Expr::MatchExpr { arms, .. } => arms.iter().any(|arm| block_returns_self_view(checker, a, &arm.body, seen)),
        Expr::Trust { body, .. } => block_returns_self_view(checker, a, body, seen),
        Expr::Catch { inner, arms, .. } => self_view_expr(checker, a, *inner, seen)
            || arms.iter().any(|arm| block_returns_self_view(checker, a, &arm.body, seen)),
        _ => false,
    }
}

fn block_returns_self_view(checker: &Checker<'_>, a: &Arena, body: &[StmtId], seen: &mut Vec<FnId>) -> bool {
    for &sid in body {
        let hit = match a.get_stmt(sid).0 {
            Stmt::Return(Some(value)) | Stmt::Guard { action: GuardAction::Return(Some(value)), .. } => {
                self_view_expr(checker, a, *value, seen)
            }
            Stmt::If { then_body, elifs, else_body, .. } => {
                block_returns_self_view(checker, a, then_body, seen)
                    || elifs.iter().any(|(_, _, b)| block_returns_self_view(checker, a, b, seen))
                    || block_returns_self_view(checker, a, else_body, seen)
            }
            Stmt::While { body, .. } | Stmt::ForRange { body, .. } | Stmt::ForIter { body, .. }
            | Stmt::Defer(body) | Stmt::Trust { body, .. } => block_returns_self_view(checker, a, body, seen),
            Stmt::Match { arms, .. } => arms.iter().any(|arm| block_returns_self_view(checker, a, &arm.body, seen)),
            Stmt::Expr(value) if body.last() == Some(&sid) => self_view_expr(checker, a, *value, seen),
            _ => false,
        };
        if hit { return true; }
    }
    false
}

pub(super) fn method_returns_self_view(checker: &Checker<'_>, a: &Arena, fid: FnId, seen: &mut Vec<FnId>) -> bool {
    if seen.contains(&fid) { return false; }
    let Some(f) = checker.fns.get(fid.0 as usize) else { return false };
    if f.recv.is_none() || !checker.types.is_slice_like(f.ret) { return false; }
    let Some((_, _, _, _, body)) = checker.fn_bodies.iter().find(|b| b.0 == fid) else { return false };
    seen.push(fid);
    let found = block_returns_self_view(checker, a, body, seen);
    seen.pop();
    found
}
