use super::{collect::Checker, *};

fn local_view(locals: &[(String, bool)], name: &str) -> bool {
    locals.iter().rev().find(|(local, _)| local == name).is_some_and(|(_, view)| *view)
}

fn self_view_place(checker: &Checker<'_>, a: &Arena, id: ExprId, locals: &[(String, bool)]) -> bool {
    if matches!(checker.expr_res.get(&id), Some(ExprRes::SelfField(..))) { return true; }
    match a.get_expr(id).0 {
        Expr::Ident(name) if name == "self" => true,
        Expr::Ident(_) => matches!(checker.expr_res.get(&id), Some(ExprRes::Local(name)) if local_view(locals, name)),
        Expr::Field { base, .. } | Expr::Slice { base, .. } | Expr::Index { base, .. }
            if matches!(checker.expr_res.get(&id), Some(ExprRes::FieldAccess(..)))
                || matches!(a.get_expr(id).0, Expr::Slice { .. } | Expr::Index { .. }) => self_view_place(checker, a, *base, locals),
        Expr::Cast { inner, .. } | Expr::Try(inner) => self_view_place(checker, a, *inner, locals),
        _ => false,
    }
}

fn self_view_expr(checker: &Checker<'_>, a: &Arena, id: ExprId, seen: &mut Vec<FnId>, locals: &[(String, bool)]) -> bool {
    if let Some(recv) = checker.view_getter(id) { return self_view_place(checker, a, recv, locals); }
    match a.get_expr(id).0 {
        Expr::Ident(_) => matches!(checker.expr_res.get(&id), Some(ExprRes::Local(name)) if local_view(locals, name)),
        Expr::Call { .. } => match checker.expr_res.get(&id) {
            Some(ExprRes::MethodCall { recv, func }) => self_view_place(checker, a, *recv, locals)
                && method_returns_self_view(checker, a, *func, seen),
            Some(ExprRes::Fn(func)) if checker.fns.get(func.0 as usize).is_some_and(|f| f.recv.is_some()) => {
                method_returns_self_view(checker, a, *func, seen)
            }
            _ => false,
        },
        Expr::Slice { base, .. } if matches!(checker.types.get(checker.expr_ty[base.0 as usize]), Ty::Array { .. })
            => self_view_place(checker, a, *base, locals),
        Expr::Cast { inner, .. } | Expr::Try(inner) => self_view_expr(checker, a, *inner, seen, locals),
        Expr::IfExpr { then_body, elifs, else_body, .. } => {
            let mut branch = locals.to_vec();
            let mut found = block_returns_self_view(checker, a, then_body, seen, &mut branch, true);
            for (_, _, body) in elifs {
                let mut branch = locals.to_vec();
                found |= block_returns_self_view(checker, a, body, seen, &mut branch, true);
            }
            let mut branch = locals.to_vec();
            found | block_returns_self_view(checker, a, else_body, seen, &mut branch, true)
        }
        Expr::MatchExpr { arms, .. } => arms.iter().any(|arm| {
            let mut branch = locals.to_vec();
            block_returns_self_view(checker, a, &arm.body, seen, &mut branch, true)
        }),
        Expr::Trust { body, .. } => {
            let mut branch = locals.to_vec();
            block_returns_self_view(checker, a, body, seen, &mut branch, true)
        }
        Expr::Catch { inner, arms, .. } => self_view_expr(checker, a, *inner, seen, locals)
            || arms.iter().any(|arm| {
                let mut branch = locals.to_vec();
                block_returns_self_view(checker, a, &arm.body, seen, &mut branch, true)
            }),
        _ => false,
    }
}

fn merge_locals(dst: &mut [(String, bool)], src: &[(String, bool)]) {
    for (index, (_, current)) in dst.iter_mut().enumerate() {
        if let Some((_, view)) = src.get(index) { *current |= *view; }
    }
}

fn merge_branches(dst: &mut [(String, bool)], branches: &[Vec<(String, bool)>]) {
    for (index, (_, current)) in dst.iter_mut().enumerate() {
        *current = branches.iter().any(|branch| branch.get(index).is_some_and(|(_, view)| *view));
    }
}

fn block_returns_self_view(
    checker: &Checker<'_>,
    a: &Arena,
    body: &[StmtId],
    seen: &mut Vec<FnId>,
    locals: &mut Vec<(String, bool)>,
    allow_tail: bool,
) -> bool {
    for (index, &sid) in body.iter().enumerate() {
        let tail = allow_tail && index + 1 == body.len();
        match a.get_stmt(sid).0 {
            Stmt::Return(Some(value)) | Stmt::Guard { action: GuardAction::Return(Some(value)), .. } => {
                if self_view_expr(checker, a, *value, seen, locals) { return true; }
                if matches!(a.get_stmt(sid).0, Stmt::Return(Some(_))) { break; }
            }
            Stmt::Return(None) | Stmt::Fail(_) | Stmt::Break | Stmt::Continue => break,
            Stmt::DeclVar { name, value, .. } => {
                let view = value.is_some_and(|value| self_view_expr(checker, a, value, seen, locals));
                locals.push((name.clone(), view));
            }
            Stmt::UseBind { name, value } => {
                let view = self_view_expr(checker, a, *value, seen, locals);
                locals.push((name.clone(), view));
            }
            Stmt::Assign { target, op: AssignOp::Set, value } if matches!(checker.expr_res.get(target), Some(ExprRes::Local(_))) => {
                let view = self_view_expr(checker, a, *value, seen, locals);
                if let Some(ExprRes::Local(name)) = checker.expr_res.get(target) {
                    if let Some((_, old)) = locals.iter_mut().rev().find(|(local, _)| local == name) { *old = view; }
                    else { locals.push((name.clone(), view)); }
                }
            }
            Stmt::If { then_body, elifs, else_body, .. } => {
                let mut branches = Vec::with_capacity(elifs.len() + 2);
                let mut then_locals = locals.clone();
                let mut found = block_returns_self_view(checker, a, then_body, seen, &mut then_locals, tail);
                branches.push(then_locals);
                for (_, _, body) in elifs {
                    let mut branch = locals.clone();
                    found |= block_returns_self_view(checker, a, body, seen, &mut branch, tail);
                    branches.push(branch);
                }
                let mut else_locals = locals.clone();
                found |= block_returns_self_view(checker, a, else_body, seen, &mut else_locals, tail);
                branches.push(else_locals);
                merge_branches(locals, &branches);
                if found { return true; }
            }
            Stmt::Match { arms, .. } => {
                let mut branches = Vec::with_capacity(arms.len());
                let mut found = false;
                for arm in arms {
                    let mut branch = locals.clone();
                    found |= block_returns_self_view(checker, a, &arm.body, seen, &mut branch, tail);
                    branches.push(branch);
                }
                merge_branches(locals, &branches);
                if found { return true; }
            }
            Stmt::While { body, .. } | Stmt::ForRange { body, .. } | Stmt::ForIter { body, .. }
            | Stmt::Defer(body) | Stmt::Trust { body, .. } => {
                let mut nested = locals.clone();
                if block_returns_self_view(checker, a, body, seen, &mut nested, tail && matches!(a.get_stmt(sid).0, Stmt::Trust { .. })) { return true; }
                merge_locals(locals, &nested);
            }
            Stmt::Expr(value) if tail && self_view_expr(checker, a, *value, seen, locals) => return true,
            _ => {}
        }
    }
    false
}

pub(super) fn method_returns_self_view(checker: &Checker<'_>, a: &Arena, fid: FnId, seen: &mut Vec<FnId>) -> bool {
    if seen.contains(&fid) { return false; }
    let Some(f) = checker.fns.get(fid.0 as usize) else { return false };
    if f.recv.is_none() || !checker.types.is_slice_like(checker.types.unwrap_opts(f.ret)) { return false; }
    let Some((_, _, _, _, body)) = checker.fn_bodies.iter().find(|b| b.0 == fid) else { return false };
    seen.push(fid);
    let found = block_returns_self_view(checker, a, body, seen, &mut Vec::new(), true);
    seen.pop();
    found
}

pub(super) fn method_returns_optional_self_view(checker: &Checker<'_>, a: &Arena, fid: FnId, seen: &mut Vec<FnId>) -> bool {
    let Some(f) = checker.fns.get(fid.0 as usize) else { return false };
    let optional_view = matches!(checker.types.get(f.ret), Ty::Opt(inner) if checker.types.is_slice_like(*inner));
    (optional_view || f.fallible && checker.types.is_slice_like(f.ret))
        && method_returns_self_view(checker, a, fid, seen)
}
