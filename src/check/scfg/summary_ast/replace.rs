//! A direct close followed by replacement of the whole pointee.
use super::*;

impl Walk<'_> {
    // Only a standalone call can rely on the following statement.
    pub(super) fn statement_expr(&mut self, id: ExprId, next: Option<StmtId>) -> Mask {
        if let Expr::Call { callee, ref args, .. } = *self.c.program.arena.get_expr(id).0 {
            self.call(id, callee, args, next);
        } else {
            self.expr(id);
        }
        EMPTY
    }

    // An expression that can return early must keep the close visible to callers.
    pub(super) fn replaces(&self, base: ExprId, next: Option<StmtId>) -> bool {
        let Some(sid) = next else { return false };
        let c = self.c;
        let arena = &c.program.arena;
        let Stmt::Assign { target, op: crate::ast::AssignOp::Set, value } = *arena.get_stmt(sid).0 else { return false };
        let Expr::Deref(ptr) = *arena.get_expr(target).0 else { return false };
        let local = |id| match c.expr_res.get(&id) {
            Some(ExprRes::Local(name)) if matches!(arena.get_expr(id).0, Expr::Ident(_)) => Some(name),
            _ => None,
        };
        let Some(name) = local(base) else { return false };
        if local(ptr) != Some(name) || !self.direct_param(base) || self.receiver_ident(base) { return false; }
        let Ty::Ptr { inner, is_const: false } = *c.types.get(c.ty_of(base)) else { return false };
        c.ty_of(value) == inner && self.facts.owns(inner) && local(value).is_some()
            && crate::check::safety_util::is_send_ty(&c.types, &c.program.modules, inner, &mut Vec::new())
    }
}
