//! Let an unused zero take its first incompatible arithmetic peer's type.
use super::*;
use crate::ast::visit::Visit;

// Even a shadow or tuple destination pins the original type. A name-only
// walk never rechecks a statement or registers a capture.
struct Mentions<'a> {
    arena: &'a Arena,
    name: &'a str,
    found: bool,
    locals: Vec<&'a str>,
}

impl<'a> Visit<'a> for Mentions<'a> {
    fn arena(&self) -> &'a Arena { self.arena }
    fn locals(&mut self) -> &mut Vec<&'a str> { &mut self.locals }
    fn assign(&mut self, name: &'a str) { self.found |= name == self.name; }
    fn bind_typed(&mut self, name: &'a str, _: Option<&'a TypeExpr>) { self.assign(name); }
    fn expr(&mut self, id: ExprId) {
        if self.found { return; }
        match self.arena.get_expr(id).0 {
            Expr::Ident(n) => self.assign(n),
            e => self.children(e),
        }
    }
}

impl Checker<'_> {
    pub(super) fn refine_zero(&mut self, arena: &Arena, ctx: &mut FnCtx, prior: &[StmtId], target: ExprId, value: ExprId, goal: TyId) -> bool {
        if !self.types.is_signed(goal) && !self.types.is_float(goal) { return false; }
        let (Expr::Ident(name), Expr::Ident(rhs)) = (arena.get_expr(target).0, arena.get_expr(value).0) else { return false };
        let Some((_, _, BindingKind::Zero(decl))) = ctx.local(name) else { return false };
        if ctx.lookup(rhs) != Some(goal) { return false; }
        // A nested write cannot choose a type for a sibling branch or an outer loop.
        for (i, &sid) in prior.iter().enumerate().rev() {
            let Stmt::Assign { target: id, value: init, .. } = arena.get_stmt(sid).0 else { continue };
            if id != decl { continue; }
            let mut scan = Mentions { arena, name, found: false, locals: Vec::new() };
            scan.block(&prior[i + 1..]);
            if scan.found || self.stmts_diverge(arena, prior) { return false; }
            self.check_expr(arena, ctx, *init, Some(goal));
            self.expr_ty[id.0 as usize] = goal;
            self.expr_ty[target.0 as usize] = goal;
            ctx.define(name, goal);
            return true;
        }
        false
    }
}
