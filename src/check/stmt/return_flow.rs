use super::*;

impl Checker<'_> {
    pub(super) fn return_operand_exits(&self, arena: &Arena, id: ExprId) -> bool {
        match arena.get_expr(id).0 {
            Expr::Call { .. } => matches!(
                self.expr_res.get(&id),
                Some(ExprRes::Builtin(Builtin::Trap | Builtin::Rt(RuntimeFn::Exit)))
            ),
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                self.return_if_exits(arena, then_body, elifs, else_body)
            }
            Expr::Trust { body, .. } => self.return_block_exits(arena, body),
            _ => false,
        }
    }

    fn return_block_exits(&self, arena: &Arena, body: &[StmtId]) -> bool {
        body.iter().any(|&id| match arena.get_stmt(id).0 {
            Stmt::Expr(e) => self.return_operand_exits(arena, *e),
            Stmt::If { then_body, elifs, else_body, .. } => {
                self.return_if_exits(arena, then_body, elifs, else_body)
            }
            Stmt::Trust { body, .. } => self.return_block_exits(arena, body),
            _ => false,
        })
    }

    fn return_if_exits(
        &self,
        arena: &Arena,
        then_body: &[StmtId],
        elifs: &[(Option<String>, ExprId, Vec<StmtId>)],
        else_body: &[StmtId],
    ) -> bool {
        !else_body.is_empty()
            && self.return_block_exits(arena, then_body)
            && elifs.iter().all(|(_, _, body)| self.return_block_exits(arena, body))
            && self.return_block_exits(arena, else_body)
    }
}
