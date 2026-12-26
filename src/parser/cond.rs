use crate::ast::{Expr, ExprId, Stmt, StmtId};
use crate::lexer::TokKind;
use crate::types::is_scalar_type_name;

use super::{Parser, is_upper_ident};

impl Parser<'_> {
    pub(super) fn at_cond_as_bind(&self) -> bool {
        self.at(&TokKind::As)
            && matches!(
                &self.peek(1).kind,
                TokKind::Ident(s) if !is_scalar_type_name(s) && !is_upper_ident(s)
            )
            && (matches!(self.peek(2).kind, TokKind::Colon | TokKind::LBrace)
                || matches!(&self.peek(2).kind, TokKind::Ident(s) if s == "inv"))
    }

    pub(super) fn parse_cond_maybe_bind(&mut self) -> (Option<String>, ExprId) {
        if self.at_ident() && self.peek(1).kind == TokKind::Comma {
            let mut i = 0;
            let mut tuple = false;
            loop {
                if !matches!(self.peek(i).kind, TokKind::Ident(_)) {
                    break;
                }
                i += 1;
                if self.peek(i).kind != TokKind::Comma {
                    break;
                }
                tuple = true;
                i += 1;
            }
            if tuple && matches!(self.peek(i).kind, TokKind::Eq | TokKind::ColonEq) {
                let span = self.peek(1).span;
                self.diags.error(
                    "E010",
                    span,
                    "condition bindings accept one name. Use `if pair = value: a, b = pair` to unpack the result in the body",
                );
                for _ in 0..=i {
                    self.bump();
                }
                let _ = self.parse_expr();
                return (None, self.expr(Expr::Bool(true), span));
            }
        }
        if let TokKind::Ident(n) = &self.cur().kind
            && matches!(self.peek(1).kind, TokKind::Eq | TokKind::ColonEq)
        {
            let name = n.clone();
            self.bump();
            self.bump();
            return (Some(name), self.parse_expr());
        }
        let in_call = self.in_call_arg;
        let e = self.with_flags(in_call, true, Self::parse_expr);
        if self.at_cond_as_bind() {
            self.bump();
            return (Some(self.expect_ident("binding name").0), e);
        }
        (None, e)
    }

    // A bare number cannot be the source of an optional guard.
    pub(super) fn recover_inline_else(&mut self, val_block: bool) -> Option<(Vec<StmtId>, Vec<StmtId>)> {
        if !self.at(&TokKind::Colon) { return None; }
        let n = 1 + usize::from(self.peek(1).kind == TokKind::Minus);
        if !matches!(self.peek(n).kind, TokKind::Int(_) | TokKind::Float(_))
            || self.peek(n + 1).kind != TokKind::Else || (1..=n + 2).any(|i| self.peek(i).nl_before)
            || !matches!(self.peek(n + 2).kind, TokKind::Ident(_) | TokKind::Int(_) | TokKind::Float(_)
                | TokKind::LParen | TokKind::Minus)
        { return None; }
        self.bump();
        let start = self.cur().span;
        let e = self.with_flags(false, false, Self::parse_expr);
        let then_body = vec![self.stmt(Stmt::Expr(e), start)];
        if !self.at(&TokKind::Else) { return Some((then_body, Vec::new())); }
        let at = self.bump().span;
        self.diags.error("E010", at, "write 'else: ...' or 'else { ... }' for the other branch");
        let ve = self.val_end();
        self.set_val_end(if val_block { 3 } else { 0 });
        let s = self.with_flags(false, false, Self::parse_stmt);
        self.set_val_end(ve);
        Some((then_body, vec![s]))
    }
}
