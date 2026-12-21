use crate::ast::{AssignOp, Expr, ExprId};
use crate::lexer::TokKind;

use super::Parser;

impl Parser<'_> {
    pub(super) fn parse_assignment(&mut self) -> Option<(AssignOp, ExprId)> {
        let op = match self.cur().kind {
            TokKind::Eq | TokKind::ColonEq => AssignOp::Set, TokKind::PlusEq => AssignOp::Add,
            TokKind::MinusEq => AssignOp::Sub, TokKind::StarEq => AssignOp::Mul,
            TokKind::SlashEq => AssignOp::Div, TokKind::PctEq => AssignOp::Rem,
            TokKind::AndEq => AssignOp::And, TokKind::OrEq => AssignOp::Or,
            TokKind::CaretEq => AssignOp::Xor, TokKind::ShlEq => AssignOp::Shl,
            TokKind::ShrEq => AssignOp::Shr, TokKind::QQEq => AssignOp::QQ,
            TokKind::MaxEq => AssignOp::Max, TokKind::MinEq => AssignOp::Min,
            _ => return None,
        };
        self.bump();
        let value = if op == AssignOp::Set {
            self.parse_assigned_value()
        } else {
            self.parse_bound_value()
        };
        Some((op, value))
    }

    /// Braced blocks have newlines but no indentation tokens.
    pub(super) fn parse_assigned_value(&mut self) -> ExprId {
        if !self.eat(&TokKind::Newline) { return self.parse_bound_value(); }
        let braced = self.brace_depth > 0;
        let missing = if braced {
            self.at_stmt_end() || matches!(self.cur().kind, TokKind::Comma | TokKind::Else | TokKind::Elif)
        } else { !self.eat(&TokKind::Indent) };
        if missing {
            self.diags.error("E016", self.prev_span, "expected indented expression after assignment");
            return self.expr(Expr::Int(0), self.prev_span);
        }
        let value = self.with_delim(false, false, Self::parse_bound_value);
        if braced { return value; }
        self.skip_nl();
        if !self.eat(&TokKind::Dedent) && !self.at(&TokKind::Eof) {
            self.diags.error("E016", self.cur().span, "expected only one indented expression");
            let mut depth = 1;
            while depth > 0 && !self.at(&TokKind::Eof) {
                match self.bump().kind {
                    TokKind::Indent => depth += 1,
                    TokKind::Dedent => depth -= 1,
                    _ => {}
                }
            }
        }
        value
    }
}
