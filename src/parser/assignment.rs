use crate::ast::{AssignOp, Expr, ExprId, Stmt, StmtId};
use crate::lexer::TokKind;
use crate::span::Span;

use super::Parser;

impl Parser<'_> {
    pub(super) fn try_parse_unpack(&mut self, start: Span) -> Option<StmtId> {
        if !self.at_ident() || self.peek(1).kind != TokKind::Comma { return None; }
        let mark = self.save();
        let mut names = Vec::new();
        while self.at_ident() {
            names.push(self.expect_ident("variable name").0);
            if !self.eat(&TokKind::Comma) { break; }
        }
        if names.len() >= 2 && (self.eat(&TokKind::Eq) || self.eat(&TokKind::ColonEq)) {
            let value = self.parse_assigned_value();
            return Some(self.stmt(Stmt::Unpack { names, value, shadow: false }, start));
        }
        self.restore(mark);
        None
    }

    /// Parses typed local declarations (`buf byte[4] = [1, 2, 3, 4]`, `x *T = ...`,
    /// `x []u8`, `x ?[]u8`, `x mod.S = ...`, `x Vec<u64>`).
    pub(super) fn try_parse_typed_decl(&mut self, start: Span, scoped: bool) -> Option<StmtId> {
        let TokKind::Ident(s) = &self.cur().kind else { return None };
        if !self.peek(1).ws_before { return None; }
        let name = s.clone();
        let star_spaced_rhs = self.peek(1).kind == TokKind::Star
            && self.peek(2).ws_before
            && self.peek(2).kind != TokKind::Const;
        let mark = self.save();
        self.bump();
        if !self.starts_explicit_type() { self.restore(mark); return None; }
        let ty = self.parse_type();
        if self.diags.items.len() != mark.diags_len { self.restore(mark); return None; }
        if self.eat(&TokKind::Eq) {
            let value = Some(self.parse_assigned_value());
            return Some(self.stmt(Stmt::DeclVar { name, ty, value }, start));
        }
        if !scoped && !star_spaced_rhs && self.at_stmt_end() {
            return Some(self.stmt(Stmt::DeclVar { name, ty, value: None }, start));
        }
        self.restore(mark);
        None
    }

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
