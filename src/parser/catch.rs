use super::Parser;
use crate::ast::{CatchArm, Expr, ExprId, StmtId};
use crate::lexer::{TokKind, lex_at};
use crate::span::Span;

impl Parser<'_> {
    pub(super) fn at_inline_catch(&self, mut i: usize) -> bool {
        if self.no_inline_catch || self.pending_eq() || self.peek(i).kind != TokKind::Bang { return false; }
        let first = i;
        while matches!(self.peek(i + 1).kind, TokKind::Ident(_)) {
            match self.peek(i + 2).kind {
                TokKind::Pipe => i += 2,
                TokKind::Colon => return true,
                TokKind::Newline if i > first => return self.format_tail.is_some_and(|(_, at)| at == self.peek(i + 2).span.start as usize),
                // In a comma-free call, `1 !a|b {3}` can be three arguments.
                TokKind::LBrace => return (i == first || !self.in_call_arg) && !self.in_inline_arm,
                _ => return false,
            }
        }
        false
    }

    fn parse_catch_tags(&mut self) -> Vec<String> {
        let mut tags = Vec::new();
        let mut wildcard = false;
        loop {
            let (tag, span) = self.expect_ident("error tag");
            if tag == "_" {
                if !wildcard && (!tags.is_empty() || self.at(&TokKind::Pipe)) {
                    self.diags.error("E010", span, "wildcard '_' must stand alone in a catch arm");
                }
                // Recover as a wildcard to avoid a secondary unhandled-error diagnostic.
                wildcard = true;
                tags.clear();
            } else if !wildcard {
                tags.push(tag);
            }
            if !self.eat(&TokKind::Pipe) { return tags; }
        }
    }

    fn parse_catch_block(&mut self) -> Vec<StmtId> {
        if self.at(&TokKind::Colon) && self.peek(1).kind == TokKind::LBrace { self.bump(); }
        self.parse_block()
    }

    pub(super) fn parse_catch_arms(&mut self) -> Vec<CatchArm> {
        if self.eat(&TokKind::LBrace) {
            self.brace_depth += 1;
            let (mut arms, pi) = (Vec::new(), self.in_inline_if());
            let outer = std::mem::take(&mut self.no_inline_catch);
            self.set_in_inline_if(false);
            while !matches!(self.cur().kind, TokKind::RBrace | TokKind::Eof) {
                self.skip_nl_and_docs();
                if matches!(self.cur().kind, TokKind::RBrace | TokKind::Eof) { break; }
                let before = self.pos;
                let tags = if self.at_ident() { self.parse_catch_tags() } else { Vec::new() };
                let body = self.with_brace(Self::parse_catch_block);
                arms.push(CatchArm { tags, body });
                self.eat(&TokKind::Semi); self.eat(&TokKind::Comma);
                if self.pos == before { self.bump(); }
            }
            self.set_in_inline_if(pi);
            self.no_inline_catch = outer;
            self.brace_depth -= 1;
            self.expect(&TokKind::RBrace, "`}`");
            return arms;
        }
        // In `xs[f() catch lo | mask:end]`, the pipe belongs to the fallback expression.
        let tags = if self.at_ident() && self.peek(1).kind == TokKind::Colon {
            let tags = self.parse_catch_tags();
            self.bump(); // colon
            tags
        } else { Vec::new() };
        let pv = self.val_end(); self.set_val_end(0);
        let body = self.with_flags(false, false, |p| {
            if p.at(&TokKind::LBrace) { p.with_brace(Self::parse_block) } else { vec![p.parse_stmt()] }
        });
        self.set_val_end(pv);
        vec![CatchArm { tags, body }]
    }

    pub(super) fn parse_inline_catch(&mut self, inner: ExprId, start: Span) -> ExprId {
        let mut arms = Vec::new();
        while self.at_inline_catch(0) {
            self.bump();
            let tags = self.parse_catch_tags();
            let outer = std::mem::replace(&mut self.in_inline_arm, true);
            self.no_inline_catch = true;
            let body = if self.at(&TokKind::Newline) && let Some((tail, at)) = self.format_tail.take() {
                let tokens = lex_at(start.file, tail, at, self.diags);
                let mut sub = self.interpolation(&tokens, start);
                let body = sub.parse_block();
                if !matches!(sub.cur().kind, TokKind::Eof | TokKind::Newline) {
                    sub.diags.error("E010", sub.cur().span, "unexpected trailing tokens in f-string interpolation");
                }
                body
            } else { self.parse_catch_block() };
            self.no_inline_catch = false;
            self.in_inline_arm = outer;
            arms.push(CatchArm { tags, body });
        }
        self.expr(Expr::Catch { inner, arms, propagate: true }, start)
    }
}
