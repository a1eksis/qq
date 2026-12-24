use super::Parser;
use crate::ast::{CatchArm, Expr, ExprId, StmtId};
use crate::lexer::{TokKind, lex_at};
use crate::span::Span;

impl Parser<'_> {
    fn nested_empty_arm_has_sibling(&self, open: usize) -> bool {
        if self.peek(open).kind != TokKind::LBrace || self.peek(open + 1).kind != TokKind::RBrace { return false; }
        let mut i = open + 2;
        while matches!(self.peek(i).kind, TokKind::Newline | TokKind::Semi | TokKind::Comma | TokKind::Doc(_)) { i += 1; }
        !matches!(self.peek(i).kind, TokKind::RBrace | TokKind::Dedent | TokKind::Eof)
    }

    pub(super) fn at_inline_catch(&self, mut i: usize) -> bool {
        if self.no_inline_catch || self.pending_eq() || self.peek(i).kind != TokKind::Bang { return false; }
        let first = i;
        while matches!(self.peek(i + 1).kind, TokKind::Ident(_)) {
            if self.peek(i + 2).kind == TokKind::Pipe { i += 2; continue; }
            let mut end = i + 2;
            let bound = self.peek(end).kind == TokKind::As && matches!(self.peek(end + 1).kind, TokKind::Ident(_));
            if bound { end += 2; }
            return match self.peek(end).kind {
                TokKind::Colon => true,
                TokKind::Newline if i > first || bound => self.format_tail.is_some_and(|(_, at)| at == self.peek(end).span.start as usize),
                // In a comma-free call, `1 !a|b {3}` can be three arguments.
                TokKind::LBrace => (i == first || bound || !self.in_call_arg)
                    && (!self.in_inline_arm || !self.in_call_arg) && self.peek(end).ws_before
                    && (!self.in_inline_arm || self.nested_empty_arm_has_sibling(end)),
                _ => false,
            };
        }
        false
    }

    fn parse_catch_bind(&mut self) -> Option<String> {
        if !self.eat(&TokKind::As) { return None; }
        let (name, _) = self.expect_ident("error tag binding name");
        (name != "_").then_some(name)
    }

    fn at_single_catch_head(&self) -> bool {
        if !self.at_ident() { return false; }
        let k1 = self.peek(1).kind.clone();
        k1 == TokKind::Colon || (k1 == TokKind::As && matches!(self.peek(2).kind, TokKind::Ident(_)) && self.peek(3).kind == TokKind::Colon)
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
                let (tags, bind) = if self.at_ident() { (self.parse_catch_tags(), self.parse_catch_bind()) } else { (Vec::new(), None) };
                let body = self.with_brace(Self::parse_catch_block);
                arms.push(CatchArm { tags, bind, body });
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
        let (tags, bind) = if self.at_single_catch_head() {
            let tags = self.parse_catch_tags();
            let bind = self.parse_catch_bind();
            self.bump(); // colon
            (tags, bind)
        } else { (Vec::new(), None) };
        let pv = self.val_end(); self.set_val_end(0);
        let body = self.with_flags(false, false, |p| {
            if p.at(&TokKind::LBrace) { p.with_brace(Self::parse_block) } else { vec![p.parse_stmt()] }
        });
        self.set_val_end(pv);
        vec![CatchArm { tags, bind, body }]
    }

    pub(super) fn parse_inline_catch(&mut self, inner: ExprId, start: Span) -> ExprId {
        let mut arms = Vec::new();
        while self.at_inline_catch(0) {
            self.bump();
            let tags = self.parse_catch_tags();
            let bind = self.parse_catch_bind();
            let outer = std::mem::replace(&mut self.in_inline_arm, true);
            if outer && !self.in_call_arg && self.nested_empty_arm_has_sibling(0) {
                self.diags.error("E010", self.cur().span,
                    "nested braced error handlers require ':' before '{ ... }' (use '!tag: { ... }')");
            }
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
            arms.push(CatchArm { tags, bind, body });
        }
        self.expr(Expr::Catch { inner, arms, propagate: true }, start)
    }
}
