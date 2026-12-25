use super::Parser;
use crate::ast::{CatchArm, Expr, ExprId, Stmt, StmtId};
use crate::lexer::{TokKind, lex_at};
use crate::span::{Fix, Span};

impl Parser<'_> {
    fn nested_empty_arm_has_sibling(&self, open: usize) -> bool {
        if self.peek(open).kind != TokKind::LBrace || self.peek(open + 1).kind != TokKind::RBrace { return false; }
        let mut i = open + 2;
        while matches!(self.peek(i).kind, TokKind::Newline | TokKind::Semi | TokKind::Comma | TokKind::Doc(_)) { i += 1; }
        !matches!(self.peek(i).kind, TokKind::RBrace | TokKind::Dedent | TokKind::Eof)
    }

    pub(super) fn end_payload(&mut self) {
        if self.at(&TokKind::Comma) {
            self.diags.error("E010", self.cur().span, "an error tag carries one payload, use a tuple for multiple values");
            let mut depth = 0;
            while !self.at_stmt_end() {
                match self.cur().kind {
                    TokKind::LParen => depth += 1,
                    TokKind::RParen if depth == 0 => break,
                    TokKind::RParen => depth -= 1,
                    _ => {}
                }
                self.bump();
            }
            self.eat(&TokKind::RParen);
        } else { self.expect(&TokKind::RParen, "`)`"); }
    }

    pub(super) fn fail_term(&mut self) -> (String, Option<ExprId>) {
        let explicit = self.eat(&TokKind::Fail);
        let (tag, span) = self.expect_ident("error tag");
        if !self.eat(&TokKind::LParen) { return (tag, None); }
        if !explicit {
            self.diags.error_fix("E018", span, "a guard with a payload requires 'else fail tag(value)'",
                Fix { line: 0, at: span.start as usize, old: String::new(), new: "fail ".into() });
        }
        let e = self.with_delim(false, false, Self::parse_expr);
        self.end_payload();
        (tag, Some(e))
    }

    pub(super) fn finish_failure(&mut self, stmt: Stmt, span: Span, value: Option<ExprId>) -> StmtId {
        let id = self.stmt(stmt, span);
        if let Some(e) = value { self.arena.fail_payloads.insert(id, e); }
        id
    }

    pub(super) fn parse_failure(&mut self, start: Span) -> StmtId {
        let (tag, value) = self.fail_term();
        self.finish_failure(Stmt::Fail(tag), start, value)
    }

    pub(super) fn at_inline_catch(&self, i: usize) -> bool {
        !self.no_inline_catch && !self.pending_eq() && self.peek(i).kind == TokKind::Bang && self.catch_head(i + 1, true)
    }

    fn catch_head(&self, mut i: usize, inline: bool) -> bool {
        let mut payload = false;
        let mut count = 0;
        while matches!(self.peek(i).kind, TokKind::Ident(_)) {
            i += 1;
            count += 1;
            if self.peek(i).kind == TokKind::LParen {
                payload = true;
                i += 1;
                if matches!(self.peek(i).kind, TokKind::Ident(_)) {
                    i += 1;
                    if self.peek(i).kind == TokKind::RParen { i += 1; }
                    else { return inline && matches!(self.peek(i).kind, TokKind::Eof | TokKind::Newline); }
                } else { return inline && matches!(self.peek(i).kind, TokKind::Eof | TokKind::Newline); }
            }
            if self.peek(i).kind == TokKind::Pipe && (inline || payload) { i += 1; continue; }
            let grouped = count > 1;
            let bound = self.peek(i).kind == TokKind::As && matches!(self.peek(i + 1).kind, TokKind::Ident(_));
            if bound { i += 2; }
            return match self.peek(i).kind {
                TokKind::Colon => true,
                // A valid format still belongs to a fallback call in `read() catch fallback(n):x`.
                TokKind::Newline if payload || inline && (grouped || bound) => self.format_tail.is_some_and(|(tail, at)| {
                    at == self.peek(i).span.start as usize && (inline || !super::fstr::valid_suffix(tail))
                }),
                // In a comma-free call, `1 !a|b {3}` can be three arguments.
                TokKind::LBrace if inline && !payload => (count == 1 || bound || !self.in_call_arg)
                    && (!self.in_inline_arm || !self.in_call_arg) && self.peek(i).ws_before
                    && (!self.in_inline_arm || self.nested_empty_arm_has_sibling(i)),
                _ => false,
            };
        }
        false
    }

    fn catch_arm(&mut self) -> Option<CatchArm> {
        let mut arm = CatchArm { tags: Vec::new(), bind: None, is_payload: false, body: Vec::new() };
        let mut wildcard = false;
        while self.at_ident() {
            let (tag, span) = self.expect_ident("error tag");
            let name = if self.eat(&TokKind::LParen) {
                if !self.at_ident() {
                    self.diags.error("E010", self.prev_span, "expected a payload binding name followed by '):'");
                    return None;
                }
                let (name, at) = self.expect_ident("payload binding name");
                if !self.eat(&TokKind::RParen) {
                    self.diags.error("E010", at, "expected ')' after the payload binding");
                    return None;
                }
                if name == "_" || tag == "_" {
                    self.diags.error("E116", at, "bind a named tag to a variable or omit the payload binding");
                }
                Some(name)
            } else { None };
            if !arm.tags.is_empty() && arm.bind != name {
                self.diags.error("E116", span, "every grouped tag must bind the same payload name");
            }
            if name.is_some() { arm.bind = name; arm.is_payload = true; }
            if tag == "_" {
                if !wildcard && (!arm.tags.is_empty() || self.at(&TokKind::Pipe)) {
                    self.diags.error("E010", span, "wildcard '_' must stand alone in a catch arm");
                }
                wildcard = true;
                arm.tags.clear();
            } else if !wildcard { arm.tags.push(tag); }
            if !self.eat(&TokKind::Pipe) { break; }
            if !self.at_ident() { self.expect_ident("error tag"); break; }
        }
        if self.eat(&TokKind::As) {
            let (name, at) = self.expect_ident("error tag binding name");
            if arm.is_payload { self.diags.error("E116", at, "choose a payload binding or an 'as' tag binding"); }
            else if name != "_" { arm.bind = Some(name); }
        }
        Some(arm)
    }

    fn parse_catch_block(&mut self) -> Vec<StmtId> {
        if self.at(&TokKind::Colon) && self.peek(1).kind == TokKind::LBrace { self.bump(); }
        self.parse_block()
    }

    // Inside a list, a newline after a colon need not produce an indent token.
    // Wait until the list parser confirms that the next line is another item.
    pub(super) fn note_list_body(&mut self, colon: usize) {
        if self.list_body.0 == self.pos || self.pos <= colon + 1 || !self.cur().nl_before || self.pending_eq() { return; }
        let first = &self.tokens[colon + 1];
        if self.tokens[colon].kind == TokKind::Colon && first.nl_before && first.kind != TokKind::LBrace {
            self.list_body = (self.pos, colon);
        }
    }

    pub(super) fn check_list_item(&mut self) {
        let (end, colon) = self.list_body;
        if self.pos == end && end != 0 {
            self.diags.error("E010", self.tokens[colon].span,
                "ambiguous multiline body in a list, use '{ ... }' for multiple statements or ',' before the next item");
        }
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
                let Some(mut arm) = self.catch_arm() else { break };
                arm.body = self.with_brace(Self::parse_catch_block);
                arms.push(arm);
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
        let mut colon = None;
        let mut arm = if self.at_ident() && self.catch_head(0, false) {
            let Some(mut arm) = self.catch_arm() else { return Vec::new() };
            if let Some(body) = self.format_body() {
                arm.body = body;
                return vec![arm];
            }
            colon = Some(self.pos);
            self.bump();
            arm
        } else { CatchArm { tags: Vec::new(), bind: None, is_payload: false, body: Vec::new() } };
        let pv = self.val_end(); self.set_val_end(0);
        arm.body = self.with_flags(false, false, |p| {
            if p.at(&TokKind::LBrace) { p.with_brace(Self::parse_block) } else { vec![p.parse_stmt()] }
        });
        self.set_val_end(pv);
        if let Some(i) = colon { self.note_list_body(i); }
        vec![arm]
    }

    fn format_body(&mut self) -> Option<Vec<StmtId>> {
        if !self.at(&TokKind::Newline) { return None; }
        let (tail, at) = self.format_tail.take()?;
        let start = self.cur().span;
        let tokens = lex_at(start.file, tail, at, self.diags);
        let mut sub = self.interpolation(&tokens, start);
        let body = sub.parse_block();
        if !matches!(sub.cur().kind, TokKind::Eof | TokKind::Newline) {
            sub.diags.error("E010", sub.cur().span, "unexpected trailing tokens in f-string interpolation");
        }
        Some(body)
    }

    pub(super) fn parse_inline_catch(&mut self, inner: ExprId, start: Span) -> ExprId {
        let mut arms = Vec::new();
        while self.at_inline_catch(0) {
            self.bump();
            let Some(mut arm) = self.catch_arm() else { break };
            let outer = std::mem::replace(&mut self.in_inline_arm, true);
            if outer && !self.in_call_arg && self.nested_empty_arm_has_sibling(0) {
                self.diags.error("E010", self.cur().span,
                    "nested braced error handlers require ':' before '{ ... }' (use '!tag: { ... }')");
            }
            self.no_inline_catch = true;
            arm.body = self.format_body().unwrap_or_else(|| self.parse_catch_block());
            self.no_inline_catch = false;
            self.in_inline_arm = outer;
            arms.push(arm);
        }
        self.expr(Expr::Catch { inner, arms, propagate: true }, start)
    }
}
