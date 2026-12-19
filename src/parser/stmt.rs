use crate::ast::{AssignOp, Expr, ExprId, GuardAction, MatchArm, Pattern, Stmt, StmtId};
use crate::lexer::TokKind;
use crate::span::Span;
use crate::types::is_scalar_type_name;

use super::{BLOCK_OPTS, MATCH_OPTS, Parser, is_upper_ident};

pub(super) type ElifBranch = (Option<String>, ExprId, Vec<StmtId>);

pub(super) struct IfParts {
    pub(super) cond_bind: Option<String>,
    pub(super) cond: ExprId,
    pub(super) then_body: Vec<StmtId>,
    pub(super) elifs: Vec<ElifBranch>,
    pub(super) else_body: Vec<StmtId>,
}

impl Parser<'_> {
    pub(super) fn parse_block(&mut self) -> Vec<StmtId> {
        if !self.enter_nest() { return Vec::new(); }
        let r = self.with_flags(false, false, |p| p.parse_framed(BLOCK_OPTS, |p| Some(p.parse_stmt())));
        self.depth -= 1; r
    }

    pub(super) fn parse_stmt(&mut self) -> StmtId {
        let sp = self.cur().span;
        if !self.enter_nest() { let e = self.expr(Expr::Int(0), sp); return self.stmt(Stmt::Expr(e), sp); }
        let r = self.parse_stmt_inner(); self.depth -= 1; r
    }

    fn parse_stmt_inner(&mut self) -> StmtId {
        let start = self.cur().span;
        match &self.cur().kind {
            TokKind::Return => {
                self.bump();
                let val = self.parse_opt_return_val();
                self.stmt(Stmt::Return(val), start)
            }
            TokKind::Fail => {
                self.bump();
                let (tag, _) = self.expect_ident("error tag");
                self.stmt(Stmt::Fail(tag), start)
            }
            TokKind::Break => {
                self.bump();
                self.stmt(Stmt::Break, start)
            }
            TokKind::Continue => {
                self.bump();
                self.stmt(Stmt::Continue, start)
            }
            TokKind::Defer => {
                self.bump();
                let body = if self.at(&TokKind::LBrace) || self.at(&TokKind::Colon) {
                    self.parse_block()
                } else {
                    vec![self.parse_stmt()]
                };
                self.stmt(Stmt::Defer(body), start)
            }
            TokKind::Trust => {
                self.bump();
                let is_arena = self.eat_arena();
                let body = self.parse_block();
                self.stmt(Stmt::Trust { is_arena, body }, start)
            }
            TokKind::With => {
                self.bump();
                let e = self.parse_expr();
                self.stmt(Stmt::With(e), start)
            }
            TokKind::Use => {
                self.bump();
                let (name, _) = self.expect_ident("variable name");
                self.expect(&TokKind::Eq, "`=`");
                let value = self.parse_bound_value();
                self.stmt(Stmt::UseBind { name, value }, start)
            }
            TokKind::If => self.parse_if(start),
            TokKind::While => self.parse_while(start),
            TokKind::For => self.parse_for(start),
            TokKind::Match => self.parse_match(start),
            _ => self.parse_expr_or_decl_stmt(start),
        }
    }

    fn parse_opt_return_val(&mut self) -> Option<ExprId> {
        let stop = self.at_stmt_end()
            || matches!(self.cur().kind, TokKind::Comma | TokKind::RParen | TokKind::RBrack | TokKind::Else | TokKind::Elif);
        (!stop).then(|| self.parse_bound_value())
    }

    fn eat_guard_else(&mut self) -> bool {
        self.at(&TokKind::Else)
            && !matches!(self.peek(1).kind, TokKind::Colon | TokKind::LBrace)
            && self.eat(&TokKind::Else)
    }

    // x = opt else tag  =>  x = if $v = opt: $v else: fail tag
    pub(super) fn parse_bound_value(&mut self) -> ExprId {
        let start = self.cur().span;
        let cond = self.parse_expr();
        if !self.eat_guard_else() { return cond; }
        let exit = match self.cur().kind {
            TokKind::Return | TokKind::Break | TokKind::Continue | TokKind::Fail => self.parse_stmt(),
            _ => {
                let (tag, sp) = self.expect_ident("error tag");
                self.stmt(Stmt::Fail(tag), sp)
            }
        };
        let v = self.expr(Expr::Ident("$v".into()), start);
        let then_body = vec![self.stmt(Stmt::Expr(v), start)];
        self.expr(Expr::IfExpr {
            cond_bind: Some("$v".into()), cond, then_body, elifs: vec![], else_body: vec![exit],
        }, start)
    }

    fn parse_expr_or_decl_stmt(&mut self, start: Span) -> StmtId {
        if let Some(sid) = self.try_parse_unpack(start) {
            return sid;
        }
        if let Some(sid) = self.try_parse_typed_decl(start) {
            return sid;
        }
        let lhs = self.parse_expr();
        if self.eat(&TokKind::PlusPlus) {
            return self.stmt(Stmt::IncDec { target: lhs, inc: true }, start);
        }
        if self.eat(&TokKind::MinusMinus) {
            return self.stmt(Stmt::IncDec { target: lhs, inc: false }, start);
        }
        if let Some(op) = self.eat_assign_op() {
            let value = self.parse_bound_value();
            return self.stmt(Stmt::Assign { target: lhs, op, value }, start);
        }
        if self.eat_guard_else() {
            let action = if self.eat(&TokKind::Return) {
                GuardAction::Return(self.parse_opt_return_val())
            } else if self.eat(&TokKind::Break) {
                GuardAction::Break
            } else if self.eat(&TokKind::Continue) {
                GuardAction::Continue
            } else {
                self.eat(&TokKind::Fail);
                GuardAction::Fail(self.expect_ident("error tag").0)
            };
            return self.stmt(Stmt::Guard { cond: lhs, action }, start);
        }
        self.stmt(Stmt::Expr(lhs), start)
    }

    fn try_parse_unpack(&mut self, start: Span) -> Option<StmtId> {
        if !self.at_ident() || self.peek(1).kind != TokKind::Comma { return None; }
        let mark = self.save();
        let mut names = Vec::new();
        while self.at_ident() {
            names.push(self.expect_ident("variable name").0);
            if !self.eat(&TokKind::Comma) { break; }
        }
        if names.len() >= 2 && (self.eat(&TokKind::Eq) || self.eat(&TokKind::ColonEq)) {
            let value = self.parse_bound_value();
            return Some(self.stmt(Stmt::Unpack { names, value }, start));
        }
        self.restore(mark);
        None
    }

    /// Parses typed local declarations (`buf byte[4] = [1, 2, 3, 4]`, `x *T = ...`,
    /// `x []u8`, `x ?[]u8`, `x mod.S = ...`, `x Vec<u64>`).
    fn try_parse_typed_decl(&mut self, start: Span) -> Option<StmtId> {
        let TokKind::Ident(s) = &self.cur().kind else { return None };
        if !self.peek(1).ws_before {
            return None;
        }
        let name = s.clone();
        let star_spaced_rhs = self.peek(1).kind == TokKind::Star
            && self.peek(2).ws_before
            && self.peek(2).kind != TokKind::Const;
        let mark = self.save();
        self.bump();
        if !self.starts_explicit_type() {
            self.restore(mark);
            return None;
        }
        let ty = self.parse_type();
        if self.diags.items.len() != mark.diags_len {
            self.restore(mark);
            return None;
        }
        if self.eat(&TokKind::Eq) {
            let value = Some(self.parse_bound_value());
            return Some(self.stmt(Stmt::DeclVar { name, ty, value }, start));
        }
        if !star_spaced_rhs && self.at_stmt_end() {
            return Some(self.stmt(Stmt::DeclVar { name, ty, value: None }, start));
        }
        self.restore(mark);
        None
    }

    fn eat_assign_op(&mut self) -> Option<AssignOp> {
        let op = match self.cur().kind {
            TokKind::Eq | TokKind::ColonEq => AssignOp::Set,
            TokKind::PlusEq => AssignOp::Add,
            TokKind::MinusEq => AssignOp::Sub,
            TokKind::StarEq => AssignOp::Mul,
            TokKind::SlashEq => AssignOp::Div,
            TokKind::PctEq => AssignOp::Rem,
            TokKind::AndEq => AssignOp::And,
            TokKind::OrEq => AssignOp::Or,
            TokKind::CaretEq => AssignOp::Xor,
            TokKind::ShlEq => AssignOp::Shl,
            TokKind::ShrEq => AssignOp::Shr,
            TokKind::QQEq => AssignOp::QQ,
            TokKind::MaxEq => AssignOp::Max,
            TokKind::MinEq => AssignOp::Min,
            _ => return None,
        };
        self.bump();
        Some(op)
    }

    pub(super) fn at_clause_kw(&self, kw: &str, in_body: bool) -> bool {
        if !matches!(&self.cur().kind, TokKind::Ident(s) if s == kw) { return false; }
        if !in_body { return true; }
        match &self.peek(1).kind {
            TokKind::Ident(s) => !is_scalar_type_name(s) && (!is_upper_ident(s) || (!matches!(
                self.peek(2).kind,
                TokKind::Eq | TokKind::ColonEq | TokKind::Newline | TokKind::Semi
                    | TokKind::Dedent | TokKind::RBrace | TokKind::Eof | TokKind::LBrack
            ) && !(self.peek(2).kind == TokKind::Lt && !self.peek(2).ws_before))),
            TokKind::Int(_) | TokKind::Float(_) | TokKind::Char(_) | TokKind::Str(_) | TokKind::FStr(_)
            | TokKind::True | TokKind::False | TokKind::None | TokKind::Bang | TokKind::Tilde => true,
            TokKind::LParen => self.peek(1).ws_before,
            TokKind::Minus => self.peek(1).ws_before && !self.peek(2).ws_before,
            TokKind::Star => !self.peek(2).ws_before
                && !matches!(&self.peek(2).kind, TokKind::Ident(s) if is_scalar_type_name(s) || is_upper_ident(s)),
            _ => false,
        }
    }

    /// True on `as <ident>` immediately before `:`, `{`, or `inv` where `<ident>` is a binding variable.
    pub(super) fn at_cond_as_bind(&self) -> bool {
        self.at(&TokKind::As)
            && matches!(
                &self.peek(1).kind,
                TokKind::Ident(s) if !is_scalar_type_name(s) && !is_upper_ident(s)
            )
            && (matches!(self.peek(2).kind, TokKind::Colon | TokKind::LBrace)
                || matches!(&self.peek(2).kind, TokKind::Ident(s) if s == "inv"))
    }

    fn parse_cond_maybe_bind(&mut self) -> (Option<String>, ExprId) {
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

    pub(super) fn parse_if_parts(&mut self) -> IfParts {
        self.bump();
        let (cond_bind, cond) = self.parse_cond_maybe_bind();
        let then_body = self.parse_block();
        let (mut elifs, mut else_body) = (Vec::new(), Vec::new());
        loop {
            let saved = self.save();
            self.skip_nl();
            if self.eat(&TokKind::Elif) {
                let (b, c) = self.parse_cond_maybe_bind();
                elifs.push((b, c, self.parse_block()));
            } else if self.eat(&TokKind::Else) {
                else_body = self.parse_block();
                break;
            } else {
                self.restore(saved);
                break;
            }
        }
        IfParts { cond_bind, cond, then_body, elifs, else_body }
    }

    pub(super) fn eat_arena(&mut self) -> bool {
        if matches!(&self.cur().kind, TokKind::Ident(s) if s == "arena") { self.bump(); true } else { false }
    }

    fn parse_if(&mut self, start: Span) -> StmtId {
        let p = self.parse_if_parts();
        self.stmt(Stmt::If { cond_bind: p.cond_bind, cond: p.cond, then_body: p.then_body, elifs: p.elifs, else_body: p.else_body }, start)
    }

    fn parse_loop_body(&mut self) -> (Vec<ExprId>, Vec<StmtId>) {
        let mut invs = Vec::new();
        while self.at_clause_kw("inv", false) {
            self.bump();
            invs.push(self.parse_expr());
        }
        let mut started = false;
        let body = self.with_flags(false, false, |p| {
            p.parse_framed(BLOCK_OPTS, |p| {
                if !started && p.at_clause_kw("inv", true) {
                    p.bump();
                    invs.push(p.parse_expr());
                    return None;
                }
                started = true;
                Some(p.parse_stmt())
            })
        });
        (invs, body)
    }

    fn parse_while(&mut self, start: Span) -> StmtId {
        self.bump();
        let (bind, cond) = self.parse_cond_maybe_bind();
        let (invs, body) = self.parse_loop_body();
        self.stmt(Stmt::While { bind, cond, invs, body }, start)
    }

    fn parse_for(&mut self, start: Span) -> StmtId {
        self.bump();
        let (first, fsp) = self.expect_ident("loop variable");
        let inc0 = self.eat(&TokKind::DotDotEq);
        if inc0 || self.eat(&TokKind::DotDot) {
            let zero = self.arena.expr(Expr::Int(0), fsp);
            let end = self.parse_expr();
            let (invs, body) = self.parse_loop_body();
            return self.stmt(Stmt::ForRange { var: first, start: zero, end, inclusive: inc0, invs, body }, start);
        }
        let (idx_var, var) = if self.eat(&TokKind::Comma) {
            (Some(first), self.expect_ident("loop variable").0)
        } else {
            (None, first)
        };
        self.expect(&TokKind::In, "`in`, `,`, or `..`");
        let iter = self.parse_expr();
        if idx_var.is_none() {
            let inc = self.eat(&TokKind::DotDotEq);
            if inc || self.eat(&TokKind::DotDot) {
                let end = self.parse_expr();
                let (invs, body) = self.parse_loop_body();
                return self.stmt(Stmt::ForRange { var, start: iter, end, inclusive: inc, invs, body }, start);
            }
        }
        let filter = self.eat(&TokKind::If).then(|| self.parse_expr());
        let (invs, body) = self.parse_loop_body();
        self.stmt(Stmt::ForIter { idx_var, var, iter, filter, invs, body }, start)
    }

    pub(super) fn parse_match_parts(&mut self) -> (ExprId, Vec<MatchArm>) {
        self.bump();
        let scrut = self.parse_expr();
        let arms = self.with_flags(false, false, |p| {
            p.parse_framed(MATCH_OPTS, |p| Some(p.parse_match_arm()))
        });
        (scrut, arms)
    }

    pub(super) fn parse_match(&mut self, start: Span) -> StmtId {
        let (scrut, arms) = self.parse_match_parts();
        self.stmt(Stmt::Match { scrut, arms }, start)
    }

    fn at_match_brace_block(&self) -> bool {
        if !self.at(&TokKind::Colon) || self.peek(1).kind != TokKind::LBrace { return false; }
        let mut i = 2;
        while matches!(self.peek(i).kind, TokKind::Newline | TokKind::Semi | TokKind::Doc(_)) { i += 1; }
        if matches!(self.peek(i).kind, TokKind::RBrace | TokKind::Return | TokKind::Break | TokKind::Continue
            | TokKind::Fail | TokKind::Defer | TokKind::With | TokKind::Use | TokKind::While | TokKind::For) { return true; }
        let mut depth = 0u32;
        loop {
            match self.peek(i).kind {
                TokKind::Eof => return false,
                TokKind::LBrace => depth += 1,
                TokKind::RBrace if depth == 0 => return false,
                TokKind::RBrace => depth -= 1,
                TokKind::Semi | TokKind::ColonEq | TokKind::PlusPlus | TokKind::MinusMinus | TokKind::PlusEq
                | TokKind::MinusEq | TokKind::StarEq | TokKind::SlashEq | TokKind::PctEq | TokKind::AndEq
                | TokKind::OrEq | TokKind::CaretEq | TokKind::ShlEq | TokKind::ShrEq | TokKind::QQEq if depth == 0 => return true,
                _ => {}
            }
            i += 1;
        }
    }

    fn parse_match_arm(&mut self) -> MatchArm {
        let asp = self.cur().span;
        let pat = self.parse_pattern();
        let body = if self.eat(&TokKind::FatArrow) {
            if self.at(&TokKind::LBrace) { self.parse_block() } else { vec![self.parse_stmt()] }
        } else {
            if self.at_match_brace_block() { self.bump(); }
            self.parse_block()
        };
        MatchArm { pat, body, span: self.span_from(asp) }
    }

    fn parse_pattern(&mut self) -> Pattern {
        let mut items = vec![self.parse_single_pattern()];
        while self.eat(&TokKind::Pipe) || self.eat(&TokKind::Comma) {
            items.push(self.parse_single_pattern());
        }
        if items.len() == 1 { items.pop().unwrap() } else { Pattern::Or(items) }
    }

    fn parse_range_bound(&mut self) -> Option<i128> {
        match &self.cur().kind {
            TokKind::Int(v) => { let v = i128::from(*v); self.bump(); Some(v) }
            TokKind::Minus => {
                self.bump();
                if let TokKind::Int(v) = self.cur().kind { self.bump(); Some(-i128::from(v)) } else {
                    self.diags.error("E017", self.cur().span, "expected integer after `-` in range pattern");
                    None
                }
            }
            TokKind::Char(c) => { let c = i128::from(*c); self.bump(); Some(c) }
            _ => {
                self.diags.error("E017", self.cur().span, "expected integer or char upper bound in range pattern");
                None
            }
        }
    }

    fn parse_single_pattern(&mut self) -> Pattern {
        let pat = match &self.cur().kind {
            TokKind::Ident(s) if s == "_" => { self.bump(); Pattern::Wild }
            TokKind::Int(v) => { let v = i128::from(*v); self.bump(); Pattern::Int(v) }
            TokKind::Minus => {
                self.bump();
                if let TokKind::Int(v) = self.cur().kind { self.bump(); Pattern::Int(-i128::from(v)) } else {
                    self.diags.error("E017", self.cur().span, "expected integer after `-` in pattern");
                    Pattern::Wild
                }
            }
            TokKind::Char(c) => { let c = *c; self.bump(); Pattern::Char(c) }
            TokKind::Str(b) => { let b = b.clone(); self.bump(); Pattern::Str(b) }
            TokKind::Dot => {
                self.bump();
                let (name, _) = self.expect_ident("variant");
                Pattern::Variant { name, dot: true, binds: self.parse_pat_binds() }
            }
            TokKind::Ident(s) => {
                let mut name = s.clone();
                self.bump();
                if self.eat(&TokKind::Dot) {
                    name.push('.');
                    name.push_str(&self.expect_ident("variant").0);
                }
                Pattern::Variant { name, dot: false, binds: self.parse_pat_binds() }
            }
            _ => {
                self.diags.error("E017", self.cur().span, "expected match pattern");
                self.bump();
                Pattern::Wild
            }
        };
        if let Some(lo) = match pat { Pattern::Int(v) => Some(v), Pattern::Char(c) => Some(i128::from(c)), _ => None } {
            let inc = self.eat(&TokKind::DotDotEq);
            if inc || self.eat(&TokKind::DotDot) {
                return self.parse_range_bound().map_or(Pattern::Wild, |hi| Pattern::Range { lo, hi, inclusive: inc });
            }
        }
        pat
    }

    fn parse_pat_binds(&mut self) -> Vec<String> {
        if !self.eat(&TokKind::LParen) { return Vec::new(); }
        let binds = self.parse_csv(&TokKind::RParen, |p| { let (b, _) = p.expect_ident("binding name"); (!b.is_empty()).then_some(b) });
        self.expect(&TokKind::RParen, "`)`");
        binds
    }
}
