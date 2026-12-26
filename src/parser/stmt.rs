use crate::ast::{Expr, ExprId, GuardAction, MatchArm, Pattern, Stmt, StmtId};
use crate::lexer::TokKind;
use crate::span::Span;
use crate::types::is_scalar_type_name;

use super::{BLOCK_OPTS, FrameOpts, IF_BLOCK_OPTS, IF_VAL_OPTS, MATCH_OPTS, MAX_NEST, Parser, VAL_BLOCK_OPTS, is_upper_ident};

pub(super) type ElifBranch = (Option<String>, ExprId, Vec<StmtId>);

pub(super) struct IfParts {
    pub(super) cond_bind: Option<String>,
    pub(super) cond: ExprId,
    pub(super) then_body: Vec<StmtId>,
    pub(super) elifs: Vec<ElifBranch>,
    pub(super) else_body: Vec<StmtId>,
}

impl Parser<'_> {
    pub(super) fn parse_block(&mut self) -> Vec<StmtId> { self.parse_block_in(false, false) }

    pub(super) fn parse_block_in(&mut self, val_block: bool, if_branch: bool) -> Vec<StmtId> {
        let opts = match (val_block, if_branch) {
            (true, true) => IF_VAL_OPTS, (true, false) => VAL_BLOCK_OPTS,
            (false, true) => IF_BLOCK_OPTS, (false, false) => BLOCK_OPTS,
        };
        self.parse_body(opts, |p| Some(p.parse_stmt()))
    }

    pub(super) fn parse_body(&mut self, opts: FrameOpts, next: impl FnMut(&mut Self) -> Option<StmtId>) -> Vec<StmtId> {
        if !self.enter_nest() { return Vec::new(); }
        if self.at_brace_block(false) { self.remove_block_colon(); }
        let inline = opts.fn_body && self.at(&TokKind::Colon) && self.peek(1).kind != TokKind::Newline;
        let body = self.with_flags(false, false, |p| p.parse_framed(opts, next));
        if inline && !self.at_stmt_end() { self.recover_bool_tail(true); }
        self.depth -= 1;
        body
    }

    pub(super) fn parse_stmt(&mut self) -> StmtId {
        let sp = self.cur().span;
        if !self.enter_nest() { let e = self.expr(Expr::Int(0), sp); return self.stmt(Stmt::Expr(e), sp); }
        let r = self.parse_stmt_inner(); self.depth -= 1; r
    }

    // Keep grouped expressions and pointer access in `with` scopes, including `with(x)`.
    fn stmt_kind(&self, i: usize) -> &TokKind {
        let k = &self.peek(i).kind;
        let TokKind::Ident(s) = k else { return k };
        match (s.as_str(), &self.peek(i + 1).kind) {
            ("use", TokKind::Ident(_)) if self.peek(i + 2).kind == TokKind::Eq || !self.starts_type_at(self.pos + i + 1) => &TokKind::Use,
            ("with", TokKind::LBrack) if self.peek(i + 1).ws_before => &TokKind::With,
            ("with", TokKind::LParen) if self.peek(i + 2).kind != TokKind::RParen => &TokKind::With,
            ("with", TokKind::Amp | TokKind::Star) if !matches!(self.peek(i + 2).kind, TokKind::Int(_) | TokKind::Float(_) | TokKind::Char(_)) => &TokKind::With,
            ("with", TokKind::Ident(_) | TokKind::If | TokKind::Match | TokKind::Trust | TokKind::LBrace) => &TokKind::With,
            _ => k,
        }
    }

    fn parse_stmt_inner(&mut self) -> StmtId {
        let start = self.cur().span;
        match self.stmt_kind(0) {
            TokKind::Return => { self.bump(); let val = self.parse_opt_return_val(); self.stmt(Stmt::Return(val), start) }
            TokKind::Fail => self.parse_failure(start),
            TokKind::Break => { self.bump(); self.stmt(Stmt::Break, start) }
            TokKind::Continue => { self.bump(); self.stmt(Stmt::Continue, start) }
            TokKind::Defer => {
                self.bump();
                let body = if self.at(&TokKind::LBrace) || self.at(&TokKind::Colon) { self.parse_block() } else {
                    let pv = self.val_end(); self.set_val_end(0); let s = self.parse_stmt(); self.set_val_end(pv); vec![s]
                };
                self.stmt(Stmt::Defer(body), start)
            }
            TokKind::Trust => if self.trust_has_expr_cont() { self.parse_expr_or_decl_stmt(start, false) } else { self.bump(); let is_arena = self.eat_arena(); let body = self.parse_block(); self.stmt(Stmt::Trust { is_arena, body }, start) }
            TokKind::With => self.parse_expr_or_decl_stmt(start, true),
            TokKind::Use => self.parse_use(start),
            TokKind::If => self.parse_if(start),
            TokKind::While => self.parse_while(start),
            TokKind::For => self.parse_for(start),
            TokKind::Match => self.parse_match_in(start, false),
            _ => self.parse_expr_or_decl_stmt(start, false),
        }
    }

    fn parse_use(&mut self, start: Span) -> StmtId {
        self.bump();
        let (name, _) = self.expect_ident("variable name");
        if !self.eat(&TokKind::Eq) {
            let mark = self.save();
            let annotation = self.cur().span;
            // Bound speculative parsing to a short annotation on the current line.
            let tokens = self.tokens;
            let len = tokens.iter().skip(self.pos).take(64)
                .take_while(|t| !t.nl_before && !matches!(t.kind, TokKind::Newline | TokKind::Semi)).count();
            self.tokens = &tokens[..self.pos + len];
            if self.depth < MAX_NEST / 2 && self.starts_explicit_type() { self.parse_type(); }
            let hint = self.diags.items.len() == mark.diags_len && self.eat(&TokKind::Eq);
            self.tokens = tokens;
            if hint {
                self.diags.error("E010", annotation, "'use name = value' infers its type. For a record, write 'use name = Type{field=value}'");
            } else {
                self.restore(mark);
                self.expect(&TokKind::Eq, "`=`");
            }
        }
        let value = self.parse_assigned_value();
        self.stmt(Stmt::UseBind { name, value }, start)
    }

    fn parse_opt_return_val(&mut self) -> Option<ExprId> {
        let stop = self.at_stmt_end() || matches!(self.cur().kind, TokKind::Comma | TokKind::RParen | TokKind::RBrack | TokKind::Else | TokKind::Elif);
        (!stop).then(|| self.parse_bound_value())
    }
    fn at_else_if(&self) -> bool { self.at(&TokKind::Else) && self.peek(1).kind == TokKind::If && !self.peek(1).nl_before }
    fn eat_guard_else(&mut self) -> bool {
        self.at(&TokKind::Else) && self.peek(1).kind != TokKind::Colon
            && !(self.in_inline_if() && (self.peek(1).kind == TokKind::LBrace || self.at_else_if())) && self.eat(&TokKind::Else)
    }

    fn at_val_tail(&self) -> bool {
        let ve = self.val_end();
        if ve == 0 { return false; }
        if ve == 3 { return true; }
        let mut i = 0;
        while matches!(self.peek(i).kind, TokKind::Newline | TokKind::Semi | TokKind::Doc(_)) { i += 1; }
        if ve == 1 { matches!(self.peek(i).kind, TokKind::RBrace | TokKind::Eof) }
        else { matches!(self.peek(i).kind, TokKind::Dedent | TokKind::Eof) }
    }

    fn expr_terminates(&self, eid: ExprId) -> bool {
        match self.arena.get_expr(eid).0 {
            Expr::Call { callee, args, .. } => match self.arena.get_expr(*callee).0 {
                Expr::Ident(s) if s == "trap" || s == "exit" => true,
                Expr::Ident(s) if s == "assert" => args.len() == 1 && args[0].name.is_none() && matches!(self.arena.get_expr(args[0].value).0, Expr::Bool(false)),
                _ => false,
            },
            Expr::IfExpr { then_body, elifs, else_body, .. } => !else_body.is_empty() && self.block_terminates(then_body) && self.block_terminates(else_body) && elifs.iter().all(|(_, _, b)| self.block_terminates(b)),
            Expr::MatchExpr { arms, .. } => !arms.is_empty() && arms.iter().all(|a| self.block_terminates(&a.body)),
            Expr::Trust { body, .. } => self.block_terminates(body),
            _ => false,
        }
    }

    fn block_terminates(&self, stmts: &[StmtId]) -> bool {
        stmts.iter().rev().any(|&sid| match self.arena.get_stmt(sid).0 {
            Stmt::Return(_) | Stmt::Fail(_) | Stmt::Break | Stmt::Continue => true,
            Stmt::Expr(e) => self.expr_terminates(*e),
            Stmt::Trust { body, .. } => self.block_terminates(body),
            Stmt::If { then_body, elifs, else_body, .. } => !else_body.is_empty() && self.block_terminates(then_body) && self.block_terminates(else_body) && elifs.iter().all(|(_, _, b)| self.block_terminates(b)),
            Stmt::Match { arms, .. } => !arms.is_empty() && arms.iter().all(|a| self.block_terminates(&a.body)),
            _ => false,
        })
    }

    fn wrap_opt_else(&mut self, cond: ExprId, else_body: Vec<StmtId>, start: Span) -> ExprId {
        let v = self.expr(Expr::Ident("$v".into()), start);
        let then_body = vec![self.stmt(Stmt::Expr(v), start)];
        self.expr(Expr::IfExpr { cond_bind: Some("$v".into()), cond, then_body, elifs: vec![], else_body }, start)
    }

    pub(super) fn parse_bound_value(&mut self) -> ExprId {
        let start = self.cur().span;
        let cond = self.parse_expr();
        let indented = self.at(&TokKind::Else) && !self.in_inline_if() && self.peek(1).kind == TokKind::Colon
            && self.peek(2).kind == TokKind::Newline && self.peek(3).kind == TokKind::Indent;
        if indented { self.bump(); } else if !self.eat_guard_else() { self.check_stmt_trailing_habit(); return cond; }
        let else_body = if indented || self.at(&TokKind::LBrace) {
            let esp = self.cur().span; let body = self.parse_block();
            if body.is_empty() { self.diags.error("E018", esp, "guard 'else' block cannot be empty"); }
            body
        } else if let Some(exit) = self.try_parse_else_trap() { vec![exit] } else {
            let exit = match self.cur().kind {
                TokKind::Return | TokKind::Break | TokKind::Continue => self.parse_stmt(),
                _ => self.parse_failure(self.cur().span),
            };
            vec![exit]
        };
        self.wrap_opt_else(cond, else_body, start)
    }

    fn parse_expr_or_decl_stmt(&mut self, mut start: Span, scoped: bool) -> StmtId {
        if !scoped && let Some(done) = self.strip_local_prefix(&mut start) { return done; }
        if let Some(sid) = self.try_parse_unpack(start) { return sid; }
        if let Some(sid) = self.try_parse_typed_decl(start, scoped) { return sid; }
        if scoped { self.bump(); let e = self.parse_expr(); return self.stmt(Stmt::With(e), start); }
        let lhs = self.parse_expr();
        if self.eat(&TokKind::PlusPlus) { return self.stmt(Stmt::IncDec { target: lhs, inc: true }, start); }
        if self.eat(&TokKind::MinusMinus) { return self.stmt(Stmt::IncDec { target: lhs, inc: false }, start); }
        if let Some((op, value)) = self.parse_assignment() {
            return self.stmt(Stmt::Assign { target: lhs, op, value }, start);
        }
        if self.eat_guard_else() {
            let esp = self.cur().span;
            if self.at(&TokKind::LBrace) {
                let body = self.parse_block();
                if self.at_val_tail() {
                    if body.is_empty() { self.diags.error("E018", esp, "guard 'else' block cannot be empty"); }
                    let e = self.wrap_opt_else(lhs, body, start);
                    return self.stmt(Stmt::Expr(e), start);
                }
                if !self.block_terminates(&body) { self.diags.error("E018", esp, "guard 'else' block must exit via return, fail, break, or continue"); }
                return self.stmt(Stmt::If { cond_bind: None, cond: lhs, then_body: vec![], elifs: vec![], else_body: body }, start);
            }
            if let Some(exit) = self.try_parse_else_trap() {
                if self.at_val_tail() { let e = self.wrap_opt_else(lhs, vec![exit], start); return self.stmt(Stmt::Expr(e), start); }
                return self.stmt(Stmt::If { cond_bind: None, cond: lhs, then_body: vec![], elifs: vec![], else_body: vec![exit] }, start);
            }
            let mut payload = None;
            let action = if self.eat(&TokKind::Return) { GuardAction::Return(self.parse_opt_return_val()) }
                else if self.eat(&TokKind::Break) { GuardAction::Break }
                else if self.eat(&TokKind::Continue) { GuardAction::Continue }
                else { let (tag, value) = self.fail_term(); payload = value; GuardAction::Fail(tag) };
            if self.at_val_tail() {
                let exit = match action {
                    GuardAction::Return(v) => self.stmt(Stmt::Return(v), esp),
                    GuardAction::Break => self.stmt(Stmt::Break, esp),
                    GuardAction::Continue => self.stmt(Stmt::Continue, esp),
                    GuardAction::Fail(t) => self.finish_failure(Stmt::Fail(t), esp, payload),
                };
                let e = self.wrap_opt_else(lhs, vec![exit], start);
                return self.stmt(Stmt::Expr(e), start);
            }
            return self.finish_failure(Stmt::Guard { cond: lhs, action }, start, payload);
        }
        self.check_stmt_trailing_habit();
        self.stmt(Stmt::Expr(lhs), start)
    }

    pub(super) fn at_clause_kw(&self, kw: &str, in_body: bool) -> bool {
        if self.pending_eq() || !matches!(&self.cur().kind, TokKind::Ident(s) if s == kw) { return false; }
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

    pub(super) fn parse_if_parts(&mut self, val_block: bool) -> IfParts {
        let body = |p: &mut Self, branch| {
            if !val_block && (branch == TokKind::If && p.unpaired_block() || p.at_brace_block(false)) {
                p.bump();
            }
            p.parse_block_in(val_block, branch != TokKind::Else)
        };
        let nested = self.in_inline_if();
        self.bump();
        // The condition ends at its block, even inside a call argument.
        let (cond_bind, cond) = self.with_delim(false, false, Self::parse_cond_maybe_bind);
        if let Some((then_body, else_body)) = self.recover_inline_else(val_block) {
            return IfParts { cond_bind, cond, then_body, elifs: Vec::new(), else_body };
        }
        let then_body = body(self, TokKind::If);
        let (mut elifs, mut else_body) = (Vec::new(), Vec::new());
        loop {
            if nested && self.pos > 0 && self.tokens[self.pos - 1].kind == TokKind::Dedent { break; }
            let saved = self.save(); if !nested { self.skip_nl(); }
            let typo = self.at_else_if(); if typo || self.eat(&TokKind::Elif) {
                if typo { self.bump(); let sp = self.bump().span; self.diags.error("E010", sp, "write 'elif' for this branch"); }
                let (b, c) = self.with_delim(false, false, Self::parse_cond_maybe_bind);
                elifs.push((b, c, body(self, TokKind::Elif)));
            } else if self.eat(&TokKind::Else) {
                else_body = body(self, TokKind::Else);
                break;
            } else { self.restore(saved); break; }
        }
        IfParts { cond_bind, cond, then_body, elifs, else_body }
    }

    pub(super) fn eat_arena(&mut self) -> bool {
        if matches!(&self.cur().kind, TokKind::Ident(s) if s == "arena") { self.bump(); true } else { false }
    }

    fn parse_if(&mut self, start: Span) -> StmtId {
        let p = self.parse_if_parts(false);
        self.stmt(Stmt::If { cond_bind: p.cond_bind, cond: p.cond, then_body: p.then_body, elifs: p.elifs, else_body: p.else_body }, start)
    }

    fn parse_loop_body(&mut self) -> (Vec<ExprId>, Vec<StmtId>) {
        let mut invs = Vec::new();
        while self.at_clause_kw("inv", false) {
            self.bump();
            invs.push(self.parse_expr());
        }
        if self.at(&TokKind::Colon) && self.peek(1).kind == TokKind::LBrace { self.bump(); }
        let mut started = false;
        let body = self.parse_body(BLOCK_OPTS, |p| {
            if !started && p.at_clause_kw("inv", true) {
                p.bump();
                invs.push(p.parse_expr());
                return None;
            }
            started = true;
            Some(p.parse_stmt())
        });
        (invs, body)
    }

    fn parse_while(&mut self, start: Span) -> StmtId {
        self.bump();
        let (bind, cond) = self.parse_cond_maybe_bind();
        let (invs, body) = self.parse_loop_body();
        self.stmt(Stmt::While { bind, cond, invs, body }, start)
    }

    fn parse_for_body(&mut self) -> (Option<ExprId>, Vec<ExprId>, Vec<StmtId>) {
        let filter = self.eat(&TokKind::If).then(|| self.parse_expr());
        let (invs, body) = self.parse_loop_body();
        (filter, invs, body)
    }

    fn parse_for(&mut self, start: Span) -> StmtId {
        self.bump();
        let (first, fsp) = self.expect_ident("loop variable");
        let inc0 = self.eat(&TokKind::DotDotEq);
        if inc0 || self.eat(&TokKind::DotDot) {
            let zero = self.arena.expr(Expr::Int(0), fsp);
            let end = self.parse_expr();
            let (filter, invs, body) = self.parse_for_body();
            return self.stmt(Stmt::ForRange { var: first, start: zero, end, inclusive: inc0, filter, invs, body }, start);
        }
        let (idx_var, var) = if self.eat(&TokKind::Comma) {
            (Some(first), self.expect_ident("loop variable").0)
        } else {
            (None, first)
        };
        self.expect(&TokKind::In, if idx_var.is_some() { "`in`" } else { "`in`, `,`, or `..`" });
        let iter = self.parse_expr();
        if idx_var.is_none() {
            let inc = self.eat(&TokKind::DotDotEq);
            if inc || self.eat(&TokKind::DotDot) {
                let end = self.parse_expr();
                let (filter, invs, body) = self.parse_for_body();
                return self.stmt(Stmt::ForRange { var, start: iter, end, inclusive: inc, filter, invs, body }, start);
            }
        }
        let (filter, invs, body) = self.parse_for_body();
        self.stmt(Stmt::ForIter { idx_var, var, iter, filter, invs, body }, start)
    }

    pub(super) fn parse_match_parts(&mut self, val_block: bool) -> (ExprId, Vec<MatchArm>) {
        self.bump();
        let scrut = self.with_delim(false, false, Self::parse_expr);
        let arms = self.with_flags(false, false, |p| p.parse_framed(MATCH_OPTS, |p| Some(p.parse_match_arm(val_block))));
        (scrut, arms)
    }

    pub(super) fn parse_match_in(&mut self, start: Span, val_block: bool) -> StmtId {
        let (scrut, arms) = self.parse_match_parts(val_block);
        self.stmt(Stmt::Match { scrut, arms }, start)
    }

    // Outside match, records allow {} and ';'. ':=' can bind in if, and
    // '>>=' can close nested type arguments before a shorthand field.
    // After a bare name at a statement boundary, both tokens are assignments.
    fn at_brace_block(&mut self, match_arm: bool) -> bool {
        if !self.at(&TokKind::Colon) || self.peek(1).kind != TokKind::LBrace { return false; }
        let mut i = 2;
        while matches!(self.peek(i).kind, TokKind::Newline | TokKind::Semi | TokKind::Doc(_)) { i += 1; }
        // Match arms allow a braced scope after ':'. A comma disambiguates a positional field.
        if match_arm {
            match self.stmt_kind(i) {
                TokKind::With => return true,
                TokKind::Use if self.peek(i + 2).kind == TokKind::Eq => return true,
                _ => {}
            }
        }
        if self.is_stmt_only(i) || (match_arm && self.peek(i).kind == TokKind::RBrace) { return true; }
        loop {
            match self.peek(i).kind {
                TokKind::Eof | TokKind::RBrace => return false,
                TokKind::LBrace => { let Some(next) = self.after_brace(i) else { return false }; i = next; continue; }
                TokKind::Colon | TokKind::Catch if !match_arm => return false,
                TokKind::Semi | TokKind::Newline | TokKind::Doc(_) if !match_arm && self.is_stmt_only(i + 1) => return true,
                TokKind::Semi | TokKind::ColonEq | TokKind::ShrEq if match_arm => return true,
                TokKind::PlusPlus | TokKind::MinusMinus | TokKind::PlusEq
                | TokKind::MinusEq | TokKind::StarEq | TokKind::SlashEq | TokKind::PctEq | TokKind::AndEq
                | TokKind::OrEq | TokKind::CaretEq | TokKind::ShlEq | TokKind::QQEq => return true,
                _ => {}
            }
            i += 1;
        }
    }

    fn is_stmt_only(&self, i: usize) -> bool {
        match self.peek(i).kind {
            TokKind::Ident(_) if matches!(self.peek(i + 1).kind, TokKind::ColonEq | TokKind::ShrEq) => {
                let mut prev = i - 1;
                while matches!(self.peek(prev).kind, TokKind::Newline | TokKind::Doc(_)) { prev -= 1; }
                !matches!(self.peek(prev).kind, TokKind::If | TokKind::Elif | TokKind::While | TokKind::Lt | TokKind::Comma)
            }
            TokKind::Return | TokKind::Break | TokKind::Continue | TokKind::Fail
            | TokKind::Defer | TokKind::While | TokKind::For => true,
            _ => false,
        }
    }

    fn parse_match_arm(&mut self, val_block: bool) -> MatchArm {
        let asp = self.cur().span;
        let pat = self.parse_pattern();
        let body = if self.eat(&TokKind::FatArrow) {
            if self.at(&TokKind::LBrace) { self.parse_block_in(val_block, false) } else {
                let pv = self.val_end(); self.set_val_end(if val_block { 3 } else { 0 });
                let s = self.parse_stmt(); self.set_val_end(pv); vec![s]
            }
        } else if self.recover_braced_arm() || self.eat_empty_wild_arm(&pat) {
            Vec::new()
        } else {
            if self.at_brace_block(true) { self.bump(); }
            self.parse_block_in(val_block, false)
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
                    self.diags.error("E011", self.cur().span, "expected integer after `-` in range pattern");
                    None
                }
            }
            TokKind::Char(c) => { let c = i128::from(*c); self.bump(); Some(c) }
            _ => {
                self.diags.error("E011", self.cur().span, "expected integer or char upper bound in range pattern");
                None
            }
        }
    }

    fn parse_single_pattern(&mut self) -> Pattern {
        let pat = match &self.cur().kind {
            TokKind::Ident(s) if s == "_" => { self.bump(); Pattern::Wild }
            TokKind::True => { self.bump(); Pattern::Bool(true) }
            TokKind::False => { self.bump(); Pattern::Bool(false) }
            TokKind::Int(v) => { let v = i128::from(*v); self.bump(); Pattern::Int(v) }
            TokKind::Minus => {
                self.bump();
                if let TokKind::Int(v) = self.cur().kind { self.bump(); Pattern::Int(-i128::from(v)) } else {
                    self.diags.error("E011", self.cur().span, "expected integer after `-` in pattern");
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
                self.diags.error("E011", self.cur().span, if self.at(&TokKind::None) { "bind the optional with 'if value = optional:' and handle 'none' with 'else:'" } else { "expected match pattern" });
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
