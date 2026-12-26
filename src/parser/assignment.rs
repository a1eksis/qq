use crate::ast::{AssignOp, Expr, ExprId, Stmt, StmtId, TypeExpr};
use crate::lexer::TokKind;
use crate::span::{Fix, Span};
use crate::types::is_scalar_type_name;

use super::Parser;

impl Parser<'_> {
    // Inline arms and nested returns leave commas for the enclosing call or arm list.
    pub(super) fn statement_comma(&mut self, before: usize, recover_line: bool) {
        let here = self.cur().span;
        let reported = self.diags.items.last().is_some_and(|d| d.code == "E010" && d.span == here);
        if reported || self.unpack_comma(before) {
            // A comma inside a broken index has already received its delimiter error.
            // Skip the rest of this list, leaving the next statement or closing brace.
            while !self.at_stmt_end() {
                if let Some(n) = self.after_brace(0) {
                    self.pos += n;
                    self.prev_span = self.tokens[self.pos - 1].span;
                } else { self.bump(); }
            }
        } else {
            self.diags.error("E010", here, "unexpected ',' after a statement. Use separate lines for statements or parentheses for a tuple, as in 'return (a, b)'");
            if recover_line { self.recover_line(); } else { self.bump(); }
        }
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

    pub(super) fn block_terminates(&self, stmts: &[StmtId]) -> bool {
        stmts.iter().rev().any(|&sid| match self.arena.get_stmt(sid).0 {
            Stmt::Return(_) | Stmt::Fail(_) | Stmt::Break | Stmt::Continue => true,
            Stmt::Expr(e) => self.expr_terminates(*e),
            Stmt::Trust { body, .. } => self.block_terminates(body),
            Stmt::If { then_body, elifs, else_body, .. } => !else_body.is_empty() && self.block_terminates(then_body) && self.block_terminates(else_body) && elifs.iter().all(|(_, _, b)| self.block_terminates(b)),
            Stmt::Match { arms, .. } => !arms.is_empty() && arms.iter().all(|a| self.block_terminates(&a.body)),
            _ => false,
        })
    }

    fn unpack_comma(&mut self, before: usize) -> bool {
        let Some((Stmt::Unpack { names, value, .. }, span)) = self.arena.stmts.last() else { return false };
        let ends = |i| matches!(self.peek(i).kind, TokKind::Newline | TokKind::Semi | TokKind::Dedent | TokKind::RBrace | TokKind::Eof);
        if before >= self.pos || self.tokens[before].span.file != span.file || self.tokens[before].span.start != span.start
            || matches!(self.arena.get_expr(*value).0, Expr::StructLit { ty: Some(TypeExpr::Tuple(_)), .. })
            || ends(1) || matches!(self.peek(2).kind, TokKind::Eq | TokKind::ColonEq) {
            return false;
        }
        let msg = "put multiple values in parentheses, as in 'a,b=(b,a)'";
        let first = &self.tokens[self.pos - 1];
        let last = self.peek(1);
        // Only rewrite an exact swap. Other operands can contain nested lists.
        if let [a, b] = names.as_slice() && a != b && a != "_" && b != "_"
            && self.pos == before + 5 && matches!(&first.kind, TokKind::Ident(s) if s == b)
            && matches!(&last.kind, TokKind::Ident(s) if s == a) && ends(2)
            && first.span.end == self.cur().span.start && self.cur().span.end == last.span.start {
            let old = format!("{b},{a}");
            let fix = Fix { line: 0, at: first.span.start as usize, new: format!("({old})"), old };
            self.diags.error_fix("E010", self.cur().span, msg, fix);
        } else {
            self.diags.error("E010", self.cur().span, msg);
        }
        true
    }

    fn spaced_product(&self, star: usize) -> bool {
        self.tokens[star].kind == TokKind::Star
            && self.tokens.get(star + 1).is_some_and(|t| t.ws_before && t.kind != TokKind::Const)
    }

    // Follow result positions only. A call can give a record argument its own type.
    fn record_tail(&self, body: &[StmtId]) -> bool {
        let Some(&last) = body.last() else { return false };
        match self.arena.get_stmt(last).0 {
            Stmt::Expr(id) | Stmt::Return(Some(id)) => self.record_value(*id),
            Stmt::If { then_body, elifs, else_body, .. } => self.record_if(then_body, elifs, else_body),
            Stmt::Match { arms, .. } => arms.iter().any(|a| self.record_tail(&a.body)),
            Stmt::Trust { body, .. } => self.record_tail(body),
            _ => false,
        }
    }

    fn record_if(&self, yes: &[StmtId], elifs: &[(Option<String>, ExprId, Vec<StmtId>)], no: &[StmtId]) -> bool {
        self.record_tail(yes) || self.record_tail(no) || elifs.iter().any(|(_, _, b)| self.record_tail(b))
    }

    fn record_value(&self, id: ExprId) -> bool {
        match self.arena.get_expr(id).0 {
            Expr::StructLit { ty: None, .. } => true,
            Expr::IfExpr { then_body, elifs, else_body, .. } => self.record_if(then_body, elifs, else_body),
            Expr::MatchExpr { arms, .. } => arms.iter().any(|a| self.record_tail(&a.body)),
            Expr::Trust { body, .. } => self.record_tail(body),
            Expr::Field { base, .. } => self.record_value(*base),
            Expr::Binary { lhs, rhs, .. } => self.record_value(*lhs) || self.record_value(*rhs),
            Expr::Catch { arms, .. } => arms.iter().any(|a| self.record_tail(&a.body)),
            _ => false,
        }
    }

    // Reuse the parsed fields. A trailing comma still signals a record.
    pub(super) fn single_result(&self, colon: usize, id: StmtId) -> bool {
        let Stmt::Expr(e) = self.arena.get_stmt(id).0 else { return false };
        let Expr::StructLit { ty: None, fields } = self.arena.get_expr(*e).0 else { return false };
        if fields.len() != 1 || fields[0].name.is_some() { return false; }
        let mut i = self.pos - 2;
        while matches!(self.tokens[i].kind, TokKind::Newline | TokKind::Semi | TokKind::Doc(_)) { i -= 1; }
        if self.tokens[i].kind == TokKind::Comma || self.record_value(fields[0].value) { return false; }
        let mut first = colon + 2;
        while matches!(self.tokens[first].kind, TokKind::Newline | TokKind::Semi | TokKind::Doc(_)) { first += 1; }
        // A statement may end before a postfix call or a trailing subtraction.
        let head = &self.tokens[first].kind;
        let value = self.arena.get_expr(fields[0].value).0;
        match head {
            TokKind::If if !matches!(value, Expr::IfExpr { .. }) => return false,
            TokKind::Match if !matches!(value, Expr::MatchExpr { .. }) => return false,
            TokKind::Trust => return false,
            TokKind::Ident(_) if self.tokens[first + 1].ws_before && !self.spaced_product(first + 1)
                && self.starts_type_at(first + 1) => return false,
            _ => {}
        }
        // Layout and optional guard rules change on entering statement blocks.
        let branch = matches!(head, TokKind::If | TokKind::Match);
        !self.tokens[first..=i].windows(2).any(|w| match w[0].kind {
            TokKind::Colon => w[1].nl_before || w[1].kind == TokKind::Newline,
            TokKind::Else => branch && w[1].kind != TokKind::Colon,
            _ => false,
        })
    }

    // Only disambiguate a complete function body when its result rules out a record.
    pub(super) fn typed_body_start(&mut self, ret: Option<&TypeExpr>, receiver: Option<&str>) -> Option<usize> {
        if !self.at(&TokKind::Colon) || self.peek(1).kind != TokKind::LBrace { return None; }
        match ret {
            Some(TypeExpr::Named(n)) if is_scalar_type_name(n) => {}
            Some(TypeExpr::Void) => {}
            _ => return None,
        }
        let end = self.after_brace(1)?;
        if let (Some(recv), Some(TypeExpr::Named(n))) = (receiver, ret)
            && self.scalar_receivers.contains(&(recv, n.as_str()))
        {
            return None;
        }
        if !matches!(self.peek(end).kind, TokKind::Newline | TokKind::Semi | TokKind::Eof) { return None; }
        let mut i = 2;
        while matches!(self.peek(i).kind, TokKind::Newline | TokKind::Semi | TokKind::Doc(_)) { i += 1; }
        if matches!(&self.peek(i).kind, TokKind::Ident(n) if matches!(n.as_str(), "with" | "use" | "req" | "ens")) { return None; }
        Some(i)
    }

    pub(super) fn starts_local(&self, mut i: usize) -> bool {
        let TokKind::Ident(name) = &self.peek(i).kind else { return false };
        let ty = self.peek(i + 1);
        i += 2;
        if ty.kind == TokKind::Eq {
            // A separate statement must start with this local, outside argument lists.
            let (mut depth, mut used) = (0usize, false);
            while self.peek(i).kind != TokKind::RBrace {
                match &self.peek(i).kind {
                    TokKind::Eof | TokKind::LBrace | TokKind::Comma | TokKind::Eq
                    | TokKind::Colon | TokKind::Catch => return false,
                    TokKind::LParen | TokKind::LBrack => depth += 1,
                    TokKind::RParen | TokKind::RBrack => {
                        if depth == 0 { return false; }
                        depth -= 1;
                    }
                    TokKind::Semi | TokKind::Newline if depth == 0 => {
                        used |= matches!(self.peek(i - 1).kind, TokKind::Ident(_) | TokKind::Int(_)
                            | TokKind::Float(_) | TokKind::Char(_) | TokKind::Str(_) | TokKind::True
                            | TokKind::False | TokKind::RParen | TokKind::RBrack)
                            && matches!(&self.peek(i + 1).kind, TokKind::Ident(n) if n == name);
                    }
                    _ => {}
                }
                i += 1;
            }
            return used && depth == 0;
        }
        if !matches!(&ty.kind, TokKind::Ident(s) if ty.ws_before && is_scalar_type_name(s)) { return false; }
        if self.peek(i).kind == TokKind::LBrack && !self.peek(i).ws_before {
            if !matches!(self.peek(i + 1).kind, TokKind::Int(_) | TokKind::Ident(_))
                || self.peek(i + 2).kind != TokKind::RBrack { return false; }
            i += 3;
        }
        matches!(self.peek(i).kind, TokKind::Semi | TokKind::Newline | TokKind::Eq)
    }

    pub(super) fn try_parse_unpack(&mut self, start: Span) -> Option<StmtId> {
        if !self.at_ident() || self.peek(1).kind != TokKind::Comma { return None; }
        let mark = self.save();
        let mut names = Vec::new();
        while self.at_ident() {
            names.push(self.expect_ident("variable name").0);
            if !self.eat(&TokKind::Comma) { break; }
        }
        if names.len() >= 2 && (self.eat(&TokKind::Eq) || self.eat(&TokKind::ColonEq)) {
            let value = if self.at(&TokKind::Comma) {
                let here = self.cur().span;
                self.diags.error("E010", here, "expected a value before ',', as in 'a,b=(b,a)'");
                self.arena.expr(Expr::Int(0), here)
            } else { self.parse_assigned_value() };
            return Some(self.stmt(Stmt::Unpack { names, value, shadow: false }, start));
        }
        self.restore(mark);
        None
    }

    fn starts_local_binding(&self, off: usize) -> bool {
        if !matches!(self.peek(off).kind, TokKind::Ident(_)) { return false; }
        matches!(self.peek(off + 1).kind, TokKind::Eq | TokKind::ColonEq | TokKind::Colon)
            || (self.peek(off + 1).ws_before && self.starts_type_at(self.pos + off + 1))
    }

    /// Accept an optional binding or recover a misplaced local prefix with a delete fix.
    pub(super) fn strip_local_prefix(&mut self, start: &mut Span) -> Option<StmtId> {
        let (is_let, has_mut, next_off) = match &self.cur().kind {
            TokKind::Mut if self.starts_local_binding(1) => (false, true, 1usize),
            TokKind::Ident(s) if s == "let" => {
                if self.peek(1).kind == TokKind::Mut && self.starts_local_binding(2) {
                    (true, true, 2)
                } else if self.starts_local_binding(1) {
                    (true, false, 1)
                } else {
                    return None;
                }
            }
            _ => return None,
        };
        let sp = self.cur().span;
        let next = self.peek(next_off).span;
        let has_colon = self.peek(next_off + 1).kind == TokKind::Colon;
        let prev_end = self.peek(next_off - 1).span.end;
        let mut plain = None;
        if is_let && !has_mut && self.peek(2).kind == TokKind::Eq
            && !matches!(self.peek(3).kind, TokKind::Newline | TokKind::Semi | TokKind::Dedent | TokKind::RBrace | TokKind::Eof)
        {
            match self.try_let_else(sp) { Ok(sid) => return Some(sid), Err(rhs) => plain = Some(rhs) }
        }
        let msg = if is_let {
            "ordinary locals do not use 'let' or 'mut'. Write 'x = ...'"
        } else {
            "locals in qq are mutable by default: write 'x = ...'"
        };
        let mut old = String::new();
        if is_let { old.push_str("let"); }
        if is_let && has_mut {
            let gap = self.peek(1).span.start.saturating_sub(sp.end) as usize;
            for _ in 0..gap { old.push(' '); }
            old.push_str("mut");
        } else if !is_let {
            old.push_str("mut");
        }
        let tail = next.start.saturating_sub(prev_end) as usize;
        for _ in 0..tail { old.push(' '); }
        // Only attach an automatic fix when tokens sit on one line with plain ASCII spaces.
        if next.start > sp.start && old.len() == (next.start - sp.start) as usize && !has_colon && !self.in_inline_if() {
            self.diags.error_fix("E010", sp, msg, Fix { line: 0, at: sp.start as usize, old, new: String::new() });
        } else {
            self.diags.error("E010", sp, msg);
        }
        if let Some((cond, init)) = plain {
            let value = self.finish_bound_else(cond, init, false);
            return Some(self.stmt(Stmt::Expr(value), sp));
        }
        self.bump();
        if is_let && has_mut { self.bump(); }
        if has_colon {
            self.recover_line();
            let z = self.expr(Expr::Int(0), *start);
            return Some(self.stmt(Stmt::Expr(z), *start));
        }
        *start = self.cur().span;
        None
    }

    // A nested if consumes its own else. Keep the parsed initializer for prefix recovery.
    pub(super) fn try_let_else(&mut self, start: Span) -> Result<StmtId, (ExprId, Span)> {
        self.bump();
        let name = self.expect_ident("variable name").0;
        self.bump();
        let cond = self.parse_expr();
        let init = self.arena.get_expr(cond).1;
        if !self.at(&TokKind::Else) || !matches!(self.peek(1).kind, TokKind::Colon | TokKind::LBrace) {
            return Err((cond, init));
        }
        let value = self.finish_bound_else(cond, init, true);
        // Keep an owning wildcard live for cleanup without introducing a readable name.
        let name = if name == "_" { "$discard".into() } else { name };
        Ok(self.stmt(Stmt::DeclVar { name, ty: None, value: Some(value) }, start))
    }

    /// Parses typed local declarations (`buf byte[4] = [1, 2, 3, 4]`, `x *T = ...`,
    /// `x []u8`, `x ?[]u8`, `x mod.S = ...`, `x Vec<u64>`).
    pub(super) fn try_parse_typed_decl(&mut self, start: Span, scoped: bool) -> Option<StmtId> {
        let TokKind::Ident(s) = &self.cur().kind else { return None };
        if !self.peek(1).ws_before { return None; }
        let name = s.clone();
        let star_spaced_rhs = self.spaced_product(self.pos + 1);
        let mark = self.save();
        self.bump();
        if !self.starts_explicit_type() { self.restore(mark); return None; }
        let ty = self.parse_type();
        if self.diags.items.len() != mark.diags_len { self.restore(mark); return None; }
        if self.eat(&TokKind::Eq) {
            let value = Some(self.parse_assigned_value());
            return Some(self.stmt(Stmt::DeclVar { name, ty: Some(ty), value }, start));
        }
        if !scoped && !star_spaced_rhs && self.at_stmt_end() {
            return Some(self.stmt(Stmt::DeclVar { name, ty: Some(ty), value: None }, start));
        }
        self.restore(mark);
        None
    }

    // A block consumes its dedent. Only a top-level update makes the next
    // '*' a new statement, since a product can include named call arguments.
    pub(super) fn deref_update(&self) -> bool {
        if self.pos == 0 || self.tokens[self.pos - 1].kind != TokKind::Dedent { return false; }
        let mut depth = 0;
        for token in &self.tokens[self.pos + 1..] {
            match &token.kind {
                TokKind::LParen | TokKind::LBrack | TokKind::QLBrack | TokKind::LBrace => depth += 1,
                TokKind::RParen | TokKind::RBrack | TokKind::RBrace => {
                    if depth == 0 { return false; }
                    depth -= 1;
                }
                _ if depth > 0 => {}
                TokKind::Newline | TokKind::Semi | TokKind::Dedent | TokKind::Colon
                | TokKind::If | TokKind::Else | TokKind::Catch => return false,
                TokKind::PlusPlus | TokKind::MinusMinus => return true,
                k if Self::assignment_op(k).is_some() => return true,
                _ => {}
            }
        }
        false
    }

    fn assignment_op(kind: &TokKind) -> Option<AssignOp> {
        Some(match kind {
            TokKind::Eq | TokKind::ColonEq => AssignOp::Set, TokKind::PlusEq => AssignOp::Add,
            TokKind::MinusEq => AssignOp::Sub, TokKind::StarEq => AssignOp::Mul,
            TokKind::SlashEq => AssignOp::Div, TokKind::PctEq => AssignOp::Rem,
            TokKind::AndEq => AssignOp::And, TokKind::OrEq => AssignOp::Or,
            TokKind::CaretEq => AssignOp::Xor, TokKind::ShlEq => AssignOp::Shl,
            TokKind::ShrEq => AssignOp::Shr, TokKind::QQEq => AssignOp::QQ,
            TokKind::MaxEq => AssignOp::Max, TokKind::MinEq => AssignOp::Min,
            _ => return None,
        })
    }

    pub(super) fn parse_assignment(&mut self) -> Option<(AssignOp, ExprId)> {
        let op = Self::assignment_op(&self.cur().kind)?;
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
