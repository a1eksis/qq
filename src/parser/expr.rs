use crate::ast::{BinOp, CallArg, Expr, ExprId, LambdaParam, LitField, Stmt, TypeExpr, UnOp};
use crate::lexer::TokKind;
use crate::span::Span;
use crate::types::is_scalar_type_name;

use super::{Parser, is_upper_ident};

impl Parser<'_> {
    pub(super) fn with_brace<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        let pb = self.in_brace; self.in_brace = true; let r = f(self); self.in_brace = pb; r
    }

    pub(super) fn with_delim<T>(&mut self, in_call_arg: bool, stop_at_as: bool, f: impl FnOnce(&mut Self) -> T) -> T {
        let (pi, pv) = (self.in_inline_if(), self.val_end());
        // The next !tag belongs to the enclosing arm only outside this delimiter.
        let outer = std::mem::take(&mut self.no_inline_catch);
        self.set_in_inline_if(false); self.set_val_end(0);
        let r = self.with_flags(in_call_arg, stop_at_as, f);
        self.set_in_inline_if(pi); self.set_val_end(pv);
        self.no_inline_catch = outer;
        r
    }

    pub(super) fn parse_expr(&mut self) -> ExprId {
        let sp = self.cur().span; if !self.enter_nest() { return self.expr(Expr::Int(0), sp); }
        let outer = std::mem::take(&mut self.in_list_item);
        let mut lhs = self.parse_bin(1);
        if self.eat(&TokKind::Catch) { let arms = self.parse_catch_arms(); let propagate = self.eat(&TokKind::Question); let start = self.arena.get_expr(lhs).1; lhs = self.expr(Expr::Catch { inner: lhs, arms, propagate }, start); }
        self.in_list_item = outer;
        self.depth -= 1;
        lhs
    }

    fn peek_binop(&self) -> Option<BinOp> {
        Some(match self.cur().kind {
            TokKind::OrOr => BinOp::LogOr,
            TokKind::AndAnd => BinOp::LogAnd,
            TokKind::EqEq => BinOp::Eq,
            TokKind::BangEq => BinOp::Ne,
            TokKind::Lt => BinOp::Lt,
            TokKind::LtEq => BinOp::Le,
            TokKind::Gt => BinOp::Gt,
            TokKind::GtEq => BinOp::Ge,
            TokKind::Pipe => BinOp::Or,
            TokKind::Caret => BinOp::Xor,
            TokKind::Amp => BinOp::And,
            TokKind::Shl => BinOp::Shl,
            TokKind::Shr => BinOp::Shr,
            TokKind::Plus => BinOp::Add,
            TokKind::Minus => BinOp::Sub,
            TokKind::Star => BinOp::Mul,
            TokKind::Slash => BinOp::Div,
            TokKind::Pct => BinOp::Rem,
            _ => return None,
        })
    }

    /// Single precedence-climbing loop reusing `BinOp::prec()`.
    fn parse_bin(&mut self, min_prec: u8) -> ExprId {
        let (mut lhs, mut steps) = (self.parse_cast(), 0);
        loop {
            if min_prec <= 4 && self.eat(&TokKind::QQ) {
                if !self.step_chain(&mut steps) { break; }
                let rhs = if self.coalesce_statement() { self.expr(Expr::Int(0), self.cur().span) } else { self.parse_bin(5) };
                let start = self.arena.get_expr(lhs).1;
                lhs = self.expr(Expr::Coalesce { lhs, rhs }, start);
                continue;
            }
            if min_prec <= 3 && self.eat(&TokKind::In) {
                if !self.step_chain(&mut steps) { break; }
                lhs = self.parse_in_list(lhs);
                continue;
            }
            if min_prec <= 3 && let Some(op) = self.eat_is_none_habit() {
                if !self.step_chain(&mut steps) { break; }
                let start = self.arena.get_expr(lhs).1;
                let rhs = self.expr(Expr::None, self.prev_span);
                lhs = self.expr(Expr::Binary { op, lhs, rhs }, start); continue;
            }
            let Some(op) = self.peek_binop().filter(|o| o.prec() >= min_prec) else { break };
            if op == BinOp::Mul && self.deref_update() { break; }
            if !self.step_chain(&mut steps) { break; }
            self.bump();
            let start = self.arena.get_expr(lhs).1;
            let rhs = self.parse_bin(op.prec() + 1);
            let node = if !op.is_cmp() {
                Expr::Binary { op, lhs, rhs }
            } else if let Some(next) = self.peek_binop() && next.is_cmp() {
                self.bump();
                let (mut vals, mut ops) = (vec![lhs, rhs, self.parse_bin(4)], vec![op, next]);
                while let Some(next) = self.peek_binop() && next.is_cmp() {
                    self.bump(); ops.push(next); vals.push(self.parse_bin(4));
                }
                Expr::ChainedCmp { vals, ops }
            } else { self.comparison(op, lhs, rhs, start) };
            lhs = self.expr(node, start);
        }
        self.depth -= steps;
        lhs
    }

    // Return true when the rejected statement has no operand to consume.
    fn coalesce_statement(&mut self) -> bool {
        let message = match self.cur().kind {
            TokKind::Return => "`??` takes a value fallback. To return early, bind with `value = opt else return result`",
            TokKind::Fail => "`??` takes a value fallback. To fail early, bind with `value = opt else fail tag`",
            _ => return false,
        };
        let at = self.bump().span; self.diags.error("E010", at, message);
        self.at_stmt_end() || matches!(self.cur().kind, TokKind::Comma | TokKind::RParen | TokKind::RBrack | TokKind::Else | TokKind::Elif | TokKind::Colon | TokKind::DotDot | TokKind::DotDotEq)
    }
    fn parse_in_list(&mut self, val: ExprId) -> ExprId {
        let items = if self.eat(&TokKind::LParen) {
            let outer = std::mem::take(&mut self.no_inline_catch);
            // In a comma-optional list, `move || { ... }` already denotes two items.
            let item = std::mem::replace(&mut self.in_list_item, true);
            let v = self.with_flags(false, false, |p| p.parse_csv(&TokKind::RParen, |p| Some(p.parse_bin(4))));
            self.in_list_item = item;
            self.no_inline_catch = outer;
            self.expect(&TokKind::RParen, "`)`");
            v
        } else {
            let mut v = vec![self.parse_bin(4)];
            while !self.in_call_arg && self.eat(&TokKind::Comma) {
                v.push(self.parse_bin(4));
            }
            v
        };
        let start = self.arena.get_expr(val).1;
        self.expr(Expr::InList { val, items }, start)
    }

    fn parse_cast(&mut self) -> ExprId {
        let mut lhs = self.parse_unary();
        let mut steps = 0;
        while self.at(&TokKind::As) && !(self.stop_at_as && self.at_cond_as_bind()) {
            if !self.step_chain(&mut steps) { break; }
            self.bump();
            let ty = self.parse_type();
            let start = self.arena.get_expr(lhs).1;
            lhs = self.expr(Expr::Cast { ty, inner: lhs }, start);
        }
        self.depth -= steps;
        lhs
    }

    fn parse_unary(&mut self) -> ExprId {
        let sp = self.cur().span; if !self.enter_nest() { return self.expr(Expr::Int(0), sp); }
        let r = self.parse_unary_inner(); self.depth -= 1; r
    }

    fn parse_unary_inner(&mut self) -> ExprId {
        let start = self.cur().span;
        let op = match self.cur().kind {
            TokKind::Minus => Some(UnOp::Neg), TokKind::Tilde => Some(UnOp::BitNot), TokKind::Bang => Some(UnOp::Not), _ => None,
        };
        if let Some(op) = op { self.bump(); let inner = self.parse_unary(); return self.expr(Expr::Unary { op, inner }, start); }
        if self.eat(&TokKind::Amp) { let inner = self.parse_unary(); return self.expr(Expr::AddrOf(inner), start); }
        if self.eat(&TokKind::Star) {
            // Only `*uint(x)` (scalar type) casts and derefs; `*Foo(x)` derefs the call `Foo(x)`.
            let is_scalar_ptr_cast = matches!(&self.cur().kind, TokKind::Ident(s) if is_scalar_type_name(s))
                && self.peek(1).kind == TokKind::LParen && !self.peek(1).ws_before;
            if is_scalar_ptr_cast {
                let ty = self.parse_type();
                self.expect(&TokKind::LParen, "`(`");
                let outer = std::mem::take(&mut self.no_inline_catch);
                let inner = self.with_flags(false, false, Self::parse_expr);
                self.no_inline_catch = outer;
                self.expect(&TokKind::RParen, "`)`");
                let ptr_ty = TypeExpr::Ptr { is_const: false, inner: Box::new(ty) };
                let cast = self.expr(Expr::Cast { ty: ptr_ty, inner }, start);
                return self.expr(Expr::Deref(cast), start);
            }
            let inner = self.parse_unary();
            return self.expr(Expr::Deref(inner), start);
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> ExprId {
        let start = self.cur().span;
        let mut expr = self.parse_primary();
        let mut steps = 0;
        loop {
            let next = if self.eat(&TokKind::Dot) || (self.eat(&TokKind::QDot) && { expr = self.expr(Expr::Try(expr), start); true }) {
                let name = if let TokKind::Int(k) = self.cur().kind { self.bump(); format!("_{k}") } else { self.expect_member_ident("field or method name").0 };
                self.expr(Expr::Field { base: expr, name }, start)
            } else if self.at(&TokKind::LBrace) && !self.cur().ws_before && let Some(ty) = self.expr_as_type(expr) {
                self.parse_struct_lit(start, Some(ty))
            } else if self.at(&TokKind::Lt) && !self.cur().ws_before && self.can_have_type_args(expr) {
                let Some(n) = self.try_parse_generic_postfix(expr, start) else { break };
                n
            } else if self.at(&TokKind::LParen) && !self.cur().ws_before {
                self.parse_call_suffix(expr, Vec::new(), start)
            } else if self.at(&TokKind::QLBrack) || (self.at(&TokKind::LBrack) && !self.cur().ws_before) {
                self.parse_index_or_slice(expr, start)
            } else if self.eat(&TokKind::Question) {
                self.expr(Expr::Try(expr), start)
            } else if self.at_inline_catch(0) {
                self.parse_inline_catch(expr, start)
            } else {
                break;
            };
            expr = next;
            if !self.step_chain(&mut steps) { break; }
        }
        self.depth -= steps;
        expr
    }

    fn can_have_type_args(&self, id: ExprId) -> bool {
        match self.arena.get_expr(id).0 {
            Expr::Ident(s) => !is_scalar_type_name(s),
            Expr::Field { .. } => true,
            _ => false,
        }
    }

    fn expr_as_type(&self, id: ExprId) -> Option<TypeExpr> {
        match self.arena.get_expr(id).0 {
            Expr::Ident(s) if is_upper_ident(s) => Some(TypeExpr::Named(s.clone())),
            Expr::Field { base, name } if is_upper_ident(name) => {
                match self.arena.get_expr(*base).0 {
                    Expr::Ident(m) => Some(TypeExpr::Qual(m.clone(), name.clone())),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn try_parse_generic_postfix(&mut self, expr: ExprId, start: Span) -> Option<ExprId> {
        let mark = self.save();
        let type_args = self.try_parse_type_args()?;
        if self.pending_eq() { self.restore(mark); return None; }
        if self.at(&TokKind::LParen) {
            return Some(self.parse_call_suffix(expr, type_args, start));
        }
        if self.at(&TokKind::LBrace)
            && !self.cur().ws_before
            && let Some(base_ty) = self.expr_as_type(expr)
        {
            let (module, name) = match base_ty {
                TypeExpr::Named(n) => (None, n),
                TypeExpr::Qual(m, n) => (Some(m), n),
                _ => {
                    self.restore(mark);
                    return None;
                }
            };
            return Some(self.parse_struct_lit(start, Some(TypeExpr::Generic { module, name, args: type_args })));
        }
        if self.at(&TokKind::Dot)
            && matches!(self.peek(1).kind, TokKind::Ident(_))
            && self.peek(2).kind == TokKind::LParen
        {
            self.bump();
            let (name, _) = self.expect_member_ident("method name");
            let callee = self.expr(Expr::Field { base: expr, name }, start);
            return Some(self.parse_call_suffix(callee, type_args, start));
        }
        let ok_ref = matches!(self.cur().kind, TokKind::Dot | TokKind::Comma | TokKind::RParen | TokKind::RBrack
            | TokKind::RBrace | TokKind::Semi | TokKind::Newline | TokKind::Dedent | TokKind::Eof | TokKind::As | TokKind::EqEq | TokKind::BangEq)
            || (self.at_ident() && matches!(self.peek(1).kind, TokKind::Eq | TokKind::Colon))
            || (self.at(&TokKind::Eq) && self.cur().ws_before && matches!(self.peek(1).kind, TokKind::Ident(_)));
        if ok_ref {
            return Some(self.expr(Expr::GenericRef { base: expr, type_args }, start));
        }
        self.restore(mark);
        None
    }

    fn parse_call_suffix(&mut self, callee: ExprId, type_args: Vec<TypeExpr>, start: Span) -> ExprId {
        self.bump();
        let args = self.parse_named_list(&TokKind::RParen, false).into_iter()
            .map(|arg| CallArg { name: arg.name, value: arg.value }).collect();
        self.expect(&TokKind::RParen, "`)`");
        self.expr(Expr::Call { callee, type_args, args }, start)
    }

    fn parse_index_or_slice(&mut self, base: ExprId, start: Span) -> ExprId {
        let checked = self.eat(&TokKind::QLBrack);
        if !checked { self.bump(); }
        let kind = self.with_delim(false, false, |p| {
            if !checked && (p.eat(&TokKind::DotDot) || p.eat(&TokKind::Colon)) {
                Expr::Slice { base, start: None, end: (!p.at(&TokKind::RBrack)).then(|| p.parse_expr()) }
            } else {
                let first = p.parse_expr();
                if !checked && (p.eat(&TokKind::DotDot) || p.eat(&TokKind::Colon)) {
                    Expr::Slice { base, start: Some(first), end: (!p.at(&TokKind::RBrack)).then(|| p.parse_expr()) }
                } else { Expr::Index { base, idx: first, checked } }
            }
        });
        self.expect(&TokKind::RBrack, "`]`");
        self.expr(kind, start)
    }

    fn parse_named_list(&mut self, close: &TokKind, mut shorthand: bool) -> Vec<LitField> {
        let (is_struct, mut out) = (*close == TokKind::RBrace, Vec::new());
        self.with_delim(true, false, |p| {
            loop {
                p.skip_nl_and_docs();
                if p.at(close) || p.at_stmt_end() { break; }
                p.check_list_item();
                let (before, eq_sp) = (p.pos, p.cur().span);
                let item_sh = is_struct && !(shorthand && out.is_empty()) && p.eat(&TokKind::Eq);
                if item_sh && (p.at(close) || matches!(p.cur().kind, TokKind::Eof | TokKind::Comma | TokKind::Newline | TokKind::Semi)) {
                    p.diags.error("E018", eq_sp, "expected a field after '='");
                    p.eat(&TokKind::Comma);
                    continue;
                }
                if item_sh { shorthand = true; }
                let name_start = p.cur().span.start;
                let tight_sh = is_struct && p.peek(1).kind == TokKind::Eq && p.peek(1).ws_before
                    && !p.peek(2).ws_before && matches!(p.peek(2).kind, TokKind::Ident(_));
                let mut name = if item_sh || tight_sh { None } else {
                    match &p.cur().kind {
                        TokKind::Ident(n) if matches!(p.peek(1).kind, TokKind::Eq | TokKind::Colon) => { let n = n.clone(); p.bump(); p.bump(); Some(n) }
                        TokKind::MaxEq => { p.bump(); Some("max".into()) }
                        TokKind::MinEq => { p.bump(); Some("min".into()) }
                        _ => None,
                    }
                };
                let start = p.pos;
                let value = p.parse_bound_value();
                if shorthand && name.is_none() {
                    let (expr, span) = p.arena.get_expr(value);
                    if let Expr::Ident(n) = expr && p.pos == start + 1 { name = Some(n.clone()); }
                    else { p.diags.error("E018", span, "expected a field name or name=value"); }
                }
                out.push(LitField { name, name_start, value });
                p.eat(&TokKind::Comma);
                if p.pos == before { p.bump(); }
            }
        });
        out
    }

    fn parse_primary(&mut self) -> ExprId {
        let sp = self.cur().span; if !self.enter_nest() { return self.expr(Expr::Int(0), sp); }
        let r = self.parse_primary_inner(); self.depth -= 1; r
    }

    fn parse_primary_inner(&mut self) -> ExprId {
        let start = self.cur().span;
        if matches!(&self.cur().kind, TokKind::Ident(s) if s == "move") && self.move_header() {
            self.bump();
            return self.parse_lambda(start, true);
        }
        let simple = match &self.cur().kind {
            TokKind::Int(v) => Some(Expr::Int(*v)),
            TokKind::Float(v) => Some(Expr::Float(*v)),
            TokKind::True => Some(Expr::Bool(true)),
            TokKind::False => Some(Expr::Bool(false)),
            TokKind::Char(c) => Some(Expr::Char(*c)),
            TokKind::Str(b) => Some(Expr::Str(b.clone())),
            TokKind::None => Some(Expr::None),
            TokKind::Ident(s) => Some(Expr::Ident(s.clone())),
            _ => None,
        };
        if let Some(node) = simple {
            self.bump();
            return self.arena.expr(node, start);
        }
        match &self.cur().kind {
            TokKind::Dot => {
                self.bump();
                let (s, _) = self.expect_ident("enum variant");
                self.expr(Expr::DotIdent(s), start)
            }
            TokKind::FStr(raw) => { let raw = raw.clone(); self.bump(); self.parse_fstr(&raw, start) }
            TokKind::LBrack => self.parse_array_lit(start),
            TokKind::LBrace => self.parse_struct_lit(start, None),
            TokKind::If => {
                let p = self.with_brace(|p| p.parse_if_parts(true));
                let e = Expr::IfExpr { cond_bind: p.cond_bind, cond: p.cond, then_body: p.then_body, elifs: p.elifs, else_body: p.else_body };
                self.expr(e, start)
            }
            TokKind::Match => {
                let (scrut, arms) = self.with_brace(|p| p.parse_match_parts(true));
                self.expr(Expr::MatchExpr { scrut, arms }, start)
            }
            TokKind::Trust => {
                self.bump();
                let is_arena = matches!(&self.cur().kind, TokKind::Ident(s) if s == "arena");
                if is_arena { self.bump(); }
                let body = self.with_brace(|p| p.parse_block_in(true, false));
                self.expr(Expr::Trust { is_arena, body }, start)
            }
            TokKind::Pipe | TokKind::OrOr => self.parse_lambda(start, false),
            TokKind::LParen => {
                if let Some(cast) = self.try_parse_paren_cast(start) { return cast; }
                self.bump();
                let first = self.with_delim(false, false, Self::parse_bound_value);
                if self.eat(&TokKind::Comma) {
                    let mut fields = vec![LitField { name: None, name_start: 0, value: first }];
                    let rest = self.with_delim(true, false, |p| p.parse_csv(&TokKind::RParen, |p| Some(p.parse_bound_value())));
                    for value in rest { fields.push(LitField { name: None, name_start: 0, value }); }
                    self.expect(&TokKind::RParen, "`)`");
                    return self.expr(Expr::StructLit { ty: Some(TypeExpr::Tuple(Vec::new())), fields }, start);
                }
                self.expect(&TokKind::RParen, "`)`");
                first
            }
            _ => {
                self.unexpected_expr(start);
                self.arena.expr(Expr::Int(0), start)
            }
        }
    }

    fn try_parse_paren_cast(&mut self, start: Span) -> Option<ExprId> {
        let starts_cast_ty = match &self.peek(1).kind {
            TokKind::Const | TokKind::LBrack | TokKind::Question | TokKind::QLBrack | TokKind::Fn => true,
            TokKind::Star => match &self.peek(2).kind {
                TokKind::Const | TokKind::Star | TokKind::LBrack | TokKind::Question | TokKind::Fn => true,
                TokKind::Ident(s) => is_scalar_type_name(s) || is_upper_ident(s),
                _ => false,
            },
            TokKind::Ident(s) => is_scalar_type_name(s),
            _ => false,
        };
        if !starts_cast_ty { return None; }
        let mark = self.save();
        self.bump();
        let ty = self.parse_type();
        let can_follow = matches!(self.peek(1).kind, TokKind::Ident(_) | TokKind::Int(_) | TokKind::Float(_) | TokKind::Char(_) | TokKind::Str(_)
            | TokKind::True | TokKind::False | TokKind::None | TokKind::LParen | TokKind::LBrace | TokKind::Tilde | TokKind::Bang | TokKind::Amp);
        if self.diags.items.len() != mark.diags_len || !self.at(&TokKind::RParen) || !can_follow { self.restore(mark); return None; }
        self.bump();
        let inner = self.parse_unary();
        Some(self.expr(Expr::Cast { ty, inner }, start))
    }

    fn parse_array_lit(&mut self, start: Span) -> ExprId {
        self.bump();
        let items = self.with_delim(true, false, |p| p.parse_csv(&TokKind::RBrack, |p| Some(p.parse_bound_value())));
        if !self.eat(&TokKind::RBrack) { self.missing_array_end(items.len()); }
        self.expr(Expr::ArrayLit(items), start)
    }

    fn parse_struct_lit(&mut self, start: Span, ty: Option<TypeExpr>) -> ExprId {
        self.expect(&TokKind::LBrace, "`{`");
        self.skip_nl_and_docs();
        let shorthand = self.eat(&TokKind::Eq);
        let fields = self.parse_named_list(&TokKind::RBrace, shorthand);
        if shorthand && fields.is_empty() { self.diags.error("E018", start, "expected a field after '='"); }
        self.expect(&TokKind::RBrace, "`}`");
        self.expr(Expr::StructLit { ty, fields }, start)
    }

    fn parse_lambda(&mut self, start: Span, move_captures: bool) -> ExprId {
        let mut params = Vec::new();
        if !self.eat(&TokKind::OrOr) {
            self.bump(); // `|`
            let mut pending: Vec<(String, Span)> = Vec::new();
            while !matches!(self.cur().kind, TokKind::Pipe | TokKind::Eof) {
                let bef = self.pos; let (name, psp) = self.expect_ident("lambda parameter");
                if self.eat(&TokKind::Comma) { pending.push((name, psp)); continue; }
                let ty = if self.at(&TokKind::Pipe) { None } else {
                    self.eat(&TokKind::Colon);
                    if move_captures && self.missing_move_type() { None } else { Some(self.parse_type()) }
                };
                for (pn, ps) in pending.drain(..) { params.push(LambdaParam { name: pn, ty: ty.clone(), span: ps }); }
                params.push(LambdaParam { name, ty, span: psp });
                if !self.eat(&TokKind::Comma) && self.pos == bef { self.bump(); }
            }
            for (pn, ps) in pending { params.push(LambdaParam { name: pn, ty: None, span: ps }); }
            self.expect(&TokKind::Pipe, "`|`");
        }
        if move_captures && !matches!(self.cur().kind, TokKind::LBrace | TokKind::Colon) {
            self.diags.error("E010", start, "owned closures require a braced body, as in 'move |x uint| { x+1 }'");
        }
        let body = if self.at(&TokKind::LBrace) {
            self.with_brace(Self::parse_block)
        } else if self.at(&TokKind::Colon) {
            let csp = self.bump().span;
            self.diags.error("E010", csp, "closures use '{ ... }' for multi-statement bodies, not ':'");
            if self.at(&TokKind::Newline) && self.peek(1).kind == TokKind::Indent {
                self.bump(); self.bump();
                let mut stmts = Vec::new();
                while !matches!(self.cur().kind, TokKind::Dedent | TokKind::Eof) {
                    self.skip_nl_and_docs();
                    if matches!(self.cur().kind, TokKind::Dedent | TokKind::Eof) { break; }
                    let bef = self.pos; stmts.push(self.parse_stmt()); self.eat(&TokKind::Semi);
                    if self.pos == bef { self.recover_line(); }
                }
                self.eat(&TokKind::Dedent); stmts
            } else {
                let e = self.parse_expr();
                vec![self.arena.stmt(Stmt::Expr(e), self.arena.get_expr(e).1)]
            }
        } else {
            let e = self.parse_expr();
            vec![self.arena.stmt(Stmt::Expr(e), self.arena.get_expr(e).1)]
        };
        self.expr(Expr::Lambda { params, body, move_captures }, start)
    }
}
