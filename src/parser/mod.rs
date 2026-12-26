mod assignment;
mod catch; mod cond;
mod decl;
mod expr;
mod fstr;
mod hints;
mod module;
mod move_closure;
pub use module::parse_module;
mod stmt;
use crate::ast::{Arena, ArrayLen, Expr, ExprId, Stmt, StmtId, TypeExpr};
use crate::lexer::{TokKind, Token, token::EOF_TOKEN};
use crate::span::{DiagBag, Fix, Span};
use crate::types::is_scalar_type_name;

pub(super) const MAX_NEST: u32 = 512;
pub(super) const MAX_CHAIN: u32 = 256;
const TD_MASK: usize = 0xffff;
const FLAG_PEQ: usize = 1 << 16;
const FLAG_IIF: usize = 1 << 17;
const VE_SHIFT: u32 = 18;
const VE_MASK: usize = 3 << 18;

#[derive(Clone, Copy)]
pub(super) struct Mark { list_body: (usize, usize), pub(super) pos: usize, pub(super) prev_span: Span, pub(super) diags_len: usize, pub(super) pending_gt: bool, pub(super) type_arg_depth: usize, pub(super) depth: u32 }

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BlockMode { SingleInline, MultiInline }

#[derive(Clone, Copy)]
pub(super) struct FrameOpts {
    pub(super) mode: BlockMode,
    pub(super) allow_comma: bool,
    pub(super) require_delim: bool,
    pub(super) require_indent: bool,
    pub(super) val_block: bool,
    pub(super) if_branch: bool,
    pub(super) fn_body: bool,
}

impl FrameOpts {
    const fn new(mode: BlockMode, allow_comma: bool, require_delim: bool, require_indent: bool, val_block: bool, if_branch: bool) -> Self {
        Self { mode, allow_comma, require_delim, require_indent, val_block, if_branch, fn_body: false }
    }
}

pub(super) const BLOCK_OPTS: FrameOpts = FrameOpts::new(BlockMode::SingleInline, false, true, true, false, false);
pub(super) const VAL_BLOCK_OPTS: FrameOpts = FrameOpts::new(BlockMode::SingleInline, false, true, true, true, false);
pub(super) const IF_BLOCK_OPTS: FrameOpts = FrameOpts::new(BlockMode::SingleInline, false, true, true, false, true);
pub(super) const IF_VAL_OPTS: FrameOpts = FrameOpts::new(BlockMode::SingleInline, false, true, true, true, true);
pub(super) const ITEMS_OPTS: FrameOpts = FrameOpts::new(BlockMode::MultiInline, true, false, false, false, false);
pub(super) const MATCH_OPTS: FrameOpts = FrameOpts::new(BlockMode::SingleInline, true, true, true, false, false);

pub struct Parser<'a> {
    pub(super) format_tail: Option<(&'a str, usize)>,
    literal_sources: &'a [fstr::LiteralSource<'a>],
    pub(super) tokens: &'a [Token],
    pub(super) pos: usize,
    pub(super) prev_span: Span,
    list_body: (usize, usize),
    pub(super) no_inline_catch: bool,
    pub(super) in_inline_arm: bool,
    pub(super) stop_at_as: bool,
    pub(super) in_call_arg: bool,
    pub(super) in_list_item: bool,
    pub(super) in_brace: bool, // permits semicolons, including in inline value arms
    pub(super) brace_depth: u32,
    pub(super) brace_close: Vec<u32>,
    scalar_receivers: Vec<(&'a str, &'a str)>,
    pub(super) pending_gt: bool,
    pub(super) type_arg_depth: usize,
    pub(super) depth: u32,
    pub arena: &'a mut Arena,
    pub diags: &'a mut DiagBag,
}

pub(crate) fn is_upper_ident(s: &str) -> bool {
    let b = s.as_bytes();
    b.first().is_some_and(u8::is_ascii_uppercase) || (b.first() == Some(&b'_') && b.get(1).is_some_and(u8::is_ascii_uppercase))
}

impl Parser<'_> {
    pub(super) fn tdepth(&self) -> usize { self.type_arg_depth & TD_MASK }
    pub(super) fn set_tdepth(&mut self, d: usize) { self.type_arg_depth = (self.type_arg_depth & !TD_MASK) | (d & TD_MASK); }
    pub(super) fn pending_eq(&self) -> bool { (self.type_arg_depth & FLAG_PEQ) != 0 }
    pub(super) fn set_pending_eq(&mut self, v: bool) { if v { self.type_arg_depth |= FLAG_PEQ; } else { self.type_arg_depth &= !FLAG_PEQ; } }
    pub(super) fn in_inline_if(&self) -> bool { (self.type_arg_depth & FLAG_IIF) != 0 }
    pub(super) fn set_in_inline_if(&mut self, v: bool) { if v { self.type_arg_depth |= FLAG_IIF; } else { self.type_arg_depth &= !FLAG_IIF; } }
    pub(super) fn val_end(&self) -> u8 { ((self.type_arg_depth & VE_MASK) >> VE_SHIFT) as u8 }
    pub(super) fn set_val_end(&mut self, v: u8) { self.type_arg_depth = (self.type_arg_depth & !VE_MASK) | (((v as usize) & 3) << VE_SHIFT); }

    pub(super) fn cur(&self) -> &Token { self.peek(0) }
    pub(super) fn peek(&self, off: usize) -> &Token { self.tokens.get(self.pos.saturating_add(off)).unwrap_or(&EOF_TOKEN) }
    pub(super) fn at(&self, k: &TokKind) -> bool { if self.pending_eq() { *k == TokKind::Eq } else { &self.cur().kind == k } }
    fn at_dot_record(&self) -> bool { self.at(&TokKind::Dot) && self.peek(1).kind == TokKind::LBrace && !self.peek(1).ws_before }
    pub(super) fn at_ident(&self) -> bool { !self.pending_eq() && matches!(self.cur().kind, TokKind::Ident(_)) }
    pub(super) fn at_member_ident(&self) -> bool { !self.pending_eq() && matches!(self.cur().kind, TokKind::Ident(_) | TokKind::Type) }
    pub(super) fn expect_member_ident(&mut self, what: &str) -> (String, Span) {
        if self.at(&TokKind::Type) { let sp = self.bump().span; return ("type".into(), sp); }
        self.expect_ident(what)
    }

    pub(super) fn save(&self) -> Mark {
        Mark { list_body: self.list_body, pos: self.pos, prev_span: self.prev_span, diags_len: self.diags.items.len(), pending_gt: self.pending_gt, type_arg_depth: self.type_arg_depth, depth: self.depth }
    }

    pub(super) fn restore(&mut self, m: Mark) {
        (self.list_body, self.pos, self.prev_span, self.pending_gt, self.type_arg_depth, self.depth) = (m.list_body, m.pos, m.prev_span, m.pending_gt, m.type_arg_depth, m.depth);
        self.diags.items.truncate(m.diags_len);
    }

    pub(super) fn enter_nest(&mut self) -> bool {
        if self.depth >= MAX_NEST {
            let sp = self.cur().span;
            self.diags.error("E020", sp, format!("nesting depth exceeds maximum of {MAX_NEST}"));
            self.pos = self.tokens.len();
            return false;
        }
        self.depth += 1; true
    }

    pub(super) fn step_chain(&mut self, steps: &mut u32) -> bool {
        if *steps >= MAX_CHAIN || self.depth >= MAX_NEST {
            let sp = self.cur().span;
            self.diags.error("E020", sp, "expression nesting depth exceeds limit");
            self.pos = self.tokens.len();
            return false;
        }
        *steps += 1; self.depth += 1; true
    }

    pub(super) fn span_from(&self, start: Span) -> Span {
        if self.prev_span.file == start.file {
            Span { file: start.file, start: start.start, end: start.end.max(self.prev_span.end) }
        } else {
            start
        }
    }

    pub(super) fn expr(&mut self, e: Expr, start: Span) -> ExprId {
        let sp = self.span_from(start);
        self.arena.expr(e, sp)
    }

    pub(super) fn stmt(&mut self, s: Stmt, start: Span) -> StmtId {
        let sp = self.span_from(start);
        self.arena.stmt(s, sp)
    }

    pub(super) fn with_flags<T>(&mut self, in_call_arg: bool, stop_at_as: bool,
        f: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let (pc, pa) = (self.in_call_arg, self.stop_at_as);
        (self.in_call_arg, self.stop_at_as) = (in_call_arg, stop_at_as);
        let res = f(self);
        (self.in_call_arg, self.stop_at_as) = (pc, pa);
        res
    }

    pub(super) fn bump(&mut self) -> Token {
        if self.pending_eq() { self.set_pending_eq(false); return Token { kind: TokKind::Eq, span: self.prev_span, ws_before: false, nl_before: false }; }
        let t = self.cur().clone();
        self.prev_span = t.span;
        if !matches!(t.kind, TokKind::Eof) { self.pos += 1; }
        t
    }

    pub(super) fn eat(&mut self, k: &TokKind) -> bool {
        if self.pending_eq() { if *k == TokKind::Eq { self.set_pending_eq(false); return true; } return false; }
        if self.at(k) { self.bump(); true } else { false }
    }

    pub(super) fn expect(&mut self, k: &TokKind, what: &str) -> Span {
        if self.eat(k) { self.prev_span } else {
            if *k == TokKind::RParen && self.recover_bool_words() && self.eat(k) { return self.prev_span; }
            let sp = self.cur().span;
            if self.pos >= self.tokens.len() && self.diags.items.last().is_some_and(|d| d.code == "E020") { return sp; }
            self.expected("E010", what);
            sp
        }
    }

    pub(super) fn expect_ident(&mut self, what: &str) -> (String, Span) {
        if !self.pending_eq() && let TokKind::Ident(s) = &self.cur().kind { let s = s.clone(); (s, self.bump().span) }
        else { let sp = self.cur().span; self.expected("E011", what); (String::new(), sp) }
    }

    pub(super) fn skip_nl(&mut self) { while !self.pending_eq() && matches!(self.cur().kind, TokKind::Newline | TokKind::Semi) { self.bump(); } }
    pub(super) fn skip_nl_and_docs(&mut self) { while !self.pending_eq() && matches!(self.cur().kind, TokKind::Newline | TokKind::Semi | TokKind::Doc(_)) { self.bump(); } }

    pub(super) fn collect_docs(&mut self) -> String {
        let mut lines = Vec::new();
        loop {
            self.skip_nl();
            if let TokKind::Doc(s) = &self.cur().kind { lines.push(s.clone()); self.bump(); } else { break; }
        }
        lines.join("\n")
    }

    pub(super) fn at_stmt_end(&self) -> bool { !self.pending_eq() && matches!(self.cur().kind, TokKind::Newline | TokKind::Semi | TokKind::Dedent | TokKind::RBrace | TokKind::Eof) }

    pub(super) fn after_brace(&mut self, open: usize) -> Option<usize> {
        let idx = self.pos.checked_add(open)?;
        if self.tokens.get(idx).is_none_or(|t| t.kind != TokKind::LBrace) { return None; }
        if self.brace_close.is_empty() { self.build_brace_close(); }
        let end = *self.brace_close.get(idx)? as usize;
        (end > idx).then(|| end - self.pos)
    }

    fn remove_block_colon(&mut self) { self.report_block_colon(self.pos); self.bump(); }
    fn report_block_colon(&mut self, pos: usize) {
        let colon = &self.tokens[pos];
        let sep = if colon.ws_before || self.tokens[pos + 1].ws_before { "" } else { " " }; // Keep FLAG:{...} from becoming FLAG{...}
        self.diags.error_fix("E017", colon.span, "remove `:` before `{ ... }` for a statement block",
            Fix { line: 0, at: colon.span.start as usize, old: ":".into(), new: sep.into() });
    }

    // A statement if without else yields void. Keep record expressions with continuations.
    fn unpaired_block(&mut self) -> bool {
        if !self.at(&TokKind::Colon) { return false; }
        let Some(mut i) = self.after_brace(1) else { return false };
        if !matches!(self.peek(i).kind, TokKind::Newline | TokKind::Semi | TokKind::RBrace | TokKind::Dedent | TokKind::Eof) {
            return false;
        }
        while matches!(self.peek(i).kind, TokKind::Newline | TokKind::Semi) { i += 1; }
        !matches!(self.peek(i).kind, TokKind::Else | TokKind::Elif)
    }

    pub(super) fn trust_has_expr_cont(&mut self) -> bool {
        let arena = matches!(&self.peek(1).kind, TokKind::Ident(s) if s == "arena");
        let Some(i) = self.after_brace(if arena { 2 } else { 1 }) else { return false };
        if arena { return self.peek(i).kind == TokKind::Catch || self.at_inline_catch(i) && self.peek(i + 2).kind != TokKind::LBrace; }
        match self.peek(i).kind {
            TokKind::Else => self.peek(i + 1).kind != TokKind::Colon && !(self.in_inline_if() && self.peek(i + 1).kind == TokKind::LBrace),
            TokKind::AndAnd | TokKind::OrOr | TokKind::EqEq | TokKind::BangEq | TokKind::Lt | TokKind::LtEq | TokKind::Gt | TokKind::GtEq
            | TokKind::Plus | TokKind::Minus | TokKind::Star | TokKind::Slash | TokKind::Pct | TokKind::Amp | TokKind::Pipe | TokKind::Caret
            | TokKind::Shl | TokKind::Shr | TokKind::QDot | TokKind::QLBrack | TokKind::QQ | TokKind::Question | TokKind::As | TokKind::In | TokKind::Catch => true,
            TokKind::Dot | TokKind::LBrack | TokKind::LParen => !self.peek(i).ws_before,
            TokKind::Bang => self.at_inline_catch(i),
            _ => false,
        }
    }

    pub(super) fn try_parse_else_trap(&mut self) -> Option<StmtId> {
        if self.pending_eq() || !matches!(&self.cur().kind, TokKind::Ident(s) if s == "trap")
            || self.peek(1).kind != TokKind::LParen || self.peek(1).ws_before || self.peek(2).kind != TokKind::RParen { return None; }
        let sp = self.bump().span;
        let callee = self.expr(Expr::Ident("trap".into()), sp);
        self.bump(); self.bump();
        let call = self.expr(Expr::Call { callee, type_args: Vec::new(), args: Vec::new() }, sp);
        Some(self.stmt(Stmt::Expr(call), sp))
    }

    pub(super) fn recover_line(&mut self) {
        self.set_pending_eq(false);
        while !matches!(self.cur().kind, TokKind::Newline | TokKind::Dedent | TokKind::Eof) { self.bump(); }
        self.skip_nl();
    }

    fn push_framed_item<T>(
        &mut self,
        opts: FrameOpts,
        out: &mut Vec<T>,
        parse_item: &mut impl FnMut(&mut Self) -> Option<T>,
        recover_line: bool,
    ) {
        let before = self.pos;
        if let Some(v) = parse_item(self) { out.push(v); }
        if self.at(&TokKind::Comma) {
            if opts.allow_comma { self.bump(); } else { self.statement_comma(before, recover_line); }
        }
        self.eat(&TokKind::Semi);
        if self.pos == before {
            if recover_line {
                self.recover_line();
            } else {
                self.bump();
            }
        }
    }

    /// Parses a `{ ... }`, `:\n<Indent> ... <Dedent>`, or `: inline` block with progress guards.
    pub(super) fn parse_framed<T>(&mut self, opts: FrameOpts,
        mut parse_item: impl FnMut(&mut Self) -> Option<T>,
    ) -> Vec<T> {
        let (mut items, prev_brace, prev_iif, prev_ve) = (Vec::new(), self.in_brace, self.in_inline_if(), self.val_end());
        let prev_catch = self.no_inline_catch;
        if opts.require_delim && !matches!(self.cur().kind, TokKind::Colon | TokKind::LBrace) { self.recover_bool_words(); }
        if self.eat(&TokKind::LBrace) {
            self.brace_depth += 1;
            self.in_brace = true; self.no_inline_catch = false; self.set_in_inline_if(false); self.set_val_end(u8::from(opts.val_block));
            while !matches!(self.cur().kind, TokKind::RBrace | TokKind::Eof) {
                self.skip_nl_and_docs();
                if opts.allow_comma && self.eat(&TokKind::Comma) { continue; }
                if matches!(self.cur().kind, TokKind::RBrace | TokKind::Eof) { break; }
                self.push_framed_item(opts, &mut items, &mut parse_item, false);
            }
            self.in_brace = prev_brace; self.no_inline_catch = prev_catch; self.set_in_inline_if(prev_iif); self.set_val_end(prev_ve);
            self.brace_depth -= 1;
            self.expect(&TokKind::RBrace, "`}`");
            return items;
        }
        if !self.eat(&TokKind::Colon) {
            if opts.require_delim { self.expect(&TokKind::Colon, "`:` or `{`"); }
            return items;
        }
        let colon = self.pos - 1;
        if self.eat(&TokKind::Newline) {
            self.in_brace = false; self.no_inline_catch = false; self.set_in_inline_if(false); self.set_val_end(if opts.val_block { 2 } else { 0 });
            if self.eat(&TokKind::Indent) {
                while !matches!(self.cur().kind, TokKind::Dedent | TokKind::Eof) {
                    self.skip_nl_and_docs();
                    if matches!(self.cur().kind, TokKind::Dedent | TokKind::Eof) { break; }
                    self.push_framed_item(opts, &mut items, &mut parse_item, true);
                    let prev_ok = self.pos > 0
                        && matches!(self.tokens[self.pos - 1].kind, TokKind::Dedent | TokKind::Newline | TokKind::Semi);
                    if opts.mode == BlockMode::SingleInline && !opts.allow_comma && !self.at_stmt_end() && !prev_ok {
                        if !self.recover_bool_words() {
                            self.unexpected_token("E010", "in statement");
                        }
                        self.recover_line();
                    }
                }
                self.eat(&TokKind::Dedent);
            } else if opts.require_indent {
                self.emit_missing_indent(opts.if_branch && !opts.val_block);
            }
            self.in_brace = prev_brace; self.no_inline_catch = prev_catch; self.set_in_inline_if(prev_iif); self.set_val_end(prev_ve);
            return items;
        }
        if self.brace_depth > 0 && opts.require_indent && self.cur().nl_before {
            self.diags.error("E010", self.tokens[colon].span, "indented ':' blocks are not allowed inside '{ ... }', use '{ ... }' or move into a helper fn");
            return items;
        }
        if opts.mode == BlockMode::SingleInline {
            if opts.if_branch { self.set_in_inline_if(true); }
            self.set_val_end(if opts.val_block { 3 } else { 0 });
            if !self.at_stmt_end() && let Some(v) = parse_item(self) {
                items.push(v);
                self.note_list_body(colon);
                if opts.fn_body && self.at(&TokKind::Comma) { self.statement_comma(colon + 1, true); }
                if !prev_brace && !opts.allow_comma && self.at(&TokKind::Semi) {
                    self.diags.error("E017", self.cur().span, "use `{ ... }` for multiple statements after `:`");
                    if opts.fn_body { self.recover_line(); }
                }
            }
            self.set_in_inline_if(prev_iif); self.set_val_end(prev_ve);
        } else {
            while !self.at_stmt_end() { self.push_framed_item(opts, &mut items, &mut parse_item, false); }
        }
        items
    }

    pub(super) fn starts_explicit_type(&self) -> bool { !self.pending_gt && !self.pending_eq() && self.starts_type_at(self.pos) }

    pub(super) fn starts_type_at(&self, i: usize) -> bool {
        let cur = self.tokens.get(i).unwrap_or(&EOF_TOKEN);
        match &cur.kind {
            TokKind::Star | TokKind::Const | TokKind::LBrack | TokKind::Question | TokKind::QLBrack | TokKind::Fn => true,
            TokKind::LParen => self.starts_type_at(i + 1),
            TokKind::Ident(s) => {
                let p1 = self.tokens.get(i + 1).unwrap_or(&EOF_TOKEN);
                let p2 = self.tokens.get(i + 2).unwrap_or(&EOF_TOKEN);
                is_scalar_type_name(s)
                    || is_upper_ident(s)
                    || p1.kind == TokKind::LBrack
                    || (p1.kind == TokKind::Dot && (p2.kind == TokKind::Type || matches!(&p2.kind, TokKind::Ident(t) if is_upper_ident(t))))
            }
            _ => false,
        }
    }

    pub(super) fn parse_type(&mut self) -> TypeExpr { self.parse_type_in(false) }

    fn parse_type_in(&mut self, named: bool) -> TypeExpr {
        if !self.enter_nest() { return TypeExpr::Void; }
        let r = self.parse_type_inner(named); self.depth -= 1; r
    }

    fn parse_type_inner(&mut self, named: bool) -> TypeExpr {
        if self.eat(&TokKind::Question) {
            return TypeExpr::Opt(Box::new(self.parse_type_in(named)));
        }
        if self.eat(&TokKind::QLBrack) {
            return TypeExpr::Opt(Box::new(self.parse_bracket_type(named)));
        }
        if self.eat(&TokKind::Const) {
            if self.eat(&TokKind::LBrack) {
                self.expect(&TokKind::RBrack, "`]` in `const []T`");
                return TypeExpr::Slice { is_const: true, inner: Box::new(self.parse_type_in(named)) };
            }
            self.expect(&TokKind::Star, "`*` or `[]` after `const`");
            return TypeExpr::Ptr { is_const: true, inner: Box::new(self.parse_type_in(named)) };
        }
        if self.eat(&TokKind::Star) {
            let is_const = self.eat(&TokKind::Const);
            return TypeExpr::Ptr { is_const, inner: Box::new(self.parse_type_in(named)) };
        }
        if self.eat(&TokKind::LBrack) { return self.parse_bracket_type(named); }
        if self.at(&TokKind::Fn) || matches!(&self.cur().kind, TokKind::Ident(s) if s == "Fn" || s == "OwnedFn")
            && self.peek(1).kind == TokKind::LParen
        { return self.parse_fn_ptr_type(named); }
        if self.eat(&TokKind::LParen) {
            let saved_td = self.tdepth(); self.set_tdepth(0);
            let elems = self.parse_csv(&TokKind::RParen, |p| Some(p.parse_type()));
            self.set_tdepth(saved_td);
            self.expect(&TokKind::RParen, "`)`");
            if elems.len() == 1 { return elems.into_iter().next().unwrap(); }
            return TypeExpr::Tuple(elems);
        }
        let (first, _) = self.expect_ident("type name");
        let (module, name) = if !self.pending_gt && (!self.cur().ws_before || !self.at_dot_record())
            && self.eat(&TokKind::Dot) {
            (Some(first), self.expect_member_ident("qualified type name").0)
        } else { (None, first) };
        if module.is_none() && name == "void" { return TypeExpr::Void; }
        let mut base = if !self.pending_gt && !self.pending_eq() && !is_scalar_type_name(&name)
            && self.at(&TokKind::Lt) && !self.cur().ws_before
            && let Some(args) = self.try_parse_type_args()
        {
            TypeExpr::Generic { module, name, args }
        } else {
            match module { Some(m) => TypeExpr::Qual(m, name), None => TypeExpr::Named(name) }
        };
        let mut steps = 0;
        while !self.pending_gt && !self.pending_eq() && self.at(&TokKind::LBrack) && !self.cur().ws_before {
            if !self.step_chain(&mut steps) { break; }
            self.bump();
            let len = self.parse_array_len();
            self.expect(&TokKind::RBrack, "`]`");
            base = TypeExpr::Array { inner: Box::new(base), len };
        }
        self.depth -= steps;
        base
    }

    fn parse_bracket_type(&mut self, named: bool) -> TypeExpr {
        if self.eat(&TokKind::RBrack) { return TypeExpr::Slice { is_const: false, inner: Box::new(self.parse_type_in(named)) }; }
        let len = self.parse_array_len();
        self.expect(&TokKind::RBrack, "`]`");
        TypeExpr::Array { inner: Box::new(self.parse_type_in(named)), len }
    }

    fn parse_array_len(&mut self) -> ArrayLen {
        if self.at(&TokKind::RBrack) || self.at_stmt_end() {
            self.diags.error("E015", self.cur().span, "expected array length integer or constant");
            return ArrayLen::Lit(0);
        }
        if let TokKind::Int(v) = self.cur().kind && self.peek(1).kind == TokKind::RBrack { self.bump(); return ArrayLen::Lit(v); }
        if matches!(self.cur().kind, TokKind::Ident(_)) {
            if self.peek(1).kind == TokKind::RBrack { return ArrayLen::Const(self.expect_ident("array length").0); }
            if self.peek(1).kind == TokKind::Dot && matches!(self.peek(2).kind, TokKind::Ident(_) | TokKind::Type) && self.peek(3).kind == TokKind::RBrack {
                let base = self.expect_ident("array length").0; self.bump();
                return ArrayLen::Prop(base, self.expect_member_ident("array length property").0);
            }
        }
        let saved_td = self.tdepth(); self.set_tdepth(0);
        let eid = self.with_delim(false, false, Self::parse_expr);
        self.set_tdepth(saved_td);
        ArrayLen::Expr(eid)
    }

    pub(super) fn parse_csv<T>(&mut self, close: &TokKind, mut f: impl FnMut(&mut Self) -> Option<T>) -> Vec<T> {
        let mut out = Vec::new();
        while !self.at(close) && !self.at_stmt_end() {
            self.check_list_item();
            let before = self.pos;
            if let Some(v) = f(self) { out.push(v); }
            self.eat(&TokKind::Comma);
            if self.pos == before { self.bump(); }
        }
        out
    }

    fn eat_type_gt(&mut self) -> bool {
        if self.pending_gt { self.pending_gt = false; return true; }
        if self.eat(&TokKind::Gt) { return true; }
        if !self.pending_eq() {
            if self.at(&TokKind::GtEq) { self.bump(); self.set_pending_eq(true); return true; }
            if self.tdepth() > 1 && self.at(&TokKind::Shr) { self.bump(); self.pending_gt = true; return true; }
            if self.tdepth() > 1 && self.at(&TokKind::ShrEq) { self.bump(); self.pending_gt = true; self.set_pending_eq(true); return true; }
        }
        false
    }

    pub(super) fn try_parse_type_args(&mut self) -> Option<Vec<TypeExpr>> {
        if self.pending_gt || self.pending_eq() || !self.at(&TokKind::Lt) { return None; }
        let mark = self.save();
        self.bump(); self.set_tdepth(self.tdepth() + 1);
        let mut args = Vec::new();
        loop {
            if !self.starts_explicit_type() { self.restore(mark); return None; }
            args.push(self.parse_type());
            if self.diags.items.len() != mark.diags_len { self.restore(mark); return None; }
            if self.eat_type_gt() { self.set_tdepth(self.tdepth() - 1); return Some(args); }
            if !self.eat(&TokKind::Comma) { self.restore(mark); return None; }
            if self.eat_type_gt() { self.set_tdepth(self.tdepth() - 1); return Some(args); }
        }
    }
}
