use crate::ast::{Expr, Stmt, StmtId};
use crate::lexer::TokKind;
use crate::span::{Fix, Span};

use super::Parser;

impl Parser<'_> {
    pub(super) fn parse_dotted_import(&mut self, path: &mut String, dot_sp: crate::span::Span) {
        self.diags.error_fix(
            "E010",
            dot_sp,
            "use '/' in module import paths: 'import a/b'",
            Fix { line: 0, at: dot_sp.start as usize, old: ".".into(), new: "/".into() },
        );
        loop {
            let (seg, _) = self.expect_ident("module path segment");
            if !seg.is_empty() {
                path.push('/');
                path.push_str(&seg);
            }
            if !self.at(&TokKind::Dot) || !matches!(self.peek(1).kind, TokKind::Ident(_)) {
                break;
            }
            let sp = self.bump().span;
            self.diags.error_fix(
                "E010",
                sp,
                "use '/' in module import paths: 'import a/b'",
                Fix { line: 0, at: sp.start as usize, old: ".".into(), new: "/".into() },
            );
        }
    }

    /// Detects top-level `use a.b` / `use a/b` or `def foo(...)`.
    /// Returns 0 for normal decl, 1 if `use` error consumed, 2 if `def` skipped before fn decl.
    pub(super) fn check_top_transfer_habit(&mut self) -> u8 {
        let TokKind::Ident(s) = &self.cur().kind else { return 0 };
        match s.as_str() {
            "use" if matches!(self.peek(1).kind, TokKind::Ident(_))
                && matches!(self.peek(2).kind, TokKind::Dot | TokKind::Slash) =>
            {
                let sp = self.cur().span;
                self.diags.error("E010", sp, "use 'import' for modules at top level (e.g. 'import std/fs')");
                self.recover_line();
                1
            }
            "def" if matches!(self.peek(1).kind, TokKind::Ident(_))
                && matches!(self.peek(2).kind, TokKind::LParen | TokKind::Lt) =>
            {
                let sp = self.bump().span;
                self.diags.error("E010", sp, "functions in qq do not use 'def': write 'foo(...)'");
                2
            }
            "func" if matches!(self.peek(1).kind, TokKind::Ident(_))
                && matches!(self.peek(2).kind, TokKind::LParen | TokKind::Lt) =>
            {
                let sp = self.cur().span;
                let next = self.peek(1).span;
                let msg = "functions in qq omit 'func': write 'name(...):'";
                let mut old = String::from("func");
                let tail = next.start.saturating_sub(sp.end) as usize;
                for _ in 0..tail { old.push(' '); }
                if next.start > sp.start && old.len() == (next.start - sp.start) as usize {
                    self.diags.error_fix("E010", sp, msg, Fix { line: 0, at: sp.start as usize, old, new: String::new() });
                } else {
                    self.diags.error("E010", sp, msg);
                }
                self.bump();
                2
            }
            _ => 0,
        }
    }

    pub(super) fn eat_pipe_effect_sep(&mut self) -> bool {
        if !self.at(&TokKind::Pipe) || !matches!(self.peek(1).kind, TokKind::Ident(_)) {
            return false;
        }
        let sp = self.bump().span;
        self.diags.error_fix(
            "E010",
            sp,
            "separate effects with spaces: 'uses io alloc'",
            Fix { line: 0, at: sp.start as usize, old: "|".into(), new: " ".into() },
        );
        true
    }

    fn starts_local_binding(&self, off: usize) -> bool {
        if !matches!(self.peek(off).kind, TokKind::Ident(_)) { return false; }
        matches!(self.peek(off + 1).kind, TokKind::Eq | TokKind::ColonEq | TokKind::Colon)
            || (self.peek(off + 1).ws_before && self.starts_type_at(self.pos + off + 1))
    }

    /// Checks for a misplaced `let [mut]` or local `mut` prefix and attaches a delete fix when valid.
    /// Returns `Some(stmt)` if an `x: T` line was recovered, or `None` after stripping the prefix.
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
        let msg = if is_let {
            "locals in qq do not use 'let' or 'mut': write 'x = ...'"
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
        let prev_end = self.peek(next_off - 1).span.end;
        let tail = next.start.saturating_sub(prev_end) as usize;
        for _ in 0..tail { old.push(' '); }
        // Only attach an automatic fix when tokens sit on one line with plain ASCII spaces.
        if next.start > sp.start && old.len() == (next.start - sp.start) as usize && !has_colon {
            self.diags.error_fix("E010", sp, msg, Fix { line: 0, at: sp.start as usize, old, new: String::new() });
        } else {
            self.diags.error("E010", sp, msg);
        }
        self.bump();
        if is_let && has_mut { self.bump(); }
        if has_colon {
            // Skip `x: T = ...` so the parser does not emit secondary cascade errors on `:`.
            self.recover_line();
            let z = self.expr(Expr::Int(0), *start);
            return Some(self.stmt(Stmt::Expr(z), *start));
        }
        *start = self.cur().span;
        None
    }

    // Inline arms and nested returns leave commas for the enclosing call or arm list.
    pub(super) fn statement_comma(&mut self, recover_line: bool) {
        self.diags.error("E010", self.cur().span, "unexpected ',' after a statement. Use separate lines for statements or parentheses for a tuple, as in 'return (a, b)'");
        if recover_line { self.recover_line(); } else { self.bump(); }
    }

    pub(super) fn check_stmt_trailing_habit(&mut self) {
        if self.pending_eq() || self.in_call_arg { return; }
        match &self.cur().kind {
            TokKind::Ident(s) if s == "or"
                && matches!(self.peek(1).kind, TokKind::LBrace | TokKind::Return | TokKind::Break | TokKind::Continue) =>
            {
                let sp = self.bump().span;
                self.diags.error(
                    "E010",
                    sp,
                    "unexpected 'or': handle errors with '!_: ...' or 'catch { _: ... }', optionals with 'else ...' or '??'",
                );
                if self.at(&TokKind::LBrace) {
                    let _ = self.parse_block();
                } else {
                    self.recover_line();
                }
            }
            TokKind::Bang if !self.at_inline_catch(0) && !self.cur().ws_before => {
                let sp = self.bump().span;
                self.diags.error(
                    "E010",
                    sp,
                    "unexpected '!': propagate errors with '?' or handle with '!tag: ...'",
                );
            }
            _ => {}
        }
    }

    // Another declaration can follow an inline function on the same line.
    // Preserve its header, including type arguments closed by '>=' or '>>='.
    fn may_start_decl(&self) -> bool {
        use TokKind::*;
        let (mut depth, mut params, mut generic) = (0, false, false);
        for (i, t) in self.tokens.iter().enumerate().skip(self.pos) {
            match &t.kind {
                LParen => { depth += 1; params = true; }
                LBrack | QLBrack => depth += 1,
                RParen | RBrack if depth > 0 => depth -= 1,
                _ if depth > 0 => {}
                Newline | Dedent | Semi | Eof => break,
                Eq | Colon | LBrace | Match => return true,
                Lt if !t.ws_before => generic |= self.peek(i + 1 - self.pos).kind == LParen || self.starts_type_at(i + 1),
                GtEq | ShrEq if generic => return true,
                Ident(s) if params && (s == "req" || s == "ens") => return true,
                _ => {}
            }
        }
        false
    }

    // Only after a required delimiter or statement boundary failed. In comma-free
    // argument lists and braced blocks these names can be separate expressions.
    pub(super) fn recover_bool_words(&mut self) -> bool { self.recover_bool_tail(false) }

    pub(super) fn recover_bool_tail(&mut self, inline_fn: bool) -> bool {
        let mut reported = false;
        while !self.pending_eq() && self.pos > 0 && self.pos < self.tokens.len() {
            let prev = &self.tokens[self.pos - 1];
            let infix = matches!(&self.cur().kind, TokKind::Ident(s) if s == "and" || s == "or");
            if !infix && !matches!(&prev.kind, TokKind::Ident(s) if s == "not") { break; }
            if !matches!(self.peek(usize::from(infix)).kind, TokKind::Ident(_) | TokKind::LParen
                | TokKind::True | TokKind::False | TokKind::Bang | TokKind::Star
                | TokKind::Int(_) | TokKind::Float(_) | TokKind::Char(_) | TokKind::Str(_)) { break; }
            if !reported {
                if inline_fn && self.may_start_decl() { return false; }
                let sp = if infix { self.cur().span } else { prev.span };
                self.diags.error("E010", sp, "use '&&' for 'and', '||' for 'or' and '!' for 'not'");
                if inline_fn { self.recover_line(); return true; }
                reported = true;
            }
            if infix { self.bump(); }
            let before = self.pos;
            self.parse_expr();
            if self.pos == before { break; }
        }
        reported
    }

    pub(super) fn missing_array_end(&mut self, items: usize) {
        if items == 1 && self.at(&TokKind::Semi) && self.pos > 0 && self.tokens[self.pos - 1].kind != TokKind::Comma
            && matches!(self.peek(1).kind, TokKind::Int(_) | TokKind::Ident(_)) && self.peek(2).kind == TokKind::RBrack
        {
            let sp = self.bump().span;
            self.diags.error("E010", sp, "array literals list each element. Use 'buf byte[32]' for 32 zero bytes or 'vec.filled<T>(n, value)' for a vector of non-owning values");
            self.bump();
        }
        self.expect(&TokKind::RBrack, "`]`");
    }

    // Newlines survive inside braces, indentation does not. Commit only a complete line
    // that cannot be an arm. A bare name or literal may be a sibling missing its delimiter.
    fn arm_body_line(&mut self, start: usize) -> Option<usize> {
        use TokKind::*;
        let mut control = match &self.peek(start).kind {
            If | Elif | Else | While | For => true,
            Return | Fail | Break | Continue | Defer | LParen => false,
            Ident(name) if name != "_" && matches!(self.peek(start + 1).kind,
                LParen | Eq | ColonEq | As | Plus | Minus | Star | Slash | Pct) => false,
            _ => return Option::None,
        };
        let (mut i, mut depth) = (start, 0);
        while i - start < super::MAX_CHAIN as usize {
            match self.peek(i).kind {
                LParen | LBrack | QLBrack => depth += 1,
                RParen | RBrack if depth > 0 => depth -= 1,
                Comma if depth > 0 => {}
                Newline | Semi | Comma | RBrace | Eof | Dedent => {
                    if control || depth > 0 || matches!(self.peek(i - 1).kind,
                        Plus | Minus | Star | Slash | Pct | Eq | ColonEq | As | Fail | Defer) { return Option::None; }
                    return Some(i);
                }
                Colon if control && i > start + 1 && depth == 0 => control = false,
                LBrace if control && i > start + 1 && depth == 0 => {
                    let end = self.after_brace(i)?;
                    if end - start > super::MAX_CHAIN as usize || (i..end).any(|j| self.peek(j).kind == Match) { return Option::None; }
                    i = end;
                    control = false;
                    continue;
                }
                RParen | RBrack | Colon | LBrace | FatArrow | DotDot | DotDotEq | Pipe | Match => return Option::None,
                _ => {}
            }
            i += 1;
        }
        Option::None
    }

    pub(super) fn recover_braced_arm(&mut self) -> bool {
        if self.brace_depth == 0 || !self.at(&TokKind::Colon) || self.peek(1).kind != TokKind::Newline { return false; }
        let mut end = 0;
        while let Some(i) = self.arm_body_line(if end == 0 { 2 } else { end + 1 }) {
            end = i;
            if self.peek(i).kind != TokKind::Newline { break; }
        }
        if end == 0 { return false; }
        self.diags.error("E016", self.cur().span, "inside a braced match, use '{ ... }' for a multi-line arm");
        self.prev_span = self.peek(end - 1).span;
        self.pos += end;
        true
    }

    pub(super) fn eat_empty_wild_arm(&mut self, pat: &crate::ast::Pattern) -> bool {
        if !matches!(pat, crate::ast::Pattern::Wild) || !self.at(&TokKind::Colon) { return false; }
        // Failed patterns also produce Wild. Offer a fix only for an actual empty underscore arm.
        if self.pos == 0 || !matches!(&self.tokens[self.pos - 1].kind, TokKind::Ident(s) if s == "_") { return false; }
        if self.brace_depth > 0 && self.peek(1).kind == TokKind::Newline {
            let delim = match self.peek(2).kind {
                TokKind::RBrace | TokKind::Comma | TokKind::Eof => 0,
                TokKind::Dot if matches!(self.peek(3).kind, TokKind::Ident(_)) => 4,
                TokKind::Ident(_) | TokKind::True | TokKind::False | TokKind::Char(_) | TokKind::Str(_) | TokKind::Int(_) => 3,
                _ => return false,
            };
            if delim != 0 && !matches!(self.peek(delim).kind, TokKind::Colon | TokKind::FatArrow | TokKind::LBrace) { return false; }
        }
        let empty = (self.peek(1).kind == TokKind::Newline && self.peek(2).kind != TokKind::Indent)
            || matches!(self.peek(1).kind, TokKind::Dedent | TokKind::RBrace | TokKind::Comma | TokKind::Eof);
        if !empty { return false; }
        let csp = self.bump().span;
        self.diags.error_fix("E016", csp, "empty match arm requires '{}' (write '_: {}')",
            Fix { line: 0, at: csp.start as usize, old: ":".into(), new: ": {}".into() });
        true
    }

    pub(super) fn expected(&mut self, code: &'static str, what: &str) {
        self.diags.error(code, self.cur().span, format!("expected {what}, found {}", self.tok_desc()));
    }

    pub(super) fn unexpected_token(&mut self, code: &'static str, context: &str) {
        let desc = self.tok_desc();
        let hint = if code == "E012" && matches!(self.cur().kind, TokKind::If | TokKind::While | TokKind::For
            | TokKind::Return | TokKind::Fail | TokKind::Defer | TokKind::Match) {
            " (put statements inside a function)"
        } else { "" };
        self.diags.error(code, self.cur().span, format!("unexpected {desc} {context}{hint}"));
    }

    fn tok_desc(&self) -> String {
        if self.pending_eq() { return "'='".into(); }
        match &self.cur().kind {
            TokKind::Eof => "end of file".into(),
            TokKind::Newline => "newline".into(),
            TokKind::Indent => "indentation".into(),
            TokKind::Dedent => "dedent".into(),
            TokKind::Ident(s) => format!("'{s}'"),
            TokKind::Int(_) => "integer".into(),
            TokKind::Float(_) => "float".into(),
            TokKind::Char(_) => "char".into(),
            TokKind::Str(_) => "string".into(),
            TokKind::FStr(_) => "f-string".into(),
            TokKind::Doc(_) => "doc comment".into(),
            TokKind::Struct => "'struct'".into(), TokKind::Packed => "'packed'".into(),
            TokKind::Enum => "'enum'".into(), TokKind::Iface => "'iface'".into(),
            TokKind::Type => "'type'".into(), TokKind::Const => "'const'".into(),
            TokKind::Mut => "'mut'".into(), TokKind::Extern => "'extern'".into(),
            TokKind::Import => "'import'".into(), TokKind::Fn => "'fn'".into(),
            TokKind::Pub => "'pub'".into(), TokKind::Uses => "'uses'".into(),
            TokKind::If => "'if'".into(), TokKind::Elif => "'elif'".into(),
            TokKind::Else => "'else'".into(), TokKind::While => "'while'".into(),
            TokKind::For => "'for'".into(), TokKind::In => "'in'".into(),
            TokKind::Match => "'match'".into(), TokKind::Return => "'return'".into(),
            TokKind::Fail => "'fail'".into(), TokKind::Catch => "'catch'".into(),
            TokKind::Break => "'break'".into(), TokKind::Continue => "'continue'".into(),
            TokKind::Defer => "'defer'".into(), TokKind::Trust => "'trust'".into(),
            TokKind::Use => "'use'".into(), TokKind::With => "'with'".into(),
            TokKind::As => "'as'".into(), TokKind::True => "'true'".into(),
            TokKind::False => "'false'".into(), TokKind::None => "'none'".into(),
            TokKind::Test => "'test'".into(),
            TokKind::EqEq => "'=='".into(), TokKind::BangEq => "'!='".into(),
            TokKind::LtEq => "'<='".into(), TokKind::GtEq => "'>='".into(),
            TokKind::AndAnd => "'&&'".into(), TokKind::OrOr => "'||'".into(),
            TokKind::Shl => "'<<'".into(), TokKind::Shr => "'>>'".into(),
            TokKind::DotDot => "'..'".into(), TokKind::DotDotEq => "'..='".into(),
            TokKind::QDot => "'?.'".into(), TokKind::QLBrack => "'?['".into(),
            TokKind::QQEq => "'??='".into(), TokKind::QQ => "'??'".into(),
            TokKind::PlusPlus => "'++'".into(), TokKind::MinusMinus => "'--'".into(),
            TokKind::PlusEq => "'+='".into(), TokKind::MinusEq => "'-='".into(),
            TokKind::StarEq => "'*='".into(), TokKind::SlashEq => "'/='".into(),
            TokKind::PctEq => "'%='".into(), TokKind::AndEq => "'&='".into(),
            TokKind::OrEq => "'|='".into(), TokKind::CaretEq => "'^='".into(),
            TokKind::ShlEq => "'<<='".into(), TokKind::ShrEq => "'>>='".into(),
            TokKind::ColonEq => "':='".into(), TokKind::MaxEq => "'max='".into(),
            TokKind::MinEq => "'min='".into(), TokKind::Arrow => "'->'".into(),
            TokKind::FatArrow => "'=>'".into(),
            TokKind::LParen => "'('".into(), TokKind::RParen => "')'".into(),
            TokKind::LBrack => "'['".into(), TokKind::RBrack => "']'".into(),
            TokKind::LBrace => "'{'".into(), TokKind::RBrace => "'}'".into(),
            TokKind::Colon => "':'".into(), TokKind::Semi => "';'".into(),
            TokKind::Comma => "','".into(), TokKind::Dot => "'.'".into(),
            TokKind::Eq => "'='".into(), TokKind::Bang => "'!'".into(),
            TokKind::Question => "'?'".into(), TokKind::Plus => "'+'".into(),
            TokKind::Minus => "'-'".into(), TokKind::Star => "'*'".into(),
            TokKind::Slash => "'/'".into(), TokKind::Pct => "'%'".into(),
            TokKind::Amp => "'&'".into(), TokKind::Pipe => "'|'".into(),
            TokKind::Caret => "'^'".into(), TokKind::Tilde => "'~'".into(),
            TokKind::Lt => "'<'".into(), TokKind::Gt => "'>'".into(),
            TokKind::At => "'@'".into(),
        }
    }

    pub(super) fn recover_indent(&mut self) {
        let mut levels = 1u32;
        while levels > 0 && !self.at(&TokKind::Eof) {
            match self.bump().kind {
                TokKind::Indent => levels += 1,
                TokKind::Dedent => levels -= 1,
                _ => {}
            }
        }
    }

    pub(super) fn eat_is_none_habit(&mut self) -> Option<crate::ast::BinOp> {
        let TokKind::Ident(s) = &self.cur().kind else { return None };
        if s != "is" { return None; }
        let neg = match &self.peek(1).kind {
            TokKind::None => false,
            TokKind::Ident(n) if n == "not" && self.peek(2).kind == TokKind::None => true,
            _ => return None,
        };
        let sp = self.bump().span;
        if neg { self.bump(); }
        self.bump();
        self.diags.error("E010", sp, "use '== none' or '!= none' instead of 'is none'");
        Some(if neg { crate::ast::BinOp::Ne } else { crate::ast::BinOp::Eq })
    }

    pub(super) fn emit_missing_indent(&mut self) {
        let msg = if self.brace_depth > 0 {
            "expected indented block (indented ':' blocks are not allowed inside '{ ... }', use '{ ... }' or move into a helper fn)"
        } else {
            "expected indented block"
        };
        self.diags.error("E016", self.cur().span, msg);
    }

    // An invalid statement in a record can be the first sign of a missing nested handler colon.
    // Look back only on error and stop at the innermost delimiter.
    fn nested_handler_tags(&self) -> Option<String> {
        if !self.in_inline_arm || !self.in_call_arg { return None; }
        let mut depth = 0;
        let limit = self.pos.saturating_sub(super::MAX_CHAIN as usize);
        for open in (limit..self.pos).rev() {
            match self.tokens[open].kind {
                TokKind::RBrace | TokKind::RParen | TokKind::RBrack => depth += 1,
                TokKind::LBrace | TokKind::LParen | TokKind::LBrack | TokKind::QLBrack if depth > 0 => depth -= 1,
                TokKind::LParen | TokKind::LBrack | TokKind::QLBrack => return None,
                TokKind::LBrace => {
                    let mut i = open;
                    while i >= limit + 3 && matches!(self.tokens[i - 1].kind, TokKind::Ident(_)) {
                        i -= 2;
                        if self.tokens[i].kind == TokKind::Pipe { continue; }
                        if self.tokens[i].kind != TokKind::Bang || self.tokens[i - 1].kind != TokKind::RParen { return None; }
                        let mut tags = String::new();
                        for t in &self.tokens[i + 1..open] {
                            if let TokKind::Ident(s) = &t.kind { tags.push_str(s); } else { tags.push('|'); }
                        }
                        return Some(tags);
                    }
                    return None;
                }
                _ => {}
            }
        }
        None
    }

    pub(super) fn unexpected_expr(&mut self, start: Span) {
        let sp = self.cur().span;
        let desc = self.tok_desc();
        let in_br = self.brace_depth > 0;
        let (msg, skip_ind, skip_col) = if self.pending_eq() {
            (format!("expected expression, found {desc}"), false, false)
        } else if matches!(self.cur().kind, TokKind::Fail | TokKind::Return) && let Some(tags) = self.nested_handler_tags() {
            (format!("expected expression, found {desc} (use '!{tags}: {{ ... }}' for a nested handler)"), false, false)
        } else {
            match self.cur().kind {
                TokKind::Colon if in_br => (
                    "expected expression, found ':' (indented ':' blocks are not allowed inside '{ ... }', use '{ ... }' or move into a helper fn)".into(),
                    false, false,
                ),
                TokKind::Else | TokKind::Elif if in_br => (
                    format!("expected expression, found {desc} (use 'if c {{ ... }} else {{ ... }}' inside '{{ ... }}' or move into a helper fn)"),
                    false, true,
                ),
                TokKind::Newline => (
                    "expected expression, found newline (wrap multi-line expressions in '( ... )')".into(),
                    true, false,
                ),
                TokKind::Indent => (
                    "expected expression, found unexpected indentation (wrap multi-line expressions in '( ... )')".into(),
                    true, false,
                ),
                _ => (format!("expected expression, found {desc}"), false, false),
            }
        };
        self.diags.error("E010", if sp.start != 0 || sp.end != 0 { sp } else { start }, msg);
        let was_ind = !self.pending_eq() && self.cur().kind == TokKind::Indent;
        self.bump();
        if skip_col { let _ = self.eat(&TokKind::Colon); }
        if was_ind || (skip_ind && self.eat(&TokKind::Indent)) { self.recover_indent(); }
    }
}
