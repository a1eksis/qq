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

    pub(super) fn eat_empty_wild_arm(&mut self, pat: &crate::ast::Pattern) -> bool {
        if !matches!(pat, crate::ast::Pattern::Wild) || !self.at(&TokKind::Colon) { return false; }
        let empty = (self.peek(1).kind == TokKind::Newline && self.peek(2).kind != TokKind::Indent)
            || matches!(self.peek(1).kind, TokKind::Dedent | TokKind::RBrace | TokKind::Comma | TokKind::Eof);
        if !empty { return false; }
        let csp = self.bump().span;
        self.diags.error_fix("E016", csp, "empty match arm requires '{}' (write '_: {}')",
            Fix { line: 0, at: csp.start as usize, old: ":".into(), new: ": {}".into() });
        true
    }
}
