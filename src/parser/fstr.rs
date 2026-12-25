use crate::ast::{BinOp, CallArg, Expr, ExprId, FPart, UnOp};
use crate::lexer::{lex_at, TokKind, Token};
use crate::span::{Diag, Span};

use super::Parser;

// Match QQ's lexer and str.is_space at interpolation boundaries.
const INTERP_WS: [char; 4] = [' ', '\t', '\r', '\n'];

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn ends_with_kw(s: &str, kw: &str) -> bool {
    s.strip_suffix(kw).is_some_and(|pre| pre.bytes().last().is_none_or(|b| !b.is_ascii_alphanumeric() && b != b'_'))
}

fn ends_with_catch_arm(pre: &str) -> bool {
    let b = pre.as_bytes();
    let mut i = b.len();
    while i > 0 && is_ident_byte(b[i - 1]) { i -= 1; }
    if i == b.len() { return false; }
    let mut before = pre[..i].trim_end_matches(INTERP_WS);
    if let Some(rest) = before.strip_suffix("as") && rest.bytes().last().is_none_or(|c| !is_ident_byte(c)) {
        let r = rest.trim_end_matches(INTERP_WS);
        let rb = r.as_bytes();
        let mut j = rb.len();
        while j > 0 && is_ident_byte(rb[j - 1]) { j -= 1; }
        if j < rb.len() { before = r[..j].trim_end_matches(INTERP_WS); }
    }
    before.strip_suffix('!').is_some_and(|r| !r.trim_end_matches(INTERP_WS).is_empty()) || ends_with_kw(before, "catch")
}

fn unescape_interp_quotes(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let (mut i, mut q) = (0usize, 0u8);
    while i < b.len() {
        let c = b[i];
        if q != 0 {
            if c == b'\\' && i + 1 < b.len() {
                if q == 1 && b[i + 1] == b'"' { out.push(b'"'); q = 0; }
                else { out.push(c); out.push(b[i + 1]); }
                i += 2; continue;
            }
            if q != 1 && c == q { q = 0; }
            out.push(c); i += 1; continue;
        }
        if c == b'\\' && i + 1 < b.len() && b[i + 1] == b'"' { out.push(b'"'); q = 1; i += 2; continue; }
        if matches!(c, b'"' | b'\'') { q = c; }
        out.push(c); i += 1;
    }
    String::from_utf8(out).unwrap_or_default()
}

// A nested f-string must still parse the bytes the enclosing lexer produced.
// Keep the original spelling separately so a second pass cannot change the quotes.
#[derive(Clone, Copy)]
pub(super) struct LiteralSource<'a> {
    token: u32,
    base: usize,
    bytes: &'a [u8],
}

// Each enclosing interpolation can remove a backslash before the same quote.
fn quote_offsets(source: &[u8], decoded: &[u8]) -> Vec<usize> {
    let mut removed = Vec::new();
    if source.len() != decoded.len() {
        for (i, &b) in decoded.iter().enumerate() {
            if b == b'"' {
                while source.get(i + removed.len()) == Some(&b'\\') { removed.push(i); }
            }
        }
    }
    removed
}

fn restore_interp_spans<'a>(tokens: &mut [Token], errors: &mut [Diag], source: &'a [u8], base: usize, decoded: &[u8]) -> Vec<LiteralSource<'a>> {
    let removed = quote_offsets(source, decoded);
    // At a delimiter the removed backslash belongs to the quote on its right.
    let original = |at: usize| at + removed.partition_point(|&pos| pos < at);
    let span = |s: Span| Span::new(s.file, base + original(s.start as usize), base + original(s.end as usize));
    let mut nested = Vec::new();
    for tok in tokens {
        let old = tok.span;
        tok.span = span(old);
        if let TokKind::FStr(raw) = &tok.kind && old.end.saturating_sub(old.start) as usize == raw.len() + 3 {
            let lo = original(old.start as usize + 2);
            if let Some(bytes) = source.get(lo..original(old.end as usize - 1)) {
                nested.push(LiteralSource { token: tok.span.start, base: base + lo, bytes });
            }
        }
    }
    for error in errors { error.span = span(error.span); }
    nested
}

fn is_ident_byte(b: u8) -> bool { b.is_ascii_alphanumeric() || b == b'_' }

fn parse_fmt_spec(sp: &str) -> u32 {
    // Fixed precision uses the same extra-argument flag as integer widths.
    if let [b'.', d] | [b'.', d, b'f'] = sp.as_bytes() && d.is_ascii_digit() {
        return 0x50000 | u32::from(*d - b'0');
    }
    match sp {
        "x" => u32::from(b'x'),
        "c" => u32::from(b'c'),
        "d" => 0x10000,
        "X" => 0x10000 | (2 << 8),
        "b" => 0x10000 | (3 << 8),
        "o" => 0x10000 | (4 << 8),
        _ => {
            let zero = sp.starts_with('0');
            let (digs, kind) = if let Some(d) = sp.strip_suffix('d') { (d, if zero { 0 } else { 5 }) }
                else if !zero { return 0x20000; }
                else if let Some(d) = sp.strip_suffix('x') { (d, 1u32) }
                else if let Some(d) = sp.strip_suffix('X') { (d, 2) }
                else if let Some(d) = sp.strip_suffix('b') { (d, 3) }
                else if let Some(d) = sp.strip_suffix('o') { (d, 4) }
                else { (sp, 0) };
            if digs.is_empty() || !digs.bytes().all(|b| b.is_ascii_digit()) { return 0x20000; }
            match digs.parse::<u32>() {
                Ok(w) if (1..=64).contains(&w) => 0x10000 | (kind << 8) | w,
                _ => 0x20000,
            }
        }
    }
}

pub(super) fn valid_suffix(tail: &str) -> bool { parse_fmt_spec(&tail[1..]) != 0x20000 }

fn split_fmt_spec(s: &str) -> (&str, u32) {
    let b = s.as_bytes();
    let (mut depth, mut q, mut last_colon, mut colon_cnt, mut has_match) = (0usize, 0u8, None, 0usize, false);
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if q != 0 {
            if c == b'\\' && i + 1 < b.len() { i += 2; continue; }
            if c == q { q = 0; }
            i += 1; continue;
        }
        if depth == 0 && b[i..].starts_with(b"match")
            && (i == 0 || !is_ident_byte(b[i - 1]))
            && b.get(i + 5).is_none_or(|&n| !is_ident_byte(n))
        {
            has_match = true;
        }
        match c {
            b'"' | b'\'' => q = c,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b':' if depth == 0 => { last_colon = Some(i); colon_cnt += 1; }
            _ => {}
        }
        i += 1;
    }
    if !(has_match && colon_cnt >= 2) && let Some(colon) = last_colon {
        let pre = s[..colon].trim_matches(INTERP_WS);
        let sp = &s[colon + 1..];
        if !pre.is_empty() && !sp.is_empty() && sp.strip_prefix('.').unwrap_or(sp).bytes().all(|c| c.is_ascii_alphanumeric())
            && !ends_with_kw(pre, "else") && !ends_with_catch_arm(pre)
        {
            return (&s[..colon], parse_fmt_spec(sp));
        }
    }
    (s, 0)
}

impl<'a> Parser<'a> {
    pub(super) fn interpolation<'s>(&'s mut self, tokens: &'s [Token], start: Span) -> Parser<'s> {
        Parser {
            format_tail: None, literal_sources: &[], tokens, pos: 0, list_body: (0, 0), prev_span: start,
            no_inline_catch: false, in_inline_arm: false, stop_at_as: false, in_call_arg: false, in_list_item: false, in_brace: false,
            pending_gt: false, type_arg_depth: 0, depth: self.depth + 1, brace_depth: 0, brace_close: Vec::new(), scalar_receivers: Vec::new(),
            arena: self.arena, diags: self.diags,
        }
    }

    pub(super) fn comparison(&mut self, op: BinOp, lhs: ExprId, rhs: ExprId, start: Span) -> Expr {
        if !matches!(op, BinOp::Eq | BinOp::Ne)
            || ![lhs, rhs].iter().any(|&id| matches!(self.arena.get_expr(id).0, Expr::FStr(_)))
        {
            return Expr::Binary { op, lhs, rhs };
        }
        // Reuse the ordinary non-retaining str argument and temporary cleanup rules.
        let base = self.arena.expr(Expr::Ident("std/str".into()), start);
        let callee = self.arena.expr(Expr::Field { base, name: "eq".into() }, start);
        let args = [lhs, rhs].into_iter().map(|value| CallArg { name: None, value }).collect();
        let call = Expr::Call { callee, type_args: vec![], args };
        if op == BinOp::Ne { Expr::Unary { op: UnOp::Not, inner: self.expr(call, start) } } else { call }
    }

    pub(super) fn parse_fstr(&mut self, raw: &[u8], start: Span) -> ExprId {
        let mut parts: Vec<FPart> = Vec::new();
        let mut lit: Vec<u8> = Vec::new();
        let literal = self.literal_sources.binary_search_by_key(&start.start, |s| s.token)
            .map_or(LiteralSource { token: start.start, base: start.start as usize + 2, bytes: raw }, |i| self.literal_sources[i]);
        let inherited = quote_offsets(literal.bytes, raw);
        let original = |at: usize| at + inherited.partition_point(|&pos| pos < at);
        let mut i = 0usize;
        while i < raw.len() {
            match raw[i] {
                b'\\' if i + 1 < raw.len() => {
                    i += 1;
                    let esc = match raw[i] {
                        b'n' => { i += 1; b'\n' }
                        b'r' => { i += 1; b'\r' }
                        b't' => { i += 1; b'\t' }
                        b'0' => { i += 1; 0 }
                        b'\\' => { i += 1; b'\\' }
                        b'"' => { i += 1; b'"' }
                        b'\'' => { i += 1; b'\'' }
                        b'x' if i + 2 < raw.len() => {
                            if let (Some(hi), Some(lo)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2])) {
                                i += 3; (hi << 4) | lo
                            } else {
                                self.diags.error("E003", start, "invalid \\x escape in f-string");
                                i += 1; b'x'
                            }
                        }
                        c => { self.diags.error("E003", start, format!("unknown escape '\\{}' in f-string", c as char)); i += 1; c }
                    };
                    lit.push(esc);
                }
                b'{' if i + 1 < raw.len() && raw[i + 1] == b'{' => { lit.push(b'{'); i += 2; }
                b'}' if i + 1 < raw.len() && raw[i + 1] == b'}' => { lit.push(b'}'); i += 2; }
                b'}' => { self.diags.error("E010", start, "unmatched '}' in f-string"); i += 1; }
                b'{' => {
                    if !lit.is_empty() { parts.push(FPart::Lit(std::mem::take(&mut lit))); }
                    i += 1;
                    let es = i;
                    let (mut depth, mut q, mut has_esc_q) = (1usize, 0u8, false);
                    while i < raw.len() && depth > 0 {
                        let c = raw[i];
                        if q != 0 {
                            if c == b'\\' && i + 1 < raw.len() {
                                if q == 1 && raw[i + 1] == b'"' { q = 0; }
                                i += 2; continue;
                            }
                            if q != 1 && c == q { q = 0; }
                            i += 1; continue;
                        }
                        if c == b'\\' && i + 1 < raw.len() && raw[i + 1] == b'"' { has_esc_q = true; q = 1; i += 2; continue; }
                        match c {
                            b'"' | b'\'' => q = c,
                            b'{' => depth += 1,
                            b'}' => depth -= 1,
                            _ => {}
                        }
                        if depth > 0 { i += 1; }
                    }
                    if depth != 0 { self.diags.error("E010", start, "unterminated '{' in f-string"); break; }
                    let body = std::str::from_utf8(&raw[es..i]).unwrap_or("");
                    let inner = body.trim_start_matches(INTERP_WS);
                    let at = es + (body.len() - inner.len());
                    i += 1; // skip '}'
                    if inner.is_empty() { self.diags.error("E018", start, "empty interpolation '{}' in f-string"); continue; }
                    let inner = inner.trim_end_matches(INTERP_WS);
                    let (base, source) = if inherited.is_empty() { (literal.base + at, inner.as_bytes()) } else {
                        let lo = original(at);
                        (literal.base + lo, literal.bytes.get(lo..original(at + inner.len())).unwrap_or(inner.as_bytes()))
                    };
                    let decoded = has_esc_q.then(|| unescape_interp_quotes(inner));
                    let inner = decoded.as_deref().unwrap_or(inner);
                    let (expr_src, spec) = split_fmt_spec(inner);
                    let mut nested = Vec::new();
                    let toks = if source.len() != inner.len() {
                        let mark = self.diags.items.len();
                        let mut tokens = lex_at(start.file, expr_src, 0, self.diags);
                        nested = restore_interp_spans(&mut tokens, &mut self.diags.items[mark..], source, base, inner.as_bytes());
                        tokens
                    } else { lex_at(start.file, expr_src, base, self.diags) };
                    let mut sub = self.interpolation(&toks, start);
                    sub.literal_sources = &nested;
                    // A compact handler can claim the colon at the end of the expression.
                    if spec != 0 {
                        let tail = &inner[expr_src.len()..];
                        sub.format_tail = Some((tail, base + source.len() - tail.len()));
                    }
                    let eid = sub.parse_expr();
                    if !matches!(sub.cur().kind, TokKind::Eof | TokKind::Newline) {
                        sub.diags.error("E010", start, "unexpected trailing tokens in f-string interpolation");
                    }
                    parts.push(FPart::Expr(eid, if sub.format_tail.is_some() { spec } else { 0 }));
                }
                b => { lit.push(b); i += 1; }
            }
        }
        if !lit.is_empty() { parts.push(FPart::Lit(lit)); }
        self.expr(Expr::FStr(parts), start)
    }
}
