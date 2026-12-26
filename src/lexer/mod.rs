pub mod token;

pub use token::{TokKind, Token};

use crate::span::{DiagBag, FileId, Span};
use token::{hex_digit, keyword_or_ident, match_punct, prev_allows_qlbrack};

struct Lexer<'a> {
    file: FileId,
    base: usize,
    src: &'a str,
    bytes: &'a [u8],
    i: usize,
    out: Vec<Token>,
    indents: Vec<usize>,
    paren_depth: usize,
    brace_depth: usize,
    at_line_start: bool,
    saw_ws: bool,
    saw_nl: bool,
    diags: &'a mut DiagBag,
}

pub fn lex(file: FileId, src: &str, diags: &mut DiagBag) -> Vec<Token> {
    if src.starts_with('\u{feff}') {
        diags.error("E006", Span::new(file, 0, 3), "remove the UTF-8 byte order mark (BOM)");
    } else if let Some((i, _)) = src.match_indices('\r').find(|(i, _)| src.as_bytes().get(i + 1) != Some(&b'\n')) {
        diags.error("E006", Span::new(file, i, i + 1), "bare carriage return (CR), use LF or CRLF");
    } else {
        return lex_at(file, src, 0, diags);
    }
    lex_at(file, "", src.len(), diags)
}

pub(crate) fn lex_at(file: FileId, src: &str, base: usize, diags: &mut DiagBag) -> Vec<Token> {
    let mut lx = Lexer {
        file,
        base,
        src,
        bytes: src.as_bytes(),
        i: 0,
        out: Vec::with_capacity(src.len() / 3 + 16),
        indents: vec![0],
        paren_depth: 0,
        brace_depth: 0,
        at_line_start: true,
        saw_ws: false,
        saw_nl: false,
        diags,
    };
    lx.run();
    lx.out
}

impl Lexer<'_> {
    fn span(&self, start: usize, end: usize) -> Span {
        Span::new(self.file, self.base + start, self.base + end)
    }

    fn byte(&self, idx: usize) -> u8 {
        self.bytes.get(idx).copied().unwrap_or(0)
    }

    fn push(&mut self, kind: TokKind, start: usize, end: usize, ws_before: bool) {
        self.saw_nl = false;
        self.out.push(Token { kind, span: self.span(start, end), ws_before, nl_before: false });
    }

    fn push_tok(&mut self, kind: TokKind, start: usize, end: usize) {
        let (ws, nl) = (self.saw_ws, self.saw_nl);
        self.out.push(Token { kind, span: self.span(start, end), ws_before: ws, nl_before: nl });
        (self.saw_ws, self.saw_nl) = (false, false);
    }

    fn err(&mut self, code: &'static str, start: usize, msg: impl Into<String>) {
        self.diags.error(code, self.span(start, self.i), msg);
    }

    fn emit_newline(&mut self, start: usize, end: usize) {
        let skip = matches!(
            self.out.last().map(|t| &t.kind),
            None | Some(TokKind::Newline | TokKind::Indent | TokKind::Dedent)
        );
        if !skip {
            self.push(TokKind::Newline, start, end, false);
        }
    }

    fn run(&mut self) {
        let n = self.bytes.len();
        while self.i < n {
            if self.at_line_start && self.paren_depth == 0 {
                if self.brace_depth > 0 {
                    while self.i < n && matches!(self.bytes[self.i], b' ' | b'\t') {
                        self.i += 1;
                    }
                    self.at_line_start = false;
                    self.saw_ws = false;
                } else if self.handle_line_start() {
                    continue;
                }
            }
            if self.i >= n {
                break;
            }
            match self.bytes[self.i] {
                b' ' | b'\t' | b'\r' => {
                    self.saw_ws = true;
                    self.i += 1;
                }
                b'\n' => {
                    let start = self.i;
                    self.i += 1;
                    if self.paren_depth == 0 {
                        self.emit_newline(start, self.i);
                        self.at_line_start = true;
                        self.saw_ws = false;
                    } else { (self.saw_ws, self.saw_nl) = (true, true); }
                }
                b'/' if self.byte(self.i + 1) == b'/' => self.skip_comment(false),
                b'#' => self.skip_comment(true),
                b'r' if self.byte(self.i + 1) == b'"' => self.lex_raw_string(),
                b'f' if self.byte(self.i + 1) == b'"' => self.lex_fstr(),
                b'"' => self.lex_string(),
                b'\'' => self.lex_char(),
                b'0'..=b'9' => self.lex_number(),
                b'a'..=b'z' | b'A'..=b'Z' | b'_' => self.lex_ident(),
                _ => self.lex_punct(),
            }
        }
        self.emit_newline(n, n);
        while self.indents.len() > 1 {
            self.indents.pop();
            self.push(TokKind::Dedent, n, n, false);
        }
        self.push(TokKind::Eof, n, n, false);
    }

    fn is_doc_comment(&self) -> bool {
        self.bytes.get(self.i..self.i + 3) == Some(b"///") && self.byte(self.i + 3) != b'/'
    }

    /// Returns `true` if the line was blank or a regular comment-only line.
    fn handle_line_start(&mut self) -> bool {
        let n = self.bytes.len();
        let line_start = self.i;
        let (mut col, mut saw_space, mut saw_tab) = (0usize, false, false);
        while self.i < n {
            match self.bytes[self.i] {
                b' ' => {
                    saw_space = true;
                    col += 1;
                }
                b'\t' => {
                    saw_tab = true;
                    col = (col + 4) & !3;
                }
                _ => break,
            }
            self.i += 1;
        }
        if self.i >= n { return true; }
        if matches!(self.bytes[self.i], b'\r' | b'\n') {
            self.i += usize::from(self.bytes[self.i] == b'\r' && self.byte(self.i + 1) == b'\n') + 1;
            return true;
        }
        let (is_doc, hash) = (self.is_doc_comment(), self.bytes[self.i] == b'#');
        if hash || (!is_doc && self.src[self.i..].starts_with("//")) {
            self.skip_comment(hash);
            self.i += usize::from(self.i < n);
            return true;
        }
        if saw_space && saw_tab {
            self.err("E001", line_start, "mixed tabs and spaces in indentation");
        }
        let cur = *self.indents.last().unwrap_or(&0);
        if col > cur {
            self.indents.push(col);
            self.push(TokKind::Indent, line_start, self.i, false);
        } else {
            while col < *self.indents.last().unwrap_or(&0) {
                self.indents.pop();
                self.push(TokKind::Dedent, line_start, self.i, false);
            }
            if col != *self.indents.last().unwrap_or(&0) {
                self.err("E002", line_start, "inconsistent dedent level");
            }
        }
        self.at_line_start = false;
        self.saw_ws = false;
        if is_doc {
            let start = self.i;
            self.i += 3;
            let body_start = self.i;
            self.skip_comment(false);
            let raw = self.src[body_start..self.i].trim_end_matches('\r');
            let text = raw.strip_prefix(' ').unwrap_or(raw).to_string();
            self.push(TokKind::Doc(text), start, self.i, false);
        }
        false
    }

    fn skip_comment(&mut self, hash: bool) {
        if hash { self.diags.error("E006", self.span(self.i, self.i + 1), "replace '#' with '//' to start a line comment"); }
        self.i += self.src[self.i..].find('\n').unwrap_or(self.bytes.len() - self.i);
    }

    fn lex_fstr(&mut self) {
        let start = self.i;
        self.i += 2; // skip `f"`
        let body_start = self.i;
        let (mut depth, mut closed, mut q) = (0usize, false, 0u8);
        while self.i < self.bytes.len() {
            let b = self.bytes[self.i];
            if q != 0 {
                if b == b'\\' && self.i + 1 < self.bytes.len() {
                    if q == 1 && self.bytes[self.i + 1] == b'"' { q = 0; }
                    self.i += 2; continue;
                }
                if q != 1 && b == q { q = 0; }
                self.i += 1; continue;
            }
            if depth == 0 {
                if b == b'"' { let raw = self.bytes[body_start..self.i].to_vec(); self.i += 1; self.push_tok(TokKind::FStr(raw), start, self.i); closed = true; break; }
                if matches!(b, b'\n' | b'\r') { self.err("E003", start, "unescaped newline in f-string literal"); closed = true; self.push_tok(TokKind::FStr(Vec::new()), start, self.i); break; }
                if b == b'\\' && self.i + 1 < self.bytes.len() { self.i += 2; continue; }
                if b == b'{' { if self.byte(self.i + 1) == b'{' { self.i += 2; continue; } depth = 1; self.i += 1; continue; }
                if b == b'}' && self.byte(self.i + 1) == b'}' { self.i += 2; continue; }
            } else {
                if b == b'\\' && self.byte(self.i + 1) == b'"' { q = 1; self.i += 2; continue; }
                if matches!(b, b'"' | b'\'') { q = b; }
                else if b == b'{' { depth += 1; }
                else if b == b'}' { depth -= 1; }
            }
            self.i += 1;
        }
        if !closed { self.err("E003", start, "unterminated f-string literal"); self.push_tok(TokKind::FStr(Vec::new()), start, self.i); }
    }

    fn lex_raw_string(&mut self) {
        let start = self.i;
        self.i += 2; // skip `r"`
        let body_start = self.i;
        while self.i < self.bytes.len() && self.bytes[self.i] != b'"' { self.i += 1; }
        let buf = self.bytes[body_start..self.i].to_vec();
        if self.i < self.bytes.len() { self.i += 1; } else { self.err("E003", start, "unterminated raw string literal"); }
        self.push_tok(TokKind::Str(buf), start, self.i);
    }

    fn lex_string(&mut self) {
        let start = self.i;
        self.i += 1;
        let (mut buf, mut closed) = (Vec::new(), false);
        while self.i < self.bytes.len() {
            match self.bytes[self.i] {
                b'"' => { self.i += 1; closed = true; break; }
                b'\n' | b'\r' => { self.err("E003", start, "unescaped newline in string literal"); closed = true; break; }
                b'\\' => {
                    self.i += 1;
                    if self.at_line_or_eof() { self.err("E003", start, "unterminated string literal"); closed = true; break; }
                    let esc = self.lex_escape(start);
                    buf.push(esc);
                }
                b => { buf.push(b); self.i += 1; }
            }
        }
        if !closed { self.err("E003", start, "unterminated string literal"); }
        self.push_tok(TokKind::Str(buf), start, self.i);
    }

    fn at_line_or_eof(&self) -> bool {
        self.i >= self.bytes.len() || matches!(self.bytes[self.i], b'\n' | b'\r')
    }

    fn lex_char(&mut self) {
        let start = self.i;
        self.i += 1;
        if self.byte(self.i) == b'\'' {
            self.i += 1;
            self.err("E004", start, "empty char literal");
            self.push_tok(TokKind::Char(0), start, self.i);
            return;
        }
        if self.at_line_or_eof() {
            self.err("E004", start, "unterminated char literal");
            self.push_tok(TokKind::Char(0), start, self.i);
            return;
        }
        let val = if self.bytes[self.i] == b'\\' {
            self.i += 1;
            if self.at_line_or_eof() {
                self.err("E004", start, "unterminated char literal");
                self.push_tok(TokKind::Char(0), start, self.i);
                return;
            }
            self.lex_escape(start)
        } else {
            let ch = self.src[self.i..].chars().next().unwrap_or('\0');
            let len = ch.len_utf8();
            let v = self.bytes[self.i];
            self.i += len;
            if len > 1 {
                self.err("E004", start, "char literal must be a single ASCII byte");
                0
            } else {
                v
            }
        };
        if self.byte(self.i) == b'\'' {
            self.i += 1;
        } else {
            self.err("E004", start, "unterminated char literal");
        }
        self.push_tok(TokKind::Char(val), start, self.i);
    }

    fn lex_escape(&mut self, start: usize) -> u8 {
        let c = self.bytes[self.i];
        self.i += 1;
        match c {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'0' => 0,
            b'\\' => b'\\',
            b'"' => b'"',
            b'\'' => b'\'',
            b'x' => {
                if self.i + 2 <= self.bytes.len()
                    && self.bytes[self.i].is_ascii_hexdigit()
                    && self.bytes[self.i + 1].is_ascii_hexdigit()
                {
                    let v = (hex_digit(self.bytes[self.i]) << 4) | hex_digit(self.bytes[self.i + 1]);
                    self.i += 2;
                    return v;
                }
                self.err("E007", start, "invalid \\xHH escape");
                0
            }
            _ => {
                let ch_start = self.i - 1;
                let ch = self.src[ch_start..].chars().next().unwrap_or(c as char);
                self.i = ch_start + ch.len_utf8();
                self.err("E007", start, format!("unknown escape '\\{ch}'"));
                c
            }
        }
    }

    fn lex_number(&mut self) {
        let start = self.i;
        let radix = if self.bytes[self.i] == b'0' {
            match self.byte(self.i + 1) {
                b'x' | b'X' => 16u32,
                b'b' | b'B' => 2,
                b'o' | b'O' => 8,
                _ => 10,
            }
        } else {
            10
        };
        if radix != 10 {
            self.lex_radix_int(start, radix);
            return;
        }
        let (mut val, mut overflow) = (0u64, false);
        while self.i < self.bytes.len() {
            let c = self.bytes[self.i];
            if c == b'_' {
                self.i += 1;
            } else if c.is_ascii_digit() {
                self.i += 1;
                match val.checked_mul(10).and_then(|v| v.checked_add(u64::from(c - b'0'))) {
                    Some(next) => val = next,
                    None => overflow = true,
                }
            } else {
                break;
            }
        }
        let mut is_float = false;
        let after_dot = matches!(self.out.last().map(|t| &t.kind), Some(TokKind::Dot | TokKind::QDot));
        if !after_dot && self.byte(self.i) == b'.' && self.byte(self.i + 1).is_ascii_digit() {
            is_float = true;
            self.i += 1;
            self.eat_dec_digits();
        }
        if matches!(self.byte(self.i), b'e' | b'E') {
            let j = self.i + 1 + usize::from(matches!(self.byte(self.i + 1), b'+' | b'-'));
            if self.byte(j).is_ascii_digit() {
                is_float = true;
                self.i = j;
                self.eat_dec_digits();
            }
        }
        if is_float {
            let clean: String = self.src[start..self.i].chars().filter(|&c| c != '_').collect();
            let v = match clean.parse::<f64>() {
                Ok(v) if v.is_finite() => v,
                _ => {
                    self.err("E002", start, "invalid float literal");
                    0.0
                }
            };
            self.push_tok(TokKind::Float(v), start, self.i);
            return;
        }
        if overflow {
            self.err("E002", start, "integer literal overflows u64");
        }
        self.push_tok(TokKind::Int(val), start, self.i);
    }

    fn lex_radix_int(&mut self, start: usize, radix: u32) {
        self.i += 2;
        let (mut val, mut digits, mut invalid, mut overflow) = (0u64, 0usize, false, false);
        while self.i < self.bytes.len() {
            let c = self.bytes[self.i];
            if c == b'_' {
                self.i += 1;
                continue;
            }
            if !c.is_ascii_alphanumeric() {
                break;
            }
            self.i += 1;
            match (c as char).to_digit(radix) {
                Some(d) => {
                    digits += 1;
                    match val.checked_mul(u64::from(radix)).and_then(|v| v.checked_add(u64::from(d))) {
                        Some(next) => val = next,
                        None => overflow = true,
                    }
                }
                None => invalid = true,
            }
        }
        if invalid {
            self.err("E002", start, "invalid digit in integer literal");
        } else if digits == 0 {
            self.err("E002", start, "invalid integer literal");
        } else if overflow {
            self.err("E002", start, "integer literal overflows u64");
        }
        self.push_tok(TokKind::Int(val), start, self.i);
    }

    fn eat_dec_digits(&mut self) {
        while self.i < self.bytes.len() && (self.bytes[self.i].is_ascii_digit() || self.bytes[self.i] == b'_') {
            self.i += 1;
        }
    }

    fn lex_ident(&mut self) {
        let start = self.i;
        while self.i < self.bytes.len() && (self.bytes[self.i].is_ascii_alphanumeric() || self.bytes[self.i] == b'_') {
            self.i += 1;
        }
        let word = &self.src[start..self.i];
        let after_lhs = matches!(
            self.out.last().map(|t| &t.kind),
            Some(TokKind::Ident(_) | TokKind::RBrack | TokKind::RParen)
        );
        if (word == "max" || word == "min")
            && self.saw_ws
            && (self.paren_depth == 0 || self.brace_depth > 0 && !self.saw_nl)
            && after_lhs
            && self.byte(self.i) == b'='
            && self.byte(self.i + 1) != b'='
        {
            self.i += 1;
            let kind = if word == "max" { TokKind::MaxEq } else { TokKind::MinEq };
            self.push_tok(kind, start, self.i);
            return;
        }
        self.push_tok(keyword_or_ident(word), start, self.i);
    }

    fn lex_punct(&mut self) {
        let start = self.i;
        let b = self.bytes[start];
        let allow_q = !self.saw_ws && self.out.last().is_some_and(|t| prev_allows_qlbrack(&t.kind));
        let Some((kind, len)) = match_punct(b, self.byte(start + 1), self.byte(start + 2), allow_q) else {
            let ch = self.src[start..].chars().next().unwrap_or(b as char);
            self.i += ch.len_utf8();
            self.err("E006", start, format!("unexpected character '{ch}'"));
            self.saw_ws = false; self.saw_nl = false;
            return;
        };
        match kind {
            TokKind::LParen | TokKind::LBrack | TokKind::QLBrack => self.paren_depth += 1,
            TokKind::RParen | TokKind::RBrack => self.paren_depth = self.paren_depth.saturating_sub(1),
            TokKind::LBrace => self.brace_depth += 1,
            TokKind::RBrace => self.brace_depth = self.brace_depth.saturating_sub(1),
            _ => {}
        }
        self.i += len;
        self.push_tok(kind, start, self.i);
    }
}
