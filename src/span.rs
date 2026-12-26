use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FileId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub file: FileId,
    pub start: u32,
    pub end: u32,
}

impl Span {
    pub fn new(file: FileId, start: usize, end: usize) -> Self {
        Self { file, start: start as u32, end: end as u32 }
    }
}

pub struct SourceFile {
    pub name: String,
    pub path: Option<PathBuf>,
    pub(crate) sdk_name: Option<String>,
    pub(crate) in_sdk: bool,
    pub src: String,
    line_starts: Vec<u32>,
}

impl SourceFile {
    pub fn new(name: String, path: Option<PathBuf>, src: String) -> Self {
        let mut line_starts = vec![0u32];
        for (i, b) in src.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push((i + 1) as u32);
            }
        }
        Self {
            name,
            path,
            sdk_name: None,
            in_sdk: false,
            src,
            line_starts,
        }
    }

    pub(crate) fn line_number(&self, offset: u32) -> usize {
        self.line_starts.partition_point(|&start| start <= offset)
    }

    /// Machine diagnostics and fixes use UTF-8 byte positions.
    pub(crate) fn line_byte_col(&self, offset: u32) -> (usize, usize) {
        let line = self.line_number(offset);
        let end = (offset as usize).min(self.src.len());
        (line, end.saturating_sub(self.line_start(line)) + 1)
    }

    /// Returns the one-based line and character column for a byte offset.
    pub fn line_col(&self, offset: u32) -> (usize, usize) {
        let (line, col) = self.line_byte_col(offset);
        let start = self.line_start(line);
        let chars = self.src.get(start..start + (col - 1)).map_or(col, |s| s.chars().count() + 1);
        (line, chars)
    }

    // Separate '?' from a following '??' or '?['. A plain index must stay plain.
    pub(crate) fn try_marks(&self, span: Span) -> Option<[(usize, &'static str); 2]> {
        let (a, b) = (span.start as usize, span.end as usize);
        if !self.src.get(a..b)?.ends_with(')') { return None; }
        Some(match self.src.as_bytes().get(b) {
            Some(b'[') => [(a, "("), (b, "?)")],
            Some(b'?') => [(a, ""), (b, "? ")],
            _ => [(a, ""), (b, "?")],
        })
    }

    pub(crate) fn try_fix(&self, span: Span) -> Option<Fix> {
        let [(a, left), (b, right)] = self.try_marks(span)?;
        let line = self.line_number(span.start);
        let old = self.src[a..b].to_string();
        let new = format!("{left}{old}{right}");
        Some(Fix { line, at: a, old, new })
    }

    fn line_start(&self, line: usize) -> usize { self.line_starts[line - 1] as usize }

    pub fn line_text(&self, line_1: usize) -> &str {
        if line_1 == 0 || line_1 > self.line_starts.len() {
            return "";
        }
        let start = self.line_start(line_1);
        let end = self
            .line_starts
            .get(line_1)
            .map_or(self.src.len(), |&v| v as usize);
        self.src[start..end].trim_end_matches(['\r', '\n'])
    }
}

#[derive(Default)]
pub struct SourceMap {
    pub files: Vec<SourceFile>,
    pub(crate) sdk_dir: Option<PathBuf>,
}

impl SourceMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, name: impl Into<String>, path: Option<PathBuf>, src: String) -> FileId {
        let id = FileId(self.files.len() as u32);
        self.files.push(SourceFile::new(name.into(), path, src));
        id
    }

    pub fn get(&self, id: FileId) -> &SourceFile {
        &self.files[id.0 as usize]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Error,
    Warning,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Fix {
    /// One-based line, or zero for the diagnostic line when parsing without a SourceMap.
    pub line: usize,
    pub at: usize,
    pub old: String,
    pub new: String,
}

impl Fix {
    pub(crate) fn matches_source(&self, src: &str) -> bool {
        self.old != self.new && src.get(self.at..).is_some_and(|s| s.starts_with(&self.old))
    }
}

#[derive(Debug, Clone)]
pub struct EffectOrigin {
    pub span: Span,
    pub reason: String,
    pub chain: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Diag {
    pub level: Level,
    pub code: &'static str,
    pub span: Span,
    pub msg: String,
    pub hint: Option<String>,
    pub mutation: Option<Span>,
    pub binding: Option<Span>,
    pub origin: Option<EffectOrigin>,
    pub fix: Option<Fix>,
}

#[derive(Default, Clone)]
pub struct DiagBag {
    pub items: Vec<Diag>,
}

impl Diag {
    pub fn related(&self) -> impl Iterator<Item = (&'static str, Span)> {
        [("mutation", self.mutation), ("binding", self.binding)].into_iter()
            .filter_map(|(kind, site)| site.map(|s| (kind, s)))
    }
}

impl DiagBag {
    fn push(&mut self, level: Level, code: &'static str, span: Span, msg: impl Into<String>, hint: Option<String>, fix: Option<Fix>) {
        self.items.push(Diag {
            level,
            code,
            span,
            msg: msg.into(),
            hint,
            mutation: None,
            binding: None,
            origin: None,
            fix,
        });
    }

    pub fn error(&mut self, code: &'static str, span: Span, msg: impl Into<String>) {
        self.push(Level::Error, code, span, msg, None, None);
    }

    pub fn warn(&mut self, code: &'static str, span: Span, msg: impl Into<String>) {
        self.push(Level::Warning, code, span, msg, None, None);
    }

    pub(crate) fn suggest(&mut self, code: &'static str, span: Span, msg: String, name: String) {
        self.push(Level::Error, code, span, format!("{msg} (try '{name}')"), Some(name), None);
    }

    pub(crate) fn push_suggest_raw(&mut self, code: &'static str, span: Span, msg: String, name: String) {
        self.push(Level::Error, code, span, msg, Some(name), None);
    }

    pub fn error_fix(&mut self, code: &'static str, span: Span, msg: impl Into<String>, fix: Fix) {
        self.push(Level::Error, code, span, msg, None, Some(fix));
    }

    pub fn has_errors(&self) -> bool {
        self.items.iter().any(|d| d.level == Level::Error)
    }

    pub fn render_human(&self, sm: &SourceMap) -> String {
        let mut out = String::new();
        for d in &self.items {
            if (d.span.file.0 as usize) >= sm.files.len() {
                out.push_str(&format!("{}[{}]: {}\n", d.level.as_str(), d.code, terminal_esc(&d.msg)));
                continue;
            }
            let f = sm.get(d.span.file);
            let (line, col) = f.line_col(d.span.start);
            out.push_str(&format!(
                "{}:{line}:{col}: {}[{}]: {}\n",
                terminal_esc(&f.name),
                d.level.as_str(),
                d.code,
                terminal_esc(&d.msg)
            ));
            let text = f.line_text(line);
            if !text.is_empty() {
                let gw = line.to_string().len().max(4);
                let width = ((d.span.end.saturating_sub(d.span.start)) as usize).max(1);
                let safe_text = terminal_esc(text);
                let before = (d.span.start as usize).saturating_sub(f.line_start(line)).min(text.len());
                let safe_col = text.get(..before).map_or(col, |s| terminal_esc(s).chars().count() + 1);
                let pad = " ".repeat(safe_col.saturating_sub(1));
                let max_w = safe_text.chars().count().saturating_sub(safe_col - 1).max(1);
                let carets = "^".repeat(width.min(max_w));
                out.push_str(&format!("{line:>gw$} | {safe_text}\n{} | {pad}{carets}\n", " ".repeat(gw)));
            }
            for (kind, site) in d.related() {
                let Some(file) = sm.files.get(site.file.0 as usize) else { continue };
                let (line, col) = file.line_col(site.start);
                if d.code == "E105" {
                    let via = d.origin.as_ref().filter(|o| o.chain.len() > 1)
                        .map(|o| format!(" (via {})", o.chain.join(" -> "))).unwrap_or_default();
                    out.push_str(&format!("{}:{line}:{col}: note: protected length access requires mem here{}\n", terminal_esc(&file.name), terminal_esc(&via)));
                } else {
                    let note = if kind == "mutation" { "borrow invalidated here" } else { "view declared here" };
                    out.push_str(&format!("{}:{line}:{col}: note: {note}\n", terminal_esc(&file.name)));
                }
            }
            if d.mutation.is_none() && let Some(ref orig) = d.origin && let Some(file) = sm.files.get(orig.span.file.0 as usize) {
                let (line, col) = file.line_col(orig.span.start);
                let via = if orig.chain.len() > 1 { format!(" (via {})", orig.chain.join(" -> ")) } else { String::new() };
                out.push_str(&format!("{}:{line}:{col}: note: {}{}\n", terminal_esc(&file.name), terminal_esc(&orig.reason), terminal_esc(&via)));
            }
            if let Some(ref fx) = d.fix && fx.matches_source(&f.src) {
                let what = if fx.old.is_empty() { "insert".into() } else { format!("replace `{}` with", terminal_esc(&fx.old)) };
                out.push_str(&format!("fix (line {}, byte {}): {what} `{}`\n", if fx.line == 0 { line } else { fx.line }, fx.at, terminal_esc(&fx.new)));
            }
        }
        out
    }

    /// JSON Lines for library callers and the bootstrap's legacy CLI output.
    pub fn render_json(&self, sm: &SourceMap) -> String {
        let mut out = String::new();
        Self::json_rows(sm, &mut out, self.items.iter(), '\n');
        if !out.is_empty() { out.push('\n'); }
        out
    }

    pub(crate) fn append_json_groups(&self, sm: &SourceMap, out: &mut String) {
        for (level, prefix) in [(Level::Error, ",\"errors\":["), (Level::Warning, ",\"warnings\":[")] {
            let mut rows = self.items.iter().filter(|d| d.level == level).peekable();
            if rows.peek().is_none() { continue; }
            out.push_str(prefix);
            Self::json_rows(sm, out, rows, ',');
            out.push(']');
        }
    }

    fn json_rows<'a>(sm: &SourceMap, out: &mut String, rows: impl Iterator<Item = &'a Diag>, separator: char) {
        use std::fmt::Write;
        for (i, d) in rows.enumerate() {
            if i != 0 { out.push(separator); }
            let (fname, line, col) = if (d.span.file.0 as usize) < sm.files.len() {
                let f = sm.get(d.span.file);
                let (l, c) = f.line_byte_col(d.span.start);
                (f.name.as_str(), l, c)
            } else {
                ("<unknown>", 1, 1)
            };
            let _ = write!(out,
                "{{\"level\":\"{}\",\"code\":\"{}\",\"file\":\"{}\",\"line\":{line},\"col\":{col},\"msg\":\"{}\"",
                d.level.as_str(),
                d.code,
                json_esc(fname),
                json_esc(&d.msg),
            );
            for (kind, site) in d.related() {
                let Some(file) = sm.files.get(site.file.0 as usize) else { continue };
                let (line, col) = file.line_byte_col(site.start);
                let _ = write!(out, ",\"{kind}\":{{\"file\":\"{}\",\"line\":{line},\"col\":{col}}}", json_esc(&file.name));
            }
            if let Some(ref orig) = d.origin && let Some(file) = sm.files.get(orig.span.file.0 as usize) {
                let (line, col) = file.line_byte_col(orig.span.start);
                let _ = write!(out, ",\"origin\":{{\"file\":\"{}\",\"line\":{line},\"col\":{col},\"reason\":\"{}\",\"chain\":[",
                    json_esc(&file.name), json_esc(&orig.reason));
                for (ci, nm) in orig.chain.iter().enumerate() {
                    if ci != 0 { out.push(','); }
                    let _ = write!(out, "\"{}\"", json_esc(nm));
                }
                out.push_str("]}");
            }
            if let Some(ref h) = d.hint {
                let _ = write!(out, ",\"suggest\":{{\"p\":[{},{}],\"s\":\"{}\"}}", d.span.start, d.span.end, json_esc(h));
            }
            if let Some(ref fx) = d.fix && sm.files.get(d.span.file.0 as usize).is_some_and(|f| fx.matches_source(&f.src)) {
                let at = fx.at;
                let _ = write!(out,
                    ",\"fix\":{{\"line\":{},\"p\":[{at},{}],\"old\":\"{}\",\"new\":\"{}\"}}",
                    if fx.line == 0 { line } else { fx.line }, at + fx.old.len(),
                    json_esc(&fx.old),
                    json_esc(&fx.new)
                );
            }
            out.push('}');
        }
    }
}

/// Escape characters that terminals can interpret or display with misleading directionality.
pub(crate) fn terminal_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || ('\u{7f}'..='\u{9f}').contains(&c) => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if matches!(
                c,
                '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            ) => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Shared string escaping for JSON and `qq` string/char literals.
pub fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
