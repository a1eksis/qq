//! Read TOML strings with the same boundaries in project, dependency and link tables.
use std::borrow::Cow;

pub(super) fn multiline(s: &str) -> bool {
    s.starts_with("\"\"\"") || s.starts_with("'''")
}

// Return the decoded character and the unconsumed input. A continuation emits nothing.
fn escape(s: &str, multi: bool) -> Option<(Option<char>, &str)> {
    let mut chars = s.chars();
    let c = match chars.next()? {
        'n' => '\n', 'r' => '\r', 't' => '\t', 'b' => '\x08', 'f' => '\x0c',
        c @ ('"' | '\\') => c,
        c @ ('u' | 'U') => {
            let n = if c == 'u' { 4 } else { 8 };
            let cp = (0..n).try_fold(0, |x, _| Some((x << 4) | chars.next()?.to_digit(16)?))?;
            char::from_u32(cp)?
        }
        ' ' | '\t' | '\r' | '\n' if multi => {
            let mut rest = s.trim_start_matches([' ', '\t']);
            if !rest.starts_with(['\n', '\r']) { return None; }
            while rest.starts_with(['\n', '\r']) {
                rest = rest.strip_prefix('\r').unwrap_or(rest).strip_prefix('\n')?.trim_start_matches([' ', '\t']);
            }
            return Some((None, rest));
        }
        _ => return None,
    };
    Some((Some(c), chars.as_str()))
}

// Scanning never allocates. Decoding borrows until the first escape or CRLF.
fn quoted(s: &str, decode: bool) -> Option<(Cow<'_, str>, &str)> {
    let bytes = s.as_bytes();
    let q = bytes[0];
    let multi = multiline(s);
    let mut i = if multi { 3 } else { 1 };
    if multi {
        if s[i..].starts_with("\r\n") { i += 2; }
        else if bytes.get(i) == Some(&b'\n') { i += 1; }
    }
    let mut start = i;
    let mut out: Option<String> = None;
    while let Some(&b) = bytes.get(i) {
        if b == q {
            let mut end = i + 1;
            if multi {
                // Four or five final quotes retain one or two in the value.
                while end - i < 5 && bytes.get(end) == Some(&q) { end += 1; }
                if end - i < 3 { i = end; continue; }
                i = end - 3;
            }
            let tail = &s[start..i];
            let body = match out {
                Some(mut value) => { value.push_str(tail); Cow::Owned(value) }
                None => Cow::Borrowed(tail),
            };
            return Some((body, &s[end..]));
        }
        let (ch, next) = match b {
            b'\\' if q == b'"' => {
                let (ch, rest) = escape(&s[i + 1..], multi)?;
                (ch, s.len() - rest.len())
            }
            b'\r' if multi && bytes.get(i + 1) == Some(&b'\n') => (Some('\n'), i + 2),
            b'\n' if multi => { i += 1; continue; }
            0..=8 | 10..=31 | 127 => return None,
            _ => { i += 1; continue; }
        };
        if decode {
            if ch == Some('\0') { return None; }
            let value = out.get_or_insert_with(String::new);
            value.push_str(&s[start..i]);
            if let Some(c) = ch { value.push(c); }
        }
        i = next;
        start = i;
    }
    None
}

pub(in crate::cli) fn manifest_field(raw: &str, key: bool) -> Option<(Cow<'_, str>, &str)> {
    let s = raw.trim_start();
    if s.starts_with(['"', '\'']) {
        if key && multiline(s) { return None; }
        return quoted(s, true);
    }
    let end = s.find(|c| c == '#' || (key && c == '=')).unwrap_or(s.len());
    Some((s[..end].trim_end().into(), &s[end..]))
}

pub(super) struct Outside<'a> {
    text: &'a str,
    at: usize,
    invalid: bool,
}

pub(super) fn outside_strings(text: &str) -> Outside<'_> {
    Outside { text, at: 0, invalid: false }
}

impl Iterator for Outside<'_> {
    type Item = (usize, u8);

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(&b) = self.text.as_bytes().get(self.at) {
            let i = self.at;
            if !matches!(b, b'\'' | b'"') {
                self.at += 1;
                return Some((i, b));
            }
            let Some((_, rest)) = quoted(&self.text[i..], false) else {
                self.invalid = true;
                self.at = self.text.len();
                return None;
            };
            self.at = self.text.len() - rest.len();
        }
        None
    }
}

// Preserve physical line breaks inside strings. Strip comments only outside them.
pub(in crate::cli) fn fields(mut text: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        while !text.is_empty() {
            let mut tokens = outside_strings(text);
            let end = tokens.find(|&(_, b)| matches!(b, b'#' | b'\n')).map_or(text.len(), |(i, _)| i);
            if tokens.invalid {
                // An empty field is a syntax error. Stop before reading any later tables.
                text = "";
                return Some("");
            }
            let field = text[..end].trim();
            text = text[end..].split_once('\n').map_or("", |(_, rest)| rest);
            if !field.is_empty() { return Some(field); }
        }
        None
    })
}
