use std::collections::HashSet;
use std::error::Error;
use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::time::{Duration, Instant};
use std::{env, fs, thread};

const SPACE: &[char] = &[' ', '\t', '\r', '\n', '\x0c'];

fn entity(name: &str) -> Option<char> {
    let c = match name {
        "amp" => '&',
        "quot" => '"',
        "apos" => '\'',
        "gt" => '>',
        "lt" => '<',
        "nbsp" => '\u{a0}',
        _ => {
            let digits = name.strip_prefix('#')?;
            let code = if let Some(hex) = digits.strip_prefix(['x', 'X']) {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                digits.parse().ok()?
            };
            char::from_u32(code)
                .filter(|&c| c != '\0')
                .unwrap_or(char::REPLACEMENT_CHARACTER)
        }
    };
    Some(c)
}

fn quote(out: &mut String, s: &str) {
    out.push('"');
    let mut chars = s.chars();
    while let Some(mut c) = chars.next() {
        if c == '&' {
            let rest = chars.as_str();
            if let Some(end) = rest.bytes().take(12).position(|b| b == b';') {
                if let Some(decoded) = entity(&rest[..end]) {
                    c = decoded;
                    chars = rest[end + 1..].chars();
                }
            }
        }
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\0'..='\x1f' => write!(out, "\\u{:04x}", c as u32).unwrap(),
            _ => out.push(c),
        }
    }
    out.push('"');
}

// shortcut: scan static HTML, use an HTML5 parser for malformed markup or all entities.
struct Html<'a> {
    rest: &'a str,
}

impl<'a> Html<'a> {
    fn raw(&mut self, name: &str) -> &'a str {
        let raw = self.rest;
        for (i, _) in raw.match_indices("</") {
            let close = &raw[i + 2..];
            if close
                .get(..name.len())
                .is_some_and(|key| key.eq_ignore_ascii_case(name))
                && close[name.len()..].starts_with(|c| c == '>' || SPACE.contains(&c))
            {
                self.rest = close.split_once('>').map_or("", |(_, tail)| tail);
                return &raw[..i];
            }
        }
        self.rest = "";
        raw
    }

    fn next(&mut self, mut text: Option<&mut String>) -> Option<(String, &'a str)> {
        while !self.rest.is_empty() {
            let Some((before, tag)) = self.rest.split_once('<') else {
                if let Some(t) = text {
                    t.push_str(self.rest)
                }
                self.rest = "";
                return None;
            };
            if let Some(t) = &mut text {
                t.push_str(before)
            }
            self.rest = tag;
            if let Some(comment) = tag.strip_prefix("!--") {
                self.rest = comment.split_once("-->").map_or("", |(_, tail)| tail);
                continue;
            }
            if !tag.starts_with(|c: char| c.is_ascii_alphabetic() || "/!?".contains(c)) {
                if let Some(t) = &mut text {
                    t.push('<')
                }
                continue;
            }
            let mut quote = None;
            let end = tag.find(|c| match quote {
                Some(q) => {
                    if c == q {
                        quote = None;
                    }
                    false
                }
                None if c == '"' || c == '\'' => {
                    quote = Some(c);
                    false
                }
                None => c == '>',
            })?;
            self.rest = &tag[end + 1..];
            let tag = &tag[..end];
            let split = tag[1..]
                .find(|c| c == '/' || SPACE.contains(&c))
                .map_or(end, |i| i + 1);
            let name = tag[..split].to_ascii_lowercase();
            match name.as_str() {
                "script" | "style" | "title" => {
                    self.raw(&name);
                }
                _ => return Some((name, &tag[split..])),
            }
        }
        None
    }
}

fn attributes<'a>(mut raw: &'a str, link: bool, attrs: &mut String) -> Option<&'a str> {
    let mut href = None;
    let mut seen = HashSet::new();
    let sep = |c| c == '/' || c == '=' || SPACE.contains(&c);
    raw = raw.trim_start_matches(sep);
    while !raw.is_empty() {
        let end = raw.find(sep).unwrap_or(raw.len());
        let key = raw[..end].to_ascii_lowercase();
        raw = raw[end..].trim_start_matches(SPACE);
        let mut value = "";
        if let Some(v) = raw.strip_prefix('=') {
            let v = v.trim_start_matches(SPACE);
            if v.starts_with(['"', '\'']) {
                (value, raw) = v[1..].split_once(v.as_bytes()[0] as char)?;
            } else {
                (value, raw) = v.split_at(v.find(SPACE).unwrap_or(v.len()));
            }
        }
        if link && key == "href" {
            href.get_or_insert(value);
        } else if !seen.contains(&key) {
            if !attrs.is_empty() {
                attrs.push(',');
            }
            quote(attrs, &key);
            attrs.push(':');
            quote(attrs, value);
            seen.insert(key);
        }
        raw = raw.trim_start_matches(sep);
    }
    href
}

fn extract(page: &str) -> String {
    let mut html = Html { rest: page };
    let (mut links, mut fields) = (String::new(), String::new());
    let (mut attrs, mut text) = (String::new(), String::new());
    while let Some((name, raw)) = html.next(None) {
        let link = match name.as_str() {
            "a" | "area" => true,
            "input" | "button" | "textarea" | "select" => false,
            _ => continue,
        };
        attrs.clear();
        let href = attributes(raw, link, &mut attrs);
        let (out, key, value) = if link {
            let Some(href) = href else { continue };
            (&mut links, "href", href)
        } else {
            (&mut fields, "tag", name.as_str())
        };
        if !out.is_empty() {
            out.push(',');
        }
        write!(out, "{{\"{key}\":").unwrap();
        quote(out, value);
        write!(out, ",\"attrs\":{{{attrs}}},\"text\":").unwrap();
        text.clear();
        match name.as_str() {
            "textarea" => text.push_str(html.raw(&name)),
            "a" | "select" | "button" => {
                while let Some((child, _)) = html.next(Some(&mut text)) {
                    if child.strip_prefix('/') == Some(&name) {
                        break;
                    }
                }
            }
            _ => {}
        }
        quote(out, text.trim_matches(SPACE));
        out.push('}');
    }
    format!("{{\"links\":[{links}],\"fields\":[{fields}]}}")
}

fn read(source: &str) -> Result<String, Box<dyn Error>> {
    if !source.starts_with("https://") {
        return Ok(fs::read_to_string(source)?);
    }
    let result = Command::new("curl")
        .args([
            "-q",
            "-fsSLg",
            "--proto",
            "=https",
            "--max-time",
            "15",
            "--max-filesize",
            "4194304",
            "--",
            source,
        ])
        .output()?;
    if !result.status.success() {
        return Err(String::from_utf8_lossy(&result.stderr).into_owned().into());
    }
    Ok(String::from_utf8(result.stdout)?)
}

const TIMEOUT: Duration = Duration::from_secs(5);

fn serve(listener: TcpListener, page: String, count: usize) -> io::Result<()> {
    for _ in 0..count {
        let (mut conn, _) = listener.accept()?;
        conn.set_read_timeout(Some(TIMEOUT))?;
        conn.set_write_timeout(Some(TIMEOUT))?;
        let mut reader = BufReader::new((&conn).take(8192));
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if line != "GET / HTTP/1.1\r\n" {
            return Err(io::Error::other("unexpected request"));
        }
        while line != "\r\n" {
            line.clear();
            if reader.read_line(&mut line)? == 0 {
                return Err(io::Error::other("incomplete headers"));
            }
        }
        let header = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",page.len());
        conn.write_all(header.as_bytes())?;
        conn.write_all(page.as_bytes())?;
    }
    Ok(())
}

// Only our own server uses this fixed, length-delimited HTTP response.
fn loopback(page: String, count: usize) -> Result<(String, Duration), Box<dyn Error>> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    let size = page.len();
    let server = thread::spawn(move || serve(listener, page, count));
    let mut out = String::new();
    let start = Instant::now();
    for _ in 0..count {
        let mut conn = TcpStream::connect_timeout(&addr, TIMEOUT)?;
        conn.set_read_timeout(Some(TIMEOUT))?;
        conn.set_write_timeout(Some(TIMEOUT))?;
        let request = format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        conn.write_all(request.as_bytes())?;
        let mut response = String::new();
        conn.take(size as u64 + 8192)
            .read_to_string(&mut response)?;
        let (header, body) = response
            .split_once("\r\n\r\n")
            .ok_or("missing response headers")?;
        if !header.starts_with("HTTP/1.1 200 OK\r\n") || body.len() != size {
            return Err("unexpected HTTP response".into());
        }
        out = extract(body);
    }
    let elapsed = start.elapsed();
    server.join().map_err(|_| "server panicked")??;
    Ok((out, elapsed))
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1).peekable();
    let local = args.next_if(|s| s == "--loopback").is_some();
    let source = args
        .next()
        .unwrap_or_else(|| "https://example.com/".to_string());
    let repeats = args.next();
    let count = repeats.as_deref().unwrap_or("1").parse::<usize>()?;
    if count == 0 || args.next().is_some() {
        return Err("usage: links [--loopback] [URL|FILE [positive repeat count]]".into());
    }
    let page = read(&source)?;
    let (out, elapsed) = if local {
        loopback(page, count)?
    } else {
        let mut out = String::new();
        let start = Instant::now();
        for _ in 0..count {
            out = extract(std::hint::black_box(&page));
        }
        (out, start.elapsed())
    };
    if repeats.is_some() {
        eprintln!("{}", elapsed.as_nanos());
    }
    println!("{out}");
    Ok(())
}
