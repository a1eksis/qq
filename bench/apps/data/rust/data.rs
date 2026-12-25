#![forbid(unsafe_code)]

use csv_core::{ReadRecordResult, Reader};
use memchr::{memchr, memchr_iter, memchr2};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::HashMap,
    env,
    fs::File,
    hash::RandomState,
    io::{self, BufWriter, Read, Write},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const HEADER: &[u8] = b"service,region,status,latency_ms,bytes,note";
const MAX_LINE: usize = 8192;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    title: String,
    region: String,
    min_status: u32,
    slow_ms: u32,
    include_slow: bool,
}

// The policy admits only literal strings and plain decimal integer spellings.
fn policy_line(line: &str) -> bool {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return true;
    }
    let Some((key, raw)) = line.split_once('=') else {
        return false;
    };
    let value = raw.trim_start();
    match key.trim_end() {
        "title" | "region" => {
            value.starts_with('\'') && value.ends_with('\'') && value.matches('\'').count() == 2
        }
        "min_status" | "slow_ms" => value.bytes().all(|b| b.is_ascii_digit()),
        "include_slow" => matches!(value, "true" | "false"),
        _ => false,
    }
}

fn policy(path: &str) -> Result<Policy> {
    let mut text = String::new();
    File::open(path)?.take(4097).read_to_string(&mut text)?;
    if text.len() > 4096 || !text.lines().all(policy_line) {
        return Err("invalid policy".into());
    }
    let p: Policy = toml::from_str(&text)?;
    let printable =
        |s: &str| (1..=128).contains(&s.len()) && !s.bytes().any(|c| c < 32 || c == 127);
    if !printable(&p.title)
        || !printable(&p.region)
        || !(100..=599).contains(&p.min_status)
        || p.slow_ms > 86_400_000
    {
        return Err("invalid policy values".into());
    }
    Ok(p)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row<'a> {
    service: u32,
    #[serde(borrow)]
    region: Cow<'a, str>,
    status: u32,
    latency_ms: u32,
    bytes: u32,
    #[serde(borrow)]
    note: Cow<'a, str>,
}

impl Row<'_> {
    fn valid(&self) -> bool {
        (1..=1_000_000_000).contains(&self.service)
            && (1..=32).contains(&self.region.len())
            && (100..=599).contains(&self.status)
            && self.latency_ms <= 86_400_000
            && self.bytes <= 1_000_000_000
            && self.note.len() <= 256
            && !self.region.bytes().any(|b| b < 32)
            && !self.note.bytes().any(|b| b < 32)
    }
}

// csv-core recovers malformed quotes. Check their boundaries before accepting a row.
fn quoted_fields(mut s: &[u8]) -> bool {
    while let Some(i) = memchr2(b'"', b'\r', s) {
        if s[i] == b'\r' || (i != 0 && s[i - 1] != b',') {
            return false;
        }
        s = &s[i + 1..];
        loop {
            let Some(end) = memchr(b'"', s) else {
                return false;
            };
            s = &s[end + 1..];
            match s.first() {
                Some(b'"') => s = &s[1..],
                Some(b',') | None => break,
                _ => return false,
            }
        }
    }
    true
}

struct Csv {
    reader: Reader,
    data: [u8; MAX_LINE],
}

impl Csv {
    fn parse(&mut self, line: &[u8]) -> Option<Row<'_>> {
        if !quoted_fields(&line[..line.len() - 1]) || line.starts_with(b"\xef\xbb\xbf") {
            return None;
        }
        self.reader.reset();
        let mut ends = [0; 7];
        let (state, used, written, fields) =
            self.reader
                .read_record(line, &mut self.data, &mut ends[1..]);
        if state != ReadRecordResult::Record || used != line.len() || fields != 6 {
            return None;
        }
        let data = str::from_utf8(&self.data[..written]).ok()?;
        let field = |i: usize| data.get(ends[i]..ends[i + 1]);
        let number = |i| {
            let s = field(i)?;
            if !s.as_bytes().first()?.is_ascii_digit() {
                return None;
            }
            s.parse().ok()
        };
        Some(Row {
            service: number(0)?,
            region: Cow::Borrowed(field(1)?),
            status: number(2)?,
            latency_ms: number(3)?,
            bytes: number(4)?,
            note: Cow::Borrowed(field(5)?),
        })
    }
}

fn json(line: &[u8]) -> Option<Row<'_>> {
    // Serde also accepts positional arrays for a derived struct.
    if line.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    serde_json::from_str(str::from_utf8(line).ok()?).ok()
}

fn lines(path: &str, mut header: bool, mut visit: impl FnMut(&[u8])) -> Result<()> {
    let mut input = File::open(path)?;
    let mut chunk = [0; 64 * 1024];
    let mut pending = Vec::with_capacity(MAX_LINE + 3);
    let mut emit = |line: &[u8], eof: bool| -> Result<()> {
        let body = &line[..line.len() - 1];
        // Only a physical LF can end a CRLF pair.
        let body = if eof {
            body
        } else {
            body.strip_suffix(b"\r").unwrap_or(body)
        };
        if header {
            if body != HEADER {
                return Err("bad CSV header".into());
            }
            header = false;
        } else if body.len() > MAX_LINE {
            visit(b"\n");
        } else {
            // Either CR or LF terminates a csv-core record.
            visit(&line[..body.len() + 1]);
        }
        Ok(())
    };
    loop {
        let n = input.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let mut start = 0;
        for end in memchr_iter(b'\n', &chunk[..n]) {
            let part = &chunk[start..=end];
            if pending.is_empty() {
                emit(part, false)?;
            } else {
                let take = part.len().min(MAX_LINE + 3 - pending.len());
                pending.extend_from_slice(&part[..take]);
                emit(&pending, false)?;
                pending.clear();
            }
            start = end + 1;
        }
        // Retain at most one prefix, with space to recognize an oversized row.
        let take = (n - start).min(MAX_LINE + 2 - pending.len());
        pending.extend_from_slice(&chunk[start..start + take]);
    }
    if !pending.is_empty() {
        pending.push(b'\n');
        emit(&pending, true)?;
    }
    if header {
        return Err("missing CSV header".into());
    }
    Ok(())
}

#[derive(Serialize)]
struct Service {
    service: u64,
    hits: u64,
    bytes: u64,
    worst_ms: u32,
    note: String,
}

#[derive(Serialize)]
struct Report<'a> {
    title: &'a str,
    rows: u64,
    invalid: u64,
    selected: u64,
    services: Vec<Service>,
}

fn html(out: &mut impl Write, text: &str) -> io::Result<()> {
    let bytes = text.as_bytes();
    let mut start = 0;
    for (i, b) in bytes.iter().enumerate() {
        let entity = match b {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            b'\'' => "&#39;",
            _ => continue,
        };
        out.write_all(&bytes[start..i])?;
        out.write_all(entity.as_bytes())?;
        start = i + 1;
    }
    out.write_all(&bytes[start..])
}

impl Report<'_> {
    fn write(&self) -> Result<()> {
        let mut out = BufWriter::with_capacity(64 * 1024, io::stdout().lock());
        serde_json::to_writer(&mut out, self)?;
        out.write_all(b"\n<table><caption>")?;
        html(&mut out, self.title)?;
        out.write_all(b"</caption>")?;
        for s in &self.services {
            write!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>",
                s.service, s.hits, s.bytes, s.worst_ms
            )?;
            html(&mut out, &s.note)?;
            out.write_all(b"</td></tr>")?;
        }
        writeln!(out, "</table>")?;
        out.flush()?;
        Ok(())
    }
}

fn run(config: &str, requests: &str, events: &str) -> Result<()> {
    let p = policy(config)?;
    let mut index = HashMap::<u64, usize>::with_hasher(RandomState::new());
    let mut report = Report {
        title: &p.title,
        rows: 0,
        invalid: 0,
        selected: 0,
        services: Vec::new(),
    };
    let mut add = |row: Option<Row<'_>>| {
        report.rows += 1;
        let Some(r) = row.filter(Row::valid) else {
            report.invalid += 1;
            return;
        };
        if r.region != p.region
            || (r.status < p.min_status && (!p.include_slow || r.latency_ms < p.slow_ms))
        {
            return;
        }
        report.selected += 1;
        let service = u64::from(r.service);
        let i = index.entry(service).or_insert_with(|| {
            report.services.push(Service {
                service,
                hits: 0,
                bytes: 0,
                worst_ms: 0,
                note: r.note.into_owned(),
            });
            report.services.len() - 1
        });
        let s = &mut report.services[*i];
        s.hits += 1;
        s.bytes += u64::from(r.bytes);
        s.worst_ms = s.worst_ms.max(r.latency_ms);
    };
    let mut csv = Csv {
        reader: Reader::new(),
        data: [0; MAX_LINE],
    };
    lines(requests, true, |line| add(csv.parse(line)))?;
    lines(events, false, |line| add(json(line)))?;
    report.services.sort_unstable_by_key(|s| s.service);
    report.write()
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    let [_, mode, config, requests, events] = args.as_slice() else {
        return Err("expected mode, policy, CSV and NDJSON files".into());
    };
    if mode != "keyed" {
        return Err("expected keyed mode".into());
    }
    run(config, requests, events)
}
