#![forbid(unsafe_code)]

use memchr::{memchr, memmem::Finder, memrchr};
use regex::bytes::{Regex, RegexBuilder};
use regex_syntax::{ParserBuilder, hir::literal::Extractor};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Condvar, Mutex},
    thread,
};

#[derive(Clone)]
struct Query {
    initial: Option<Finder<'static>>,
    regex: Option<Regex>,
}

impl Query {
    fn new(mode: &str, pattern: &[u8]) -> Option<Query> {
        if pattern.is_empty() || pattern.contains(&b'\n') {
            return None;
        }
        match mode {
            "fixed" => Some(Query {
                initial: Some(Finder::new(pattern).into_owned()),
                regex: None,
            }),
            "regex" => {
                let pattern = std::str::from_utf8(pattern).ok()?;
                let regex = RegexBuilder::new(pattern).unicode(false).build().ok()?;
                let hir = ParserBuilder::new()
                    .utf8(false)
                    .unicode(false)
                    .build()
                    .parse(pattern)
                    .ok()?;
                let prefixes = Extractor::new().extract(&hir);
                let initial = prefixes
                    .longest_common_prefix()
                    .filter(|p| !p.is_empty() && !p.contains(&b'\n'))
                    .map(|p| Finder::new(p).into_owned());
                Some(Query {
                    initial,
                    regex: Some(regex),
                })
            }
            _ => None,
        }
    }

    fn count(&self, mut data: &[u8]) -> usize {
        let mut count = 0;
        while !data.is_empty() {
            let pos = match &self.initial {
                Some(f) => match f.find(data) {
                    Some(i) => i,
                    None => break,
                },
                None => 0,
            };
            let end = memchr(b'\n', &data[pos..]).map_or(data.len(), |n| n + pos);
            if self.regex.as_ref().is_none_or(|re| {
                let start = memrchr(b'\n', &data[..pos]).map_or(0, |n| n + 1);
                re.is_match(&data[start..end])
            }) {
                count += 1;
            }
            if end == data.len() {
                break;
            }
            data = &data[end + 1..];
        }
        count
    }

    fn scan(&self, path: &Path, buf: &mut Vec<u8>) -> io::Result<usize> {
        let mut file = File::open(path)?;
        let mut total = 0;
        let mut used = 0;
        loop {
            if buf.len() == used {
                buf.resize(used.max(32768) * 2, 0);
            }
            let n = file.read(&mut buf[used..])?;
            if n == 0 {
                return Ok(total + self.count(&buf[..used]));
            }
            let chunk = &buf[used..used + n];
            if memchr(0, chunk).is_some() {
                return Ok(0);
            }
            if let Some(last) = memrchr(b'\n', chunk) {
                let at = used + last + 1;
                total += self.count(&buf[..at]);
                buf.copy_within(at..used + n, 0);
                used = n - last - 1;
            } else {
                used += n;
            }
        }
    }
}

struct Work {
    dirs: Vec<PathBuf>,
    active: usize,
    failed: bool,
}

struct Pool {
    queue: Mutex<Work>,
    ready: Condvar,
}

impl Pool {
    fn next(&self) -> Option<PathBuf> {
        let mut q = self.queue.lock().unwrap();
        while !q.failed {
            if let Some(path) = q.dirs.pop() {
                q.active += 1;
                return Some(path);
            }
            if q.active == 0 {
                break;
            }
            q = self.ready.wait(q).unwrap();
        }
        None
    }

    fn visit(
        &self,
        dir: PathBuf,
        query: &Query,
        block: &mut Vec<u8>,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_name().as_bytes().starts_with(b".") {
                continue;
            }
            let kind = entry.file_type()?;
            let path = entry.path();
            if kind.is_dir() {
                self.queue.lock().unwrap().dirs.push(path);
                self.ready.notify_one();
            } else if kind.is_file() {
                let count = query.scan(&path, block)?;
                if count > 0 {
                    out.extend_from_slice(path.as_os_str().as_bytes());
                    writeln!(out, "\0{count}")?;
                }
            }
        }
        Ok(())
    }

    fn run(&self, query: Query) -> io::Result<()> {
        let mut buf = Vec::new();
        let mut out = Vec::new();
        while let Some(dir) = self.next() {
            let result = self.visit(dir, &query, &mut buf, &mut out);
            let mut q = self.queue.lock().unwrap();
            q.active -= 1;
            q.failed |= result.is_err();
            if q.failed || q.active == 0 {
                self.ready.notify_all();
            }
            result?;
        }
        io::stdout().lock().write_all(&out)
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    let [_, n, mode, pattern] = args.as_slice() else {
        return 2.into();
    };
    let (Some(n), Some(mode)) = (n.to_str(), mode.to_str()) else {
        return 2.into();
    };
    let Ok(threads @ 1..=64) = n.parse::<usize>() else {
        return 2.into();
    };
    if !n.bytes().all(|c| c.is_ascii_digit()) {
        return 2.into();
    }
    let Some(query) = Query::new(mode, pattern.as_bytes()) else {
        return 2.into();
    };
    let pool = Pool {
        queue: Mutex::new(Work {
            dirs: vec![".".into()],
            active: 0,
            failed: false,
        }),
        ready: Condvar::new(),
    };
    let ok = thread::scope(|scope| {
        (0..threads)
            .map(|_| {
                let query = query.clone();
                let pool = &pool;
                scope.spawn(move || pool.run(query))
            })
            .collect::<Vec<_>>()
            .into_iter()
            .all(|job| job.join().unwrap().is_ok())
    });
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
