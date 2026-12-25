#![forbid(unsafe_code)]

use hmac::{Hmac, KeyInit, Mac};
use rayon::prelude::*;
use rustix::fs::{AtFlags, Mode, OFlags, open, openat, renameat, unlinkat};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[derive(Default)]
struct Entry {
    path: PathBuf,
    size: u64,
    sha: [u8; 32],
    crc: u32,
}

impl Entry {
    fn name(&self) -> &[u8] {
        self.path.as_os_str().as_bytes()
    }
}

fn collect(root: &Path, relative: &Path, entries: &mut Vec<Entry>) -> io::Result<()> {
    for child in fs::read_dir(root.join(relative))? {
        let child = child?;
        let kind = child.file_type()?;
        let path = relative.join(child.file_name());
        if kind.is_dir() {
            collect(root, &path, entries)?;
        } else if kind.is_file() {
            entries.push(Entry {
                path,
                ..Entry::default()
            });
        }
    }
    Ok(())
}

fn trim_root_slashes(path: &OsStr) -> &Path {
    let raw = path.as_bytes();
    let mut len = raw.len();
    while len > 1 && raw[len - 1] == b'/' {
        len -= 1;
    }
    Path::new(OsStr::from_bytes(&raw[..len]))
}

fn worker(root: &Path, entries: &mut [Entry]) -> io::Result<()> {
    let mut buffer = vec![0; 128 * 1024];
    for entry in entries {
        let mut file = File::open(root.join(&entry.path))?;
        let mut sha = Sha256::new();
        let mut crc = crc32fast::Hasher::new();
        loop {
            let n = match file.read(&mut buffer) {
                Ok(0) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            entry.size += n as u64;
            sha.update(&buffer[..n]);
            crc.update(&buffer[..n]);
        }
        entry.sha = sha.finalize().into();
        entry.crc = crc.finalize();
    }
    Ok(())
}

fn process(root: &Path, entries: &mut [Entry], workers: usize) -> io::Result<()> {
    let count = workers.min(entries.len());
    if count <= 1 {
        return worker(root, entries);
    }
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(count)
        .build()
        .map_err(io::Error::other)?;
    let chunk = entries.len().div_ceil(count);
    pool.install(|| {
        entries
            .par_chunks_mut(chunk)
            .try_for_each(|part| worker(root, part))
    })
}

fn encode(entries: &[Entry]) -> io::Result<Vec<u8>> {
    let capacity = 44 + entries.iter().map(|e| 48 + e.name().len()).sum::<usize>();
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(b"QHASH001");
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        out.extend_from_slice(&(entry.name().len() as u32).to_le_bytes());
        out.extend_from_slice(entry.name());
        out.extend_from_slice(&entry.size.to_le_bytes());
        out.extend_from_slice(&entry.sha);
        out.extend_from_slice(&entry.crc.to_le_bytes());
    }
    let mut mac =
        Hmac::<Sha256>::new_from_slice(b"qq-hash benchmark key").map_err(io::Error::other)?;
    mac.update(&out);
    out.extend_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

fn publish(out: &OsStr, manifest: &[u8], durable: bool) -> io::Result<()> {
    let raw = out.as_bytes();
    let split = raw.iter().rposition(|&c| c == b'/').map_or(0, |i| i + 1);
    let (dir, name) = raw.split_at(split);
    if matches!(name, b"" | b"." | b"..") {
        return Err(io::Error::other("invalid output path"));
    }
    let dir = if dir.is_empty() { b"." } else { dir };
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let parent = File::from(open(dir, flags, Mode::empty())?);
    let create = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
    for i in 0..32 {
        let temp = format!(".qhash-{}-{i}", std::process::id());
        if temp.as_bytes() == name {
            continue;
        }
        let fd = match openat(&parent, &temp, create, Mode::RUSR | Mode::WUSR) {
            Err(rustix::io::Errno::EXIST) => continue,
            result => result?,
        };
        let mut stage = File::from(fd);
        let written = stage
            .write_all(manifest)
            .and_then(|()| if durable { stage.sync_all() } else { Ok(()) });
        drop(stage);
        if let Err(err) = written.and_then(|()| Ok(renameat(&parent, &temp, &parent, name)?)) {
            let _ = unlinkat(&parent, &temp, AtFlags::empty());
            return Err(err);
        }
        return if durable { parent.sync_all() } else { Ok(()) };
    }
    Err(io::Error::other("no free staging name"))
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    let [_, root, out, count, mode] = args.as_slice() else {
        return Err(io::Error::other(
            "expected ROOT OUT WORKERS --no-fsync|--durable",
        ));
    };
    let durable = match mode.to_str() {
        Some("--durable") => true,
        Some("--no-fsync") => false,
        _ => return Err(io::Error::other("invalid publication mode")),
    };
    let workers = count
        .to_str()
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| (1..=64).contains(n))
        .ok_or_else(|| io::Error::other("invalid worker count"))?;
    let root = trim_root_slashes(root);
    if !fs::symlink_metadata(root)?.file_type().is_dir() {
        return Err(io::Error::other("expected a directory"));
    }
    let mut entries = Vec::new();
    collect(root, Path::new(""), &mut entries)?;
    entries.sort_unstable_by(|a, b| a.name().cmp(b.name()));
    process(root, &mut entries, workers)?;
    publish(out, &encode(&entries)?, durable)
}
