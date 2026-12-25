//! Load a declared local tree or verify the exact bytes covered by a qq-tree-v1 pin.
use super::pkg_lock::{MAX_METADATA, child_deps, fields, scalar};
use super::project::is_safe_rel_import;
use crate::sha256::Hasher;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub(super) struct Tree {
    pub root: PathBuf,
    pub deps: BTreeMap<String, String>,
    pub sources: BTreeMap<PathBuf, String>,
}

fn cache_dir() -> PathBuf {
    let var = |k| env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    var("QQ_CACHE").unwrap_or_else(|| {
        var("HOME").or_else(|| if cfg!(windows) { var("USERPROFILE") } else { None })
            .unwrap_or_default().join(".qq/pkg")
    })
}

fn directory(p: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => Ok(true),
        Ok(_) => Err(format!("not_dir:{}", p.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

fn collect(dir: &Path, prefix: &str, depth: u8, files: &mut BTreeMap<String, PathBuf>) -> Result<(), String> {
    if depth > 64 { return Err("path_too_deep".into()); }
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().into_string().map_err(|_| "invalid package filename")?;
        if matches!(name.as_str(), ".git" | "target" | ".DS_Store" | "qq.lock") { continue; }
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        let rel = format!("{prefix}{name}");
        if kind.is_dir() {
            collect(&entry.path(), &format!("{rel}/"), depth + 1, files)?;
        } else if kind.is_file() {
            files.insert(rel, entry.path());
        } else {
            return Err(format!("non_regular:{rel}"));
        }
    }
    Ok(())
}

// Package paths may include explicit current-directory segments and one trailing slash.
pub(super) fn relative(s: &str) -> Result<Cow<'_, str>, String> {
    if is_safe_rel_import(s) { return Ok(Cow::Borrowed(s)); }
    let mut clean = String::new();
    for (i, part) in s.strip_suffix('/').unwrap_or(s).split('/').enumerate() {
        if i >= 64 || (part != "." && !is_safe_rel_import(part)) { return Err(format!("unsafe path '{s}'")); }
        if part == "." { continue; }
        if !clean.is_empty() { clean.push('/'); }
        clean.push_str(part);
    }
    if clean.is_empty() && !matches!(s, "." | "./") { return Err(format!("unsafe path '{s}'")); }
    Ok(Cow::Owned(clean))
}

fn src_root(dir: &Path, manifest: &str) -> Result<PathBuf, String> {
    for line in fields(manifest).take_while(|line| !line.starts_with('[')) {
        if let Some((k, v)) = super::pkg_lock::pair(line)?
            && matches!(k.as_ref(), "src" | "src_dir")
        {
            let rel = scalar(v)?;
            if !rel.is_empty() {
                let path = dir.join(relative(&rel)?.as_ref());
                if !path.starts_with(dir) { return Err("unsafe_src".into()); }
                let mut cur = dir.to_path_buf();
                for part in path.strip_prefix(dir).unwrap().components() {
                    cur.push(part);
                    if !directory(&cur)? { break; }
                }
                if path.is_dir() { return Ok(path); }
            }
            break;
        }
    }
    let src = dir.join("src");
    Ok(if src.is_dir() { src } else { dir.to_path_buf() })
}

fn hash_file(hash: &mut Hasher, name: &str, path: &Path) -> io::Result<Option<Vec<u8>>> {
    if !fs::symlink_metadata(path)?.is_file() { return Err(io::Error::other("not a regular file")); }
    let mut f = fs::File::open(path)?;
    let size = f.metadata()?.len();
    hash.update_lp(name.as_bytes());
    hash.update_u64(size);
    if name == "qq.toml" || name.ends_with(".qq") {
        if name == "qq.toml" && size > MAX_METADATA {
            return Err(io::Error::other("resolve_limit_metadata"));
        }
        let mut bytes = Vec::new();
        f.by_ref().take(size + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != size { return Err(io::Error::other("package changed while reading")); }
        hash.update(&bytes);
        return Ok(Some(bytes));
    }
    let mut buf = [0; 32768];
    let mut read = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 { break; }
        hash.update(&buf[..n]);
        read += n as u64;
        if read > size { break; }
    }
    if read != size { return Err(io::Error::other("package changed while reading")); }
    Ok(None)
}

// Identical pins can belong to distinct local checkouts that have since diverged.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Origin {
    Cached(String),
    Local(PathBuf),
}

impl Origin {
    pub fn local(dir: &Path) -> Result<Self, String> {
        if !directory(dir)? { return Err(format!("missing:{}", dir.display())); }
        Ok(Self::Local(dir.canonicalize().map_err(|e| e.to_string())?))
    }

    pub fn load(&self) -> Result<Tree, String> {
        let dir = match self {
            Self::Local(dir) => dir,
            Self::Cached(pin) => return pinned(pin),
        };
        let doc = super::pkg_lock::metadata(&dir.join("qq.toml"))?.unwrap_or_default();
        let root = src_root(dir, &doc)?;
        if !directory(&root)? { return Err(format!("missing:{}", root.display())); }
        let mut files = BTreeMap::new();
        collect(&root, "", 0, &mut files)?;
        let mut sources = BTreeMap::new();
        for (name, path) in files {
            if name.ends_with(".qq") {
                let bytes = fs::read(&path).map_err(|e| format!("read:{name}: {e}"))?;
                let text = String::from_utf8(bytes).map_err(|_| format!("bad_utf8:{name}"))?;
                sources.insert(path, text);
            }
        }
        Ok(Tree { root, sources, deps: child_deps(&doc)? })
    }
}

fn pinned(pin: &str) -> Result<Tree, String> {
    let cache = cache_dir();
    let base = cache.join("sha256");
    let path = base.join(pin);
    for p in [&cache, &base, &path] {
        if !directory(p)? { return Err("cache_missing".into()); }
    }
    let dir = fs::canonicalize(path).map_err(|e| e.to_string())?;
    let mut files = BTreeMap::new();
    collect(&dir, "", 0, &mut files)?;
    let mut hash = Hasher::new();
    hash.update(b"qq-tree-v1\n");
    let mut data = Vec::new();
    let mut manifest = String::new();
    for (name, path) in files {
        if let Some(bytes) = hash_file(&mut hash, &name, &path).map_err(|e| format!("read:{name}: {e}"))? {
            if name == "qq.toml" {
                manifest = String::from_utf8(bytes).map_err(|_| "bad_utf8:qq.toml")?;
            } else {
                data.push((path, bytes));
            }
        }
    }
    if hash.finish_hex() != pin { return Err("sha_mismatch".into()); }
    let root = src_root(&dir, &manifest)?;
    let mut sources = BTreeMap::new();
    for (path, bytes) in data {
        if path.starts_with(&root) {
            let text = String::from_utf8(bytes).map_err(|_| format!("bad_utf8:{}", path.strip_prefix(&root).unwrap_or(&path).display()))?;
            sources.insert(path, text);
        }
    }
    Ok(Tree { root, sources, deps: child_deps(&manifest)? })
}
