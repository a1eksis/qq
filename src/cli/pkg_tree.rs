//! Load a declared local tree or verify the exact bytes covered by a qq-tree-v1 pin.
use super::pkg_lock::{MAX_METADATA, child_deps};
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

impl Tree {
    pub fn imported_path(&self, name: &str, rest: &str) -> Result<Option<PathBuf>, String> {
        if !rest.is_empty() {
            let path = self.root.join(super::pkg_lock::qq_file(rest)?);
            return Ok(self.sources.contains_key(&path).then_some(path));
        }
        Ok(["lib", name, "main"].into_iter().map(|stem| self.root.join(format!("{stem}.qq")))
            .find(|path| self.sources.contains_key(path)))
    }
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

pub(super) fn sensitive(name: &str) -> bool {
    name.get(..4).is_some_and(|prefix| prefix.eq_ignore_ascii_case(".env"))
}

fn bundle_included(name: &str) -> bool {
    !sensitive(name.split('/').next().unwrap_or(name))
}

fn ignored(name: &str) -> bool {
    matches!(name, ".git" | "target" | ".DS_Store" | "qq.lock")
}

fn collect(dir: &Path, prefix: &str, depth: u8, files: &mut BTreeMap<String, PathBuf>) -> Result<(), String> {
    if depth > 64 { return Err("path_too_deep".into()); }
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().into_string().map_err(|_| "invalid package filename")?;
        if ignored(&name) { continue; }
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        let rel = format!("{prefix}{name}");
        if kind.is_symlink() {
            return Err(format!("symlink:{rel}"));
        } else if kind.is_dir() {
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

// A missing suffix is allowed. Every existing prefix must be a real directory.
pub(super) fn subdirectory(dir: &Path, rel: &str) -> Result<PathBuf, String> {
    let path = dir.join(relative(rel)?.as_ref());
    let mut cur = dir.to_path_buf();
    for part in path.strip_prefix(dir).map_err(|_| "unsafe_src")?.components() {
        cur.push(part);
        if !directory(&cur)? { break; }
    }
    Ok(path)
}

fn src_root(dir: &Path, manifest: &str) -> Result<PathBuf, String> {
    if let Some(rel) = super::project::project_paths(manifest)?.src_dir {
        let path = subdirectory(dir, &rel)?;
        if path.is_dir() { return Ok(path); }
    }
    let src = dir.join("src");
    match fs::symlink_metadata(&src) {
        Ok(meta) if meta.is_dir() => Ok(src),
        Ok(meta) if meta.is_file() => Ok(dir.to_path_buf()),
        Ok(_) => Err(format!("not_dir:{}", src.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(dir.to_path_buf()),
        Err(e) => Err(e.to_string()),
    }
}

pub(super) fn local_src_root(dir: &Path, manifest: &str) -> Result<PathBuf, String> {
    let root = src_root(dir, manifest)?;
    if !directory(&root)? { return Err(format!("missing:{}", root.display())); }
    Ok(root)
}

fn hash_file(
    hash: &mut Hasher,
    mut bundle_hash: Option<&mut Hasher>,
    name: &str,
    path: &Path,
    keep_sources: bool,
) -> io::Result<Option<Vec<u8>>> {
    if !fs::symlink_metadata(path)?.is_file() { return Err(io::Error::other("not a regular file")); }
    let mut f = fs::File::open(path)?;
    let size = f.metadata()?.len();
    hash.update_lp(name.as_bytes());
    hash.update_u64(size);
    if let Some(other) = bundle_hash.as_deref_mut() {
        other.update_lp(name.as_bytes());
        other.update_u64(size);
    }
    if name == "qq.toml" || (keep_sources && name.ends_with(".qq")) {
        if name == "qq.toml" && size > MAX_METADATA {
            return Err(io::Error::other("resolve_limit_metadata"));
        }
        let mut bytes = Vec::new();
        f.by_ref().take(size + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != size { return Err(io::Error::other("package changed while reading")); }
        hash.update(&bytes);
        if let Some(other) = bundle_hash.as_deref_mut() { other.update(&bytes); }
        return Ok(Some(bytes));
    }
    let mut buf = [0; 32768];
    let mut read = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 { break; }
        hash.update(&buf[..n]);
        if let Some(other) = bundle_hash.as_deref_mut() { other.update(&buf[..n]); }
        read += n as u64;
        if read > size { break; }
    }
    if read != size { return Err(io::Error::other("package changed while reading")); }
    Ok(None)
}

fn hash_package_impl(dir: &Path, with_bundle_hash: bool) -> Result<(String, Option<String>), String> {
    let root = fs::canonicalize(dir).map_err(|e| format!("canonicalize:{}: {e}", dir.display()))?;
    let mut files = BTreeMap::new();
    collect(&root, "", 0, &mut files)?;
    let mut hash = Hasher::new();
    hash.update(b"qq-tree-v1\n");
    let mut bundle_hash = with_bundle_hash.then(Hasher::new);
    if let Some(other) = bundle_hash.as_mut() { other.update(b"qq-tree-v1\n"); }
    for (name, path) in files {
        let filtered = match bundle_hash.as_mut() {
            Some(other) if bundle_included(&name) => Some(other),
            _ => None,
        };
        hash_file(&mut hash, filtered, &name, &path, false)
            .map_err(|e| format!("read:{name}: {e}"))?;
    }
    Ok((hash.finish_hex(), bundle_hash.map(|other| other.finish_hex())))
}

pub(super) fn hash_package_hashes(dir: &Path) -> Result<(String, String), String> {
    let (full, bundle) = hash_package_impl(dir, true)?;
    Ok((full, bundle.ok_or_else(|| "bundle_hash".to_owned())?))
}

#[cfg(test)]
pub(super) fn hash_package(dir: &Path) -> Result<String, String> {
    Ok(hash_package_impl(dir, false)?.0)
}

pub(super) fn hash_bundle_package(dir: &Path) -> Result<String, String> {
    let (_, bundle) = hash_package_impl(dir, true)?;
    bundle.ok_or_else(|| "bundle_hash".to_owned())
}

// Identical pins can belong to distinct local checkouts that have since diverged.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Origin {
    Cached(String),
    Vendor(PathBuf, String),
    Local(PathBuf),
}

impl Origin {
    pub fn local(dir: &Path) -> Result<Self, String> {
        if !directory(dir)? { return Err(format!("missing:{}", dir.display())); }
        Ok(Self::Local(dir.canonicalize().map_err(|e| e.to_string())?))
    }

    pub fn snapshot(root: &Path, name: &str, sha: &str) -> Result<Self, String> {
        let vendor = root.join("vendor");
        let path = vendor.join(name);
        if directory(&vendor)? && directory(&path)? {
            return Ok(Self::Vendor(path, sha.into()));
        }
        Ok(Self::Cached(sha.into()))
    }

    fn checked_bytes(&self, keep_sources: bool) -> Result<Verified, String> {
        match self {
            Self::Cached(pin) => verified(&cache_path(pin)?, pin, keep_sources),
            Self::Vendor(dir, pin) => verified(dir, pin, keep_sources),
            Self::Local(_) => unreachable!(),
        }
    }

    pub fn link_manifest(&self) -> Result<(PathBuf, String), String> {
        if let Self::Local(dir) = self {
            let doc = super::pkg_lock::metadata(&dir.join("qq.toml"))?.unwrap_or_default();
            return Ok((dir.clone(), doc));
        }
        let verified = self.checked_bytes(false)?;
        Ok((verified.dir, verified.manifest))
    }

    pub fn load(&self) -> Result<Tree, String> {
        let Self::Local(dir) = self else {
            let Verified { dir, manifest, data } = self.checked_bytes(true)?;
            let root = src_root(&dir, &manifest)?;
            let mut sources = BTreeMap::new();
            for (path, bytes) in data {
                if path.starts_with(&root) {
                    let text = String::from_utf8(bytes).map_err(|_| format!("bad_utf8:{}", path.strip_prefix(&root).unwrap_or(&path).display()))?;
                    sources.insert(path, text);
                }
            }
            return Ok(Tree { root, sources, deps: child_deps(&manifest)? });
        };
        let doc = super::pkg_lock::metadata(&dir.join("qq.toml"))?.unwrap_or_default();
        let root = local_src_root(dir, &doc)?;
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

#[cfg(target_os = "macos")]
fn cache_alias(path: &Path) -> Option<PathBuf> {
    let target = match (path.parent(), path.file_name()?.to_str()?) {
        (Some(parent), "tmp") if parent == Path::new("/") => "/private/tmp",
        (Some(parent), "var") if parent == Path::new("/") => "/private/var",
        _ => return None,
    };
    let resolved = fs::canonicalize(path).ok()?;
    (resolved == Path::new(target) && resolved.is_dir()).then_some(resolved)
}

#[cfg(not(target_os = "macos"))]
fn cache_alias(_path: &Path) -> Option<PathBuf> { None }

fn checked_cache_root(path: &Path) -> Result<PathBuf, String> {
    let raw = path.as_os_str().to_string_lossy();
    let bytes = raw.as_bytes();
    if cfg!(windows) && bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
        && (bytes.len() < 3 || !matches!(bytes[2], b'/' | b'\\'))
    {
        return Err(format!("cache_ambiguous_path:{raw}"));
    }
    let mut current = if path.is_absolute() {
        PathBuf::new()
    } else {
        fs::canonicalize(".").map_err(|_| "cwd_fail")?
    };
    let mut current_is_dir = !path.is_absolute();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(prefix) => {
                current.push(prefix.as_os_str());
                current_is_dir = false;
            }
            std::path::Component::RootDir => {
                current.push(component.as_os_str());
                current_is_dir = true;
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !current_is_dir {
                    return Err(format!("not_dir:{}", current.display()));
                }
                current.pop();
                current_is_dir = fs::symlink_metadata(&current).is_ok_and(|meta| meta.is_dir());
            }
            std::path::Component::Normal(part) => {
                current.push(part);
                current_is_dir = false;
                match fs::symlink_metadata(&current) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        if let Some(alias) = cache_alias(&current) {
                            current = alias;
                            current_is_dir = true;
                        } else {
                            return Err(format!("symlink:{}", current.display()));
                        }
                    }
                    Ok(meta) if !meta.is_dir() => return Err(format!("not_dir:{}", current.display())),
                    Ok(_) => current_is_dir = true,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err.to_string()),
                }
            }
        }
    }
    Ok(current)
}

fn cache_path(pin: &str) -> Result<PathBuf, String> {
    let configured = cache_dir();
    let checked = checked_cache_root(&configured)?;
    // Use the resolved macOS aliases and supply the volume for rooted Windows paths.
    let rooted_windows = cfg!(windows) && configured.has_root() && !configured.is_absolute();
    let cache = if cfg!(target_os = "macos") || rooted_windows {
        checked
    } else {
        configured
    };
    let base = cache.join("sha256");
    let path = base.join(pin);
    for p in [&cache, &base, &path] {
        if !directory(p)? { return Err("cache_missing".into()); }
    }
    Ok(path)
}

struct Verified {
    dir: PathBuf,
    manifest: String,
    data: Vec<(PathBuf, Vec<u8>)>,
}

fn verified(path: &Path, pin: &str, keep_sources: bool) -> Result<Verified, String> {
    let dir = fs::canonicalize(path).map_err(|e| e.to_string())?;
    let mut files = BTreeMap::new();
    collect(&dir, "", 0, &mut files)?;
    let mut hash = Hasher::new();
    hash.update(b"qq-tree-v1\n");
    let mut data = Vec::new();
    let mut manifest = String::new();
    for (name, path) in files {
        if let Some(bytes) = hash_file(&mut hash, None, &name, &path, keep_sources).map_err(|e| format!("read:{name}: {e}"))? {
            if name == "qq.toml" {
                manifest = String::from_utf8(bytes).map_err(|_| "bad_utf8:qq.toml")?;
            } else {
                data.push((path, bytes));
            }
        }
    }
    if hash.finish_hex() != pin { return Err("sha_mismatch".into()); }
    Ok(Verified { dir, manifest, data })
}
