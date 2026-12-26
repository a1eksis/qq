//! Select explicit imports and implicit peers within the importing module's search scope.
use super::pkg_lock::{Packages, Source};
use super::project::{Manifest, is_safe_rel_import, safe_join_file_cached};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub(super) struct Search<'a> {
    roots: Vec<PathBuf>,
    pub sdk: Option<PathBuf>,
    manifest: Option<&'a Manifest>,
    dirs: Vec<PathBuf>,
    live_imports: Vec<(&'a str, String)>,
    pub packages: Packages,
    pub canons: HashMap<PathBuf, PathBuf>,
    names: HashMap<PathBuf, HashSet<String>>,
    pub labels: Labels,
}

impl<'a> Search<'a> {
    pub fn new(files: &[PathBuf], manifest: Option<&'a Manifest>, std: Option<&Path>) -> Self {
        let mut dirs = Vec::new();
        let mut roots: Vec<_> = manifest.and_then(|m| m.root.canonicalize().ok()).into_iter().collect();
        let mut canons = HashMap::new();
        let mut push = |d: &Path, explicit: bool| {
            let d = if d.as_os_str().is_empty() { Path::new(".") } else { d };
            if dirs.iter().any(|p| p == d) { return; }
            dirs.push(d.to_owned());
            // Explicit files outside the first project can import their own peers.
            if explicit && files.len() > 1 && !roots.is_empty() && let Ok(dir) = d.canonicalize() {
                if !roots.iter().any(|r| dir.starts_with(r)) { roots.push(dir.clone()); }
                canons.insert(d.to_owned(), dir);
            }
        };
        for p in files {
            if let Some(d) = p.parent() { push(d, true); }
        }
        if let Some(m) = manifest {
            if m.src_dir.is_dir() { push(&m.src_dir, false); }
            push(&m.root, false);
        }
        if let Some(dir) = std { push(dir, false); }
        Self {
            roots, canons,
            sdk: std.and_then(|s| s.canonicalize().ok()),
            manifest, dirs, packages: Packages::default(),
            names: HashMap::new(), live_imports: Vec::new(),
            labels: Labels::default(),
        }
    }

    fn pinned(&mut self, parent: Option<&str>, imp: &str, explicit: bool) -> Result<Option<Source>, String> {
        let Some(mf) = self.manifest else { return Ok(None) };
        let imports = if parent.is_none() { self.live_imports.as_slice() } else { &[] };
        self.packages.resolve(mf, parent, imp, explicit, imports)
            .map_err(|e| format!("qqc: package integrity error for '{imp}': {e}"))
    }

    // Record the directly declared live packages named by this module.
    pub fn live_imports<'b>(&mut self, paths: impl Iterator<Item = &'b str>) {
        self.live_imports.clear();
        let Some(mf) = self.manifest else { return };
        if mf.deps.is_empty() { return; }
        self.live_imports.extend(paths.filter_map(|path| {
            let (name, rest) = path.split_once('/').unwrap_or((path, ""));
            if path.starts_with("std/") || (!rest.is_empty() && (path.ends_with('/') || path.ends_with("/."))) {
                return None;
            }
            let (name, spec) = mf.deps.get_key_value(name)?;
            (spec.starts_with("path:") && super::pkg_tree::relative(path).is_ok()).then(|| (name.as_str(), rest.to_owned()))
        }));
    }

    pub fn explicit(&mut self, imp: &str, cur: &Path, owner: Option<&str>, in_sdk: bool) -> Result<Option<Source>, String> {
        let rel = super::pkg_tree::relative(imp).map_err(|_| format!("qqc: unsafe import path '{imp}'"))?;
        let clean = rel.as_ref();
        // A bare package name can select its entry with a trailing slash.
        // A submodule must still name a file after the final separator.
        if !in_sdk && imp.strip_suffix('/').is_some_and(super::pkg_lock::valid_name) {
            return self.pinned(owner, imp, true);
        }
        if clean.is_empty() || imp.ends_with('/') || imp.ends_with("/.") {
            return Err(format!("qqc: unsafe import path '{imp}'"));
        }
        if !in_sdk && let Some(p) = self.pinned(owner, imp, true)? { return Ok(Some(p)); }
        let sdk_name = clean.strip_prefix("std/").filter(|_| imp.starts_with("std/"));
        if sdk_name.is_none() && let Some(name) = owner { return self.packages.peer(name, cur, clean); }
        let suffix = if clean.ends_with(".qq") { "" } else { ".qq" };
        let rel = format!("{clean}{suffix}");
        if owner.is_none() && (!in_sdk || sdk_name.is_none()) {
            let dirs = if in_sdk { self.sdk.as_slice() } else { &self.dirs };
            for base in std::iter::once(cur).chain(dirs.iter().map(PathBuf::as_path)) {
                if let Some(p) = safe_join_file_cached(base, &rel, &mut self.canons)? {
                    if !self.allowed(&p) { return Err(format!("import escapes root: '{imp}'")); }
                    return Ok(Some(self.labels.local(p, base, cur, &rel)));
                }
            }
        }
        if let (Some(sdk), Some(name)) = (&self.sdk, sdk_name) {
            return Ok(safe_join_file_cached(sdk, &format!("{name}{suffix}"), &mut self.canons)?.map(Source::local));
        }
        Ok(None)
    }

    fn allowed(&self, p: &Path) -> bool {
        self.sdk.as_ref().is_some_and(|sd| p.starts_with(sd))
            || self.roots.is_empty() || self.roots.iter().any(|root| p.starts_with(root))
    }

    pub fn peer(&mut self, stem: &str, cur: &Path, owner: Option<&str>, in_sdk: bool) -> Result<Option<Source>, String> {
        if !is_safe_rel_import(stem) { return Ok(None); }
        if let Some(name) = owner
            && let Some(p) = self.packages.peer(name, cur, stem)?
        {
            return Ok(Some(p));
        }
        let rel = format!("{stem}.qq");
        let dirs = if in_sdk || owner.is_some() { self.sdk.as_slice() } else { &self.dirs };
        for base in owner.is_none().then_some(cur).into_iter().chain(dirs.iter().map(PathBuf::as_path)) {
            let names = if let Some(set) = self.names.get(base) {
                set
            } else {
                let mut set = HashSet::new();
                if let Ok(rd) = fs::read_dir(base) {
                    for ent in rd.flatten() {
                        if let Some(name) = ent.file_name().to_str().and_then(|s| s.strip_suffix(".qq")) {
                            set.insert(name.to_string());
                        }
                    }
                }
                self.names.entry(base.to_path_buf()).or_insert(set)
            };
            if names.contains(stem)
                && let Ok(Some(p)) = safe_join_file_cached(base, &rel, &mut self.canons)
                && self.allowed(&p)
            {
                return Ok(Some(self.labels.local(p, base, cur, &rel)));
            }
        }
        if in_sdk { return Ok(None); }
        self.pinned(owner, stem, false)
    }
}

#[derive(Default)]
pub(super) struct Labels {
    pending: HashMap<PathBuf, PathBuf>,
    dir: Option<PathBuf>,
    cwd: Option<PathBuf>,
    pub local_std: Vec<usize>,
}

impl Labels {
    // Keep the first successful import spelling for diagnostics. A queued
    // literal root has priority even if an earlier root also imports it.
    pub fn source_name(&mut self, path: &Path, literal: bool, local_json: bool) -> String {
        self.dir = None;
        if !local_json { return path.display().to_string(); }
        let label = self.pending.remove(path).filter(|name| {
            // Two valid imports can exceed the symlink limit when joined.
            if literal { return false; }
            if name.is_relative() && self.cwd.is_none() { self.cwd = std::env::current_dir().ok(); }
            path == name || self.cwd.as_ref().and_then(|d| path.strip_prefix(d).ok()) == Some(name)
                || fs::canonicalize(name).is_ok_and(|p| p == path)
        });
        let name = label.as_deref().unwrap_or(path);
        self.dir = name.parent().map(Path::to_owned);
        name.display().to_string()
    }

    fn local(&mut self, path: PathBuf, base: &Path, cur: &Path, rel: &str) -> Source {
        if let Some(dir) = &self.dir && !self.pending.contains_key(&path) {
            let dir = if base == cur { dir } else { base };
            let label = dir.strip_prefix(".").unwrap_or(dir).join(rel);
            self.pending.insert(path.clone(), label);
        }
        Source::local(path)
    }
}
