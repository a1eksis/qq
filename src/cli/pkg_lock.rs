//! Read locked package inputs without fetching or updating a dependency.
mod edges;
mod link;
mod requirement;
mod scope;
mod strings;
pub(super) use link::link_inputs;
use strings::outside_strings;
pub(super) use strings::{fields, manifest_field};

use super::pkg_policy::UnsafePolicy;
use super::pkg_tree::{self, Origin, Tree};
use super::project::Manifest;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub(super) const MAX_METADATA: u64 = 4 << 20;
pub(super) const MAX_PACKAGES: usize = 512;
const MAX_EDGES: usize = 4096;

pub(super) fn metadata(path: &Path) -> Result<Option<String>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Ok(m) if !m.is_file() => return Err(format!("not a regular file: {}", path.display())),
        Err(e) => return Err(e.to_string()),
        _ => {}
    }
    let mut text = String::new();
    fs::File::open(path).map_err(|e| e.to_string())?.take(MAX_METADATA + 1)
        .read_to_string(&mut text).map_err(|e| e.to_string())?;
    if text.len() as u64 > MAX_METADATA { return Err("resolve_limit_metadata".into()); }
    Ok(Some(text))
}

pub(super) fn valid_name(s: &str) -> bool {
    s.len() <= 64 && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

pub(super) fn unquoted(s: &str, sep: u8) -> Option<usize> {
    outside_strings(s).find(|&(_, b)| b == sep).map(|(i, _)| i)
}

pub(super) fn pair(line: &str) -> Result<Option<(Cow<'_, str>, &str)>, String> {
    if line.is_empty() { return Err("bad_manifest".into()); }
    let (key, rest) = manifest_field(line, true).ok_or("bad_escape")?;
    if key.contains('\0') { return Err("bad_escape".into()); }
    Ok(rest.trim_start().strip_prefix('=').map(|s| (key, s.trim())))
}

pub(super) fn scalar(raw: &str) -> Result<Cow<'_, str>, String> {
    let (v, tail) = manifest_field(raw, false).ok_or("bad_escape")?;
    if v.contains('\0') || !tail.trim().is_empty() { return Err("bad_escape".into()); }
    Ok(v)
}

pub(super) fn array(s: &str) -> Option<Vec<String>> {
    let mut t = s.strip_prefix('[')?.strip_suffix(']')?.trim();
    let mut values = Vec::new();
    while !t.is_empty() {
        if !t.starts_with(['"', '\'']) { return None; }
        let (item, rest) = manifest_field(t, false)?;
        if item.contains('\0') { return None; }
        values.push(item.into_owned());
        t = rest.trim_start();
        if !t.is_empty() { t = t.strip_prefix(',')?.trim_start(); }
    }
    Some(values)
}

type Dependencies = BTreeMap<String, String>;

fn drive_relative_path(path: &str) -> bool {
    let s = path.as_bytes();
    cfg!(windows) && s.len() >= 2 && s[0].is_ascii_alphabetic() && s[1] == b':'
        && !matches!(s.get(2), Some(b'/' | b'\\'))
}

fn spec(value: &str) -> Option<String> {
    // Dependency edits replace a single line, including any extra inline fields.
    if value.contains('\n') { return None; }
    let Some(mut body) = value.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        if strings::multiline(value) || !value.starts_with(['"', '\'']) { return None; }
        let v = scalar(value).ok()?;
        return requirement::valid(&v).then(|| format!("registry:{v}"));
    };
    let mut parts = BTreeMap::new();
    while !body.is_empty() {
        let mut depth = 0usize;
        let mut cut = body.len();
        for (i, b) in outside_strings(body) {
            match b {
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth = depth.checked_sub(1)?,
                b',' if depth == 0 => { cut = i; break; }
                _ => {}
            }
        }
        if depth != 0 || cut + 1 == body.len() { return None; }
        let part = body[..cut].trim();
        body = body[cut..].strip_prefix(',').unwrap_or("");
        if part.is_empty() { return None; }
        let (k, raw) = pair(part).ok()??;
        if !matches!(k.as_ref(), "path" | "git" | "rev" | "url" | "version") { continue; }
        if strings::multiline(raw) || !raw.starts_with(['"', '\'']) { return None; }
        let v = scalar(raw).ok()?;
        if v.is_empty() || (k == "version" && !requirement::valid(&v)) { return None; }
        if parts.insert(k, v).is_some() { return None; }
    }
    for key in ["path", "git", "url", "version"] {
        let Some(v) = parts.get(key) else { continue };
        if key == "path" && drive_relative_path(v) { return None; }
        return Some(match key {
            "version" => format!("registry:{v}"),
            "git" => format!("git:{v}#{}", parts.get("rev").map_or("HEAD", Cow::as_ref)),
            _ => format!("{key}:{v}"),
        });
    }
    None
}

// The root and [package] share these two metadata fields.
fn project_name(s: &str) -> bool {
    s.len() <= 64 && s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn version(s: &str) -> bool {
    let unpadded = |s: &str| !s.is_empty() && (s == "0" || !s.starts_with('0'));
    let ids = |s: &str, pre: bool| s.split('.').all(|part| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && (!pre || !part.bytes().all(|b| b.is_ascii_digit()) || unpadded(part))
    });
    let mut core = s.strip_prefix('v').unwrap_or(s);
    if let Some((left, build)) = core.split_once('+') {
        if !ids(build, false) { return false; }
        core = left;
    }
    if let Some((left, pre)) = core.split_once('-') {
        if !ids(pre, true) { return false; }
        core = left;
    }
    core.split('.').count() == 3 && core.split('.').all(|n| unpadded(n) && n.bytes().all(|b| b.is_ascii_digit()))
}

// Split the TOML path before decoding. A quoted dot belongs to the key.
pub(super) fn component(raw: &str) -> Result<(Cow<'_, str>, &str), String> {
    let (head, tail) = if let Some(i) = unquoted(raw, b'.') {
        let tail = raw[i + 1..].trim();
        if tail.is_empty() { return Err("bad_manifest".into()); }
        (raw[..i].trim(), tail)
    } else { (raw.trim(), "") };
    if strings::multiline(head) { return Err("bad_manifest".into()); }
    if head.starts_with(['"', '\'']) { return Ok((scalar(head)?, tail)); }
    if head.is_empty() || !head.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) {
        return Err("bad_manifest".into());
    }
    Ok((head.into(), tail))
}

// Consume complete array values even in unrelated tables. A nested row may look like a header.
pub(super) fn value<'a>(raw: &'a str, lines: &mut impl Iterator<Item = &'a str>, error: &str) -> Result<Cow<'a, str>, String> {
    let mut body = Cow::Borrowed(raw);
    if raw.starts_with(['[', '{']) {
        // An inline table can contain a multiline array.
        let mut depth = 0usize;
        let mut line = raw;
        loop {
            for (_, b) in outside_strings(line) {
                match b {
                    b'[' => depth += 1,
                    b']' => depth = depth.checked_sub(1).ok_or(error)?,
                    _ => {}
                }
            }
            if depth == 0 { break; }
            line = lines.next().filter(|line| !line.is_empty()).ok_or(error)?;
            body.to_mut().push('\n');
            body.to_mut().push_str(line);
        }
    }
    Ok(body)
}

type Tables = (Dependencies, Dependencies, UnsafePolicy);

/// Read the project metadata, dependencies and capability policy.
pub(super) fn tables(text: &str) -> Result<Tables, String> {
    parse_tables(text, true)
}

pub(super) fn child_deps(text: &str) -> Result<Dependencies, String> {
    parse_tables(text, false).map(|(deps, _, _)| deps)
}

fn parse_tables(text: &str, root: bool) -> Result<Tables, String> {
    let mut deps = Dependencies::new();
    let mut dev_deps = Dependencies::new();
    let mut rules = UnsafePolicy::default();
    let mut lines = fields(text);
    let mut section = "";
    let mut seen = BTreeSet::new();
    let mut skipped = BTreeSet::new();
    while let Some(line) = lines.next() {
        let header = line.starts_with('[');
        let repeated = line.starts_with("[[");
        let grant = section == "allow-unsafe";
        let (path, body) = if header {
            let (prefix, suffix) = if repeated { ("[[", "]]") } else { ("[", "]") };
            let path = line.strip_prefix(prefix).and_then(|s| s.strip_suffix(suffix)).ok_or("bad_manifest")?;
            (path, Cow::Borrowed(""))
        } else {
            let bad = match section {
                "allow-unsafe" => "bad_allow_unsafe_line",
                "deps" | "dev-deps" => "bad_dep_line",
                _ => "bad_manifest",
            };
            let eq = unquoted(line, b'=').ok_or(bad)?;
            let raw = line[eq + 1..].trim();
            if raw.is_empty() { return Err(bad.into()); }
            let body = value(raw, &mut lines, if grant { "bad_allow_unsafe" } else { bad })?;
            (&line[..eq], body)
        };
        // Grants in a dependency carry no authority. Each table still has unique keys.
        if header { skipped.clear(); }
        if !header && (section == "other" || (grant && !root)) {
            let (key, tail) = component(path)?;
            if !skipped.insert((key.clone(), tail)) {
                return Err(if grant { format!("dup_allow_unsafe:{key}") } else { "bad_manifest".into() });
            }
            continue;
        }
        let (mut key, mut tail) = component(path)?;
        if !header && (grant || section == "deps" || section == "dev-deps") {
            if !tail.is_empty() { return Err(if grant { "bad_allow_unsafe".into() } else { format!("bad_pkg:{key}") }); }
            if !valid_name(&key) { return Err(format!("bad_pkg:{key}")); }
            if grant {
                rules.insert(key.into_owned(), array(&body).ok_or("bad_allow_unsafe")?)?;
            } else {
                let table = if section == "deps" { &mut deps } else { &mut dev_deps };
                if table.contains_key(key.as_ref()) { return Err(format!("dup_dep:{key}")); }
                if table.len() == MAX_PACKAGES { return Err("resolve_limit_packages".into()); }
                let src = spec(&body).ok_or_else(|| format!("bad_spec:{key}"))?;
                table.insert(key.into_owned(), src);
            }
            continue;
        }
        let nested = (header || section.is_empty()) && key == "package" && !tail.is_empty();
        if nested {
            // A dotted assignment already defines its parent table.
            if !header { seen.insert("package"); }
            (key, tail) = component(tail)?;
        }
        let quoted = tail.is_empty() && body.starts_with(['"', '\'']);
        match key.as_ref() {
            "name" | "version" => {
                let (name, bad) = if key == "name" { ("name", "bad_name") } else { ("version", "bad_version") };
                if !quoted || !seen.insert(name) { return Err(bad.into()); }
                let v = scalar(&body)?;
                let valid = if name == "name" { project_name(&v) } else { version(&v) };
                if !valid { return Err(bad.into()); }
            }
            "deps" | "dev-deps" | "allow-unsafe" | "package" => {
                if !header || repeated || nested || !tail.is_empty() { return Err("bad_manifest".into()); }
                let (name, dup) = match key.as_ref() {
                    "deps" => ("deps", "dup_deps_section"),
                    "dev-deps" => ("dev-deps", "dup_dev_deps_section"),
                    "allow-unsafe" => ("allow-unsafe", "dup_allow_unsafe_section"),
                    _ => ("package", "bad_manifest"),
                };
                if !seen.insert(name) { return Err(dup.into()); }
                section = name;
            }
            _ if header => section = "other",
            "entry" | "src" | "src_dir" | "std" if section.is_empty() && !nested && !quoted =>
                return Err("bad_manifest".into()),
            // Decoded project metadata cannot contain NUL. Tool-specific fields stay opaque.
            _ if body.starts_with('"') && body.contains('\\') => { scalar(&body)?; }
            _ => {}
        }
    }
    Ok((deps, dev_deps, rules))
}

#[derive(Clone, Default)]
struct Pin {
    pub name: String,
    pub source: String,
    pub sha: String,
    pub deps: BTreeSet<String>,
    version: String,
    index_deps: Option<BTreeSet<String>>,
    commit: String,
}

fn registry_version<'a>(source: &'a str, name: &str) -> Option<&'a str> {
    let (base, frag) = source.strip_prefix("registry:")?.rsplit_once('#')?;
    if base.is_empty() { return None; }
    frag.strip_prefix(name)?.strip_prefix('@')
}

fn finish(mut row: Pin, pins: &mut BTreeMap<String, Pin>, edges: &mut usize) -> Result<(), String> {
    if !valid_name(&row.name) { return Err(format!("lock_bad_pkg:{}", row.name)); }
    if row.source.is_empty() { return Err(format!("lock_no_src:{}", row.name)); }
    if row.source.strip_prefix("path:").is_some_and(drive_relative_path) {
        return Err(format!("lock_bad_path:{}", row.name));
    }
    if !row.commit.is_empty() {
        let oid = |s: &str| matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'));
        if !row.source.starts_with("git:") || !oid(&row.commit) { return Err(format!("lock_bad_commit:{}", row.name)); }
        if let Some((_, rev)) = row.source.rsplit_once('#') && oid(rev) && rev != row.commit {
            return Err(format!("lock_commit_mismatch:{}", row.name));
        }
    }
    if row.sha.len() != 64 || !row.sha.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')) {
        return Err(format!("lock_bad_sha:{}", row.name));
    }
    if row.deps.iter().any(|s| !valid_name(s)) { return Err("lock_bad_dep".into()); }
    if row.source.starts_with("registry:") {
        let actual = registry_version(&row.source, &row.name).filter(|v| version(v))
            .ok_or_else(|| format!("lock_version_mismatch:{}", row.name))?;
        if row.version.is_empty() { row.version = actual.to_owned(); }
        if row.version != actual { return Err(format!("lock_version_mismatch:{}", row.name)); }
    }
    if pins.contains_key(&row.name) { return Err(format!("lock_dup_pkg:{}", row.name)); }
    if pins.len() >= MAX_PACKAGES { return Err("resolve_limit_packages".into()); }
    *edges += row.deps.len();
    if *edges > MAX_EDGES { return Err("resolve_limit_edges".into()); }
    pins.insert(row.name.clone(), row);
    Ok(())
}

fn parse(text: &str) -> Result<BTreeMap<String, Pin>, String> {
    let mut pins = BTreeMap::new();
    let mut keys = BTreeSet::new();
    let mut edges = 0;
    let mut index_edges = 0;
    let mut active: Option<Pin> = None;
    for line in fields(text) {
        if line.is_empty() { return Err("lock_bad_line".into()); }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(pin) = active.take() { finish(pin, &mut pins, &mut edges)?; }
            keys.clear();
            if line.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")).is_some_and(|s| s.trim() == "pkg") {
                active = Some(Pin::default());
            }
        } else if let Some(row) = &mut active {
            let (k, v) = pair(line)?.ok_or("lock_bad_line")?;
            if !keys.insert(k.clone()) { return Err(format!("lock_dup_key:{k}")); }
            match k.as_ref() {
                "name" => row.name = scalar(v)?.into_owned(),
                "source" => row.source = scalar(v)?.into_owned(),
                "commit" => row.commit = scalar(v)?.into_owned(),
                "sha256" => row.sha = scalar(v)?.into_owned(),
                "deps" => row.deps = array(v).ok_or("lock_bad_deps")?.into_iter().collect(),
                "index_deps" => {
                    let values = array(v).ok_or("lock_bad_index_deps")?;
                    index_edges += values.len();
                    if index_edges > MAX_EDGES { return Err("resolve_limit_edges".into()); }
                    row.index_deps = Some(values.into_iter().collect());
                }
                "version" => row.version = scalar(v)?.into_owned(),
                "effects" => { scalar(v)?; }
                _ => {}
            }
        }
    }
    if let Some(pin) = active { finish(pin, &mut pins, &mut edges)?; }
    edges::check_index(&pins)?;
    Ok(pins)
}

// The first queued reference chooses a module's name and import scope.
// Other references to the same file can carry different lock identities.
pub(super) struct Source {
    pub path: PathBuf,
    pub owner: Option<String>,
    pub entry: bool,
}

impl Source {
    pub fn local(path: PathBuf) -> Self { Self { path, owner: None, entry: false } }

    fn locked(path: PathBuf, name: &str, entry: bool) -> Self {
        Self { path, owner: Some(name.to_owned()), entry }
    }
}

#[derive(Default)]
pub(super) struct Packages {
    pins: Option<BTreeMap<String, Pin>>,
    missing: bool,
    scope: scope::Scope,
    live: edges::LivePaths,
    trees: BTreeMap<Origin, Tree>,
    pub mounted: BTreeMap<String, Origin>,
}

fn source_matches(project: &Path, lock: &Path, name: &str, wanted: &str, source: &str) -> bool {
    if let Some(version) = wanted.strip_prefix("registry:") {
        return registry_version(source, name).is_some_and(|actual| requirement::satisfies(actual, version));
    }
    if wanted.starts_with("git:") && wanted.ends_with('#') { return false; }
    if let (Some(a), Some(b)) = (wanted.strip_prefix("path:"), source.strip_prefix("path:")) {
        let (a, b) = (project.join(a), lock.join(b));
        if a == b { return true; }
        return a.is_dir() && b.is_dir() && a.canonicalize().is_ok_and(|x| b.canonicalize().is_ok_and(|y| x == y));
    }
    wanted == source
}

impl Packages {
    // Checking an unused import must not mount a new package in the program.
    pub fn policy_view(&self, mf: &Manifest) -> Self {
        let live = self.pins.as_ref().map(|pins| edges::LivePaths::new(&mf.deps, pins)).unwrap_or_default();
        Self { pins: self.pins.clone(), live, ..Self::default() }
    }

    pub fn tree(&self, name: &str) -> &Tree {
        &self.trees[&self.mounted[name]]
    }

    pub fn owners<'a>(&'a self, path: &'a Path) -> impl Iterator<Item = &'a str> {
        self.mounted.iter().filter(move |(_, key)| self.trees[*key].sources.contains_key(path))
            .map(|(name, _)| name.as_str())
    }

    pub fn peer(&self, owner: &str, dir: &Path, imp: &str) -> Result<Option<Source>, String> {
        let tree = self.tree(owner);
        let rel = qq_file(imp)?;
        Ok([dir, &tree.root].into_iter().map(|base| base.join(&rel)).find(|p| tree.sources.contains_key(p))
            .map(|path| Source::locked(path, owner, false)))
    }

    // Explicit imports prefer a lock pin, implicit peers prefer the local source tree.
    pub fn resolve(&mut self, mf: &Manifest, parent: Option<&str>, imp: &str, explicit: bool) -> Result<Option<Source>, String> {
        let (lock, deps) = (&mf.lock_root, &mf.deps);
        if self.missing || imp.starts_with("./") || imp.starts_with("std/") { return Ok(None); }
        let (name, rest) = imp.split_once('/').unwrap_or((imp, ""));
        if !valid_name(name) { return Ok(None); }
        if self.pins.is_none() {
            let Some(text) = metadata(&lock.join("qq.lock"))? else { self.missing = true; return Ok(None) };
            let pins = parse(&text)?;
            self.live = edges::LivePaths::new(deps, &pins);
            self.pins = Some(pins);
        }
        let pins = self.pins.as_ref().unwrap();
        if let Some(owner) = parent && owner != name && !pins[owner].deps.contains(name) {
            return Ok(None);
        }
        let Some(pin) = pins.get(name) else {
            if explicit && parent.is_none() && deps.contains_key(name) { return Err("not_locked".into()); }
            return Ok(None);
        };
        if parent.is_none() && !self.scope.visible(mf, pins, name)? { return Ok(None); }
        if !self.mounted.contains_key(name) {
            let origin = self.live.origin(mf, pins, pin)?;
            if !self.trees.contains_key(&origin) {
                self.trees.insert(origin.clone(), origin.load()?);
            }
            // A shared tree can be mounted by different lock rows. Check each parent's edges.
            self.live.check(lock, pins, pin, &self.trees[&origin].deps)?;
            self.mounted.insert(name.to_string(), origin);
        }
        let tree = self.tree(name);
        if !rest.is_empty() {
            let path = tree.root.join(qq_file(rest)?);
            return Ok(tree.sources.contains_key(&path).then(|| Source::locked(path, name, false)));
        }
        for base in ["lib", name, "main"] {
            let path = tree.root.join(format!("{base}.qq"));
            if tree.sources.contains_key(&path) {
                return Ok(Some(Source::locked(path, name, true)));
            }
        }
        Ok(None)
    }
}

fn qq_file(path: &str) -> Result<PathBuf, String> {
    let rel = pkg_tree::relative(path)?;
    let mut p = PathBuf::from(rel.as_ref());
    if p.as_os_str().is_empty() { return Err("empty package path".into()); }
    if !rel.ends_with(".qq") { p.add_extension("qq"); }
    Ok(p)
}
