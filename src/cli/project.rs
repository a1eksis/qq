use super::{pkg_lock, pkg_policy::UnsafePolicy};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

#[path = "project_workspace.rs"]
mod workspace;

#[derive(Debug, Clone)]
pub struct Manifest {
    pub root: PathBuf,
    pub entry: PathBuf,
    pub src_dir: PathBuf,
    pub std_dir: Option<PathBuf>,
    pub allow_unsafe: UnsafePolicy,
    pub deps: BTreeMap<String, String>,
    pub lock_root: PathBuf,
    pub siblings: Vec<PathBuf>,
    pub dev_deps: BTreeMap<String, String>,
    pub include_dev: bool,
}

impl Manifest {
    pub(super) fn activate_dev(&mut self) {
        self.include_dev = true;
        for (name, spec) in &self.dev_deps {
            self.deps.entry(name.clone()).or_insert_with(|| spec.clone());
        }
    }

    pub fn discover(start: &Path) -> Result<Option<Self>, String> {
        Self::nearest(start, None, false)
    }

    pub(super) fn nearest(start: &Path, stop: Option<&Path>, project: bool) -> Result<Option<Self>, String> {
        let mut dir = if start.is_file() {
            let Some(p) = start.parent() else { return Ok(None); };
            p.to_path_buf()
        } else {
            start.to_path_buf()
        };
        loop {
            let root = if dir.as_os_str().is_empty() { Path::new(".") } else { &dir };
            if Some(root) == stop { return Ok(None); }
            let cand = root.join("qq.toml");
            if let Ok(meta) = fs::symlink_metadata(&cand) {
                if meta.file_type().is_symlink() {
                    return Err(format!("refusing symlinked manifest: {}", cand.display()));
                }
                if meta.file_type().is_file() {
                    let text = fs::read_to_string(&cand).map_err(|e| format!("cannot read {}: {e}", cand.display()))?;
                    if !text.is_empty() { return parse_manifest(root, &text, project).map(Some); }
                }
            }
            // Preserve named paths, including symlink/.., until only the cwd or its parents remain.
            if root.is_relative() && !root.components().any(|part| matches!(part, Component::Normal(_))) {
                dir = fs::canonicalize(root).map_err(|e| format!("canonicalize {}: {e}", root.display()))?;
            }
            if !dir.pop() {
                return Ok(None);
            }
        }
    }
}

fn safe_manifest_path(root: &Path, val: &str) -> Option<PathBuf> {
    let rel = super::pkg_tree::relative(val).ok()?;
    let rc = fs::canonicalize(root).ok()?;
    let mut cur = root.to_path_buf();
    for c in Path::new(rel.as_ref()).components() {
        cur.push(c);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && (meta.is_symlink() || !fs::canonicalize(&cur).ok()?.starts_with(&rc))
        {
            return None;
        }
    }
    Some(cur)
}

pub(super) use super::pkg_lock::manifest_field;

#[derive(Default)]
pub(super) struct ProjectPaths<'a> {
    entry: Option<Cow<'a, str>>,
    pub(super) src_dir: Option<Cow<'a, str>>,
    std_dir: Option<Cow<'a, str>>,
}

// Read the same root fields for a project, a live dependency and a locked snapshot.
pub(super) fn project_paths(text: &str) -> Result<ProjectPaths<'_>, String> {
    let mut paths = ProjectPaths::default();
    let mut lines = pkg_lock::fields(text);
    while let Some(raw) = lines.next() {
        if raw.starts_with('[') { break; }
        let eq = pkg_lock::unquoted(raw, b'=').ok_or("bad_manifest")?;
        let (key, tail) = pkg_lock::component(&raw[..eq])?;
        let value = raw[eq + 1..].trim();
        let path = match (key.as_ref(), tail) {
            ("entry", "") => &mut paths.entry,
            ("src" | "src_dir", "") => &mut paths.src_dir,
            ("std", "") => &mut paths.std_dir,
            _ => {
                // A nested array can start a line with '[' without starting a table.
                pkg_lock::value(value, &mut lines, "bad_manifest")?;
                continue;
            }
        };
        if !value.starts_with(['"', '\'']) { return Err("bad_manifest".into()); }
        let val = pkg_lock::scalar(value)?;
        if !val.is_empty() { *path = Some(val); }
    }
    Ok(paths)
}

fn parse_manifest(root: &Path, text: &str, project: bool) -> Result<Manifest, String> {
    let mp = |val: &str| safe_manifest_path(root, val).ok_or_else(|| format!("unsafe or escaping path in {}/qq.toml: '{val}'", root.display()));
    let paths = project_paths(text).map_err(|e| format!("{}/qq.toml: {e}", root.display()))?;
    let entry = paths.entry.as_deref().unwrap_or("src/main.qq");
    if entry.ends_with('/') || entry.rsplit('/').next() == Some(".") {
        return Err(format!("invalid entry path in {}/qq.toml", root.display()));
    }
    let (deps, dev_deps, allow_unsafe) = if project {
        pkg_lock::tables(text).map_err(|e| format!("{}/qq.toml: {e}", root.display()))?
    } else { Default::default() };
    let (lock_root, siblings) = if project { workspace::lock_root(root)? } else { (root.to_path_buf(), Vec::new()) };
    // Check the paths the manifest selected, including any defaults still in use.
    Ok(Manifest {
        root: root.to_path_buf(),
        entry: mp(entry)?,
        src_dir: mp(paths.src_dir.as_deref().unwrap_or("src"))?,
        std_dir: paths.std_dir.as_deref().map(mp).transpose()?,
        allow_unsafe,
        deps,
        lock_root,
        siblings,
        dev_deps,
        include_dev: false,
    })
}

fn is_win_dev_seg(seg: &str) -> bool {
    let base = seg.split_once('.').map_or(seg, |(head, _)| head).trim_end_matches(' ');
    let b = base.as_bytes();
    match b.len() {
        3 => matches!(&[b[0] | 32, b[1] | 32, b[2] | 32], b"con" | b"prn" | b"aux" | b"nul"),
        4 => matches!(b[3], b'1'..=b'9') && matches!(&[b[0] | 32, b[1] | 32, b[2] | 32], b"com" | b"lpt"),
        5 if b[3] == 0xc2 && matches!(b[4], 0xb9 | 0xb2 | 0xb3) => {
            matches!(&[b[0] | 32, b[1] | 32, b[2] | 32], b"com" | b"lpt")
        }
        6 => base.eq_ignore_ascii_case("CONIN$") || base.eq_ignore_ascii_case("CLOCK$"),
        7 => base.eq_ignore_ascii_case("CONOUT$"),
        _ => false,
    }
}

pub fn is_safe_rel_import(s: &str) -> bool {
    if s.is_empty() || s.starts_with('/') || s.ends_with('/') { return false; }
    let mut segs = 0usize;
    for seg in s.split('/') {
        segs += 1;
        if seg.is_empty() || seg.len() > 255 || segs > 64 || seg == "." || seg == ".." { return false; }
        if seg.bytes().any(|b| b <= 0x1f || b == 0x7f || matches!(b, b'\\' | b':')) { return false; }
        if seg.ends_with('.') || seg.ends_with(' ') || is_win_dev_seg(seg) { return false; }
    }
    true
}

pub(super) fn sdk_query_file(base: &Path, rel: &str) -> Result<Option<PathBuf>, String> {
    // Appending .qq can make a valid SDK filename too long. Still try the literal name.
    if !is_safe_rel_import(rel) { return Ok(None); }
    let p = base.join(rel);
    if !fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file()) {
        return Ok(None);
    }
    let base_canon = fs::canonicalize(base).map_err(|e| format!("canonicalize {}: {e}", base.display()))?;
    let pc = fs::canonicalize(&p).map_err(|e| format!("canonicalize {}: {e}", p.display()))?;
    if !pc.starts_with(&base_canon) {
        return Err(format!("import escapes root: '{rel}'"));
    }
    Ok(Some(pc))
}

// Loader probes often revisit the same physical directory. Keep this cache
// per load so symlink checks remain fresh across compiler invocations.
pub(super) fn safe_join_file_cached(base: &Path, rel: &str, canon_bases: &mut std::collections::HashMap<PathBuf, PathBuf>) -> Result<Option<PathBuf>, String> {
    if !is_safe_rel_import(rel) {
        return Err(format!("unsafe import path '{rel}'"));
    }
    let p = base.join(rel);
    if !fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file()) { return Ok(None); }
    let base_canon = match canon_bases.entry(base.to_path_buf()) {
        std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
        std::collections::hash_map::Entry::Vacant(e) => {
            let c = fs::canonicalize(base).map_err(|e| format!("canonicalize {}: {e}", base.display()))?;
            e.insert(c)
        }
    };
    let pc = fs::canonicalize(&p).map_err(|e| format!("canonicalize {}: {e}", p.display()))?;
    if !pc.starts_with(base_canon.as_path()) { return Err(format!("import escapes root: '{rel}'")); }
    Ok(Some(pc))
}

#[cfg(unix)]
fn safe_owned_meta(m: &fs::Metadata, expected_uid: Option<u32>) -> bool {
    use std::os::unix::fs::MetadataExt;
    let mode = m.mode();
    if (mode & 0o002) != 0 || (mode & 0o6000) != 0 { return false; }
    expected_uid.is_none_or(|uid| m.uid() == uid || m.uid() == 0)
}

#[cfg(not(unix))]
fn safe_owned_meta(_m: &fs::Metadata, _expected_uid: Option<u32>) -> bool { true }

pub(super) fn exe_owner_uid(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(path).ok().map(|m| m.uid())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

pub(super) fn trusted_real_dir(path: &Path, expected_uid: Option<u32>) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir() && safe_owned_meta(&m, expected_uid))
}

pub(super) fn trusted_real_file(path: &Path, expected_uid: Option<u32>) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file() && safe_owned_meta(&m, expected_uid))
}

pub(super) fn trusted_std_under(root: &Path, expected_uid: Option<u32>) -> Option<PathBuf> {
    if !trusted_real_dir(root, expected_uid) { return None; }
    let std = root.join("std");
    if trusted_real_dir(&std, expected_uid) && trusted_real_file(&std.join("math.qq"), expected_uid) {
        return Some(std);
    }
    let share = root.join("share");
    let share_qq = share.join("qq");
    let share_std = share_qq.join("std");
    if trusted_real_dir(&share, expected_uid)
        && trusted_real_dir(&share_qq, expected_uid)
        && trusted_real_dir(&share_std, expected_uid)
        && trusted_real_file(&share_std.join("math.qq"), expected_uid)
    {
        return Some(share_std);
    }
    None
}

fn find_trusted_std_dir_from(exe: &Path) -> Option<PathBuf> {
    let seed = fs::canonicalize(exe).ok()?;
    let uid = exe_owner_uid(&seed);
    let dir = seed.parent()?;
    for depth in [2usize, 1, 3] {
        if let Some(root) = dir.ancestors().nth(depth)
            && let Some(std_dir) = trusted_std_under(root, uid)
        {
            return Some(std_dir);
        }
    }
    None
}

pub fn find_trusted_std_dir() -> Option<PathBuf> {
    if let Ok(p) = env::var("QQ_STD") {
        let pb = PathBuf::from(p);
        if pb.is_dir() { return Some(pb); }
    }
    env::current_exe().ok().and_then(|exe| find_trusted_std_dir_from(&exe))
}

pub fn find_std_dir(manifest: Option<&Manifest>) -> Option<PathBuf> {
    if let Some(t) = find_trusted_std_dir() { return Some(t); }
    if let Some(m) = manifest {
        if let Some(ref s) = m.std_dir && s.is_dir() { return Some(s.clone()); }
        if let Some(local) = safe_manifest_path(&m.root, "std") && local.is_dir() { return Some(local); }
    }
    if let Ok(cwd) = env::current_dir()
        && let Some(local) = safe_manifest_path(&cwd, "std")
        && fs::symlink_metadata(&local).is_ok_and(|m| m.file_type().is_dir())
    {
        return Some(local);
    }
    None
}

pub(super) fn check_sdk_version(std_dir: &Path) -> Result<(), String> {
    let marker = std_dir.join("_sdk.qq");
    let Ok(meta) = fs::symlink_metadata(&marker) else { return Ok(()); };
    if !meta.is_file() { return Ok(()); }
    let Ok(text) = fs::read_to_string(&marker) else { return Ok(()); };
    let Some(ver) = parse_sdk_version(&text) else { return Ok(()); };
    let want = env!("CARGO_PKG_VERSION");
    if ver != want {
        return Err(format!(
            "qq: incompatible stdlib in '{}' (SDK version '{ver}', compiler version '{want}'), update QQ_STD or reinstall qq",
            std_dir.display()
        ));
    }
    Ok(())
}

fn parse_sdk_version(text: &str) -> Option<&str> {
    for raw in text.lines() {
        let line = raw.trim();
        let Some(rest) = line.strip_prefix("const _SDK_VERSION") else { continue };
        let Some((_, rhs)) = rest.split_once('=') else { continue };
        let val = rhs.trim();
        if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            return Some(inner);
        }
    }
    None
}

fn init_error(stdout: &mut super::Output, as_json: bool, code: i32, message: std::fmt::Arguments<'_>) -> i32 {
    if as_json {
        stdout.print(format_args!("{{\"ok\":false,\"err\":\"{}\"}}\n", crate::span::json_esc(&message.to_string())));
    } else {
        eprintln!("{message}");
    }
    code
}

pub(super) fn cmd_init(args: &[String], stdout: &mut super::Output) -> i32 {
    let as_json = args.iter().any(|arg| arg == "--json");
    let mut positional = args.iter().filter(|arg| *arg != "--json");
    let (dir, lib) = match (positional.next(), positional.next(), positional.next()) {
        (Some(dir), None, None) if !dir.is_empty() && !dir.starts_with('-') => (PathBuf::from(dir), false),
        (Some(a), Some(b), None) if a == "--lib" || b == "--lib" => {
            let name = if a == "--lib" { b } else { a };
            // Match pkg_manifest.is_valid_pkg_name so a local dependency can use this name.
            if name.len() > 64 || !name.starts_with(|c: char| c.is_ascii_lowercase())
                || !name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
            {
                return init_error(stdout, as_json, 2, format_args!("qqc init: bad name: {name}"));
            }
            (PathBuf::from(name), true)
        }
        _ => {
            return init_error(stdout, as_json, 2, format_args!("usage: qqc init <dir> [--json] | qqc init --lib <name> [--json]"));
        }
    };
    let name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && *s != ".")
        .map(String::from)
        .or_else(|| {
            env::current_dir()
                .ok()
                .and_then(|p| p.file_name().and_then(|s| s.to_str()).map(String::from))
        })
        .unwrap_or_else(|| "app".into());

    if let Err(e) = fs::create_dir_all(&dir) {
        return init_error(stdout, as_json, 1, format_args!("qqc init: {e}"));
    }
    let root = match super::init_fs::Root::open(&dir) {
        Ok(root) => root,
        Err(e) => {
            return init_error(stdout, as_json, 1, format_args!("qqc init: {e}"));
        }
    };
    let toml_path = dir.join("qq.toml");
    let has_manifest = match root.entry_exists("qq.toml") {
        Ok(exists) => exists,
        Err(e) => {
            return init_error(stdout, as_json, 1, format_args!("qqc init: {e}"));
        }
    };
    if lib && has_manifest {
        return init_error(stdout, as_json, 1, format_args!("qqc init: exists: {}", toml_path.display()));
    }
    let entry = if lib { "src/lib.qq" } else { "src/main.qq" };
    let source = dir.join(entry);
    let src_dir = match root.open_or_create_dir("src") {
        Ok(src) => src,
        Err(e) => {
            return init_error(stdout, as_json, 1, format_args!("qqc init: {e}"));
        }
    };
    let source_name = if lib { "lib.qq" } else { "main.qq" };
    let source_exists = match src_dir.regular_file_exists(source_name) {
        Ok(exists) => exists,
        Err(e) => {
            return init_error(stdout, as_json, 1, format_args!("qqc init: {}: {e}", source.display()));
        }
    };
    // TOML basic strings also require DEL to be escaped.
    let toml = format!(
        "name = \"{}\"\nversion = \"0.1.0\"\nentry = \"{entry}\"\nsrc = \"src\"\n",
        crate::span::json_esc(&name).replace('\x7f', "\\u007f")
    );
    if !has_manifest {
        match root.create_file("qq.toml") {
            Ok(mut file) => {
                if let Err(e) = file.write_all(toml.as_bytes()) {
                    return init_error(stdout, as_json, 1, format_args!("qqc init: {e}"));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && !lib => {}
            Err(e) => {
                return init_error(stdout, as_json, 1, format_args!("qqc init: {e}"));
            }
        }
    }
    if !source_exists {
        let mut code = String::from("message(s str) str: if s==\"\": \"hi\" else: s\n\n");
        if !lib {
            code.push_str("main() uses io: puts(message(arg(1)))\n\n");
        }
        code.push_str("test \"smoke\":\n assert(message(\"\")==\"hi\")\n assert(message(\"qq\")==\"qq\")\n");
        match src_dir.create_file(source_name) {
            Ok(mut file) => {
                if let Err(e) = file.write_all(code.as_bytes()) {
                    return init_error(stdout, as_json, 1, format_args!("qqc init: {e}"));
                }
            }
            Err(e) => {
                return init_error(stdout, as_json, 1, format_args!("qqc init: {e}"));
            }
        }
    }
    if as_json {
        stdout.print(format_args!("{{\"ok\":true,\"dir\":\"{}\",\"lib\":{lib}}}\n", crate::span::json_esc(&dir.to_string_lossy())));
    } else {
        stdout.print(format_args!("initialized qq project '{name}' in {}\n", dir.display()));
    }
    0
}

#[cfg(test)]
mod path_tests {
    use super::is_safe_rel_import;

    #[test]
    fn safe_rel_import_matches_path_hardening() {
        for bad in [
            "", "/", ".", "..", "./pkg/x", "a/./b", "../a", "a/../b", "a/..", "a//b", "dir/", "dir//",
            "a\\b", "\\a", "a:", "C:foo", "a/b\x00", "a\tb", "a/\x01b", "a/\x07b", "a/\x1b[31m", "a/\x1fb", "a/\x7fb",
            "a\nb", "a\rb", "a/x.", "a/x ", "a/.. ", "a/...",
            "CON", "con", "Con.qq", "con.tar.gz", "a/CON/b", "a/con.qq", "PRN", "prn.qq",
            "AUX", "aux.txt", "a/AUX/b", "NUL", "nul.qq", "a/NUL/b",
            "COM1", "com9.qq", "a/COM1/b", "LPT1", "lpt9.qq", "a/LPT9/b",
            "CONIN$.c", "src/CONOUT$.c", "src/CLOCK$.c", "src/COM¹.c", "src/LPT².c",
            "CON .qq", "NUL   .tar.gz", "a/COM1 .qq/x", "a/lpt2 .log",
        ] {
            assert!(!is_safe_rel_import(bad), "must reject {bad:?}");
        }
        assert!(is_safe_rel_import(&vec!["a"; 64].join("/")));
        assert!(!is_safe_rel_import(&vec!["a"; 65].join("/")));
        for part in ["a".repeat(255), "界".repeat(85)] {
            assert!(is_safe_rel_import(&format!("src/{part}/file.qq")));
            assert!(!is_safe_rel_import(&format!("src/{part}x/file.qq")));
        }
        for ok in [
            "src", "src/main.qq", "a/b.qq", "a/..b", "app#1/start.qq", "code#1=app",
            "CONSOLE", "NULL", "AUXILIARY", "PRINTER", "COM0", "COM10", "LPT0", "LPT10",
            "context.qq", "a/connect/b", ".con", ".nul", "a/.com1/b", "my_con.qq", "con1.qq",
        ] {
            assert!(is_safe_rel_import(ok), "must accept {ok:?}");
        }
    }
}
