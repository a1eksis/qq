use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Manifest {
    pub root: PathBuf,
    pub entry: PathBuf,
    pub src_dir: PathBuf,
    pub std_dir: Option<PathBuf>,
}

impl Manifest {
    pub fn discover(start: &Path) -> Result<Option<Self>, String> {
        let mut dir = if start.is_file() {
            let Some(p) = start.parent() else { return Ok(None); };
            p.to_path_buf()
        } else {
            start.to_path_buf()
        };
        loop {
            let root = if dir.as_os_str().is_empty() { Path::new(".") } else { &dir };
            let cand = root.join("qq.toml");
            if let Ok(meta) = fs::symlink_metadata(&cand) {
                if meta.file_type().is_symlink() {
                    return Err(format!("refusing symlinked manifest: {}", cand.display()));
                }
                if meta.file_type().is_file() {
                    let text = fs::read_to_string(&cand).map_err(|e| format!("cannot read {}: {e}", cand.display()))?;
                    if !text.is_empty() { return parse_manifest(root, &text).map(Some); }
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
    if !is_safe_rel_import(val) { return None; }
    let rc = fs::canonicalize(root).ok()?;
    let mut cur = root.to_path_buf();
    for c in Path::new(val).components() {
        cur.push(c);
        if fs::symlink_metadata(&cur).is_ok() && !fs::canonicalize(&cur).ok()?.starts_with(&rc) {
            return None;
        }
    }
    Some(cur)
}

fn parse_manifest(root: &Path, text: &str) -> Result<Manifest, String> {
    let mp = |val: &str| safe_manifest_path(root, val).ok_or_else(|| format!("unsafe or escaping path in {}/qq.toml: '{val}'", root.display()));
    let mut entry = mp("src/main.qq")?;
    let mut src_dir = mp("src")?;
    let mut std_dir = None;

    let mut in_root = true;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') { in_root = false; continue; }
        if !in_root { continue; }
        let Some((k, v)) = line.split_once('=') else { continue };
        let key = k.trim();
        let val = v.trim().trim_matches('"').trim_matches('\'');
        match key {
            "entry" if !val.is_empty() => entry = mp(val)?,
            "src" | "src_dir" if !val.is_empty() => src_dir = mp(val)?,
            "std" if !val.is_empty() => std_dir = Some(mp(val)?),
            _ => {}
        }
    }
    Ok(Manifest { root: root.to_path_buf(), entry, src_dir, std_dir })
}

pub fn is_safe_rel_import(s: &str) -> bool {
    if s.is_empty() || s.contains('\\') || s.contains('\0') { return false; }
    let p = Path::new(s);
    !p.is_absolute() && p.components().all(|c| matches!(c, std::path::Component::Normal(_)))
}

pub fn safe_join_file(base: &Path, rel: &str) -> Result<Option<PathBuf>, String> {
    if !is_safe_rel_import(rel) {
        return Err(format!("unsafe import path '{rel}'"));
    }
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

pub fn ensure_no_locked_import(root: &Path) -> Result<(), String> {
    if root.join("qq.lock").is_file() {
        return Err("locked package imports are handled by pure-qq bin/qq (run ./selfhost/bootstrap.sh --install)".into());
    }
    Ok(())
}

pub fn find_trusted_std_dir() -> Option<PathBuf> {
    if let Ok(p) = env::var("QQ_STD") {
        let pb = PathBuf::from(p);
        if pb.is_dir() { return Some(pb); }
    }
    if let Some(exe) = env::current_exe().ok().and_then(|p| fs::canonicalize(p).ok()) {
        for rel in ["../../std", "../std", "../../../std", "../share/qq/std"] {
            if let Some(c) = exe.parent().map(|p| p.join(rel)) && c.is_dir() { return Some(c); }
        }
    }
    None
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

pub(super) fn cmd_init(args: &[String], stdout: &mut super::Output) -> i32 {
    let dir = args
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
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

    let src_dir = dir.join("src");
    if let Err(e) = fs::create_dir_all(&src_dir) {
        eprintln!("qqc init: {e}");
        return 1;
    }
    let toml = format!(
        "name = \"{name}\"\nversion = \"0.1.0\"\nentry = \"src/main.qq\"\nsrc = \"src\"\n"
    );
    let main_qq = "message(s str) str: if s==\"\": \"hi\" else: s\n\nmain() uses io: puts(message(arg(1)))\n\ntest \"smoke\":\n assert(message(\"\")==\"hi\")\n assert(message(\"qq\")==\"qq\")\n";
    let toml_path = dir.join("qq.toml");
    let main_path = src_dir.join("main.qq");
    if !toml_path.exists()
        && let Err(e) = fs::write(&toml_path, toml)
    {
        eprintln!("qqc init: {e}");
        return 1;
    }
    if !main_path.exists()
        && let Err(e) = fs::write(&main_path, main_qq)
    {
        eprintln!("qqc init: {e}");
        return 1;
    }
    stdout.print(format_args!("initialized qq project '{name}' in {}\n", dir.display()));
    0
}
