use std::borrow::Cow;
use std::env;
use std::fs;
use std::io::Write;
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
        Self::nearest(start, None)
    }

    pub(super) fn nearest(start: &Path, stop: Option<&Path>) -> Result<Option<Self>, String> {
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
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && (meta.is_symlink() || !fs::canonicalize(&cur).ok()?.starts_with(&rc))
        {
            return None;
        }
    }
    Some(cur)
}

// Read only a root-level key or string value. '#' and '=' inside quotes are data.
fn manifest_field(raw: &str, key: bool) -> Option<(Cow<'_, str>, &str)> {
    let s = raw.trim_start();
    let mut chars = s.chars();
    let Some(q @ ('\'' | '"')) = chars.next() else {
        let end = s.find(|c| c == '#' || (key && c == '=')).unwrap_or(s.len());
        return Some((s[..end].trim_end().into(), &s[end..]));
    };
    let (plain, rest) = chars.as_str().split_once(q)?;
    if q == '\'' || !plain.contains('\\') { return Some((plain.into(), rest)); }
    let mut decoded = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some((decoded.into(), chars.as_str())),
            '\\' => decoded.push(match chars.next()? {
                'n' => '\n', 'r' => '\r', 't' => '\t', 'b' => '\x08', 'f' => '\x0c',
                c @ ('"' | '\\') => c,
                c @ ('u' | 'U') => {
                    let n = if c == 'u' { 4 } else { 8 };
                    let cp = (0..n).try_fold(0, |x, _| Some((x << 4) | chars.next()?.to_digit(16)?))?;
                    char::from_u32(cp).filter(|&x| x != '\0')?
                }
                _ => return None,
            }),
            _ => decoded.push(c),
        }
    }
    None
}

fn parse_manifest(root: &Path, text: &str) -> Result<Manifest, String> {
    let mp = |val: &str| safe_manifest_path(root, val).ok_or_else(|| format!("unsafe or escaping path in {}/qq.toml: '{val}'", root.display()));
    let mut entry = Cow::Borrowed("src/main.qq");
    let mut src_dir = Cow::Borrowed("src");
    let mut std_dir = Cow::Borrowed("");

    let bad_string = || format!("invalid string in {}/qq.toml", root.display());
    for raw in text.lines() {
        if raw.trim_start().starts_with('[') { break; }
        let (key, rest) = manifest_field(raw, true).ok_or_else(bad_string)?;
        let Some(value) = rest.trim_start().strip_prefix('=') else { continue };
        let path = match key.as_ref() {
            "entry" => &mut entry,
            "src" | "src_dir" => &mut src_dir,
            "std" => &mut std_dir,
            _ => continue,
        };
        let (val, trailing) = manifest_field(value, false).ok_or_else(bad_string)?;
        let tail = trailing.trim_start();
        if !tail.is_empty() && !tail.starts_with('#') { return Err(bad_string()); }
        if !val.is_empty() { *path = val; }
    }
    // Check the paths the manifest selected, including any defaults still in use.
    Ok(Manifest {
        root: root.to_path_buf(),
        entry: mp(&entry)?,
        src_dir: mp(&src_dir)?,
        std_dir: if std_dir.is_empty() { None } else { Some(mp(&std_dir)?) },
    })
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

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
mod init_fs {
    use std::ffi::{CString, c_char, c_int, c_uint};
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;

    #[cfg(target_vendor = "apple")]
    const O_RDONLY: c_int = 0;
    const O_WRONLY: c_int = 1;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_CREAT: c_int = 0o100;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_EXCL: c_int = 0o200;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_DIRECTORY: c_int = 0o200000;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_NOFOLLOW: c_int = 0o400000;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_CLOEXEC: c_int = 0o2000000;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_PATH: c_int = 0o10000000;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const DIR_FLAGS: c_int = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const INSPECT_FLAGS: c_int = O_PATH | O_NOFOLLOW | O_CLOEXEC;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const ELOOP: c_int = 40;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    type Mode = c_uint;

    #[cfg(target_vendor = "apple")]
    const O_CREAT: c_int = 0x0200;
    #[cfg(target_vendor = "apple")]
    const O_EXCL: c_int = 0x0800;
    #[cfg(target_vendor = "apple")]
    const O_DIRECTORY: c_int = 0x0010_0000;
    #[cfg(target_vendor = "apple")]
    const O_NOFOLLOW: c_int = 0x0100;
    #[cfg(target_vendor = "apple")]
    const O_CLOEXEC: c_int = 0x0100_0000;
    #[cfg(target_vendor = "apple")]
    const DIR_FLAGS: c_int = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    #[cfg(target_vendor = "apple")]
    const INSPECT_FLAGS: c_int = 0x8000 | O_NOFOLLOW | O_CLOEXEC; // O_EVTONLY
    #[cfg(target_vendor = "apple")]
    const ELOOP: c_int = 62;
    #[cfg(target_vendor = "apple")]
    type Mode = u16;

    unsafe extern "C" {
        #[link_name = "openat"]
        fn c_openat(dir: c_int, path: *const c_char, flags: c_int, ...) -> c_int;
        #[link_name = "mkdirat"]
        fn c_mkdirat(dir: c_int, path: *const c_char, mode: Mode) -> c_int;
    }

    pub(super) struct Root(File);
    pub(super) struct Dir(File);

    fn c_name(name: &str) -> io::Result<CString> {
        CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in file name"))
    }

    fn open_at(dir: &File, name: &str, flags: c_int, mode: c_uint) -> io::Result<File> {
        let name = c_name(name)?;
        // SAFETY: name is NUL-terminated, dir is live for the call, and a mode is supplied for O_CREAT.
        let fd = unsafe { c_openat(dir.as_raw_fd(), name.as_ptr(), flags, mode) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: openat returned a new owned descriptor.
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    }

    impl Root {
        pub(super) fn open(path: &Path) -> io::Result<Self> {
            let canonical = fs::canonicalize(path)?;
            let mut opts = OpenOptions::new();
            opts.read(true).custom_flags(DIR_FLAGS);
            let dir = opts.open(canonical)?;
            if !dir.metadata()?.is_dir() {
                return Err(io::Error::new(io::ErrorKind::NotADirectory, "project root is not a directory"));
            }
            Ok(Self(dir))
        }

        pub(super) fn entry_exists(&self, name: &str) -> io::Result<bool> {
            match open_at(&self.0, name, INSPECT_FLAGS, 0) {
                Ok(_) => Ok(true),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) if e.raw_os_error() == Some(ELOOP) => Ok(true),
                Err(e) => Err(e),
            }
        }

        pub(super) fn open_or_create_dir(&self, name: &str) -> io::Result<Dir> {
            let open = || open_at(&self.0, name, DIR_FLAGS, 0);
            match open() {
                Ok(dir) => Ok(Dir(dir)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let name = c_name(name)?;
                    // SAFETY: name is NUL-terminated and the root descriptor is live for the call.
                    let rc = unsafe { c_mkdirat(self.0.as_raw_fd(), name.as_ptr(), 0o777) };
                    if rc < 0 {
                        let e = io::Error::last_os_error();
                        if e.kind() != io::ErrorKind::AlreadyExists { return Err(e); }
                    }
                    open().map(Dir)
                }
                Err(e) => Err(e),
            }
        }

        pub(super) fn create_file(&self, name: &str) -> io::Result<File> {
            open_at(&self.0, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o666)
        }
    }

    impl Dir {
        pub(super) fn regular_file_exists(&self, name: &str) -> io::Result<bool> {
            match open_at(&self.0, name, INSPECT_FLAGS, 0) {
                Ok(file) if file.metadata()?.is_file() => Ok(true),
                Ok(_) => Err(io::Error::new(io::ErrorKind::AlreadyExists, "source path is not a regular file")),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            }
        }

        pub(super) fn create_file(&self, name: &str) -> io::Result<File> {
            open_at(&self.0, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o666)
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
mod init_fs {
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::path::{Path, PathBuf};

    pub(super) struct Root(PathBuf);
    pub(super) struct Dir {
        root: PathBuf,
        path: PathBuf,
    }

    fn checked_dir(root: &Path, path: &Path) -> io::Result<()> {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_dir() || !fs::canonicalize(path)?.starts_with(root) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsafe linked project directory"));
        }
        Ok(())
    }

    impl Root {
        pub(super) fn open(path: &Path) -> io::Result<Self> {
            let canonical = fs::canonicalize(path)?;
            checked_dir(&canonical, &canonical)?;
            Ok(Self(canonical))
        }

        pub(super) fn entry_exists(&self, name: &str) -> io::Result<bool> {
            match fs::symlink_metadata(self.0.join(name)) {
                Ok(_) => Ok(true),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            }
        }

        pub(super) fn open_or_create_dir(&self, name: &str) -> io::Result<Dir> {
            let path = self.0.join(name);
            match fs::create_dir(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            checked_dir(&self.0, &path)?;
            Ok(Dir { root: self.0.clone(), path })
        }

        pub(super) fn create_file(&self, name: &str) -> io::Result<File> {
            OpenOptions::new().write(true).create_new(true).open(self.0.join(name))
        }
    }

    impl Dir {
        fn check(&self) -> io::Result<()> {
            checked_dir(&self.root, &self.path)
        }

        pub(super) fn regular_file_exists(&self, name: &str) -> io::Result<bool> {
            self.check()?;
            match fs::symlink_metadata(self.path.join(name)) {
                Ok(meta) if meta.is_file() => Ok(true),
                Ok(_) => Err(io::Error::new(io::ErrorKind::AlreadyExists, "source path is not a regular file")),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            }
        }

        pub(super) fn create_file(&self, name: &str) -> io::Result<File> {
            self.check()?;
            OpenOptions::new().write(true).create_new(true).open(self.path.join(name))
        }
    }
}

pub(super) fn cmd_init(args: &[String], stdout: &mut super::Output) -> i32 {
    let (dir, lib) = match args {
        [] => (PathBuf::from("."), false),
        [dir] if !dir.starts_with('-') => (PathBuf::from(dir), false),
        [a, b] if a == "--lib" || b == "--lib" => {
            let name = if a == "--lib" { b } else { a };
            // Match pkg_manifest.is_valid_pkg_name so a local dependency can use this name.
            if name.len() > 64 || !name.starts_with(|c: char| c.is_ascii_lowercase())
                || !name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
            {
                eprintln!("qqc init: bad name: {name}");
                return 2;
            }
            (PathBuf::from(name), true)
        }
        _ => {
            eprintln!("usage: qqc init [dir] | qqc init --lib <name>");
            return 2;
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
        eprintln!("qqc init: {e}");
        return 1;
    }
    let root = match init_fs::Root::open(&dir) {
        Ok(root) => root,
        Err(e) => {
            eprintln!("qqc init: {e}");
            return 1;
        }
    };
    let toml_path = dir.join("qq.toml");
    let has_manifest = match root.entry_exists("qq.toml") {
        Ok(exists) => exists,
        Err(e) => {
            eprintln!("qqc init: {e}");
            return 1;
        }
    };
    if lib && has_manifest {
        eprintln!("qqc init: exists: {}", toml_path.display());
        return 1;
    }
    let entry = if lib { "src/lib.qq" } else { "src/main.qq" };
    let source = dir.join(entry);
    let src_dir = match root.open_or_create_dir("src") {
        Ok(src) => src,
        Err(e) => {
            eprintln!("qqc init: {e}");
            return 1;
        }
    };
    let source_name = if lib { "lib.qq" } else { "main.qq" };
    let source_exists = match src_dir.regular_file_exists(source_name) {
        Ok(exists) => exists,
        Err(e) => {
            eprintln!("qqc init: {}: {e}", source.display());
            return 1;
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
                    eprintln!("qqc init: {e}");
                    return 1;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && !lib => {}
            Err(e) => {
                eprintln!("qqc init: {e}");
                return 1;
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
                    eprintln!("qqc init: {e}");
                    return 1;
                }
            }
            Err(e) => {
                eprintln!("qqc init: {e}");
                return 1;
            }
        }
    }
    stdout.print(format_args!("initialized qq project '{name}' in {}\n", dir.display()));
    0
}
