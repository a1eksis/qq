//! Reuse clean check results and compiled native drivers. Every test runs on every invocation.
use super::loader::Inputs;
use crate::backend::c11;
use crate::check::CheckOpts;
use super::init_fs::Dir;
use crate::sha256::Hasher;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_DRIVER: u64 = 16 << 20;
static SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) fn disabled(flag: bool) -> bool {
    flag || env::var("QQ_NO_CACHE").is_ok_and(|v| !v.is_empty() && v != "0")
}

fn root() -> Option<Dir> {
    let var = |name: &str| env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let path = var("QQ_CACHE_DIR")
        .or_else(|| var("XDG_CACHE_HOME").map(|x| x.join("qq/check_cache")))
        .or_else(|| var("HOME").or_else(|| var("USERPROFILE")).map(|x| x.join(".cache/qq/check_cache")))?;
    Dir::cache(&path)
}

// Bound the cache by mapping a key to a slot. A collision can only evict an old entry.
pub(super) struct Entry {
    dir: Dir,
    name: String,
    key: String,
}

impl Entry {
    fn new(h: Hasher, driver: bool) -> Option<Self> {
        let key = h.finish_hex();
        let name = if driver { format!("{}.bin", &key[..2]) } else { format!("{}.ok", &key[..3]) };
        Some(Entry { dir: root()?, name, key })
    }

    pub(super) fn clean(&self) -> bool {
        self.read(64).is_some_and(|data| data == self.key.as_bytes())
    }

    pub(super) fn mark_clean(&self) { self.publish(self.key.as_bytes(), &[]); }

    fn read(&self, limit: u64) -> Option<Vec<u8>> {
        read(self.dir.open_entry(&self.name)?, limit)
    }

    fn publish(&self, tag: &[u8], data: &[u8]) {
        let tmp = format!(".tmp-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed));
        self.dir.replace(&tmp, &self.name, tag, data);
    }

    fn tag(&self, data: &[u8]) -> String {
        let mut h = Hasher::new();
        h.update(self.key.as_bytes());
        h.update(data);
        h.finish_hex()
    }

    pub(super) fn save(&self, path: &Path) {
        if let Some(data) = File::open(path).ok().and_then(|f| read(f, MAX_DRIVER)) && !data.is_empty() {
            self.publish(self.tag(&data).as_bytes(), &data);
        }
    }

    // Never run a cache file in place. Validate a single read then give the runner a private copy.
    pub(super) fn restore(&self) -> Option<c11::TempBin> {
        let raw = self.read(MAX_DRIVER + 64)?;
        let (tag, data) = raw.split_at_checked(64)?;
        if data.is_empty() || tag != self.tag(data).as_bytes() { return None; }
        let bin = c11::reserve_temp(&env::temp_dir()).ok()?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o700);
        opts.open(&bin.path).ok()?.write_all(data).ok()?;
        Some(bin)
    }
}

fn read(file: File, limit: u64) -> Option<Vec<u8>> {
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > limit { return None; }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    file.take(limit + 1).read_to_end(&mut raw).ok()?;
    (raw.len() as u64 == meta.len()).then_some(raw)
}

fn file_hash(h: &mut Hasher, path: &Path) -> Option<()> {
    let mut f = File::open(path).ok()?;
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 { return Some(()); }
        h.update(&buf[..n]);
    }
}

#[cfg(unix)]
fn image(h: &mut Hasher) -> Option<()> {
    use std::os::unix::fs::MetadataExt;
    // A rebuild or replacement changes the inode or status-change time even if mtime is restored.
    let path = if cfg!(target_os = "linux") { PathBuf::from("/proc/self/exe") } else { env::current_exe().ok()? };
    let m = fs::metadata(path).ok()?;
    for v in [m.dev(), m.ino(), m.ctime() as u64, m.ctime_nsec() as u64, m.len()] { h.update_u64(v); }
    Some(())
}

#[cfg(not(unix))]
fn image(h: &mut Hasher) -> Option<()> { file_hash(h, &env::current_exe().ok()?) }

// Resolution has already validated the SDK, package and source paths. Hash exactly what the
// checker will see, including ordered modules and import targets, without reopening sources.
pub(super) fn check_key(input: &Inputs, roots: &[PathBuf], opts: CheckOpts) -> Option<Entry> {
    if !input.diags.items.is_empty() { return None; }
    let mut h = Hasher::new();
    h.update_lp(b"qqc-check-v2");
    image(&mut h)?;
    h.update(&[opts.warn_leaks as u8, opts.freestanding as u8, opts.stack_limit.is_some() as u8, opts.library_mode as u8]);
    h.update_u64(opts.stack_limit.unwrap_or_default());
    h.update_u64(roots.len() as u64);
    for path in roots { h.update_lp(path.as_os_str().as_encoded_bytes()); }
    input.owners.fingerprint(&mut h);
    h.update_u64(input.prog.modules.len() as u64);
    for m in &input.prog.modules {
        let file = input.sm.get(m.file);
        h.update_lp(file.path.as_ref()?.as_os_str().as_encoded_bytes());
        h.update_lp(file.src.as_bytes());
        h.update_lp(m.name.as_bytes());
        h.update(&[m.is_std as u8]);
        h.update_u64(m.origin as u64);
        h.update_u64(m.imports.len() as u64);
        for imp in &m.imports { h.update_u64(imp.target.unwrap_or(usize::MAX) as u64); }
    }
    Entry::new(h, false)
}

// Clang can load clang.cfg, <triple>.cfg and <triple>-clang.cfg. These may
// include other files, so do not reuse drivers when a default config is present.
fn clang_config(dir: &Path) -> bool {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => return e.kind() != ErrorKind::NotFound,
    };
    for entry in entries {
        let Ok(entry) = entry else { return true };
        let name = entry.file_name();
        let name = name.as_encoded_bytes();
        if name == b"clang.cfg" || (name.ends_with(b".cfg") && name.iter().filter(|&&b| b == b'-').count() >= 2) {
            return true;
        }
    }
    false
}

fn configured(dir: &Path) -> bool {
    let under = |key, sub| env::var_os(key).filter(|v| !v.is_empty())
        .is_some_and(|base| clang_config(&Path::new(&base).join(sub)));
    clang_config(dir) || under("HOME", ".config/clang") || under("XDG_CONFIG_HOME", "clang")
        || clang_config(Path::new("/etc/clang"))
        || dir.parent().is_some_and(|base| clang_config(&base.join("etc/clang")))
}

fn tool(h: &mut Hasher, path: &std::ffi::OsStr, name: &str) -> Option<()> {
    for dir in env::split_paths(path) {
        if !dir.is_absolute() { return None; }
        let tool = dir.join(name).with_extension(env::consts::EXE_EXTENSION);
        let meta = match fs::metadata(&tool) {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            result => result.ok()?,
        };
        if !meta.is_file() { return None; }
        #[cfg(unix)]
        if std::os::unix::fs::MetadataExt::mode(&meta) & 0o111 == 0 { return None; }
        let tool = tool.canonicalize().ok()?;
        if name == "clang" && configured(tool.parent()?) { return None; }
        h.update_lp(tool.as_os_str().as_encoded_bytes());
        h.update_u64(meta.len());
        return file_hash(h, &tool);
    }
    None
}

// Check the current tools for every root. An earlier test may have changed them.
pub(super) fn driver(source: &str, opt: &str) -> Option<Entry> {
    // Custom inputs and Clang tracing require a fresh driver invocation.
    if ["CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "OBJC_INCLUDE_PATH",
        "LIBRARY_PATH", "COMPILER_PATH", "GCC_EXEC_PREFIX", "CCC_OVERRIDE_OPTIONS",
        "SDKROOT", "MACOSX_DEPLOYMENT_TARGET", "SOURCE_DATE_EPOCH", "LD_RUN_PATH",
        "LDEMULATION", "GNUTARGET", "LD_LIBRARY_PATH", "LD_PRELOAD",
        "LD_AUDIT", "CC_PRINT_OPTIONS", "CC_PRINT_HEADERS", "CC_PRINT_PROC_STAT",
        "CC_LOG_DIAGNOSTICS", "CLANG_SPAWN_CC1", "CCC_PRINT_OPTIONS"]
        .iter().any(|s| env::var_os(s).is_some())
    { return None; }
    let path = env::var_os("PATH")?;
    let mut h = Hasher::new();
    h.update_lp(b"qqc-native-driver-v2");
    image(&mut h)?;
    h.update_lp(path.as_encoded_bytes());
    tool(&mut h, &path, "clang")?;
    tool(&mut h, &path, "ld")?;
    h.update_lp(opt.as_bytes());
    h.update_lp(source.as_bytes());
    Entry::new(h, true)
}
