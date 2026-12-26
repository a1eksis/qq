pub mod c11;

use crate::interp::RunResult;
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
#[cfg(any(windows, test))]
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// C11 emitted to `clang -O{opt}` (fastest LLVM-optimized native executable, cross-platform).
    Native,
    /// Emit portable C11 `.c` source.
    C11,
    /// Built-in reference MIR interpreter.
    Interp,
}

impl Target {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "native" | "c" => Some(Self::Native),
            "c11" => Some(Self::C11),
            "interp" | "mir" => Some(Self::Interp),
            _ => None,
        }
    }
}

#[cfg(any(windows, test))]
fn win_is_abs(p: &str) -> bool {
    let b = p.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/'))
        || p.starts_with("\\\\") || p.starts_with("//")
}

#[cfg(any(windows, test))]
fn norm_win_cmp(p: &Path) -> String {
    let mut s = p.to_string_lossy().replace('\\', "/");
    if let Some(rest) = s.strip_prefix("//?/") { s = rest.to_owned(); }
    while s.len() > 3 && s.ends_with('/') { s.pop(); }
    s.to_ascii_lowercase()
}

#[cfg(any(windows, test))]
fn resolve_win_tool_in<C, F>(program: &str, path_env: &str, cwd: &Path, canon: C, is_file: F) -> Option<PathBuf>
where
    C: Fn(&Path) -> Option<PathBuf>,
    F: Fn(&Path) -> bool,
{
    let cwd_c = norm_win_cmp(&canon(cwd)?);
    let exe = if program.to_ascii_lowercase().ends_with(".exe") {
        program.to_owned()
    } else {
        format!("{program}.exe")
    };
    for raw in path_env.split(';') {
        let ent = raw.trim().trim_matches('"');
        if ent.is_empty() || !win_is_abs(ent) { continue; }
        let Some(cdir) = canon(Path::new(ent)) else { continue };
        if norm_win_cmp(&cdir) == cwd_c { continue; }
        let cand = cdir.join(&exe);
        if !is_file(&cand) { continue; }
        let Some(chit) = canon(&cand) else { continue };
        if chit.parent().is_some_and(|par| norm_win_cmp(par) == cwd_c) { continue; }
        return Some(chit);
    }
    None
}

pub(crate) fn resolve_tool(program: &str) -> Result<OsString, String> {
    #[cfg(windows)]
    {
        if !program.contains('/') && !program.contains('\\') && !program.contains(':') {
            let path_env = std::env::var("PATH").unwrap_or_default();
            let cwd = std::env::current_dir().map_err(|e| format!("failed reading cwd: {e}"))?;
            return resolve_win_tool_in(program, &path_env, &cwd, |p| std::fs::canonicalize(p).ok(), |p| p.is_file())
                .map(PathBuf::into_os_string)
                .ok_or_else(|| format!("build tool '{program}' not found on PATH outside current directory"));
        }
    }
    Ok(OsString::from(program))
}

/// Shared subprocess helper: pipe `stdin_data` into `program args...` and capture output.
pub fn run_cmd_with_stdin(program: &str, args: &[&str], stdin_data: &[u8]) -> Result<(bool, Vec<u8>, Vec<u8>), String> {
    run_cmd_with_stdin_impl(program, args, stdin_data, None)
}

/// Run a compiler with its temporary files placed in an existing staging directory.
pub(crate) fn run_cmd_with_stdin_in_temp_dir(
    program: &str,
    args: &[&str],
    stdin_data: &[u8],
    temp_dir: &Path,
) -> Result<(bool, Vec<u8>, Vec<u8>), String> {
    run_cmd_with_stdin_impl(program, args, stdin_data, Some(temp_dir))
}

fn run_cmd_with_stdin_impl(
    program: &str,
    args: &[&str],
    stdin_data: &[u8],
    temp_dir: Option<&Path>,
) -> Result<(bool, Vec<u8>, Vec<u8>), String> {
    let exe = resolve_tool(program)?;
    let mut command = Command::new(&exe);
    command.args(args);
    if let Some(temp_dir) = temp_dir {
        let resolved = std::fs::canonicalize(temp_dir)
            .map_err(|e| format!("failed resolving temp directory {}: {e}", temp_dir.display()))?;
        command.env("TMPDIR", &resolved).env("TMP", &resolved).env("TEMP", &resolved);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn {program}: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_data)
            .map_err(|e| format!("failed writing stdin to {program}: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting on {program}: {e}"))?;
    Ok((out.status.success(), out.stdout, out.stderr))
}

/// Parse the `\x1eQQ_RET <val> <err>` or `\x1eQQ_TRAP <code>` marker emitted by report-mode executables.
pub fn parse_reported_output(stdout: &[u8], stderr: &[u8]) -> Result<RunResult, String> {
    // The driver appends its report even when the last user write has no newline.
    let err = String::from_utf8_lossy(stderr);
    let Some((text, marker)) = err.rsplit_once('\x1e') else {
        return Err(format!("driver produced no result marker; stderr: {err}"));
    };
    let mut res = RunResult {
        stdout: String::from_utf8_lossy(stdout).into_owned(),
        stderr: text.to_owned(),
        ..Default::default()
    };
    let marker = marker.trim_end();
    if let Some((v, e)) = marker.strip_prefix("QQ_RET ").and_then(|s| s.split_once(' '))
        && let (Ok(value), Ok(tag)) = (v.parse(), e.parse())
    {
        res.value = value;
        res.err_tag = tag;
    } else if let Some(code) = marker.strip_prefix("QQ_TRAP ").and_then(|s| s.parse().ok()) {
        res.trapped = Some(code);
    } else {
        return Err(format!("driver produced invalid result marker; stderr: {err}"));
    }
    Ok(res)
}

pub(crate) fn publish_output(staged: &Path, out_path: &Path) -> std::io::Result<()> {
    std::fs::rename(staged, out_path)
}

pub(crate) fn write_output(data: &[u8], out_path: &Path) -> std::io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = out_path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing output file name")
    })?;
    let (tmp, mut file) = loop {
        let tmp = dir.join(format!(
            ".qq-output-{}-{}.tmp",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let result = (|| {
        file.write_all(data)?;
        if let Ok(meta) = std::fs::symlink_metadata(out_path) && meta.file_type().is_file() {
            file.set_permissions(meta.permissions())?;
        }
        drop(file);
        publish_output(&tmp, out_path)
    })();
    if result.is_err() { let _ = std::fs::remove_file(&tmp); }
    result
}

pub fn run_bin_reported(bin: &Path, args: &[&str]) -> Result<RunResult, String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| format!("failed running {}: {e}", bin.display()))?;
    parse_reported_output(&out.stdout, &out.stderr)
}

#[test]
fn test_driver_preserves_output() {
    let r = parse_reported_output(b"out\n\npartial", b"a\r\n\nshort\x1eQQ_RET 513 7\r\n").unwrap();
    assert_eq!((r.value, r.err_tag, r.trapped), (513, 7, None));
    assert_eq!(r.stdout, "out\n\npartial");
    assert_eq!(r.stderr, "a\r\n\nshort");
    let t = parse_reported_output(b"", b"\n\x1eQQ_TRAP 17\n").unwrap();
    assert_eq!(t.trapped, Some(17));
    assert_eq!(t.stderr, "\n");
    assert!(parse_reported_output(b"", b"\x1eQQ_RET incomplete\n").is_err());
}

#[test]
fn test_resolve_win_tool_skips_relative_and_cwd() {
    let cwd = Path::new("C:\\Work\\Proj");
    let tools = Path::new("C:\\LLVM\\bin");
    let canon = |p: &Path| {
        let s = p.to_string_lossy().replace('/', "\\");
        if s.eq_ignore_ascii_case("C:\\LinkToCwd\\clang.exe") { return Some(cwd.join("clang.exe")); }
        Some(PathBuf::from(s))
    };
    let eq = |p: &Path, want: &str| p.to_string_lossy().replace('/', "\\").eq_ignore_ascii_case(want);
    let has_only_cwd = |p: &Path| eq(p, "C:\\Work\\Proj\\clang.exe");
    assert_eq!(resolve_win_tool_in("clang", ".;;C:\\work\\proj;C:\\Work\\Proj\\", cwd, canon, has_only_cwd), None);
    let has_link = |p: &Path| eq(p, "C:\\LinkToCwd\\clang.exe");
    assert_eq!(resolve_win_tool_in("clang", "C:\\LinkToCwd", cwd, canon, has_link), None);
    let has_both = |p: &Path| eq(p, "C:\\Work\\Proj\\clang.exe") || eq(p, "C:\\LLVM\\bin\\clang.exe");
    let got = resolve_win_tool_in("clang", ".;C:\\work\\proj;\"C:\\LLVM\\bin\"", cwd, canon, has_both);
    assert_eq!(got.map(|p| norm_win_cmp(&p)), Some(norm_win_cmp(&tools.join("clang.exe"))));
}
