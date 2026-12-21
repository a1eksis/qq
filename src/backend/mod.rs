pub mod c11;

use crate::interp::RunResult;
use std::io::Write;
use std::path::{Path, PathBuf};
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

/// Resolve build tools without letting Windows search the untrusted current directory.
pub(crate) fn resolve_build_tool(program: &str) -> Result<PathBuf, String> {
    #[cfg(not(windows))]
    {
        Ok(PathBuf::from(program))
    }
    #[cfg(windows)]
    {
        let path = std::env::var_os("PATH").ok_or("PATH is not set")?;
        let cwd = std::env::current_dir()
            .and_then(std::fs::canonicalize)
            .map_err(|e| format!("failed to resolve current directory: {e}"))?;
        for dir in std::env::split_paths(&path) {
            if !dir.is_absolute() { continue; }
            let mut candidate = dir.join(program);
            candidate.set_extension(std::env::consts::EXE_EXTENSION);
            let Ok(candidate) = std::fs::canonicalize(candidate) else { continue; };
            if candidate.is_file() && !candidate.starts_with(&cwd) { return Ok(candidate); }
        }
        Err(format!(
            "trusted {program}.exe not found in an absolute PATH directory outside the current directory"
        ))
    }
}

/// Shared subprocess helper: pipe `stdin_data` into `program args...` and capture output.
pub fn run_cmd_with_stdin(program: &str, args: &[&str], stdin_data: &[u8]) -> Result<(bool, Vec<u8>, Vec<u8>), String> {
    let mut child = Command::new(program)
        .args(args)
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
