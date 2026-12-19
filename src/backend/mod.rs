pub mod c11;

use crate::interp::RunResult;
use std::io::Write;
use std::path::Path;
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
    let mut res = RunResult {
        stdout: String::from_utf8_lossy(stdout).into_owned(),
        ..Default::default()
    };
    let err_str = String::from_utf8_lossy(stderr);
    for line in err_str.lines() {
        if let Some(rest) = line.strip_prefix("\x1eQQ_RET ") {
            let mut it = rest.split_whitespace();
            res.value = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            res.err_tag = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            return Ok(res);
        }
        if let Some(rest) = line.strip_prefix("\x1eQQ_TRAP ") {
            res.trapped = rest.trim().parse().ok();
            return Ok(res);
        }
        if !line.is_empty() {
            res.stderr.push_str(line);
            res.stderr.push('\n');
        }
    }
    Err(format!("driver produced no result marker; stderr: {err_str}"))
}

pub fn run_bin_reported(bin: &Path, args: &[&str]) -> Result<RunResult, String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| format!("failed running {}: {e}", bin.display()))?;
    parse_reported_output(&out.stdout, &out.stderr)
}
