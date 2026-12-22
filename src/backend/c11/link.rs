use std::path::Path;

pub(crate) struct TempBin { pub(crate) path: std::path::PathBuf }

impl Drop for TempBin {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        if let Some(dir) = self.path.parent() { let _ = std::fs::remove_dir(dir); }
    }
}

// Reserve the directory before linking. A recycled PID can match an older run.
pub(crate) fn compile_temp(c_src: &str, opt: &str, parent: &Path) -> Result<TempBin, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dirs = &mut std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(dirs, 0o700);
    loop {
        let d = parent.join(format!("qq_link_{}_{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        if let Err(e) = dirs.create(&d) {
            if e.kind() == std::io::ErrorKind::AlreadyExists { continue; }
            return Err(format!("mkdir {}: {e}", d.display()));
        }
        let bin = TempBin { path: d.join("qq").with_extension(std::env::consts::EXE_EXTENSION) };
        link_c(c_src, &bin.path, opt)?;
        return Ok(bin);
    }
}

pub fn compile_c_to_bin(c_src: &str, out_path: &Path, opt: &str) -> Result<(), String> {
    let _ = out_path.to_str().ok_or_else(|| format!("non-UTF-8 output path: {}", out_path.display()))?;
    // Stage beside the requested output so a failed link preserves the previous build.
    let dir = out_path.parent().ok_or("missing output file name")?;
    let bin = compile_temp(c_src, opt, dir)?;
    crate::backend::publish_output(&bin.path, out_path)
        .map_err(|e| format!("move {}: {e}", out_path.display()))
}

fn link_c(c_src: &str, link_path: &Path, opt: &str) -> Result<(), String> {
    let opt_flag = format!("-O{opt}");
    let mut args = vec![
        "-std=c11", &opt_flag, "-fno-strict-aliasing", "-ffp-contract=off", "-Wno-unused-label",
        "-Wno-unused-variable", "-Wno-unused-function", "-Wno-incompatible-pointer-types",
    ];
    #[cfg(target_os = "linux")] args.push("-pthread");
    #[cfg(target_os = "macos")] args.push("-Wl,-reproducible");
    let link_str = link_path.to_str().ok_or_else(|| format!("non-UTF-8 stage path: {}", link_path.display()))?;
    args.extend(["-x", "c", "-", "-o", link_str]);
    #[cfg(target_os = "linux")] args.push("-lm");
    let (ok, _, stderr) = crate::backend::run_cmd_with_stdin("clang", &args, c_src.as_bytes())?;
    if ok { Ok(()) } else { Err(format!("clang failed:\n{}", String::from_utf8_lossy(&stderr))) }
}
