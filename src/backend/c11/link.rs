use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const MIN_SPLIT_BYTES: usize = 512 * 1024;
const SPLIT_UNITS: usize = 4;

pub(crate) struct TempBin { pub(crate) path: PathBuf }

impl Drop for TempBin {
    fn drop(&mut self) {
        if let Some(dir) = self.path.parent() { let _ = std::fs::remove_dir_all(dir); }
    }
}

// Reserve the directory before linking. A recycled PID can match an older run.
pub(crate) fn reserve_temp(parent: &Path) -> Result<TempBin, String> {
    use std::sync::atomic::AtomicU64;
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
        return Ok(TempBin { path: d.join("qq").with_extension(std::env::consts::EXE_EXTENSION) });
    }
}

pub(crate) fn compile_temp(c_src: &str, opt: &str, parent: &Path, link_args: &[String]) -> Result<TempBin, String> {
    let bin = reserve_temp(parent)?;
    link_c(c_src, &bin.path, opt, link_args)?;
    Ok(bin)
}

pub fn compile_c_to_bin(c_src: &str, out_path: &Path, opt: &str) -> Result<(), String> {
    compile_c_to_bin_with_args(c_src, out_path, opt, &[])
}

pub(crate) fn compile_c_to_bin_with_args(c_src: &str, out_path: &Path, opt: &str, link_args: &[String]) -> Result<(), String> {
    let _ = out_path.to_str().ok_or_else(|| format!("non-UTF-8 output path: {}", out_path.display()))?;
    // Stage beside the requested output so a failed link preserves the previous build.
    let dir = out_path.parent().ok_or("missing output file name")?;
    let bin = compile_temp(c_src, opt, dir, link_args)?;
    crate::backend::publish_output(&bin.path, out_path)
        .map_err(|e| format!("move {}: {e}", out_path.display()))
}

fn link_c(c_src: &str, link_path: &Path, opt: &str, link_args: &[String]) -> Result<(), String> {
    if let Some(stage_dir) = link_path.parent()
        && let Some(res) = try_link_split(c_src, stage_dir, link_path, opt, link_args)
    {
        return res;
    }
    link_c_single(c_src, link_path, opt, link_args)
}

fn link_c_single(c_src: &str, link_path: &Path, opt: &str, link_args: &[String]) -> Result<(), String> {
    let opt_flag = format!("-O{opt}");
    let link_str = link_path.to_str().ok_or_else(|| format!("non-UTF-8 stage path: {}", link_path.display()))?;
    let args = single_link_args(&opt_flag, link_str, link_args);
    let temp_dir = link_path.parent().ok_or("missing compiler temp directory")?;
    let (ok, _, stderr) = crate::backend::run_cmd_with_stdin_in_temp_dir("clang", &args, c_src.as_bytes(), temp_dir)?;
    if ok { Ok(()) } else { Err(format!("clang failed:\n{}", String::from_utf8_lossy(&stderr))) }
}

fn single_link_args<'a>(opt_flag: &'a str, link_str: &'a str, link_args: &'a [String]) -> Vec<&'a str> {
    let mut args = vec![
        "-std=c11", opt_flag, "-fno-strict-aliasing", "-ffp-contract=off", "-Wno-unused-label",
        "-Wno-unused-variable", "-Wno-unused-function", "-Wno-incompatible-pointer-types",
    ];
    #[cfg(target_os = "linux")] args.push("-pthread");
    #[cfg(target_os = "macos")] args.push("-Wl,-reproducible");
    args.extend(["-x", "c", "-", "-o", link_str]);
    let mut reset_language = false;
    let mut takes_path = false;
    for arg in link_args {
        let arg = arg.as_str();
        if takes_path {
            args.push(arg);
            takes_path = false;
            continue;
        }
        if matches!(arg, "-I" | "-L" | "-l" | "-F" | "-isystem" | "-include") {
            args.push(arg);
            takes_path = true;
            continue;
        }
        // Clang's stdin language override otherwise makes object files look like C source.
        if !reset_language && is_object_input(arg) {
            args.extend(["-x", "none"]);
            reset_language = true;
        }
        args.push(arg);
    }
    #[cfg(target_os = "linux")] args.push("-lm");
    args
}

fn is_object_input(path: &str) -> bool {
    if path.starts_with('-') {
        return false;
    }
    let p = Path::new(path);
    let ext = p.extension().and_then(|ext| ext.to_str());
    if ext.is_some_and(|ext| {
        ["o", "obj", "a", "lib", "so", "dylib", "dll", "tbd", "bc", "lo"]
            .iter().any(|known| ext.eq_ignore_ascii_case(known))
    }) {
        return true;
    }
    p.file_name().and_then(|name| name.to_str()).is_some_and(|name| {
        name.rfind(".so.").is_some_and(|at| {
            let version = &name[at + 4..];
            !version.is_empty() && version.split('.').all(|part| {
                !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
            })
        })
    })
}

fn is_qq_fn_line(line: &str, is_def: bool) -> bool {
    if !line.starts_with("static ") { return false; }
    if is_def {
        if !line.ends_with("{\n") { return false; }
    } else if !line.ends_with(");\n") {
        return false;
    }
    let Some((_, rest)) = line.split_once(" qq_f").or_else(|| line.split_once(" qq_cbfn")) else { return false };
    let rest = rest.as_bytes();
    let mut i = 0;
    while i < rest.len() && rest[i].is_ascii_digit() { i += 1; }
    i > 0 && i < rest.len() && rest[i] == b'('
}

fn strip_static_qual(line: &str, strip_inline: bool) -> &str {
    if strip_inline && let Some(rest) = line.strip_prefix("static inline ") { return rest; }
    line.strip_prefix("static ").unwrap_or(line)
}

struct SplitUnits {
    hdr: String,
    u0_pre: String,
    fns: Vec<(usize, usize)>,
    tail: usize,
    keep_inline: bool,
}

fn split_c_source(c_src: &str, opt: &str) -> Option<SplitUnits> {
    if c_src.len() < MIN_SPLIT_BYTES { return None; }
    // Keep `static inline` in qq_common.h when optimizing so clang can inline small helpers across TUs.
    let keep_inline = opt != "0";
    let bytes = c_src.as_bytes();
    let len = bytes.len();

    let mut hdr = String::with_capacity(131_072);
    let mut u0_pre = String::with_capacity(65_536);
    let mut in_rodata = false;
    let mut defs_start = None;
    let mut pos = 0;

    while pos < len {
        let nl = bytes[pos..].iter().position(|&b| b == b'\n').map_or(len, |k| pos + k + 1);
        let line = &c_src[pos..nl];
        if in_rodata {
            u0_pre.push_str(line);
            if line.ends_with(";\n") { in_rodata = false; }
            pos = nl;
            continue;
        }
        if is_qq_fn_line(line, true) {
            defs_start = Some(pos);
            break;
        }
        if line == "static int qq_argc; static char **qq_argv;\n" {
            hdr.push_str("extern int qq_argc; extern char **qq_argv;\n");
            u0_pre.push_str("int qq_argc; char **qq_argv;\n");
        } else if let Some(rest) = line.strip_prefix("static const _Alignas(16) uint8_t qq_rodata[]=") {
            hdr.push_str("extern const uint8_t qq_rodata[];\n");
            u0_pre.push_str("const _Alignas(16) uint8_t qq_rodata[]=");
            u0_pre.push_str(rest);
            if !line.ends_with(";\n") { in_rodata = true; }
        } else if let Some(rest) = line.strip_prefix("static _Alignas(16) uint8_t qq_globals[") {
            hdr.push_str("extern uint8_t qq_globals[");
            hdr.push_str(rest);
            u0_pre.push_str("_Alignas(16) uint8_t qq_globals[");
            u0_pre.push_str(rest);
        } else if is_qq_fn_line(line, false) {
            if keep_inline && line.starts_with("static inline ") {
                hdr.push_str(line);
            } else {
                hdr.push_str("extern ");
                hdr.push_str(strip_static_qual(line, true));
            }
        } else {
            hdr.push_str(line);
        }
        pos = nl;
    }

    let defs_start = defs_start?;
    let mut main_pos = None;
    let mut raw_fns: Vec<(usize, usize, bool)> = Vec::with_capacity(512);
    let mut cur_start: Option<(usize, bool)> = None;
    pos = defs_start;
    while pos < len {
        let nl = bytes[pos..].iter().position(|&b| b == b'\n').map_or(len, |k| pos + k + 1);
        let line = &c_src[pos..nl];
        if line.starts_with("int main(") {
            if let Some((s, inl)) = cur_start.take() { raw_fns.push((s, pos, inl)); }
            main_pos = Some(pos);
            break;
        }
        if is_qq_fn_line(line, true)
            && let Some((s, inl)) = cur_start.replace((pos, line.starts_with("static inline ")))
        {
            raw_fns.push((s, pos, inl));
        }
        pos = nl;
    }
    let tail = main_pos?;
    let mut fns = Vec::with_capacity(raw_fns.len());
    for (s, e, is_inl) in raw_fns {
        if keep_inline && is_inl {
            hdr.push_str(&c_src[s..e]);
        } else {
            fns.push((s, e));
        }
    }
    if fns.len() < 16 { return None; }
    Some(SplitUnits { hdr, u0_pre, fns, tail, keep_inline })
}

fn try_link_split(c_src: &str, stage_dir: &Path, link_path: &Path, opt: &str, link_args: &[String]) -> Option<Result<(), String>> {
    let split = split_c_source(c_src, opt)?;
    let stage_str = stage_dir.to_str()?;
    let link_str = link_path.to_str()?;

    let total_b: usize = split.fns.iter().map(|&(s, e)| e - s).sum();
    let target = (total_b / SPLIT_UNITS).max(1);
    let mut chunks: Vec<(usize, usize)> = Vec::with_capacity(SPLIT_UNITS);
    let mut fi = 0usize;
    for ui in 0..SPLIT_UNITS {
        let lo = fi;
        let mut acc = 0usize;
        if ui + 1 == SPLIT_UNITS {
            fi = split.fns.len();
        } else {
            while fi < split.fns.len() && acc < target {
                acc += split.fns[fi].1 - split.fns[fi].0;
                fi += 1;
            }
        }
        if fi > lo { chunks.push((lo, fi)); }
    }
    let n_units = chunks.len();
    if n_units < 2 { return None; }

    let hdr_path = stage_dir.join("qq_common.h");
    if let Err(e) = std::fs::write(&hdr_path, &split.hdr) {
        return Some(Err(format!("write {}: {e}", hdr_path.display())));
    }

    let mut c_paths = Vec::with_capacity(n_units);
    let mut o_paths = Vec::with_capacity(n_units);
    let mut ubuf = String::with_capacity(target + 65_536);
    for (ui, &(lo, hi)) in chunks.iter().enumerate() {
        ubuf.clear();
        ubuf.push_str(if ui == 0 { "#define QQ_SHARED\n" } else { "#define QQ_SHARED extern\n#define QQ_SECONDARY\n" });
        ubuf.push_str("#include \"qq_common.h\"\n");
        if ui == 0 { ubuf.push_str(&split.u0_pre); }
        for &(s, e) in &split.fns[lo..hi] {
            let chunk = &c_src[s..e];
            ubuf.push_str(strip_static_qual(chunk, !split.keep_inline));
        }
        if ui == 0 { ubuf.push_str(&c_src[split.tail..]); }
        let cp = stage_dir.join(format!("u{ui}.c"));
        let op = stage_dir.join(format!("u{ui}.o"));
        if let Err(e) = std::fs::write(&cp, &ubuf) {
            return Some(Err(format!("write {}: {e}", cp.display())));
        }
        c_paths.push(cp.to_str()?.to_owned());
        o_paths.push(op.to_str()?.to_owned());
    }

    let opt_flag = format!("-O{opt}");
    let pfx_map = format!("-ffile-prefix-map={stage_str}=.");
    let workers = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get).min(n_units);
    let next_idx = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let err_slot: Mutex<Option<String>> = Mutex::new(None);

    let run_worker = || {
        loop {
            if failed.load(Ordering::Relaxed) { return; }
            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
            if idx >= n_units { return; }
            let mut args = vec![
                "-std=c11", &opt_flag, "-fno-strict-aliasing", "-ffp-contract=off", &pfx_map,
                "-Wno-unused-label", "-Wno-unused-variable", "-Wno-unused-function",
                "-Wno-incompatible-pointer-types",
            ];
            #[cfg(target_os = "linux")] args.push("-pthread");
            args.extend(["-c", &c_paths[idx], "-o", &o_paths[idx]]);
            match crate::backend::run_cmd_with_stdin_in_temp_dir("clang", &args, &[], stage_dir) {
                Ok((true, _, _)) => {}
                Ok((false, _, stderr)) => {
                    failed.store(true, Ordering::Relaxed);
                    let mut slot = err_slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    if slot.is_none() { *slot = Some(format!("clang failed:\n{}", String::from_utf8_lossy(&stderr))); }
                    return;
                }
                Err(e) => {
                    failed.store(true, Ordering::Relaxed);
                    let mut slot = err_slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    if slot.is_none() { *slot = Some(e); }
                    return;
                }
            }
        }
    };

    std::thread::scope(|sc| {
        for _ in 1..workers {
            sc.spawn(run_worker);
        }
        run_worker();
    });
    if let Some(err) = err_slot.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner) {
        return Some(Err(err));
    }

    let mut final_args: Vec<&str> = Vec::with_capacity(n_units + link_args.len() + 6);
    #[cfg(target_os = "macos")] final_args.push("-Wl,-reproducible");
    #[cfg(target_os = "linux")] final_args.push("-pthread");
    for op in &o_paths { final_args.push(op); }
    final_args.extend(["-o", link_str]);
    final_args.extend(link_args.iter().map(String::as_str));
    #[cfg(target_os = "linux")] final_args.push("-lm");
    let res = match crate::backend::run_cmd_with_stdin_in_temp_dir("clang", &final_args, &[], stage_dir) {
        Ok((true, _, _)) => Ok(()),
        Ok((false, _, stderr)) => Err(format!("clang failed:\n{}", String::from_utf8_lossy(&stderr))),
        Err(e) => Err(e),
    };
    let _ = std::fs::remove_file(&hdr_path);
    for p in c_paths.iter().chain(&o_paths) { let _ = std::fs::remove_file(p); }
    Some(res)
}

#[test]
fn test_split_c_source_handles_rodata_and_inline_modes() {
    let mut c = String::from(
        "#include <stdint.h>\n\
         static int qq_argc; static char **qq_argv;\n\
         static const _Alignas(16) uint8_t qq_rodata[]=\"abc\"\n\"def\";\n\
         static _Alignas(16) uint8_t qq_globals[16];\n",
    );
    for i in 0..20 {
        let q = if i % 5 == 0 { "static inline " } else { "static " };
        c.push_str(&format!("{q}uint64_t qq_f{i}(void);\n"));
    }
    // The same callback can be referenced by functions in multiple objects.
    c.push_str("static uint64_t qq_cbfn1(void);\nstatic uint64_t qq_cbfn1(void) {\nreturn qq_f1();\n}\n");
    let pad = " ".repeat(MIN_SPLIT_BYTES / 20 + 64);
    for i in 0..20 {
        let q = if i % 5 == 0 { "static inline " } else { "static " };
        c.push_str(&format!("{q}uint64_t qq_f{i}(void){{\n{pad}return {i}ULL;\n}}\n"));
    }
    c.push_str("int main(void) { return (int)qq_f0(); }\n");

    let s0 = split_c_source(&c, "0").expect("split -O0");
    assert!(!s0.keep_inline);
    assert_eq!(s0.fns.len(), 21);
    assert!(s0.hdr.contains("extern const uint8_t qq_rodata[];\n"));
    assert!(s0.hdr.contains("extern uint8_t qq_globals[16];\n"));
    assert!(s0.hdr.contains("extern uint64_t qq_f0(void);\n"));
    assert!(s0.u0_pre.contains("const _Alignas(16) uint8_t qq_rodata[]=\"abc\"\n\"def\";\n"));

    let s2 = split_c_source(&c, "2").expect("split -O2");
    assert!(s2.keep_inline);
    assert_eq!(s2.fns.len(), 17);
    assert!(s2.hdr.contains("extern uint64_t qq_cbfn1(void);\n"));
    assert!(s2.hdr.contains("static inline uint64_t qq_f0(void){"));
    assert!(s2.hdr.contains("extern uint64_t qq_f1(void);\n"));
}

#[test]
fn test_single_c_link_resets_language_before_object_inputs() {
    let bin = reserve_temp(&std::env::temp_dir()).expect("reserve stage");
    let object = bin.path.parent().expect("stage directory").join("dep.o");
    let object_str = object.to_str().expect("UTF-8 object path");
    let (ok, _, stderr) = crate::backend::run_cmd_with_stdin(
        "clang",
        &["-std=c11", "-Werror", "-x", "c", "-", "-c", "-o", object_str],
        b"int qq_obj(void) { return 42; }\n",
    )
    .expect("start clang");
    assert!(ok, "clang object compile failed: {}", String::from_utf8_lossy(&stderr));

    let link_args = [object_str.to_owned()];
    let args = single_link_args("-O0", bin.path.to_str().unwrap(), &link_args);
    assert!(args.windows(2).any(|pair| pair == ["-x", "none"]));
    let mut strict_args = vec!["-Werror"];
    strict_args.extend(args);
    let (ok, _, stderr) = crate::backend::run_cmd_with_stdin(
        "clang",
        &strict_args,
        b"int qq_obj(void); int main(void) { return qq_obj() == 42 ? 0 : 1; }\n",
    )
    .expect("start clang");
    assert!(ok, "object link failed: {}", String::from_utf8_lossy(&stderr));
    assert!(std::process::Command::new(&bin.path).status().unwrap().success());
}

#[test]
fn test_single_c_link_leaves_language_default_for_flags_only() {
    let bin = reserve_temp(&std::env::temp_dir()).expect("reserve stage");
    let cases = [
        Vec::new(),
        vec!["-L.".to_owned()],
        vec!["-L./search.a".to_owned()],
        vec!["-I".to_owned(), "include.o".to_owned()],
    ];
    for link_args in cases {
        let args = single_link_args("-O0", bin.path.to_str().unwrap(), &link_args);
        assert!(!args.windows(2).any(|pair| pair == ["-x", "none"]));
        let mut strict_args = vec!["-Werror"];
        strict_args.extend(args);
        let (ok, _, stderr) = crate::backend::run_cmd_with_stdin(
            "clang",
            &strict_args,
            b"int main(void) { return 0; }\n",
        )
        .expect("start clang");
        assert!(ok, "flags-only link failed: {}", String::from_utf8_lossy(&stderr));
    }
}

#[test]
fn test_is_object_input_covers_common_linker_suffixes() {
    for path in ["dep.o", "dep.OBJ", "lib.a", "lib.lib", "lib.so", "lib.dylib", "lib.dll", "lib.tbd", "lib.so.1.2"] {
        assert!(is_object_input(path), "missed linker input {path}");
    }
    for path in ["source.c", "include", "-L/usr/lib", "-L./search.a", "-lfoo.a", "-lm"] {
        assert!(!is_object_input(path), "treated option or C source as object {path}");
    }
}
