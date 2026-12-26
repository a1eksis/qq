mod cache;
mod fix;
mod init_fs;
mod link_args;
mod imports;
mod loader;
mod peer_refs;
mod pkg_lock;
mod pkg_policy;
mod pkg_tree;
mod project;
mod query;
mod test;
mod test_hooks;

use crate::backend::{Target, c11};
use crate::interp;
use crate::mir::MirProgram;
use crate::span::json_esc;
use crate::types::FnId;
pub use loader::{load_and_check, load_and_check_opts_std};
use loader::{CompileOpts, Timings, compile_mir, finish_run, resolve_input_files};
use std::{env, fs};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

// Latch the first write failure so diagnostics and cleanup (notably test drivers) still run.
struct Output(io::Result<()>);

impl Output {
    fn write(&mut self, f: impl FnOnce(&mut io::StdoutLock<'_>) -> io::Result<()>) {
        if self.0.is_ok() {
            let mut out = io::stdout().lock();
            self.0 = f(&mut out).and_then(|()| out.flush());
        }
    }

    fn print(&mut self, args: std::fmt::Arguments<'_>) {
        self.write(|out| out.write_fmt(args));
    }
}

pub fn main() -> i32 {
    let mut stdout = Output(Ok(()));
    let status = dispatch(&mut stdout);
    if let Err(e) = stdout.0 && e.kind() != io::ErrorKind::BrokenPipe {
        eprintln!("qqc: stdout: {e}");
        return status.max(1);
    }
    status
}

fn dispatch(stdout: &mut Output) -> i32 {
    let args: Vec<String> = env::args().skip(1).collect();
    let api_hint = "Use qq doc --compact <module...>.";
    match args.first().map_or("-h", String::as_str) {
        "help" if args.get(1).is_some_and(|topic| topic == "api") => { stdout.print(format_args!("{api_hint}\n")); 0 }
        "help" if matches!(args.get(1).map(String::as_str), Some("doc" | "guide" | "verify" | "v" | "lint" | "doctor" | "bench")) =>
            delegate_selfhost(&[args[1].clone(), "--help".into()]),
        "-h" | "--help" | "help" => { print_usage(Some(stdout)); 0 }
        "api" => { eprintln!("qqc: unknown subcommand 'api'. {api_hint}"); 2 }
        "-V" | "--version" | "version" => { stdout.print(format_args!(concat!("qq ", env!("CARGO_PKG_VERSION"), "\n"))); 0 }
        "init" => project::cmd_init(&args[1..], stdout),
        "check" => query::cmd_check(&args[1..], stdout),
        "sigs" => query::cmd_sigs(&args[1..], stdout),
        "ir" => cmd_ir(&args[1..], stdout),
        "build" | "run" if has_delegated_target(&args[1..]) => delegate_selfhost(&args),
        "build" => cmd_build(&args[1..], stdout),
        "run" => cmd_run(&args[1..]),
        "test" if test::should_delegate(&args[1..]) => delegate_selfhost(&args),
        "test" => test::cmd_test(&args[1..], stdout),
        "c" | "d" | "m" | "s" | "t" | "v" | "x" | "serve" | "explain" | "find" | "guide" | "ownership"
        | "get" | "add" | "rm" | "sync" | "tidy" | "list" | "pkg-verify" | "cache" | "info" | "vendor" | "why"
        | "doctor" | "bench" | "fmt" | "lint" | "doc" | "lsp" | "refactor" | "update" | "view" | "sym" | "map" | "context" | "verify" | "std" | "refs" | "impact" | "audit" | "safety" | "cost" => delegate_selfhost(&args),
        other => {
            eprintln!("qqc: unknown subcommand '{other}'");
            print_usage(None);
            2
        }
    }
}

fn is_wasm_test_target(t: &str) -> bool {
    matches!(t, "wasm32" | "wasm" | "web" | "wasm-web")
}

fn is_delegated_target(t: &str) -> bool {
    is_wasm_test_target(t) || t.starts_with("x86_64-") || t.starts_with("x64-") || t.starts_with("linux-")
        || matches!(
            t,
            "elf64" | "x86_64" | "pe" | "win64" | "windows-x64" | "aarch64-linux" | "arm64-linux"
                | "wasm32-wasi" | "aarch64" | "arm64" | "macho" | "fast" | "aarch64-macos"
                | "aarch64-raw" | "raw" | "dylib" | "so" | "dll" | "staticlib"
                | "riscv64-linux" | "rv64-linux" | "riscv64-raw" | "rv64-raw" | "riscv32-raw" | "rv32-raw"
        )
}

fn has_delegated_target(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => break,
            "-t" | "--target" => {
                if args.get(i + 1).is_some_and(|t| is_delegated_target(t)) { return true; }
                i += 2;
                continue;
            }
            s if s.starts_with("-t=") || s.starts_with("--target=") => {
                if let Some((_, t)) = s.split_once('=') && is_delegated_target(t) { return true; }
            }
            "--verify-output" | "--receipt" | "--strict-borrows" | "--interleave" => return true,
            s if s.starts_with("--receipt=") || s.starts_with("--interleave=") => return true,
            "-o" | "--header" | "--export" => { i += 2; continue; }
            _ => {}
        }
        i += 1;
    }
    false
}

#[test]
fn delegate_riscv_builds() {
    for t in [
        "riscv64-linux", "rv64-linux", "riscv64-raw", "rv64-raw", "riscv32-raw", "rv32-raw",
        "dylib", "so", "dll", "staticlib", "wasm32-wasi",
    ] {
        assert!(has_delegated_target(&["-t".into(), t.into()]));
        assert!(has_delegated_target(&[format!("--target={t}")]));
        assert!(has_delegated_target(&["--header".into(), "out.h".into(), "-t".into(), t.into()]));
        assert!(!has_delegated_target(&["--".into(), "-t".into(), t.into()]));
    }
    assert!(has_delegated_target(&["--verify-output".into(), "src/main.qq".into()]));
    assert!(has_delegated_target(&["--receipt".into(), "-".into(), "src/main.qq".into()]));
    assert!(has_delegated_target(&["--receipt=out.json".into(), "src/main.qq".into()]));
    assert!(has_delegated_target(&["-t".into(), "interp".into(), "--strict-borrows".into()]));
    assert!(has_delegated_target(&["-t".into(), "interp".into(), "--interleave=4".into()]));
    assert!(!has_delegated_target(&["--".into(), "--verify-output".into()]));
    assert!(!has_delegated_target(&["--".into(), "--interleave=4".into()]));
}

fn selfhost_exe_from(exe: &Path) -> Option<PathBuf> {
    let seed = fs::canonicalize(exe).ok()?;
    let uid = project::exe_owner_uid(&seed);
    let dir = seed.parent()?;
    for depth in [2usize, 3, 1, 0] {
        let Some(root) = dir.ancestors().nth(depth) else { continue };
        if project::trusted_std_under(root, uid).is_none() { continue; }
        let bin_dir = root.join("bin");
        if !project::trusted_real_dir(&bin_dir, uid) { continue; }
        let mut cand = bin_dir.join("qq");
        cand.set_extension(env::consts::EXE_EXTENSION);
        if !project::trusted_real_file(&cand, uid) { continue; }
        // `root`, `bin_dir`, and `cand` have all been canonicalized or rejected
        // when symlinked above, so a second realpath lookup is redundant.
        if cand != seed && cand.starts_with(root) {
            return Some(cand);
        }
    }
    None
}

fn selfhost_exe() -> Option<PathBuf> {
    env::current_exe().ok().and_then(|exe| selfhost_exe_from(&exe))
}

fn delegate_selfhost(args: &[String]) -> i32 {
    if let Some(cand) = selfhost_exe() {
        return Command::new(&cand).args(args).status().map_or_else(
            |e| { eprintln!("qq (stage0 seed): failed to exec {}: {e}", cand.display()); 1 },
            |st| st.code().unwrap_or(1),
        );
    }
    let cmd = args.first().map_or("", String::as_str);
    eprintln!("qq (stage0 seed): '{cmd}' is implemented in pure qq; run ./selfhost/bootstrap.sh --install to build bin/qq");
    2
}

fn print_usage(stdout: Option<&mut Output>) {
    let usage = concat!(
        "qq / qqc — qq compiler & package manager (v", env!("CARGO_PKG_VERSION"), ")\n\n\
         Usage:\n  \
           qq init <dir> [--json] | qq init --lib <name> [--json]\n  \
           qq c|d|m|s|t|v|x|serve [...] | qq doctor [--json] | qq bench [...] (via bin/qq)\n  \
           qq view [--style python|js|go] [--diff [OLD]] FILE | qq view --flow NAME FILE (via bin/qq)\n  \
           qq update [--check | --version X.Y.Z] [--json] (via bin/qq)\n  \
           qq explain E### [--json] (via bin/qq)\n  \
           qq check [--no-cache] [--json|--jsonl|--compact] [--fix [--dry-run|--atomic]] [--dead] [--warn-leaks] [--freestanding] [--library] [--safety-cfg-shadow|--safety-cfg-cutover] [--stack-limit <bytes>] [--timings] [files...]\n  \
           qq sigs [--pub] [--json] [--no-deps] [--no-std] [--layout] [--lines] [files...]\n  \
           qq sym <Name> [--dense] [--json] [files...]\n  \
           qq refs <Name> [--json] [files...]\n  \
           qq impact <Name> [--tests] [--count] [--json] [files...]\n  \
           qq ownership <Name> [--full] [--json] [files...]\n  \
           qq context <Name> [--json] [files...]\n  \
           qq find [--json] <terms...> (via bin/qq)\n  \
           qq guide std [mod...] (via bin/qq)\n  \
           qq std [module]\n  \
           qq audit [--json] [files...]\n  \
           qq cost [--fn Name] [--json] [files...]\n  \
           qq safety [--json] [files...]\n  \
           qq map [--json] [--summary] [--module m] [--no-verify] [--lines] [files...]\n  \
           qq verify [--json|--brief] [--no-tests] [--smt-dir dir] [files...]\n  \
           qq doc [-o out.md] [files...]\n  \
           qq fmt [--pretty|--dense|--write|--check] <files...>\n  qq lint [--fix] [--json] [files...] (via bin/qq)\n  \
           qq refactor rename <file> <byte-offset> <name> [--dry-run|--write] [--json] (via bin/qq)\n  \
           qq refactor extract <file> <start> <end> <name> [--dry-run|--write] [--json] (via bin/qq)\n  \
           qq ir [--no-opt] [--release] [--unchecked] [files...]\n  \
           qq build [-g|--debug] [-t native|aarch64|aarch64-linux|aarch64-raw|x86_64-linux|x86_64-windows|x86_64-raw|riscv64-linux|riscv64-raw|riscv32-raw|wasm32|wasm32-wasi|web|c11|dylib|so|dll|staticlib] [--export Name] [--emit-header[=out.h]] [--emit-def[=out.def]] [-O0..-O3] [--release] [--wasm-simd] [--unchecked] [--verify-output] [--warn-leaks] [--freestanding] [--stack-limit <bytes>] [--no-opt] [--timings] [--json] [-o out] [-L dir] [-l lib] [files...]\n  \
           qq run [-g|--debug] [-t native|aarch64|wasm32|web|interp] [-O0..-O3] [--release] [--wasm-simd] [--unchecked] [--warn-leaks] [--freestanding] [--stack-limit <bytes>] [-L dir] [-l lib] [files...] [-- args...]\n  \
           qq test [--no-cache] [--workspace] [-t aarch64|aarch64-linux|x86_64-linux|native|wasm32|web|interp] [--diff] [--trace] [--interleave[=N]] [--strict-borrows] [--release] [--wasm-simd] [--unchecked] [--warn-leaks] [--freestanding] [--json|--jsonl] [--fail-only] [-k|--filter substr] [-L dir] [-l lib] [paths...]\n  \
           qq test --affected Name [...] (via bin/qq)\n  \
           qq get|add|rm|sync|tidy|list|pkg-verify|cache|info|vendor|why [...]\n  \
           qq help <cmd> | qq lsp | qq version"
    );
    if let Some(out) = stdout { out.print(format_args!("{usage}\n")); }
    else { eprintln!("{usage}"); }
}

struct BuildFlags {
    target: Target,
    opt: String,
    opt_explicit: bool,
    mir_opt: bool,
    debug: bool,
    release: bool,
    unchecked: bool,
    warn_leaks: bool,
    freestanding: bool,
    stack_limit: Option<u64>,
    timings: bool,
    json: bool,
    out: Option<PathBuf>,
    link_args: Vec<String>,
    _link_stages: Vec<link_args::BundleStage>,
    files: Vec<PathBuf>,
    prog_args: Vec<String>,
}

fn parse_stack_limit(args: &[String], i: &mut usize, cmd: &str) -> Result<u64, String> {
    if *i + 1 >= args.len() { return Err(format!("qq {cmd}: missing value for --stack-limit")); }
    *i += 1;
    args[*i].parse::<u64>().map_err(|_| format!("qq {cmd}: invalid --stack-limit '{}' (expected unsigned bytes)", args[*i]))
}

fn parse_target(args: &[String], i: &mut usize, cmd: &str) -> Result<Target, String> {
    let Some(name) = args.get(*i + 1) else { return Err(format!("qqc {cmd}: missing value for {}", args[*i])); };
    *i += 1;
    Target::parse(name).ok_or_else(|| format!("qqc {cmd}: unknown target '{name}'"))
}

fn parse_build_flags(args: &[String], allow_out: bool, cmd: &str) -> Result<BuildFlags, String> {
    let mut f = BuildFlags {
        target: Target::Native, opt: "2".into(), opt_explicit: false, mir_opt: true, debug: false,
        release: false, unchecked: false, warn_leaks: false, freestanding: false, stack_limit: None,
        timings: false, json: false, out: None, link_args: Vec::new(), _link_stages: Vec::new(), files: Vec::new(), prog_args: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        if link_args::parse(args, &mut i, cmd, &mut f.link_args)? { i += 1; continue; }
        match args[i].as_str() {
            "--" => {
                f.prog_args = args[i + 1..].to_vec();
                break;
            }
            "--target" | "-t" => f.target = parse_target(args, &mut i, cmd)?,
            "-o" if allow_out => {
                if i + 1 >= args.len() {
                    return Err(format!("qqc {cmd}: missing value for -o"));
                }
                i += 1;
                f.out = Some(PathBuf::from(&args[i]));
            }
            "--release" => {
                f.release = true;
                if !f.opt_explicit { f.opt = "3".into(); }
            }
            "--unchecked" => f.unchecked = true,
            "--warn-leaks" => f.warn_leaks = true,
            "--freestanding" => f.freestanding = true,
            "--stack-limit" => f.stack_limit = Some(parse_stack_limit(args, &mut i, cmd)?),
            "-g" | "--debug" => f.debug = true,
            "--no-opt" => f.mir_opt = false,
            "--timings" => f.timings = true,
            "--json" if cmd == "build" => f.json = true,
            s if s.starts_with("-O") && s.len() >= 3 => {
                f.opt = s[2..].to_string();
                f.opt_explicit = true;
            }
            s if s.starts_with('-') => return Err(format!("qqc {cmd}: unknown flag '{s}'")),
            _ => f.files.push(PathBuf::from(&args[i])),
        }
        i += 1;
    }
    Ok(f)
}

pub(super) fn resolve_or_exit(files: &[PathBuf], prefix: &str) -> Result<Vec<PathBuf>, i32> {
    resolve_input_files(files).map_err(|e| { eprintln!("{prefix}: {e}"); 2 })
}

fn load_entry(args: &[String], allow_out: bool, cmd: &str, want_tm: bool) -> Result<(BuildFlags, Vec<PathBuf>, MirProgram, FnId, Timings), i32> {
    let mut f = parse_build_flags(args, allow_out, cmd).map_err(|e| { eprintln!("{e}"); 2 })?;
    let files = resolve_or_exit(&f.files, &format!("qqc {cmd}"))?;
    let mut tm = Timings::default();
    let co = CompileOpts {
        executable: true, test_filter: None, release: f.release, unchecked: f.unchecked, opt: f.mir_opt,
        warn_leaks: f.warn_leaks, freestanding: f.freestanding, stack_limit: f.stack_limit,
        debug: f.debug && f.target != Target::Interp,
    };
    let (_, mir, packages) = compile_mir(&files, co, (want_tm && (f.timings || f.json)).then_some(&mut tm))?;
    let entry = mir.main_fn.ok_or_else(|| { eprintln!("qqc {cmd}: no `main()` function found"); 1 })?;
    if f.target == Target::Native || (cmd == "run" && f.target == Target::C11) {
        link_args::append_manifest(&files[0], &packages, false, &f.opt, f.debug, &mut f.link_args, &mut f._link_stages).map_err(|e| { eprintln!("qqc {cmd}: {e}"); 1 })?;
    }
    Ok((f, files, mir, entry, tm))
}

fn write_file(path: &Path, data: &[u8], cmd: &str) -> i32 {
    crate::backend::write_output(data, path).map_or_else(|e| { eprintln!("qqc {cmd}: write {}: {e}", path.display()); 1 }, |()| 0)
}

fn cmd_ir(args: &[String], stdout: &mut Output) -> i32 {
    let (mut opt, mut release, mut unchecked) = (true, false, false);
    let mut files = Vec::new();
    for a in args {
        match a.as_str() {
            "--no-opt" => opt = false,
            "--release" => release = true,
            "--unchecked" => unchecked = true,
            s if s.starts_with('-') => {
                eprintln!("qqc ir: unknown flag '{s}'");
                return 2;
            }
            _ => files.push(PathBuf::from(a)),
        }
    }
    let files = match resolve_or_exit(&files, "qqc ir") { Ok(f) => f, Err(c) => return c };
    match compile_mir(&files, CompileOpts { release, unchecked, opt, ..Default::default() }, None) {
        Ok((_, mir, _)) => {
            stdout.print(format_args!("{}", mir.dump()));
            0
        }
        Err(c) => c,
    }
}

fn cmd_build(args: &[String], stdout: &mut Output) -> i32 {
    let (f, _, mir, entry, mut tm) = match load_entry(args, true, "build", true) { Ok(x) => x, Err(c) => return c };
    if !f.link_args.is_empty() && f.target != Target::Native {
        eprintln!("qqc build: -L and -l require -t native");
        return 2;
    }
    let out = f.out.unwrap_or_else(|| PathBuf::from(match f.target {
        Target::Native | Target::Interp => "a.out",
        Target::C11 => "a.c",
    }));
    let te = Instant::now();
    let rc = match f.target {
        Target::C11 => { let s = c11::emit_c(&mir, Some(entry), false); tm.emit = te.elapsed(); write_file(&out, s.as_bytes(), "build") }
        Target::Native => {
            let s = c11::emit_c(&mir, Some(entry), false);
            tm.emit = te.elapsed();
            let tl = Instant::now();
            let r = c11::compile_c_to_bin_with_args(&s, &out, &f.opt, &f.link_args).map_or_else(|e| { eprintln!("qqc build: {e}"); 1 }, |()| 0);
            tm.link = tl.elapsed();
            r
        }
        Target::Interp => { eprintln!("qqc build: cannot build for target interp"); 2 }
    };
    let tname = format!("{:?}", f.target).to_lowercase();
    if f.timings { if f.json { tm.print_json(&tname); } else { tm.print(&tname); } }
    if f.json && rc == 0 {
        let bytes = fs::metadata(&out).map_or(0, |m| m.len());
        stdout.print(format_args!("{{\"ok\":true,\"target\":\"{}\",\"out\":\"{}\",\"bytes\":{},\"traps_elided\":{}}}\n", json_esc(&tname), json_esc(&out.display().to_string()), bytes, tm.traps_elided));
    }
    rc
}

fn cmd_run(args: &[String]) -> i32 {
    let (f, files, mir, entry, _) = match load_entry(args, false, "run", false) { Ok(x) => x, Err(c) => return c };
    if !f.link_args.is_empty() && !matches!(f.target, Target::Native | Target::C11) {
        eprintln!("qqc run: -L and -l require native execution");
        return 2;
    }
    let mut full_args = vec![files[0].display().to_string()];
    full_args.extend(f.prog_args.iter().cloned());

    match f.target {
        Target::Interp => {
            let res = interp::run_cli(&mir, entry, &full_args);
            finish_run(&mir, &res, "interp")
        }
        Target::Native | Target::C11 => {
            let c_src = c11::emit_c(&mir, Some(entry), false);
            let tmp = match c11::compile_temp(&c_src, &f.opt, &env::temp_dir(), &f.link_args) {
                Ok(bin) => bin,
                Err(e) => { eprintln!("qqc run: {e}"); return 1; }
            };
            let st = Command::new(&tmp.path).args(&f.prog_args).status();
            st.map_or(1, |s| s.code().unwrap_or(1))
        }
    }
}

#[cfg(test)]
mod selfhost_exe_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let p = env::temp_dir().join(format!("qq_selfhost_exe_{tag}_{}_{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn accepts_repo_and_installed_layouts() {
        let root = temp_root("valid");
        fs::create_dir_all(root.join("target/release")).unwrap();
        fs::create_dir_all(root.join("target/debug/deps")).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("std")).unwrap();
        fs::write(root.join("std/math.qq"), "").unwrap();
        let qq = root.join("bin/qq").with_extension(env::consts::EXE_EXTENSION);
        let seed_rel = root.join("target/release/qqc").with_extension(env::consts::EXE_EXTENSION);
        let seed_dep = root.join("target/debug/deps/qqc-test").with_extension(env::consts::EXE_EXTENSION);
        fs::write(&qq, "").unwrap();
        fs::write(&seed_rel, "").unwrap();
        fs::write(&seed_dep, "").unwrap();
        let qq_canon = fs::canonicalize(&qq).unwrap();
        assert_eq!(selfhost_exe_from(&seed_rel), Some(qq_canon.clone()));
        assert_eq!(selfhost_exe_from(&seed_dep), Some(qq_canon));

        let inst = temp_root("installed");
        fs::create_dir_all(inst.join("bin")).unwrap();
        fs::create_dir_all(inst.join("share/qq/std")).unwrap();
        fs::write(inst.join("share/qq/std/math.qq"), "").unwrap();
        let inst_qq = inst.join("bin/qq").with_extension(env::consts::EXE_EXTENSION);
        let inst_seed = inst.join("bin/qqc").with_extension(env::consts::EXE_EXTENSION);
        fs::write(&inst_qq, "").unwrap();
        fs::write(&inst_seed, "").unwrap();
        assert_eq!(selfhost_exe_from(&inst_seed), Some(fs::canonicalize(&inst_qq).unwrap()));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&inst);
    }

    #[test]
    fn rejects_untrusted_ancestors_and_symlinks() {
        let root = temp_root("no_std");
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        let seed = root.join("a/b/qqc").with_extension(env::consts::EXE_EXTENSION);
        let qq = root.join("bin/qq").with_extension(env::consts::EXE_EXTENSION);
        fs::write(&seed, "").unwrap();
        fs::write(&qq, "").unwrap();
        assert_eq!(selfhost_exe_from(&seed), None);

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            fs::create_dir_all(root.join("std")).unwrap();
            fs::write(root.join("std/math.qq"), "").unwrap();
            assert!(selfhost_exe_from(&seed).is_some());

            // Symlinked bin/qq must be rejected.
            let evil = temp_root("evil_target");
            let evil_bin = evil.join("qq");
            fs::write(&evil_bin, "").unwrap();
            fs::remove_file(&qq).unwrap();
            symlink(&evil_bin, &qq).unwrap();
            assert_eq!(selfhost_exe_from(&seed), None);

            // Symlinked bin/ directory must be rejected.
            fs::remove_file(&qq).unwrap();
            fs::remove_dir(root.join("bin")).unwrap();
            symlink(&evil, root.join("bin")).unwrap();
            assert_eq!(selfhost_exe_from(&seed), None);

            // World-writable bin/ or qq must be rejected.
            fs::remove_file(root.join("bin")).unwrap();
            fs::create_dir(root.join("bin")).unwrap();
            fs::write(&qq, "").unwrap();
            fs::set_permissions(&qq, fs::Permissions::from_mode(0o777)).unwrap();
            assert_eq!(selfhost_exe_from(&seed), None);
            fs::set_permissions(&qq, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(root.join("bin"), fs::Permissions::from_mode(0o777)).unwrap();
            assert_eq!(selfhost_exe_from(&seed), None);
            fs::set_permissions(root.join("bin"), fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&qq, fs::Permissions::from_mode(0o4755)).unwrap();
            assert_eq!(selfhost_exe_from(&seed), None);
            let _ = fs::remove_dir_all(&evil);
        }
        let _ = fs::remove_dir_all(&root);
    }
}
