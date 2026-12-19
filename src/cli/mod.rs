mod loader;
mod peer_refs;
mod project;
mod test;

use crate::backend::{Target, c11};
use crate::check::CheckOpts;
use crate::interp;
use crate::mir::MirProgram;
use crate::span::{DiagBag, SourceMap, json_esc};
use crate::types::FnId;
pub use loader::{load_and_check, load_and_check_opts_std};
use loader::{CompileOpts, Timings, compile_mir, finish_run, load_and_check_timed, resolve_input_files};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{self, Command};
use std::time::Instant;

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn main() -> i32 {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return 0;
    }
    match args[0].as_str() {
        "-V" | "--version" | "version" => { println!("qq {VERSION}"); 0 }
        "init" => project::cmd_init(&args[1..]),
        "check" => cmd_check(&args[1..]),
        "sigs" => cmd_sigs(&args[1..]),
        "ir" => cmd_ir(&args[1..]),
        "build" | "run" if has_delegated_target(&args[1..]) => delegate_selfhost(&args),
        "build" => cmd_build(&args[1..]),
        "run" => cmd_run(&args[1..]),
        "test" => test::cmd_test(&args[1..]),
        "c" | "d" | "m" | "s" | "t" | "v" | "x" | "serve"
        | "get" | "add" | "rm" | "sync" | "tidy" | "list" | "pkg-verify" | "cache" | "info"
        | "fmt" | "doc" | "lsp" | "sym" | "map" | "context" | "verify" | "std" | "refs" | "audit" => delegate_selfhost(&args),
        other => {
            eprintln!("qqc: unknown subcommand '{other}'");
            print_usage();
            2
        }
    }
}

fn is_delegated_target(t: &str) -> bool {
    t.starts_with("x86_64-") || t.starts_with("x64-") || t.starts_with("linux-")
        || matches!(
            t,
            "elf64" | "x86_64" | "pe" | "win64" | "windows-x64" | "aarch64-linux" | "arm64-linux"
                | "wasm" | "wasm32" | "aarch64" | "arm64" | "macho" | "fast" | "aarch64-macos"
                | "aarch64-raw" | "raw"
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
            "-o" => { i += 2; continue; }
            _ => {}
        }
        i += 1;
    }
    false
}

fn delegate_selfhost(args: &[String]) -> i32 {
    let mut cands = Vec::with_capacity(4);
    let self_canon = env::current_exe().ok().and_then(|e| fs::canonicalize(e).ok());
    if let Some(d) = self_canon.as_deref().and_then(std::path::Path::parent) {
        for rel in ["../../bin/qq", "../../../bin/qq", "../bin/qq", "bin/qq"] { cands.push(d.join(rel)); }
    }
    for cand in cands {
        if !cand.is_file() { continue; }
        if let (Some(sc), Ok(cc)) = (&self_canon, fs::canonicalize(&cand)) && *sc == cc { continue; }
        return Command::new(&cand).args(args).status().map_or_else(
            |e| { eprintln!("qq (stage0 seed): failed to exec {}: {e}", cand.display()); 1 },
            |st| st.code().unwrap_or(1),
        );
    }
    let cmd = args.first().map_or("", String::as_str);
    eprintln!("qq (stage0 seed): '{cmd}' is implemented in pure qq; run ./selfhost/bootstrap.sh --install to build bin/qq");
    2
}

fn print_usage() {
    eprintln!(
        "qq / qqc — qq compiler & package manager (v{VERSION})\n\n\
         Usage:\n  \
           qq init [dir]\n  \
           qq c|d|m|s|t|v|x|serve [...] (via bin/qq)\n  \
           qq check [--json|--compact] [--fix] [--warn-leaks] [--freestanding] [--stack-limit <bytes>] [--timings] [files...]\n  \
           qq sigs [--pub] [--json] [--no-deps] [--layout] [--lines] [files...]\n  \
           qq sym <Name> [--dense] [--json] [files...]\n  \
           qq refs <Name> [--json] [files...]\n  \
           qq context <Name> [--json] [files...]\n  \
           qq std [module]\n  \
           qq audit [--json] [files...]\n  \
           qq map [--json] [--summary] [--module m] [--no-verify] [--lines] [files...]\n  \
           qq verify [--json|--brief] [--no-tests] [--smt-dir dir] [files...]\n  \
           qq doc [-o out.md] [files...]\n  \
           qq fmt [--pretty|--dense|--write|--check] <files...>\n  \
           qq ir [--no-opt] [--release] [--unchecked] [files...]\n  \
           qq build [-t native|aarch64|aarch64-linux|aarch64-raw|x86_64-linux|x86_64-windows|x86_64-raw|wasm32|c11] [-O0..-O3] [--release] [--unchecked] [--warn-leaks] [--freestanding] [--stack-limit <bytes>] [--no-opt] [--timings] [--json] [-o out] [files...]\n  \
           qq run [-t native|aarch64|wasm32|interp] [-O0..-O3] [--release] [--unchecked] [--warn-leaks] [--freestanding] [--stack-limit <bytes>] [--json] [files...] [-- args...]\n  \
           qq test [--diff] [--release] [--unchecked] [--warn-leaks] [--json] [--fail-only] [-k substr] [files...]\n  \
           qq get|add|rm|sync|tidy|list|pkg-verify|cache|info [...]\n  \
           qq help <cmd> | qq lsp | qq version"
    );
}

struct BuildFlags {
    target: Target,
    opt: String,
    opt_explicit: bool,
    mir_opt: bool,
    release: bool,
    unchecked: bool,
    warn_leaks: bool,
    freestanding: bool,
    stack_limit: Option<u64>,
    timings: bool,
    json: bool,
    out: Option<PathBuf>,
    files: Vec<PathBuf>,
    prog_args: Vec<String>,
}

fn parse_stack_limit(args: &[String], i: &mut usize, cmd: &str) -> Result<u64, String> {
    if *i + 1 >= args.len() { return Err(format!("qq {cmd}: missing value for --stack-limit")); }
    *i += 1;
    args[*i].parse::<u64>().map_err(|_| format!("qq {cmd}: invalid --stack-limit '{}' (expected unsigned bytes)", args[*i]))
}

fn parse_build_flags(args: &[String], allow_out: bool, cmd: &str) -> Result<BuildFlags, String> {
    let mut f = BuildFlags {
        target: Target::Native, opt: "2".into(), opt_explicit: false, mir_opt: true,
        release: false, unchecked: false, warn_leaks: false, freestanding: false, stack_limit: None,
        timings: false, json: false, out: None, files: Vec::new(), prog_args: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                f.prog_args = args[i + 1..].to_vec();
                break;
            }
            "--target" | "-t" => {
                if i + 1 >= args.len() {
                    return Err(format!("qqc {cmd}: missing value for {}", args[i]));
                }
                i += 1;
                f.target = Target::parse(&args[i])
                    .ok_or_else(|| format!("qqc {cmd}: unknown target '{}'", args[i]))?;
            }
            "-o" if allow_out => {
                if i + 1 >= args.len() {
                    return Err(format!("qqc {cmd}: missing value for -o"));
                }
                i += 1;
                f.out = Some(PathBuf::from(&args[i]));
            }
            "--release" => {
                f.release = true;
                if !f.opt_explicit {
                    f.opt = "3".into();
                }
            }
            "--unchecked" => f.unchecked = true,
            "--warn-leaks" => f.warn_leaks = true,
            "--freestanding" => f.freestanding = true,
            "--stack-limit" => f.stack_limit = Some(parse_stack_limit(args, &mut i, cmd)?),
            "--no-opt" => f.mir_opt = false,
            "--timings" => f.timings = true,
            "--json" => f.json = true,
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
    let f = parse_build_flags(args, allow_out, cmd).map_err(|e| { eprintln!("{e}"); 2 })?;
    let files = resolve_or_exit(&f.files, &format!("qqc {cmd}"))?;
    let mut tm = Timings::default();
    let co = CompileOpts { release: f.release, unchecked: f.unchecked, opt: f.mir_opt, warn_leaks: f.warn_leaks, freestanding: f.freestanding, stack_limit: f.stack_limit };
    let (_, mir) = compile_mir(&files, co, (want_tm && (f.timings || f.json)).then_some(&mut tm))?;
    let entry = mir.main_fn.ok_or_else(|| { eprintln!("qqc {cmd}: no `main()` function found"); 1 })?;
    Ok((f, files, mir, entry, tm))
}

fn write_file(path: &PathBuf, data: &[u8], cmd: &str) -> i32 {
    fs::write(path, data).map_or_else(|e| { eprintln!("qqc {cmd}: write {}: {e}", path.display()); 1 }, |()| 0)
}

fn cmd_check(args: &[String]) -> i32 {
    let (mut json, mut compact, mut fix, mut show_t, mut warn_leaks, mut freestanding) = (false, false, false, false, false, false);
    let (mut stack_limit, mut files, mut i) = (None, Vec::new(), 0);
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--compact" | "-c" => compact = true,
            "--fix" => fix = true,
            "--warn-leaks" => warn_leaks = true,
            "--freestanding" => freestanding = true,
            "--stack-limit" => match parse_stack_limit(args, &mut i, "check") {
                Ok(n) => stack_limit = Some(n),
                Err(e) => { eprintln!("{e}"); return 2; }
            },
            "--timings" => show_t = true,
            s if s.starts_with('-') => { eprintln!("qq check: unknown flag '{s}'"); return 2; }
            _ => files.push(PathBuf::from(&args[i])),
        }
        i += 1;
    }
    let manifest = files.is_empty();
    let files = match resolve_or_exit(&files, "qq check") { Ok(f) => f, Err(c) => return c };
    let (mut total_fixed, mut passes) = (0usize, 0);
    let mut tm = Timings::default();
    let res = loop {
        let r = load_and_check_timed(&files, CheckOpts { warn_leaks, freestanding, stack_limit }, show_t.then_some(&mut tm));
        if fix && passes < 8 {
            let diags_pair = match &r { Ok((sm, _, d)) => Some((sm, d)), Err((sm, d)) => Some((sm, d)) };
            if let Some((sm, d)) = diags_pair {
                let n = apply_fixes(sm, d, &files, manifest);
                if n > 0 { total_fixed += n; passes += 1; continue; }
            }
        }
        break r;
    };
    if show_t { if json { tm.print_json("check"); } else { tm.print("check"); } }
    let (ok, sm, diags) = match res { Ok((s, _, d)) => (true, s, d), Err((s, d)) => (false, s, d) };
    if !diags.items.is_empty() {
        if json { print!("{}", diags.render_json(&sm)); }
        else if compact { print!("{}", render_compact(&sm, &diags)); }
        else { eprint!("{}", diags.render_human(&sm)); }
    }
    if total_fixed > 0 {
        if json { println!("{{\"fixed\":{total_fixed}}}"); } else { eprintln!("qq check --fix: applied {total_fixed} fix(es)"); }
    }
    i32::from(!ok)
}

fn cmd_sigs(args: &[String]) -> i32 {
    let (mut json, mut no_deps, mut layout, mut lines) = (false, false, false, false);
    let mut files = Vec::new();
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            "--no-deps" => no_deps = true,
            "--layout" => layout = true,
            "--lines" => lines = true,
            s if s.starts_with('-') => { eprintln!("qq sigs: unknown flag '{s}'"); return 2; }
            _ => files.push(PathBuf::from(a)),
        }
    }
    let files = match resolve_or_exit(&files, "qq sigs") { Ok(f) => f, Err(c) => return c };
    match load_and_check(&files) {
        Ok((sm, checked, _)) => {
            let only_modules = if no_deps {
                let wants: std::collections::HashSet<_> = files.iter().map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone())).collect();
                Some(checked.program.modules.iter().enumerate().filter_map(|(i, m)| {
                    let mp = sm.get(m.file).path.as_ref().map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()));
                    mp.is_some_and(|p| wants.contains(&p)).then_some(i)
                }).collect())
            } else { None };
            let opts = crate::check::SigsOpts { only_modules, layout, lines };
            print!("{}", if json { checked.format_sigs_json_opts(&opts) } else { checked.format_sigs_opts(&opts, Some(&sm)) });
            0
        }
        Err((sm, diags)) => {
            if json { print!("{}", diags.render_json(&sm)); } else { eprint!("{}", diags.render_human(&sm)); }
            1
        }
    }
}

fn render_compact(sm: &SourceMap, diags: &DiagBag) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for d in &diags.items {
        let sf = sm.get(d.span.file);
        let (l, c) = sf.line_col(d.span.start);
        let _ = writeln!(out, "{}:{l}:{c} {} {}", sf.name, d.code, d.msg);
    }
    out
}

// A failed or stale rewrite must never truncate the user's source.
fn publish_fix(path: &std::path::Path, before: &str, after: &str) -> std::io::Result<bool> {
    use std::io::Write;
    if !fs::symlink_metadata(path)?.is_file() { return Ok(false); }
    let perms = fs::OpenOptions::new().write(true).open(path)?.metadata()?.permissions();
    let tmp = path.with_file_name(format!(".qq-fix-{}.tmp", process::id()));
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut file = opts.write(true).create_new(true).open(&tmp)?;
    let result = (|| {
        file.write_all(after.as_bytes())?;
        file.set_permissions(perms)?;
        drop(file);
        if !fs::symlink_metadata(path)?.is_file() || fs::read_to_string(path)? != before { return Ok(false); }
        fs::rename(&tmp, path)?;
        Ok(true)
    })();
    if !matches!(result, Ok(true)) { let _ = fs::remove_file(tmp); }
    result
}

fn apply_fixes(sm: &SourceMap, diags: &DiagBag, files: &[PathBuf], manifest: bool) -> usize {
    let mut per_file = BTreeMap::new();
    for d in &diags.items {
        if let Some(fx) = &d.fix && fx.old != fx.new {
            per_file.entry(d.span.file).or_insert_with(Vec::new).push((d, fx));
        }
    }
    let root = files.first().filter(|_| manifest).and_then(|p| p.parent()).and_then(|p| p.canonicalize().ok());
    let mut applied = 0;
    for (id, fixes) in per_file {
        let f = sm.get(id);
        let Some(path) = &f.path else { continue };
        if !files.contains(path) && !root.as_ref().is_some_and(|r| {
            path.starts_with(r) && !path.components().any(|c| c.as_os_str() == "std")
        }) { continue; }
        let mut seen = BTreeSet::new();
        let mut marks = Vec::new();
        for (d, fx) in fixes {
            if d.code == "E112" {
                if let Some(pair) = f.try_marks(d.span) && seen.insert((d.span.end as usize, d.code)) {
                    marks.extend(pair.into_iter().filter(|(_, text)| !text.is_empty()).map(|(p, s)| (p, d.code, s)));
                }
            } else if fx.old.is_empty() && f.src.is_char_boundary(fx.at) && seen.insert((fx.at, d.code)) {
                marks.push((fx.at, d.code, fx.new.as_str()));
            }
        }
        // At equal offsets add error tags (E104) before the uses clause (E105).
        marks.sort_unstable();
        let mut out = String::with_capacity(f.src.len());
        let mut pos = 0;
        for (at, _, text) in marks {
            out.push_str(&f.src[pos..at]);
            out.push_str(text);
            pos = at;
        }
        out.push_str(&f.src[pos..]);
        let n = seen.len();
        if n > 0 {
            match publish_fix(path, &f.src, &out) {
                Ok(true) => applied += n,
                Ok(false) => eprintln!("qqc: fix skipped, source changed: {}", path.display()),
                Err(e) => eprintln!("qqc: cannot fix {}: {e}", path.display()),
            }
        }
    }
    applied
}

fn cmd_ir(args: &[String]) -> i32 {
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
        Ok((_, mir)) => {
            print!("{}", mir.dump());
            0
        }
        Err(c) => c,
    }
}

fn cmd_build(args: &[String]) -> i32 {
    let (f, _, mir, entry, mut tm) = match load_entry(args, true, "build", true) { Ok(x) => x, Err(c) => return c };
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
            let r = c11::compile_c_to_bin(&s, &out, &f.opt).map_or_else(|e| { eprintln!("qqc build: {e}"); 1 }, |()| 0);
            tm.link = tl.elapsed();
            r
        }
        Target::Interp => { eprintln!("qqc build: cannot build for target interp"); 2 }
    };
    let tname = format!("{:?}", f.target).to_lowercase();
    if f.timings { if f.json { tm.print_json(&tname); } else { tm.print(&tname); } }
    if f.json && rc == 0 {
        let bytes = fs::metadata(&out).map_or(0, |m| m.len());
        println!("{{\"ok\":true,\"target\":\"{}\",\"out\":\"{}\",\"bytes\":{},\"traps_elided\":{}}}", json_esc(&tname), json_esc(&out.display().to_string()), bytes, tm.traps_elided);
    }
    rc
}

fn cmd_run(args: &[String]) -> i32 {
    let (f, files, mir, entry, _) = match load_entry(args, false, "run", false) { Ok(x) => x, Err(c) => return c };
    let ef = &mir.fns[entry.0 as usize];
    let mut full_args = vec![files[0].display().to_string()];
    full_args.extend(f.prog_args.iter().cloned());

    match f.target {
        Target::Interp => {
            let res = interp::run_opts(&mir, entry, &full_args, true);
            print!("{}", res.stdout);
            eprint!("{}", res.stderr);
            finish_run(&mir, &res, "interp", ef.returns_val)
        }
        Target::Native | Target::C11 => {
            let tmp = env::temp_dir().join(format!("qqc_run_c_{}", process::id()));
            let c_src = c11::emit_c(&mir, Some(entry), false);
            if let Err(e) = c11::compile_c_to_bin(&c_src, &tmp, &f.opt) {
                eprintln!("qqc run: {e}");
                return 1;
            }
            let st = Command::new(&tmp).args(&f.prog_args).status();
            let _ = fs::remove_file(&tmp);
            st.map_or(1, |s| s.code().unwrap_or(1))
        }
    }
}
