use super::cache;
use crate::backend::{self, c11};
use crate::cli::loader::{CompileOpts, compile_mir, err_tag_name};
use crate::interp;
use crate::mir::{self, Inst, MirProgram};
use crate::span::json_esc;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_TEST_ROOTS: usize = 4096;
const MAX_TEST_DEPTH: usize = 64;

fn collect_tests(
    dir: &Path, roots: &mut Vec<PathBuf>, entry_path: Option<&Path>, depth: usize, left: &mut usize,
) -> Result<(), String> {
    if depth > MAX_TEST_DEPTH { return Err(format!("source directory nesting exceeds {MAX_TEST_DEPTH} levels: {}", dir.display())); }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if depth == 0 && entry_path.is_some() && e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("cannot read {}: {e}", dir.display())),
    };
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read an entry in {}: {e}", dir.display()))?;
        let kind = entry.file_type().map_err(|e| format!("cannot inspect {}: {e}", entry.path().display()))?;
        if kind.is_dir() {
            collect_tests(&entry.path(), roots, entry_path, depth + 1, left)?;
        } else if kind.is_file() && entry.file_name().as_encoded_bytes().ends_with(b".qq") {
            let path = entry.path();
            if entry_path == Some(path.as_path()) { continue; }
            *left = left.checked_sub(1).ok_or_else(|| format!("more than {MAX_TEST_ROOTS} test roots"))?;
            roots.push(path);
        }
    }
    Ok(())
}

fn project_tests() -> Result<Vec<PathBuf>, String> {
    let manifest = super::loader::entry_manifest()?;
    let mut roots = vec![manifest.entry.clone()];
    collect_tests(&manifest.src_dir, &mut roots, Some(&manifest.entry), 0, &mut (MAX_TEST_ROOTS - 1))?;
    roots.sort();
    Ok(roots)
}

fn test_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

fn test_path_key(path: &Path) -> impl Iterator<Item = u8> + '_ {
    path.as_os_str().as_encoded_bytes().iter().map(|&b| if cfg!(windows) && b == b'\\' { b'/' } else { b })
}

fn expand_test_paths(files: Vec<PathBuf>) -> Result<Vec<PathBuf>, String> {
    let Some(first) = files.iter().position(|path| test_directory(path)) else { return Ok(files) };
    let mut roots = Vec::with_capacity(files.len());
    let mut left = MAX_TEST_ROOTS;
    for (i, path) in files.into_iter().enumerate() {
        if i == first || (i > first && test_directory(&path)) {
            let normalized: PathBuf = path.components().collect();
            for parent in normalized.ancestors() {
                if !fs::symlink_metadata(parent).is_ok_and(|meta| meta.is_symlink()) { continue; }
                #[cfg(target_os = "macos")]
                if matches!(parent.to_str(), Some("/tmp" | "/var" | "/etc"))
                    && let Some(name) = parent.file_name()
                    && fs::read_link(parent).is_ok_and(|target| {
                        target == Path::new("private").join(name) || target == Path::new("/private").join(name)
                    })
                {
                    continue;
                }
                return Err(format!("cannot enumerate symlinked test directory: {}", path.display()));
            }
            let start = roots.len();
            collect_tests(&path, &mut roots, None, 0, &mut left)?;
            roots[start..].sort_by(|a, b| test_path_key(a).cmp(test_path_key(b)));
        } else {
            roots.push(path);
        }
    }
    Ok(roots)
}

// Propagate runtime requirements once, including recursive calls and function values.
fn native_mask(mir: &MirProgram, live: &[bool], force: bool) -> Vec<bool> {
    let mut native = vec![force; mir.fns.len()];
    if force { return native; }
    let mut callers = vec![Vec::new(); mir.fns.len()];
    let mut pending = Vec::new();
    for (i, f) in mir.fns.iter().enumerate() {
        if !live[i] { continue; }
        for inst in f.blocks.iter().flat_map(|b| &b.insts) {
            if let Some(c) = inst.referenced_fn().and_then(|j| callers.get_mut(j)) {
                c.push(i);
            } else if matches!(inst, Inst::ExternCall { .. })
                || matches!(inst, Inst::Runtime { func, .. } if func.uses_threads_or_net())
            {
                native[i] = true;
                pending.push(i);
                break;
            }
        }
    }
    while let Some(j) = pending.pop() {
        for &i in &callers[j] {
            if !native[i] { native[i] = true; pending.push(i); }
        }
    }
    if mir.init_fn.is_some_and(|id| native[id.0 as usize]) { native.fill(true); }
    native
}

fn test_failure(mir: &MirProgram, r: &interp::RunResult) -> Option<String> {
    if r.trapped.is_some() || r.err_tag != 0 {
        return Some(format!("trap={:?} err={}", r.trapped, err_tag_name(mir, r.err_tag)));
    }
    // Tests return void. An explicit exit sets the same low-byte status as qq run.
    let status = r.value & 255;
    (status != 0).then(|| format!("exit={status}"))
}

// A test filter may itself look like a flag.
pub(super) fn should_delegate(args: &[String]) -> bool {
    let mut flags = args.iter().map(String::as_str);
    while let Some(arg) = flags.next() {
        match arg {
            "--workspace" | "--affected" | "--trace" | "--strict-borrows" | "--interleave" | "--doc" => return true,
            s if s.starts_with("--interleave=") => return true,
            "--" => break,
            "-k" | "--filter" => {
                flags.next();
            }
            "-t" | "--target" => {
                let Some(target) = flags.next() else { break };
                if super::is_wasm_test_target(target)
                    || matches!(target, "aarch64" | "arm64" | "macho" | "fast" | "aarch64-linux" | "arm64-linux" | "x86_64-linux" | "x64-linux")
                {
                    return true;
                }
            }
            s if s.starts_with("-t=") || s.starts_with("--target=") => {
                if let Some((_, target)) = s.split_once('=')
                    && (super::is_wasm_test_target(target)
                        || matches!(target, "aarch64" | "arm64" | "macho" | "fast" | "aarch64-linux" | "arm64-linux" | "x86_64-linux" | "x64-linux"))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

#[test]
fn delegate_documentation_tests() {
    assert!(should_delegate(&["--doc".into()]));
    assert!(should_delegate(&["src/main.qq".into(), "--doc".into()]));
    for flag in ["-k", "--filter", "-t", "--target", "--"] {
        assert!(!should_delegate(&[flag.into(), "--doc".into()]), "{flag}");
    }
}

#[test]
fn delegate_wasm_tests() {
    for t in ["wasm32", "wasm", "web", "wasm-web"] {
        assert!(should_delegate(&["-t".into(), t.into()]));
        assert!(should_delegate(&["--target".into(), t.into()]));
        assert!(!should_delegate(&["-k".into(), "-t".into(), t.into()]));
        assert!(!should_delegate(&["--".into(), "-t".into(), t.into()]));
    }
    assert!(should_delegate(&["--affected".into(), "func".into()]));
    assert!(!should_delegate(&["--filter".into(), "--affected".into()]));
    assert!(!should_delegate(&["-t".into(), "native".into()]));
    assert!(!should_delegate(&["-t".into(), "--affected".into()]));
    assert!(should_delegate(&[
        "-t".into(),
        "native".into(),
        "--affected".into()
    ]));
    assert!(should_delegate(&["-t".into(), "interp".into(), "--strict-borrows".into()]));
    assert!(!should_delegate(&["-k".into(), "--strict-borrows".into()]));
    assert!(should_delegate(&["-t".into(), "interp".into(), "--interleave".into()]));
    assert!(should_delegate(&["-t".into(), "interp".into(), "--interleave=4".into()]));
    assert!(!should_delegate(&["-k".into(), "--interleave=4".into()]));
    assert!(should_delegate(&["--trace".into()]));
    assert!(!should_delegate(&["--filter".into(), "--trace".into()]));
    assert!(!should_delegate(&["--".into(), "--trace".into()]));
    for t in ["aarch64", "aarch64-linux", "x86_64-linux"] {
        assert!(should_delegate(&["-t".into(), t.into()]));
        assert!(should_delegate(&[format!("--target={t}")]));
    }
}

pub(super) fn cmd_test(args: &[String], stdout: &mut super::Output) -> i32 {
    let (mut diff, mut release, mut unchecked, mut warn_leaks, mut json, mut fail_only, mut files) = (false, false, false, false, false, false, Vec::new());
    let (mut jsonl, mut freestanding) = (false, false);
    let mut target = None;
    let mut filter = "";
    let mut no_cache = false;
    let mut link_args = Vec::new();
    let mut ai = 0;
    while ai < args.len() {
        match super::link_args::parse(args, &mut ai, "test", &mut link_args) {
            Ok(true) => { ai += 1; continue; }
            Ok(false) => {}
            Err(e) => { eprintln!("{e}"); return 2; }
        }
        match args[ai].as_str() {
            "-t" | "--target" => match super::parse_target(args, &mut ai, "test") {
                Ok(t) => target = Some(t),
                Err(e) => { eprintln!("{e}"); return 2; }
            },
            "--diff" => diff = true,
            "--release" => release = true,
            "--unchecked" => unchecked = true,
            "--warn-leaks" => warn_leaks = true,
            "--json" => json = true,
            "--jsonl" => jsonl = true,
            "--freestanding" => freestanding = true,
            "--no-cache" => no_cache = true,
            "--fail-only" => fail_only = true,
            "-k" | "--filter" => {
                let Some(value) = args.get(ai + 1) else {
                    eprintln!("qq test: missing value for {}", args[ai]);
                    return 2;
                };
                filter = value.as_str();
                ai += 1;
            }
            s if s.starts_with('-') => {
                eprintln!("qq test: unknown flag '{s}'");
                return 2;
            }
            _ => files.push(PathBuf::from(&args[ai])),
        }
        ai += 1;
    }
    if json && jsonl {
        eprintln!("qq test: choose either --json or --jsonl");
        return 2;
    }
    if !link_args.is_empty()
        && !diff
        && target.is_some_and(|t| !matches!(t, backend::Target::Native | backend::Target::C11))
    {
        eprintln!("qq test: -L and -l require native execution");
        return 2;
    }
    let mut report = if json { Report::Json { started: false } } else if jsonl { Report::Lines } else { Report::Text };
    let roots = if files.is_empty() { project_tests() } else { expand_test_paths(files) };
    let files = match roots {
        Ok(roots) => roots,
        Err(e) => { eprintln!("qq test: {e}"); return 2; }
    };

    let interp_only = !diff && target == Some(backend::Target::Interp);
    let force_native = !diff && target.is_some() && !interp_only;
    let (mut total, mut failed, mut skipped) = (0usize, 0usize, 0usize);

    let mut roots = HashSet::new();
    let reuse = !cache::disabled(no_cache);
    for file in &files {
        if files.len() > 1 && fs::symlink_metadata(file).is_ok_and(|m| m.is_file())
            && let Ok(path) = file.canonicalize() && !roots.insert(path) { continue; }
        // Lower every root for diagnostics. Only optimize calls reachable from selected tests.
        let opts = CompileOpts { test_filter: Some(filter), release, unchecked, warn_leaks, freestanding, opt: false, ..Default::default() };
        let (checked, mut mir, packages) = match compile_mir(std::slice::from_ref(file), opts, None) {
            Ok(x) => x,
            Err(_) => {
                total += 1;
                failed += 1;
                report.case(stdout, file, "<compile>", Some(false), "compile error");
                continue;
            }
        };
        // Each compilation has one root, module 0. Its selected tests form the C dispatch table.
        mir.tests.retain(|(name, fid)| checked.fns[fid.0 as usize].module == 0
            && (filter.is_empty() || name.contains(filter)));
        drop(checked);
        if mir.tests.is_empty() {
            continue;
        }
        let entries: Vec<_> = mir.tests.iter().map(|(_, fid)| *fid).collect();
        // Include startup and function values, just as the test driver does.
        let live = mir::reachable_fns(&mir, &entries);
        mir::optimize_live(&mut mir, Some(&live));
        if !unchecked { crate::verify::eliminate_live(&mut mir, Some(&live)); }
        let native = native_mask(&mir, &live, force_native);
        let mut c_bin = None;

        if diff || (!interp_only && entries.iter().any(|id| native[id.0 as usize])) {
            let mut args = link_args.clone();
            let _stage = match super::link_args::manifest(file, &packages, true, "2", false) {
                Ok(links) => super::link_args::append_collected(links, &mut args),
                Err(e) => {
                    total += 1;
                    failed += 1;
                    eprintln!("qq test: {}: {e}", file.display());
                    report.case(stdout, file, "<link>", Some(false), &e);
                    continue;
                }
            };
            let c_src = c11::emit_test_driver_c(&mir, &entries);
            let key = if reuse && args.is_empty() { cache::driver(&c_src, "2") } else { None };
            c_bin = key.as_ref().and_then(cache::Entry::restore);
            if c_bin.is_none() {
                match c11::compile_temp(&c_src, "2", &std::env::temp_dir(), &args) {
                    Ok(bin) => {
                        if let Some(k) = key { k.save(&bin.path); }
                        c_bin = Some(bin);
                    }
                    Err(e) => eprintln!("qq test: {} c11 build failed: {e}", file.display()),
                }
            }
        }
        let bin_path = c_bin.as_ref().map(|b| &b.path);

        for (ti, (tname, fid)) in mir.tests.iter().enumerate() {
            total += 1;
            let native_only = native[fid.0 as usize];
            if native_only && interp_only {
                skipped += 1;
                if !fail_only { report.case(stdout, file, tname, None, "requires native"); }
                continue;
            }
            let idx_s = ti.to_string();
            let (mut ok, mut notes) = (true, Vec::new());

            if native_only {
                let res = bin_path.map_or_else(|| Err(("native", "no native driver".into())), |p| backend::run_bin_reported(p, &[&idx_s]).map_err(|e| ("c11", e)));
                match res {
                    Ok(r) => {
                        if let Some(reason) = test_failure(&mir, &r) { ok = false; notes.push(format!("c11 failed: {reason}")); }
                        else { notes.push(if diff { "1/1 match" } else { "ok (c11)" }.into()); }
                    }
                    Err((tag, e)) => { ok = false; notes.push(format!("{tag} err: {e}")); }
                }
            } else {
                let r = interp::run_opts(&mir, *fid, &[], true);
                if let Some(reason) = test_failure(&mir, &r) {
                    ok = false;
                    notes.push(format!("interp failed: {reason}"));
                }
                if diff {
                    match bin_path.map(|p| backend::run_bin_reported(p, &[&idx_s])) {
                        None => { ok = false; notes.push("c11 unavailable".into()); }
                        Some(Err(e)) => { ok = false; notes.push(format!("c11 err: {e}")); }
                        Some(Ok(rc)) if !r.matches(&rc) => { ok = false; notes.push(format!("DIFF c11={rc:?} vs interp={r:?}")); }
                        Some(Ok(_)) if ok => notes.push("2/2 match".into()),
                        Some(Ok(_)) => {}
                    }
                } else if ok {
                    notes.push(format!("ok ({} steps)", r.steps));
                }
            }

            if !ok { failed += 1; }
            if !ok || !fail_only {
                report.case(stdout, file, tname, Some(ok), &notes.join("; "));
            }
        }
    }

    report.finish(stdout, total, failed, skipped);
    i32::from(failed > 0)
}

// Stream cases without buffering the entire suite. Only the first visible case opens the array.
enum Report { Text, Lines, Json { started: bool } }

impl Report {
    fn case(&mut self, stdout: &mut super::Output, file: &Path, name: &str, outcome: Option<bool>, detail: &str) {
        let (prefix, key, ok, end) = match self {
            Self::Text => {
                let tag = match outcome { Some(true) => "PASS", Some(false) => "FAIL", None => "SKIP" };
                stdout.print(format_args!("  {tag}  {} :: \"{name}\"  [{detail}]\n", file.display()));
                return;
            }
            Self::Lines => ("", "test", outcome.unwrap_or(true), "\n"),
            Self::Json { started } => {
                let prefix = if *started { "," } else { "{\"cases\":[" };
                *started = true;
                (prefix, "name", outcome.unwrap_or(false), "")
            }
        };
        let extra = if outcome.is_none() { ",\"skipped\":true" } else { "" };
        stdout.print(format_args!(
            "{prefix}{{\"file\":\"{}\",\"{key}\":\"{}\",\"ok\":{ok},\"detail\":\"{}\"{extra}}}{end}",
            json_esc(&file.to_string_lossy()), json_esc(name), json_esc(detail)
        ));
    }

    fn finish(self, stdout: &mut super::Output, total: usize, failed: usize, skipped: usize) {
        let passed = total - failed - skipped;
        let prefix = match self {
            Self::Text => {
                let extra = if skipped == 0 { String::new() } else { format!(", {skipped} skipped") };
                stdout.print(format_args!("\n{total} tests, {passed} passed, {failed} failed{extra}\n"));
                return;
            }
            Self::Lines => "{\"summary\":true,",
            Self::Json { started: true } => "],",
            Self::Json { started: false } => "{",
        };
        let extra = if skipped == 0 { String::new() } else { format!(",\"skipped\":{skipped}") };
        stdout.print(format_args!("{prefix}\"total\":{total},\"passed\":{passed},\"failed\":{failed}{extra}}}\n"));
    }
}
