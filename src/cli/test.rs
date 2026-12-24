use crate::backend::{self, c11};
use crate::cli::loader::{CompileOpts, compile_mir, err_tag_name};
use crate::cli::resolve_or_exit;
use crate::interp;
use crate::mir::{self, Inst, MirProgram};
use crate::span::json_esc;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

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
            "--affected" | "--strict-borrows" | "--interleave" => return true,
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
    for t in ["aarch64", "aarch64-linux", "x86_64-linux"] {
        assert!(should_delegate(&["-t".into(), t.into()]));
        assert!(should_delegate(&[format!("--target={t}")]));
    }
}

pub(super) fn cmd_test(args: &[String], stdout: &mut super::Output) -> i32 {
    let (mut diff, mut release, mut unchecked, mut warn_leaks, mut json, mut fail_only, mut files) = (false, false, false, false, false, false, Vec::new());
    let mut target = None;
    let mut filter = "";
    let mut ai = 0;
    while ai < args.len() {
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
    let files = match resolve_or_exit(&files, "qq test") { Ok(f) => f, Err(c) => return c };

    let interp_only = !diff && target == Some(backend::Target::Interp);
    let force_native = !diff && target.is_some() && !interp_only;
    let (mut total, mut failed, mut skipped) = (0usize, 0usize, 0usize);

    let mut roots = HashSet::new();
    for file in &files {
        if files.len() > 1 && fs::symlink_metadata(file).is_ok_and(|m| m.is_file())
            && let Ok(path) = file.canonicalize() && !roots.insert(path) { continue; }
        // Lower every root for diagnostics. Only optimize calls reachable from selected tests.
        let opts = CompileOpts { release, unchecked, warn_leaks, opt: false, ..Default::default() };
        let (checked, mut mir) = match compile_mir(std::slice::from_ref(file), opts, None) {
            Ok(x) => x,
            Err(_) => {
                total += 1;
                failed += 1;
                emit_res(stdout, json, &file.display().to_string(), "<compile>", Some(false), "compile error");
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
            let c_src = c11::emit_test_driver_c(&mir, &entries);
            match c11::compile_temp(&c_src, "2", &std::env::temp_dir()) {
                Ok(bin) => c_bin = Some(bin),
                Err(e) => eprintln!("qq test: {} c11 build failed: {e}", file.display()),
            }
        }

        for (ti, (tname, fid)) in mir.tests.iter().enumerate() {
            total += 1;
            let native_only = native[fid.0 as usize];
            if native_only && interp_only {
                skipped += 1;
                if !fail_only { emit_res(stdout, json, &file.display().to_string(), tname, None, "requires native"); }
                continue;
            }
            let idx_s = ti.to_string();
            let (mut ok, mut notes) = (true, Vec::new());

            if native_only {
                let res = c_bin.as_ref().map_or_else(|| Err(("native", "no native driver".into())), |b| backend::run_bin_reported(&b.path, &[&idx_s]).map_err(|e| ("c11", e)));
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
                    match c_bin.as_ref().map(|b| backend::run_bin_reported(&b.path, &[&idx_s])) {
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
                emit_res(stdout, json, &file.display().to_string(), tname, Some(ok), &notes.join("; "));
            }
        }
    }

    let passed = total - failed - skipped;
    if json {
        let extra = if skipped == 0 { String::new() } else { format!(",\"skipped\":{skipped}") };
        stdout.print(format_args!("{{\"summary\":true,\"total\":{total},\"passed\":{passed},\"failed\":{failed}{extra}}}\n"));
    } else {
        let extra = if skipped == 0 { String::new() } else { format!(", {skipped} skipped") };
        stdout.print(format_args!("\n{total} tests, {passed} passed, {failed} failed{extra}\n"));
    }
    i32::from(failed > 0)
}

fn emit_res(stdout: &mut super::Output, json: bool, file: &str, name: &str, outcome: Option<bool>, detail: &str) {
    if json {
        let extra = if outcome.is_none() { ",\"skipped\":true" } else { "" };
        stdout.print(format_args!(
            "{{\"file\":\"{}\",\"test\":\"{}\",\"ok\":{},\"detail\":\"{}\"{extra}}}\n",
            json_esc(file), json_esc(name), outcome.unwrap_or(true), json_esc(detail)
        ));
    } else {
        let tag = match outcome { Some(true) => "PASS", Some(false) => "FAIL", None => "SKIP" };
        stdout.print(format_args!("  {tag}  {file} :: \"{name}\"  [{detail}]\n"));
    }
}
