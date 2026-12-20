use crate::backend::{self, c11};
use crate::cli::loader::{CompileOpts, compile_mir, err_tag_name};
use crate::cli::resolve_or_exit;
use crate::interp;
use crate::mir::{Inst, MirProgram, reachable_fns};
use crate::span::json_esc;
use crate::types::FnId;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

fn needs_native_runtime(mir: &MirProgram, entries: &[FnId]) -> bool {
    let live = reachable_fns(mir, entries);
    mir.fns.iter().enumerate().any(|(i, f)| {
        live[i]
            && f.blocks
                .iter()
                .flat_map(|b| &b.insts)
                .any(|inst| {
                    matches!(inst, Inst::ExternCall { .. })
                        || matches!(inst, Inst::Runtime { func, .. } if func.uses_threads_or_net())
                })
    })
}

pub(super) fn cmd_test(args: &[String], stdout: &mut super::Output) -> i32 {
    let (mut diff, mut release, mut unchecked, mut warn_leaks, mut json, mut fail_only, mut files) = (false, false, false, false, false, false, Vec::new());
    let mut filter: Option<String> = None;
    let mut ai = 0;
    while ai < args.len() {
        match args[ai].as_str() {
            "--diff" => diff = true,
            "--release" => release = true,
            "--unchecked" => unchecked = true,
            "--warn-leaks" => warn_leaks = true,
            "--json" => json = true,
            "--fail-only" => fail_only = true,
            "-k" if ai + 1 < args.len() => {
                ai += 1;
                filter = Some(args[ai].clone());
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

    let (mut total, mut failed) = (0usize, 0usize);

    let mut roots = HashSet::new();
    for (fi, file) in files.iter().enumerate() {
        if files.len() > 1 && fs::symlink_metadata(file).is_ok_and(|m| m.is_file())
            && let Ok(path) = file.canonicalize() && !roots.insert(path) { continue; }
        let (checked, mut mir) = match compile_mir(std::slice::from_ref(file), CompileOpts { release, unchecked, opt: true, warn_leaks, ..Default::default() }, None) {
            Ok(x) => x,
            Err(_) => {
                total += 1;
                failed += 1;
                emit_res(stdout, json, &file.display().to_string(), "<compile>", false, "compile error");
                continue;
            }
        };
        // Each compilation has one root, module 0. Its selected tests form the C dispatch table.
        mir.tests.retain(|(name, fid)| checked.fns[fid.0 as usize].module == 0
            && filter.as_ref().is_none_or(|s| name.contains(s)));
        drop(checked);
        if mir.tests.is_empty() {
            continue;
        }
        let entries: Vec<_> = mir.tests.iter().map(|(_, fid)| *fid).collect();
        let native_only = needs_native_runtime(&mir, &entries);
        let mut c_bin: Option<PathBuf> = None;

        if diff || native_only {
            let bin = env::temp_dir().join(format!("qqc_tc_{}_{}", process::id(), fi));
            let c_src = c11::emit_test_driver_c(&mir, &entries);
            match c11::compile_c_to_bin(&c_src, &bin, "2") {
                Ok(()) => c_bin = Some(bin),
                Err(e) => eprintln!("qq test: {} c11 build failed: {e}", file.display()),
            }
        }

        for (ti, (tname, fid)) in mir.tests.iter().enumerate() {
            total += 1;
            let idx_s = ti.to_string();
            let (mut ok, mut notes) = (true, Vec::new());

            if native_only {
                let res = c_bin.as_ref().map_or_else(|| Err(("native", "no native driver".into())), |b| backend::run_bin_reported(b, &[&idx_s]).map_err(|e| ("c11", e)));
                match res {
                    Ok(r) if r.trapped.is_some() || r.err_tag != 0 => { ok = false; notes.push(format!("c11 failed: trap={:?} err={}", r.trapped, err_tag_name(&mir, r.err_tag))); }
                    Ok(_) => notes.push(if diff { "1/1 match" } else { "ok (c11)" }.into()),
                    Err((tag, e)) => { ok = false; notes.push(format!("{tag} err: {e}")); }
                }
            } else {
                let r = interp::run_opts(&mir, *fid, &[], true);
                if r.trapped.is_some() || r.err_tag != 0 {
                    ok = false;
                    notes.push(format!("interp failed: trap={:?} err={}", r.trapped, err_tag_name(&mir, r.err_tag)));
                }
                if diff {
                    match c_bin.as_ref().map(|b| backend::run_bin_reported(b, &[&idx_s])) {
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
                emit_res(stdout, json, &file.display().to_string(), tname, ok, &notes.join("; "));
            }
        }

        if let Some(b) = c_bin { let _ = fs::remove_file(b); }
    }

    if json {
        stdout.print(format_args!("{{\"summary\":true,\"total\":{total},\"passed\":{},\"failed\":{failed}}}\n", total - failed));
    } else {
        stdout.print(format_args!("\n{total} tests, {} passed, {failed} failed\n", total - failed));
    }
    i32::from(failed > 0)
}

fn emit_res(stdout: &mut super::Output, json: bool, file: &str, name: &str, ok: bool, detail: &str) {
    if json {
        stdout.print(format_args!(
            "{{\"file\":\"{}\",\"test\":\"{}\",\"ok\":{},\"detail\":\"{}\"}}\n",
            json_esc(file), json_esc(name), ok, json_esc(detail)
        ));
    } else {
        let tag = if ok { "PASS" } else { "FAIL" };
        stdout.print(format_args!("  {tag}  {file} :: \"{name}\"  [{detail}]\n"));
    }
}
