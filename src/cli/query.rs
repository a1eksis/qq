//! Source queries and transactional edits for the bootstrap CLI.
use super::loader::{self, Timings, load_and_check_timed};
use super::{Output, cache, fix, parse_stack_limit};
use crate::check::CheckOpts;
use crate::span::{DiagBag, SourceMap, json_esc, terminal_esc};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

// Relabel only the final report. Literal roots and preview targets stay replayable.
fn sdk_labels(sm: &mut SourceMap, literal: &HashSet<PathBuf>) {
    for f in &mut sm.files {
        if let Some(name) = f.sdk_name.take()
            && !f.path.as_ref().is_some_and(|p| literal.contains(p)) { f.name = name; }
    }
}

fn print_json_err(stdout: &mut Output, sm: &SourceMap, diags: &DiagBag) {
    let mut out = String::from(r#"{"ok":false"#);
    diags.append_json_groups(sm, &mut out);
    stdout.print(format_args!("{out}}}\n"));
}

pub(super) fn cmd_check(args: &[String], stdout: &mut Output) -> i32 {
    let mut usage = |msg: &str| {
        if args.iter().any(|a| a == "--json" || a == "--jsonl") {
            let (mut sm, mut diags) = (SourceMap::new(), DiagBag::default());
            loader::input_error(&mut sm, &mut diags, msg);
            if args.iter().any(|a| a == "--jsonl") && !args.iter().any(|a| a == "--json") {
                stdout.print(format_args!("{}", diags.render_json(&sm)));
            } else {
                print_json_err(stdout, &sm, &diags);
            }
        } else {
            eprintln!("{msg}");
        }
        2
    };
    let (mut json, mut jsonl, mut compact, mut dead) = (false, false, false, false);
    let (mut fix, mut show_t, mut warn_leaks, mut freestanding, mut safety_shadow, mut safety_cutover, mut library_mode) = (false, false, false, false, false, false, false);
    let (mut stack_limit, mut files, mut i) = (None, Vec::new(), 0);
    let mut batch = fix::Batch::default();
    let mut no_cache = false;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--jsonl" => jsonl = true,
            "--compact" | "-c" => compact = true,
            "--fix" => fix = true,
            "--dry-run" => batch.dry_run = true,
            "--atomic" => batch.atomic = true,
            "--dead" => dead = true,
            "--warn-leaks" => warn_leaks = true,
            "--freestanding" => freestanding = true,
            "--safety-cfg-shadow" => safety_shadow = true,
            "--safety-cfg-cutover" => safety_cutover = true,
            "--library" => library_mode = true,
            "--stack-limit" => match parse_stack_limit(args, &mut i, "check") {
                Ok(n) => stack_limit = Some(n),
                Err(e) => return usage(&e),
            },
            "--timings" => show_t = true,
            "--no-cache" => no_cache = true,
            s if s.starts_with('-') => return usage(&format!("qq check: unknown flag '{s}'")),
            _ => files.push(PathBuf::from(&args[i])),
        }
        i += 1;
    }
    if json && jsonl {
        return usage("qq check: choose either --json or --jsonl");
    }
    if safety_shadow && safety_cutover {
        return usage("qq check: choose either --safety-cfg-shadow or --safety-cfg-cutover");
    }
    if safety_cutover && jsonl {
        return usage("qq check: --safety-cfg-cutover cannot be combined with --jsonl");
    }
    if batch.atomic && (!fix || batch.dry_run) {
        return usage("qq check: --atomic requires --fix without --dry-run");
    }
    let mut given = (json || jsonl).then(|| files.iter().cloned().collect::<HashSet<_>>());
    let (files, manifest_src) = match loader::query_inputs(files, fix) { Ok(f) => f, Err(e) => return usage(&format!("qq check: {e}")) };
    if manifest_src.is_some() && let Some(paths) = &mut given { paths.extend(files.iter().cloned()); }
    let opts = CheckOpts { warn_leaks, freestanding, stack_limit, safety_cfg_cutover: safety_cutover, library_mode };
    let (mut total_fixed, mut passes, mut aborted) = (0usize, 0, false);
    let mut tm = Timings::default();
    let reuse = !fix && !show_t && !safety_shadow && !safety_cutover && !dead && !cache::disabled(no_cache);
    let (ok, sm, diags, dead_out, shadow_report, cutover_report) = loop {
        let input = loader::load_inputs(&files, None, show_t.then_some(&mut tm), &batch.edits, json || jsonl);
        let key = input.as_ref().ok().filter(|_| reuse).and_then(|i| cache::check_key(i, &files, opts));
        if key.as_ref().is_some_and(cache::Entry::clean) {
            if json { stdout.print(format_args!("{{\"ok\":true}}\n")); }
            return 0;
        }
        let result = input.and_then(|i| loader::check_inputs(i, opts, show_t.then_some(&mut tm), safety_shadow));
        let (mut ok, mut sm, checked, mut diags) = match result {
            Ok((s, c, d)) => (!d.has_errors(), s, Some(c), d),
            Err((s, d)) => (false, s, None, d),
        };
        if ok && diags.items.is_empty() && let Some(key) = key { key.mark_clean(); }
        if fix && passes < 8 && !aborted {
            let n = fix::apply_fixes(&mut sm, &diags, &files, manifest_src.as_deref(), &mut batch, json || jsonl);
            total_fixed += n;
            if n > 0 && !batch.dry_run { passes += 1; continue; }
        }
        if !ok && !batch.edits.is_empty() {
            // Report against the actual source after discarding staged byte offsets.
            batch.edits.clear();
            total_fixed = 0;
            aborted = true;
            continue;
        }
        let mut shadow_report = None;
        if safety_shadow && let Some(c) = checked.as_ref() {
            let report = crate::check::scfg::smoke::run(c, &sm, &files);
            if report.ok {
                eprintln!("Safety CFG shadow passed");
            } else {
                eprintln!("Safety CFG shadow failed");
                ok = false;
            }
            shadow_report = Some(report);
        }
        let mut cutover_report = None;
        if safety_cutover {
            let report = match checked.as_ref() {
                Some(c) => crate::check::scfg::cutover::run(c, &sm, &mut diags),
                None => crate::check::scfg::cutover::CutoverReport::frontend_failed(0),
            };
            ok = !diags.has_errors();
            cutover_report = Some(report);
        }
        if ok {
            let failed = if aborted { Some(files[0].as_path()) } else { batch.publish().err() };
            if let Some(path) = failed {
                // No staged line or warning belongs in an output failure.
                let file = sm.add(path.display().to_string(), None, String::new());
                diags.items.clear();
                diags.error("E001", crate::span::Span::new(file, 0, 0), "fix aborted: source changed or output failed");
                total_fixed = 0;
                break (false, sm, diags, String::new(), shadow_report, cutover_report);
            }
        }
        let dead_out = if ok && dead && !aborted {
            checked.as_ref().map_or_else(String::new, |c| c.format_dead(&sm))
        } else {
            String::new()
        };
        break (ok, sm, diags, dead_out, shadow_report, cutover_report);
    };
    if let Some(given) = given {
        use std::fmt::Write;
        let mut sm = sm;
        sdk_labels(&mut sm, &given);
        if show_t { tm.print_json("check"); }
        let mut out = if json { format!("{{\"ok\":{ok}") } else { diags.render_json(&sm) };
        if json { diags.append_json_groups(&sm, &mut out); }
        let mut extra = false;
        if json && let Some(report) = &shadow_report {
            out.push_str(",\"safety_cfg_shadow\":");
            out.push_str(&report.json());
            extra = true;
        }
        if json && let Some(report) = &cutover_report {
            out.push_str(",\"safety_cfg_cutover\":");
            out.push_str(&report.json());
            extra = true;
        }
        if total_fixed > 0 {
            out.push(if json { ',' } else { '{' });
            let _ = write!(out, "\"fixed\":{total_fixed}");
            if batch.dry_run { let _ = write!(out, ",\"edits\":[{}]", batch.preview); }
            extra = true;
        }
        if !dead_out.is_empty() {
            out.push(if json || extra { ',' } else { '{' });
            let _ = write!(out, "\"dead\":\"{}\"", json_esc(dead_out.trim_end()));
            extra = true;
        }
        if json || extra { out.push_str("}\n"); }
        stdout.print(format_args!("{out}"));
    } else {
        if show_t { tm.print("check"); }
        if !diags.items.is_empty() {
            if compact { stdout.print(format_args!("{}", render_compact(&sm, &diags))); }
            else { eprint!("{}", diags.render_human(&sm)); }
        }
        if total_fixed > 0 {
            let verb = if batch.dry_run { "would apply" } else { "applied" };
            eprintln!("qq check --fix: {verb} {total_fixed} fix(es)");
        }
        if !dead_out.is_empty() {
            stdout.print(format_args!("{dead_out}"));
        }
    }
    i32::from(!ok)
}

pub(super) fn cmd_sigs(args: &[String], stdout: &mut Output) -> i32 {
    let (mut json, mut no_deps, mut no_std) = (false, false, false);
    let mut opts = crate::check::SigsOpts::default();
    let mut files = Vec::new();
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            "--no-deps" => no_deps = true,
            "--no-std" => no_std = true,
            "--pub" => opts.only_pub = true,
            "--layout" => opts.layout = true,
            "--lines" => opts.lines = true,
            s if s.starts_with('-') => { eprintln!("qq sigs: unknown flag '{s}'"); return 2; }
            _ => files.push(PathBuf::from(a)),
        }
    }
    let (files, _) = match loader::query_inputs(files, false) {
        Ok(f) => f,
        Err(e) => {
            let msg = format!("qq sigs: {e}");
            if json { let (mut sm, mut d) = (SourceMap::new(), DiagBag::default()); loader::input_error(&mut sm, &mut d, msg); print_json_err(stdout, &sm, &d); }
            else { eprintln!("{msg}"); }
            return 2;
        }
    };
    match load_and_check_timed(&files, CheckOpts::default(), None, &[], json, false) {
        Ok((sm, checked, _)) => {
            if no_deps || no_std {
                let wants = no_deps.then(|| files.iter().map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone())).collect::<HashSet<_>>());
                opts.only_modules = Some(checked.program.modules.iter().enumerate().filter_map(|(i, m)| {
                    let file = sm.get(m.file);
                    if no_std && file.in_sdk { return None; }
                    if let Some(wants) = &wants {
                        let path = file.path.as_ref()?;
                        if !wants.contains(&fs::canonicalize(path).unwrap_or_else(|_| path.clone())) { return None; }
                    }
                    Some(i)
                }).collect());
            }
            stdout.print(format_args!("{}", if json { checked.format_sigs_json_opts(&opts) } else { checked.format_sigs_opts(&opts, Some(&sm)) }));
            0
        }
        Err((mut sm, diags)) => {
            if json {
                sdk_labels(&mut sm, &HashSet::new());
                print_json_err(stdout, &sm, &diags);
            } else { eprint!("{}", diags.render_human(&sm)); }
            1
        }
    }
}

fn render_compact(sm: &SourceMap, diags: &DiagBag) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for group in diags.items.chunk_by(|a, b| a.span.file == b.span.file) {
        let sf = sm.get(group[0].span.file);
        let name = terminal_esc(&sf.name);
        let grouped = group.len() > 1;
        if grouped { let _ = writeln!(out, "{name}"); }
        for d in group {
            if grouped { out.push(' '); }
            else { let _ = write!(out, "{name}:"); }
            let (l, c) = sf.line_byte_col(d.span.start);
            let _ = write!(out, "{l}:{c} {} {}", d.code, terminal_esc(&d.msg));
            for (kind, site) in d.related() {
                let Some(file) = sm.files.get(site.file.0 as usize) else { continue };
                let (line, col) = file.line_byte_col(site.start);
                let _ = write!(out, " ({kind} at ");
                if site.file != d.span.file { let _ = write!(out, "{}:", terminal_esc(&file.name)); }
                let _ = write!(out, "{line}:{col})");
            }
            if d.mutation.is_none() && let Some(ref orig) = d.origin && let Some(file) = sm.files.get(orig.span.file.0 as usize) {
                let (line, col) = file.line_byte_col(orig.span.start);
                let _ = write!(out, " (origin at ");
                if orig.span.file != d.span.file { let _ = write!(out, "{}:", terminal_esc(&file.name)); }
                let _ = write!(out, "{line}:{col})");
            }
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::span::Span;

    #[test]
    fn compact_diagnostics_escape_terminal_controls() {
        let mut sm = SourceMap::new();
        let a = sm.add("a\x1b]0;t\x07\u{202e}.qq", None, "x\n".into());
        let b = sm.add("b\n\u{009b}31m.qq", None, "y\n".into());
        let mut diags = DiagBag::default();
        diags.error("E001", Span::new(a, 0, 1), "bad \x1b[31mred\x1b[0m \u{2066}");
        diags.items[0].binding = Some(Span::new(b, 0, 1));
        let out = render_compact(&sm, &diags);
        assert_eq!(out, "a\\x1b]0;t\\x07\\u{202e}.qq:1:1 E001 bad \\x1b[31mred\\x1b[0m \\u{2066} (binding at b\\n\\x9b31m.qq:1:1)\n");
    }

    #[test]
    fn compact_groups_consecutive_diagnostics() {
        let mut sm = SourceMap::new();
        let a = sm.add("a.qq", None, "x\n yz\n".into());
        let b = sm.add("b.qq", None, "z\n".into());
        let mut diags = DiagBag::default();
        diags.error("E108", Span::new(a, 3, 4), "first");
        diags.warn("W001", Span::new(a, 0, 1), "second");
        diags.error("E108", Span::new(b, 0, 1), "third");
        diags.error("E108", Span::new(a, 4, 5), "fourth");
        assert_eq!(render_compact(&sm, &diags), concat!(
            "a.qq\n 2:2 E108 first\n 1:1 W001 second\n",
            "b.qq:1:1 E108 third\na.qq:2:3 E108 fourth\n",
        ));
    }
}
