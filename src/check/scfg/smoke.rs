use super::{Facts, Scfg, lower_fn, lower_global};
use super::solve::{diag_code, diag_msg, solve_cfg, Diag};
use super::summary::build_summaries;
use crate::check::Checked;
use crate::span::SourceMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

const SHADOW_FINDING_LIMIT: usize = 1024;

#[derive(Clone, Debug, Default)]
pub(crate) struct Report {
    pub ok: bool,
    pub replay_ok: bool,
    pub summaries_converged: bool,
    pub state_saturated: bool,
    pub findings_truncated: bool,
    pub digest: u64,
    pub fns_total: u32,
    pub globals_total: u32,
    pub globals_lowered: u32,
    pub globals_failed: u32,
    pub globals_solved: u32,
    pub globals_converged: u32,
    pub globals_widened: u32,
    pub fns_lowered: u32,
    pub fns_failed: u32,
    pub ops: u32,
    pub group_digest: [u64; 4],
    pub group_ops: [u32; 4],
    pub group_names: [String; 4],
    pub blocks: u32,
    pub iterations: u32,
    pub fns_solved: u32,
    pub fns_converged: u32,
    pub fns_widened: u32,
    pub elapsed_ms: u64,
    pub findings: Vec<Diag>,
    messages: super::super::fx::FxMap<usize, String>,
    pub file_names: Vec<String>,
}

fn group(name: &str) -> Option<usize> {
    match name {
        "prs" => Some(0),
        "load" => Some(1),
        "lsp" => Some(2),
        "mem" | "arena" => Some(3),
        _ => None,
    }
}

fn cfg_digest(cfg: &Scfg) -> u64 {
    let mut h = 2_166_136_261u64;
    for op in &cfg.ops {
        for value in [
            op.kind as u64,
            op.subkind as u64,
            op.span.file as u64,
            op.span.line as u64,
            op.span.col as u64,
            // Cleanup type indices are private to each compiler.
            if op.kind == super::ir::SC_MOVE || (op.kind == super::ir::SC_DROP && op.subkind != 1) { 0 } else { op.target as u64 },
            op.target2 as u64,
        ] {
            h = (h ^ value).wrapping_mul(16_777_619);
        }
    }
    h
}

pub(crate) fn run(c: &Checked, sm: &SourceMap, roots: &[PathBuf]) -> Report {
    let started = Instant::now();
    let facts = Facts::new(c);
    let mut has_group = [false; 4];
    for (fid, _, _, _, body) in &c.fn_bodies {
        if !body.is_empty() && let Some(g) = group(&c.program.modules[c.fns[fid.0 as usize].module].name) {
            has_group[g] = true;
        }
    }
    let full = has_group.into_iter().all(|seen| seen);
    let roots: super::super::fx::FxSet<_> = roots.iter().collect();
    let is_root = |file| sm.get(file).path.as_ref().is_some_and(|path| roots.contains(path));
    let names = ["prs", "load", "lsp", "arena"];
    let cwd = std::env::current_dir().ok();
    let mut report = Report {
        ok: true,
        replay_ok: true,
        digest: 2_166_136_261,
        group_names: names.map(str::to_owned),
        file_names: sm.files.iter().map(|f| {
            let path = Path::new(&f.name);
            cwd.as_deref().and_then(|dir| path.strip_prefix(dir).ok())
                .map_or_else(|| f.name.clone(), |relative| relative.to_string_lossy().into_owned())
        }).collect(),
        ..Report::default()
    };
    let mut seen = [false; 4];
    let sums = build_summaries(c, sm, &facts);
    let mut inputs = super::solve::Inputs::default();
    report.summaries_converged = sums.converged;
    report.ok &= sums.converged;
    let mut findings: Vec<_> = super::summary::erased_findings(c, sm, &sums).take(SHADOW_FINDING_LIMIT + 1).collect();
    if findings.len() > SHADOW_FINDING_LIMIT {
        findings.truncate(SHADOW_FINDING_LIMIT);
        report.findings_truncated = true;
        report.ok = false;
    }
    for (fid, _, _, _, body) in &c.fn_bodies {
        if body.is_empty() && !c.drops.helpers.contains_key(fid) {
            continue;
        }
        let sig = &c.fns[fid.0 as usize];
        let module = &c.program.modules[sig.module];
        let grp = group(&module.name);
        if full && grp.is_none() {
            let in_sdk = module.is_std || sm.get(module.file).in_sdk;
            if !in_sdk || !is_root(module.file) {
                continue;
            }
        } else if !full && module.is_std && !is_root(module.file) {
            continue;
        }
        report.fns_total += 1;
        let mut cfg = lower_fn(c, sm, &facts, sig, body);
        if cfg.failed {
            report.fns_failed += 1;
            report.ok = false;
            continue;
        }
        let replay = lower_fn(c, sm, &facts, sig, body);
        let same = !cfg.failed
            && !replay.failed
            && cfg_digest(&cfg) == cfg_digest(&replay)
            && cfg.blocks.len() == replay.blocks.len();
        if !same {
            report.ok = false;
            report.replay_ok = false;
            eprintln!("Safety CFG replay mismatch: {}.{}", module.name, sig.name);
            for (i, (a, b)) in cfg.ops.iter().zip(replay.ops.iter()).enumerate().take(8) {
                if a != b {
                    eprintln!("  op {i}: {:?} != {:?}", a, b);
                }
            }
        }
        report.fns_lowered += 1;
        report.ops += cfg.ops.len() as u32;
        report.blocks += cfg.blocks.len() as u32;
        inputs.install(&mut cfg);
        let solved = super::solve::solve_with_inputs(c, &cfg, &sums, &facts, &mut inputs);
        report.iterations += solved.iterations;
        report.fns_solved += 1;
        report.fns_converged += u32::from(solved.converged);
        report.fns_widened += u32::from(solved.widened);
        report.state_saturated |= solved.saturated;
        report.ok &= solved.converged;
        // Replay synthetic helpers for coverage. Only user bodies emit function diagnostics.
        if !c.erased_generated.contains(fid) && !c.drops.helpers.contains_key(fid) {
            let room = SHADOW_FINDING_LIMIT.saturating_sub(findings.len());
            let count = solved.diags.len();
            for d in solved.diags.into_iter().take(room) {
                if let Some(msg) = super::solve::owner_message(c, &cfg, &d) { report.messages.insert(findings.len(), msg); }
                findings.push(d);
            }
            if count > room {
                report.findings_truncated = true;
                report.ok = false;
            }
        }
        if let Some(g) = grp
            && same
            && !seen[g]
        {
            let digest = cfg_digest(&cfg);
            report.group_digest[g] = digest;
            report.group_ops[g] = cfg.ops.len() as u32;
            report.digest = (report.digest ^ digest).wrapping_mul(16_777_619);
            report.digest = (report.digest ^ cfg.ops.len() as u64).wrapping_mul(16_777_619);
            report.digest = (report.digest ^ cfg.blocks.len() as u64).wrapping_mul(16_777_619);
            seen[g] = true;
        }
    }
    for (gi, global) in c.globals.iter().enumerate() {
        let module = &c.program.modules[global.module];
        if !full && module.is_std && !is_root(module.file) {
            continue;
        }
        report.globals_total += 1;
        let cfg = lower_global(c, sm, &facts, gi);
        if cfg.failed {
            report.globals_failed += 1;
            report.ok = false;
            continue;
        }
        let replay = lower_global(c, sm, &facts, gi);
        if replay.failed || cfg_digest(&cfg) != cfg_digest(&replay) || cfg.blocks.len() != replay.blocks.len() {
            report.ok = false;
            report.replay_ok = false;
        }
        report.globals_lowered += 1;
        report.ops += cfg.ops.len() as u32;
        report.blocks += cfg.blocks.len() as u32;
        let solved = solve_cfg(c, &cfg, &sums, &facts);
        report.iterations += solved.iterations;
        report.globals_solved += 1;
        report.globals_converged += u32::from(solved.converged);
        report.globals_widened += u32::from(solved.widened);
        report.state_saturated |= solved.saturated;
        report.ok &= solved.converged;
        let room = SHADOW_FINDING_LIMIT.saturating_sub(findings.len());
        let count = solved.diags.len();
        findings.extend(solved.diags.into_iter().take(room));
        if count > room {
            report.findings_truncated = true;
            report.ok = false;
        }
    }
    // Initializers can provide all coverage when there are no function bodies.
    if report.ops == 0
        || (full && seen.into_iter().any(|group| !group))
        || (report.fns_lowered == 0
            && (report.fns_total != 0 || report.globals_solved == 0))
    {
        report.ok = false;
        report.replay_ok = false;
    }
    report.findings = findings;
    report.elapsed_ms = started.elapsed().as_millis() as u64;
    report
}

impl Report {
    pub(crate) fn json(&self) -> String {
        use std::fmt::Write;
        let mut out = String::from("{\"ok\":");
        out.push_str(if self.ok { "true" } else { "false" });
        out.push_str(",\"replay_ok\":");
        out.push_str(if self.replay_ok { "true" } else { "false" });
        let _ = write!(out, ",\"summaries_converged\":{},\"state_saturated\":{},\"findings_truncated\":{}",
            self.summaries_converged, self.state_saturated, self.findings_truncated);
        let _ = write!(out, ",\"digest\":\"{:x}\"", self.digest);
        out.push_str(",\"groups\":[");
        for i in 0..self.group_digest.len() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_string(&mut out, &self.group_names[i]);
            let _ = write!(out, ",\"digest\":\"{:x}\",\"ops\":{}}}", self.group_digest[i], self.group_ops[i]);
        }
        out.push(']');
        let _ = write!(out, ",\"fns_total\":{},\"fns_lowered\":{},\"fns_failed\":{},\"fns_solved\":{},\"fns_converged\":{},\"fns_widened\":{},\"blocks\":{},\"ops\":{},\"iterations\":{},\"elapsed_ms\":{},\"findings_count\":{}", self.fns_total, self.fns_lowered, self.fns_failed, self.fns_solved, self.fns_converged, self.fns_widened, self.blocks, self.ops, self.iterations, self.elapsed_ms, self.findings.len());
        let _ = write!(out, ",\"globals_total\":{},\"globals_lowered\":{},\"globals_failed\":{},\"globals_solved\":{},\"globals_converged\":{},\"globals_widened\":{}", self.globals_total, self.globals_lowered, self.globals_failed, self.globals_solved, self.globals_converged, self.globals_widened);
        out.push_str(",\"findings\":[");
        for (i, d) in self.findings.iter().enumerate() {
            if i > 0 { out.push(','); }
            let file = |id: u32| self.file_names.get(id as usize).map_or("", String::as_str);
            out.push_str("{\"code\":");
            push_json_string(&mut out, diag_code(d.kind));
            let _ = write!(out, ",\"fn_id\":{},\"primary\":{{\"file\":", d.fn_id);
            push_json_string(&mut out, file(d.primary.file));
            let _ = write!(out, ",\"line\":{},\"col\":{}}},\"origin\":{{\"file\":", d.primary.line, d.primary.col);
            push_json_string(&mut out, file(d.origin.file));
            let _ = write!(out, ",\"line\":{},\"col\":{}}},\"invalidation\":{{\"file\":", d.origin.line, d.origin.col);
            push_json_string(&mut out, file(d.invalidation.file));
            let _ = write!(out, ",\"line\":{},\"col\":{}}},\"msg\":", d.invalidation.line, d.invalidation.col);
            push_json_string(&mut out, self.messages.get(&i).map_or_else(|| diag_msg(d.kind), String::as_str));
            out.push('}');
        }
        out.push_str("]}");
        out
    }
}

fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch < ' ' => { use std::fmt::Write; let _ = write!(out, "\\u{:04x}", ch as u32); }
            ch => out.push(ch),
        }
    }
    out.push('"');
}
