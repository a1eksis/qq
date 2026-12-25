//! Sole-checker `--safety-cfg-cutover` driver and v1 JSON evidence report.
use super::ir::ScfgSpan;
use super::solve::{Diag, diag_code, diag_msg};
use super::summary::build_summaries;
use super::{Facts, lower_fn};
use crate::check::Checked;
use crate::span::{DiagBag, FileId, SourceMap, Span};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CutoverReport {
    pub legacy_safety_runs: u32,
    pub frontend_ok: bool,
    pub complete: bool,
    pub summaries_converged: bool,
    pub fns_eligible: u32,
    pub fns_checked: u32,
    pub fns_failed: u32,
    pub fns_unconverged: u32,
    pub findings_truncated: bool,
}

impl CutoverReport {
    pub(crate) fn frontend_failed(legacy_safety_runs: u32) -> Self {
        Self {
            legacy_safety_runs,
            frontend_ok: false,
            complete: legacy_safety_runs == 0,
            summaries_converged: true,
            fns_eligible: 0,
            fns_checked: 0,
            fns_failed: 0,
            fns_unconverged: 0,
            findings_truncated: false,
        }
    }

    pub(crate) fn json(&self) -> String {
        format!(
            "{{\"version\":1,\"checker\":\"scfg\",\"legacy_safety_runs\":{},\"frontend_ok\":{},\"complete\":{},\"summaries_converged\":{},\"fns_eligible\":{},\"fns_checked\":{},\"fns_failed\":{},\"fns_unconverged\":{},\"findings_truncated\":{}}}",
            self.legacy_safety_runs,
            self.frontend_ok,
            self.complete,
            self.summaries_converged,
            self.fns_eligible,
            self.fns_checked,
            self.fns_failed,
            self.fns_unconverged,
            self.findings_truncated,
        )
    }
}

fn to_span(sm: &SourceMap, s: ScfgSpan) -> Option<Span> {
    if s.line == 0 || (s.file as usize) >= sm.files.len() { return None; }
    let end = if s.has_end && s.end > s.start { s.end } else { s.start };
    Some(Span { file: FileId(s.file), start: s.start, end })
}

fn promote_diag(sm: &SourceMap, diags: &mut DiagBag, d: &Diag, fallback: Span, message: Option<String>) {
    let primary = to_span(sm, d.primary).unwrap_or(fallback);
    diags.error(diag_code(d.kind), primary, message.unwrap_or_else(|| diag_msg(d.kind).into()));
    if let Some(item) = diags.items.last_mut() {
        item.mutation = to_span(sm, d.invalidation);
        item.binding = to_span(sm, d.origin);
    }
}

pub(crate) fn run(c: &Checked, sm: &SourceMap, diags: &mut DiagBag) -> CutoverReport {
    if diags.has_errors() {
        return CutoverReport::frontend_failed(c.legacy_safety_runs);
    }
    let facts = Facts::new(c);
    let sums = build_summaries(c, sm, &facts);
    let mut inputs = super::solve::Inputs::default();
    let mut rep = CutoverReport {
        legacy_safety_runs: c.legacy_safety_runs,
        frontend_ok: true,
        complete: false,
        summaries_converged: sums.converged,
        ..CutoverReport::default()
    };
    for d in super::summary::erased_findings(c, sm, &sums) {
        promote_diag(sm, diags, &d, Span::default(), None);
    }
    for (fid, _, _, _, body) in &c.fn_bodies {
        if body.is_empty() || c.erased_generated.contains(fid) || c.drops.helpers.contains_key(fid) {
            continue;
        }
        let sig = &c.fns[fid.0 as usize];
        rep.fns_eligible += 1;
        let mut cfg = lower_fn(c, sm, &facts, sig, body);
        if cfg.failed {
            rep.fns_failed += 1;
            diags.error("E122", sig.span, format!("Safety CFG lowering failed for '{}'", sig.display_name(&c.types)));
            continue;
        }
        inputs.install(&mut cfg);
        let solved = super::solve::solve_with_inputs(c, &cfg, &sums, &facts, &mut inputs);
        rep.fns_checked += 1;
        if !solved.converged {
            rep.fns_unconverged += 1;
            diags.error("E122", sig.span, format!("Safety CFG solver did not converge for '{}'", sig.display_name(&c.types)));
        }
        for d in &solved.diags {
            promote_diag(sm, diags, d, sig.span, super::solve::owner_message(c, &cfg, d));
        }
    }
    rep.complete = rep.legacy_safety_runs == 0
        && rep.fns_eligible == rep.fns_checked
        && rep.fns_failed == 0
        && rep.fns_unconverged == 0
        && !rep.findings_truncated;
    rep
}
