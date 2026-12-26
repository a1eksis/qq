//! Sole-checker `--safety-cfg-cutover` driver and v1 JSON evidence report.
use super::ir::{SC_CALL, SC_CHECK_SEND, SC_NO, Scfg, ScfgSpan};
use super::solve::{DIAG_CELL_VIEW, Diag, SolveRes, diag_code, diag_msg, place_key};
use super::summary::{build_summaries, direct_call_id};
use super::{Facts, lower_fn, lower_global};
use crate::ast::{Decl, Expr, ExprId};
use crate::check::{Checked, FnSig, fx::FxSet, safety::thread::{cell_generic_elem, is_cell_mod}};
use crate::span::{DiagBag, FileId, SourceMap, Span, json_esc};
use crate::types::Ty;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct FileCoverage {
    file: String,
    parsed: bool,
    globals_declared: u32,
    globals_checked: u32,
    bodies: u32,
    bodies_empty: u32,
    bodies_checked: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CutoverReport {
    pub legacy_safety_runs: u32,
    pub frontend_ok: bool,
    pub complete: bool,
    pub summaries_converged: bool,
    pub fns_eligible: u32,
    pub fns_checked: u32,
    pub fns_failed: u32,
    pub fns_unconverged: u32,
    pub globals_eligible: u32,
    pub globals_checked: u32,
    pub globals_failed: u32,
    pub globals_unconverged: u32,
    pub findings_truncated: bool,
    file_coverage: Vec<FileCoverage>,
}

impl CutoverReport {
    pub(crate) fn frontend_failed(legacy_safety_runs: u32) -> Self {
        Self {
            legacy_safety_runs,
            frontend_ok: false,
            complete: legacy_safety_runs == 0,
            summaries_converged: true,
            ..Self::default()
        }
    }

    pub(crate) fn json(&self) -> String {
        use std::fmt::Write;
        let mut out = format!(
            "{{\"version\":1,\"checker\":\"scfg\",\"legacy_safety_runs\":{},\"frontend_ok\":{},\"complete\":{},\"summaries_converged\":{},\"fns_eligible\":{},\"fns_checked\":{},\"fns_failed\":{},\"fns_unconverged\":{},\"globals_eligible\":{},\"globals_checked\":{},\"globals_failed\":{},\"globals_unconverged\":{},\"findings_truncated\":{},\"global_coverage\":[",
            self.legacy_safety_runs,
            self.frontend_ok,
            self.complete,
            self.summaries_converged,
            self.fns_eligible,
            self.fns_checked,
            self.fns_failed,
            self.fns_unconverged,
            self.globals_eligible,
            self.globals_checked,
            self.globals_failed,
            self.globals_unconverged,
            self.findings_truncated,
        );
        for (i, row) in self.file_coverage.iter().filter(|row| row.parsed).enumerate() {
            if i != 0 { out.push(','); }
            let _ = write!(out, "{{\"file\":\"{}\",\"declared\":{},\"checked\":{}}}",
                json_esc(&row.file), row.globals_declared, row.globals_checked);
        }
        out.push_str("],\"function_coverage\":[");
        for (i, row) in self.file_coverage.iter().filter(|row| row.parsed).enumerate() {
            if i != 0 { out.push(','); }
            let _ = write!(out, "{{\"file\":\"{}\",\"declared\":{},\"empty\":{},\"checked\":{}}}",
                json_esc(&row.file), row.bodies, row.bodies_empty, row.bodies_checked);
        }
        out.push_str("]}");
        out
    }

    fn count_declarations(&mut self, c: &Checked, sm: &SourceMap) -> FxSet<(usize, FileId, u32)> {
        self.file_coverage = sm.files.iter().map(|file| FileCoverage {
            file: file.path.as_ref().map_or_else(|| file.name.clone(), |path| path.to_string_lossy().into_owned()),
            ..FileCoverage::default()
        }).collect();
        let mut bodies = FxSet::default();
        for (mi, m) in c.program.modules.iter().enumerate() {
            self.file_coverage[m.file.0 as usize].parsed = true;
            for decl in &m.decls {
                if let Decl::Global { span, .. } = decl {
                    let row = &mut self.file_coverage[span.file.0 as usize];
                    row.parsed = true;
                    row.globals_declared += 1;
                    self.globals_eligible += 1;
                }
                let span = match decl {
                    Decl::Fn(f) if f.type_params.is_empty() && m.receiver_params(f).is_empty() => f.span,
                    Decl::Test { span, .. } => *span,
                    _ => continue,
                };
                let row = &mut self.file_coverage[span.file.0 as usize];
                row.parsed = true;
                row.bodies += 1;
                bodies.insert((mi, span.file, span.start));
            }
        }
        bodies
    }
}

fn to_span(sm: &SourceMap, s: ScfgSpan) -> Option<Span> {
    if s.line == 0 || (s.file as usize) >= sm.files.len() { return None; }
    let end = if s.has_end && s.end > s.start { s.end } else { s.start };
    Some(Span { file: FileId(s.file), start: s.start, end })
}

fn promote_diag(sm: &SourceMap, diags: &mut DiagBag, d: &Diag, fallback: Span, message: Option<String>) {
    let primary = to_span(sm, d.primary).unwrap_or(fallback);
    let message = message.unwrap_or_else(|| if d.iteration_read {
        "iteration uses a view invalidated by owner mutation".into()
    } else { diag_msg(d.kind).into() });
    diags.error(diag_code(d.kind), primary, message);
    if let Some(item) = diags.items.last_mut() {
        item.mutation = to_span(sm, d.invalidation);
        item.binding = to_span(sm, d.origin);
    }
}

fn cell_constructor(c: &Checked, f: &FnSig, ty: u32) -> bool {
    let modules = &c.program.modules;
    if f.ret.0 != ty || !f.is_mono || f.recv.is_some() || f.recv_enum.is_some()
        || f.name.split('$').next() != Some("new") || !is_cell_mod(modules, f.module) { return false; }
    let (Ty::Struct(sid), [(_, elem, _)]) = (c.types.get(f.ret), f.params.as_slice()) else { return false; };
    cell_generic_elem(&c.types, modules, *sid, "Cell") == Some(*elem)
}

enum CellSite {
    Template,
    Call(u32),
}

fn cell_site(c: &Checked, cfg: &Scfg, d: &Diag) -> Option<CellSite> {
    if d.kind != DIAG_CELL_VIEW { return None; }
    let (i, check) = cfg.ops.iter().enumerate().find(|(_, op)| op.kind == SC_CHECK_SEND
        && op.subkind == 2 && op.span == d.primary && place_key(cfg, op.src) == d.place)?;
    if cfg.function(c).is_some_and(|f| cell_constructor(c, f, check.aux))
        && (check.origin_expr == SC_NO || matches!(c.program.arena.get_expr(ExprId(check.origin_expr)).0, Expr::StructLit { .. })) {
        return Some(CellSite::Template);
    }
    // The call result check immediately follows its call in the lowered operations.
    let call = &cfg.ops[i.checked_sub(1)?];
    if call.kind != SC_CALL || call.origin_expr != check.origin_expr
        || call.span != check.span || call.dst != check.src { return None; }
    let fid = direct_call_id(c, call.origin_expr)?;
    cell_constructor(c, c.fns.get(fid as usize)?, check.aux).then_some(CellSite::Call(fid))
}

#[derive(Default)]
struct CellFindings {
    reported: FxSet<u32>,
    pending: Vec<(Diag, Span)>,
}

impl CellFindings {
    fn promote(&mut self, c: &Checked, sm: &SourceMap, diags: &mut DiagBag, cfg: &Scfg, solved: &SolveRes, fallback: Span) {
        for d in &solved.diags {
            let site = cell_site(c, cfg, d);
            if matches!(site, Some(CellSite::Template)) {
                self.pending.push((d.clone(), fallback));
                continue;
            }
            promote_diag(sm, diags, d, fallback, super::solve::owner_message(c, cfg, d));
            if let Some(CellSite::Call(fid)) = site && solved.converged && to_span(sm, d.primary).is_some() {
                self.reported.insert(fid);
            }
        }
    }

    fn finish(self, sm: &SourceMap, diags: &mut DiagBag) {
        // Keep the template diagnostic when no checked caller reported this instance.
        for (d, fallback) in self.pending {
            if !self.reported.contains(&d.fn_id) { promote_diag(sm, diags, &d, fallback, None); }
        }
    }
}

pub(crate) fn run(c: &Checked, sm: &SourceMap, diags: &mut DiagBag) -> CutoverReport {
    if diags.has_errors() {
        return CutoverReport::frontend_failed(c.legacy_safety_runs);
    }
    let facts = Facts::new(c);
    let sums = build_summaries(c, sm, &facts);
    let mut inputs = super::solve::Inputs::default();
    let mut cells = CellFindings::default();
    let mut rep = CutoverReport {
        legacy_safety_runs: c.legacy_safety_runs,
        frontend_ok: true,
        complete: false,
        summaries_converged: sums.converged,
        ..CutoverReport::default()
    };
    if !sums.converged {
        diags.error("E122", Span::default(), "Safety CFG summaries did not converge");
        return rep;
    }
    for d in super::summary::erased_findings(c, sm, &sums) {
        promote_diag(sm, diags, &d, Span::default(), None);
    }
    let mut bodies = rep.count_declarations(c, sm);
    // Global initializers can seed the captured inputs of a function body.
    for (gi, global) in c.globals.iter().enumerate() {
        let cfg = lower_global(c, sm, &facts, gi);
        if cfg.failed {
            rep.globals_failed += 1;
            diags.error("E122", global.span, format!("Safety CFG lowering failed for global '{}'", global.name));
            continue;
        }
        let solved = super::solve::solve_with_inputs(c, &cfg, &sums, &facts, &mut inputs);
        rep.globals_checked += 1;
        rep.file_coverage[global.span.file.0 as usize].globals_checked += 1;
        if !solved.converged {
            rep.globals_unconverged += 1;
            diags.error("E122", global.span, format!("Safety CFG solver did not converge for global '{}'", global.name));
        }
        cells.promote(c, sm, diags, &cfg, &solved, global.span);
    }
    for (fid, _, _, _, body) in &c.fn_bodies {
        if c.erased_generated.contains(fid) || c.drops.helpers.contains_key(fid) {
            continue;
        }
        let sig = &c.fns[fid.0 as usize];
        let declared = !sig.is_mono && bodies.remove(&(sig.module, sig.span.file, sig.span.start));
        if body.is_empty() {
            if declared { rep.file_coverage[sig.span.file.0 as usize].bodies_empty += 1; }
            continue;
        }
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
        if declared { rep.file_coverage[sig.span.file.0 as usize].bodies_checked += 1; }
        if !solved.converged {
            rep.fns_unconverged += 1;
            diags.error("E122", sig.span, format!("Safety CFG solver did not converge for '{}'", sig.display_name(&c.types)));
        }
        cells.promote(c, sm, diags, &cfg, &solved, sig.span);
    }
    cells.finish(sm, diags);
    let coverage_matches = rep.file_coverage.iter().all(|row| row.globals_declared == row.globals_checked);
    if !coverage_matches && rep.globals_failed == 0 {
        diags.error("E122", Span::default(), "Safety CFG global coverage does not match parsed declarations");
    }
    let bodies_match = rep.file_coverage.iter().all(|row| row.bodies == row.bodies_empty + row.bodies_checked);
    if !bodies_match && rep.fns_failed == 0 {
        diags.error("E122", Span::default(), "Safety CFG function coverage does not match parsed declarations");
    }
    rep.complete = coverage_matches
        && bodies_match
        && rep.legacy_safety_runs == 0
        && rep.fns_eligible == rep.fns_checked
        && rep.fns_failed == 0
        && rep.fns_unconverged == 0
        && rep.globals_eligible == rep.globals_checked
        && rep.globals_failed == 0
        && rep.globals_unconverged == 0
        && !rep.findings_truncated;
    rep
}
