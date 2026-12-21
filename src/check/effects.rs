//! Keep type-dependent cleanup effects separate until declarations have been checked.
use super::call::CallSite;
use super::collect::Checker;
use super::fx::FnCtx;
use super::{Effects, Expr, FnId, Span, Ty};

// Keep a literal call distinct from a second call that forwards a borrowed value.
// Both have ordinary effects. Only Drop contributes type-dependent cleanup.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EdgeKind { Call, Drop, LiteralStr }

impl Checker<'_> {
    pub(super) fn record_call(&mut self, ctx: &FnCtx, fid: FnId) {
        self.effect_edge(ctx, fid, EdgeKind::Call);
    }

    fn effect_edge(&mut self, ctx: &FnCtx, fid: FnId, kind: EdgeKind) {
        if ctx.report { return; }
        self.record_caller(ctx, fid);
        if let Some(caller) = ctx.fn_id {
            let edges = &mut self.eff_callees[caller.0 as usize];
            let edge = (fid.0 as usize, ctx.in_trust, kind);
            if edges.last() != Some(&edge) && !edges.contains(&edge) { edges.push(edge); }
        }
    }

    pub(super) fn apply_close(&mut self, ctx: &mut FnCtx, fid: FnId, span: Span, generic_drop: bool) {
        if ctx.report && let Some(msg) = self.invalid_close(fid) {
            self.diags.error("E116", span, msg);
        }
        self.apply_call(ctx, fid, if generic_drop { EdgeKind::Drop } else { EdgeKind::Call });
    }

    pub(super) fn apply_site_call(&mut self, ctx: &mut FnCtx, fid: FnId, call: &CallSite<'_>) {
        let f = &self.fns[fid.0 as usize];
        let literal = !ctx.report && !ctx.in_probe && call.args.len() == 1 && f.params.len() == 1
            && f.params[0].1 == self.types.str_ && f.recv.is_none() && f.recv_enum.is_none()
            && matches!(call.arena.get_expr(call.args[0].value).0, Expr::Str(_))
            && !self.fn_captures.contains_key(&fid);
        self.apply_call(ctx, fid, if literal { EdgeKind::LiteralStr } else { EdgeKind::Call });
    }

    pub(super) fn apply_call(&mut self, ctx: &mut FnCtx, fid: FnId, kind: EdgeKind) {
        self.effect_edge(ctx, fid, kind);
        let ci = fid.0 as usize;
        let all = self.fns[ci].effective_effects();
        if !ctx.type_subst.is_empty() && !ctx.in_probe {
            let derived = if kind == EdgeKind::Drop { all } else { self.drop_only.get(&ci).copied().unwrap_or(Effects::EMPTY) };
            ctx.drop_effects = ctx.drop_effects.union(if ctx.in_trust { derived.diff(Effects::MEM) } else { derived });
            ctx.used_effects = ctx.used_effects.union(all.diff(derived));
        } else {
            ctx.used_effects = ctx.used_effects.union(all);
        }
    }

    // A bit also required by an ordinary call or declared by the API stays visible.
    pub(super) fn set_fn_effects(&mut self, fi: usize, plain: Effects, derived: Effects) {
        let f = &mut self.fns[fi];
        f.inferred_effects = plain.union(derived);
        let only = derived.diff(plain).diff(f.declared_effects);
        if !only.is_empty() { self.drop_only.insert(fi, only); }
        else if !self.drop_only.is_empty() { self.drop_only.remove(&fi); }
    }

    pub(super) fn propagate_effects(&mut self) {
        // Reuse the now drained type inference queue flags. An edge wakes
        // its caller even if only the drop-only classification changed.
        self.dirty.fill(true);
        let mut pending = (0..self.fns.len()).collect::<std::collections::VecDeque<_>>();
        while let Some(fi) = pending.pop_front() {
            self.dirty[fi] = false;
            let edges = &self.eff_callees[fi];
            if edges.is_empty() { continue; }
            let prev = self.fns[fi].inferred_effects;
            let auto = self.drop_only.get(&fi).copied().unwrap_or(Effects::EMPTY);
            let mono = self.fn_type_subst.contains_key(&FnId(fi as u32));
            let (mut all, mut plain) = (prev, prev.diff(auto));
            for &(ci, trusted, kind) in edges {
                let mut ef = self.fns[ci].effective_effects();
                if trusted { ef = ef.diff(Effects::MEM); }
                all = all.union(ef);
                if mono && kind != EdgeKind::Drop {
                    plain = plain.union(ef.diff(self.drop_only.get(&ci).copied().unwrap_or(Effects::EMPTY)));
                }
            }
            let only = if mono { all.diff(plain).diff(self.fns[fi].declared_effects) } else { auto };
            if all == prev && only == auto { continue; }
            if only != auto { self.drop_only.insert(fi, only); }
            self.fns[fi].inferred_effects = all;
            self.queue_callers(fi, &mut pending);
        }
    }

    pub(super) fn report_effects(&mut self, arena: &crate::ast::Arena) {
        // A closure may acquire effects through calls or implicit cleanup.
        let calls = self.closure_bounds.calls(&self.fns, |id| self.fn_captures.contains_key(&id));
        if !calls.is_empty() {
            for (caller, callee, trusted) in calls {
                self.link_caller(caller, callee);
                self.eff_callees[caller.0 as usize].push((callee.0 as usize, trusted, EdgeKind::Call));
            }
            self.propagate_effects();
        }
        let limits = self.lambda_fns.values().copied().filter(|(id, mask)| {
            !mask.is_empty() && !self.closure_bounds.redirected.contains(id)
        }).collect();
        let used = |fi: usize| self.fns[fi].inferred_effects.diff(self.drop_only.get(&fi).copied().unwrap_or(Effects::EMPTY));
        let (uses, bad) = self.closure_bounds.resolve(&self.fns, &self.types, limits, used);
        for sid in bad {
            self.diags.error("E116", arena.get_stmt(sid).1, "incompatible branch types: closure effects differ");
        }
        let mut invalid = Vec::new();
        for (id, forbidden) in uses {
            if forbidden.is_empty() { continue; }
            let f = &self.fns[id.0 as usize];
            let miss = Effects(f.inferred_effects.0 & forbidden.0);
            if !miss.is_empty() { invalid.push((f.span, miss)); }
        }
        invalid.sort_unstable_by_key(|(span, miss)| (span.file, span.start, miss.0));
        invalid.dedup();
        for (span, miss) in invalid {
            self.diags.error("E105", span, format!("closure performs undeclared effect(s): {}", miss.format()));
        }
        for (fid, mi, _, _, body) in &self.fn_bodies {
            let fi = fid.0 as usize;
            let f = &self.fns[fi];
            if f.is_private || f.is_test { continue; }
            let missing = Effects(used(fi).diff(f.declared_effects).0 & Effects::ENFORCED.0);
            if !missing.is_empty() {
                let effects = missing.format();
                let hint = if missing.0 & Effects::MEM.0 != 0 && self.stmts_mutate_vec_buf_len(arena, *mi, body) { " (use .truncate() or .clear())" } else { "" };
                let msg = format!("function '{}' performs undeclared effect(s): {effects}{hint}", f.display_name(&self.types));
                let (start, at) = self.header_ends.get(fi).copied().unwrap_or_default();
                let prefix = if start == at { " uses " } else { " " };
                super::sigs::emit_insert(self.sm, self.diags, "E105", f.span, msg, at, &format!("{prefix}{effects}"));
            }
        }
        // A generic implementation can acquire effects through implicit cleanup.
        for (idx, (iid, sid, fns)) in self.vtables.iter().enumerate() {
            let iface = &self.types.ifaces[iid.0 as usize];
            for (m, &fid) in iface.methods.iter().zip(fns) {
                let sig = &self.fns[fid.0 as usize];
                let extra = Effects(sig.effective_effects().0 & Effects::ENFORCED.0).diff(m.effects);
                if extra.is_empty() { continue; }
                let receiver = self.types.intern(Ty::Struct(*sid));
                let iface = &self.types.ifaces[iid.0 as usize];
                let msg = format!("method '{}.{}' performs effect(s) '{}' not declared on '{}'", self.types.display(receiver), sig.name, extra.format(), iface.name);
                let span = self.expr_iface_box.iter().filter(|&(_, &vt)| vt as usize == idx)
                    .map(|(&id, _)| arena.get_expr(id).1).min_by_key(|s| (s.file.0, s.start));
                self.diags.error("E116", span.unwrap_or(sig.span), msg);
                break;
            }
        }
    }
}
