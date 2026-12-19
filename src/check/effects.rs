//! Keep type-dependent cleanup effects separate until declarations have been checked.
use super::collect::Checker;
use super::fx::FnCtx;
use super::{Effects, FnId, Span};

impl Checker<'_> {
    pub(super) fn record_call(&mut self, ctx: &FnCtx, fid: FnId) {
        self.effect_edge(ctx, fid, false);
    }

    fn effect_edge(&mut self, ctx: &FnCtx, fid: FnId, drop: bool) {
        if ctx.report { return; }
        self.record_caller(ctx, fid);
        if let Some(caller) = ctx.fn_id {
            let edges = &mut self.eff_callees[caller.0 as usize];
            let edge = (fid.0 as usize, ctx.in_trust, drop);
            if edges.last() != Some(&edge) && !edges.contains(&edge) { edges.push(edge); }
        }
    }

    pub(super) fn apply_close(&mut self, ctx: &mut FnCtx, fid: FnId, span: Span, generic_drop: bool) {
        let f = &self.fns[fid.0 as usize];
        if ctx.report && (f.fallible || !f.errs.is_empty()) {
            self.diags.error("E116", span, "automatic cleanup requires an infallible 'close()'");
        }
        self.apply_call(ctx, fid, generic_drop);
    }

    pub(super) fn apply_call(&mut self, ctx: &mut FnCtx, fid: FnId, drop: bool) {
        self.effect_edge(ctx, fid, drop);
        let ci = fid.0 as usize;
        let all = self.fns[ci].effective_effects();
        if !ctx.type_subst.is_empty() && !ctx.in_probe {
            let derived = if drop { all } else { self.drop_only.get(&ci).copied().unwrap_or(Effects::EMPTY) };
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
        loop {
            let mut changed = false;
            for (fi, edges) in self.eff_callees.iter().enumerate() {
                if edges.is_empty() { continue; }
                let prev = self.fns[fi].inferred_effects;
                let auto = self.drop_only.get(&fi).copied().unwrap_or(Effects::EMPTY);
                let mono = self.fn_type_subst.contains_key(&FnId(fi as u32));
                let (mut all, mut plain) = (prev, prev.diff(auto));
                for &(ci, trusted, drop) in edges {
                    let mut ef = self.fns[ci].effective_effects();
                    if trusted { ef = ef.diff(Effects::MEM); }
                    all = all.union(ef);
                    if mono && !drop {
                        plain = plain.union(ef.diff(self.drop_only.get(&ci).copied().unwrap_or(Effects::EMPTY)));
                    }
                }
                if mono {
                    let only = all.diff(plain).diff(self.fns[fi].declared_effects);
                    if only != auto { self.drop_only.insert(fi, only); changed = true; }
                }
                if all != prev { self.fns[fi].inferred_effects = all; changed = true; }
            }
            if !changed { break; }
        }
    }
}
