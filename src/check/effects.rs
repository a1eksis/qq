//! Generic calls forward effects determined by their concrete type arguments.
use super::call::CallSite;
use super::collect::Checker;
use super::fx::FnCtx;
use super::{Effects, Expr, FnId, Span, Ty};

// Keep a literal call distinct from a second call that forwards a borrowed value.
// Drops and calls on a supplied closure can carry type-dependent effects.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EdgeKind { Call, TypeDependent, LiteralStr }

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
        self.apply_call(ctx, fid, if generic_drop { EdgeKind::TypeDependent } else { EdgeKind::Call });
    }

    pub(super) fn apply_site_call(&mut self, ctx: &mut FnCtx, fid: FnId, call: &CallSite<'_>) {
        let f = &self.fns[fid.0 as usize];
        let literal = !ctx.report && !ctx.in_probe && call.args.len() == 1 && f.params.len() == 1
            && f.params[0].1 == self.types.str_ && f.recv.is_none() && f.recv_enum.is_none()
            && matches!(call.arena.get_expr(call.args[0].value).0, Expr::Str(_))
            && !self.fn_captures.contains_key(&fid);
        let kind = if literal { EdgeKind::LiteralStr }
            else if !ctx.type_subst.is_empty() && self.is_owned_invoke(fid)
                && ctx.type_subst.values().any(|&t| matches!(*self.types.get(t), Ty::Struct(s) if Some(s) == f.recv))
            { EdgeKind::TypeDependent }
            else { EdgeKind::Call };
        self.apply_call(ctx, fid, kind);
        if let Some(vty) = self.map_entry_val(fid) && self.ty_has_no_empty(ctx.module, vty, &mut Vec::new()) {
            ctx.used_effects = ctx.used_effects.union(Effects::MEM);
        }
    }

    // A locally supplied callback pays only for its own invocations, never for
    // independent cleanup or another callback passed to the same adapter.
    pub(super) fn forwarded_effects(&self, caller: Option<FnId>, callee: usize) -> Effects {
        let Some(mut effects) = self.type_only.get(&callee).copied() else { return Effects::EMPTY };
        if self.owned.invoked.is_empty() { return effects; }
        let Some(args) = self.fn_type_subst.get(&FnId(callee as u32)) else { return effects };
        let inputs = caller.and_then(|id| self.fn_type_subst.get(&id));
        for &ty in args.values() {
            if let Ty::Struct(s) = *self.types.get(ty)
                && let Some(mask) = self.owned.invoked.get(&(callee, s))
                && !inputs.is_some_and(|ts| ts.values().any(|&t| t == ty))
            {
                effects = effects.diff(*mask);
            }
        }
        effects
    }

    pub(super) fn apply_call(&mut self, ctx: &mut FnCtx, fid: FnId, kind: EdgeKind) {
        self.effect_edge(ctx, fid, kind);
        let ci = fid.0 as usize;
        let all = self.fns[ci].effective_effects();
        if !ctx.type_subst.is_empty() && !ctx.in_probe {
            let derived = if kind == EdgeKind::TypeDependent { all } else { self.forwarded_effects(ctx.fn_id, ci) };
            ctx.type_effects = ctx.type_effects.union(if ctx.in_trust { derived.diff(Effects::MEM) } else { derived });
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
        if !only.is_empty() { self.type_only.insert(fi, only); }
        else if !self.type_only.is_empty() { self.type_only.remove(&fi); }
    }

    pub(super) fn propagate_effects(&mut self) {
        // Reuse the now drained type inference queue flags. An edge wakes
        // its caller even if only the type-dependent classification changed.
        self.dirty.fill(true);
        let mut pending = (0..self.fns.len()).collect::<std::collections::VecDeque<_>>();
        while let Some(fi) = pending.pop_front() {
            self.dirty[fi] = false;
            if self.eff_callees[fi].is_empty() { continue; }
            let prev = self.fns[fi].inferred_effects;
            let auto = self.type_only.get(&fi).copied().unwrap_or(Effects::EMPTY);
            let mono = self.fn_type_subst.contains_key(&FnId(fi as u32));
            let (mut all, mut plain) = (prev, prev.diff(auto));
            let mut changed = false;
            for i in 0..self.eff_callees[fi].len() {
                let (ci, trusted, kind) = self.eff_callees[fi][i];
                let mut ef = self.fns[ci].effective_effects();
                if trusted { ef = ef.diff(Effects::MEM); }
                all = all.union(ef);
                if !mono || ef.is_empty() { continue; }
                let direct = kind == EdgeKind::TypeDependent;
                let derived = if direct { ef } else {
                    Effects(ef.0 & self.forwarded_effects(Some(FnId(fi as u32)), ci).0)
                };
                plain = plain.union(ef.diff(derived));
                if !derived.is_empty() {
                    changed |= self.note_invocations(fi, ci, derived, direct);
                }
            }
            let only = if mono { all.diff(plain).diff(self.fns[fi].declared_effects) } else { auto };
            if !changed && all == prev && only == auto { continue; }
            if only != auto { self.type_only.insert(fi, only); }
            self.fns[fi].inferred_effects = all;
            self.queue_callers(fi, &mut pending);
        }
    }

    // Follow only calls that pass a private implementation's mem effect to the caller.
    fn len_hint(&self, root: usize) -> (&'static str, Option<Span>) {
        if self.len_sites.is_empty() { return ("", None); }
        let mut seen = super::fx::FxSet::default();
        let mut pending = std::collections::VecDeque::from([root]);
        seen.insert(root);
        while let Some(fi) = pending.pop_front() {
            if let Some(&(span, hint)) = self.len_sites.get(&fi) { return (hint, Some(span)); }
            let caller = FnId(fi as u32);
            // An adapter can pass a type-only effect to the caller that supplied
            // the callback. Prefer ordinary edges when they already require mem.
            let plain = self.fn_type_subst.contains_key(&caller)
                && self.type_only.get(&fi).is_none_or(|m| m.0 & Effects::MEM.0 == 0);
            for &(ci, trusted, kind) in self.eff_callees[fi].iter().rev() {
                let f = &self.fns[ci];
                if trusted || !f.is_private || f.inferred_effects.0 & Effects::MEM.0 == 0 { continue; }
                if plain && (kind == EdgeKind::TypeDependent || self.forwarded_effects(Some(caller), ci).0 & Effects::MEM.0 != 0) { continue; }
                if seen.insert(ci) { pending.push_back(ci); }
            }
        }
        ("", None)
    }

    pub(super) fn is_foreign_std_field_target(&self, arena: &crate::ast::Arena, from_mod: usize, mut target: super::ExprId) -> bool {
        for _ in 0..32 {
            match arena.get_expr(target).0 {
                Expr::Field { base, .. } => {
                    let bt = self.expr_ty[base.0 as usize];
                    if bt != super::fx::NO_TY && let Some((sid, _)) = self.types.struct_id_of(bt) && self.is_foreign_std_invariant(from_mod, sid) {
                        return true;
                    }
                    target = *base;
                }
                Expr::Index { base, .. } | Expr::Deref(base) | Expr::Cast { inner: base, .. } => target = *base,
                Expr::Ident(_) => return matches!(self.expr_res.get(&target), Some(super::ExprRes::WithField(_, sid, _)) if self.is_foreign_std_invariant(from_mod, *sid)),
                _ => return false,
            }
        }
        false
    }

    pub(super) fn note_std_recv_mem(&mut self, arena: &crate::ast::Arena, recv: super::ExprId, sc: &super::safety_state::SCtx) {
        if sc.in_trust { return; }
        if let Some(caller) = sc.auto.caller {
            let from_mod = self.fns[caller.0 as usize].module;
            if self.is_foreign_std_field_target(arena, from_mod, recv) {
                self.fns[caller.0 as usize].inferred_effects = self.fns[caller.0 as usize].inferred_effects.union(Effects::MEM);
                self.std_recv_mem_sites.entry(caller.0 as usize).or_insert(recv);
            }
        } else if let Some(gi) = sc.cur_global {
            let (gmod, gspan, gname, ginit) = {
                let g = &self.globals[gi];
                (g.module, g.span, g.name.clone(), g.init)
            };
            if self.is_foreign_std_field_target(arena, gmod, recv) {
                let origin = ginit.and_then(|e| self.blame_std_recv_in_expr(arena, gmod, e, recv));
                self.diags.error("E105", gspan, format!("global '{gname}' initializer performs disallowed effect(s): mem"));
                self.diags.items.last_mut().unwrap().origin = origin;
            }
        }
    }

    pub(super) fn check_std_recv_mem(&mut self, arena: &crate::ast::Arena, recv: super::ExprId, func: FnId, sum: &super::safety_sum::SafetySummaries, sc: &super::safety_state::SCtx, is_close: bool) {
        if sc.in_trust { return; }
        let fi = func.0 as usize;
        let f = &self.fns[fi];
        let eff = f.effective_effects().0;
        let mut_ret = ((sum.fn_ret_borrows[fi] | sum.fn_ret_arena[fi]) & 1 != 0)
            && super::safety_util::contains_mut_ptr(&self.types, f.ret, &mut Vec::new());
        let no_empty = self.types.struct_id_of(self.expr_ty[recv.0 as usize])
            .is_some_and(|(sid, _)| self.is_foreign_std_no_empty(usize::MAX, sid));
        let side_eff = eff & (Effects::IO.0 | Effects::NET.0 | Effects::SYNC.0) != 0;
        if is_close || self.writes_receiver(sum, func) || mut_ret || no_empty || side_eff {
            self.note_std_recv_mem(arena, recv, sc);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_std_iface_recv_mem(&mut self, arena: &crate::ast::Arena, recv: super::ExprId, iface: super::IfaceId, method: usize, sum: &super::safety_sum::SafetySummaries, sc: &super::safety_state::SCtx, is_close: bool) {
        if sc.in_trust { return; }
        let m = &self.types.ifaces[iface.0 as usize].methods[method];
        let mut_ret = self.iface_receiver(sum, iface, method, true)
            && super::safety_util::contains_mut_ptr(&self.types, m.ret, &mut Vec::new());
        let side_eff = m.effects.0 & (Effects::IO.0 | Effects::NET.0 | Effects::SYNC.0) != 0;
        if is_close || self.iface_receiver(sum, iface, method, false) || mut_ret || side_eff {
            self.note_std_recv_mem(arena, recv, sc);
        }
    }

    pub(super) fn report_effects(&mut self, arena: &crate::ast::Arena, ctx: &mut FnCtx) {
        let had_err = self.diags.has_errors();
        let prev_mem: Vec<bool> = if !self.globals.is_empty() && !had_err {
            self.fns.iter().map(|f| f.inferred_effects.0 & Effects::MEM.0 != 0).collect()
        } else { Vec::new() };
        self.propagate_effects();
        if !prev_mem.is_empty() && self.fns.iter().zip(prev_mem).any(|(f, had)| !had && f.inferred_effects.0 & Effects::MEM.0 != 0) {
            for gi in 0..self.globals.len() { self.check_global_init(arena, ctx, gi, true); }
        }
        for i in 0..self.diags.items.len() {
            if let Some(orig) = &self.diags.items[i].origin
                && orig.reason.is_empty()
                && let Some(tag) = orig.chain.first().and_then(|s| s.strip_prefix("#glob:"))
                && let Some((gis, bs)) = tag.split_once(':')
                && let (Ok(gi), Ok(bits)) = (gis.parse::<usize>(), bs.parse::<u16>())
                && let Some(init) = self.globals[gi].init
            {
                let mi = self.globals[gi].module;
                self.diags.items[i].origin = self.blame_global_effect(arena, mi, init, Effects(bits));
            }
        }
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
        let used = |fi: usize| self.fns[fi].inferred_effects.diff(self.type_only.get(&fi).copied().unwrap_or(Effects::EMPTY));
        let (uses, bad) = self.closure_bounds.resolve(&self.fns, &self.types, limits, used);
        for sid in bad {
            self.diags.error("E116", arena.get_stmt(sid).1, "incompatible branch types: closure effects differ");
        }
        let mut invalid = Vec::new();
        for (id, forbidden) in uses {
            if forbidden.is_empty() { continue; }
            let f = &self.fns[id.0 as usize];
            let miss = Effects(f.inferred_effects.0 & forbidden.0);
            if !miss.is_empty() { invalid.push((f.span, miss, id)); }
        }
        invalid.sort_unstable_by_key(|(span, miss, id)| (span.file, span.start, miss.0, id.0));
        invalid.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
        for (span, miss, id) in invalid {
            let origin = self.blame_fn_effect(arena, id.0 as usize, miss);
            self.diags.error("E105", span, format!("closure performs undeclared effect(s): {}", miss.format()));
            self.diags.items.last_mut().unwrap().origin = origin;
        }
        for (fid, ..) in &self.fn_bodies {
            let fi = fid.0 as usize;
            let f = &self.fns[fi];
            if f.is_private || f.is_test { continue; }
            let missing = Effects(used(fi).diff(f.declared_effects).0 & Effects::ENFORCED.0);
            if !missing.is_empty() {
                let effects = missing.format();
                let needs_mem = missing.0 & Effects::MEM.0 != 0;
                let (hint, site) = if needs_mem { self.len_hint(fi) } else { ("", None) };
                let origin = self.blame_fn_effect_with_len(arena, fi, missing, site);
                let name = f.display_name(&self.types);
                let suffix = f.name.find('$').map_or("", |i| &f.name[i..]);
                let name = name.strip_suffix(suffix).unwrap_or(&name);
                let msg = format!("function '{name}' performs undeclared effect(s): {effects}{hint}");
                if needs_mem {
                    self.diags.error("E105", f.span, msg);
                    let d = self.diags.items.last_mut().unwrap();
                    d.mutation = site;
                    d.origin = origin;
                    continue;
                }
                let (start, at) = self.header_ends.get(fi).copied().unwrap_or_default();
                let prefix = if start == at { " uses " } else { " " };
                super::sigs::emit_insert(self.sm, self.diags, "E105", f.span, msg, at, &format!("{prefix}{effects}"));
                self.diags.items.last_mut().unwrap().origin = origin;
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
