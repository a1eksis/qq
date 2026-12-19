use super::call::CallSite;
use super::collect::Checker;
use super::fx::{FnCtx, FxMap, NO_TY};
use super::*;

struct InferInput<'a> { arena: &'a Arena, tparams: &'a [String], params: &'a [Param], args: &'a [CallArg], arg_tys: &'a [TyId], ret_exp: Option<(&'a TypeExpr, TyId)> }

impl Checker<'_> {
    // Recheck only users of a changed signature. Newly instantiated functions
    // run in declaration order. Global initializers and extern contracts have
    // no caller ID, so revisit them after the function queue settles.
    pub(super) fn infer_bodies(&mut self, arena: &mut Arena, ctx: &mut FnCtx) -> Result<(), Span> {
        let ng = self.globals.len();
        let roots = ng != 0 || self.externs.iter().any(|e| !e.reqs.is_empty() || !e.ens.is_empty());
        let mut revisions = vec![0; ng + self.fns.len()];
        let mut pending = std::collections::VecDeque::new();
        let mut next = 0;
        loop {
            let mut changed = false;
            for gi in 0..ng {
                let update = self.check_global_init(arena, ctx, gi, false);
                self.flush_pending_mono(arena);
                if update {
                    self.record_revision(&mut revisions, gi, self.globals[gi].span)?;
                    changed = true;
                }
            }
            if changed && next != 0 {
                self.dirty.fill(true);
                next = 0;
            }
            self.check_extern_contracts(arena, ctx, false);
            while next < self.fn_bodies.len() || !pending.is_empty() {
                let fi = if next < self.fn_bodies.len() {
                    next += 1;
                    next - 1
                } else {
                    pending.pop_front().unwrap()
                };
                self.dirty[fi] = false;
                let update = self.check_fn(arena, ctx, fi, false);
                self.flush_pending_mono(arena);
                if !update { continue; }
                self.record_revision(&mut revisions, ng + fi, self.fns[fi].span)?;
                changed = true;
                for &id in &self.callers[fi] {
                    let caller = id as usize;
                    if !self.dirty[caller] {
                        self.dirty[caller] = true;
                        pending.push_back(caller);
                    }
                }
            }
            if !roots || !changed { return Ok(()); }
        }
    }

    // Limit revisions of one declaration, not the length of an inference
    // chain. Generated cleanup helpers have fixed signatures and add no fuel.
    fn record_revision(&self, revisions: &mut Vec<usize>, index: usize, span: Span) -> Result<(), Span> {
        let n = self.globals.len() + self.fns.len();
        if revisions.len() < n { revisions.resize(n, 0); }
        revisions[index] += 1;
        if revisions[index] > n - self.drops.helpers.len() { return Err(span); }
        Ok(())
    }

    pub(super) fn infer_call_targs(&mut self, ctx: &mut FnCtx, tparams: &[String], params: &[Param], call: &CallSite<'_>, ret: Option<&TypeExpr>, preset: &mut FxMap<String, TyId>) -> Option<Vec<TyId>> {
        if !call.type_args.is_empty() {
            return Some(call.type_args.iter().map(|te| self.resolve_type_ctx(ctx, te, call.span)).collect());
        }
        let (sr, sp, se, ser, stb) = (ctx.report, ctx.in_probe, ctx.used_effects, ctx.raised_errs.clone(), ctx.trust_blocks);
        let sec = ctx.fn_id.map(|f| self.eff_callees[f.0 as usize].len());
        (ctx.report, ctx.in_probe) = (false, true);
        let mut arg_tys = vec![self.types.error; call.args.len()];
        let mut has_lam = false;
        let mut pending = false;
        for (i, a) in call.args.iter().enumerate() {
            if matches!(call.arena.get_expr(a.value).0, Expr::Lambda { .. }) { has_lam = true; }
            else {
                arg_tys[i] = self.check_expr(call.arena, ctx, a.value, None);
                pending |= !sr && self.contains_void(arg_tys[i]);
            }
        }
        if has_lam && !pending {
            let inp = InferInput { arena: call.arena, tparams, params, args: call.args, arg_tys: &arg_tys, ret_exp: ret.zip(call.expected) };
            self.infer_type_args(&inp, preset);
            for (i, a) in call.args.iter().enumerate() {
                if !matches!(call.arena.get_expr(a.value).0, Expr::Lambda { .. }) { continue; }
                let pidx = a.name.as_ref().and_then(|an| params.iter().position(|p| p.name == *an)).unwrap_or(i);
                let hint = params.get(pidx).and_then(|p| self.resolve_fnptr_hint(ctx, &p.ty, preset, call.span));
                arg_tys[i] = self.check_expr(call.arena, ctx, a.value, hint);
            }
        }
        (ctx.report, ctx.in_probe, ctx.used_effects, ctx.raised_errs, ctx.trust_blocks) = (sr, sp, se, ser, stb);
        if let (Some(f), Some(len)) = (ctx.fn_id, sec) { self.eff_callees[f.0 as usize].truncate(len); }
        if pending { return None; }
        let inp = InferInput { arena: call.arena, tparams, params, args: call.args, arg_tys: &arg_tys, ret_exp: ret.zip(call.expected) };
        self.infer_type_args(&inp, preset);
        Some(tparams.iter().map(|tp| preset.get(tp).copied().unwrap_or(self.types.u64_)).collect())
    }

    // Unresolved results are provisionally void. Preserve that marker through
    // projections. Other errors can still resolve with a contextual type.
    pub(super) fn failed_projection(&self, ctx: &FnCtx, base: TyId) -> TyId {
        if !ctx.report && base == self.types.void { base } else { self.types.error }
    }

    pub(super) fn value_error(&mut self, ctx: &FnCtx, span: Span) -> TyId {
        if !ctx.report { return self.types.void; }
        self.diags.error("E116", span, "expression must produce a value");
        self.types.error
    }

    // Arrays and tuples infer their components from expressions. Leave
    // declared fields, pointees and callback results alone.
    pub(super) fn contains_void(&self, ty: TyId) -> bool {
        fn visit(types: &TypeArena, mut ty: TyId, seen: &mut Vec<StructId>) -> bool {
            while let Ty::Array { inner, .. } = *types.get(ty) { ty = inner; }
            let Ty::Struct(id) = *types.get(ty) else { return ty == types.void };
            let s = &types.structs[id.0 as usize];
            if !s.name.starts_with("__tup$") || seen.contains(&id) { return false; }
            seen.push(id);
            s.fields.iter().any(|f| visit(types, f.ty, seen))
        }
        visit(&self.types, ty, &mut Vec::new())
    }

    pub(super) fn check_argument(&mut self, ctx: &FnCtx, value: ExprId, ty: TyId, want: TyId, span: Span) {
        if ctx.report && self.contains_void(ty) {
            self.value_error(ctx, span);
        } else {
            self.check_compat_expr(ctx, value, ty, want, span);
        }
    }

    fn infer_type_args(&self, inp: &InferInput<'_>, out: &mut FxMap<String, TyId>) {
        for want_lit in [false, true] {
            for (i, (a, &at)) in inp.args.iter().zip(inp.arg_tys).enumerate() {
                let is_lit = matches!(inp.arena.get_expr(a.value).0, Expr::Int(_) | Expr::Float(_) | Expr::None);
                if is_lit != want_lit { continue; }
                let pidx = a.name.as_ref().and_then(|an| inp.params.iter().position(|p| p.name == *an)).unwrap_or(i);
                if let Some(p) = inp.params.get(pidx) { self.match_type_expr(inp.tparams, &p.ty, at, out); }
            }
        }
        if let Some((rte, exp)) = inp.ret_exp { self.match_type_expr(inp.tparams, rte, exp, out); }
    }

    fn match_type_expr(&self, tparams: &[String], pat: &TypeExpr, actual: TyId, out: &mut FxMap<String, TyId>) {
        if actual == NO_TY || actual == self.types.error { return; }
        match (pat, self.types.get(actual)) {
            (TypeExpr::Named(n), _) if tparams.iter().any(|p| p == n) => { out.entry(n.clone()).or_insert(actual); }
            (TypeExpr::Ptr { inner: pi, .. }, Ty::Ptr { inner: ai, .. })
            | (TypeExpr::Slice(pi), Ty::Slice(ai) | Ty::Array { inner: ai, .. })
            | (TypeExpr::Array { inner: pi, .. }, Ty::Array { inner: ai, .. })
            | (TypeExpr::Opt(pi), Ty::Opt(ai)) => self.match_type_expr(tparams, pi, *ai, out),
            (TypeExpr::Slice(pi), Ty::Str | Ty::Bytes) => self.match_type_expr(tparams, pi, self.types.u8_, out),
            (TypeExpr::Generic { name, args, .. }, ty) => {
                let origin = match ty {
                    Ty::Struct(s) => &self.types.structs[s.0 as usize].generic_origin,
                    Ty::Enum(e) => &self.types.enums[e.0 as usize].generic_origin,
                    _ => return,
                };
                if let Some((_, tn, aa)) = origin && tn == name {
                    for (p, &a) in args.iter().zip(aa) { self.match_type_expr(tparams, p, a, out); }
                }
            }
            (TypeExpr::FnPtr { params: pp, ret: pr }, Ty::FnPtr { params: ap, ret: ar })
            | (TypeExpr::Closure { params: pp, ret: pr, .. }, Ty::Closure { params: ap, ret: ar, .. }) => {
                for (p, &a) in pp.iter().zip(ap) { self.match_type_expr(tparams, p, a, out); }
                if let Some(r) = pr { self.match_type_expr(tparams, r, *ar, out); }
            }
            (TypeExpr::Tuple(pe), Ty::Struct(sid)) if self.types.structs[sid.0 as usize].name.starts_with("__tup$") =>
                for (p, f) in pe.iter().zip(&self.types.structs[sid.0 as usize].fields) { self.match_type_expr(tparams, p, f.ty, out); },
            _ => {}
        }
    }
}
