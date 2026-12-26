use super::call::{CallSite, ClosureArg};
use super::collect::Checker;
use super::fx::{FnCtx, FxMap, FxSet, NO_TY};
use super::*;

struct InferInput<'a> { arena: &'a Arena, tparams: &'a [String], params: &'a [Param], args: &'a [CallArg], arg_tys: &'a [TyId], ret_exp: Option<(&'a TypeExpr, TyId)> }

#[derive(Default)]
pub(super) struct Callbacks {
    probing: bool,
    void_call: Option<(FnId, ExprId)>,
    pending: FxSet<usize>,
    settled: Vec<bool>,
    globals: FxSet<(usize, usize)>,
}

impl Callbacks {
    fn settle(&mut self, i: usize) {
        if i >= self.settled.len() { self.settled.resize(i + 1, false); }
        self.settled[i] = true;
    }

    fn ready(&self, i: usize) -> bool { self.settled.get(i) == Some(&true) }

    // A discarded callback can create a cycle without affecting the result.
    pub(super) fn observe_tail(&mut self, fi: usize, arena: &Arena, body: &[StmtId]) {
        fn no_value(arena: &Arena, body: &[StmtId]) -> bool {
            let Some(&last) = body.last() else { return true };
            match arena.get_stmt(last).0 {
                Stmt::Expr(_) | Stmt::Match { .. } => false,
                Stmt::Trust { body, .. } => no_value(arena, body),
                Stmt::If { then_body, elifs, else_body, .. } => else_body.is_empty() ||
                    (no_value(arena, then_body) && elifs.iter().all(|(_, _, b)| no_value(arena, b)) && no_value(arena, else_body)),
                _ => true,
            }
        }
        if no_value(arena, body) { self.settle(fi); }
    }
}

impl Checker<'_> {
    // In a callback cycle a generic can discard its result before its
    // type arguments settle. Exclude blocks that could hide early returns.
    pub(super) fn note_void_call(&mut self, ctx: &FnCtx, call: &CallSite<'_>, fd: &FnDecl) {
        fn straight(a: &Arena, id: ExprId) -> bool {
            match a.get_expr(id).0 {
                Expr::Ident(_) | Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Str(_)
                | Expr::Char(_) | Expr::None | Expr::DotIdent(_) => true,
                Expr::Field { base, .. } => straight(a, *base),
                Expr::Call { callee, args, .. } => straight(a, *callee) && args.iter().all(|arg| straight(a, arg.value)),
                _ => false,
            }
        }
        let Some(owner) = ctx.fn_id else { return };
        if ctx.report || ctx.in_probe || !self.fns[owner.0 as usize].ret_inferred { return; }
        let a = call.arena;
        let void = match fd.ret {
            Some(TypeExpr::Void) => true,
            Some(_) => false,
            None => fd.reqs.is_empty() && fd.ens.is_empty() && fd.body.iter().enumerate().all(|(i, &s)| match a.get_stmt(s).0 {
                Stmt::Assign { target, value, .. } => straight(a, *target) && straight(a, *value),
                Stmt::DeclVar { value, .. } => value.is_none_or(|v| straight(a, v)),
                Stmt::Expr(e) if i + 1 < fd.body.len() => straight(a, *e),
                Stmt::Return(None) => true,
                _ => false,
            }),
        };
        if void && straight(a, call.id) { self.callbacks.void_call = Some((owner, call.id)); }
    }

    pub(super) fn global_ty(&mut self, ctx: &FnCtx, gid: GlobalId) -> TyId {
        let gi = gid.0 as usize;
        let ty = self.globals[gi].ty;
        if self.callbacks.probing && let Some(f) = ctx.fn_id && self.global_inferred[gi] && self.contains_void(ty) {
            self.callbacks.globals.insert((gi, f.0 as usize));
        }
        ty
    }

    pub(super) fn pending_callback(&mut self, fid: FnId) -> bool {
        let i = fid.0 as usize;
        let s = &self.fns[i];
        if !self.callbacks.probing || !s.ret_inferred || self.callbacks.ready(i) || !self.contains_void(s.ret) { return false; }
        self.callbacks.pending.insert(i);
        true
    }

    pub(super) fn fn_ptr_ty(&mut self, fid: FnId) -> TyId {
        if self.pending_callback(fid) { return self.types.void; }
        let s = &self.fns[fid.0 as usize];
        let (params, ret) = (s.params.iter().map(|p| p.1).collect(), s.ret);
        self.types.fn_ptr(params, ret)
    }

    #[inline]
    pub(super) fn record_caller(&mut self, ctx: &FnCtx, callee: FnId) {
        if !ctx.report && let Some(caller) = ctx.fn_id {
            self.link_caller(caller, callee);
        }
    }

    pub(super) fn link_caller(&mut self, caller: FnId, callee: FnId) {
        let list = &mut self.callers[callee.0 as usize];
        let id = caller.0;
        if list.last().is_none_or(|&last| last < id) { list.push(id); }
        else if list.last() != Some(&id) && let Err(i) = list.binary_search(&id) { list.insert(i, id); }
    }

    pub(super) fn queue_callers(&mut self, fi: usize, pending: &mut std::collections::VecDeque<usize>) {
        for &id in &self.callers[fi] {
            let caller = id as usize;
            if !self.dirty[caller] {
                self.dirty[caller] = true;
                pending.push_back(caller);
            }
        }
    }

    // Do not specialize a generic for fn() void until the producer settles.
    // Release leaf callbacks first, since a producer may itself consume one.
    fn resolve_callbacks(&mut self, pending: &mut std::collections::VecDeque<usize>) -> bool {
        if self.callbacks.pending.is_empty() { return false; }
        let mut wait: Vec<_> = self.callbacks.pending.iter().copied().filter(|&i| self.contains_void(self.fns[i].ret)).collect();
        if wait.is_empty() { return false; }
        wait.sort_unstable();
        if wait.len() > 1 {
            let mut blocked = vec![false; self.fns.len()];
            let mut stack = Vec::new();
            let mut visit = |i: usize, blocked: &mut [bool]| {
                stack.push(i);
                while let Some(k) = stack.pop() {
                    for &id in &self.callers[k] {
                        let c = id as usize;
                        if !std::mem::replace(&mut blocked[c], true) { stack.push(c); }
                    }
                }
            };
            for &(g, i) in &self.callbacks.globals {
                if self.contains_void(self.globals[g].ty) && !std::mem::replace(&mut blocked[i], true) {
                    visit(i, &mut blocked);
                }
            }
            let mut root = wait[0];
            for &i in &wait {
                if !blocked[i] { root = i; visit(i, &mut blocked); }
            }
            // In a cycle the last untouched root belongs to a source component.
            wait.retain(|&i| !blocked[i] || self.callbacks.ready(i));
            if wait.is_empty() { wait.push(root); }
        }
        for i in wait {
            self.callbacks.pending.remove(&i);
            self.callbacks.settle(i);
            self.queue_callers(i, pending);
        }
        true
    }

    // Recheck only users of a changed signature. Newly instantiated functions
    // run in declaration order. Global initializers and extern contracts have
    // no caller ID, so revisit them after the function queue settles.
    pub(super) fn infer_bodies(&mut self, arena: &mut Arena, ctx: &mut FnCtx, start: usize) -> Result<(), Span> {
        self.callbacks.probing = true;
        let ng = self.globals.len();
        let roots = start == 0 && (ng != 0 || self.externs.iter().any(|e| !e.reqs.is_empty() || !e.ens.is_empty()));
        let mut revisions = vec![0; ng + self.fns.len()];
        let mut pending = std::collections::VecDeque::new();
        let mut next = start;
        loop {
            let mut changed = false;
            for gi in 0..if roots { ng } else { 0 } {
                let update = self.check_global_init(arena, ctx, gi, false);
                self.flush_pending_mono(arena);
                let desugared = self.flush_iter_desugars(arena);
                if update || !desugared.is_empty() {
                    self.record_revision(&mut revisions, gi, self.globals[gi].span)?;
                    changed = true;
                }
            }
            if changed && next != 0 {
                self.dirty.fill(true);
                next = 0;
            }
            if roots { self.check_extern_contracts(arena, ctx, false); }
            while next < self.fn_bodies.len() || !pending.is_empty() {
                let fi = if next < self.fn_bodies.len() {
                    next += 1;
                    next - 1
                } else {
                    pending.pop_front().unwrap()
                };
                self.dirty[fi] = false;
                self.maybe_expand_reflect(arena, fi);
                let update = self.check_fn(arena, ctx, fi, false);
                if let Some((owner, id)) = self.callbacks.void_call.take() {
                    let (fid, _, reqs, ens, body) = &self.fn_bodies[fi];
                    if owner == *fid && reqs.is_empty() && ens.is_empty() && let [s] = &body[..]
                        && matches!(arena.get_stmt(*s).0, Stmt::Expr(e) | Stmt::Return(Some(e)) if *e == id)
                    { self.callbacks.settle(owner.0 as usize); }
                }
                self.flush_pending_mono(arena);
                let desugared = self.flush_iter_desugars(arena);
                if !desugared.is_empty() {
                    if !self.dirty[fi] { self.dirty[fi] = true; pending.push_back(fi); }
                    for owner in desugared.into_iter().flatten() {
                        let oi = owner.0 as usize;
                        if oi < next && !self.dirty[oi] { self.dirty[oi] = true; pending.push_back(oi); }
                    }
                }
                if !update { continue; }
                self.record_revision(&mut revisions, ng + fi, self.fns[fi].span)?;
                changed = true;
                self.queue_callers(fi, &mut pending);
            }
            if roots && changed { continue; }
            if !self.resolve_callbacks(&mut pending) {
                self.callbacks = Callbacks::default();
                return Ok(());
            }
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

    pub(super) fn infer_call_targs(&mut self, ctx: &mut FnCtx, tparams: &[String], (module, params): (usize, &[Param]), call: &CallSite<'_>, ret: Option<&TypeExpr>, preset: &mut FxMap<String, TyId>) -> Option<Vec<TyId>> {
        if !call.type_args.is_empty() {
            return Some(call.type_args.iter().map(|te| self.resolve_type_ctx(call.arena, ctx, te, call.span)).collect());
        }
        let (sr, sp, se, ser) = (ctx.report, ctx.in_probe, ctx.used_effects, ctx.raised_errs.clone());
        let sec = ctx.fn_id.map(|f| self.eff_callees[f.0 as usize].len());
        (ctx.report, ctx.in_probe) = (false, true);
        let mut arg_tys = vec![self.types.error; call.args.len()];
        let mut has_lam = false;
        let mut pending = false;
        // Explicit move parameters can constrain peers. With no parameters, wait for a result hint.
        let deferred = |id| matches!(call.arena.get_expr(id).0, Expr::Lambda { move_captures, params, .. }
            if !*move_captures || params.is_empty() || params.iter().any(|p| p.ty.is_none()));
        for (i, a) in call.args.iter().enumerate() {
            if deferred(a.value) { has_lam = true; }
            else {
                arg_tys[i] = self.check_expr(call.arena, ctx, a.value, None);
                pending |= self.contains_void(arg_tys[i]);
            }
        }
        if has_lam && !pending {
            let inp = InferInput { arena: call.arena, tparams, params, args: call.args, arg_tys: &arg_tys, ret_exp: ret.zip(call.expected) };
            self.infer_type_args(ctx, &inp, preset, call.literal_hint);
            for (i, a) in call.args.iter().enumerate() {
                if !deferred(a.value) { continue; }
                let pidx = a.name.as_ref().and_then(|an| params.iter().position(|p| p.name == *an)).unwrap_or(i);
                let hint = params.get(pidx).and_then(|p| self.resolve_fnptr_hint(call.arena, (module, tparams), &p.ty, preset, call.span));
                arg_tys[i] = self.check_expr(call.arena, ctx, a.value, hint);
                pending |= self.contains_void(arg_tys[i]);
            }
        }
        if !pending {
            for (i, (arg, &ty)) in call.args.iter().zip(&arg_tys).enumerate() {
                let Ty::Struct(sid) = *self.types.get(ty) else { continue };
                let Some(invoke) = self.types.owned_invoke(sid) else { continue };
                let slot = arg.name.as_ref().and_then(|n| params.iter().position(|p| p.name == *n)).unwrap_or(i);
                if matches!(params.get(slot).map(|p| &p.ty), Some(TypeExpr::Closure { owned: true, ret: Some(_), .. })) {
                    self.record_caller(ctx, invoke);
                    pending |= self.pending_callback(invoke);
                }
            }
        }
        (ctx.report, ctx.in_probe, ctx.used_effects, ctx.raised_errs) = (sr, sp, se, ser);
        if let (Some(f), Some(len)) = (ctx.fn_id, sec) { self.eff_callees[f.0 as usize].truncate(len); }
        if pending {
            if sr {
                for a in call.args {
                    if !deferred(a.value) {
                        self.check_expr(call.arena, ctx, a.value, None);
                    }
                }
                self.value_error(ctx, call.span);
            }
            return None;
        }
        let inp = InferInput { arena: call.arena, tparams, params, args: call.args, arg_tys: &arg_tys, ret_exp: ret.zip(call.expected) };
        self.infer_type_args(ctx, &inp, preset, call.literal_hint);
        Some(tparams.iter().map(|tp| {
            preset.get(tp).copied().unwrap_or_else(|| self.slot_default(&inp, module, tp))
        }).collect())
    }

    // Never visit another call or default while inferring a template.
    fn default_atom(&self, arena: &Arena, module: usize, id: ExprId) -> Option<TyId> {
        let (mi, n) = match arena.get_expr(id).0 {
            Expr::Str(_) => return Some(self.types.str_),
            Expr::Bool(_) => return Some(self.types.bool_),
            Expr::Float(_) => return Some(self.types.f64_),
            Expr::Unary { op: UnOp::Neg, inner } => return match arena.get_expr(*inner).0 {
                Expr::Int(v) if *v != 0 => Some(self.types.i64_),
                Expr::Float(_) => Some(self.types.f64_),
                _ => None,
            },
            Expr::Ident(n) if self.has_value(module, n) => (module, n),
            Expr::Ident(n) => (self.find_imported_mod_ro(module, n, Self::has_value).ok()??, n),
            // Type properties and .len can shadow a module with the same name.
            Expr::Field { base, name } if name != "len" && !super::reflect::is_any_type_prop(name) => {
                let Expr::Ident(m) = arena.get_expr(*base).0 else { return None };
                (self.lookup_member_mod(module, m, name)?, name)
            }
            _ => return None,
        };
        let &(ty, _, _) = self.consts[mi].get(n)?;
        if self.hidden(module, mi, n) || self.types.can_widen(ty, self.types.u64_) { return None; }
        // Preserve the historical uint fallback for nonnegative untyped values, including -0.
        (!self.const_untyped[mi].get(n).is_some_and(|v| v.fits(64, false))).then_some(ty)
    }

    // An omitted argument is a last resort, after the caller and its result.
    fn slot_default(&self, inp: &InferInput<'_>, module: usize, name: &str) -> TyId {
        if inp.args.len() >= inp.params.len() { return self.types.u64_; }
        for (i, p) in inp.params.iter().enumerate() {
            let Some(id) = p.default else { continue };
            let mut ty = &p.ty;
            while let TypeExpr::Opt(inner) = ty { ty = inner; }
            if !matches!(ty, TypeExpr::Named(n) if n == name) { continue; }
            if inp.args.iter().enumerate().any(|(j, a)| a.name.as_ref().map_or(i == j, |k| k == &p.name)) { continue; }
            if let Some(t) = self.default_atom(inp.arena, module, id) { return t; }
        }
        self.types.u64_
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

    pub(super) fn check_initializer(&mut self, arena: &Arena, ctx: &mut FnCtx, value: ExprId, expected: Option<TyId>, span: Span) {
        let ty = self.check_expr(arena, ctx, value, expected);
        if let Some(to) = expected {
            self.closure_use(arena, ctx, value, ty, Some(to), None);
            self.check_compat_expr(arena, ctx, value, ty, to, span);
        }
    }

    pub(super) fn check_argument(&mut self, arena: &Arena, ctx: &mut FnCtx, value: ExprId, (ty, want): (TyId, TyId), param: Option<ClosureArg>, site: Option<super::compat::ArgSite<'_>>) {
        let (expr, span) = arena.get_expr(value);
        if ctx.report && self.contains_void(ty) {
            self.value_error(ctx, span);
        } else if ctx.report && self.is_format_view_ty(want) && ty != want && matches!(expr, Expr::FStr(_))
            && matches!(self.types.get(ty), Ty::Struct(s) if self.is_str_buf(*s))
        {
            self.diags.error("E116", span, super::fstr::FORMAT_MISMATCH);
        } else {
            self.closure_use(arena, ctx, value, ty, Some(want), param);
            self.check_compat_at(arena, ctx, value, (ty, want), span, site);
        }
    }

    fn infer_type_args(&self, ctx: &FnCtx, inp: &InferInput<'_>, out: &mut FxMap<String, TyId>, literal_hint: bool) {
        let context = literal_hint && inp.ret_exp.is_some();
        let mut delayed = false;
        for literals in [false, true] {
            if literals && !delayed { break; }
            for (i, (a, &at)) in inp.args.iter().zip(inp.arg_tys).enumerate() {
                let expr = inp.arena.get_expr(a.value).0;
                let lit = matches!(expr, Expr::Int(_) | Expr::Float(_) | Expr::None);
                if lit && !literals { delayed = true; continue; }
                let hintable = context && (matches!(self.types.get(at), Ty::Closure { .. })
                    || match expr {
                        Expr::Ident(_) | Expr::Field { .. } | Expr::Unary { op: UnOp::Neg, .. } =>
                            matches!(self.rank(inp.arena, ctx, a.value), super::numeric::Rank::Positive | super::numeric::Rank::Negative | super::numeric::Rank::Float),
                        Expr::Binary { .. } => self.rank(inp.arena, ctx, a.value) == super::numeric::Rank::Float,
                        _ => false,
                    });
                if literals && !lit && !hintable { continue; }
                let pidx = a.name.as_ref().and_then(|an| inp.params.iter().position(|p| p.name == *an)).unwrap_or(i);
                let Some(p) = inp.params.get(pidx) else { continue };
                if context && (lit || hintable) && self.infer_hint(inp, &p.ty, at, out, literals) {
                    delayed = true;
                } else if lit == literals {
                    self.match_type_expr(inp.tparams, &p.ty, at, out);
                }
            }
        }
        if let Some((rte, exp)) = inp.ret_exp { self.match_type_expr(inp.tparams, rte, exp, out); }
    }

    // Keep an already compatible default. Otherwise let typed arguments bind
    // the slot before using the destination for a literal or closure.
    fn infer_hint(&self, inp: &InferInput<'_>, pt: &TypeExpr, at: TyId, out: &mut FxMap<String, TyId>, apply: bool) -> bool {
        let Some((mut ret, mut exp)) = inp.ret_exp else { return false };
        let (pt, raw) = match (pt, self.types.get(at)) {
            (TypeExpr::Opt(p), Ty::Opt(t)) => (p.as_ref(), *t),
            _ => (pt, at),
        };
        let TypeExpr::Named(name) = pt else { return false };
        if out.contains_key(name) || !inp.tparams.contains(name) { return false; }
        while let (TypeExpr::Opt(r), Ty::Opt(t)) = (ret, self.types.get(exp)) { ret = r; exp = *t; }
        let hint = if let TypeExpr::Named(n) = ret {
            if n != name || self.types.can_widen(raw, exp) { return false; }
            if self.types.is_opt(at) { exp } else { self.types.unwrap_opts(exp) }
        } else {
            let mut hints = FxMap::default();
            self.match_type_expr(inp.tparams, ret, self.types.unwrap_opts(exp), &mut hints);
            let Some(&t) = hints.get(name) else { return false };
            t
        };
        let inner = self.types.unwrap_opts(hint);
        let fits = if matches!(self.types.get(raw), Ty::Closure { .. }) {
            matches!(ret, TypeExpr::Generic { .. }) && matches!(self.types.get(hint), Ty::Closure { .. }) && self.types.can_widen(raw, hint)
        } else if self.types.is_opt(at) { !self.types.is_opt(raw) || self.types.is_opt(hint) }
            else { self.types.is_float(inner) || (self.types.is_int(inner) && self.types.is_int(raw)) };
        if !fits || hint == raw || hint == self.types.void || hint == self.types.error { return false; }
        if apply { out.insert(name.clone(), hint); }
        true
    }

    fn match_type_expr(&self, tparams: &[String], pat: &TypeExpr, actual: TyId, out: &mut FxMap<String, TyId>) {
        if actual == NO_TY || actual == self.types.error { return; }
        let actual = if let TypeExpr::Closure { owned: true, params, ret, .. } = pat {
            if let Some(sig) = self.types.erased_signature(actual) { sig } else {
                let Ty::Struct(sid) = *self.types.get(actual) else { return };
                let Some(id) = self.types.owned_invoke(sid) else { return };
                let f = &self.fns[id.0 as usize];
                for (p, &(_, t, _)) in params.iter().zip(&f.params) { self.match_type_expr(tparams, p, t, out); }
                if let Some(r) = ret && f.ret != self.types.void { self.match_type_expr(tparams, r, f.ret, out); }
                return;
            }
        } else { actual };
        match (pat, self.types.get(actual)) {
            (TypeExpr::Named(n), _) if tparams.iter().any(|p| p == n) => { out.entry(n.clone()).or_insert(actual); }
            (TypeExpr::Ptr { inner: pi, .. }, Ty::Ptr { inner: ai, .. })
            | (TypeExpr::Slice { inner: pi, .. }, Ty::Slice { inner: ai, .. } | Ty::Array { inner: ai, .. })
            | (TypeExpr::Array { inner: pi, .. }, Ty::Array { inner: ai, .. })
            | (TypeExpr::Opt(pi), Ty::Opt(ai)) => self.match_type_expr(tparams, pi, *ai, out),
            (TypeExpr::Slice { inner: pi, .. }, Ty::Str | Ty::Bytes) => self.match_type_expr(tparams, pi, self.types.u8_, out),
            (TypeExpr::Slice { is_const: true, inner: pi }, _) if let Some((_, _, elem)) = self.vec_buf_elem(actual) =>
                self.match_type_expr(tparams, pi, elem, out),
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
            | (TypeExpr::Closure { params: pp, ret: pr, .. }, Ty::Closure { params: ap, ret: ar, .. })
            | (TypeExpr::Closure { params: pp, ret: pr, owned: false, .. }, Ty::FnPtr { params: ap, ret: ar }) => {
                for (p, &a) in pp.iter().zip(ap) { self.match_type_expr(tparams, p, a, out); }
                if let Some(r) = pr { self.match_type_expr(tparams, r, *ar, out); }
            }
            (TypeExpr::Tuple(pe), Ty::Struct(sid))
                if self.types.structs[sid.0 as usize].name.starts_with("__tup$")
                    && pe.len() == self.types.structs[sid.0 as usize].fields.len() =>
                for (p, f) in pe.iter().zip(&self.types.structs[sid.0 as usize].fields) { self.match_type_expr(tparams, p, f.ty, out); },
            _ => {}
        }
    }
}
