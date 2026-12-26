//! Contextual erasure of a move closure. Each public signature owns a private
//! dispatch table shape. Only the pack site depends on the concrete environment.
use super::collect::Checker;
use super::fx::{FnCtx, FxMap, FxSet, MODE_CALLEE, MODE_DISCARD, MODE_STMT};
use super::*;

#[derive(Clone, Copy)]
pub(super) enum Helper {
    Dispatch(StructId, usize),
    Invoke(FnId),
    Destroy(TyId, Option<FnId>),
    Pack(FnId, FnId),
    FnThunk(FnId),
}

pub(super) type Bound = (Span, FnId, Option<FnId>, Effects);

pub(super) fn retention_message(cleanup: bool) -> &'static str {
    if cleanup { "OwnedFn cleanup cannot store a reference to its environment in a global" }
    else { "OwnedFn invocation cannot store or return a reference to its environment" }
}

#[derive(Default)]
pub(super) struct Erased {
    signatures: FxMap<TyId, TyId>,
    pending: Vec<StructId>,
    pub(super) private_targets: FxMap<TyId, Effects>,
    adapters: FxMap<(TyId, TyId), FnId>,
    pub(super) sites: FxSet<ExprId>,
    pub(super) bounds: Vec<Bound>,
    pub(super) generated: FxSet<FnId>,
    pub(super) bodies: Vec<(FnId, Helper)>,
    pub(super) conversions: Vec<(ExprId, TyId, FnId)>,
    fn_thunks: FxMap<(FnId, TyId), FnId>,
    pub(super) fn_sites: FxMap<ExprId, FnId>,
    pub(super) fn_bounds: FxMap<ExprId, (Span, FnId, Effects)>,
}

impl Checker<'_> {
    pub(super) fn erased_type(&mut self, mi: usize, sig: TyId, span: Span, report: bool) -> TyId {
        if let Some(&ty) = self.erased.signatures.get(&sig) { return ty; }
        let Ty::Closure { mut params, ret, effects } = self.types.get(sig).clone() else { unreachable!() };
        if params.contains(&self.types.error) || ret == self.types.error { return self.types.error; }
        if params.iter().any(|&t| self.contains_void(t)) {
            if report { self.diags.error("E116", span, "OwnedFn parameters must have a value type"); }
            return self.types.error;
        }
        // Indirect call summaries group targets by function pointer type. Keep
        // different effect sets and zero-argument invokes distinct from cleanup.
        let mut marker = |purpose| {
            let s = self.push_struct_shell(mi, format!("__{purpose}${}", sig.0), false, None, span);
            let ty = self.types.intern(Ty::Struct(s));
            self.types.ptr(false, ty)
        };
        params.insert(0, marker("invoke"));
        let destroy = marker("destroy");
        let fields = [
            ("env", self.types.ptr(false, self.types.u8_)),
            ("invoke", self.types.fn_ptr(params, ret)),
            ("destroy", self.types.fn_ptr(vec![destroy], self.types.void)),
        ];
        self.erased.private_targets.extend([(fields[1].1, effects), (fields[2].1, effects)]);
        let sid = self.push_struct_shell(mi, format!("__erased${}", sig.0), false, None, span);
        let info = &mut self.types.structs[sid.0 as usize];
        info.erased_signature = Some(sig);
        info.fields = fields.into_iter().map(|(name, ty)| StructFieldInfo { name: name.into(), ty, offset: 0 }).collect();
        let ty = self.layout_inline_record(sid);
        self.erased.signatures.insert(sig, ty);
        self.erased.pending.push(sid);
        ty
    }

    // Type resolution can run while the enclosing signature has a reserved ID.
    // Register methods only once it is safe to append to the function table.
    pub(super) fn prepare_erased(&mut self) {
        for sid in std::mem::take(&mut self.erased.pending) {
            let ty = self.types.intern(Ty::Struct(sid));
            self.types.ptr(false, ty);
            let sig = self.types.structs[sid.0 as usize].erased_signature.unwrap();
            let Ty::Closure { params, ret, effects } = self.types.get(sig).clone() else { unreachable!() };
            let invoke = self.erased_helper(sid, "__invoke$", params, ret, effects, Helper::Dispatch(sid, 1));
            self.types.structs[sid.0 as usize].owned_invoke = Some(invoke);
            let close = self.erased_helper(sid, "close", vec![], self.types.void,
                effects.union(Effects::ALLOC), Helper::Dispatch(sid, 2));
            self.method_map[sid.0 as usize].insert("close".into(), close);
        }
    }

    fn erased_helper(&mut self, sid: StructId, name: &str, params: Vec<TyId>, ret: TyId,
                     effects: Effects, helper: Helper) -> FnId {
        let ctx = FnCtx { module: self.types.structs[sid.0 as usize].module, ..Default::default() };
        let span = self.struct_spans[sid.0 as usize];
        let params = params.into_iter().enumerate().map(|(i, t)| (format!("p${i}"), t, false)).collect();
        let name = if matches!(helper, Helper::Dispatch(..)) { name.into() } else { format!("{name}{}", self.fns.len()) };
        let id = self.register_lambda(&ctx, &[], span, name, params, Some(ret));
        let f = &mut self.fns[id.0 as usize];
        if matches!(helper, Helper::Dispatch(..)) { f.recv = Some(sid); }
        f.inferred_effects = effects;
        self.erased.generated.insert(id);
        self.erased.bodies.push((id, helper));
        id
    }

    pub(super) fn erase_value(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, from: TyId,
                              expected: Option<TyId>, mode: u8) -> TyId {
        if self.erased.signatures.is_empty() || mode & (MODE_CALLEE | MODE_DISCARD | MODE_STMT | super::expr::MODE_PEER) != 0
            || self.expr_has_err[id.0 as usize]
        { return from; }
        let Some(to) = expected else { return from };
        if from == to || self.types.erased_signature(to).is_none() || self.types.erased_signature(from).is_some() { return from; }
        let (Ty::Struct(src), Ty::Struct(dst)) = (self.types.get(from), self.types.get(to)) else { return from };
        let (src, dst) = (*src, *dst);
        let Some(invoke) = self.types.owned_invoke(src) else { return from };
        self.record_caller(ctx, invoke);
        ctx.used_effects = ctx.used_effects.union(Effects::ALLOC);
        if !ctx.report || !self.erased.sites.insert(id) { return to; }

        self.prepare_erased();
        let span = arena.get_expr(id).1;
        let f = &self.fns[invoke.0 as usize];
        // Recover with the expected type. An exiting sibling arm must not turn the value into void.
        if f.fallible || !f.errs.is_empty() {
            self.diags.error("E116", span, "cannot convert a fallible move closure to OwnedFn (handle errors inside the closure)");
            return to;
        }
        let interface = &self.fns[self.types.owned_invoke(dst).unwrap().0 as usize];
        if f.ret != interface.ret || f.params.iter().map(|p| p.1).ne(interface.params.iter().map(|p| p.1)) {
            self.diags.error("E116", span, format!("move closure signature does not match '{}'", self.types.display(to)));
            return to;
        }
        let effects = interface.effective_effects();
        let close = self.lookup_close_fn(arena, from, span, true);
        self.erased.bounds.push((span, invoke, close, effects));
        let pack = if let Some(&fid) = self.erased.adapters.get(&(from, to)) { fid } else {
            let thunk = |c: &mut Self, slot: usize, name: &str, ef, kind| {
                let ty = c.types.structs[dst.0 as usize].fields[slot].ty;
                let Ty::FnPtr { params, ret } = c.types.get(ty).clone() else { unreachable!() };
                c.erased_helper(src, name, params, ret, ef, kind)
            };
            let call = thunk(self, 1, "__call$", effects, Helper::Invoke(invoke));
            let drop = thunk(self, 2, "__free$", effects.union(Effects::ALLOC), Helper::Destroy(from, close));
            let pack = self.erased_helper(src, "__pack$", vec![from], to, Effects::ALLOC, Helper::Pack(call, drop));
            self.erased.adapters.insert((from, to), pack);
            pack
        };
        self.erased.conversions.push((id, from, pack));
        to
    }

    // The allocation dies with its erased owner, even when the caller only
    // forwards that owner or the factory has no consumers in this compilation.
    pub(super) fn check_erased_retention(&mut self, sum: &super::safety_sum::SafetySummaries) {
        for &(span, invoke, close, _) in &self.erased.bounds {
            for (cleanup, method) in [(false, Some(invoke)), (true, close)] {
                let Some(f) = method else { continue };
                let i = f.0 as usize;
                let to_arg = |rows: &[u64]| rows.iter().skip(1).any(|row| row & 1 != 0);
                if (sum.fn_ret_borrows[i] | sum.fn_ret_arena[i]) & 1 != 0 || sum.stores_to_global(f, 0)
                    || to_arg(&sum.fn_stores_arg[i]) || to_arg(&sum.fn_stores_arena[i]) || to_arg(&sum.fn_callback_args[i])
                {
                    self.diags.error("E122", span, retention_message(cleanup));
                }
            }
        }
    }

    // A factory can be the only function in its module. A structural
    // destructor created during packing still needs an effect propagation.
    pub(super) fn has_erased_cleanup(&self) -> bool {
        self.erased.bounds.iter().any(|b| b.2.is_some())
    }

    pub(super) fn fn_value(&mut self, ctx: &mut FnCtx, id: ExprId, fid: FnId, exp_in: Option<TyId>, span: Span) -> TyId {
        if let Some(cty) = self.fn_as_closure(ctx, id, fid, exp_in, span) { return cty; }
        self.apply_call(ctx, fid, super::effects::EdgeKind::Call);
        if ctx.report {
            let sig = &self.fns[fid.0 as usize];
            if sig.fallible || !sig.errs.is_empty() {
                let name = sig.name.split_once('$').map_or(sig.name.as_str(), |(base, _)| base);
                let target = match exp_in {
                    Some(t) if matches!(self.types.get(t), Ty::Closure { .. } | Ty::FnPtr { .. }) || self.types.erased_signature(t).is_some() =>
                        format!("'{}'", self.types.display(t)),
                    _ => "function pointer".into(),
                };
                self.diags.error("E116", span, format!("cannot convert fallible function '{name}' to {target} (handle errors in a wrapper)"));
                return self.types.error;
            }
            self.expr_res.insert(id, ExprRes::FnVal(fid));
        }
        self.fn_ptr_ty(fid)
    }

    // Coerce a top-level function value `fn(...)` to a non-capturing `Fn(...)` closure.
    fn fn_as_closure(&mut self, ctx: &mut FnCtx, id: ExprId, fid: FnId, exp_in: Option<TyId>, span: Span) -> Option<TyId> {
        let to = exp_in?;
        let Ty::Closure { params: ep, ret: er, effects: ee } = self.types.get(to).clone() else { return None };
        self.record_caller(ctx, fid);
        if self.pending_callback(fid) { return Some(self.types.void); }
        let (eff, smod, sspan) = {
            let s = &self.fns[fid.0 as usize];
            if s.fallible || !s.errs.is_empty() || s.recv.is_some() || s.recv_enum.is_some() { return None; }
            if s.ret != er || s.params.len() != ep.len()
                || !s.params.iter().zip(&ep).all(|((_, pt, _), &slot)| self.types.fn_param_accepts(*pt, slot))
            {
                return None;
            }
            (s.effective_effects(), s.module, s.span)
        };
        if ctx.in_probe || !ctx.report {
            return Some(self.types.closure(ep, er, ee));
        }
        let sig_key = self.types.fn_ptr(ep.clone(), er);
        let thunk = if let Some(&t) = self.erased.fn_thunks.get(&(fid, sig_key)) { t } else {
            let env_ty = self.types.ptr(false, self.types.u8_);
            let mut params = Vec::with_capacity(ep.len() + 1);
            params.push(("__env".to_string(), env_ty, false));
            for (i, &pt) in ep.iter().enumerate() { params.push((format!("p${i}"), pt, false)); }
            let tctx = FnCtx { module: smod, ..Default::default() };
            let tname = format!("__fnclos_{}", self.fns.len());
            let tid = self.register_lambda(&tctx, &[], sspan, tname, params, Some(er));
            self.fns[tid.0 as usize].inferred_effects = eff;
            self.eff_callees[tid.0 as usize].push((fid.0 as usize, false, super::effects::EdgeKind::Call));
            self.erased.generated.insert(tid);
            self.erased.bodies.push((tid, Helper::FnThunk(fid)));
            self.erased.fn_thunks.insert((fid, sig_key), tid);
            tid
        };
        self.erased.fn_sites.insert(id, thunk);
        self.erased.fn_bounds.insert(id, (span, fid, ee));
        self.expr_res.insert(id, ExprRes::Closure { thunk, captures: Vec::new() });
        Some(self.types.closure(ep, er, ee))
    }

    fn erased_bound(&mut self, arena: &Arena, span: Span, fid: FnId, allowed: Effects, label: &str) {
        let f = &self.fns[fid.0 as usize];
        let extra = f.effective_effects().diff(allowed);
        let missing = Effects(extra.0 & Effects::ENFORCED.0);
        if missing.is_empty() { return; }
        let origin = self.blame_fn_effect(arena, fid.0 as usize, missing).or_else(|| {
            let declared = Effects(f.declared_effects.0 & missing.0);
            (!f.is_private && !declared.is_empty()).then(|| crate::span::EffectOrigin {
                span: f.span, reason: format!("function signature requires {}", declared.format()), chain: Vec::new(),
            })
        });
        self.diags.error("E105", span, format!("{label} performs undeclared effect(s): {}", missing.format()));
        self.diags.items.last_mut().unwrap().origin = origin;
    }

    // Implicit cleanup and borrowed callback edges can both add effects late.
    pub(super) fn check_erased_effects(&mut self, arena: &Arena) {
        let mut fn_bounds: Vec<_> = self.erased.fn_bounds.iter().map(|(id, &b)| (id.0, b)).collect();
        fn_bounds.sort_by_key(|&(id, _)| id);
        for (_, (span, fid, allowed)) in fn_bounds {
            self.erased_bound(arena, span, fid, allowed, "closure");
        }
        for i in 0..self.erased.bounds.len() {
            let (span, invoke, close, effects) = self.erased.bounds[i];
            if let Some(msg) = close.and_then(|id| self.invalid_close(id)) {
                self.diags.error("E116", span, msg);
            }
            self.erased_bound(arena, span, invoke, effects, "OwnedFn invocation");
            if let Some(id) = close {
                self.erased_bound(arena, span, id, effects.union(Effects::ALLOC), "OwnedFn cleanup");
            }
        }
    }
}
