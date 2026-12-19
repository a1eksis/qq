use crate::ast::{Arena, Expr, ExprId, LambdaParam, StmtId, visit::Visit};
use crate::span::Span;
use crate::types::{Effects, ErrSet, FnId, TyId};

use super::collect::Checker;
use super::fx::{FnCtx, FxSet, NO_TY};
use super::{ExprRes, FnSig};

struct CapScan<'a> {
    arena: &'a Arena,
    ctx: &'a FnCtx,
    locals: Vec<&'a str>,
    seen: FxSet<&'a str>,
    out: Vec<(String, TyId, Option<usize>, bool)>,
}

impl<'a> CapScan<'a> {
    fn note_ident(&mut self, n: &'a str) -> bool {
        if self.locals.contains(&n) || self.seen.contains(n) { return true; }
        if let Some(t) = self.ctx.lookup(n) {
            let receiver = n == "self" && (self.ctx.recv.is_some() || self.ctx.recv_enum.is_some());
            self.out.push((n.into(), t, None, receiver));
        } else if let Some((ci, t, receiver)) = self.ctx.lookup_capture(n) {
            self.out.push((n.into(), t, Some(ci), receiver));
        } else { return false; }
        self.seen.insert(n);
        true
    }
}

impl<'a> Visit<'a> for CapScan<'a> {
    fn arena(&self) -> &'a Arena { self.arena }
    fn locals(&mut self) -> &mut Vec<&'a str> { &mut self.locals }

    fn assign(&mut self, name: &'a str) {
        if !self.note_ident(name) { self.bind(name); }
    }

    fn expr(&mut self, id: ExprId) {
        match self.arena.get_expr(id).0 {
            Expr::Ident(n) => { self.note_ident(n); }
            e => self.children(e),
        }
    }
}

impl Checker<'_> {
    pub(super) fn find_lambda_captures(&self, arena: &Arena, ctx: &FnCtx, params: &[LambdaParam], body: &[StmtId]) -> Vec<(String, TyId, Option<usize>, bool)> {
        let mut s = CapScan { arena, ctx, locals: Vec::new(), seen: FxSet::default(), out: Vec::new() };
        for lp in params { s.bind(&lp.name); }
        s.block(body);
        s.out
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_closure_lambda(
        &mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId,
        params: &[LambdaParam], ptys: Vec<TyId>, body: &[StmtId],
        caps: Vec<(String, TyId, Option<usize>, bool)>, exp_ret: Option<TyId>, exp_eff: Option<Effects>, span: Span,
    ) -> TyId {
        let fn_caps: Vec<(String, TyId, bool)> = caps.iter().map(|(n, t, _, s)| (n.clone(), *t, *s)).collect();
        if ctx.in_probe {
            let mut lctx = FnCtx::default();
            lctx.reset(None, ctx.module, None, false);
            lctx.in_probe = true;
            lctx.type_subst = ctx.type_subst.clone();
            lctx.captures = fn_caps.clone();
            lctx.push_scope();
            for (lp, &pt) in params.iter().zip(&ptys) { lctx.scopes.push((lp.name.clone(), pt)); }
            let bt = self.check_block(arena, &mut lctx, body, exp_ret);
            let rty = exp_ret.unwrap_or_else(|| lctx.inferred_ret.unwrap_or(bt));
            if exp_ret.is_some() || !self.contains_void(rty) {
                return self.types.closure(ptys, rty, exp_eff.unwrap_or(lctx.used_effects));
            }
        }
        let key = (id, ptys.clone());
        let env_ty = self.types.ptr(false, self.types.u8_);
        let fid = if let Some(&existing) = self.lambda_fns.get(&key) {
            existing
        } else {
            let fid = FnId(self.fns.len() as u32);
            let name = format!("__clos_{}", fid.0);
            let mut sig_params = Vec::with_capacity(params.len() + 1);
            sig_params.push(("__env".to_string(), env_ty, false));
            for (lp, &pt) in params.iter().zip(&ptys) { sig_params.push((lp.name.clone(), pt, false)); }
            let sig = FnSig {
                id: fid, module: ctx.module, recv: None, recv_enum: None, name, params: sig_params, defaults: Vec::new(),
                ret: exp_ret.unwrap_or(self.types.void), ret_inferred: exp_ret.is_none(),
                fallible: false, errs_explicit: None, errs: ErrSet::new(),
                declared_effects: Effects::EMPTY, inferred_effects: Effects::EMPTY,
                is_test: false, is_private: true, has_trust: false, has_arena_trust: false,
                trust_blocks: 0, doc: String::new(), span,
            };
            self.fns.push(sig);
            self.fn_bodies.push((fid, ctx.module, Vec::new(), Vec::new(), body.to_vec()));
            self.dirty.push(true);
            self.callers.push(Vec::new());
            self.eff_callees.push(Vec::new());
            if !ctx.type_subst.is_empty() { self.fn_type_subst.insert(fid, ctx.type_subst.clone()); }
            self.fn_captures.insert(fid, fn_caps.clone());
            self.lambda_fns.insert(key, fid);
            let mut lctx = FnCtx::default();
            lctx.reset(Some(fid), ctx.module, None, false);
            lctx.type_subst = ctx.type_subst.clone();
            lctx.captures = fn_caps;
            lctx.push_scope();
            lctx.scopes.push(("__env".into(), env_ty));
            for (lp, &pt) in params.iter().zip(&ptys) { lctx.scopes.push((lp.name.clone(), pt)); }
            let bt = self.check_block(arena, &mut lctx, body, exp_ret);
            let rty = exp_ret.unwrap_or_else(|| lctx.inferred_ret.unwrap_or(bt));
            let s = &mut self.fns[fid.0 as usize];
            s.ret = rty;
            s.inferred_effects = lctx.used_effects;
            fid
        };
        self.record_call(ctx, fid);
        let feff = self.fns[fid.0 as usize].effective_effects();
        if let Some(ee) = exp_eff {
            let miss = Effects(feff.diff(ee).0 & Effects::ENFORCED.0);
            if ctx.report && !miss.is_empty() {
                self.diags.error("E105", span, format!("closure performs undeclared effect(s): {}", miss.names().join(" ")));
            }
        }
        if ctx.report {
            let sig = &self.fns[fid.0 as usize];
            if sig.fallible || !sig.errs.is_empty() {
                self.diags.error("E116", span, "cannot convert fallible lambda to closure");
            }
            let cap_info: Vec<(String, Option<usize>, bool)> = caps.iter().map(|(n, _, oc, s)| (n.clone(), *oc, *s)).collect();
            self.expr_res.insert(id, ExprRes::Closure { thunk: fid, captures: cap_info });
        }
        if self.pending_callback(fid) { return self.types.void; }
        let rty = self.fns[fid.0 as usize].ret;
        let out_eff = if let Some(ee) = exp_eff { ee } else { feff };
        let _ = NO_TY;
        self.types.closure(ptys, rty, out_eff)
    }

    pub(super) fn resolve_fnptr_hint(&mut self, ctx: &FnCtx, pat: &crate::ast::TypeExpr, subst: &super::fx::FxMap<String, TyId>, span: Span) -> Option<TyId> {
        use crate::ast::TypeExpr;
        let (params, ret, effs) = match pat {
            TypeExpr::FnPtr { params, ret } => (params, ret, None),
            TypeExpr::Closure { params, ret, effects } => (params, ret, Some(effects)),
            _ => return None,
        };
        let mut ps = Vec::with_capacity(params.len());
        for p in params { ps.push(self.try_subst_hint(ctx, p, subst, span)); }
        let r = ret.as_ref().map_or(self.types.void, |rt| self.try_subst_hint(ctx, rt, subst, span));
        if let Some(es) = effs {
            let mut ef = Effects::EMPTY;
            for e in es { if let Some(b) = Effects::from_name(e) { ef = ef.union(b); } }
            Some(self.types.closure(ps, r, ef))
        } else { Some(self.types.fn_ptr(ps, r)) }
    }

    fn try_subst_hint(&mut self, ctx: &FnCtx, te: &crate::ast::TypeExpr, subst: &super::fx::FxMap<String, TyId>, span: Span) -> TyId {
        use crate::ast::TypeExpr;
        match te {
            TypeExpr::Named(n) => subst.get(n).or_else(|| ctx.type_subst.get(n)).copied()
                .unwrap_or_else(|| self.resolve_type_impl(ctx.module, te, span, Some(subst), false)),
            TypeExpr::Ptr { is_const, inner } => {
                let it = self.try_subst_hint(ctx, inner, subst, span);
                if it == self.types.error { self.types.error } else { self.types.ptr(*is_const, it) }
            }
            TypeExpr::Slice(i) => {
                let it = self.try_subst_hint(ctx, i, subst, span);
                if it == self.types.error { self.types.error } else { self.types.slice(it) }
            }
            TypeExpr::Opt(i) => {
                let it = self.try_subst_hint(ctx, i, subst, span);
                if it == self.types.error { self.types.error } else { self.types.opt(it) }
            }
            TypeExpr::Tuple(es) => {
                let mut ts = Vec::with_capacity(es.len());
                for e in es { let t = self.try_subst_hint(ctx, e, subst, span); if t == self.types.error { return self.types.error; } ts.push(t); }
                self.intern_tuple(&ts, span)
            }
            _ => self.resolve_type_impl(ctx.module, te, span, Some(subst), false),
        }
    }
}
