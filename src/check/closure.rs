use crate::ast::{Arena, Expr, ExprId, LambdaParam, StmtId, visit::Visit};
use crate::span::Span;
use crate::types::{Effects, ErrSet, FnId, TyId};

use super::collect::Checker;
use super::fx::{BindingKind, FnCtx, FxSet, NO_TY};
use super::{ExprRes, FnSig};

type Capture = (String, TyId, Option<usize>, BindingKind);

struct CapScan<'a> {
    arena: &'a Arena,
    ctx: &'a FnCtx,
    locals: Vec<&'a str>,
    seen: FxSet<&'a str>,
    out: Vec<Capture>,
}

impl<'a> CapScan<'a> {
    fn note_ident(&mut self, n: &'a str) -> bool {
        if self.locals.contains(&n) || self.seen.contains(n) { return true; }
        if let Some(&(_, t, kind)) = self.ctx.local(n) {
            self.out.push((n.into(), t, None, kind));
        } else if let Some((ci, t, _)) = self.ctx.lookup_capture(n) {
            self.out.push((n.into(), t, Some(ci), self.ctx.captures[ci].2));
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
    pub(super) fn find_lambda_captures(&self, arena: &Arena, ctx: &FnCtx, params: &[LambdaParam], body: &[StmtId]) -> Vec<Capture> {
        let mut s = CapScan { arena, ctx, locals: Vec::new(), seen: FxSet::default(), out: Vec::new() };
        for lp in params { s.bind(&lp.name); }
        s.block(body);
        s.out
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_closure_lambda(
        &mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId,
        params: &[LambdaParam], ptys: Vec<TyId>, body: &[StmtId],
        caps: Vec<Capture>, exp_ret: Option<TyId>, exp_eff: Option<Effects>, span: Span,
    ) -> TyId {
        // A forward call can give a captured local a provisional void type.
        if !ctx.report && caps.iter().any(|c| self.contains_void(c.1)) { return self.types.void; }
        let fn_caps: Vec<_> = caps.iter().map(|(n, t, _, k)| (n.clone(), *t, *k)).collect();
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
        let forbidden = exp_eff.filter(|_| ctx.report).map_or(Effects::EMPTY, |ee| Effects::ENFORCED.diff(ee));
        let fid = if let Some((existing, limit)) = self.lambda_fns.get_mut(&key) {
            if ctx.report { *limit = forbidden; }
            *existing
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
                trust_blocks: 0, sole_write: false, doc: String::new(), span,
            };
            self.fns.push(sig);
            self.fn_bodies.push((fid, ctx.module, Vec::new(), Vec::new(), body.to_vec()));
            self.dirty.push(true);
            self.callers.push(Vec::new());
            self.eff_callees.push(Vec::new());
            if !ctx.type_subst.is_empty() { self.fn_type_subst.insert(fid, ctx.type_subst.clone()); }
            self.fn_captures.insert(fid, fn_caps.clone());
            self.lambda_fns.insert(key, (fid, forbidden));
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
        if ctx.report {
            let sig = &self.fns[fid.0 as usize];
            if sig.fallible || !sig.errs.is_empty() {
                self.diags.error("E116", span, "cannot convert fallible lambda to closure");
            }
            let cap_info: Vec<(String, Option<usize>, bool)> = caps.iter().map(|(n, _, oc, k)| (n.clone(), *oc, *k == BindingKind::Receiver)).collect();
            self.expr_res.insert(id, ExprRes::Closure { thunk: fid, captures: cap_info });
        }
        if self.pending_callback(fid) { return self.types.void; }
        let rty = self.fns[fid.0 as usize].ret;
        let out_eff = if let Some(ee) = exp_eff { ee } else { feff };
        let _ = NO_TY;
        self.types.closure(ptys, rty, out_eff)
    }

    pub(super) fn resolve_fnptr_hint(&mut self, ctx: (usize, &[String]), pat: &crate::ast::TypeExpr, subst: &super::fx::FxMap<String, TyId>, span: Span) -> Option<TyId> {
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

    fn try_subst_hint(&mut self, ctx: (usize, &[String]), te: &crate::ast::TypeExpr, subst: &super::fx::FxMap<String, TyId>, span: Span) -> TyId {
        use crate::ast::TypeExpr;
        let (module, tparams) = ctx;
        match te {
            // A callee's unbound parameter shadows any same-named type in scope.
            TypeExpr::Named(n) if tparams.contains(n) => subst.get(n).copied().unwrap_or(self.types.error),
            TypeExpr::Ptr { is_const, inner } => {
                let it = self.try_subst_hint(ctx, inner, subst, span);
                if it == self.types.error { self.types.error } else { self.types.ptr(*is_const, it) }
            }
            TypeExpr::Slice { is_const, inner: i } => {
                let it = self.try_subst_hint(ctx, i, subst, span);
                if it == self.types.error { self.types.error } else { self.types.slice(*is_const, it) }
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
            _ => self.resolve_type_impl(module, te, span, Some(subst), false),
        }
    }
}
