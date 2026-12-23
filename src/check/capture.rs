//! Discover free variables and synthesize the closure environment and thunk.
use crate::ast::{Arena, Expr, ExprId, LambdaParam, StmtId, visit::Visit};
use crate::span::Span;
use crate::types::{Effects, ErrSet, FnId, TyId};

use super::collect::Checker;
use super::fx::{BindingKind, FnCtx, FxSet};
use super::{ExprRes, FnSig};

type Capture = (Box<str>, TyId, Option<usize>, BindingKind);

struct CapScan<'a> {
    arena: &'a Arena,
    ctx: &'a FnCtx,
    locals: Vec<&'a str>,
    seen: FxSet<&'a str>,
    out: Vec<Capture>,
    owned: bool,
}

impl<'a> CapScan<'a> {
    fn note_ident(&mut self, n: &'a str) -> bool {
        if self.locals.contains(&n) || self.seen.contains(n) { return true; }
        if self.owned && n == "self" {
            // The synthetic method receiver must not introduce a source binding.
            self.out.push((n.into(), super::fx::NO_TY, None, BindingKind::Receiver));
        } else if let Some(&(_, t, kind)) = self.ctx.local(n) {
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
    pub(super) fn find_lambda_captures(&self, arena: &Arena, ctx: &FnCtx, params: &[LambdaParam], body: &[StmtId], owned: bool) -> Vec<Capture> {
        let mut s = CapScan { arena, ctx, locals: Vec::new(), seen: FxSet::default(), out: Vec::new(), owned };
        for lp in params { s.bind(&lp.name); }
        s.block(body);
        s.out
    }

    pub(super) fn register_lambda(&mut self, ctx: &FnCtx, body: &[StmtId], span: Span, name: String,
                                 params: Vec<(String, TyId, bool)>, ret: Option<TyId>) -> FnId {
        let id = FnId(self.fns.len() as u32);
        self.fns.push(FnSig {
            id, module: ctx.module, recv: None, recv_enum: None, name, params, defaults: Vec::new(),
            ret: ret.unwrap_or(self.types.void), ret_inferred: ret.is_none(),
            fallible: false, errs_explicit: None, errs: ErrSet::new(),
            declared_effects: Effects::EMPTY, inferred_effects: Effects::EMPTY,
            is_test: false, is_private: true, is_mono: !ctx.type_subst.is_empty(), has_trust: false, has_arena_trust: false,
            trust_blocks: 0, sole_write: false, doc: String::new(), span,
        });
        self.fn_bodies.push((id, ctx.module, Vec::new(), Vec::new(), body.to_vec()));
        self.dirty.push(true);
        self.callers.push(Vec::new());
        self.eff_callees.push(Vec::new());
        if !ctx.type_subst.is_empty() { self.fn_type_subst.insert(id, ctx.type_subst.clone()); }
        if let Some(sp) = self.cur_inst_span { self.fn_inst_span.insert(id, sp); }
        id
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
            let name = format!("__clos_{}", self.fns.len());
            let mut sig_params = Vec::with_capacity(params.len() + 1);
            sig_params.push(("__env".to_string(), env_ty, false));
            for (lp, &pt) in params.iter().zip(&ptys) { sig_params.push((lp.name.clone(), pt, false)); }
            let fid = self.register_lambda(ctx, body, span, name, sig_params, exp_ret);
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
        self.record_caller(ctx, fid);
        let feff = self.fns[fid.0 as usize].effective_effects();
        if ctx.report {
            let sig = &self.fns[fid.0 as usize];
            if sig.fallible || !sig.errs.is_empty() {
                self.diags.error("E116", span, "cannot convert fallible lambda to closure");
            }
            for &(_, _, _, kind) in &caps { self.fn_values.retire(kind); }
            let cap_info = caps.into_iter().map(|(n, _, oc, k)| (n.into_string(), oc, k == BindingKind::Receiver)).collect();
            self.expr_res.insert(id, ExprRes::Closure { thunk: fid, captures: cap_info });
        }
        if self.pending_callback(fid) { return self.types.void; }
        let rty = self.fns[fid.0 as usize].ret;
        let out_eff = if let Some(ee) = exp_eff { ee } else { feff };
        self.types.closure(ptys, rty, out_eff)
    }
}
