//! Track closure origins and check effect bounds across calls, branches and returns.
use crate::ast::{Arena, Expr, ExprId, Stmt, StmtId};
use crate::span::Span;
use crate::types::{Effects, FnId, Ty, TyId};

use super::call::ClosureArg;
use super::collect::Checker;
use super::fx::{BindingKind, FnCtx, FxMap, FxSet};
use super::FnSig;

pub(super) type LambdaKey = (ExprId, Vec<TyId>);

// The two lists share one-based links. A name carries only the first.
#[derive(Default, Clone, Copy)]
struct Sources { all: u32, literals: u32 }

#[derive(Clone, Copy)]
struct Arm { sources: Sources, ty: TyId, infer_peers: bool }

#[derive(Clone, Copy, PartialEq)]
enum Origin { Lambda(FnId), Param(usize) }

// An inferred T has no contract of its own. Track what the body does with
// the parameter, keeping unrelated calls of the same specialization separate.
struct Flow {
    src: Origin,
    via: Option<usize>,
    caller: FnId,
    trusted: bool,
    mask: Effects,
}

struct Param {
    owner: FnId,
    called: Effects,
    deny: Effects,
    shared: bool,
    result: bool,
}

#[derive(Default)]
pub(super) struct ClosureBounds {
    pub inferred: FxMap<(FnId, usize), u32>,
    params: Vec<Param>,
    flows: Vec<Flow>,
    links: Vec<(Origin, u32)>,
    tails: FxMap<StmtId, Arm>,
    values: FxMap<ExprId, Sources>,
    bounds: Vec<(u32, u32, Effects)>,
    peers: Vec<(Arm, Arm, StmtId)>,
    pub redirected: FxSet<FnId>,
}

fn declared(types: &crate::types::TypeArena, ty: TyId) -> Effects {
    if let Ty::Closure { effects, .. } = types.get(ty) { *effects } else { Effects::EMPTY }
}

impl ClosureBounds {
    pub fn reset_value(&mut self, id: ExprId) { self.values.remove(&id); }
    pub fn slot(&self, fid: FnId, index: usize) -> Option<(usize, bool, bool)> {
        let &link = self.inferred.get(&(fid, index))?;
        let Origin::Param(i) = self.links[link as usize - 1].0 else { unreachable!() };
        Some((i, self.params[i].shared, self.params[i].result))
    }

    pub fn parameter(&mut self, id: FnId, index: usize, shared: bool, result: bool) {
        if self.inferred.contains_key(&(id, index)) { return; }
        let link = self.link(Origin::Param(self.params.len()), 0);
        self.params.push(Param { owner: id, called: Effects::EMPTY, deny: Effects::EMPTY, shared, result });
        self.inferred.insert((id, index), link);
    }

    fn link(&mut self, id: Origin, next: u32) -> u32 {
        self.links.push((id, next));
        self.links.len() as u32
    }

    fn merge(&mut self, mut a: u32, mut b: u32) -> u32 {
        if a == 0 { return b; }
        while b != 0 && a != b {
            let (fid, next) = self.links[b as usize - 1];
            let mut p = a;
            while p != 0 && self.links[p as usize - 1].0 != fid { p = self.links[p as usize - 1].1; }
            if p == 0 { a = self.link(fid, a); }
            b = next;
        }
        a
    }

    // Replace only the provisional hint on fresh literals, never a named source's own bound.
    fn bind(&mut self, src: Sources, dst: u32, allowed: Effects) {
        if dst != 0 {
            let mut p = src.literals;
            while p != 0 {
                let (fid, next) = self.links[p as usize - 1];
                if let Origin::Lambda(id) = fid { self.redirected.insert(id); }
                p = next;
            }
        }
        if src.all != 0 && src.all != dst { self.bounds.push((src.all, dst, allowed)); }
    }

    // Creation does not run a callback. Follow invocations through private
    // helpers and captured adapters, including recursive forwarding.
    pub fn calls(&mut self, fns: &[FnSig], lifted: impl Fn(FnId) -> bool) -> Vec<(FnId, FnId, bool)> {
        if self.params.is_empty() { return Vec::new(); }
        let mut called = FxMap::default();
        loop {
            let mut changed = false;
            for e in &mut self.flows {
                let mut mask = e.via.map_or(Effects::ENFORCED, |i| {
                    let p = &self.params[i];
                    if fns[p.owner.0 as usize].is_private { p.called } else { Effects::EMPTY }
                });
                if e.trusted { mask = mask.diff(Effects::MEM); }
                e.mask = mask;
                if lifted(e.caller) { mask.0 &= called.get(&e.caller).copied().unwrap_or(Effects::EMPTY).0; }
                let dst = match e.src {
                    Origin::Lambda(id) => called.entry(id).or_default(),
                    Origin::Param(i) => &mut self.params[i].called,
                };
                if !mask.diff(*dst).is_empty() {
                    *dst = dst.union(mask);
                    changed = true;
                }
            }
            if !changed { break; }
        }
        self.flows.iter().filter_map(|e| match e.src {
            Origin::Lambda(id) if e.via.is_some() && !e.mask.is_empty() => Some((e.caller, id, e.mask.0 & Effects::MEM.0 == 0)),
            _ => None,
        }).collect()
    }

    pub fn resolve(&mut self, functions: &[FnSig], types: &crate::types::TypeArena, mut forbidden: FxMap<FnId, Effects>,
        used: impl Fn(usize) -> Effects,
    ) -> (FxMap<FnId, Effects>, Vec<StmtId>) {
        let effects = |mut p: u32, mut known: Effects| {
            while p != 0 {
                let (fid, next) = self.links[p as usize - 1];
                if let Origin::Lambda(id) = fid { known = known.union(functions[id.0 as usize].inferred_effects); }
                p = next;
            }
            Effects(known.0 & Effects::ENFORCED.0)
        };
        let mut bad = Vec::new();
        for &(left, right, stmt) in &self.peers {
            let a = effects(left.sources.all, declared(types, left.ty));
            let b = effects(right.sources.all, declared(types, right.ty));
            if !a.diff(b).is_empty() && !b.diff(a).is_empty() { bad.push(stmt); }
        }
        for &(mut src, dst, known) in &self.bounds {
            let mask = Effects::ENFORCED.diff(effects(dst, known));
            while src != 0 {
                let (fid, next) = self.links[src as usize - 1];
                let limit = match fid {
                    Origin::Lambda(id) => forbidden.entry(id).or_default(),
                    Origin::Param(i) => &mut self.params[i].deny,
                };
                *limit = limit.union(mask);
                src = next;
            }
        }
        if !self.params.is_empty() {
            for p in &mut self.params {
                let f = &functions[p.owner.0 as usize];
                // Explicit effects already have one repair at the enclosing declaration.
                if !f.is_private { p.deny.0 |= p.called.diff(f.declared_effects.union(used(p.owner.0 as usize))).0; }
            }
            loop {
                let mut changed = false;
                for e in &self.flows {
                    let mut mask = e.via.map_or(Effects::EMPTY, |i| self.params[i].deny);
                    // Report a known effect at its bound once. Only symbolic effects need forwarding.
                    if let Some(outer) = forbidden.get(&e.caller) {
                        mask.0 |= outer.diff(functions[e.caller.0 as usize].inferred_effects).0 & e.mask.0;
                    }
                    let dst = match e.src {
                        Origin::Lambda(id) => forbidden.entry(id).or_default(),
                        Origin::Param(i) => &mut self.params[i].deny,
                    };
                    if !mask.diff(*dst).is_empty() {
                        *dst = dst.union(mask);
                        changed = true;
                    }
                }
                if !changed { break; }
            }
        }
        (forbidden, bad)
    }
}

impl FnCtx {
    fn closure_origin(&self, arena: &Arena, value: ExprId) -> u32 {
        if let Expr::Ident(n) = arena.get_expr(value).0
            && let Some((_, _, BindingKind::Closure(src, _))) = self.binding(n)
        { *src } else { 0 }
    }
}

impl Checker<'_> {
    fn closure_join<'b>(&mut self, ctx: &FnCtx, bodies: impl IntoIterator<Item = &'b [StmtId]>) -> Sources {
        let bounds = &mut self.closure_bounds;
        let mut arms = bodies.into_iter().filter_map(|b| b.last()).copied();
        let Some(mut out) = arms.find_map(|id| bounds.tails.get(&id).copied()) else { return Sources::default() };
        for id in arms {
            let Some(&arm) = bounds.tails.get(&id) else { continue };
            let wider = self.types.can_widen(out.ty, arm.ty);
            if !wider && !self.types.can_widen(arm.ty, out.ty) { return Sources::default(); }
            // An outer hint also applies to literals inside nested branches.
            let literals = arm.sources.literals;
            if out.infer_peers && !arm.infer_peers && literals != 0 {
                if ctx.report { bounds.bind(Sources { all: literals, literals }, out.sources.all, declared(&self.types, out.ty)); }
                if literals == arm.sources.all { continue; }
            }
            // A later arm with no hint belongs to a discarded statement.
            if ctx.report && !arm.infer_peers { bounds.peers.push((out, arm, id)); }
            if wider { out.ty = arm.ty; }
            out.sources.all = bounds.merge(out.sources.all, arm.sources.all);
            out.sources.literals = bounds.merge(out.sources.literals, arm.sources.literals);
        }
        out.sources
    }

    fn branches(&mut self, ctx: &FnCtx, then: &[StmtId], elifs: &[(Option<String>, ExprId, Vec<StmtId>)], other: &[StmtId]) -> Sources {
        self.closure_join(ctx, std::iter::once(then).chain(elifs.iter().map(|(_, _, b)| b.as_slice())).chain([other]))
    }

    // Check the peers even when the result is discarded or passed to an inferred T.
    pub(super) fn closure_value(&mut self, arena: &Arena, ctx: &FnCtx, id: ExprId) {
        let sources = match arena.get_expr(id).0 {
            Expr::IfExpr { then_body, elifs, else_body, .. } => self.branches(ctx, then_body, elifs, else_body),
            Expr::MatchExpr { arms, .. } => self.closure_join(ctx, arms.iter().map(|a| a.body.as_slice())),
            _ => return,
        };
        self.closure_bounds.values.insert(id, sources);
    }

    // A returned formal flows to the caller unless an explicit result constrains it here.
    pub(super) fn closure_return(&mut self, arena: &Arena, ctx: &FnCtx, ty: TyId, body: &[StmtId], value: Option<ExprId>) {
        let (Some(fid), Ty::Closure { .. }) = (ctx.fn_id, self.types.get(ty)) else { return };
        let mut p = match value {
            Some(e) => self.origins(arena, ctx, e, ty).all,
            None => body.last().and_then(|s| self.closure_bounds.tails.get(s)).map_or(0, |a| a.sources.all),
        };
        let f = &self.fns[fid.0 as usize];
        while p != 0 {
            let (src, next) = self.closure_bounds.links[p as usize - 1];
            if let Origin::Param(i) = src {
                let slot = &mut self.closure_bounds.params[i];
                if f.ret_inferred { slot.result |= slot.owner == fid; }
                else if ctx.report && !slot.result && self.types.can_widen(ty, f.ret) {
                    slot.deny.0 |= Effects::ENFORCED.diff(declared(&self.types, self.types.unwrap_opts(f.ret))).0;
                }
            }
            p = next;
        }
    }

    fn origins(&mut self, arena: &Arena, ctx: &FnCtx, value: ExprId, ty: TyId) -> Sources {
        let Ty::Closure { params, .. } = self.types.get(ty) else { return Sources::default() };
        match arena.get_expr(value).0 {
            Expr::Lambda { .. } => {
                let link = self.lambda_fns.get(&(value, params.clone())).map_or(0, |&(fid, _)| self.closure_bounds.link(Origin::Lambda(fid), 0));
                Sources { all: link, literals: link }
            }
            Expr::Call { .. } | Expr::IfExpr { .. } | Expr::MatchExpr { .. } => self.closure_bounds.values.get(&value).copied().unwrap_or_default(),
            Expr::Trust { body, .. } => self.closure_join(ctx, [body.as_slice()]),
            _ => Sources { all: ctx.closure_origin(arena, value), literals: 0 },
        }
    }

    // Save the arm result while its lexical scope is still available.
    pub(super) fn closure_tail(&mut self, arena: &Arena, ctx: &FnCtx, id: StmtId, ty: TyId, infer_peers: bool) {
        let sources = match arena.get_stmt(id).0 {
            Stmt::Expr(e) => self.origins(arena, ctx, *e, ty),
            Stmt::If { then_body, elifs, else_body, .. } => self.branches(ctx, then_body, elifs, else_body),
            Stmt::Match { arms, .. } => self.closure_join(ctx, arms.iter().map(|a| a.body.as_slice())),
            Stmt::Trust { body, .. } => self.closure_join(ctx, [body.as_slice()]),
            _ => Sources::default(),
        };
        self.closure_bounds.tails.insert(id, Arm { sources, ty, infer_peers });
    }

    pub(super) fn binding_kind(&mut self, arena: &Arena, ctx: &FnCtx, value: ExprId, ty: TyId) -> BindingKind {
        match self.origins(arena, ctx, value, ty).all {
            0 => self.fn_value_kind(arena, ctx, Some(value), ty),
            src => {
                let init = self.closure_init(arena, ctx, value, ty);
                BindingKind::Closure(src, init)
            }
        }
    }

    pub(super) fn closure_use(&mut self, arena: &Arena, ctx: &mut FnCtx, value: ExprId, from: TyId, to: Option<TyId>, param: Option<ClosureArg>) {
        if !matches!(self.types.get(from), Ty::Closure { .. }) { return; }
        let via = param.map(|p| p.slot);
        if let Some(to) = to {
            if via.is_none() { self.closure_assignment(arena, ctx, None, value, from, to); return; }
            if !ctx.report && param.is_none_or(|p| p.returned.is_none()) { return; }
        }
        let src = self.origins(arena, ctx, value, from);
        if let Some(arg) = param {
            let b = &mut self.closure_bounds;
            if let Some(t) = arg.bound { b.bind(src, 0, declared(&self.types, t)); }
            if let Some(id) = arg.returned && to.is_some_and(|t| self.types.can_widen(from, t)) {
                let prior = b.values.remove(&id).unwrap_or_default();
                let all = b.merge(prior.all, src.all);
                b.values.insert(id, Sources { all, literals: 0 });
            }
        }
        let mut p = src.all;
        while p != 0 {
            let (src, next) = self.closure_bounds.links[p as usize - 1];
            if let Origin::Lambda(id) = src && via.is_none() {
                self.apply_call(ctx, id, super::effects::EdgeKind::Call);
            }
            if ctx.report && let Some(caller) = ctx.fn_id {
                self.closure_bounds.flows.push(Flow { src, via, caller, trusted: ctx.in_trust, mask: Effects::EMPTY });
            }
            p = next;
        }
    }

    pub(super) fn closure_assignment(&mut self, arena: &Arena, ctx: &mut FnCtx, target: Option<ExprId>, value: ExprId, from: TyId, to: TyId) {
        if !ctx.report || !matches!(self.types.get(from), Ty::Closure { .. }) || !self.types.can_widen(from, to) { return; }
        let dst = target.map_or(0, |e| ctx.closure_origin(arena, e));
        if dst == 0 && matches!(arena.get_expr(value).0, Expr::Lambda { .. }) { return; }
        let src = self.origins(arena, ctx, value, from);
        let Ty::Closure { effects, .. } = self.types.get(self.types.unwrap_opts(to)) else { return };
        self.closure_bounds.bind(src, dst, *effects);
    }

    pub(super) fn resolve_fnptr_hint(&mut self, arena: &Arena, ctx: (usize, &[String]), pat: &crate::ast::TypeExpr, subst: &super::fx::FxMap<String, TyId>, span: Span) -> Option<TyId> {
        use crate::ast::TypeExpr;
        let (params, ret, effs) = match pat {
            TypeExpr::FnPtr { params, ret } => (params, ret, None),
            TypeExpr::Closure { params, ret, effects, .. } => (params, ret, Some(effects)),
            _ => return None,
        };
        let mut ps = Vec::with_capacity(params.len());
        for p in params { ps.push(self.try_subst_hint(arena, ctx, p, subst, span)); }
        let r = ret.as_ref().map_or(self.types.void, |rt| self.try_subst_hint(arena, ctx, rt, subst, span));
        if let Some(es) = effs {
            let mut ef = Effects::EMPTY;
            for e in es { if let Some(b) = Effects::from_name(e) { ef = ef.union(b); } }
            // Supply known parameter and result types without allocating a wrapper.
            Some(self.types.closure(ps, r, ef))
        } else { Some(self.types.fn_ptr(ps, r)) }
    }

    fn try_subst_hint(&mut self, arena: &Arena, ctx: (usize, &[String]), te: &crate::ast::TypeExpr, subst: &super::fx::FxMap<String, TyId>, span: Span) -> TyId {
        use crate::ast::TypeExpr;
        let (module, tparams) = ctx;
        match te {
            // A callee's unbound parameter shadows any same-named type in scope.
            TypeExpr::Named(n) if tparams.contains(n) => subst.get(n).copied().unwrap_or(self.types.error),
            TypeExpr::Ptr { is_const, inner } => {
                let it = self.try_subst_hint(arena, ctx, inner, subst, span);
                if it == self.types.error { self.types.error } else { self.types.ptr(*is_const, it) }
            }
            TypeExpr::Slice { is_const, inner: i } => {
                let it = self.try_subst_hint(arena, ctx, i, subst, span);
                if it == self.types.error { self.types.error } else { self.types.slice(*is_const, it) }
            }
            TypeExpr::Opt(i) => {
                let it = self.try_subst_hint(arena, ctx, i, subst, span);
                if it == self.types.error { self.types.error } else { self.types.opt(it) }
            }
            TypeExpr::Tuple(es) => {
                let mut ts = Vec::with_capacity(es.len());
                for e in es { let t = self.try_subst_hint(arena, ctx, e, subst, span); if t == self.types.error { return self.types.error; } ts.push(t); }
                self.intern_tuple(&ts, span)
            }
            _ => self.resolve_type_impl(arena, module, te, span, Some(subst), false),
        }
    }
}
