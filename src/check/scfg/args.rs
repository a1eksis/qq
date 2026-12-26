//! Actual call arguments in source order followed by valid missing defaults.
use super::summary::{direct_call_id, resolved_call};
use crate::ast::{CallArg, Expr, ExprId};
use crate::check::{Builtin, Checked, ExprRes, FnSig};
use crate::types::{Ty, TyId};
use super::ir::SC_NO;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ActualArg {
    pub expr: ExprId,
    pub param: Option<usize>,
}

#[derive(Clone)]
pub(super) struct ActualArgs<'a> {
    args: &'a [CallArg],
    sig: Option<&'a FnSig>,
    order: Option<&'a [usize]>,
    explicit: usize,
    parameter: usize,
    remaining: usize,
}

impl ActualArgs<'_> {
    fn parameter(&self, index: usize, arg: &CallArg) -> Option<usize> {
        arg.name.as_ref().map_or(Some(index), |name|
            self.sig.map_or_else(|| self.order.and_then(|order| order.get(index).copied()),
                |f| f.params.iter().position(|p| p.0 == *name)))
    }

    fn supplied(&self, parameter: usize) -> bool {
        self.order.map_or(parameter < self.args.len(), |order| order.contains(&parameter))
    }

    fn valid_mapping(&self, sig: &FnSig) -> bool {
        self.args.iter().enumerate().all(|(i, arg)| {
            self.parameter(i, arg).is_some_and(|pi| pi < sig.params.len()
                && !self.args[..i].iter().enumerate().any(|(j, previous)| self.parameter(j, previous) == Some(pi)))
        }) && sig.params.iter().enumerate().all(|(pi, _)| {
            sig.default_of(pi).is_some() || self.args.iter().enumerate().any(|(i, arg)| self.parameter(i, arg) == Some(pi))
        })
    }
}

impl Iterator for ActualArgs<'_> {
    type Item = ActualArg;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 { return None; }
        self.remaining -= 1;
        if let Some(arg) = self.args.get(self.explicit) {
            let param = self.parameter(self.explicit, arg);
            self.explicit += 1;
            return Some(ActualArg { expr: arg.value, param });
        }
        let sig = self.sig?;
        while self.parameter < sig.params.len() {
            let pi = self.parameter;
            self.parameter += 1;
            if !self.supplied(pi) && let Some(expr) = sig.default_of(pi) {
                return Some(ActualArg { expr, param: Some(pi) });
            }
        }
        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) { (self.remaining, Some(self.remaining)) }
}

impl ExactSizeIterator for ActualArgs<'_> {}

pub(super) fn parameter_ty(c: &Checked, eid: u32, parameter: Option<usize>) -> Option<TyId> {
    let pi = parameter?;
    match resolved_call(c, eid) {
        Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. } | ExprRes::PushFStr { push_fn: f, .. }) =>
            c.fns.get(f.0 as usize)?.params.get(pi).map(|p| p.1),
        Some(ExprRes::IfaceCall { iface, method, .. }) =>
            c.types.ifaces.get(iface.0 as usize)?.methods.get(*method)?.params.get(pi).map(|p| p.1),
        Some(ExprRes::ExternFn(f)) => c.externs.get(f.0 as usize)?.params.get(pi).map(|p| p.1),
        Some(ExprRes::Builtin(Builtin::Store)) if pi == 1 => {
            let Expr::Call { args, .. } = c.program.arena.get_expr(ExprId(eid)).0 else { return None };
            let [dst, _] = args.as_slice() else { return None };
            let Ty::Ptr { inner, is_const: false } = c.types.get(c.ty_of(dst.value)) else { return None };
            Some(*inner)
        }
        _ => {
            if let Some(fid) = direct_call_id(c, eid) { return c.fns.get(fid as usize)?.params.get(pi).map(|p| p.1); }
            let Expr::Call { callee, .. } = c.program.arena.get_expr(ExprId(eid)).0 else { return None };
            match c.types.get(c.ty_of(*callee)) {
                Ty::FnPtr { params, .. } | Ty::Closure { params, .. } => params.get(pi).copied(),
                _ => None,
            }
        }
    }
}

pub(super) fn actual_args(c: &Checked, eid: u32) -> ActualArgs<'_> {
    let mut out = ActualArgs { args: &[], sig: None, order: None, explicit: 0, parameter: 0, remaining: 0 };
    if eid == SC_NO { return out; }
    let Expr::Call { args, .. } = c.program.arena.get_expr(ExprId(eid)).0 else { return out };
    out.args = args;
    out.sig = match resolved_call(c, eid) {
        Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. } | ExprRes::PushFStr { push_fn: f, .. }) => c.fns.get(f.0 as usize),
        _ => direct_call_id(c, eid).and_then(|f| c.fns.get(f as usize)),
    };
    out.order = c.call_arg_order.get(&ExprId(eid)).map(Vec::as_slice);
    let defaults = out.sig.map_or(0, |sig| (0..sig.params.len())
        .filter(|&pi| !out.supplied(pi) && sig.default_of(pi).is_some()).count());
    out.remaining = args.len() + if defaults != 0 && out.sig.is_some_and(|sig| out.valid_mapping(sig)) { defaults } else { 0 };
    out
}
