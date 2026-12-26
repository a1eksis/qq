//! Monotone interprocedural summaries for the shadow Safety CFG solver.
use super::ir::{SC_NO, ScfgSpan};
use super::solve::Diag;
use crate::ast::Expr;
use crate::check::{Builtin, Checked, ExprRes};
use crate::mir::RuntimeFn;
use crate::span::SourceMap;
use crate::types::{Effects, FnId, Ty, TyId};

pub(super) const DIAG_ERASED_INVOKE: u8 = 18;
pub(super) const DIAG_ERASED_CLEANUP: u8 = 19;

// A conversion can be the only use of an environment. Check both concrete methods
// before different environments share a dispatch signature.
pub(super) fn erased_findings<'a>(c: &'a Checked, sm: &'a SourceMap, sum: &'a Summary) -> impl Iterator<Item = Diag> + 'a {
    c.erased_bounds.iter().flat_map(move |&(span, invoke, close, _)| {
        [(DIAG_ERASED_INVOKE, Some(invoke)), (DIAG_ERASED_CLEANUP, close)].into_iter().filter_map(move |(kind, target)| {
            let fid = target?.0;
            let method = sum.fns[fid as usize];
            if (method.glob_p | method.ret_b | method.ret_a) & 1 == 0 {
                let stores = &sum.stores[..sum.indexed_stores];
                let start = stores.partition_point(|e| e.fid < fid);
                let end = stores.partition_point(|e| e.fid <= fid);
                // Passing a view to the caller's callback can expose the environment
                // without creating a store between arbitrary callback arguments.
                let forwarded = sum.invoke_args[fid as usize].iter().any(|e| e.exposes_receiver(c, fid));
                if !forwarded && !stores[start..end].iter().any(|e| e.src_slot == 0 && e.dst_slot != 0) {
                    return None;
                }
            }
            let (line, col) = sm.get(span.file).line_byte_col(span.start);
            let site = ScfgSpan::from_span(span, line, col);
            Some(Diag { kind, fn_id: SC_NO, primary: site, origin: site, invalidation: site, ..Diag::default() })
        })
    })
}

#[path = "summary_slots.rs"] mod slots;
pub(super) use slots::*;

#[path = "summary_open_world.rs"] mod open_world;
use open_world::*;
mod slot_load; pub(crate) use slot_load::call_summary;
#[path = "summary_invocation.rs"] mod invocation;
pub(super) use invocation::{InvokeArg, call_invoke_args, shared_lock_callback_returns_arg, shared_lock_scoped_call};
#[cfg(test)]
#[path = "summary_indirect_tests.rs"] mod indirect_tests;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FnSummary {
    pub ret_b: u64,
    pub ret_a: u64,
    pub mut_p: u64,
    pub scalar_mut: u64,
    pub invoke_p: u64,
    pub close_p: u64,
    pub reset_p: u64,
    pub glob_p: u64,
    pub glob_mut: u64,
    pub close_borrow: u64,
    pub mut_self_fmask: u64,
    pub mut_p0_fmask: u64,
    pub ret_p0_fmask: u64,
    pub scalar_self_fmask: u64,
    pub ret_self_fmask: u64,
    pub ret_self_anchor: u64,
    pub cleanup_reads: u64, pub must_close: u64,
    pub wide: u32,
    pub is_arena: bool,
    pub ret_all: bool, pub glob_all: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StoreEdge {
    pub fid: u32,
    pub dst_slot: u32, pub src_slot: u32,
    pub dst_path: u32, pub src_path: u32,
    pub borrow_src: bool, pub arena_src: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct IntraEdge {
    pub fid: u32,
    pub dst_fidx: u32,
    pub src_fidx: u32,
    pub kind: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ClosePath { pub slot: u32, pub path: u32, pub callback: u32, pub arg: u32 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CaptureWrite { pub slot: u32, pub expr: u32, pub flags: u16, pub store: bool }

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Summary {
    pub(super) slots: SlotTable,
    externs: Vec<FnSummary>,
    pub(super) return_globals: Vec<Vec<super::solve::ReturnGlobal>>,
    pub converged: bool,
    open_world: bool,
    pub fns: Vec<FnSummary>,
    pub iface: Vec<Vec<FnSummary>>,
    pub iface_has: Vec<Vec<bool>>,
    pub iface_stores: Vec<Vec<Vec<StoreEdge>>>,
    pub invoke_args: Vec<Vec<InvokeArg>>,
    pub(super) capture_writes: Vec<Vec<CaptureWrite>>,
    pub(super) close_paths: Vec<Vec<ClosePath>>,
    pub stores: Vec<StoreEdge>,
    pub intra_edges: Vec<IntraEdge>,
    // Calls propagate the sorted store prefix completed in the previous round.
    pub(super) indexed_stores: usize,
    fnptr: Vec<FnSummary>,
    pub fnptr_stores: Vec<Vec<StoreEdge>>,
}

fn merge(dst: &mut FnSummary, src: FnSummary) -> bool {
    let old = *dst;
    dst.ret_b |= src.ret_b;
    dst.ret_a |= src.ret_a;
    dst.mut_p |= src.mut_p;
    dst.scalar_mut |= src.scalar_mut;
    dst.invoke_p |= src.invoke_p;
    dst.close_p |= src.close_p;
    dst.reset_p |= src.reset_p;
    dst.glob_p |= src.glob_p;
    dst.glob_mut |= src.glob_mut;
    dst.close_borrow |= src.close_borrow;
    dst.mut_self_fmask |= src.mut_self_fmask;
    dst.mut_p0_fmask |= src.mut_p0_fmask;
    dst.ret_p0_fmask |= src.ret_p0_fmask;
    dst.scalar_self_fmask |= src.scalar_self_fmask;
    dst.ret_self_fmask |= src.ret_self_fmask;
    dst.ret_self_anchor |= src.ret_self_anchor;
    dst.cleanup_reads |= src.cleanup_reads; dst.must_close |= src.must_close;
    dst.ret_all |= src.ret_all;
    dst.glob_all |= src.glob_all;
    *dst != old
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum VecOp { From, Filled, Slice, Item, Clear, Extend, Other }

pub(super) fn vec_op(c: &Checked, sig: &crate::check::FnSig) -> VecOp {
    if super::super::safety_util::std_short_name(&c.program.modules, sig.module) != Some("vec") { return VecOp::Other; }
    match (sig.recv, sig.name.split('$').next().unwrap_or("")) {
        (None, "from") if sig.params.len() == 1 => VecOp::From,
        (None, "filled") if sig.params.len() == 2 => VecOp::Filled,
        (Some(_), "as_slice" | "as_const_slice") => VecOp::Slice,
        (Some(_), "get" | "last" | "pop" | "swap_remove") => VecOp::Item,
        (Some(_), "clear") => VecOp::Clear,
        (Some(_), "extend_slice") => VecOp::Extend,
        _ => VecOp::Other,
    }
}

// These constructors write through local storage, which has no parameter bit in the summary.
fn constructor_return_mask(c: &Checked, facts: &super::Facts, sig: &crate::check::FnSig) -> u64 {
    if sig.recv.is_some() { return 0; }
    if sig.params.len() == 1 && facts.escape(sig.params[0].1)
        && super::super::safety_util::std_short_name(&c.program.modules, sig.module) == Some("box")
        && sig.name.split('$').next() == Some("new")
        && super::super::safety::thread::box_elem(&c.types, &c.program.modules, sig.ret) == Some(sig.params[0].1) {
        return 2;
    }
    match vec_op(c, sig) {
        VecOp::From if matches!(c.types.get(sig.params[0].1), Ty::Slice { inner, .. } if facts.escape(*inner)) => 2,
        VecOp::Filled if facts.escape(sig.params[1].1) => 4,
        _ => 0,
    }
}

pub(crate) fn resolved_call(c: &Checked, eid: u32) -> Option<&ExprRes> {
    if eid == SC_NO { return None; }
    let Expr::Call { callee, .. } = c.program.arena.get_expr(crate::ast::ExprId(eid)).0 else { return None };
    c.expr_res.get(callee).or_else(|| c.expr_res.get(&crate::ast::ExprId(eid)))
}

fn call_target(c: &Checked, eid: u32) -> Option<(u32, Option<usize>, Option<usize>)> {
    if eid == SC_NO { return None; }
    match resolved_call(c, eid) {
        Some(ExprRes::Fn(fid) | ExprRes::FnVal(fid)) => Some((fid.0, None, None)),
        Some(ExprRes::MethodCall { func, .. }) => Some((func.0, None, None)),
        Some(ExprRes::PushFStr { push_fn, .. }) => Some((push_fn.0, None, None)),
        Some(ExprRes::IfaceCall { iface, method, .. }) => Some((u32::MAX, Some(iface.0 as usize), Some(*method))),
        Some(ExprRes::Local(_) | ExprRes::FieldAccess(..)) => {
            let Expr::Call { callee, args, .. } = c.program.arena.get_expr(crate::ast::ExprId(eid)).0 else { return None };
            c.known_fn(*callee, args.len()).map(|fid| (fid.0, None, None))
        }
        _ => None,
    }
}

pub(crate) fn direct_call_id(c: &Checked, eid: u32) -> Option<u32> {
    call_target(c, eid).and_then(|(fid, _, _)| (fid != u32::MAX).then_some(fid))
}

pub(super) fn is_close(f: &crate::check::FnSig) -> bool {
    f.name.split('$').next() == Some("close") && f.params.is_empty() && (f.recv.is_some() || f.recv_enum.is_some())
}

pub(super) fn closes_value(c: &Checked, eid: u32) -> bool {
    let resolved = c.expr_res.get(&crate::ast::ExprId(eid)).or_else(|| resolved_call(c, eid));
    match resolved {
        Some(ExprRes::Builtin(Builtin::DropVal(close))) => close.is_some(),
        Some(ExprRes::IfaceCall { iface, method, .. }) => c.types.ifaces.get(iface.0 as usize)
            .and_then(|i| i.methods.get(*method)).is_some_and(|m| m.name == "close" && m.params.is_empty()),
        _ => direct_call_id(c, eid).and_then(|f| c.fns.get(f as usize)).is_some_and(is_close),
    }
}

pub(crate) fn call_store_edges<'a>(c: &Checked, sum: &'a Summary, eid: u32) -> &'a [StoreEdge] {
    let Some((fid, iid, mid)) = call_target(c, eid) else {
        if eid == SC_NO { return &[]; }
        let Expr::Call { callee, .. } = c.program.arena.get_expr(crate::ast::ExprId(eid)).0 else { return &[] };
        if c.expr_ty.get(callee).is_some_and(|t| matches!(c.types.get(*t), Ty::FnPtr { .. } | Ty::Closure { .. })) {
            return sum.fnptr_stores.get(c.ty_of(*callee).0 as usize).map_or(&[], Vec::as_slice);
        }
        return &[];
    };
    if fid == u32::MAX && let Some(fid) = boxed_iface_target(c, eid) {
        let stores = &sum.stores[..sum.indexed_stores];
        let start = stores.partition_point(|e| e.fid < fid.0);
        let end = stores.partition_point(|e| e.fid <= fid.0);
        return &stores[start..end];
    }
    if fid != u32::MAX {
        let stores = &sum.stores[..sum.indexed_stores];
        let start = stores.partition_point(|e| e.fid < fid);
        let end = stores.partition_point(|e| e.fid <= fid);
        return &stores[start..end];
    }
    iid.zip(mid).and_then(|(i, m)| sum.iface_stores.get(i)?.get(m)).map_or(&[], Vec::as_slice)
}

pub(crate) fn call_intra_edges<'a>(c: &Checked, sum: &'a Summary, eid: u32) -> &'a [IntraEdge] {
    let Some(fid) = direct_call_id(c, eid).or_else(|| boxed_iface_target(c, eid).map(|f| f.0)) else { return &[] };
    let start = sum.intra_edges.partition_point(|e| e.fid < fid);
    let end = sum.intra_edges.partition_point(|e| e.fid <= fid);
    &sum.intra_edges[start..end]
}

pub(super) fn call_summary_in(c: &Checked, sum: &Summary, eid: u32, caller: Option<&crate::check::FnSig>) -> FnSummary {
    let Some((fid, iface, method)) = call_target(c, eid) else {
        if eid == SC_NO { return FnSummary::default(); }
        let Expr::Call { callee, args, .. } = c.program.arena.get_expr(crate::ast::ExprId(eid)).0 else { return FnSummary::default() };
        return match resolved_call(c, eid) {
            Some(ExprRes::Builtin(Builtin::DropVal(Some(fid)))) => sum.fns.get(fid.0 as usize).copied().unwrap_or_default(),
            Some(ExprRes::Builtin(Builtin::Store | Builtin::MemZero | Builtin::MemCopy)) => FnSummary { mut_p: 2, ..FnSummary::default() },
            // A view-free copy and an owned SDK slot load produce independent values.
            Some(ExprRes::Builtin(Builtin::Load)) if slot_load::independent(c, caller, eid, args) => FnSummary::default(),
            Some(ExprRes::Builtin(Builtin::Load | Builtin::Cast(_))) => FnSummary { ret_b: 2, ..FnSummary::default() },
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::Free | RuntimeFn::Realloc | RuntimeFn::SysRandom | RuntimeFn::Sha256Block))) => FnSummary { mut_p: 2, ..FnSummary::default() },
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::ReadFd | RuntimeFn::PreadFd | RuntimeFn::Stat))) => FnSummary { mut_p: 4, ..FnSummary::default() },
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::PollFds | RuntimeFn::Reactor))) => FnSummary { mut_p: 8, ..FnSummary::default() },
            Some(ExprRes::EnumVal(..) | ExprRes::EnumConstruct(..)) => FnSummary { ret_b: u64::MAX, ..FnSummary::default() },
            Some(ExprRes::ExternFn(xid)) => sum.externs.get(xid.0 as usize).copied().unwrap_or_else(top),
            _ if c.expr_ty.get(callee).is_some_and(|t| matches!(c.types.get(*t), Ty::FnPtr { .. } | Ty::Closure { .. })) => {
                sum.fnptr.get(c.ty_of(*callee).0 as usize).copied().unwrap_or_else(top)
            }
            _ => FnSummary::default(),
        };
    };
    if fid != u32::MAX { return sum.fns.get(fid as usize).copied().unwrap_or_default(); }
    let (Some(iid), Some(mid)) = (iface, method) else { return FnSummary::default() };
    if let Some(fid) = boxed_iface_target(c, eid) {
        return sum.fns.get(fid.0 as usize).copied().unwrap_or_else(top);
    }
    sum.iface.get(iid).and_then(|row| row.get(mid)).copied().unwrap_or_else(top)
}

fn interface_impls(c: &Checked) -> Vec<(usize, Vec<FnId>)> {
    let mut out: Vec<_> = c.vtables.iter().map(|(iid, _, fids)| (iid.0 as usize, fids.clone())).collect();
    let mut methods = vec![std::collections::HashMap::new(); c.types.structs.len()];
    for f in &c.fns {
        if let Some(sid) = f.recv { methods[sid.0 as usize].insert(f.name.as_str(), f.id); }
    }
    for (iid, iface) in c.types.ifaces.iter().enumerate() {
        for (sid, names) in methods.iter().enumerate() {
            if c.vtables.iter().any(|(i, s, _)| i.0 as usize == iid && s.0 as usize == sid) { continue; }
            let fids: Option<Vec<_>> = iface.methods.iter().map(|m| {
                let fid = *names.get(m.name.as_str())?;
                let f = &c.fns[fid.0 as usize];
                (!f.fallible && f.errs.is_empty() && f.ret == m.ret && f.params.len() == m.params.len()
                    && f.params.iter().zip(&m.params).all(|(a, b)| a.1 == b.1)
                    && Effects(f.effective_effects().0 & Effects::ENFORCED.0).diff(m.effects).is_empty()).then_some(fid)
            }).collect();
            if let Some(fids) = fids { out.push((iid, fids)); }
        }
    }
    out
}

fn update_indirect(c: &Checked, sum: &mut Summary, impls: &[(usize, Vec<FnId>)], targets: &[Vec<(FnId, bool)>; 2]) -> bool {
    let mut changed = false;
    for (iid, fids) in impls {
        for (mid, fid) in fids.iter().enumerate() {
            sum.iface_has[*iid][mid] = true;
            sum.slots.merge(&mut sum.iface[*iid][mid], sum.fns[fid.0 as usize]);
            changed |= merge(&mut sum.iface[*iid][mid], sum.fns[fid.0 as usize]);
            let start = sum.stores.partition_point(|e| e.fid < fid.0);
            let end = sum.stores.partition_point(|e| e.fid <= fid.0);
            for edge in &sum.stores[start..end] {
                let edge = StoreEdge { fid: 0, ..*edge };
                if !sum.iface_stores[*iid][mid].contains(&edge) {
                    sum.iface_stores[*iid][mid].push(edge);
                    changed = true;
                }
            }
        }
    }
    let scalar = |ty| matches!(c.types.get(ty), Ty::Bool | Ty::Int { .. } | Ty::Float { .. });
    let scalar_globals = c.externs.is_empty() && c.globals.iter().all(|g| scalar(g.ty));
    for (ti, t) in c.types.tys.iter().enumerate() {
        let (params, ret, shift, mut aliases) = match t {
            Ty::FnPtr { params, ret } => (params, ret, 0, false),
            Ty::Closure { params, ret, effects } => (params, ret, 1, effects.0 & (Effects::MEM.0 | Effects::STATE.0) != 0),
            _ => continue,
        };
        // Reuse the destination's wide row so repeated passes add facts in place.
        let mut out = FnSummary { wide: sum.fnptr[ti].wide, ..FnSummary::default() };
        let mut found = false;
        let mut retains = false;
        for &(fid, captures) in &targets[shift] {
            let f = &c.fns[fid.0 as usize];
            if f.fallible || !f.errs.is_empty() || f.recv.is_some() || f.recv_enum.is_some()
                || f.params.len() != params.len() + shift || f.ret != *ret
                || !f.params[shift..].iter().zip(params).all(|(p, ty)| p.1 == *ty || (shift == 0 && c.types.fn_param_accepts(p.1, *ty))) { continue; }
            found = true;
            aliases |= captures;
            if shift != 0 {
                let target = sum.fns[fid.0 as usize];
                for slot in 1..=params.len() {
                    if !sum.slot_facts(target, slot + shift).invoke_p { continue; }
                    if slot >= 63 { sum.slots.record(&mut out, slot as u32, INVOKE); }
                    else { out.invoke_p |= 1u64 << slot; }
                }
            }
            if shift == 0 {
                sum.slots.merge(&mut sum.fnptr[ti], sum.fns[fid.0 as usize]);
                merge(&mut out, sum.fns[fid.0 as usize]);
            }
            let start = sum.stores.partition_point(|e| e.fid < fid.0);
            let end = sum.stores.partition_point(|e| e.fid <= fid.0);
            if shift != 0 {
                retains |= start != end || sum.fns[fid.0 as usize].glob_p != 0 || !sum.invoke_args[fid.0 as usize].is_empty()
                    || f.effective_effects().0 & (Effects::MEM.0 | Effects::STATE.0) != 0;
            }
            let shift = shift as u32;
            for edge in &sum.stores[start..end] {
                if shift != 0 && edge.src_slot <= shift { continue; }
                let dst_slot = if shift != 0 && (edge.dst_slot <= shift || edge.dst_slot as usize > params.len() + shift as usize) {
                    0
                } else {
                    edge.dst_slot.saturating_sub(shift)
                };
                let src_slot = edge.src_slot - shift;
                if dst_slot as usize > params.len() || src_slot as usize > params.len() { continue; }
                let edge = StoreEdge { fid: 0, dst_slot, src_slot, ..*edge };
                if !sum.fnptr_stores[ti].contains(&edge) {
                    sum.fnptr_stores[ti].push(edge);
                    changed = true;
                }
            }
        }
        if shift != 0 {
            // A matching thunk contributes stores but does not close an open callback.
            // Captures or external state may alias even a read-only argument.
            let invoked = FnSummary { invoke_p: out.invoke_p, wide: out.wide, ..FnSummary::default() };
            let gm = if c.globals.is_empty() { 0 } else { u64::MAX };
            let overflow = params.len() >= 63;
            // Scalar globals can change without retaining an immutable argument.
            let readonly = |&ty: &TyId| match *c.types.get(ty) {
                Ty::Str => true,
                Ty::Ptr { is_const: true, inner } => scalar(inner),
                _ => scalar(ty),
            };
            let gp = if !found { u64::MAX }
                else if !aliases && !retains && !overflow && scalar_globals && params.iter().all(readonly) { 0 }
                else { gm };
            out = FnSummary { glob_p: gp, glob_mut: gm, ret_all: overflow, glob_all: overflow && gp != 0, ..top() };
            out.wide = invoked.wide;
            out.invoke_p |= invoked.invoke_p;
            sum.slots.merge(&mut out, invoked);
            if !aliases { clear_const_mut_params(c, params, &mut out); }
        } else if !found { out = unknown_fnptr_summary(c, params); }
        if (shift != 0 || !found) && !aliases && params.len() >= 64 && sum.fnptr[ti].wide == 0 {
            sum.slots.open(c, &mut out, params.iter().copied());
            sum.fnptr[ti].wide = out.wide;
        }
        sum.slots.merge(&mut sum.fnptr[ti], out);
        changed |= merge(&mut sum.fnptr[ti], out);
    }
    changed
}

pub(crate) fn build_summaries(c: &Checked, _sm: &SourceMap, facts: &super::Facts) -> Summary {
    // Permit ordinary SCCs to reach their fixed point while keeping a finite cap
    // for mutually recursive or adversarial call graphs.
    let budget = c.fns.len().saturating_mul(2).saturating_add(8).clamp(16, 512);
    let sum = build_summaries_impl::<true>(c, facts, budget);
    #[cfg(test)]
    assert_eq!(sum, build_summaries_impl::<false>(c, facts, budget));
    sum
}

fn build_summaries_impl<const CACHE_LEAVES: bool>(c: &Checked, facts: &super::Facts, budget: usize) -> Summary {
    let mut sum = Summary {
        slots: SlotTable::default(), externs: Vec::new(), return_globals: Vec::new(), converged: false,
        open_world: c.library_mode || !c.fns.iter().any(|f| f.module == 0 && !f.is_test && f.recv.is_none() && f.recv_enum.is_none() && f.name == "main"),
        fns: c.fns.iter().map(|f| {
            let is_arena = is_arena_receiver(c, f);
            FnSummary {
                ret_b: constructor_return_mask(c, facts, f),
                reset_p: u64::from(is_arena && matches!(f.name.as_str(), "reset" | "rewind")),
                is_arena,
                ..FnSummary::default()
            }
        }).collect(),
        iface: c.types.ifaces.iter().map(|i| vec![FnSummary::default(); i.methods.len()]).collect(),
        iface_has: c.types.ifaces.iter().map(|i| vec![false; i.methods.len()]).collect(),
        iface_stores: c.types.ifaces.iter().map(|i| vec![Vec::new(); i.methods.len()]).collect(), invoke_args: vec![Vec::new(); c.fns.len()],
        capture_writes: vec![Vec::new(); c.fns.len()],
        stores: Vec::new(), intra_edges: Vec::new(), indexed_stores: 0, close_paths: vec![Vec::new(); c.fns.len()],
        fnptr: vec![FnSummary::default(); c.types.tys.len()],
        fnptr_stores: vec![Vec::new(); c.types.tys.len()],
    };
    let impls = interface_impls(c);
    for (iid, fids) in &impls {
        sum.iface_has[*iid][..fids.len()].fill(true);
    }
    sum.open_summaries(c);
    let mut targets = [Vec::new(), Vec::new()];
    for r in c.expr_res.values() {
        match r {
            ExprRes::FnVal(fid) => targets[0].push((*fid, false)),
            ExprRes::Closure { thunk, captures } => targets[1].push((*thunk, !captures.is_empty())),
            _ => {}
        }
    }
    for group in &mut targets {
        group.sort_unstable_by_key(|(fid, captures)| (fid.0, *captures));
        group.dedup();
    }
    let mut bodies: Vec<_> = c.fn_bodies.iter().collect();
    bodies.sort_by_key(|(f, ..)| f.0);
    let mut has_calls = vec![false; c.fns.len()];
    for round in 0..budget {
        let changes = sum.slots.changes;
        let mut changed = false;
        let reverse = round % 2 == 1;
        let len = bodies.len();
        for idx in 0..len {
            let (fid, _, _, _, body) = bodies[if reverse { len - 1 - idx } else { idx }];
            let helper = c.drops.helpers.get(fid);
            if body.is_empty() && helper.is_none() { continue; }
            // No-call scans add fixed facts and idempotent edges. Cleanup helpers read child summaries.
            if CACHE_LEAVES && round != 0 && helper.is_none() && !has_calls[fid.0 as usize] { continue; }
            let sig = &c.fns[fid.0 as usize];
            let old_len = (sum.stores.len(), sum.intra_edges.len());
            let rows = |s: &Summary| s.capture_writes[fid.0 as usize].len() + s.invoke_args[fid.0 as usize].len() + s.close_paths[fid.0 as usize].len() + s.returned_global_count(fid.0);
            let old_rows = rows(&sum);
            let mut ast = if let Some(&ty) = helper { super::cleanup::summary(c, &sum, ty) }
                else {
                    let (mut ast, calls) = super::summary_ast::scan_ast(c, &mut sum, facts, sig, body);
                    ast.detach_buffer(c, sig);
                    has_calls[fid.0 as usize] |= calls;
                    slot_load::take_live_result(c, sig, ast)
                };
            // Dispatch passes a separately allocated environment. Only its pack site owns this check.
            if ast.glob_p & 1 != 0 && sig.recv.is_some_and(|s| c.types.structs[s.0 as usize].erased_signature.is_some()) {
                ast.glob_p &= !1;
            }
            sum.fns[fid.0 as usize].wide = ast.wide;
            changed |= merge(&mut sum.fns[fid.0 as usize], ast) || (sum.stores.len(), sum.intra_edges.len()) != old_len
                || rows(&sum) != old_rows;
        }
        sum.stores.sort_by_key(|e| e.fid);
        sum.indexed_stores = sum.stores.len();
        changed |= update_indirect(c, &mut sum, &impls, &targets);
        if !changed && sum.slots.changes == changes { sum.converged = true; break; }
    }
    sum.intra_edges.sort_by_key(|e| e.fid);
    if !sum.converged { widen_summaries(&mut sum); sum.close_paths.clear(); sum.capture_writes.clear(); }
    sum
}
