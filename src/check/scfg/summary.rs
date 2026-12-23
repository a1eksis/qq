//! Monotone interprocedural summaries for the shadow Safety CFG solver.
use super::{lower_fn, Facts};
use super::ir::*;
use crate::ast::Expr;
use crate::check::{Builtin, Checked, ExprRes};
use crate::mir::RuntimeFn;
use crate::span::SourceMap;
use crate::types::{Ty, TyId};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FnSummary {
    pub ret_b: u64,
    pub ret_a: u64,
    pub mut_p: u64,
    pub scalar_mut: u64,
    pub close_p: u64,
    pub glob_p: u64,
    pub is_arena: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StoreEdge {
    pub fid: u32,
    pub dst_slot: u8,
    pub src_slot: u8,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct Summary {
    pub fns: Vec<FnSummary>,
    pub iface: Vec<Vec<FnSummary>>,
    pub stores: Vec<StoreEdge>,
}

fn bit(slot: u8) -> u64 { if slot < 64 { 1u64 << slot } else { 0 } }

fn merge(dst: &mut FnSummary, src: FnSummary) -> bool {
    let old = *dst;
    dst.ret_b |= src.ret_b;
    dst.ret_a |= src.ret_a;
    dst.mut_p |= src.mut_p;
    dst.scalar_mut |= src.scalar_mut;
    dst.close_p |= src.close_p;
    dst.glob_p |= src.glob_p;
    *dst != old
}

fn slot(cfg: &Scfg, pid: u32) -> Option<u8> {
    let p = cfg.places.get(pid as usize)?;
    (p.root_kind == SC_ROOT_PARAM).then_some(p.root as u8)
}

fn root(cfg: &Scfg, pid: u32) -> Option<u8> { slot(cfg, pid) }

fn root_is(cfg: &Scfg, pid: u32, kind: u8) -> bool {
    cfg.places.get(pid as usize).is_some_and(|p| p.root_kind == kind)
}

fn prov(values: &[u64], cfg: &Scfg, pid: u32) -> u64 {
    if pid == SC_NO { return 0; }
    values.get(pid as usize).copied().unwrap_or_else(|| root(cfg, pid).map_or(0, bit))
}

fn is_arena_receiver(c: &Checked, sig: &crate::check::FnSig) -> bool {
    if sig.has_arena_trust { return true; }
    let Some(sid) = sig.recv else { return false };
    let s = &c.types.structs[sid.0 as usize];
    if !c.program.modules[s.module].is_std { return false; }
    matches!(s.name.as_str(), "Pool" | "Arena")
}

pub(super) fn is_view(c: &Checked, ty: TyId) -> bool {
    ty != c.types.error && super::super::safety_util::is_escape_ty(&c.types, ty, &mut Vec::new())
}

fn is_scalar(c: &Checked, ty: TyId) -> bool {
    matches!(c.types.get(ty), Ty::Bool | Ty::Int { .. } | Ty::Float { .. } | Ty::Str | Ty::Bytes)
}

fn call_name(c: &Checked, eid: u32) -> Option<&str> {
    let Expr::Call { callee, .. } = c.program.arena.get_expr(crate::ast::ExprId(eid)).0 else { return None };
    match c.program.arena.get_expr(*callee).0 {
        Expr::Field { name, .. } | Expr::Ident(name) => Some(name.as_str()),
        _ => None,
    }
}

fn call_target(c: &Checked, eid: u32) -> Option<(u32, Option<usize>, Option<usize>)> {
    if eid == SC_NO { return None; }
    let Expr::Call { callee, .. } = c.program.arena.get_expr(crate::ast::ExprId(eid)).0 else { return None };
    match c.expr_res.get(callee) {
        Some(ExprRes::Fn(fid) | ExprRes::FnVal(fid)) => Some((fid.0, None, None)),
        Some(ExprRes::MethodCall { func, .. }) => Some((func.0, None, None)),
        Some(ExprRes::IfaceCall { iface, method, .. }) => Some((u32::MAX, Some(iface.0 as usize), Some(*method))),
        _ => None,
    }
}

pub(crate) fn direct_call_id(c: &Checked, eid: u32) -> Option<u32> {
    call_target(c, eid).and_then(|(fid, _, _)| (fid != u32::MAX).then_some(fid))
}

pub(crate) fn call_summary(c: &Checked, sum: &Summary, eid: u32) -> FnSummary {
    let Some((fid, iface, method)) = call_target(c, eid) else {
        if eid == SC_NO { return FnSummary::default(); }
        let Expr::Call { callee, .. } = c.program.arena.get_expr(crate::ast::ExprId(eid)).0 else { return FnSummary::default() };
        return match c.expr_res.get(callee) {
            Some(ExprRes::Builtin(Builtin::DropVal(Some(fid)))) => sum.fns.get(fid.0 as usize).copied().unwrap_or_default(),
            Some(ExprRes::Builtin(Builtin::DropVal(None) | Builtin::Store | Builtin::MemZero | Builtin::MemCopy)) => FnSummary { mut_p: bit(1), close_p: if matches!(c.expr_res.get(callee), Some(ExprRes::Builtin(Builtin::DropVal(None)))) { bit(1) } else { 0 }, ..FnSummary::default() },
            Some(ExprRes::Builtin(Builtin::Load | Builtin::Cast(_))) => FnSummary { ret_b: bit(1), ..FnSummary::default() },
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::Free))) => FnSummary { mut_p: bit(1), close_p: bit(1), ..FnSummary::default() },
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::Realloc | RuntimeFn::SysRandom | RuntimeFn::Sha256Block))) => FnSummary { mut_p: bit(1), ..FnSummary::default() },
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::ReadFd))) => FnSummary { mut_p: bit(2), ..FnSummary::default() },
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::PollFds))) => FnSummary { mut_p: bit(3), ..FnSummary::default() },
            Some(ExprRes::EnumVal(..)) => FnSummary { ret_b: u64::MAX, ..FnSummary::default() },
            _ if c.expr_ty.get(callee).is_some_and(|t| matches!(c.types.get(*t), Ty::FnPtr { .. })) => fnptr_summary(c, sum, c.expr_ty.get(callee).copied().unwrap_or(c.types.error)),
            _ if c.expr_ty.get(callee).is_some_and(|t| matches!(c.types.get(*t), Ty::Closure { .. })) => FnSummary { ret_b: u64::MAX, mut_p: u64::MAX, ..FnSummary::default() },
            _ => FnSummary::default(),
        };
    };
    if fid != u32::MAX { return sum.fns.get(fid as usize).copied().unwrap_or_default(); }
    let (Some(iid), Some(mid)) = (iface, method) else { return FnSummary::default() };
    if let Some(s) = sum.iface.get(iid).and_then(|row| row.get(mid)) { *s }
    else { FnSummary { ret_b: u64::MAX, mut_p: u64::MAX, glob_p: u64::MAX, ..FnSummary::default() } }
}

fn fnptr_summary(c: &Checked, sum: &Summary, ty: TyId) -> FnSummary {
    let Ty::FnPtr { params, ret } = c.types.get(ty) else { return FnSummary { ret_b: u64::MAX, mut_p: u64::MAX, glob_p: u64::MAX, ..FnSummary::default() } };
    let mut out = FnSummary::default();
    let mut found = false;
    for r in c.expr_res.values() {
        let ExprRes::FnVal(fid) = r else { continue };
        let Some(sig) = c.fns.get(fid.0 as usize) else { continue };
        if sig.recv.is_some() || sig.params.len() != params.len() || sig.ret != *ret
            || !sig.params.iter().zip(params).all(|(a, b)| a.1 == *b) { continue; }
        found = true;
        if let Some(s) = sum.fns.get(fid.0 as usize) { let _ = merge(&mut out, *s); }
    }
    if found { out } else { FnSummary { ret_b: u64::MAX, mut_p: u64::MAX, glob_p: u64::MAX, ..FnSummary::default() } }
}

fn add_store(stores: &mut Vec<StoreEdge>, fid: u32, dst: u8, src: u8) -> bool {
    if stores.iter().any(|e| e.fid == fid && e.dst_slot == dst && e.src_slot == src) { return false; }
    stores.push(StoreEdge { fid, dst_slot: dst, src_slot: src });
    true
}

fn scan_cfg(c: &Checked, cfg: &Scfg, sum: &Summary, facts: &Facts, out: &mut FnSummary, stores: &mut Vec<StoreEdge>) {
    let mut values = vec![0u64; cfg.places.len()];
    for (i, p) in cfg.places.iter().enumerate() {
        if p.root_kind == SC_ROOT_PARAM { values[i] = bit(p.root as u8); }
    }
    for op in &cfg.ops {
        let dst = op.dst;
        let src = op.src;
        let src_mask = prov(&values, cfg, src) | prov(&values, cfg, op.place);
        match op.kind {
            SC_BORROW | SC_COPY | SC_MOVE | SC_ASSIGN => {
                if dst != SC_NO { values[dst as usize] = prov(&values, cfg, src); }
                if let Some(d) = root(cfg, dst) {
                    let mask = bit(d);
                    if op.kind != SC_BORROW && op.place != SC_NO && op.place != dst && (op.subkind == 1 || op.kind == SC_MOVE) { out.mut_p |= mask; }
                    if op.kind == SC_BORROW && src_mask != 0 {
                        for s in 0..64 { if src_mask & (1u64 << s) != 0 { let _ = add_store(stores, cfg.fn_id, d, s as u8); } }
                    }
                }
                if root_is(cfg, dst, SC_ROOT_GLOBAL) && src_mask != 0 { out.glob_p |= src_mask; }
                if op.kind == SC_ASSIGN && cfg.places.get(dst as usize).is_some_and(|p| p.projection_len > 0)
                    && let Some(d) = root(cfg, dst)
                {
                    if is_scalar(c, c.expr_ty.get(&crate::ast::ExprId(op.origin_expr)).copied().unwrap_or(c.types.error)) { out.scalar_mut |= bit(d); }
                    else { out.mut_p |= bit(d); }
                }
            }
            SC_CALL => {
                let cs = call_summary(c, sum, op.origin_expr);
                let receiver = prov(&values, cfg, op.place);
                if matches!(call_name(c, op.origin_expr), Some("close" | "drop_val")) {
                    out.close_p |= receiver | src_mask;
                    out.mut_p |= receiver | src_mask;
                }
                if dst != SC_NO {
                    let mut m = 0;
                    if cs.ret_b & 1 != 0 { m |= prov(&values, cfg, op.place); }
                    if cs.ret_a & 1 != 0 { m |= src_mask; }
                    if m != 0 { values[dst as usize] = m; }
                }
                if let Some(r) = root(cfg, op.place) {
                    if cs.mut_p & 1 != 0 { out.mut_p |= bit(r); }
                    if cs.scalar_mut & 1 != 0 { out.scalar_mut |= bit(r); }
                    if cs.close_p & 1 != 0 { out.close_p |= bit(r); }
                }
                let start = op.aux as usize;
                let count = op.target as usize;
                if let Expr::Call { args, .. } = c.program.arena.get_expr(crate::ast::ExprId(op.origin_expr)).0 {
                    for i in 0..count.min(args.len()) {
                        let pid = cfg.values.get(start + i).copied().unwrap_or(SC_NO);
                        let pi = c.call_arg_order.get(&crate::ast::ExprId(op.origin_expr)).and_then(|v| v.get(i)).copied().unwrap_or(i);
                        let b = bit((pi + 1) as u8);
                        if let Some(r) = root(cfg, pid) {
                            if cs.mut_p & b != 0 { out.mut_p |= bit(r); }
                            if cs.close_p & b != 0 { out.close_p |= bit(r); }
                            if cs.glob_p & b != 0 { out.glob_p |= bit(r); }
                        }
                        if cs.ret_b & b != 0 && dst != SC_NO { values[dst as usize] |= prov(&values, cfg, pid); }
                    }
                }
            }
            SC_CLOSE => if let Some(r) = root(cfg, op.place) { out.close_p |= bit(r); out.mut_p |= bit(r); },
            SC_UNINIT => {}
            SC_EXIT if op.subkind == SC_RETURN => {
                let m = prov(&values, cfg, src);
                let ret = c.fns.get(cfg.fn_id as usize).map_or(c.types.error, |f| f.ret);
                if is_view(c, ret) && !facts.owns(ret) {
                    out.ret_b |= m;
                    if out.is_arena { out.ret_a |= m; }
                }
                if let Some(r) = root(cfg, src) { out.ret_b |= bit(r); }
            }
            _ => {}
        }
        if op.kind == SC_ASSIGN && root_is(cfg, dst, SC_ROOT_GLOBAL) && src_mask != 0 { out.glob_p |= src_mask; }
        if op.kind == SC_ASSIGN && is_scalar(c, c.expr_ty.get(&crate::ast::ExprId(op.origin_expr)).copied().unwrap_or(c.types.error))
            && let Some(r) = root(cfg, dst) { out.scalar_mut |= bit(r); }
    }
}

fn interface_rows(c: &Checked, sums: &[FnSummary]) -> Vec<Vec<FnSummary>> {
    let mut rows = vec![Vec::new(); c.types.ifaces.len()];
    for (iid, iface) in c.types.ifaces.iter().enumerate() { rows[iid] = vec![FnSummary::default(); iface.methods.len()]; }
    for (iid, _sid, fids) in &c.vtables {
        let row = &mut rows[iid.0 as usize];
        for (i, fid) in fids.iter().enumerate() { if let Some(s) = sums.get(fid.0 as usize) && let Some(dst) = row.get_mut(i) { merge(dst, *s); } }
    }
    rows
}

pub(crate) fn build_summaries(c: &Checked, sm: &SourceMap) -> Summary {
    let facts = Facts::new(c);
    let mut sum = Summary { fns: vec![FnSummary::default(); c.fns.len()], iface: Vec::new(), stores: Vec::new() };
    let mut cfgs = Vec::new();
    for (fid, body) in c.fn_bodies.iter().map(|(f, _, _, _, b)| (*f, b)) {
        let Some(sig) = c.fns.get(fid.0 as usize) else { continue };
        let cfg = lower_fn(c, sm, &facts, sig, body);
        cfgs.push((fid.0, cfg, body.clone()));
    }
    for _ in 0..6 {
        let prior = sum.clone();
        let mut changed = false;
        for (fid, cfg, body) in &cfgs {
            let Some(sig) = c.fns.get(*fid as usize) else { continue };
            let mut next = prior.fns[*fid as usize];
            next.is_arena |= is_arena_receiver(c, sig);
            let mut stores = Vec::new();
            scan_cfg(c, cfg, &prior, &facts, &mut next, &mut stores);
            let old_store_len = sum.stores.len();
            let ast = super::summary_ast::scan_ast(c, &prior, &mut sum, sig, body, next.is_arena, &facts);
            let _ = merge(&mut next, ast);
            if merge(&mut sum.fns[*fid as usize], next) { changed = true; }
            if sum.stores.len() != old_store_len { changed = true; }
            for edge in stores { if !sum.stores.contains(&edge) { sum.stores.push(edge); changed = true; } }
        }
        let rows = interface_rows(c, &sum.fns);
        if rows != sum.iface { sum.iface = rows; changed = true; }
        if !changed { break; }
    }
    sum
}
