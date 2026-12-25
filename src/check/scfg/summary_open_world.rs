//! Open-world interface dispatch and conservative summary budget fallback.
use super::*;
use crate::check::safety_util;

pub(super) fn top() -> FnSummary {
    FnSummary { ret_b: u64::MAX, mut_p: u64::MAX, invoke_p: u64::MAX, glob_p: u64::MAX, glob_mut: u64::MAX, ..FnSummary::default() }
}

pub(super) fn is_arena_receiver(c: &Checked, sig: &crate::check::FnSig) -> bool {
    if sig.has_arena_trust { return true; }
    let Some(sid) = sig.recv else { return false };
    let Some(s) = c.types.structs.get(sid.0 as usize) else { return false };
    if s.name == "Pool" && c.program.modules.get(s.module).is_some_and(|m| m.name == "pool") { return true; }
    s.name == "Arena" && safety_util::std_short_name(&c.program.modules, s.module) == Some("mem")
}

pub(super) fn boxed_iface_target(c: &Checked, eid: u32) -> Option<FnId> {
    let ExprRes::IfaceCall { recv, iface, method } = c.expr_res.get(&crate::ast::ExprId(eid))
        .or_else(|| resolved_call(c, eid))? else { return None };
    let mut receiver = *recv;
    for _ in 0..4 {
        if let Some(&vt) = c.expr_iface_box.get(&receiver) {
            let (boxed_iface, _, fids) = c.vtables.get(vt as usize)?;
            if *boxed_iface == *iface { return fids.get(*method).copied(); }
            return None;
        }
        match c.program.arena.get_expr(receiver).0 {
            Expr::Cast { inner, .. } => receiver = *inner,
            _ => return None,
        }
    }
    None
}

fn widened_top() -> FnSummary {
    FnSummary {
        ret_b: u64::MAX, ret_a: u64::MAX, mut_p: u64::MAX, scalar_mut: u64::MAX,
        close_borrow: u64::MAX, close_p: u64::MAX, reset_p: u64::MAX, invoke_p: u64::MAX, glob_p: u64::MAX, glob_mut: u64::MAX,
        mut_self_fmask: u64::MAX, mut_p0_fmask: u64::MAX, ret_p0_fmask: u64::MAX,
        scalar_self_fmask: u64::MAX, ret_self_fmask: u64::MAX, ret_self_anchor: u64::MAX,
        ret_all: true, glob_all: true, ..FnSummary::default()
    }
}

pub(super) fn widen_summaries(sum: &mut Summary) {
    sum.fns.fill(widened_top());
    for row in &mut sum.iface { row.fill(widened_top()); }
    sum.fnptr.fill(widened_top());
    sum.stores.clear(); sum.indexed_stores = 0;
    sum.intra_edges.clear();
    for row in &mut sum.iface_stores { row.clear(); }
    for row in &mut sum.fnptr_stores { row.clear(); }
    for row in &mut sum.invoke_args { row.clear(); }
}

pub(super) fn is_const_read_only_param(c: &Checked, ty: TyId) -> bool {
    let (Ty::Ptr { is_const: true, inner } | Ty::Slice { is_const: true, inner }) = *c.types.get(ty) else { return false };
    let external_mut = |t| crate::check::safety_arena::has_ext_mut_ptr(&c.types, &c.program.modules, t, &mut Vec::new());
    // Keep embedded Cells and external mutable handles conservative.
    !external_mut(ty) && !external_mut(inner)
}

pub(super) fn clear_const_mut_params(c: &Checked, params: &[TyId], out: &mut FnSummary) {
    for (i, &ty) in params.iter().take(62).enumerate() {
        if is_const_read_only_param(c, ty) { out.mut_p &= !(1 << (i + 1)); }
    }
    if params.len() >= 63 && params[62..].iter().all(|&ty| is_const_read_only_param(c, ty)) {
        out.mut_p &= !(1 << 63);
    }
}

pub(super) fn unknown_fnptr_summary(c: &Checked, params: &[TyId]) -> FnSummary {
    let overflow = params.len() >= 63;
    let mut out = FnSummary { glob_mut: 0, ret_all: overflow, glob_all: overflow, ..top() };
    clear_const_mut_params(c, params, &mut out);
    out
}

pub(super) fn unknown_iface_summary(c: &Checked, iid: usize, mid: usize) -> FnSummary {
    let method = c.types.ifaces.get(iid).and_then(|i| i.methods.get(mid));
    let effect = method.map_or(Effects::STATE.0, |m| m.effects.0);
    let gp = if effect & (Effects::MEM.0 | Effects::STATE.0) != 0 { u64::MAX } else { 0 };
    let params: Vec<TyId> = method.map_or_else(Vec::new, |m| m.params.iter().map(|p| p.1).collect());
    let ret_b = method.is_none_or(|m| safety_util::is_escape_ty(&c.types, m.ret, &mut Vec::new()));
    let overflow = params.len() >= 63;
    let mut out = FnSummary {
        ret_b: if ret_b { u64::MAX } else { 0 }, mut_p: u64::MAX, invoke_p: u64::MAX, glob_p: gp, glob_mut: gp,
        ret_all: overflow, glob_all: overflow && gp != 0, ..FnSummary::default()
    };
    clear_const_mut_params(c, &params, &mut out);
    out
}

pub(super) fn unknown_extern_summary(c: &Checked, xid: crate::types::ExternId) -> FnSummary {
    let Some(ex) = c.externs.get(xid.0 as usize) else { return top() };
    let mut out = FnSummary { glob_mut: u64::MAX, ..FnSummary::default() };
    let ret_view = safety_util::is_escape_ty(&c.types, ex.ret, &mut Vec::new());
    for (i, &(_, ty)) in ex.params.iter().enumerate() {
        let bit = crate::check::scfg::ir::slot_bit(i + 1);
        let flags = extern_flags(c, ty, ret_view);
        if matches!(c.types.get(ty), Ty::FnPtr { .. } | Ty::Closure { .. }) {
            out.invoke_p |= bit;
        }
        if flags & MUTATE != 0 { out.mut_p |= bit; }
        if flags & BORROW != 0 { out.ret_b |= bit; }
        if flags & GLOBAL != 0 { out.glob_p |= bit; }
    }
    out
}
