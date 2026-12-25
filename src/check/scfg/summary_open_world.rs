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
