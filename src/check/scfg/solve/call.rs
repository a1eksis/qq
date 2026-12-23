//! Call provenance, mutation and storage effects for the Safety CFG solver.
use super::*;
use super::alias::check_alias;

pub(super) fn prop_slot(cfg: &Scfg, st: &mut State, dst: u64, src_pid: u32, span: ScfgSpan, kind: u8, allow_temp: bool) {
    if dst == u64::MAX || src_pid == SC_NO || src_pid as usize >= cfg.places.len() { return; }
    let sk = place_key(cfg, src_pid);
    let srk = root_key(cfg, src_pid);
    let exact = sk != srk && st.deps.iter().any(|d| d.place == sk);
    let deps: Vec<_> = st.deps.iter().copied().filter(|d| d.place == sk || (!exact && d.place == srk)).collect();
    if deps.is_empty() && (allow_temp || root_kind(sk) != SC_ROOT_TEMP) {
        let _ = add_dep(st, Dep { place: dst, target: sk, origin: span, kind, ..Dep::default() });
    } else {
        for d in deps { let _ = add_dep(st, Dep { place: dst, kind: if kind == 3 { 3 } else { d.kind }, ..d }); }
    }
}
fn scalar_ptr(c: &Checked, eid: u32) -> bool {
    let Some(&ty) = c.expr_ty.get(&ExprId(eid)) else { return false };
    is_scalar_ty(c, ty) || matches!(c.types.get(ty), Ty::Ptr { inner, .. } if is_scalar_ty(c, *inner))
}
#[allow(clippy::too_many_arguments)]
fn effect(c: &Checked, cfg: &Scfg, st: &mut State, pid: u32, eid: u32, span: ScfgSpan, mutates: bool, closes: bool, arena: bool) {
    if pid == SC_NO || pid as usize >= cfg.places.len() || (!closes && scalar_ptr(c, eid)) { return; }
    let pk = place_key(cfg, pid); let rk = root_key(cfg, pid);
    let pointer = c.expr_ty.get(&ExprId(eid)).is_some_and(|t| matches!(c.types.get(*t), Ty::Ptr { .. }));
    if root_kind(rk) != SC_ROOT_TEMP {
        if closes { let _ = add_event(&mut st.closed, pk, span); st.inval(pk, span, true); }
        else if mutates && !pointer { st.inval(pk, span, arena); }
    }
    if !pointer && !closes { return; }
    let exact = pk != rk && st.deps.iter().any(|d| d.place == pk);
    let deps = st.deps.clone();
    for d in &deps {
        if d.place != pk && (exact || d.place != rk) { continue; }
        if d.target == pk || d.target == rk || d.kind == 3 || (!pointer && d.kind == 0) { continue; }
        if closes { let _ = add_event(&mut st.closed, d.target, span); st.inval(d.target, span, true); }
        else if mutates { st.inval_except(d.target, pk, span, arena); }
        for d2 in &deps {
            if d2.place != d.target || d2.target == d.target || d2.kind == 3 { continue; }
            if closes { let _ = add_event(&mut st.closed, d2.target, span); st.inval(d2.target, span, true); }
            else if mutates { st.inval_except(d2.target, pk, span, arena); }
        }
    }
}
fn slot_place(c: &Checked, cfg: &Scfg, op: ScfgOp, slot: u8) -> u32 {
    if slot == 0 { return op.place; }
    let i = slot as usize - 1;
    let ai = c.call_arg_order.get(&ExprId(op.origin_expr)).and_then(|v| v.iter().position(|p| *p == i)).unwrap_or(i);
    if ai >= op.target as usize { return SC_NO; }
    cfg.values.get(op.aux as usize + ai).copied().unwrap_or(SC_NO)
}
#[allow(clippy::too_many_arguments)]
fn store_edge(c: &Checked, cfg: &Scfg, st: &mut State, edge: super::super::summary::StoreEdge, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    let dst = slot_place(c, cfg, op, edge.dst_slot); let src = slot_place(c, cfg, op, edge.src_slot);
    if dst == SC_NO || src == SC_NO { return; }
    let dk = place_key(cfg, dst); let sk = place_key(cfg, src);
    prop_slot(cfg, st, dk, src, op.span, 0, false);
    if emit_it && st.trust == 0 {
        let local = st.deps.iter().find(|d| d.place == sk && local_temp(d.target)).map(|d| (d.target, d.origin))
            .or_else(|| (!st.deps.iter().any(|d| d.place == sk) && root_kind(sk) == SC_ROOT_LOCAL).then_some((sk, op.span)));
        if let Some((target, origin)) = local {
            let escaping = |key| matches!(root_kind(key), SC_ROOT_PARAM | SC_ROOT_GLOBAL);
            let escaped = escaping(dk) || st.deps.iter().any(|d| d.place == dk && d.target != dk && d.kind != 3
                && (escaping(d.target) || st.deps.iter().any(|d2| d2.place == d.target && d2.kind != 3 && escaping(d2.target))));
            if escaped { emit(out, diag(DIAG_ESCAPE, cfg, target, op.span, origin, op.span)); }
        }
    }
    let deps = st.deps.clone();
    for d in deps {
        if d.place == dk && d.target != dk && matches!(d.kind, 1 | 2) { prop_slot(cfg, st, d.target, src, op.span, 0, false); }
    }
}
fn receiver(c: &Checked, op: ScfgOp) -> Option<ExprId> {
    if op.origin_expr == SC_NO { return None; }
    let Expr::Call { callee, .. } = c.program.arena.get_expr(ExprId(op.origin_expr)).0 else { return None };
    if let Expr::Field { base, .. } = c.program.arena.get_expr(*callee).0 { Some(*base) } else { None }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn transfer_call(c: &Checked, cfg: &Scfg, st: &mut State, facts: &Facts, sum: &Summary, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    let dk = place_key(cfg, op.dst);
    if op.subkind == 3 && op.src != SC_NO {
        if dk != u64::MAX { prop_slot(cfg, st, dk, op.src, op.span, 0, false); }
        return;
    }
    if op.subkind == 4 && op.src != SC_NO {
        check_read(cfg, st, op.src, op.span, emit_it, out);
        if dk != u64::MAX { st.copy_deps(dk, place_key(cfg, op.src)); }
        return;
    }
    for i in 0..op.target {
        if let Some(&p) = cfg.values.get(op.aux as usize + i as usize) { check_read(cfg, st, p, op.span, emit_it, out); }
    }
    check_read(cfg, st, op.place, op.span, emit_it, out);
    if emit_it && st.trust == 0 && check_alias(c, cfg, st, facts, sum, op) {
        emit(out, diag(DIAG_ALIAS_MUT, cfg, if op.place != SC_NO { place_key(cfg, op.place) } else { 0 }, op.span, op.span, op.span));
    }
    let cs = call_summary(c, sum, op.origin_expr);
    let is_ctor = c.expr_ty.get(&ExprId(op.origin_expr)).is_some_and(|t| facts.owns(*t));
    let recv = receiver(c, op);
    let args = if op.origin_expr != SC_NO {
        match c.program.arena.get_expr(ExprId(op.origin_expr)).0 { Expr::Call { args, .. } => &args[..], _ => &[] }
    } else { &[] };
    let arg_bit = |i: usize| {
        let pi = c.call_arg_order.get(&ExprId(op.origin_expr)).and_then(|v| v.get(i)).copied().unwrap_or(i);
        (pi, if pi < 63 { 1u64 << (pi + 1) } else { 0 })
    };
    let arg_place = |i: usize| cfg.values.get(op.aux as usize + i).copied().unwrap_or(SC_NO);
    if dk != u64::MAX {
        st.clear_moved_closed(dk);
        st.clear_deps(dk);
        if call_returns_view(c, op) && !is_ctor {
            if op.place != SC_NO && !recv.is_some_and(|id| namespace_expr(c, id)) && (cs.ret_b & 1 != 0 || cs.ret_a & 1 != 0) {
                let allow_temp = recv.is_some_and(|id| facts.owns(c.ty_of(id)));
                prop_slot(cfg, st, dk, op.place, op.span, if cs.ret_a & 1 != 0 || cs.is_arena { 3 } else { 0 }, allow_temp);
            }
            for (i, arg) in args.iter().enumerate().take(op.target as usize) {
                let (pi, bit) = arg_bit(i);
                if ((cs.ret_b | cs.ret_a) & bit != 0 || (cs.ret_all && pi >= 63))
                    && (facts.owns(c.ty_of(arg.value)) || is_view_expr(c, arg.value.0)) {
                    prop_slot(cfg, st, dk, arg_place(i), op.span, if cs.ret_a & bit != 0 { 3 } else { 0 }, facts.owns(c.ty_of(arg.value)));
                }
            }
        }
    }
    let inc_ar = call_is_arena_reset(c, op);
    let mut_recv = op.place != SC_NO && (cs.mut_p | cs.close_p) & 1 != 0;
    if mut_recv {
        let is_arena = !inc_ar && cs.close_p & 1 == 0 && (cs.is_arena || recv.is_some_and(|id| arena_ty(c, c.ty_of(id))));
        if !is_arena { effect(c, cfg, st, op.place, recv.map_or(SC_NO, |id| id.0), op.span, cs.mut_p & 1 != 0, cs.close_p & 1 != 0, inc_ar); }
    }
    for gi in 0..63 { if cs.glob_mut & (1 << gi) != 0 { st.kill_splits((SC_ROOT_GLOBAL as u64) << 56 | gi); } }
    if mut_recv && recv.is_some_and(|id| facts.owns(c.ty_of(id))) {
        for (i, arg) in args.iter().enumerate().take(op.target as usize) {
            if is_view_expr(c, arg.value.0) && !recv.is_some_and(|id| byte_buffer_method(c, id)) {
                check_self(st, cfg, place_key(cfg, op.place), place_key(cfg, arg_place(i)), true, op.span, emit_it, out);
            }
        }
    }
    if emit_it && st.trust == 0 && (cs.glob_p != 0 || cs.glob_all) {
        for (i, arg) in args.iter().enumerate().take(op.target as usize) {
            if !is_view_expr(c, arg.value.0) && !facts.owns(c.ty_of(arg.value)) { continue; }
            let (pi, bit) = arg_bit(i);
            if cs.glob_p & bit == 0 && !(cs.glob_all && pi >= 63) { continue; }
            let ak = place_key(cfg, arg_place(i));
            if root_kind(ak) == SC_ROOT_TEMP && (matches!(c.program.arena.get_expr(arg.value).0, Expr::FStr(_)) || facts.owns(c.ty_of(arg.value))) {
                emit(out, diag(DIAG_ESCAPE, cfg, ak, op.span, op.span, op.span));
            } else if let Some(d) = st.deps.iter().find(|d| d.place == ak && local_temp(d.target)) {
                emit(out, diag(DIAG_ESCAPE, cfg, d.target, op.span, d.origin, op.span));
            }
        }
    }
    for (i, arg) in args.iter().enumerate().take(op.target as usize) {
        let (_, bit) = arg_bit(i);
        if (cs.mut_p | cs.close_p) & bit != 0 {
            let is_arena = !inc_ar && cs.close_p & bit == 0 && arena_ty(c, c.ty_of(arg.value));
            if !is_arena { effect(c, cfg, st, arg_place(i), arg.value.0, op.span, cs.mut_p & bit != 0, cs.close_p & bit != 0, inc_ar); }
        }
        if (cs.mut_p | cs.scalar_mut | cs.close_p) & bit != 0 { st.kill_splits(place_key(cfg, arg_place(i))); }
    }
    for &edge in super::super::summary::call_store_edges(c, sum, op.origin_expr) {
        store_edge(c, cfg, st, edge, op, emit_it, out);
    }
}
