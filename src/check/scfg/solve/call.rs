//! Call provenance, mutation and storage effects for the Safety CFG solver.
use super::*;
mod receiver;
mod store;
mod parameter;
#[cfg(test)]
mod arena_tests;
#[cfg(test)]
mod reset_span_tests;
use super::alias::{check_alias, expr_key};
use super::super::summary::{call_intra_edges, direct_call_id};
use super::super::args::actual_args;

#[allow(clippy::too_many_arguments)]
pub(super) fn prop_slot(cfg: &Scfg, st: &mut State, dst: u64, src_pid: u32, span: ScfgSpan, kind: u8, allow_temp: bool, exact_address: bool) {
    if dst == u64::MAX || src_pid == SC_NO || src_pid as usize >= cfg.places.len() { return; }
    let sk = place_key(cfg, src_pid);
    let deps: Vec<_> = st.source_deps(sk).copied().collect();
    if deps.is_empty() && (allow_temp || root_kind(sk) != SC_ROOT_TEMP) {
        let _ = add_dep(st, Dep { place: dst, target: sk, origin: span, kind, ..Dep::default() });
    } else {
        for d in deps { let _ = add_dep(st, Dep { place: dst, kind: if kind == 3 { 3 } else { d.kind }, address: exact_address && d.address, ..d }); }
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
    let ek = if eid == SC_NO { u64::MAX } else { expr_key(c, cfg, ExprId(eid), 0) };
    let except = if ek == u64::MAX { pk } else { ek };
    let pointer = c.expr_ty.get(&ExprId(eid)).is_some_and(|t| matches!(c.types.get(*t), Ty::Ptr { .. }));
    if root_kind(rk) != SC_ROOT_TEMP {
        if closes { let _ = add_event(&mut st.closed, pk, span); st.end_lifetime(pk, span); }
        else if mutates && !pointer { st.inval(pk, span, arena); }
    }
    if !pointer && !closes { return; }
    let exact = pk != rk && st.deps.iter().any(|d| d.place == pk);
    // Effects change generations and events, leaving alias selectors intact.
    let deps_len = st.deps.len();
    for i in 0..deps_len {
        let d = st.deps[i];
        if d.place != pk && (exact || d.place != rk) { continue; }
        if d.target == pk || d.target == rk || !d.physical() || (!pointer && d.kind == 0) { continue; }
        if closes { let _ = add_event(&mut st.closed, d.target, span); st.end_lifetime(d.target, span); }
        else if mutates { st.inval_except(d.target, except, span, arena); }
        if closes && pointer { continue; }
        for j in 0..deps_len {
            let d2 = st.deps[j];
            if d2.place != d.target || d2.target == d.target || !d2.physical() { continue; }
            if closes { let _ = add_event(&mut st.closed, d2.target, span); st.end_lifetime(d2.target, span); }
            else if mutates { st.inval_except(d2.target, except, span, arena); }
        }
    }
}
fn slot(c: &Checked, cfg: &Scfg, op: ScfgOp, wanted: u8) -> (u32, Option<ExprId>) {
    if wanted == 0 { return (op.place, receiver(c, op)); }
    let mut out = (SC_NO, None);
    for (i, arg) in actual_args(c, op.origin_expr).enumerate().take(op.target as usize) {
        let pi = arg.param.unwrap_or(i) + 1;
        if pi == wanted as usize || (wanted == 63 && pi >= 63) {
            out = (cfg.values.get(op.aux as usize + i).copied().unwrap_or(SC_NO), Some(arg.expr));
        }
    }
    out
}
fn local_vector_storage(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp, expression: Option<ExprId>) -> bool {
    // Direct methods on a local Vec retain values in its owned element storage.
    let Some(id) = expression else { return false };
    if root_kind(root_key(cfg, op.place)) != SC_ROOT_LOCAL
        || !matches!(c.program.arena.get_expr(id).0, Expr::Ident(_)) { return false; }
    let Some((sid, false, _)) = c.vec_buf_elem(c.ty_of(id)) else { return false };
    let record = &c.types.structs[sid.0 as usize];
    if super::super::super::safety_util::std_short_name(&c.program.modules, record.module) != Some("vec") { return false; }
    let backing = compose_field(root_key(cfg, op.place), 0);
    if st.deps.iter().any(|d| field_tag(d.place) != 0 && overlap(d.place, backing)) { return false; }
    direct_call_id(c, op.origin_expr).is_some_and(|fid| {
        let function = &c.fns[fid as usize];
        function.recv == Some(sid) && function.module == record.module
    })
}
#[allow(clippy::too_many_arguments)]
fn store_edge(c: &Checked, cfg: &Scfg, st: &mut State, edge: super::super::summary::StoreEdge, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    let (dst, dst_expr) = slot(c, cfg, op, edge.dst_slot);
    if edge.dst_slot == edge.src_slot {
        store::sibling(c, cfg, st, edge, op, dst, dst_expr);
        return;
    }
    let (src, src_expr) = slot(c, cfg, op, edge.src_slot);
    if dst == SC_NO || src == SC_NO { return; }
    let dk = place_key(cfg, dst); let sk = place_key(cfg, src);
    let local_storage = edge.dst_slot == 0 && local_vector_storage(c, cfg, st, op, dst_expr);
    let old = st.deps.clone();
    let content = store::source(c, cfg, &old, src, src_expr, edge.src_path, op.span);
    let installed = !local_storage && store::install(c, cfg, st, &old, edge, op, dst, dst_expr, &content);
    if local_storage || !installed { content.propagate(st, dk, op.span); }
    let mutable_ref = edge.dst_slot == 0 || dst_expr.is_none_or(|id| match c.types.get(c.ty_of(id)) {
        Ty::Ptr { .. } | Ty::Slice { .. } => true,
        Ty::Struct(_) => is_view_expr(c, id.0),
        _ => false,
    });
    let literal = src_expr.is_some_and(|id| matches!(c.program.arena.get_expr(id).0,
        Expr::Str(_) | Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Char(_) | Expr::None));
    if emit_it && st.trust == 0 && mutable_ref && !literal {
        let local = content.deps.iter().find(|d| d.lifetime() && local_temp(d.target)).map(|d| (d.target, d.origin))
            .or_else(|| (content.deps.is_empty() && !content.selected
                && ((root_kind(sk) == SC_ROOT_LOCAL && edge.src_slot == 0)
                    || (root_kind(sk) == SC_ROOT_TEMP && src_expr.is_some_and(|id| matches!(c.program.arena.get_expr(id).0, Expr::FStr(_))))))
                .then_some((sk, op.span)));
        let self_root = (SC_ROOT_PARAM as u64) << 56;
        if let Some((target, origin)) = local
            && !(root_only(dk) == self_root && root_only(target) == self_root) {
            let escaping = |key| matches!(root_kind(key), SC_ROOT_PARAM | SC_ROOT_GLOBAL);
            let param_ptr = root_kind(dk) == SC_ROOT_PARAM && (root_only(dk) == self_root || dst_expr.is_none_or(|id|
                matches!(c.types.get(c.ty_of(id)), Ty::Ptr { .. } | Ty::Slice { .. })));
            let escaped = root_kind(dk) == SC_ROOT_GLOBAL || param_ptr || (!local_storage && st.deps.iter().any(|d| (d.place == dk || (field_tag(dk) == 0 && root_only(d.place) == root_only(dk))) && d.target != dk && d.physical()
                && (escaping(d.target) || st.deps.iter().any(|d2| d2.place == d.target && d2.physical() && escaping(d2.target)))));
            if escaped { emit(out, diag(DIAG_ESCAPE, cfg, target, op.span, origin, op.span)); }
        }
    }
    if local_storage || installed { return; }
    let deps = st.deps.clone();
    for d in deps {
        if d.place == dk && d.target != dk && d.physical() && matches!(d.kind, 1 | 2) { content.propagate(st, d.target, op.span); }
    }
}
fn receiver(c: &Checked, op: ScfgOp) -> Option<ExprId> {
    if op.origin_expr == SC_NO { return None; }
    let Expr::Call { callee, .. } = c.program.arena.get_expr(ExprId(op.origin_expr)).0 else { return None };
    if let Expr::Field { base, .. } = c.program.arena.get_expr(*callee).0 { Some(*base) } else { None }
}

fn receiver_keys(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp) -> Vec<u64> {
    let key = place_key(cfg, op.place);
    let mut keys = vec![key];
    let mut expression = receiver(c, op);
    let mut pointer = false;
    for _ in 0..16 {
        let Some(id) = expression else { break };
        if matches!(c.types.get(c.ty_of(id)), Ty::Ptr { .. }) { pointer = true; break; }
        expression = match c.program.arena.get_expr(id).0 {
            Expr::Field { base, .. } | Expr::Deref(base) | Expr::Index { base, .. } => Some(*base),
            Expr::Ident(_) if matches!(c.expr_res.get(&id), Some(ExprRes::WithField(..))) => { pointer = true; None },
            _ => None,
        };
    }
    if !pointer { return keys; }
    let mut start = 0;
    for _ in 0..2 {
        let end = keys.len();
        for i in start..end {
            let key = keys[i]; let root = root_only(key);
            let exact = key != root && st.deps.iter().any(|d| d.place == key);
            for d in &st.deps {
                if !d.physical() || (d.place != key && (exact || d.place != root)) { continue; }
                let target = if d.place == key { d.target } else {
                    copy_dep_place(key, d.target, root).unwrap_or(d.target | (1 << 52))
                };
                if !keys.contains(&target) { keys.push(target); }
            }
        }
        start = end;
    }
    keys
}

fn inline_storage(c: &Checked, ty: crate::types::TyId, depth: u8) -> bool {
    if depth >= 8 { return true; }
    let ty = match *c.types.get(ty) { Ty::Ptr { inner, .. } => inner, _ => ty };
    match *c.types.get(ty) {
        Ty::Array { .. } => true,
        Ty::Struct(s) => c.types.structs[s.0 as usize].fields.iter().any(|f| inline_storage(c, f.ty, depth + 1)),
        _ => false,
    }
}

fn non_owning_record(c: &Checked, facts: &Facts, id: ExprId) -> bool {
    let ty = match *c.types.get(c.ty_of(id)) { Ty::Ptr { inner, .. } => inner, _ => c.ty_of(id) };
    matches!(c.types.get(ty), Ty::Struct(_)) && !facts.owns(ty) && !inline_storage(c, ty, 0)
}

fn copy_backing(cfg: &Scfg, st: &mut State, dst: u64, src: u32, kind: u8) {
    let (key, root) = (place_key(cfg, src), root_key(cfg, src));
    let deps: Vec<_> = st.deps.iter().copied().filter(|d|
        d.place == key || d.place == root || (key == root && root_only(d.place) == root)).collect();
    for d in deps { let _ = add_dep(st, Dep { place: dst, kind: if kind == 3 { 3 } else { d.kind }, ..d }); }
}

fn cell_swap(c: &Checked, fid: u32) -> bool {
    let sig = &c.fns[fid as usize];
    sig.name == "swap" && sig.recv.is_some_and(|sid| c.types.structs[sid.0 as usize].module == sig.module
        && crate::check::safety::thread::cell_generic_elem(&c.types, &c.program.modules, sid, "Cell").is_some())
}

fn swap_deps(cfg: &Scfg, st: &mut State, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    let rk = place_key(cfg, op.place);
    let ak = place_key(cfg, cfg.values[op.aux as usize]);
    let target = st.deps.iter().find(|d| d.place == ak && d.physical()).map_or(ak, |d| d.target);
    let recv: Vec<_> = st.deps.iter().copied().filter(|d| d.place == rk).collect();
    let arg: Vec<_> = st.deps.iter().copied().filter(|d| d.place == target).collect();
    st.clear_deps(rk); st.clear_deps(target);
    for d in &arg { let _ = add_dep(st, Dep { place: rk, ..*d }); }
    for d in &recv { let _ = add_dep(st, Dep { place: target, ..*d }); }
    if emit_it && st.trust == 0 {
        for (deps, dst) in [(&recv, target), (&arg, rk)] {
            if matches!(root_kind(dst), SC_ROOT_PARAM | SC_ROOT_GLOBAL)
                && let Some(d) = deps.iter().find(|d| d.lifetime() && local_temp(d.target)) {
                emit(out, diag(DIAG_ESCAPE, cfg, d.target, op.span, d.origin, op.span));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn transfer_call(c: &Checked, cfg: &Scfg, st: &mut State, facts: &Facts, sum: &Summary, op: ScfgOp, op_index: u32, emit_it: bool, out: &mut Vec<Diag>) {
    let dk = place_key(cfg, op.dst);
    if op.subkind == 3 && op.src != SC_NO {
        if dk != u64::MAX {
            let view_element = c.vec_buf_elem(c.ty_of(ExprId(op.origin_expr)))
                .is_some_and(|(_, _, elem)| is_view_ty(c, elem) && !facts.owns(elem));
            if view_element { copy_backing(cfg, st, dk, op.src, 0); }
            else { prop_slot(cfg, st, dk, op.src, op.span, 0, false, false); }
        }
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
    let owns_return = expr_ty(c, op.origin_expr).is_some_and(|ty| facts.owns(ty));
    let view_return = call_returns_view(c, op);
    let owned_value_return = owns_return && !view_return;
    let recv = receiver(c, op);
    let args = actual_args(c, op.origin_expr);
    let arg_bit = |i: usize, param: Option<usize>| {
        let pi = param.unwrap_or(i);
        (pi, if pi < 63 { 1u64 << (pi + 1) } else { 0 })
    };
    let arg_place = |i: usize| cfg.values.get(op.aux as usize + i).copied().unwrap_or(SC_NO);
    let view_arg = |arg: super::super::args::ActualArg| is_view_expr(c, arg.expr.0)
        || super::super::args::parameter_ty(c, op.origin_expr, arg.param).is_some_and(|ty| is_view_ty(c, ty));
    let inc_ar = call_is_arena_reset(c, op);
    let mut_recv = op.place != SC_NO && (cs.mut_p | cs.close_p) & 1 != 0;
    if mut_recv && cs.close_p & 1 == 0 && cs.mut_self_fmask & (1 << 63) != 0
        && (inc_ar || !(cs.is_arena || recv.is_some_and(|id| arena_ty(c, c.ty_of(id))))) {
        // Invalidate existing loans before installing the call's fresh result.
        receiver::mutate_incoming_fields(c, cfg, st, op, inc_ar);
    }
    if dk != u64::MAX {
        st.clear_moved_closed(dk);
        st.clear_deps(dk);
        if view_return || owns_return {
            if op.place != SC_NO && !recv.is_some_and(|id| namespace_expr(c, id)) && (cs.ret_b & 1 != 0 || cs.ret_a & 1 != 0) {
                let allow_temp = recv.is_some_and(|id| facts.owns(c.ty_of(id)));
                let kind = if (cs.ret_a & 1 != 0 || cs.is_arena) && cs.ret_b & 1 == 0 { 3 } else { 0 };
                let external_view = expr_ty(c, op.origin_expr).is_some_and(|ty| matches!(c.types.get(ty), Ty::Str | Ty::Bytes | Ty::Slice { .. }));
                if !owns_return && kind != 3 && receiver::returned(c, cfg, st, facts, cs, op, dk) { }
                else if owned_value_return || (owns_return && allow_temp)
                    || (external_view && recv.is_some_and(|id| non_owning_record(c, facts, id))) { copy_backing(cfg, st, dk, op.place, kind); }
                else { prop_slot(cfg, st, dk, op.place, op.span, kind, allow_temp, false); }
            }
            for (i, arg) in args.clone().enumerate().take(op.target as usize) {
                let (pi, bit) = arg_bit(i, arg.param);
                if ((cs.ret_b | cs.ret_a) & bit != 0 || (cs.ret_all && pi >= 63))
                    && (facts.owns(c.ty_of(arg.expr)) || view_arg(arg)) {
                    let kind = if cs.ret_a & bit != 0 && cs.ret_b & bit == 0 { 3 } else { 0 };
                    if pi == 0 && cs.ret_p0_fmask != 0 && cs.ret_p0_fmask & (1 << 63) == 0
                        && direct_call_id(c, op.origin_expr).is_some()
                        && parameter::precise(c, cfg, st, arg_place(i), arg.expr) {
                        parameter::returned(cfg, st, dk, arg_place(i), cs.ret_p0_fmask, kind, op.span);
                    } else if owned_value_return || (owns_return && facts.owns(c.ty_of(arg.expr))) { copy_backing(cfg, st, dk, arg_place(i), kind); }
                    else if !super::copy::copied_slot(c, cfg, st, op.origin_expr, arg_place(i), arg.expr) {
                        prop_slot(cfg, st, dk, arg_place(i), op.span, kind, facts.owns(c.ty_of(arg.expr)), false);
                    }
                }
            }
        }
        // Return masks identify argument slots without proving an exact address.
        for d in &mut st.deps { if d.place == dk { d.address = false; } }
    }
    // Only generations, events and split facts change before the intra-edge stores.
    let mut receiver_key_cache = None;
    if cs.scalar_mut & 1 != 0 && op.place != SC_NO {
        let keys = receiver_key_cache.get_or_insert_with(|| receiver_keys(c, cfg, st, op));
        for &key in keys.iter() {
            if cs.scalar_self_fmask & (1 << 63) != 0 { st.inval_scalar_fields(key, op.span); }
            else {
                for i in 0..63 {
                    if cs.scalar_self_fmask & (1 << i) != 0 { st.inval_scalar_fields(compose_field(key, i), op.span); }
                }
            }
        }
    }
    if inc_ar && op.place != SC_NO && (cs.is_arena || recv.is_some_and(|id| arena_ty(c, c.ty_of(id)))) {
        let keys = receiver_key_cache.get_or_insert_with(|| receiver_keys(c, cfg, st, op));
        for &key in keys.iter() {
            let mut hit = false;
            for d in &mut st.deps {
                if d.kind == 3 && invalidated(*d, key) {
                    if d.generation == 0 { d.reset_op = op_index.checked_add(1).unwrap_or(0); }
                    d.generation = 1; hit = true;
                }
            }
            if hit { let _ = add_event(&mut st.inval, root_only(key), op.span); }
        }
    }
    if mut_recv {
        let is_arena = !inc_ar && cs.close_p & 1 == 0 && (cs.is_arena || recv.is_some_and(|id| arena_ty(c, c.ty_of(id))));
        if !is_arena {
            if direct_call_id(c, op.origin_expr).is_some() && cs.close_p & 1 == 0
                && cs.mut_self_fmask != 0 && cs.mut_self_fmask & (1 << 63) == 0 {
                let key = recv.map_or(u64::MAX, |id| expr_key(c, cfg, id, 0));
                let except = if key == u64::MAX { place_key(cfg, op.place) } else { key };
                let keys = receiver_key_cache.get_or_insert_with(|| receiver_keys(c, cfg, st, op));
                for &key in keys.iter() {
                    for i in 0..63 {
                        if cs.mut_self_fmask & (1 << i) != 0 { st.inval_except(compose_field(key, i), except, op.span, inc_ar); }
                    }
                }
            } else { effect(c, cfg, st, op.place, recv.map_or(SC_NO, |id| id.0), op.span, cs.mut_p & 1 != 0, cs.close_p & 1 != 0, inc_ar); }
        }
    }
    for gi in 0..63 { if cs.glob_mut & (1 << gi) != 0 { st.kill_splits((SC_ROOT_GLOBAL as u64) << 56 | gi); } }
    if mut_recv && recv.is_some_and(|id| facts.owns(c.ty_of(id))) {
        for (i, arg) in args.clone().enumerate().take(op.target as usize) {
            if view_arg(arg) && !recv.is_some_and(|id| byte_buffer_method(c, id)) {
                check_self(st, cfg, place_key(cfg, op.place), place_key(cfg, arg_place(i)), true, op.span, emit_it, out);
            }
        }
    }
    if emit_it && st.trust == 0 && (cs.glob_p != 0 || cs.glob_all) {
        for (i, arg) in args.clone().enumerate().take(op.target as usize) {
            if !view_arg(arg) && !facts.owns(c.ty_of(arg.expr)) { continue; }
            let (pi, bit) = arg_bit(i, arg.param);
            if cs.glob_p & bit == 0 && !(cs.glob_all && pi >= 63) { continue; }
            let ak = place_key(cfg, arg_place(i));
            if root_kind(ak) == SC_ROOT_TEMP && (matches!(c.program.arena.get_expr(arg.expr).0, Expr::FStr(_)) || facts.owns(c.ty_of(arg.expr))) {
                emit(out, diag(DIAG_ESCAPE, cfg, ak, op.span, op.span, op.span));
            } else if let Some(d) = st.deps.iter().find(|d| d.place == ak && d.lifetime() && local_temp(d.target)) {
                emit(out, diag(DIAG_ESCAPE, cfg, d.target, op.span, d.origin, op.span));
            }
        }
    }
    for (i, arg) in args.clone().enumerate().take(op.target as usize) {
        let (_, bit) = arg_bit(i, arg.param);
        if (cs.mut_p | cs.close_p) & bit != 0 {
            let is_arena = !inc_ar && cs.close_p & bit == 0 && arena_ty(c, c.ty_of(arg.expr));
            if !is_arena {
                if arg.param.unwrap_or(i) == 0 && cs.close_p & bit == 0 && cs.mut_p0_fmask != 0
                    && cs.mut_p0_fmask & (1 << 63) == 0 && direct_call_id(c, op.origin_expr).is_some()
                    && parameter::precise(c, cfg, st, arg_place(i), arg.expr) {
                    parameter::mutated(cfg, st, arg_place(i), cs.mut_p0_fmask, op.span, inc_ar, expr_key(c, cfg, arg.expr, 0));
                } else { effect(c, cfg, st, arg_place(i), arg.expr.0, op.span, cs.mut_p & bit != 0, cs.close_p & bit != 0, inc_ar); }
            }
        }
        if (cs.mut_p | cs.scalar_mut | cs.close_p) & bit != 0 { st.kill_splits(place_key(cfg, arg_place(i))); }
    }
    if op.place != SC_NO {
        let edges = call_intra_edges(c, sum, op.origin_expr);
        if !edges.is_empty() {
            let keys = receiver_key_cache.get_or_insert_with(|| receiver_keys(c, cfg, st, op));
            for &key in keys.iter() {
                for edge in edges {
                    let dst = compose_field(key, edge.dst_fidx as u64);
                    // An edge records a possible source and cannot prove a definite overwrite.
                    let _ = add_dep(st, Dep { place: dst, target: compose_field(key, edge.src_fidx as u64), origin: op.span, kind: edge.kind, ..Dep::default() });
                }
            }
        }
    }
    if op.place != SC_NO && op.target > 0 && (op.aux as usize) < cfg.values.len()
        && direct_call_id(c, op.origin_expr).is_some_and(|fid| cell_swap(c, fid)) {
        swap_deps(cfg, st, op, emit_it, out);
    } else {
        for &edge in super::super::summary::call_store_edges(c, sum, op.origin_expr) {
            store_edge(c, cfg, st, edge, op, emit_it, out);
        }
    }
}

#[cfg(test)]
mod tests;
