//! Call provenance, mutation and storage effects for the Safety CFG solver.
use super::*;
pub(super) use receiver::cell_reads;
mod receiver;
use receiver::{receiver_keys, slot_keys};
mod reserved;
mod loans;
pub(super) mod close_effects;
mod store;
mod parameter;
#[cfg(test)]
mod arena_tests;
#[cfg(test)]
mod reset_span_tests;
use super::alias::{check_alias, expr_key};
use super::super::summary::{call_intra_edges, direct_call_id, vec_op, VecOp};
use super::super::args::actual_args;

#[allow(clippy::too_many_arguments)]
pub(super) fn prop_slot(cfg: &Scfg, st: &mut State, dst: u64, src_pid: u32, span: ScfgSpan, kind: u8, allow_temp: bool, exact_address: bool) {
    if dst == u64::MAX || src_pid == SC_NO || src_pid as usize >= cfg.places.len() { return; }
    let sk = place_key(cfg, src_pid);
    let deps: Vec<_> = st.source_deps(sk).copied().collect();
    // Other fields may carry external loans alongside the projected temporary owner.
    let projected = allow_temp && root_kind(sk) == SC_ROOT_TEMP && cfg.places[src_pid as usize].projection_len != 0;
    if projected || (deps.is_empty() && (allow_temp || root_kind(sk) != SC_ROOT_TEMP)) {
        let _ = add_dep(st, Dep { place: dst, target: sk, origin: span, kind, ..Dep::default() });
    }
    for d in deps { let _ = add_dep(st, Dep { place: dst, kind: if kind == 3 { 3 } else { d.kind }, address: exact_address && d.address, ..d }); }
}
fn scalar_ptr(c: &Checked, eid: u32) -> bool {
    let Some(&ty) = c.expr_ty.get(&ExprId(eid)) else { return false };
    is_scalar_ty(c, ty) || matches!(c.types.get(ty), Ty::Ptr { inner, .. } if is_scalar_ty(c, *inner))
}
#[allow(clippy::too_many_arguments)]
fn effect(c: &Checked, cfg: &Scfg, st: &mut State, facts: &Facts, pid: u32, eid: u32, span: ScfgSpan, mutates: bool, closes: bool, arena: bool, direct_write: bool) {
    if pid == SC_NO || pid as usize >= cfg.places.len() || (!closes && scalar_ptr(c, eid)) { return; }
    let pk = place_key(cfg, pid); let rk = root_key(cfg, pid);
    let ek = if eid == SC_NO { u64::MAX } else { expr_key(c, cfg, ExprId(eid), 0) };
    let except = if ek == u64::MAX { pk } else { ek };
    let ty = expr_ty(c, eid).map(|ty| c.types.get(ty));
    let direct_ptr = matches!(ty, Some(Ty::Ptr { .. }));
    let iface_ptr = matches!(ty, Some(Ty::Ptr { inner, .. }) if c.types.is_iface(*inner));
    let pointer = direct_ptr || matches!(ty, Some(Ty::Iface(_))) || receiver::has_ptr_base(c, eid);
    // Replacing an owning element can drop its storage even through a slice alias.
    let owner_slice = matches!(ty, Some(Ty::Slice { is_const: false, inner }) if facts.owns(*inner));
    if root_kind(rk) != SC_ROOT_TEMP {
        if closes { let _ = add_event(&mut st.closed, pk, span); st.end_lifetime(pk, span); }
        else if mutates && !direct_ptr { st.inval(pk, span, arena); }
    }
    if !pointer && !owner_slice && !closes { return; }
    let vector = !closes && expr_ty(c, eid).is_some_and(|ty| receiver::direct_vector_field(c, pk, ty));
    let strings = !closes && eid != SC_NO && reach::string_array(c, ek, ExprId(eid));
    let mut frontier = if pk == rk { vec![pk] } else { vec![pk, rk] };
    let initial = frontier.len();
    let mut index = 0;
    while index < frontier.len() {
        if closes && direct_ptr && !iface_ptr && index >= initial { break; }
        let current = frontier[index]; index += 1;
        if strings && current == ek { continue; }
        let base = receiver::slot_base(&st.deps, current);
        for j in 0..st.deps.len() {
            let d = st.deps[j];
            if d.target == current || d.target == pk || d.target == rk
                || (!pointer && !owner_slice && d.kind == 0) { continue; }
            if vector && index <= initial && root_only(d.place) == rk && string_field(c, cfg, d) { continue; }
            let Some(tgt) = receiver::slot_target(current, d, base) else { continue };
            if frontier.contains(&tgt) { continue; }
            frontier.push(tgt);
            if closes { let _ = add_event(&mut st.closed, tgt, span); st.end_lifetime(tgt, span); }
            else if mutates {
                st.inval_active(tgt, except, if direct_write { pk } else { u64::MAX }, span, arena);
            }
        }
    }
}

fn slot(c: &Checked, cfg: &Scfg, op: ScfgOp, wanted: u32) -> (u32, Option<ExprId>) {
    if wanted == 0 { return (op.place, receiver(c, op)); }
    for (i, arg) in actual_args(c, op.origin_expr).enumerate().take(op.target as usize) {
        if arg.param.unwrap_or(i) + 1 == wanted as usize {
            return (cfg.values.get(op.aux as usize + i).copied().unwrap_or(SC_NO), Some(arg.expr));
        }
    }
    (SC_NO, None)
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
    let mut content = store::source(c, cfg, &old, src, src_expr, edge.src_path, op.span);
    // A helper can retain an Arena allocation through a pointer argument without retaining that pointer.
    if edge.arena_src {
        for d in &mut content.deps { d.kind = 3; }
        if content.deps.is_empty() && !content.selected && root_kind(sk) != SC_ROOT_TEMP {
            content.deps.push(Dep { place: sk, target: sk, origin: op.span, kind: 3, ..Dep::default() });
        }
    }
    if edge.dst_slot == 0 && c.fns.get(edge.fid as usize).is_some_and(|f| vec_op(c, f) == VecOp::Extend) {
        content.deps.retain(|d| d.kind != TABLE);
        content.selected = true;
    }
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
            let param_ptr = root_kind(dk) == SC_ROOT_PARAM && (root_only(dk) == self_root || dst_expr.is_none_or(|id|
                matches!(c.types.get(c.ty_of(id)), Ty::Ptr { .. } | Ty::Slice { .. })));
            let direct = installed && edge.dst_path == 0 && dst_expr.is_some_and(|id| matches!(c.types.get(c.ty_of(id)), Ty::Ptr { .. }));
            let escaped = root_kind(dk) == SC_ROOT_GLOBAL || param_ptr || (!local_storage && reach::external(&old, dk, None, direct));
            if escaped { emit(out, diag(DIAG_ESCAPE, cfg, target, op.span, origin, op.span)); }
        }
    }
    if local_storage || installed { return; }
    if edge.dst_slot != 0 && old.iter().any(|d| d.place == dk && d.kind >= TABLE) {
        for target in assign::table_targets(&old, dk, true).into_iter().skip(1) {
            content.propagate(st, target, op.span);
        }
    }
    for key in reach::store_targets(c, cfg, &old, dk, dst_expr) { content.propagate(st, key, op.span); }
}
pub(super) fn receiver(c: &Checked, op: ScfgOp) -> Option<ExprId> {
    if op.origin_expr == SC_NO { return None; }
    let Expr::Call { callee, .. } = c.program.arena.get_expr(ExprId(op.origin_expr)).0 else { return None };
    if let Expr::Field { base, .. } = c.program.arena.get_expr(*callee).0 { Some(*base) } else { None }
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

fn preserve_pointer_return(c: &Checked, eid: u32) -> bool {
    expr_ty(c, eid).is_some_and(|ty| matches!(c.types.get(ty), Ty::Ptr { inner, .. } if c.vec_buf_elem(*inner).is_some()))
}

fn copy_backing(cfg: &Scfg, st: &mut State, dst: u64, src: u32, kind: u8) {
    let (key, root) = (place_key(cfg, src), root_key(cfg, src));
    let deps: Vec<_> = st.deps.iter().copied().filter(|d|
        d.place == key || d.place == root || (key == root && root_only(d.place) == root)).collect();
    for mut d in deps {
        // Whole-record returns relocate carried backing fields with their descriptor.
        if d.carried {
            if let Some(target) = copy_dep_place(d.target, dst, root).filter(|k| k & (1 << 52) == 0) { d.target = target; }
            else { d.carried = false; }
        }
        let _ = add_dep(st, Dep { place: dst, kind: if kind == 3 { 3 } else { d.kind }, ..d });
    }
}

fn vec_receiver(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp, recv: Option<ExprId>, vec: VecOp) -> Option<u64> {
    let recv = recv?;
    let (_, pointer, elem) = c.vec_buf_elem(c.ty_of(recv))?;
    if !is_view_ty(c, elem) { return None; }
    let key = place_key(cfg, op.place);
    if !pointer || vec != VecOp::Item && receiver::retained_table(c, cfg, st, op, recv, key, elem) { return Some(key); }
    let mut targets = st.source_deps(key).filter(|d| d.physical());
    let d = targets.next()?;
    (d.address && !d.conditional && d.generation == 0 && targets.next().is_none()).then_some(d.target)
}

// Record the first mutation after each loan, even when a root has earlier unrelated events.
fn invalidate_loans(st: &mut State, key: u64, span: ScfgSpan, arena: bool) {
    let mut hit = false;
    for d in &mut st.deps {
        let tracked = if arena { d.kind == 3 } else { d.kind >= TABLE };
        if tracked && d.generation == 0 && invalidated(*d, key) {
            d.invalidate(st.current_op);
            hit = true;
        }
    }
    if hit { let _ = add_event(&mut st.inval, root_only(key), span); }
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
pub(super) fn transfer_call(c: &Checked, cfg: &Scfg, st: &mut State, facts: &Facts, sum: &Summary, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    let dk = place_key(cfg, op.dst);
    if matches!(op.subkind, 3 | 4) && op.src != SC_NO {
        loans::iterator(c, cfg, st, facts, op, emit_it, out);
        return;
    }
    if emit_it && let Some((Expr::Call { callee, .. }, _)) = c.program.arena.exprs.get(op.origin_expr as usize)
        && matches!(c.types.get(c.ty_of(*callee)), Ty::Closure { .. } | Ty::FnPtr { .. }) {
        check_read(cfg, st, op.src, op.span, true, out);
    }
    if emit_it { loans::arguments(c, cfg, st, op, out); }
    let callee = direct_call_id(c, op.origin_expr);
    if emit_it && st.trust == 0 && let Some(m) = reserved::conflict(c, cfg, st, op, callee) {
        // Each call is replayed once. Keep separate reservations on the same line.
        out.push(diag(DIAG_RESERVED_CALL, cfg, m.key, m.span, op.span, m.span));
    } else {
        check_read(cfg, st, op.place, op.span, emit_it, out);
    }
    let cell = callee.and_then(|fid| super::super::summary_ast::cell_write(c, &c.fns[fid as usize]));
    let shared = cell.is_some_and(|(_, elem)| !facts.escape(elem));
    let swap = cell.is_some_and(|(swap, _)| swap);
    let mut cs = call_summary(c, sum, op.origin_expr);
    capture::specialize(c, cfg, st, sum, op, &mut cs);
    if emit_it && st.trust == 0 && !(shared && swap) && check_alias(c, cfg, st, facts, sum, op, cs) {
        emit(out, diag(DIAG_ALIAS_MUT, cfg, if op.place != SC_NO { place_key(cfg, op.place) } else { 0 }, op.span, op.span, op.span));
    }
    if emit_it && st.trust == 0 && super::send::shared_lock_callback_escapes(c, sum, op) {
        emit(out, diag(DIAG_VIEW_MUT, cfg, if op.place != SC_NO { place_key(cfg, op.place) } else { 0 }, op.span, op.span, op.span));
    }
    drop_mut::writes(st, cs.glob_mut);
    let returns_from_lock = super::super::summary::shared_lock_callback_returns_arg(c, sum, op.origin_expr)
        .unwrap_or(cs.ret_b & 1 != 0);
    if emit_it && super::super::summary::shared_lock_scoped_call(c, op.origin_expr)
        && returns_from_lock && expr_ty(c, op.origin_expr).is_some_and(|ty| facts.escape(ty)) {
        emit(out, diag(DIAG_UNLOCKED_BORROW, cfg, dk, op.span, op.span, op.span));
    }
    // Cell writes replace only _val. Shared addresses of the cell stay valid.
    if shared {
        cs.mut_self_fmask = 1;
        if swap { cs.mut_p0_fmask = 1; }
    }
    let vec = callee.map_or(VecOp::Other, |fid| vec_op(c, &c.fns[fid as usize]));
    let owns_return = expr_ty(c, op.origin_expr).is_some_and(|ty| facts.owns(ty));
    let view_return = call_returns_view(c, op);
    let owned_value_return = owns_return && !view_return;
    let recv = receiver(c, op);
    let args = actual_args(c, op.origin_expr);
    let arg_place = |i: usize| cfg.values.get(op.aux as usize + i).copied().unwrap_or(SC_NO);
    if emit_it && st.trust == 0 { assign::check_slots(c, cfg, st, op, out); }
    let view_arg = |arg: super::super::args::ActualArg| is_view_expr(c, arg.expr.0)
        || super::super::args::parameter_ty(c, op.origin_expr, arg.param).is_some_and(|ty| is_view_ty(c, ty));
    // A reset can be a scalar write. Expire the previous allocations before installing a fresh return.
    if cs.reset_p & !1 != 0 {
        for (i, arg) in args.clone().enumerate().take(op.target as usize) {
            if !sum.slot_facts(cs, arg.param.unwrap_or(i) + 1).reset_p { continue; }
            for key in slot_keys(c, cfg, st, arg_place(i), Some(arg.expr)) {
                invalidate_loans(st, key, op.span, true);
            }
        }
    }
    let inc_ar = cs.reset_p & 1 != 0;
    let mut_recv = op.place != SC_NO && (cs.mut_p | cs.close_p) & 1 != 0
        && !(cs.close_p & 1 != 0 && callee.is_some() && captured_close::check(c, cfg, st, op.place, recv, op.span, emit_it, out));
    let mut receiver_key_cache = None;
    if inc_ar && op.place != SC_NO {
        let keys = receiver_key_cache.get_or_insert_with(|| receiver_keys(c, cfg, st, op));
        for &key in keys.iter() { invalidate_loans(st, key, op.span, true); }
    }
    let writes = vec == VecOp::Clear || mut_recv || cs.scalar_mut & 1 != 0;
    let table = if writes || matches!(vec, VecOp::Item | VecOp::Slice) {
        vec_receiver(c, cfg, st, op, recv, vec)
    } else { None };
    if writes && let Some(key) = table { invalidate_loans(st, key, op.span, false); }
    if mut_recv && cs.close_p & 1 == 0 && cs.mut_self_fmask & (1 << 63) != 0
        && (inc_ar || !(cs.is_arena || recv.is_some_and(|id| arena_ty(c, c.ty_of(id))))) {
        // Invalidate existing loans before installing the call's fresh result.
        receiver::mutate_incoming_fields(c, cfg, st, op, inc_ar);
    }
    // Receiver writes expire earlier loans. The view returned by this call observes the new state.
    if op.place != SC_NO && (cs.mut_p | cs.scalar_mut) & 1 != 0 && let Some(fid) = callee {
        capture::owned(c, cfg, st, sum, op, fid, out);
    }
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
            } else { effect(c, cfg, st, facts, op.place, recv.map_or(SC_NO, |id| id.0), op.span, cs.mut_p & 1 != 0, cs.close_p & 1 != 0, inc_ar, false); }
        }
    }
    // Indexed receivers share the containing key. Only a direct local or its exact pointer replaces the whole Vec.
    if vec == VecOp::Clear && let Some(key) = table && key == root_only(key) && root_kind(key) == SC_ROOT_LOCAL
        && recv.is_some_and(|id| matches!(c.program.arena.get_expr(id).0, Expr::Ident(_))) {
        st.clear_deps(key);
        let handle = place_key(cfg, op.place);
        if handle != key {
            swap_retain(&mut st.deps, |d| d.place != handle || d.kind != 3);
        }
    }
    // The callee checks the returned value at its exit. Apply its writes before
    // copying that value. Retained stores have no such ordering guarantee.
    let before_result = cs.mut_p & cs.ret_b & !1 != 0 && !cs.ret_all && cs.wide == 0
        && (cs.close_p | cs.close_borrow | cs.reset_p | cs.invoke_p) == 0
        && callee.is_some_and(|f| sum.close_paths.get(f as usize).is_some_and(Vec::is_empty))
        && super::super::summary::call_store_edges(c, sum, op.origin_expr).is_empty();
    let argument_effects = |st: &mut State, out: &mut Vec<Diag>| {
        if (cs.mut_p | cs.scalar_mut | cs.close_p) & !1 == 0 { return; }
        for (i, arg) in args.clone().enumerate().take(op.target as usize) {
            let pi = arg.param.unwrap_or(i);
            let slot = sum.slot_facts(cs, pi + 1);
            if slot.close_p && callee.is_some() && matches!(c.types.get(c.ty_of(arg.expr)), Ty::Ptr { .. } | Ty::Iface(_))
                && captured_close::check(c, cfg, st, arg_place(i), Some(arg.expr), op.span, emit_it, out) { continue; }
            if slot.close_p || (slot.mut_p && !arena_ty(c, c.ty_of(arg.expr))) {
                let fields = if slot.close_p || callee.is_none() { 0 } else if pi == 0 { cs.mut_p0_fmask } else { parameter::pushed_field(c, op.origin_expr, pi) };
                if fields != 0 && fields & (1 << 63) == 0 && parameter::precise(c, cfg, st, arg_place(i), arg.expr) {
                    parameter::mutated(cfg, st, arg_place(i), fields, op.span, shared && swap, expr_key(c, cfg, arg.expr, 0));
                } else if slot.close_p || !parameter::retained_write(c, cfg, st, arg_place(i), arg.expr, fields, op.span) {
                    effect(c, cfg, st, facts, arg_place(i), arg.expr.0, op.span, slot.mut_p, slot.close_p, false, before_result);
                }
            }
            if slot.mut_p || slot.scalar_mut || slot.close_p { st.kill_splits(place_key(cfg, arg_place(i))); }
        }
    };
    if before_result { argument_effects(st, out); }
    if dk != u64::MAX {
        st.clear_moved_closed(dk);
        st.clear_deps(dk);
        if view_return || owns_return {
            if op.place != SC_NO && !recv.is_some_and(|id| namespace_expr(c, id)) && (cs.ret_b & 1 != 0 || cs.ret_a & 1 != 0) {
                let allow_temp = recv.is_some_and(|id| facts.owns(c.ty_of(id)));
                let kind = if (cs.ret_a & 1 != 0 || cs.is_arena) && cs.ret_b & 1 == 0 { 3 } else { 0 };
                let external_view = expr_ty(c, op.origin_expr).is_some_and(|ty| matches!(c.types.get(ty), Ty::Str | Ty::Bytes | Ty::Slice { .. }));
                if let Some(key) = table && vec == VecOp::Slice {
                    projection::borrow_table(st, dk, key, op.span);
                } else if let Some(key) = table && !owns_return && vec == VecOp::Item {
                    projection::copy_elements(st, dk, key, false);
                } else if !owns_return && kind != 3 && receiver::returned(c, cfg, st, facts, sum, cs, op) { }
                else if owned_value_return || (owns_return && allow_temp)
                    || (external_view && recv.is_some_and(|id| non_owning_record(c, facts, id))) { copy_backing(cfg, st, dk, op.place, kind); }
                else {
                    prop_slot(cfg, st, dk, op.place, op.span, kind, allow_temp, preserve_pointer_return(c, op.origin_expr));
                    // The receiver can own a guard or allocation while also carrying unrelated loans.
                    let owner = place_key(cfg, op.place);
                    if allow_temp && !owns_return && kind == 0 && !st.deps.iter().any(|d| d.place == dk && d.target == owner && d.lifetime()) {
                        let _ = add_dep(st, Dep { place: dk, target: owner, origin: op.span, kind: 3, ..Dep::default() });
                    }
                }
            }
            for (i, arg) in args.clone().enumerate().take(op.target as usize) {
                let pi = arg.param.unwrap_or(i);
                let slot = sum.slot_facts(cs, pi + 1);
                if (slot.ret_b || slot.ret_a)
                    && (facts.owns(c.ty_of(arg.expr)) || view_arg(arg) || c.ty_of(arg.expr) == c.types.u64_) {
                    // An integer address may carry a real loan but never owns storage itself.
                    if c.ty_of(arg.expr) == c.types.u64_ {
                        copy_backing(cfg, st, dk, arg_place(i), 0);
                        continue;
                    }
                    // The wide forwarding rule requires every backing owner to be stable.
                    if pi >= 63 && emit_it && st.trust == 0 && !owns_return && view_arg(arg) {
                        for d in st.source_deps(place_key(cfg, arg_place(i))) {
                            if !d.lifetime() || root_kind(d.target) != SC_ROOT_TEMP { continue; }
                            if let Some(drop) = cfg.ops.iter().find(|o| o.kind == SC_DROP && o.subkind == 2
                                && root_key(cfg, o.place) == root_only(d.target)) {
                                emit(out, diag(DIAG_ESCAPE, cfg, d.target, op.span, d.origin, drop.span));
                                break;
                            }
                        }
                    }
                    let kind = if slot.ret_a && !slot.ret_b { 3 } else { 0 };
                    if vec == VecOp::From && pi == 0 {
                        projection::copy_elements(st, dk, place_key(cfg, arg_place(i)), true);
                    } else if pi == 0 && cs.ret_p0_fmask != 0 && cs.ret_p0_fmask & (1 << 63) == 0
                        && direct_call_id(c, op.origin_expr).is_some()
                        && parameter::precise(c, cfg, st, arg_place(i), arg.expr) {
                        parameter::returned(cfg, st, dk, arg_place(i), cs.ret_p0_fmask, kind, op.span);
                    } else if owned_value_return || (owns_return && facts.owns(c.ty_of(arg.expr))) { copy_backing(cfg, st, dk, arg_place(i), kind); }
                    else if !super::copy::copied_slot(c, cfg, st, op.origin_expr, arg_place(i), arg.expr) {
                        prop_slot(cfg, st, dk, arg_place(i), op.span, kind, facts.owns(c.ty_of(arg.expr)),
                            preserve_pointer_return(c, op.origin_expr));
                        if kind == 0 && let Some(key) = assign::view_slot(c, st, place_key(cfg, arg_place(i)), arg.expr) {
                            projection::copy_elements(st, dk, key, false);
                        }
                    }
                }
            }
        }
        // Return masks identify argument slots without proving an exact address.
        if !preserve_pointer_return(c, op.origin_expr) {
            for d in &mut st.deps { if d.place == dk { d.address = false; } }
        }
    }
    if emit_it && mut_recv && recv.is_some_and(|id| facts.owns(c.ty_of(id))) {
        for (i, arg) in args.clone().enumerate().take(op.target as usize) {
            if view_arg(arg) && !recv.is_some_and(|id| byte_buffer_method(c, id)) {
                // Retained elements can share a source without pointing into the vector's storage.
                let elements = local_vector_storage(c, cfg, st, op, recv);
                assign::check_owner(c, st, cfg, place_key(cfg, op.place), place_key(cfg, arg_place(i)), elements, op.span, out);
            }
        }
    }
    if emit_it && st.trust == 0 && (cs.glob_p != 0 || cs.glob_all) {
        for (i, arg) in args.clone().enumerate().take(op.target as usize) {
            if !view_arg(arg) && !facts.owns(c.ty_of(arg.expr)) { continue; }
            if !sum.slot_facts(cs, arg.param.unwrap_or(i) + 1).glob_p { continue; }
            let ak = place_key(cfg, arg_place(i));
            if root_kind(ak) == SC_ROOT_TEMP && (matches!(c.program.arena.get_expr(arg.expr).0, Expr::FStr(_)) || facts.owns(c.ty_of(arg.expr))) {
                if loans::consumed(c, facts, st, op.origin_expr, arg, ak) { continue; }
                emit(out, diag(DIAG_ESCAPE, cfg, ak, op.span, op.span, op.span));
            } else if let Some(d) = st.deps.iter().find(|d| d.place == ak && d.lifetime() && local_temp(d.target)) {
                emit(out, diag(DIAG_ESCAPE, cfg, d.target, op.span, d.origin, op.span));
            }
        }
    }
    close_effects::apply(c, cfg, st, sum, op, emit_it, out);
    if !before_result { argument_effects(st, out); }
    if op.place != SC_NO {
        let edges = call_intra_edges(c, sum, op.origin_expr);
        if !edges.is_empty() {
            let keys = receiver_key_cache.get_or_insert_with(|| receiver_keys(c, cfg, st, op));
            for &key in keys.iter() {
                for edge in edges {
                    let dst = compose_field(key, edge.dst_fidx as u64);
                    let _ = add_dep(st, Dep { place: dst, target: compose_field(key, edge.src_fidx as u64), origin: op.span, kind: edge.kind, ..Dep::default() });
                }
            }
        }
    }
    if swap && op.place != SC_NO && op.target > 0 && (op.aux as usize) < cfg.values.len() {
        if !shared { swap_deps(cfg, st, op, emit_it, out); }
    } else {
        for &edge in super::super::summary::call_store_edges(c, sum, op.origin_expr) {
            store_edge(c, cfg, st, edge, op, emit_it, out);
        }
    }
    capture::invoke(c, cfg, st, sum, op, cs, emit_it, out);
}

#[cfg(test)]
mod tests;
