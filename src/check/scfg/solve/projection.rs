//! Pointer and aggregate projection transfers for the shadow solver.
use super::*;
#[path = "projection/close.rs"]
mod close_transfer;
#[allow(clippy::too_many_arguments)]
pub(super) fn close(c: &Checked, cfg: &Scfg, st: &mut State, facts: &Facts, mask: u64, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    close_transfer::run(c, cfg, st, facts, mask, op, emit_it, out)
}

// Saved copies still name the incoming backing after a descriptor is replaced.
// Use the external slots after the formals and before the closure captures.
pub(super) fn rebind(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp, dst: u64, src: u64) {
    if op.block != cfg.entry || st.current_op < 2 || st.is_addressed(dst) { return; }
    let prev = cfg.ops[st.current_op as usize - 2];
    if prev.kind != SC_COPY || prev.dst != op.src || prev.origin_expr != op.origin_expr
        || prev.block != op.block || root_kind(src) != SC_ROOT_TEMP { return; }
    let Some(p) = cfg.places.get(prev.src as usize) else { return };
    let Some(f) = cfg.function(c) else { return };
    let n = f.params.len() as u64;
    let slot = dst & 0x00ff_ffff;
    if p.root_kind != SC_ROOT_PARAM || p.projection_len != 0 || p.root == 0 || p.root as u64 > n
        || slot == 0 || slot > n || slot == p.root as u64 || n + slot >= SC_CAPTURE_BASE { return; }
    let ty = f.params[slot as usize - 1].1;
    if f.params[p.root as usize - 1].1 != ty || !matches!(c.types.get(ty), Ty::Bytes | Ty::Slice { .. }) { return; }
    if cfg.ops[..st.current_op as usize - 2].iter().any(|o| root_key(cfg, o.dst) == dst
        || o.kind == SC_SWAP && (root_key(cfg, o.src) == dst || root_key(cfg, o.place) == dst)) { return; }
    let other = root_key(cfg, prev.src);
    let mut copied = false;
    for d in &st.deps {
        if root_only(d.place) == dst || root_only(d.place) == other { return; }
        if d.place != src && root_only(d.target) != dst { continue; }
        if d.kind != 0 || d.generation != 0 || d.address || d.epoch || d.conditional || d.carried || d.storage.is_some() { return; }
        if d.place == src {
            if d.target != other { return; }
            copied = true;
        } else if d.target != dst { return; }
    }
    if copied { for d in &mut st.deps { if d.target == dst { d.target += n; } } }
}

fn pointer_field(c: &Checked, mut id: ExprId) -> bool {
    for _ in 0..64 {
        let Expr::Field { base, .. } = c.program.arena.get_expr(id).0 else {
            return matches!(c.expr_res.get(&id), Some(ExprRes::WithField(..)));
        };
        if matches!(c.types.get(c.ty_of(*base)), Ty::Ptr { .. }) { return true; }
        id = *base;
    }
    false
}

fn indexed_pointer_prefix(c: &Checked, mut id: ExprId) -> Option<(ExprId, Vec<Option<u64>>)> {
    if !matches!(c.program.arena.get_expr(id).0, Expr::Index { .. }) { return None; }
    let mut suffix = Vec::new();
    for _ in 0..64 {
        let base = match c.program.arena.get_expr(id).0 {
            Expr::Field { base, .. } => {
                let Some(ExprRes::FieldAccess(_, field)) = c.expr_res.get(&id) else { return None };
                suffix.push(Some(*field as u64));
                *base
            }
            Expr::Index { base, .. } => {
                suffix.push(None);
                if !matches!(c.types.get(c.ty_of(*base)), Ty::Array { .. } | Ty::Ptr { .. } | Ty::Slice { .. }) { return None; }
                *base
            }
            Expr::Deref(base) => *base,
            _ => return None,
        };
        if matches!(c.types.get(c.ty_of(base)), Ty::Ptr { .. } | Ty::Slice { .. }) { return Some((base, suffix)); }
        id = base;
    }
    None
}

// The address operation reads the evaluated pointer, including across an index branch.
pub(super) fn indexed_source(c: &Checked, cfg: &Scfg, at: usize, inner: ExprId) -> Option<(u32, Vec<Option<u64>>)> {
    let (prefix, suffix) = indexed_pointer_prefix(c, inner)?;
    let value = cfg.ops.get(..at)?.iter().rev().find(|candidate| candidate.origin_expr == prefix.0
        && candidate.dst != SC_NO && matches!(candidate.kind, SC_ASSIGN | SC_COPY | SC_MOVE | SC_BORROW | SC_CALL))?;
    Some((value.dst, suffix))
}

fn indexed_address(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp, inner: ExprId, dst: u64) -> bool {
    let Some(at) = st.current_op.checked_sub(1) else { return false };
    let Some((source, suffix)) = indexed_source(c, cfg, at as usize, inner) else { return false };
    let deps: Vec<_> = st.source_deps(place_key(cfg, source)).copied().collect();
    if !deps.iter().any(|d| d.physical()) { return false; }
    st.clear_deps(dst);
    for d in deps {
        if !d.physical() {
            let _ = add_dep(st, Dep { place: dst, ..d });
            continue;
        }
        let mut target = d.target;
        for field in suffix.iter().rev() {
            // An index keeps the dependency on the containing storage.
            let Some(field) = field else { break };
            target = compose_field(target, *field);
        }
        let _ = add_dep(st, Dep { place: dst, target, origin: op.span, kind: op.flags, address: false, ..d });
    }
    true
}

pub(super) fn anchor_external(c: &Checked, st: &mut State, dst: u64, src: u64, op: ScfgOp) {
    if !matches!(root_kind(src), SC_ROOT_PARAM | SC_ROOT_GLOBAL) || st.deps.iter().any(|d| d.place == dst) { return; }
    let Some(ty) = expr_ty(c, op.origin_expr) else { return };
    // Unwrapping an incoming optional pointer preserves the address of its pointee.
    let kind = match c.types.get(ty) {
        Ty::Ptr { .. } => 1,
        Ty::Slice { .. } => 0,
        _ if root_kind(src) == SC_ROOT_PARAM && root_only(src) == src && op.kind == SC_COPY
            && c.types.unwrap_opt(ty).is_some_and(|inner| matches!(c.types.get(inner), Ty::Ptr { .. })) => 1,
        _ => return,
    };
    let _ = add_dep(st, Dep { place: dst, target: src, origin: op.span, kind, address: kind == 1, ..Dep::default() });
}

// A slice parameter anchors the caller's backing. Rebinding its local
// descriptor can invalidate a loan of the slot only if its address was taken.
pub(super) fn slice_rebind(c: &Checked, cfg: &Scfg, st: &State, dst: u32, target: u64) -> bool {
    let Some(p) = cfg.places.get(dst as usize) else { return false };
    if p.root_kind != SC_ROOT_PARAM || p.projection_len != 0 || p.root == 0 || st.is_addressed(target) { return false; }
    cfg.function(c).and_then(|f| f.params.get(p.root as usize - 1))
        .is_some_and(|param| matches!(c.types.get(param.1), Ty::Slice { .. }))
}

// A trusted cast of an unchanged incoming address borrows the caller's storage.
// Keep the ordinary fallback for computed, rebound or address-taken values.
fn slice_anchor(c: &Checked, cfg: &Scfg, st: &State, expr: Option<&Expr>, fallback: u64) -> u64 {
    if st.trust == 0 || root_kind(fallback) != SC_ROOT_TEMP { return fallback; }
    let Some(Expr::Slice { base, .. }) = expr else { return fallback };
    let Expr::Cast { inner, .. } = c.program.arena.get_expr(*base).0 else { return fallback };
    if !matches!(c.types.get(c.ty_of(*base)), Ty::Ptr { .. }) || c.ty_of(*inner) != c.types.u64_
        || !matches!(c.program.arena.get_expr(*inner).0, Expr::Ident(_)) { return fallback; }
    let key = alias::expr_key(c, cfg, *inner, 0);
    if root_kind(key) != SC_ROOT_PARAM || key != root_only(key) || key & 0x00ff_ffff == 0
        || st.addressed.contains(&key) || cfg.ops.iter().any(|o| root_key(cfg, o.dst) == key) { return fallback; }
    key
}

fn view_table(c: &Checked, expr: &Expr, id: u32) -> bool {
    let base = match expr {
        Expr::AddrOf(_) => return false,
        Expr::Slice { base, .. } | Expr::Cast { inner: base, .. } => *base,
        _ => ExprId(id),
    };
    let ty = c.ty_of(base);
    let elem = match *c.types.get(ty) {
        Ty::Array { inner, .. } => inner,
        _ => match c.vec_buf_elem(ty) { Some((_, false, elem)) => elem, _ => return false },
    };
    is_view_ty(c, elem)
}

pub(super) fn borrow_table(st: &mut State, dst: u64, src: u64, span: ScfgSpan) {
    let deps: Vec<_> = st.source_deps(src).copied().collect();
    let _ = add_dep(st, Dep { place: dst, target: src, origin: span, kind: TABLE, ..Dep::default() });
    for d in deps {
        // A slice stored as an element still needs its own table after the outer copy.
        let kind = if d.kind == TABLE { EMBEDDED_TABLE } else { d.kind };
        let _ = add_dep(st, Dep { place: dst, kind, address: false, ..d });
    }
}

pub(super) fn copy_elements(st: &mut State, dst: u64, src: u64, through_slice: bool) {
    let deps: Vec<_> = st.source_deps(src).filter(|d| !through_slice || d.kind != TABLE).copied().collect();
    for d in deps { let _ = add_dep(st, Dep { place: dst, address: false, ..d }); }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn borrow(c: &Checked, cfg: &Scfg, st: &mut State, sum: &Summary, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    check_read(cfg, st, op.place, op.span, emit_it, out);
    let expression = c.program.arena.exprs.get(op.origin_expr as usize).map(|(expr, _)| expr);
    if emit_it && st.trust == 0 && let Some(Expr::Slice { base, start, end }) = expression
        && start.iter().chain(end).any(|idx| alias::index_alias(c, cfg, st, sum, op.place, *base, *idx)) {
        emit(out, diag(DIAG_ALIAS_MUT, cfg, place_key(cfg, op.place), op.span, op.span, op.span));
    }
    let dk = place_key(cfg, op.dst); let drk = root_key(cfg, op.dst);
    let tk = place_key(cfg, op.place); let trk = root_key(cfg, op.place);
    let storage = storage::references(c, cfg, st, op.place);
    if tk != u64::MAX && root_kind(trk) != SC_ROOT_TEMP
        && (op.subkind == 3 || matches!(expression, Some(Expr::AddrOf(_)))) { st.mark_addressed(trk); }
    if dk == u64::MAX || tk == u64::MAX { return; }
    if root_kind(drk) != SC_ROOT_TEMP && dk == drk { st.clear_moved_closed(drk); }
    let with_pointer = op.subkind == 2 && expr_ty(c, op.origin_expr).is_some_and(|t| matches!(c.types.get(t), Ty::Ptr { .. }));
    let mut view_base = match expression {
        Some(Expr::Slice { base, .. }) => is_slice_or_str_expr(c, base.0)
            || expr_ty(c, base.0).is_some_and(|t| matches!(c.types.get(t), Ty::Ptr { .. })),
        Some(Expr::Cast { inner, .. }) => is_slice_or_str_expr(c, inner.0),
        _ => false,
    };
    if cfg.places.get(op.place as usize).is_some_and(|p| p.projection_len > 0
        && cfg.projections.get(p.projection_start as usize).is_some_and(|q| q.kind == SC_PROJ_DEREF)) { view_base = true; }
    let pointer_projection = match expression {
        Some(Expr::AddrOf(inner)) => match c.program.arena.get_expr(*inner).0 {
            Expr::Field { .. } => pointer_field(c, *inner),
            Expr::Ident(_) => matches!(c.expr_res.get(inner), Some(ExprRes::WithField(..))),
            _ => false,
        },
        _ => false,
    };
    let mut direct_address = matches!(expression, Some(Expr::AddrOf(_)))
        && cfg.places.get(op.place as usize).is_some_and(|p| {
            cfg.projections[p.projection_start as usize..(p.projection_start + p.projection_len) as usize]
                .iter().all(|p| p.kind == SC_PROJ_FIELD)
        });
    // Slice the evaluated backing pointer, including the owner dependency of a Vec or Buf.
    let borrowed_field = matches!(expression, Some(Expr::Slice { base, .. }) if pointer_field(c, *base)
        || matches!(c.program.arena.get_expr(*base).0, Expr::Field { base: owner, name }
            if matches!(c.expr_res.get(base), Some(ExprRes::FieldAccess(..)))
                && alias::storage_pointer(c, *base, *owner, name)));
    if let Some(Expr::AddrOf(inner)) = expression
        && indexed_address(c, cfg, st, op, *inner, dk) { }
    else if (!direct_address || pointer_projection) && matches!(expression, Some(Expr::AddrOf(_)))
        && assign::borrow_field(c, cfg, st, op, dk) { direct_address = true; }
    else if with_pointer {
        st.reborrow_or_anchor(dk, place_key(cfg, op.src), tk, op.span, 2);
    } else if matches!(expression, Some(Expr::Slice { base, .. }) if c.ty_of(*base) == c.types.str_) {
        // A substring retains the backing of the evaluated string descriptor.
        st.reborrow(dk, place_key(cfg, op.src));
    } else if borrowed_field { st.reborrow_or_anchor(dk, place_key(cfg, op.src), tk, op.span, op.flags); }
    else if view_base {
        let target = slice_anchor(c, cfg, st, expression, tk);
        st.reborrow_or_anchor(dk, trk, target, op.span, op.flags);
    }
    else if pointer_projection && cfg.places.get(op.place as usize).is_some_and(|p| p.projection_len > 0) {
        st.clear_deps(dk);
        let deps: Vec<_> = st.deps.iter().copied().filter(|d| d.place == trk && d.physical()).collect();
        let found = !deps.is_empty();
        for d in deps {
            // A stale backing loan has no usable field address. Keep its invalidation
            // on the owner instead of inventing a longer path on each loop pass.
            let target = if d.generation == 0 || d.address {
                copy_dep_place(tk, d.target, trk)
            } else { None }.unwrap_or(root_only(d.target) | (1 << 52));
            let _ = add_dep(st, Dep { place: dk, target, origin: op.span, kind: op.flags,
                address: direct_address && d.address, ..d });
        }
        if !found { let _ = add_dep(st, Dep { place: dk, target: tk, origin: op.span, kind: op.flags, address: direct_address, ..Dep::default() }); }
    } else if op.subkind == 3 || matches!(expression, Some(Expr::Lambda { .. })) {
        if op.subkind == 3 {
            if op.aux == 0 && matches!(expression, Some(Expr::Lambda { .. })) { capture::bind(st, dk, op.span); }
            let copy = st.copied_deps(dk, tk, true);
            for dep in copy { if !capture::marker(&dep) { let _ = add_dep(st, dep); } }
            for d in &mut st.deps { if d.place == dk && d.target == tk { d.generation = 0; d.reset_op = 0; } }
        }
        let _ = add_dep(st, Dep { place: dk, target: tk, origin: op.span, kind: op.flags, address: direct_address, ..Dep::default() });
    } else if op.subkind == 0 && expression.is_some_and(|e| view_table(c, e, op.origin_expr)) {
        st.clear_deps(dk);
        borrow_table(st, dk, tk, op.span);
    } else {
        let backing: Vec<_> = st.source_deps(tk).filter(|d| d.kind == 3).copied().collect();
        st.clear_deps(dk);
        let _ = add_dep(st, Dep { place: dk, target: tk, origin: op.span, kind: op.flags, address: direct_address, ..Dep::default() });
        for dep in backing { let _ = add_dep(st, Dep { place: dk, ..dep }); }
    }
    if !direct_address && !with_pointer {
        for d in &mut st.deps { if d.place == dk { d.address = false; } }
    }
    if root_kind(drk) == SC_ROOT_TEMP && dk != drk {
        let _ = add_dep(st, Dep { place: drk, target: tk, origin: op.span, kind: op.flags, ..Dep::default() });
    }
    storage::bind(st, dk, &storage);
    if root_kind(drk) != SC_ROOT_TEMP { st.update_split(c, cfg, dk, tk, op.origin_expr); }
}

// A trusted record can carry a view alongside the Vec or Buf that owns its backing.
// Retarget only live payload loans already in this record, never outside views or slot addresses.
fn pointer_origin(c: &Checked, cfg: &Scfg, place: u64, span: ScfgSpan) -> bool {
    cfg.ops.iter().any(|candidate| candidate.span == span && place_key(cfg, candidate.dst) == place && candidate.origin_expr != SC_NO && (candidate.origin_expr as usize) < c.program.arena.exprs.len()
        && (expr_ty(c, candidate.origin_expr).is_some_and(|t| matches!(c.types.get(t), Ty::Ptr { .. }))
            || matches!(c.program.arena.get_expr(ExprId(candidate.origin_expr)).0, Expr::AddrOf(_))))
}

pub(super) fn carry_backing(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp, src: u64, dst: u64) {
    if dst & (1 << 52) != 0 || !expr_ty(c, op.origin_expr).is_some_and(|t|
        c.vec_buf_elem(t).is_some_and(|(_, ptr, _)| !ptr)) { return; }
    for d in &mut st.deps {
        if d.target == src && root_only(d.place) == root_only(dst) && d.place != dst
            && d.generation == 0 && d.physical() && !d.address && d.storage.is_none()
            && !pointer_origin(c, cfg, d.place, d.origin) {
            d.target = dst;
            d.carried = true;
        }
    }
}

fn allocation_type(c: &Checked, eid: u32) -> Option<crate::types::TyId> {
    let (Expr::Trust { body, .. }, _) = c.program.arena.exprs.get(eid as usize)? else { return None };
    let [sid] = body.as_slice() else { return None };
    let crate::ast::Stmt::Expr(cast) = *c.program.arena.get_stmt(*sid).0 else { return None };
    let Expr::Cast { inner, .. } = *c.program.arena.get_expr(cast).0 else { return None };
    let ty = c.ty_of(cast);
    (matches!(c.types.get(ty), Ty::Ptr { .. }) && c.ty_of(ExprId(eid)) == ty
        && matches!(super::super::summary::resolved_call(c, inner.0),
            Some(ExprRes::Builtin(Builtin::Rt(crate::mir::RuntimeFn::Alloc))))).then_some(ty)
}

// An address into a fresh allocation outlives the local pointer slot. Keep the
// ordinary loan for mutation checks and require one stable typed definition.
pub(super) fn heap_field(c: &Checked, cfg: &Scfg, st: &State, facts: &Facts, d: Dep) -> bool {
    let root = root_only(d.target);
    if !d.address || d.kind != 1 || d.conditional || d.generation != 0 || d.storage.is_some()
        || root_kind(root) != SC_ROOT_LOCAL || d.target == root || d.target & (1 << 52) != 0
        || st.deps.iter().any(|e| overlap(e.place, d.target)) { return false; }
    let (mut ptr, mut field, mut touched) = (None, None, false);
    for op in &cfg.ops {
        let dst = place_key(cfg, op.dst);
        let key = place_key(cfg, op.place);
        if op.kind == SC_SWAP && (root_key(cfg, op.src) == root || root_key(cfg, op.place) == root) { return false; }
        if op.kind == SC_BORROW && key == root { return false; }
        if dst == root {
            if ptr.is_some() || op.block != cfg.entry || !matches!(op.kind, SC_ASSIGN | SC_COPY) { return false; }
            ptr = allocation_type(c, op.origin_expr);
            if ptr.is_none() { return false; }
        } else if overlap(dst, d.target) { touched = true; }
        if key == root || !overlap(key, d.target) || op.kind == SC_COPY { continue; }
        if op.kind != SC_BORROW || op.span != d.origin || key != d.target { touched = true; continue; }
        let Some((Expr::AddrOf(inner), _)) = c.program.arena.exprs.get(op.origin_expr as usize) else { return false };
        let Expr::Field { base, .. } = *c.program.arena.get_expr(*inner).0 else { return false };
        if cfg.places[op.place as usize].projection_len != 1 || !matches!(c.expr_res.get(&base), Some(ExprRes::Local(_)))
            || Some(c.ty_of(base)) != ptr { return false; }
        field = Some(c.ty_of(*inner));
    }
    // A fresh uninitialized slot has no payload loan until it is used.
    field.is_some_and(|ty| !facts.escape(ty) || (!touched && matches!(*c.types.get(ty), Ty::Struct(s)
        if super::super::is_uninit_struct(&c.types, &c.program.modules, s))))
}

pub(super) fn drop_value(cfg: &Scfg, st: &mut State, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    if op.place == SC_NO { return; }
    let k = if op.subkind == 2 { place_key(cfg, op.place) } else { root_key(cfg, op.place) };
    if k != u64::MAX && (op.subkind == 2 || (op.subkind == 0 && root_kind(k) != SC_ROOT_TEMP)) {
        if op.subkind == 0 && op.flags != 0 && emit_it && st.trust == 0
            && let Some(span) = event(&st.closed, k).map(|i| st.closed[i].span)
                .or_else(|| st.partial_closed.iter().find(|e| e.owner == k).map(|e| e.span)) {
            emit(out, diag(DIAG_DBL_CLOSE, cfg, k, op.span, ScfgSpan::default(), span));
        }
        // A slot never initialized on any incoming path has no value to drop.
        if op.subkind == 0 && has(&st.vacant, k) { return; }
        if op.subkind == 2 && emit_it && st.trust == 0 && let Some(d) = st.deps.iter().find(|d|
            d.lifetime() && root_only(d.target) == k && root_kind(d.place) != SC_ROOT_TEMP) {
            emit(out, diag(DIAG_ESCAPE, cfg, k, op.span, d.origin, op.span));
        }
        let _ = add_event(&mut st.closed, k, op.span); st.end_lifetime(k, op.span);
    }
}

#[cfg(test)]
mod tests;
