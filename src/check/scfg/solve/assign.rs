//! Project stores through typed pointer prefixes and preserve definite overwrites.
use super::*;

fn value_ty(c: &Checked, cfg: &Scfg, op: ScfgOp) -> Option<crate::types::TyId> {
    if op.kind == SC_ASSIGN && op.flags == SC_VIEW_STORE { return Some(crate::types::TyId(op.aux)); }
    expr_ty(c, op.origin_expr).filter(|ty| *ty != c.types.error).or_else(|| {
        let p = cfg.places.get(op.dst as usize)?;
        let last = p.projection_len.checked_sub(1)?;
        expr_ty(c, cfg.projections.get((p.projection_start + last) as usize)?.origin_expr)
    })
}

pub(super) fn scalar(c: &Checked, cfg: &Scfg, op: ScfgOp) -> bool {
    value_ty(c, cfg, op).is_some_and(|ty| is_scalar_ty(c, ty))
}

pub(super) fn pure_value(c: &Checked, cfg: &Scfg, facts: &Facts, op: ScfgOp) -> bool {
    value_ty(c, cfg, op).is_some_and(|ty| !is_view_ty(c, ty) && !facts.owns(ty))
}

pub(super) fn invalidate_store(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp, target: u64) {
    if projection::slice_rebind(c, cfg, st, op.dst, target) { return; }
    let except = saved_pointer(c, cfg, st, op, target)
        .or_else(|| indexed_field(c, cfg, st, op, target)).unwrap_or(u64::MAX);
    st.inval_except(target, except, op.span, false);
}

// An indexed field store leaves the table pointer intact.
// Only spare a local defined by a direct load, possibly cast to another pointer.
fn indexed_field(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp, target: u64) -> Option<u64> {
    if root_only(target) != (SC_ROOT_PARAM as u64) << 56 || target & (1 << 52) != 0 { return None; }
    let p = cfg.places.get(op.dst as usize)?;
    if p.projection_len != 3 { return None; }
    let start = p.projection_start as usize;
    let [field, index, tail] = cfg.projections.get(start..start + 3)? else { return None };
    if (field.kind, index.kind, tail.kind) != (SC_PROJ_FIELD, SC_PROJ_INDEX, SC_PROJ_FIELD) { return None; }
    let ty = expr_ty(c, field.origin_expr)?;
    if !matches!(c.types.get(ty), Ty::Ptr { .. }) { return None; }
    let mut saved = None;
    for d in &st.deps {
        let key = d.place;
        if root_kind(key) != SC_ROOT_LOCAL || root_only(key) != key || d.target != target || d.kind > 1
            || d.conditional || d.generation != 0 || !d.physical() || d.storage.is_some() || st.is_addressed(key)
            || st.deps.iter().any(|other| other.place == key && other != d) { continue; }
        let mut def = None;
        for (i, o) in cfg.ops.iter().enumerate() {
            if o.kind == SC_SWAP && (root_key(cfg, o.src) == key || root_key(cfg, o.place) == key) { return None; }
            if root_key(cfg, o.dst) != key || cfg.places[o.dst as usize].projection_len != 0 { continue; }
            if def.replace(i).is_some() { return None; }
        }
        let Some(i) = def else { continue };
        let set = cfg.ops[i];
        if set.kind != SC_ASSIGN || set.subkind != 1 || i == 0 { continue; }
        let mut src = set.src;
        let mut load = cfg.ops[i - 1];
        if load.kind == SC_ASSIGN && load.subkind == 0 && load.dst == src && i >= 2
            && matches!(c.program.arena.exprs.get(load.origin_expr as usize), Some((Expr::Cast { .. }, _)))
            && expr_ty(c, load.origin_expr).is_some_and(|t| matches!(c.types.get(t), Ty::Ptr { .. })) {
            src = load.src;
            load = cfg.ops[i - 2];
        }
        if load.kind != SC_COPY || load.dst != src || load.span != d.origin || place_key(cfg, load.place) != target
            || cfg.places[load.place as usize].projection_len != 1 || expr_ty(c, load.origin_expr) != Some(ty) { continue; }
        if saved.replace(key).is_some() { return None; }
    }
    saved
}

// Clearing a receiver pointer leaves the value just copied out of that slot
// intact. Keep its dependency for subsequent writes and cleanup.
fn saved_pointer(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp, target: u64) -> Option<u64> {
    if st.trust == 0 || root_only(target) != (SC_ROOT_PARAM as u64) << 56 || target & (1 << 52) != 0 { return None; }
    let dst = cfg.places.get(op.dst as usize)?;
    if dst.projection_len != 1 || cfg.projections.get(dst.projection_start as usize)?.kind != SC_PROJ_FIELD { return None; }
    let (Expr::Cast { inner, .. }, _) = c.program.arena.exprs.get(op.origin_expr as usize)? else { return None };
    if !matches!(c.program.arena.get_expr(*inner).0, Expr::Int(0)) { return None; }
    let ty = expr_ty(c, op.origin_expr)?;
    if !matches!(c.types.get(ty), Ty::Ptr { .. }) { return None; }
    // Do not cross a branch, call or store through an alias. A scalar snapshot
    // of a sibling such as the length may sit between the copy and reset.
    for i in (1..st.current_op.checked_sub(1)? as usize).rev() {
        let prev = cfg.ops[i];
        if prev.block != op.block { return None; }
        if prev.kind == SC_CHECK_SEND || (prev.kind == SC_TRUST && prev.subkind == SC_TRUST_ENTER) { continue; }
        if !matches!(prev.kind, SC_ASSIGN | SC_COPY) { return None; }
        let key = place_key(cfg, prev.dst);
        if key != root_only(key) { return None; }
        if root_kind(key) == SC_ROOT_TEMP { continue; }
        if root_kind(key) != SC_ROOT_LOCAL || prev.kind != SC_ASSIGN || prev.subkind != 1 { return None; }
        if expr_ty(c, prev.origin_expr).is_some_and(|ty| is_scalar_ty(c, ty)) { continue; }
        let load = cfg.ops[i - 1];
        if load.block != op.block || load.kind != SC_COPY || load.dst != prev.src
            || place_key(cfg, load.place) != target || expr_ty(c, load.origin_expr) != Some(ty) { return None; }
        let mut deps = st.deps.iter().filter(|d| d.place == key);
        let d = deps.next()?;
        return (d.target == target && d.origin == load.span && d.kind <= 1 && !d.conditional
            && d.generation == 0 && d.physical() && d.storage.is_none() && deps.next().is_none()).then_some(key);
    }
    None
}

fn scalar_parameter(c: &Checked, cfg: &Scfg, old: &[Dep], key: u64) -> bool {
    if root_kind(key) != SC_ROOT_PARAM || key != root_only(key) { return false; }
    let slot = (key & 0x00ff_ffff) as usize;
    let Some(ty) = slot.checked_sub(1).and_then(|i| cfg.function(c)?.params.get(i)).map(|p| p.1) else { return false };
    let ty = match *c.types.get(ty) { Ty::Slice { inner, .. } => inner, _ => ty };
    if !matches!(c.types.get(ty), Ty::Ptr { inner, .. } if is_scalar_ty(c, *inner)) { return false; }
    if old.iter().any(|d| d.physical() && root_only(d.place) == key) { return false; }
    // Reassignment removes the interpretation as the original external pointer or table.
    !cfg.ops.iter().any(|op| matches!(op.kind, SC_ASSIGN | SC_COPY | SC_MOVE | SC_BORROW)
        && place_key(cfg, op.dst) == key
        && cfg.places.get(op.dst as usize).is_some_and(|p| p.projection_len == 0))
}

fn copied_parameter(c: &Checked, cfg: &Scfg, key: u64, parameter: u64, depth: u8, known: &mut Vec<(u64, bool)>) -> bool {
    if key == parameter { return true; }
    if key == u64::MAX || key != root_only(key) || depth == 0 { return false; }
    if let Some((_, result)) = known.iter().find(|(k, _)| *k == key) { return *result; }
    let slot = known.len();
    known.push((key, false));
    let mut defs = cfg.ops.iter().filter(|op| matches!(op.kind, SC_ASSIGN | SC_COPY | SC_MOVE | SC_BORROW | SC_CALL)
        && place_key(cfg, op.dst) == key);
    let Some(def) = defs.next() else { return false };
    if defs.next().is_some() { return false; }
    let expression = c.program.arena.exprs.get(def.origin_expr as usize).map(|(e, _)| e);
    let result = match (def.kind, def.subkind, expression) {
        (SC_CALL, 3 | 4, _) | (SC_COPY | SC_BORROW, _, Some(Expr::Ident(_))) =>
            copied_parameter(c, cfg, place_key(cfg, def.src), parameter, depth - 1, known),
        (SC_ASSIGN, _, Some(Expr::ArrayLit(items))) if items.len() == 1 => {
            let id = items[0];
            matches!(c.program.arena.get_expr(id).0, Expr::Ident(_))
                && alias::expr_key(c, cfg, id, 0) == parameter
        }
        _ => false,
    };
    known[slot].1 = result;
    result
}

#[allow(clippy::too_many_arguments)]
fn invalidate(c: &Checked, cfg: &Scfg, st: &mut State, old: &[Dep], target: u64, except: u64, span: ScfgSpan, scalar: bool) {
    let parameter = root_only(target);
    if !scalar || !scalar_parameter(c, cfg, old, parameter) {
        st.inval_except(target, except, span, false);
        return;
    }
    let mut known = Vec::new();
    let mut hit = false;
    for d in &mut st.deps {
        if d.place == except || d.place == root_only(except) || d.kind == 3 || !invalidated(*d, target) { continue; }
        // Copied external pointer values survive pointee writes. Explicit loans remain distinct.
        if d.physical() && d.storage.is_none() && matches!(d.kind, 0 | 1)
            && copied_parameter(c, cfg, d.place, parameter, 16, &mut known) { continue; }
        d.invalidate(st.current_op);
        hit = true;
    }
    if hit { let _ = add_event(&mut st.inval, parameter, span); }
}

// A store through a slice also changes the backing table and other handles to it.
pub(super) fn table_targets(old: &[Dep], key: u64, through_slice: bool) -> Vec<u64> {
    let mut tables = vec![key];
    let has_table = through_slice && old.iter().any(|d| d.kind >= TABLE && d.place == key);
    for d in old {
        if through_slice && d.place == key && (if has_table { d.kind >= TABLE } else { d.physical() })
            && !tables.contains(&d.target) { tables.push(d.target); }
    }
    for d in old {
        if d.kind >= TABLE && tables.contains(&d.target) && !tables.contains(&d.place) { tables.push(d.place); }
    }
    tables
}

// Indexed places share a key. A single element store cannot replace every other element or the table loan.
pub(super) fn indexed(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp, old: &[Dep]) -> bool {
    let Some(p) = cfg.places.get(op.dst as usize) else { return false };
    let Some(pr) = cfg.projections[p.projection_start as usize..(p.projection_start + p.projection_len) as usize]
        .iter().find(|pr| pr.kind == SC_PROJ_INDEX) else { return false };
    let Some((Expr::Index { base, .. }, _)) = c.program.arena.exprs.get(pr.origin_expr as usize) else { return false };
    let ty = c.ty_of(*base);
    let elem = match *c.types.get(ty) {
        Ty::Array { inner, .. } | Ty::Slice { inner, .. } => inner,
        _ => match c.vec_buf_elem(ty) { Some((_, false, elem)) => elem, _ => return false },
    };
    if !is_view_ty(c, elem) { return false; }
    let key = place_key(cfg, op.dst);
    let tables = table_targets(old, key, matches!(c.types.get(ty), Ty::Slice { .. }));
    for d in source_deps(old, place_key(cfg, op.src)) {
        for &place in &tables {
            if root_kind(place) == SC_ROOT_TEMP { continue; }
            let kind = if d.kind == TABLE { EMBEDDED_TABLE } else { d.kind };
            let _ = add_dep(st, Dep { place, kind, address: false, ..*d });
        }
    }
    true
}

fn prefix_place_key(root: u64, ps: &[ScfgProjection]) -> u64 {
    ps.iter().fold(root, |acc, pr| match pr.kind {
        SC_PROJ_FIELD => compose_field(acc, u64::from(pr.value)),
        SC_PROJ_DEREF => acc | (1 << 52),
        _ => acc,
    })
}

// Fixed arrays passed by value live in this frame. Follow the typed borrow
// through inline fields only. A copied slice field still belongs to the caller.
pub(super) fn frame_array(c: &Checked, cfg: &Scfg, d: &Dep) -> bool {
    if !d.lifetime() || root_kind(d.target) != SC_ROOT_PARAM { return false; }
    let slot = (d.target & 0x00ff_ffff) as usize;
    let Some(mut ty) = slot.checked_sub(1).and_then(|i| cfg.function(c)?.params.get(i)).map(|p| p.1) else { return false };
    if !matches!(c.types.get(ty), Ty::Array { .. } | Ty::Struct(_)) { return false; }
    let Some(op) = cfg.ops.iter().find(|op| op.kind == SC_BORROW && op.subkind == 0 && op.span == d.origin
        && place_key(cfg, op.place) == d.target) else { return false };
    let place = cfg.places[op.place as usize];
    for pr in &cfg.projections[place.projection_start as usize..(place.projection_start + place.projection_len) as usize] {
        ty = match (pr.kind, c.types.get(ty)) {
            (SC_PROJ_FIELD, Ty::Struct(id)) => {
                let Some(field) = c.types.structs[id.0 as usize].fields.get(pr.value as usize) else { return false };
                field.ty
            }
            (SC_PROJ_INDEX, Ty::Array { inner, .. }) => *inner,
            _ => return false,
        };
    }
    matches!(c.types.get(ty), Ty::Array { .. })
}

// Keep address identity separate from loans carried by the stored value.
pub(super) fn local_address(deps: &[Dep], key: u64) -> Option<u64> {
    let mut edges = deps.iter().filter(|d| d.place == key && d.physical());
    let d = edges.next()?;
    (d.address && d.kind == 1 && d.generation == 0 && !d.conditional && d.storage.is_none()
        && root_kind(d.target) == SC_ROOT_LOCAL && d.target & (1 << 52) == 0
        && root_only(d.target) != root_only(key) && edges.next().is_none()).then_some(d.target)
}

// &(*p).field addresses a slot. &*p.field borrows the pointee selected through that slot.
pub(super) fn borrow_field(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp, dst: u64) -> bool {
    let Some(p) = cfg.places.get(op.place as usize) else { return false };
    if p.projection_len < 2 { return false; }
    let last = cfg.projections[(p.projection_start + p.projection_len - 1) as usize].kind;
    if !matches!(last, SC_PROJ_FIELD | SC_PROJ_DEREF) { return false; }
    let address = last == SC_PROJ_FIELD;
    let Some((keys, first, _)) = selection(c, cfg, &st.deps, op.place, !address, false) else { return false };
    let (loaded, targets) = keys.split_at(first);
    if loaded.is_empty() || st.deps.iter().any(|d| (!d.physical() || d.generation != 0) && loaded.contains(&d.place)) { return false; }
    st.clear_deps(dst);
    for &target in targets {
        let _ = add_dep(st, Dep { place: dst, target, origin: op.span, kind: op.flags,
            address, conditional: targets.len() > 1, ..Dep::default() });
    }
    true
}

// A projected argument can read or return the descriptor, without treating
// the descriptor's backing as a second destination on the next store.
pub(super) fn view_slot(c: &Checked, st: &State, key: u64, arg: ExprId) -> Option<u64> {
    let Ty::Ptr { inner, .. } = *c.types.get(c.ty_of(arg)) else { return None };
    if !matches!(c.types.get(c.types.unwrap_opts(inner)), Ty::Slice { .. } | Ty::Str | Ty::Bytes | Ty::Ptr { .. }) { return None; }
    local_address(&st.deps, key)
}

pub(super) fn check_slots(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp, out: &mut Vec<Diag>) {
    for (i, arg) in super::super::args::actual_args(c, op.origin_expr).enumerate().take(op.target as usize) {
        let Some(&pid) = cfg.values.get(op.aux as usize + i) else { break };
        if let Some(slot) = view_slot(c, st, place_key(cfg, pid), arg.expr) {
            check_loans(cfg, st, slot, op.span, out);
        }
    }
}

// The old contents of a local slot can refer to the caller without making
// the slot itself external. Only a single typed projection proves the store.
pub(super) fn local_store(c: &Checked, cfg: &Scfg, deps: &[Dep], dst: u32) -> bool {
    let Some(p) = cfg.places.get(dst as usize) else { return false };
    if p.projection_len != 1 || !matches!(p.root_kind, SC_ROOT_LOCAL | SC_ROOT_PARAM) { return false; }
    let root = root_key(cfg, dst);
    let pr = cfg.projections[p.projection_start as usize];
    let Some((Expr::Deref(base) | Expr::Field { base, .. }, _)) = c.program.arena.exprs.get(pr.origin_expr as usize) else { return false };
    if !matches!(c.program.arena.get_expr(*base).0, Expr::Ident(_)) || alias::expr_key(c, cfg, *base, 0) != root { return false; }
    match c.types.get(c.ty_of(*base)) {
        Ty::Ptr { .. } => local_address(deps, root).is_some(),
        Ty::Struct(_) => pr.kind == SC_PROJ_FIELD && (p.root_kind == SC_ROOT_LOCAL || p.root != 0),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check_self(st: &State, cfg: &Scfg, dst: u64, src: u64, owner: bool, span: ScfgSpan, emit_it: bool, out: &mut Vec<Diag>) {
    if emit_it && owner { check_owner(st, cfg, dst, src, false, span, out); }
}
pub(super) fn check_owner(st: &State, cfg: &Scfg, dst: u64, src: u64, local_elements: bool, span: ScfgSpan, out: &mut Vec<Diag>) {
    if dst == u64::MAX || src == u64::MAX || st.trust != 0 || root_kind(dst) == SC_ROOT_TEMP { return; }
    let dr = root_only(dst);
    for d in &st.deps {
        if d.place != src || !d.physical() { continue; }
        if overlap(d.target, dst) { emit(out, diag(DIAG_SELF_BORROW, cfg, dr, span, d.origin, span)); return; }
        if st.deps.iter().any(|a| a.place == dst && (!local_elements || a.address) && a.physical() && matches!(a.kind, 1 | 2) && overlap(a.target, d.target)) { emit(out, diag(DIAG_SELF_ALIAS, cfg, dr, span, d.origin, span)); return; }
    }
}
// A definite replacement through an alias reopens the selected field as well.
pub(super) fn replace_owner(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp) {
    let Some((keys, first, true)) = selection(c, cfg, &st.deps, op.dst, false, false) else { return };
    if first == 0 || keys.len() != first + 1 { return; }
    let target = keys[first];
    if target == place_key(cfg, op.dst) { return; }
    st.clear_moved_closed(target);
    st.inval_except(target, keys[first - 1], op.span, false);
    st.reborrow(target, place_key(cfg, op.src));
    st.kill_splits(target);
}

// A load consumes the current pointer slots. Only the last set of keys is writable.
pub(super) fn selection(c: &Checked, cfg: &Scfg, deps: &[Dep], dst: u32, closing: bool, indirect: bool) -> Option<(Vec<u64>, usize, bool)> {
    let p = cfg.places.get(dst as usize)?;
    let mut keys = vec![root_key(cfg, dst)];
    let (mut first, mut definite) = (0, true);
    let projections = &cfg.projections[p.projection_start as usize..(p.projection_start + p.projection_len) as usize];
    let load = ScfgProjection { kind: SC_PROJ_DEREF, value: 0, origin_expr: SC_NO };
    for pr in projections.iter().chain(indirect.then_some(&load)) {
        if !matches!(pr.kind, SC_PROJ_DEREF | SC_PROJ_FIELD) { return None; }
        let with = matches!(c.expr_res.get(&ExprId(pr.origin_expr)), Some(ExprRes::WithField(..)));
        let pointer = matches!(c.program.arena.exprs.get(pr.origin_expr as usize),
            Some((Expr::Field { base, .. }, _)) if matches!(c.types.get(c.ty_of(*base)), Ty::Ptr { .. }));
        if with || pointer || pr.kind == SC_PROJ_DEREF {
            let end = keys.len();
            for j in first..end {
                let key = keys[j];
                let (mut count, mut conditional) = (0, false);
                for d in deps.iter().filter(|d| d.place == key && d.physical()) {
                    // Closing a returned pointer needs its possible owners. Only a store needs proof of an exact address.
                    if d.storage.is_some() || d.kind > 2 || d.target & (1 << 52) != 0 { return None; }
                    if !closing && (d.generation != 0 || !d.address && (!with || d.kind == 1)) { return None; }
                    count += 1;
                    conditional |= d.conditional;
                    if !keys[end..].contains(&d.target) { keys.push(d.target); }
                }
                // A pointer parameter may have been rebound on just one branch.
                if count == 0 || conditional && count == 1 {
                    if !matches!(root_kind(key), SC_ROOT_PARAM | SC_ROOT_GLOBAL) { return None; }
                    if !keys[end..].contains(&key) { keys.push(key); }
                }
                definite &= !conditional && count == 1;
            }
            first = end;
        }
        if pr.kind == SC_PROJ_FIELD {
            for key in &mut keys[first..] {
                *key = compose_field(*key, pr.value.into());
                if *key & (1 << 52) != 0 { return None; }
            }
        }
    }
    Some((keys, first, definite))
}

// Scalar writes expire loans of the selected field while retaining the owner's lifetime.
// The pointer slots loaded to reach it remain usable through the write.
pub(super) fn scalar_fields(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp) -> bool {
    if !st.deps.iter().any(|d| d.kind != 3 && field_tag(d.target) != 0) { return false; }
    let Some((keys, first, definite)) = selection(c, cfg, &st.deps, op.dst, false, false) else { return false };
    let (loaded, targets) = keys.split_at(first);
    if targets.iter().any(|&key| field_tag(key) == 0) { return false; }
    if !targets.iter().any(|&key| st.deps.iter().any(|d| d.kind != 3 && field_tag(d.target) != 0
        && root_only(d.target) == root_only(key))) { return false; }
    for &target in targets {
        if first > 0 && definite && op.subkind <= 1 { st.clear_deps(target); }
        let mut hit = false;
        for d in &mut st.deps {
            let wildcard = d.target & (1 << 52) != 0 && root_only(d.target) == root_only(target);
            if d.kind == 3 || (!wildcard && d.target != target) || loaded.contains(&d.place) { continue; }
            d.invalidate(st.current_op);
            hit = true;
        }
        if hit { let _ = add_event(&mut st.inval, root_only(target), op.span); }
    }
    true
}

pub(super) fn transfer(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp, old: &[Dep], scalar: bool) {
    if old.is_empty() || op.src == SC_NO { return; }
    let Some(p) = cfg.places.get(op.dst as usize) else { return };
    let ps = &cfg.projections[p.projection_start as usize..(p.projection_start + p.projection_len) as usize];
    let binding = ps.iter().find_map(|p| match c.expr_res.get(&ExprId(p.origin_expr)) {
        Some(ExprRes::WithField(name, ..)) => c.stmt_with_key.iter().find_map(|(stmt, (key, _))| {
            if name != key { return None; }
            let crate::ast::Stmt::With(expr) = c.program.arena.get_stmt(*stmt).0 else { return None };
            Some((alias::expr_key(c, cfg, *expr, 0), !matches!(c.types.get(c.ty_of(*expr)), Ty::Ptr { .. })))
        }),
        _ => None,
    });
    let binding_address = |d: &Dep| binding.is_some_and(|(key, value)| d.target == key && (value || d.kind == 2));
    let dst_root = root_key(cfg, op.dst);
    let Some((prefix, offset)) = ps.iter().enumerate().rev().find_map(|(i, p)| {
        match c.program.arena.exprs.get(p.origin_expr as usize)?.0 {
            Expr::Field { base, .. } | Expr::Deref(base) if matches!(c.types.get(c.ty_of(base)), Ty::Ptr { .. }) => {
                let key = alias::expr_key(c, cfg, base, 0);
                let key = if key != u64::MAX { key }
                    else if root_kind(dst_root) == SC_ROOT_TEMP { prefix_place_key(dst_root, &ps[..i]) }
                    else { u64::MAX };
                (key != u64::MAX).then_some((key, i))
            }
            Expr::Ident(_) if matches!(c.expr_res.get(&ExprId(p.origin_expr)), Some(ExprRes::WithField(..))) =>
                Some((dst_root, i)),
            _ => None,
        }
    }) else { return };
    let mut aliases: Vec<_> = old.iter().copied().filter(|d| d.place == prefix && d.physical())
        .map(|d| Dep { address: d.address || binding_address(&d), ..d }).collect();
    if aliases.is_empty() && prefix != root_only(prefix) {
        for d in old.iter().filter(|d| d.place == root_only(prefix) && (d.address || binding_address(d)) && d.physical()) {
            let Some(target) = copy_dep_place(prefix, d.target, root_only(prefix)) else { continue };
            for child in old.iter().filter(|child| child.place == target && child.physical()) {
                aliases.push(Dep { conditional: d.conditional || child.conditional,
                    generation: d.generation.max(child.generation), reset_op: child.reset_from(*d), ..*child });
            }
        }
    }
    let mut targets = Vec::new();
    for d in aliases {
        if d.target == prefix { continue; }
        let mut target = d.target;
        if d.address {
            for p in &ps[offset..] {
                match p.kind {
                    SC_PROJ_FIELD => target = compose_field(target, u64::from(p.value)),
                    SC_PROJ_DEREF => {},
                    _ => target |= 1 << 52,
                }
            }
        } else { target |= 1 << 52; }
        let exact = d.address && !d.conditional && d.generation == 0 && target & (1 << 52) == 0;
        if !targets.contains(&(target, exact)) { targets.push((target, exact)); }
    }
    let definite = targets.len() == 1 && targets[0].1;
    let ty = value_ty(c, cfg, op);
    let view = ty.is_none_or(|ty| is_view_ty(c, ty));
    let direct = ty.is_some_and(|ty| matches!(c.types.get(ty), Ty::Str | Ty::Bytes | Ty::Slice { .. } | Ty::Ptr { .. }));
    for (target, _) in targets {
        let source = place_key(cfg, op.src);
        let copied = st.copied_deps(target, source, true);
        if definite { st.clear_deps(target); }
        if !scalar && view {
            if copied.is_empty() && (direct || matches!(root_kind(source), SC_ROOT_PARAM | SC_ROOT_GLOBAL)) {
                projection::anchor_external(c, st, target, source, op);
                if !st.deps.iter().any(|d| d.place == target) { prop_slot(cfg, st, target, op.src, op.span, 0, false, true); }
            } else { for d in copied { let _ = add_dep(st, d); } }
        }
        invalidate(c, cfg, st, old, target, prefix, op.span, scalar);
    }
}

#[cfg(test)]
mod tests;

#[allow(clippy::too_many_arguments)]
pub(super) fn pure_scalar_field_write(c: &Checked, cfg: &Scfg, op: ScfgOp) -> bool {
    let Some(p) = cfg.places.get(op.dst as usize) else { return false };
    if p.projection_len == 0 { return false; }
    let Some(first) = cfg.projections.get(p.projection_start as usize) else { return false };
    if first.kind != SC_PROJ_FIELD { return false; }
    let Some(last) = p.projection_start.checked_add(p.projection_len - 1)
        .and_then(|i| cfg.projections.get(i as usize)) else { return false };
    last.origin_expr != SC_NO && c.expr_ty.get(&ExprId(last.origin_expr)).is_some_and(|t| is_scalar_ty(c, *t))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check_assign_escape(c: &Checked, cfg: &Scfg, st: &State, facts: &Facts, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    let sk = place_key(cfg, op.src);
    if !emit_it || st.trust != 0 || sk == u64::MAX { return; }
    let view = op.kind == SC_ASSIGN && op.flags == SC_VIEW_STORE;
    let own = !view && c.expr_ty.get(&ExprId(op.origin_expr)).is_some_and(|t| facts.owns(*t));
    if !view && c.expr_ty.contains_key(&ExprId(op.origin_expr)) && !is_view_expr(c, op.origin_expr) && !own { return; }
    let mut local = (local_temp(sk) && own && op.kind != SC_MOVE).then_some((sk, op.span));
    if let Some(d) = st.source_deps(sk).find(|d| d.escapes(sk) || assign::frame_array(c, cfg, d)) { local = Some((d.target, d.origin)); }
    let Some((target, origin)) = local else { return };
    let dk = place_key(cfg, op.dst); let drk = root_key(cfg, op.dst);
    let projected = cfg.places.get(op.dst as usize).is_some_and(|p| p.projection_len > 0);
    if projected && assign::local_store(c, cfg, &st.deps, op.dst) { return; }
    let escaped = root_kind(drk) == SC_ROOT_GLOBAL || (root_kind(drk) == SC_ROOT_PARAM && projected)
        || (projected && reach::external(&st.deps, dk, Some(drk), single_deref(cfg, op.dst)));
    if escaped { emit(out, diag(DIAG_ESCAPE, cfg, target, op.span, origin, op.span)); }
}

// A move literal is the concrete record inside any subsequent OwnedFn conversion.
// Its field reads precede this final assignment. Preserve prior lifetime failures.
pub(super) fn check_capture(c: &Checked, cfg: &Scfg, eid: ExprId, span: ScfgSpan, out: &mut Vec<Diag>) {
    let ty = c.ty_of(eid);
    let Ty::Struct(sid) = *c.types.get(ty) else { return };
    if c.types.owned_invoke(sid).is_none() || c.types.erased_signature(ty).is_some()
        || crate::check::owned_safety::capture_value(&c.types, &c.program.modules, ty, &mut Vec::new()) { return; }
    // Two distinct literals can occupy one line. A sibling moved by this literal
    // is not a pre-existing read failure.
    for d in out.iter().filter(|d| d.primary == span) {
        if d.kind == DIAG_OWNED_CAPTURE || (d.invalidation != span
            && matches!(d.kind, DIAG_CLOSED | DIAG_MOVED | DIAG_VIEW_CLOSED | DIAG_VIEW_MOVED | DIAG_VIEW_MUT)) { return; }
    }
    out.push(diag(DIAG_OWNED_CAPTURE, cfg, 0, span, span, span));
}
