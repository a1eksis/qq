//! Reachable physical storage for call effects, aliases and escapes.
use super::*;

#[derive(Clone, Copy)]
pub(super) enum Edges { Exact, Fields, Address, Backing, Pointee, Pointer }

pub(super) fn matches(place: u64, key: u64) -> bool {
    key != u64::MAX && (place == key || field_tag(key) == 0 && root_only(place) == root_only(key))
}

pub(super) fn follow(deps: &[Dep], keys: &mut Vec<u64>, key: u64, edges: Edges) {
    if key == u64::MAX { return; }
    for d in deps {
        if d.place != key && !(matches!(edges, Edges::Fields) && matches(d.place, key)) { continue; }
        if !d.physical() || matches!(edges, Edges::Address) && !matches!(d.kind, 1 | 2) { continue; }
        if matches!(edges, Edges::Pointer) && d.kind > 2 { continue; }
        if matches!(edges, Edges::Pointee) && !d.address { continue; }
        if matches!(edges, Edges::Backing) && d.kind != 1 { continue; }
        // Stale payloads can select fields of the same owner but no new external slot.
        if matches!(edges, Edges::Pointer) && d.kind == 0 && d.generation != 0 && !d.address
            && root_only(d.target) != root_only(key) { continue; }
        let target = d.target;
        if !keys.contains(&target) { keys.push(target); }
    }
}

// A direct array address can overwrite descriptors but cannot write through their strings.
pub(super) fn string_array(c: &Checked, key: u64, expr: ExprId) -> bool {
    if root_kind(key) != SC_ROOT_LOCAL || root_only(key) != key { return false; }
    let Expr::AddrOf(inner) = *c.program.arena.get_expr(expr).0 else { return false };
    matches!(c.program.arena.get_expr(inner).0, Expr::Ident(_))
        && matches!(c.types.get(c.ty_of(inner)), Ty::Array { inner, .. } if *inner == c.types.str_)
}

// The queue doubles as the visited set. A cycle can enqueue each place only once.
pub(super) fn extend(deps: &[Dep], keys: &mut Vec<u64>, mut head: usize, edges: Edges) {
    while head < keys.len() {
        let key = keys[head];
        head += 1;
        follow(deps, keys, key, edges);
    }
}

pub(super) fn targets(deps: &[Dep], key: u64, edges: Edges) -> Vec<u64> {
    let mut keys = Vec::new();
    follow(deps, &mut keys, key, edges);
    extend(deps, &mut keys, 0, edges);
    keys
}

fn string_element(c: &Checked, elem: crate::types::TyId) -> bool {
    elem == c.types.str_ || matches!(c.types.get(elem), Ty::Struct(s) if c.types.structs[s.0 as usize].fields.iter().all(|f| f.ty == c.types.str_))
}

// For &local, earlier stores into the vector can also attach the input bytes
// to the argument temporary. Only its direct address selects the vector.
fn direct_vector(c: &Checked, cfg: &Scfg, deps: &[Dep], key: u64, expr: ExprId) -> Option<u64> {
    if root_kind(key) != SC_ROOT_TEMP || key != root_only(key) { return None; }
    let Expr::AddrOf(id) = *c.program.arena.get_expr(expr).0 else { return None };
    if !matches!(c.program.arena.get_expr(id).0, Expr::Ident(_)) { return None; }
    let ty = c.ty_of(id);
    if !matches!(c.types.get(c.ty_of(expr)), Ty::Ptr { inner, .. } if *inner == ty) { return None; }
    let Some((_, false, elem)) = c.vec_buf_elem(ty) else { return None };
    if !string_element(c, elem) { return None; }
    let local = alias::expr_key(c, cfg, id, 0);
    if root_kind(local) != SC_ROOT_LOCAL || root_only(local) != local { return None; }
    let mut found = false;
    for d in deps {
        if root_only(d.place) == local && d.place != local { return None; }
        if d.place != key || !d.physical() { continue; }
        if d.conditional || d.storage.is_some() || d.kind > 1 { return None; }
        if d.address {
            if d.kind != 1 || d.target != local { return None; }
            found = true;
        }
    }
    found.then_some(local)
}

// A pointer returned by a helper can lose its exact address. Follow its possible
// pointees for each typed dereference. A retained view past the last dereference
// keeps storage alive but does not make it a destination for the store.
pub(super) fn store_targets(c: &Checked, cfg: &Scfg, deps: &[Dep], key: u64, expr: Option<ExprId>) -> Vec<u64> {
    let mut keys = Vec::new();
    let mut ty = expr.map(|e| c.types.get(c.ty_of(e)));
    let first = if matches!(ty, Some(Ty::Ptr { .. })) { Edges::Pointer } else { Edges::Address };
    follow(deps, &mut keys, key, first);
    if keys.len() > 1 && let Some(local) = expr.and_then(|e| direct_vector(c, cfg, deps, key, e)) {
        keys.retain(|&target| target == local);
    }
    // A string retained by an earlier element store only supplies bytes.
    // Keep explicit addresses and all possible array pointers.
    if let Some(Ty::Ptr { inner, .. }) = ty
        && let Ty::Array { inner, .. } = c.types.get(*inner)
        && matches!(c.types.get(*inner), Ty::Str)
        && let Some(f) = cfg.function(c)
    {
        keys.retain(|&target| {
            if root_kind(target) != SC_ROOT_PARAM || target != root_only(target) { return true; }
            let Some(i) = (target as u32 & 0x00ff_ffff).checked_sub(1) else { return true };
            !f.params.get(i as usize).is_some_and(|p| matches!(c.types.get(p.1), Ty::Str))
                || deps.iter().any(|d| d.place == key && d.target == target && (d.address || d.kind != 0))
        });
    }
    let mut head = 0;
    while let Some(Ty::Ptr { inner, .. }) = ty {
        ty = Some(c.types.get(*inner));
        if head == keys.len() || !matches!(ty, Some(Ty::Ptr { .. })) { break; }
        let end = keys.len();
        while head < end {
            let next = keys[head];
            head += 1;
            follow(deps, &mut keys, next, Edges::Pointer);
        }
    }
    extend(deps, &mut keys, head, Edges::Pointee);
    keys
}

// A store through one dereference replaces the descriptor itself. Its previous
// target cannot make a local pointer slot part of the caller's storage.
pub(super) fn external(deps: &[Dep], key: u64, root: Option<u64>, replace_slot: bool) -> bool {
    let mut keys = Vec::new();
    for d in deps {
        let selected = root.map_or_else(|| matches(d.place, key), |r| d.place == r || d.place == key);
        if selected && d.physical() && d.target != key && !keys.contains(&d.target) { keys.push(d.target); }
    }
    if !replace_slot { extend(deps, &mut keys, 0, Edges::Exact); }
    keys.into_iter().any(|k| matches!(root_kind(k), SC_ROOT_PARAM | SC_ROOT_GLOBAL))
}

// When evaluating a later operand invalidates an earlier temporary, report the
// conflicting operands. A saved loan from another statement remains a view error.
pub(super) fn operand_conflict(cfg: &Scfg, st: &State, d: Dep) -> bool {
    if root_kind(d.place) != SC_ROOT_TEMP || d.reset_op == 0 || d.reset_op >= st.current_op { return false; }
    let Some(reset) = cfg.ops.get(d.reset_op as usize - 1) else { return false };
    let Some(op) = cfg.ops.get(st.current_op as usize - 1) else { return false };
    if reset.kind != SC_CALL || reset.dst == SC_NO || reset.block != op.block { return false; }
    if op.kind == SC_COPY { return op.place == reset.dst && place_key(cfg, op.src) == d.place; }
    if op.kind != SC_CALL { return false; }
    let mut earlier = false;
    for &pid in cfg.values.iter().skip(op.aux as usize).take(op.target as usize) {
        if pid == reset.dst { return earlier; }
        earlier |= place_key(cfg, pid) == d.place;
    }
    false
}

// Stored strings supply bytes to the elements. A slice of the vector
// still reads the table through the incoming pointer.
pub(super) fn string_vector(c: &Checked, cfg: &Scfg, st: &State, recv: ExprId, key: u64) -> Option<crate::types::StructId> {
    if root_kind(key) != SC_ROOT_PARAM || key != root_only(key) || !matches!(c.program.arena.get_expr(recv).0, Expr::Ident(_)) { return None; }
    let i = (key as usize & 0x00ff_ffff).checked_sub(1)?;
    let ty = c.ty_of(recv);
    if cfg.function(c).and_then(|f| f.params.get(i)).is_none_or(|p| p.1 != ty) { return None; }
    let Some((sid, true, elem)) = c.vec_buf_elem(ty) else { return None };
    if !string_element(c, elem) { return None; }
    let mut found = false;
    for &d in st.source_deps(key).filter(|d| d.physical()) {
        if d.place != key || d.generation != 0 || !input_string(c, cfg, d) { return None; }
        found = true;
    }
    found.then_some(sid)
}

// Mutating a vector through its address leaves the bytes of retained strings read-only.
pub(super) fn string_address(c: &Checked, cfg: &Scfg, st: &State, expr: ExprId, d: Dep) -> bool {
    d.address && d.kind == 1 && d.generation == 0 && string_vector(c, cfg, st, expr, d.target).is_some()
        && copy::incoming_parameter(c, cfg, st, expr, d.target)
}

pub(super) fn retained_table(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp, recv: ExprId, key: u64, push: bool) -> bool {
    let Some(sid) = string_vector(c, cfg, st, recv, key) else { return false };
    let Some(fid) = super::super::summary::direct_call_id(c, op.origin_expr) else { return false };
    let f = &c.fns[fid as usize];
    if f.recv != Some(sid) || f.module != c.types.structs[sid.0 as usize].module { return false; }
    !push || f.name.split('$').next() == Some("push") && alias::expr_key(c, cfg, recv, 0) == key
        && copy::incoming_parameter(c, cfg, st, recv, key)
}
