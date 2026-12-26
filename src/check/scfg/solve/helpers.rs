use super::*;

pub(super) fn root_kind(k: u64) -> u8 { ((k >> 56) & 0xff) as u8 }
pub(super) fn root_only(k: u64) -> u64 { k & 0xff00_0000_00ff_ffff }
pub(super) fn field_tag(k: u64) -> u64 { (k >> 24) & 0x0fff_ffff }
pub(super) fn invalidated(dep: Dep, target: u64) -> bool {
    if !overlap(dep.target, target) { return false; }
    // An address remains valid when a strictly nested field changes.
    !(dep.address && (dep.target | target) & (1 << 52) == 0
        && field_tag(target) > field_tag(dep.target))
}
pub(super) fn overlap(a: u64, b: u64) -> bool {
    if a == u64::MAX || b == u64::MAX { return false; }
    if a == b { return true; }
    if root_only(a) != root_only(b) { return false; }
    let (fa, fb) = (field_tag(a), field_tag(b));
    // Field digits are 1..31. Wider digits and saturated paths carry bit 52.
    let prefix = |parent, mut child| {
        while child > parent { child = (child - 1) / 31; }
        child == parent
    };
    fa == 0 || fb == 0 || ((a >> 52) & 1) != 0 || ((b >> 52) & 1) != 0
        || prefix(fa, fb) || prefix(fb, fa)
}
pub(in crate::check::scfg) fn place_key(cfg: &Scfg, pid: u32) -> u64 {
    let Some(p) = cfg.places.get(pid as usize) else { return u64::MAX };
    let base = ((p.root_kind as u64) << 56) | (p.root as u64 & 0x00ff_ffff);
    if p.projection_len == 0 { return base; }
    let start = p.projection_start as usize;
    let end = start.saturating_add(p.projection_len as usize).min(cfg.projections.len());
    let mut key = base;
    for pr in &cfg.projections[start..end] {
        match pr.kind {
            SC_PROJ_FIELD => key = compose_field(key, u64::from(pr.value)),
            SC_PROJ_INDEX => break,
            SC_PROJ_DEREF => key |= 1 << 52,
            _ => {}
        }
    }
    key
}
pub(super) fn root_key(cfg: &Scfg, pid: u32) -> u64 {
    cfg.places.get(pid as usize).map_or(u64::MAX, |p| ((p.root_kind as u64) << 56) | (p.root as u64 & 0x00ff_ffff))
}
pub(super) fn local_temp(k: u64) -> bool { matches!(root_kind(k), SC_ROOT_LOCAL | SC_ROOT_TEMP) }
const SATURATED_PATH: u64 = 0x1fff_ffff << 24;
pub(super) fn compose_field(base: u64, field: u64) -> u64 {
    if base == u64::MAX { return base; }
    let next = field_tag(base).saturating_mul(31).saturating_add(field).saturating_add(1);
    // Further projections of an overflowed path must reach the same fixed point.
    if next > 0x0fff_ffff { return root_only(base) | SATURATED_PATH; }
    root_only(base) | (next << 24) | (base & (1 << 52)) | (u64::from(field >= 31) << 52)
}
pub(super) fn copy_dep_place(place: u64, dst: u64, src: u64) -> Option<u64> {
    if place == src {
        // Saturated paths may stand for different suffixes, even when their keys agree.
        return Some(if place != u64::MAX && place & SATURATED_PATH == SATURATED_PATH { dst | (1 << 52) } else { dst });
    }
    if root_only(place) != root_only(src) { return None; }
    let (source, target, projected) = (field_tag(src), field_tag(dst), field_tag(place));
    if source == 0 && target == 0 {
        return Some((place & !0xff00_0000_00ff_ffff) | root_only(dst) | (dst & (1 << 52)));
    }
    // Recover every representable suffix. Uncertain paths retain a root dependency.
    if (place | src) & (1 << 52) != 0 { return Some(dst | (1 << 52)); }
    let (mut tag, mut len) = (projected, 0);
    let mut suffix = [0; 6];
    while tag > source {
        if len == suffix.len() { return Some(dst | (1 << 52)); }
        suffix[len] = (tag - 1) % 31;
        tag = (tag - 1) / 31;
        len += 1;
    }
    if tag != source { return None; }
    Some(suffix[..len].iter().rev().fold(dst, |key, &field| compose_field(key, field)))
}
pub(super) fn unpack_ty(c: &Checked, op: ScfgOp) -> Option<crate::types::TyId> {
    let Ty::Struct(s) = c.types.get(c.ty_of(ExprId(op.origin_expr))) else { return None };
    c.types.structs[s.0 as usize].fields.get(op.aux as usize).map(|f| f.ty)
}
pub(super) fn is_scalar_ty(c: &Checked, ty: crate::types::TyId) -> bool {
    matches!(c.types.get(ty), Ty::Bool | Ty::Int { .. } | Ty::Float { .. })
}
pub(super) fn is_view_ty(c: &Checked, ty: crate::types::TyId) -> bool {
    super::super::super::safety_util::is_escape_ty(&c.types, ty, &mut Vec::new())
}
pub(super) fn expr_ty(c: &Checked, eid: u32) -> Option<crate::types::TyId> {
    let id = ExprId(eid);
    let ty = c.expr_ty.get(&id).copied();
    if ty.is_some_and(|ty| ty != c.types.error) { return ty; }
    match c.expr_res.get(&id) {
        Some(ExprRes::Fn(fid) | ExprRes::MethodCall { func: fid, .. }) => c.fns.get(fid.0 as usize).map(|f| f.ret),
        Some(ExprRes::ExternFn(fid)) => c.externs.get(fid.0 as usize).map(|f| f.ret),
        Some(ExprRes::IfaceCall { iface, method, .. }) => c.types.ifaces.get(iface.0 as usize).and_then(|i| i.methods.get(*method)).map(|m| m.ret),
        _ => ty,
    }
}
pub(super) fn is_view_expr(c: &Checked, eid: u32) -> bool {
    expr_ty(c, eid).is_some_and(|t| is_view_ty(c, t))
}
pub(super) fn is_slice_or_str_expr(c: &Checked, eid: u32) -> bool {
    c.expr_ty.get(&ExprId(eid)).is_some_and(|t| matches!(c.types.get(*t), Ty::Str | Ty::Bytes | Ty::Slice { .. }))
}
pub(super) fn namespace_expr(c: &Checked, eid: ExprId) -> bool {
    // A resolved call produces a value even when its expression carries a function id.
    if matches!(c.program.arena.get_expr(eid).0, Expr::Call { .. }) { return false; }
    matches!(c.expr_res.get(&eid), Some(ExprRes::Fn(..) | ExprRes::FnVal(..) | ExprRes::MethodCall { .. } | ExprRes::Builtin(..) | ExprRes::ExternFn(..) | ExprRes::EnumVal(..) | ExprRes::Const(..) | ExprRes::ConstStr(..) | ExprRes::ConstArray(..)))
}
pub(super) fn call_returns_view(c: &Checked, op: ScfgOp) -> bool { is_view_expr(c, op.origin_expr) }
pub(super) fn arena_ty(c: &Checked, ty: crate::types::TyId) -> bool {
    let ty = match c.types.get(ty) { Ty::Ptr { inner, .. } => *inner, _ => ty };
    let Ty::Struct(sid) = c.types.get(ty) else { return false };
    let Some(s) = c.types.structs.get(sid.0 as usize) else { return false };
    c.program.modules.get(s.module).is_some_and(|m| (s.name == "Pool" && m.name == "pool") || (s.name == "Arena" && m.is_std && m.name == "mem"))
}
pub(super) fn byte_buffer_method(c: &Checked, recv: ExprId) -> bool {
    c.vec_buf_elem(c.ty_of(recv)).is_some_and(|(_, _, elem)| elem == c.types.u8_)
}

pub(super) fn single_deref(cfg: &Scfg, pid: u32) -> bool {
    cfg.places.get(pid as usize).is_some_and(|p| p.projection_len == 1 && cfg.projections.get(p.projection_start as usize).is_some_and(|q| q.kind == SC_PROJ_DEREF))
}

// The previous copy in this block already checked this exact place, including a projected field.
pub(super) fn adjacent_anchor(cfg: &Scfg, st: &State, key: u64, d: Dep) -> bool {
    if root_kind(key) != SC_ROOT_TEMP || root_kind(d.target) == SC_ROOT_TEMP
        || d != (Dep { place: key, target: d.target, origin: d.origin, ..Dep::default() }) {
        return false;
    }
    let end = st.current_op as usize;
    let Some([copy, user]) = cfg.ops.get(end.saturating_sub(2)..end) else { return false };
    copy.block == user.block && copy.dst == user.src && copy.kind == SC_COPY && copy.subkind == 0
        && copy.place != SC_NO && copy.span == d.origin && place_key(cfg, copy.dst) == key && place_key(cfg, copy.place) == d.target
}

// A string retained in a record or vector borrows the input bytes. Its
// descriptor is not an address through which that input can be replaced.
pub(super) fn input_string(c: &Checked, cfg: &Scfg, d: Dep) -> bool {
    if d.address || d.storage.is_some() || d.kind > 1 || root_kind(d.target) != SC_ROOT_PARAM
        || d.target != root_only(d.target) { return false; }
    let Some(i) = (d.target as usize & 0x00ff_ffff).checked_sub(1) else { return false };
    cfg.function(c).and_then(|f| f.params.get(i)).is_some_and(|p| matches!(c.types.get(p.1), Ty::Str))
}

// Argument copies keep the field selector but use a temporary as their root.
// Only a direct record parameter supplies the field type for both places.
pub(super) fn retained_param(c: &Checked, cfg: &Scfg, slot: u64, key: u64, eid: u32, mut d: Dep) -> bool {
    if root_kind(key) != SC_ROOT_PARAM || root_only(key) != key || field_tag(d.place) == 0
        || !matches!(c.expr_res.get(&ExprId(eid)), Some(ExprRes::Local(_))) { return false; }
    if root_only(d.place) != key {
        if root_kind(slot) != SC_ROOT_TEMP || slot != root_only(slot) || root_only(d.place) != slot { return false; }
        d.place = key | (d.place ^ slot);
    }
    string_field(c, cfg, d)
}

pub(super) fn string_field(c: &Checked, cfg: &Scfg, d: Dep) -> bool {
    let field = field_tag(d.place);
    if !(1..=31).contains(&field) || d.place & (1 << 52) != 0 || root_kind(d.place) != SC_ROOT_PARAM
        || !input_string(c, cfg, d) { return false; }
    let Some(i) = (d.place as usize & 0x00ff_ffff).checked_sub(1) else { return false };
    let Some(p) = cfg.function(c).and_then(|f| f.params.get(i)) else { return false };
    let Some((sid, true)) = c.types.struct_id_of(p.1) else { return false };
    let Some(f) = c.types.structs[sid.0 as usize].fields.get(field as usize - 1) else { return false };
    matches!(c.types.get(f.ty), Ty::Str)
        || c.vec_buf_elem(f.ty).is_some_and(|(_, ptr, elem)| !ptr && matches!(c.types.get(elem), Ty::Str))
}

// A by-value Vec or Buf parameter owns its allocation until it is moved or dropped.
pub(super) fn parameter_backing(c: &Checked, cfg: &Scfg, d: Dep) -> bool {
    if d.generation != 0 || !d.physical() || root_kind(d.target) != SC_ROOT_PARAM || d.target != root_only(d.target) { return false; }
    let Some(pi) = (d.target as u32 & 0x00ff_ffff).checked_sub(1) else { return false };
    cfg.function(c).and_then(|f| f.params.get(pi as usize))
        .is_some_and(|p| c.vec_buf_elem(p.1).is_some_and(|(_, ptr, _)| !ptr))
}

pub(super) fn copied_dep(mut d: Dep, place: u64, dst: u64, src: u64) -> Dep {
    if d.carried {
        // Moving the whole record relocates both fields. Extracting only the view
        // keeps its dependency on the original owner.
        if let Some(target) = copy_dep_place(d.target, dst, src).filter(|k| k & (1 << 52) == 0) {
            d.target = target;
        } else { d.carried = false; }
    }
    if place & (1 << 52) != 0 {
        d.place = root_only(place);
        if d.kind == 0 && !d.epoch { d.kind = 1; }
    } else { d.place = place; }
    d
}

// A local ending at the return itself is reported as E122 by the escape check.
// An earlier close or a managed cleanup is a distinct event.
pub(super) fn return_drop(cfg: &Scfg, st: &State, d: Dep) -> bool {
    if d.reset_op == 0 || st.current_op == 0 || root_kind(d.target) != SC_ROOT_LOCAL { return false; }
    let Some(drop) = cfg.ops.get(d.reset_op as usize - 1) else { return false };
    let Some(exit) = cfg.ops.get(st.current_op as usize - 1) else { return false };
    drop.kind == SC_DROP && drop.subkind == 0 && drop.flags == 0 && drop.block == exit.block
        && exit.kind == SC_EXIT && exit.subkind == SC_RETURN && exit.span == drop.span
}

pub(super) fn invalidation_span(cfg: &Scfg, st: &State, dep: Dep, fallback: ScfgSpan) -> ScfgSpan {
    // Zero retains root-event diagnostics for dependencies without a recorded reset.
    dep.reset_op.checked_sub(1).and_then(|i| cfg.ops.get(i as usize)).map_or_else(
        || event(&st.inval, root_only(dep.target)).map_or(fallback, |i| st.inval[i].span), |op| op.span)
}

pub(super) fn check_descendant_read(cfg: &Scfg, st: &State, key: u64, span: ScfgSpan, emit_it: bool, out: &mut Vec<Diag>) {
    if !emit_it || st.trust != 0 { return; }
    // check_read already classified the value itself, including any owner close.
    if let Some(d) = st.source_deps(key).find(|d| d.generation != 0 && d.place != key && root_only(d.place) == key && !return_drop(cfg, st, **d)) {
        let invalidation = invalidation_span(cfg, st, *d, span);
        emit(out, drop_mut::view(cfg, *d, span, invalidation));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projected_paths_keep_ancestors_and_conservative_overflow() {
        let root = (SC_ROOT_LOCAL as u64) << 56;
        let a = compose_field(root, 0);
        let b = compose_field(root, 1);
        let deep = compose_field(compose_field(a, 3), 5);
        assert!(overlap(a, deep) && overlap(deep, a));
        assert!(!overlap(b, deep));
        assert!(overlap(a, compose_field(root, 31)));
        let mut wrapped = root;
        for _ in 0..7 { wrapped = compose_field(wrapped, 30); }
        assert_ne!(wrapped & (1 << 52), 0);
        assert!(overlap(wrapped, b));
        assert_eq!(compose_field(wrapped, 0), wrapped);
        assert_eq!(compose_field(wrapped, 31), wrapped);
        let dst = root + 1;
        assert_eq!(copy_dep_place(deep, dst, a), Some(compose_field(compose_field(dst, 3), 5)));
        assert_eq!(copy_dep_place(deep, dst | (1 << 52), root), Some((deep & !0xff00_0000_00ff_ffff) | dst | (1 << 52)));
        assert_eq!(copy_dep_place(compose_field(wrapped, 0), dst, wrapped), Some(dst | (1 << 52)));
        assert!(copy_dep_place(deep, dst, b).is_none());
        let mut st = State::default();
        let _ = add_dep(&mut st, Dep { place: compose_field(wrapped, 0), target: root + 2, ..Dep::default() });
        st.copy_deps(dst, wrapped);
        assert!(st.deps.iter().any(|d| d.place == dst && d.target == root + 2 && d.kind == 1));
    }

    #[test]
    fn mixed_address_and_content_paths_keep_invalidation() {
        let root = (SC_ROOT_LOCAL as u64) << 56;
        let dep = Dep { place: root + 1, target: root, address: true, ..Dep::default() };
        let field = compose_field(root, 0);
        assert!(!invalidated(dep, field));
        assert!(invalidated(dep, root));
        assert!(invalidated(dep, compose_field(root, 31)));
        let mut st = State::default();
        let _ = add_dep(&mut st, dep);
        let _ = add_dep(&mut st, Dep { address: false, ..dep });
        assert!(invalidated(st.deps[0], field));
    }
}
