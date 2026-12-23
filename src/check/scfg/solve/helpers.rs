use super::*;

pub(super) fn root_kind(k: u64) -> u8 { ((k >> 56) & 0xff) as u8 }
pub(super) fn root_only(k: u64) -> u64 { k & 0xff00_0000_00ff_ffff }
pub(super) fn field_tag(k: u64) -> u64 { (k >> 24) & 0x0fff_ffff }
pub(super) fn overlap(a: u64, b: u64) -> bool {
    if a == u64::MAX || b == u64::MAX { return false; }
    if a == b { return true; }
    if root_only(a) != root_only(b) { return false; }
    let (fa, fb) = (field_tag(a), field_tag(b));
    fa == 0 || fb == 0 || ((a >> 52) & 1) != 0 || ((b >> 52) & 1) != 0 || fa == fb
}
pub(super) fn place_key(cfg: &Scfg, pid: u32) -> u64 {
    let Some(p) = cfg.places.get(pid as usize) else { return u64::MAX };
    let base = ((p.root_kind as u64) << 56) | (p.root as u64 & 0x00ff_ffff);
    if p.projection_len == 0 { return base; }
    let start = p.projection_start as usize;
    let end = start.saturating_add(p.projection_len as usize).min(cfg.projections.len());
    let mut tag = 0u64;
    let mut deref = false;
    for pr in &cfg.projections[start..end] {
        match pr.kind {
            SC_PROJ_FIELD => tag = tag.wrapping_mul(31).wrapping_add(pr.value as u64 + 1) & 0x0fff_ffff,
            SC_PROJ_INDEX => break,
            SC_PROJ_DEREF => deref = true,
            _ => {}
        }
    }
    base | (tag << 24) | if deref { 1 << 52 } else { 0 }
}
pub(super) fn root_key(cfg: &Scfg, pid: u32) -> u64 {
    cfg.places.get(pid as usize).map_or(u64::MAX, |p| ((p.root_kind as u64) << 56) | (p.root as u64 & 0x00ff_ffff))
}
pub(super) fn local_temp(k: u64) -> bool { matches!(root_kind(k), SC_ROOT_LOCAL | SC_ROOT_TEMP) }
pub(super) fn copy_dep_place(place: u64, dst: u64, src: u64) -> Option<u64> {
    if place == src { return Some(dst); }
    (src == root_only(src) && dst == root_only(dst) && root_only(place) == src)
        .then_some((place & !0xff00_0000_00ff_ffff) | dst)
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
    matches!(c.expr_res.get(&eid), Some(ExprRes::Fn(..) | ExprRes::FnVal(..) | ExprRes::MethodCall { .. } | ExprRes::Builtin(..) | ExprRes::ExternFn(..) | ExprRes::EnumVal(..) | ExprRes::Const(..) | ExprRes::ConstStr(..) | ExprRes::ConstArray(..)))
}
pub(super) fn call_returns_view(c: &Checked, op: ScfgOp) -> bool { is_view_expr(c, op.origin_expr) }
pub(super) fn call_is_arena_reset(c: &Checked, op: ScfgOp) -> bool {
    if op.origin_expr == SC_NO { return false; }
    let Expr::Call { callee, .. } = c.program.arena.get_expr(ExprId(op.origin_expr)).0 else { return false };
    let Expr::Field { name, .. } = c.program.arena.get_expr(*callee).0 else { return false };
    matches!(name.as_str(), "reset" | "rewind" | "close")
}
pub(super) fn arena_ty(c: &Checked, ty: crate::types::TyId) -> bool {
    let ty = match c.types.get(ty) { Ty::Ptr { inner, .. } => *inner, _ => ty };
    let Ty::Struct(sid) = c.types.get(ty) else { return false };
    let Some(s) = c.types.structs.get(sid.0 as usize) else { return false };
    c.program.modules.get(s.module).is_some_and(|m| (s.name == "Pool" && m.name == "pool") || (s.name == "Arena" && m.is_std && m.name == "mem"))
}
pub(super) fn byte_buffer_method(c: &Checked, recv: ExprId) -> bool {
    let ty = c.ty_of(recv);
    matches!(c.types.get(ty), Ty::Struct(s) if c.types.structs.get(s.0 as usize).is_some_and(|s| matches!(s.name.as_str(), "Buf" | "Builder")))
        || c.vec_buf_elem(ty).is_some_and(|(_, _, elem)| elem == c.types.u8_)
}

pub(super) fn single_deref(cfg: &Scfg, pid: u32) -> bool {
    cfg.places.get(pid as usize).is_some_and(|p| p.projection_len == 1 && cfg.projections.get(p.projection_start as usize).is_some_and(|q| q.kind == SC_PROJ_DEREF))
}
