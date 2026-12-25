//! Install result loans after the getter's own global writes.
use super::*;
use super::super::summary::direct_call_id;
use crate::types::TyId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::check::scfg) struct ReturnGlobal { target: u64, ty: TyId }

impl ReturnGlobal {
    pub(in crate::check::scfg) fn new(global: u32, ty: TyId) -> Self {
        Self { target: (SC_ROOT_GLOBAL as u64) << 56 | global as u64, ty }
    }

    // A local record may carry the address without being the addressed record.
    pub(in crate::check::scfg) fn field(self, c: &Checked, base: TyId, field: usize, ty: TyId) -> Self {
        let pointee = |t| match *c.types.get(t) { Ty::Ptr { inner, .. } => inner, _ => t };
        // An imprecise path already overlaps all fields. Extending it again can prevent convergence.
        if self.target & (1 << 52) != 0 || pointee(self.ty) != pointee(base) { return self; }
        Self { target: compose_field(self.target, field as u64), ty }
    }
}

pub(super) fn install(c: &Checked, cfg: &Scfg, st: &mut State, sum: &Summary, op: ScfgOp) {
    if op.dst == SC_NO || op.subkind >= 3 { return; }
    let Some(fid) = direct_call_id(c, op.origin_expr) else { return };
    let Some(row) = sum.return_globals.get(fid as usize) else { return };
    if row.is_empty() || !call_returns_view(c, op) { return; }
    let place = place_key(cfg, op.dst);
    for &ReturnGlobal { target, ty } in row {
        if target == root_only(target) && is_scalar_ty(c, ty) { st.mark_addressed(target); }
        let _ = add_dep(st, Dep { place, target, origin: op.span, ..Dep::default() });
    }
}
