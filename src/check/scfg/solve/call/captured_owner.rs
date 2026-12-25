//! A move closure's generated receiver stores its captures as fields.
use super::*;
use super::super::super::summary::FnSummary;

// A write through a captured pointer affects the pointed-to owner at invocation.
// Only visit fields selected by the generated method's receiver masks.
pub(super) fn apply(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp, fid: u32, cs: FnSummary) {
    let Some(sid) = c.fns[fid as usize].recv else { return };
    if !c.types.owned_invoke(sid).is_some_and(|f| f.0 == fid) { return; }
    let root = place_key(cfg, op.place);
    for (i, f) in c.types.structs[sid.0 as usize].fields.iter().enumerate() {
        if !matches!(c.types.get(f.ty), Ty::Ptr { .. }) { continue; }
        let mask = (1 << i.min(63)) | (1 << 63);
        let write = cs.mut_p & 1 != 0 && cs.mut_self_fmask & mask != 0;
        let scalar = cs.scalar_mut & 1 != 0 && cs.scalar_self_fmask & mask != 0;
        if !write && !scalar { continue; }
        let field = compose_field(root, i as u64);
        for j in 0..st.deps.len() {
            let d = st.deps[j];
            if d.place != field || !d.physical() { continue; }
            if write { st.inval_except(d.target, field, op.span, false); }
            else { st.inval_scalar_fields(d.target, op.span); }
        }
    }
}
