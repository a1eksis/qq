//! Track the value held by a directly selected `mem.Uninit` slot.
use super::*;

fn payload(c: &Checked, cfg: &Scfg, pid: u32) -> Option<u64> {
    let p = cfg.places.get(pid as usize)?;
    if p.root_kind != SC_ROOT_LOCAL { return None; }
    let start = p.projection_start as usize;
    let path = cfg.projections.get(start..start + p.projection_len as usize)?;
    if !path.iter().all(|pr| matches!(c.program.arena.exprs.get(pr.origin_expr as usize),
        Some((Expr::Field { base, .. }, _)) if matches!(c.types.get(c.ty_of(*base)), Ty::Struct(_)))) { return None; }
    // `Uninit<T>` has one field holding `T`.
    let value = compose_field(place_key(cfg, pid), 0);
    (value & (1 << 52) == 0).then_some(value)
}

pub(super) fn transfer(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    let raw = place_key(cfg, op.place);
    if raw == u64::MAX { return; }
    if op.subkind == 0 {
        // A new slot loses outgoing loans. Aliases still refer to its prior value.
        if op.flags != 0 {
            if op.dst != SC_NO { st.clear_moved_closed(raw); st.vacate(raw); }
            st.clear_deps(raw);
        } else if !has(&st.uninit_tracked, raw) { st.uninit_tracked.push(raw); }
        return;
    }
    let key = raw;
    let value = payload(c, cfg, op.place);
    if op.subkind == SC_UNINIT_WRITE {
        if op.target > 0 && let Some(&arg) = cfg.values.get(op.aux as usize) {
            check_read(cfg, st, arg, op.span, emit_it, out);
            if let Some(value) = value {
                let incoming = st.copied_deps(value, place_key(cfg, arg), false);
                st.clear_deps(key);
                for d in incoming { let _ = add_dep(st, d); }
            }
        }
        if !has(&st.uninit_tracked, key) { st.uninit_tracked.push(key); }
        if !has(&st.uninit_init, key) { st.uninit_init.push(key); }
    } else if op.subkind == SC_UNINIT_TAKE {
        if emit_it && st.trust == 0 && has(&st.uninit_tracked, key) && !has(&st.uninit_init, key) {
            emit(out, diag(DIAG_UNINIT_TAKE, cfg, key, op.span, ScfgSpan::default(), op.span));
        }
        swap_retain(&mut st.uninit_init, |k| *k != key);
        if let Some(value) = value {
            let dst = place_key(cfg, op.dst);
            if dst != u64::MAX && expr_ty(c, op.origin_expr).is_some_and(|t| t != c.types.void) {
                st.copy_deps(dst, value);
            }
            st.clear_deps(value);
        }
        st.inval(key, op.span, false);
    }
}
