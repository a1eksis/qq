//! Loans live during argument evaluation and across loop back edges.
use super::*;

// A sibling can mutate a hidden closure argument or a global borrowed earlier in the call.
// The invalidating operation must follow this argument's evaluation in this call.
fn sibling(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp, pid: u32, row: &Diag) -> bool {
    let key = place_key(cfg, pid);
    if root_kind(key) != SC_ROOT_TEMP || st.current_op == 0 { return false; }
    let end = st.current_op as usize - 1;
    let Some(ops) = cfg.ops.get(..end) else { return false };
    let Some(d) = st.deps.iter().find(|d| d.place == key && d.generation != 0 && d.origin == row.origin) else { return false };
    if !d.lifetime() || d.reset_op == 0 { return false; }
    let index = d.reset_op as usize - 1;
    let Some(step) = ops.get(index) else { return false };
    if step.kind != SC_CALL || step.span != row.invalidation { return false; }
    let Some((Expr::Call { callee, .. }, _)) = c.program.arena.exprs.get(step.origin_expr as usize) else { return false };
    if root_kind(d.target) != SC_ROOT_GLOBAL && !matches!(c.types.get(c.ty_of(*callee)), Ty::Closure { .. }) { return false; }
    ops.iter().rposition(|o| o.dst == op.src || o.dst == pid)
        .is_some_and(|i| i < index && ops[i].dst == pid)
}

pub(super) fn arguments(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp, out: &mut Vec<Diag>) {
    if st.trust != 0 || op.target == 0 { return; }
    let mut rows = Vec::new();
    for i in 0..op.target {
        let Some(&pid) = cfg.values.get(op.aux as usize + i as usize) else { break };
        if i + 1 == op.target {
            check_read(cfg, st, pid, op.span, true, out);
            break;
        }
        check_read(cfg, st, pid, op.span, true, &mut rows);
        for mut row in rows.drain(..) {
            if row.kind == DIAG_VIEW_MUT && sibling(c, cfg, st, op, pid, &row) {
                row.kind = DIAG_ALIAS_MUT;
            }
            emit(out, row);
        }
    }
}

pub(super) fn iterator(c: &Checked, cfg: &Scfg, st: &mut State, facts: &Facts, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    let dk = place_key(cfg, op.dst);
    let vb = expr_ty(c, op.origin_expr).and_then(|ty| c.vec_buf_elem(ty));
    let view = vb.is_some_and(|(_, _, elem)| is_view_ty(c, elem) && !facts.owns(elem));
    // The cursor borrows the container. Only the element's own backing is copied out.
    if op.subkind == 3 {
        if emit_it && op.flags & 1 != 0 {
            emit(out, diag(DIAG_ITER_MOVE, cfg, dk, op.span, op.span, op.span));
        }
        if dk == u64::MAX { return; }
        st.clear_deps(dk);
        if vb.is_some() {
            // Skip the evaluated temporary. A known local pointer can be rebound once
            // the loop has saved the base and length of the original allocation.
            let id = ExprId(op.origin_expr);
            let keys = slot_keys(c, cfg, st, op.src, Some(id));
            let indirect = keys.len() > 2 && assign::local_address(&st.deps, root_only(keys[1])).is_some()
                && keys[1] == expr_key(c, cfg, id, 0);
            for target in keys.into_iter().skip(if indirect { 2 } else { 1 }) {
                let _ = add_dep(st, Dep { place: dk, target, origin: op.span, ..Dep::default() });
            }
        }
        if view { copy_backing(cfg, st, compose_field(dk, 0), op.src, 0); }
        else { prop_slot(cfg, st, dk, op.src, op.span, 0, false, false); }
        return;
    }
    check_read(cfg, st, op.src, op.span, emit_it, out);
    let src = place_key(cfg, op.src);
    let item = if vb.is_some() { compose_field(src, 0) } else { src };
    if view && emit_it && st.trust == 0 { check_loans(cfg, st, item, op.span, out); }
    if dk != u64::MAX { st.copy_deps(dk, item); }
}

// The callback takes this record by value. A view carried in it can still escape.
pub(super) fn consumed(c: &Checked, facts: &Facts, st: &State, eid: u32, arg: super::super::super::args::ActualArg, key: u64) -> bool {
    let ty = c.ty_of(arg.expr);
    if !facts.moves(ty) || !matches!(c.types.get(ty), Ty::Struct(_)) { return false; }
    let Some((Expr::Call { callee, .. }, _)) = c.program.arena.exprs.get(eid as usize) else { return false };
    matches!(c.types.get(c.ty_of(*callee)), Ty::Closure { .. })
        && super::super::super::args::parameter_ty(c, eid, arg.param) == Some(ty)
        && !st.source_deps(key).any(|d| d.lifetime() && local_temp(d.target))
}
