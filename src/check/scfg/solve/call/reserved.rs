//! An owned callback borrows its receiver address until all actuals have been evaluated.
use super::*;

// A dereference or index can lower to a temporary. Follow the typed projections
// of the original receiver, stopping before any pointers inside the selected owner.
fn owners(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp) -> Vec<u64> {
    let Some(mut id) = receiver(c, op) else { return Vec::new() };
    let mut steps = Vec::new();
    loop {
        let base = match *c.program.arena.get_expr(id).0 {
            Expr::Field { base, .. } => {
                let Some(ExprRes::FieldAccess(_, i)) = c.expr_res.get(&id) else { break };
                steps.push(Some(*i));
                base
            }
            Expr::Deref(base) | Expr::Index { base, .. } => base,
            _ => break,
        };
        if matches!(c.types.get(c.ty_of(base)), Ty::Ptr { .. } | Ty::Slice { .. }) { steps.push(None); }
        id = base;
    }
    let mut key = expr_key(c, cfg, id, 0);
    if key == u64::MAX {
        // A returned pointer or a branch has no named root. Its result
        // temporary holds the aliases chosen before argument evaluation.
        let result = cfg.ops[..st.current_op as usize - 1].iter().rev()
            .find(|step| step.origin_expr == id.0 && step.dst != SC_NO);
        let Some(result) = result else { return Vec::new() };
        key = place_key(cfg, result.dst);
    }
    let mut keys = vec![key];
    let mut first = 0;
    for step in steps.into_iter().rev() {
        if let Some(field) = step {
            for key in &mut keys[first..] { *key = compose_field(*key, field as u64); }
        } else {
            let end = keys.len();
            for d in &st.deps {
                if d.physical() && keys[first..end].contains(&d.place) && !keys[end..].contains(&d.target) {
                    keys.push(d.target);
                }
            }
            first = end;
        }
    }
    keys
}

pub(super) fn conflict(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp, callee: Option<u32>) -> Option<Event> {
    if op.target == 0 || st.moved.is_empty() || op.place == SC_NO { return None; }
    let fid = callee?;
    let sid = c.fns.get(fid as usize)?.recv?;
    if c.types.owned_invoke(sid)?.0 != fid { return None; }

    let keys = owners(c, cfg, st, op);
    // The synthetic method load defines op.src immediately before evaluating arguments.
    // Match only moves that reach this call, including moves from a conditional arm.
    let end = st.current_op.checked_sub(1)? as usize;
    for step in cfg.ops[..end].iter().rev().take_while(|step| step.dst != op.src) {
        if step.kind != SC_MOVE { continue; }
        let moved = place_key(cfg, step.src);
        let Some(i) = event(&st.moved, moved) else { continue };
        if st.moved[i].span != step.span { continue; }
        if keys.iter().any(|&k| moved == k || moved == root_only(k)) {
            return Some(st.moved[i]);
        }
    }
    None
}
