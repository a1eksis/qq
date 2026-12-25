//! Project helper closes onto caller-owned storage, then check affected cleanup reads.
use super::*;
use super::super::super::{summary::{ClosePath, is_close}, summary_ast::store::decode_path};
use crate::ast::Stmt;
use crate::types::{FnId, TyId};

pub(in crate::check::scfg::solve) const DIAG_CONDITIONAL_CLOSE: u8 = 43;
pub(in crate::check::scfg::solve) const DIAG_CLEANUP_MUT: u8 = 44;

// A callback passed as a value can have a single definition even when it
// was never the callee of a direct invocation in this function.
fn local_callback(c: &Checked, cfg: &Scfg, cb: ExprId) -> Option<FnId> {
    let key = expr_key(c, cfg, cb, 0);
    if root_kind(key) != SC_ROOT_LOCAL || key != root_only(key) { return None; }
    let mut value = None;
    for op in &cfg.ops {
        if matches!(op.kind, SC_BORROW | SC_SWAP) && (root_key(cfg, op.place) == key || root_key(cfg, op.src) == key) { return None; }
        if root_key(cfg, op.dst) != key { continue; }
        if value.is_some() || !matches!(op.kind, SC_ASSIGN | SC_COPY) { return None; }
        let ExprRes::FnVal(fid) = c.expr_res.get(&ExprId(op.origin_expr))? else { return None };
        value = Some(*fid);
    }
    value
}

fn selected(c: &Checked, cfg: &Scfg, sum: &Summary, op: ScfgOp, edge: ClosePath) -> bool {
    if edge.callback == 0 { return true; }
    let Some(cb) = slot(c, cfg, op, edge.callback).1 else { return true };
    let fid = match c.expr_res.get(&cb) {
        Some(ExprRes::FnVal(fid) | ExprRes::Fn(fid)) => Some(*fid),
        _ => match c.types.get(c.ty_of(cb)) {
            Ty::FnPtr { params, .. } => c.known_fn(cb, params.len()).or_else(|| local_callback(c, cfg, cb)),
            _ => None,
        }
    };
    fid.is_none_or(|fid| sum.slot_facts(sum.fns[fid.0 as usize], edge.arg as usize).close_p)
}

fn targets(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp, edge: ClosePath) -> Vec<u64> {
    let mut targets = Vec::new();
    let Some((fields, len)) = decode_path(edge.path) else { return targets };
    let (pid, expr) = slot(c, cfg, op, edge.slot);
    let Some(expr) = expr else { return targets };
    let key = place_key(cfg, pid);
    let named = expr_key(c, cfg, expr, 0);
    let mut roots = vec![key, named];
    if matches!(c.types.get(c.ty_of(expr)), Ty::Ptr { .. }) {
        for d in &st.deps {
            if (d.place == key || d.place == named) && d.address && d.closes_target() && !roots.contains(&d.target) {
                roots.push(d.target);
            }
        }
    }
    for root in roots {
        if root == u64::MAX { continue; }
        let field = fields[..len].iter().fold(root, |k, &i| compose_field(k, i as u64));
        let mut resolved = false;
        for d in &st.deps {
            if d.place != field || !d.closes_target() || d.storage.is_some() || !matches!(d.kind, 1 | 2) { continue; }
            resolved = true;
            if !targets.contains(&d.target) { targets.push(d.target); }
        }
        if !resolved && root_kind(field) != SC_ROOT_TEMP && !targets.contains(&field) { targets.push(field); }
    }
    targets
}

pub(super) fn apply(c: &Checked, cfg: &Scfg, st: &mut State, sum: &Summary, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    let Some(fid) = direct_call_id(c, op.origin_expr) else { return };
    let Some(edges) = sum.close_paths.get(fid as usize) else { return };
    for &edge in edges {
        if edge.path == 0 && sum.must_close(fid, edge.slot) { continue; }
        if !selected(c, cfg, sum, op, edge) { continue; }
        for key in targets(c, cfg, st, op, edge) {
            if emit_it && st.trust == 0 {
                if let Some(i) = event(&st.closed, key) {
                    if st.closed[i].span != op.span {
                        emit(out, diag(DIAG_DBL_CLOSE, cfg, key, op.span, ScfgSpan::default(), st.closed[i].span));
                    }
                } else if root_kind(key) == SC_ROOT_LOCAL && key == root_only(key) && cfg.ops.iter().any(|step|
                    step.kind == SC_DROP && step.subkind == 0 && step.flags == 0 && root_key(cfg, step.place) == key) {
                    emit(out, diag(DIAG_CONDITIONAL_CLOSE, cfg, key, op.span, ScfgSpan::default(), op.span));
                }
            }
            let _ = add_event(&mut st.closed, key, op.span);
            st.end_lifetime(key, op.span);
        }
    }
}

fn declaration(cfg: &Scfg, owner: u64) -> Option<ScfgSpan> {
    cfg.ops.iter().find(|o| matches!(o.kind, SC_COPY | SC_MOVE | SC_BORROW) && place_key(cfg, o.dst) == owner).map(|o| o.span)
}

fn name<'a>(c: &'a Checked, cfg: &Scfg, owner: u64) -> Option<&'a str> {
    let drop = cfg.ops.iter().find(|o| o.kind == SC_DROP && o.subkind == 0 && root_key(cfg, o.place) == owner)?;
    match &c.program.arena.stmts.get(drop.aux as usize)?.0 {
        Stmt::DeclVar { name, .. } | Stmt::UseBind { name, .. } => Some(name),
        Stmt::Assign { target, .. } => match c.program.arena.get_expr(*target).0 {
            Expr::Ident(name) => Some(name), _ => None,
        },
        _ => None,
    }
}

pub(in crate::check::scfg::solve) fn message(c: &Checked, cfg: &Scfg, d: &Diag) -> Option<String> {
    let owner = name(c, cfg, d.place)?;
    if d.kind == DIAG_CONDITIONAL_CLOSE { return Some(format!("helper may leave '{owner}' only conditionally closed")); }
    if d.kind == DIAG_DBL_CLOSE { return Some(format!("double-close of already-closed '{owner}'")); }
    let binding = cfg.ops.iter().find(|o| o.span == d.origin && matches!(o.kind, SC_MOVE | SC_COPY)
        && root_kind(root_key(cfg, o.dst)) == SC_ROOT_LOCAL)?;
    let guard = name(c, cfg, root_key(cfg, binding.dst))?;
    Some(format!("cleanup of '{guard}' invalidated by mutation of '{owner}'"))
}

pub(in crate::check::scfg::solve) fn cleanup(c: &Checked, cfg: &Scfg, st: &State, sum: &Summary, op: ScfgOp, out: &mut Vec<Diag>) {
    if op.subkind != 0 || op.target == 0 || op.target == SC_NO || st.closed.is_empty() { return; }
    let key = root_key(cfg, op.place);
    if root_kind(key) != SC_ROOT_LOCAL || event(&st.closed, key).is_some() || event(&st.moved, key).is_some() { return; }
    for dep in &st.deps {
        if root_only(dep.place) != key || !dep.lifetime() || dep.generation == 0 || root_kind(dep.target) != SC_ROOT_LOCAL { continue; }
        let Some(index) = event(&st.closed, root_only(dep.target)) else { continue };
        let Some((fields, len)) = decode_path(field_tag(dep.place) as u32) else { continue };
        let ty = TyId(op.target);
        let Some(fid) = c.drops.call(ty).or_else(|| {
            let Ty::Struct(sid) = *c.types.get(ty) else { return None };
            c.fns.iter().find(|f| f.recv == Some(sid) && is_close(f)).map(|f| f.id)
        }) else { continue };
        let reads = sum.fns[fid.0 as usize].cleanup_reads;
        if len == 0 || reads & (1 << fields[0].min(63)) == 0 { continue; }
        let origin = declaration(cfg, key).unwrap_or(dep.origin);
        emit(out, diag(DIAG_CLEANUP_MUT, cfg, root_only(dep.target), origin, origin, st.closed[index].span));
    }
}
