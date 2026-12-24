//! Project stores through typed pointer prefixes and preserve definite overwrites.
use super::*;

fn value_ty(c: &Checked, cfg: &Scfg, op: ScfgOp) -> Option<crate::types::TyId> {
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
