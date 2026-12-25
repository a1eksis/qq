//! Close effects on pointer receivers and their aliased owners.
use super::*;

fn mark_closed(cfg: &Scfg, st: &mut State, key: u64, span: ScfgSpan, emit_it: bool, out: &mut Vec<Diag>) {
    if emit_it && st.trust == 0
        && let Some(previous) = event(&st.closed, key).map(|i| st.closed[i].span).or_else(|| storage::closed_target(st, key))
        && previous != span {
        emit(out, diag(DIAG_DBL_CLOSE, cfg, key, span, ScfgSpan::default(), previous));
    }
    let _ = add_event(&mut st.closed, key, span);
    st.end_lifetime(key, span);
}

fn pointer_depth(c: &Checked, mut ty: crate::types::TyId) -> usize {
    let mut depth = 0;
    while let Ty::Ptr { inner, .. } = *c.types.get(ty) {
        ty = inner;
        depth += 1;
    }
    depth
}

fn pointer_source(c: &Checked, cfg: &Scfg, op: ScfgOp, subject: ExprId) -> u64 {
    let mut source = subject;
    while let Expr::Deref(base) = c.program.arena.get_expr(source).0 {
        source = *base;
    }
    let key = cfg.expr_places.get(&source.0).map(|&place| place_key(cfg, place))
        .unwrap_or_else(|| alias::expr_key(c, cfg, source, 0));
    if key == u64::MAX { place_key(cfg, op.place) } else { key }
}

fn explicit_pointer_deref(c: &Checked, subject: ExprId) -> bool {
    let Expr::Deref(source) = c.program.arena.get_expr(subject).0 else { return false };
    let mut source = *source;
    while let Expr::Deref(base) = c.program.arena.get_expr(source).0 { source = *base; }
    pointer_depth(c, c.ty_of(source)) != 0
}

#[allow(clippy::too_many_arguments)]
fn close_alias_chain(cfg: &Scfg, st: &mut State, deps: &[Dep], start: u64, receiver: u64, root: u64, subject: u64,
    span: ScfgSpan, emit_it: bool, out: &mut Vec<Diag>) {
    let mut frontier = Vec::new();
    for seed in [start, receiver, subject] {
        if seed != u64::MAX && !frontier.contains(&seed) { frontier.push(seed); }
    }
    if root != u64::MAX && root_only(start) != root_only(root) && !frontier.contains(&root) { frontier.push(root); }
    let mut index = 0;
    while index < frontier.len() && index <= deps.len() {
        let current = frontier[index]; index += 1;
        let current_root = root_only(current);
        let exact = current != current_root && deps.iter().any(|d| d.place == current && d.closes_target());
        for dep in deps {
            let same = dep.place == current;
            let descendant = !exact && root_only(dep.place) == current_root;
            if (!same && !descendant) || !dep.closes_target() || dep.storage.is_some()
                || dep.target == dep.place || dep.target == root { continue; }
            mark_closed(cfg, st, dep.target, span, emit_it, out);
            if !frontier.contains(&dep.target) { frontier.push(dep.target); }
        }
    }
}

fn target_subject(c: &Checked, op: ScfgOp) -> Option<ExprId> {
    call::receiver(c, op).or_else(|| super::super::super::args::actual_args(c, op.origin_expr).next().map(|a| a.expr))
}

pub(super) fn run(c: &Checked, cfg: &Scfg, st: &mut State, facts: &Facts, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    let subject = target_subject(c, op);
    if captured_close::check(c, cfg, st, op.place, subject, op.span, emit_it, out) { return; }
    let owned = storage::close(c, cfg, st, op, emit_it, out);
    let tk = place_key(cfg, op.place); let trk = root_key(cfg, op.place);
    let Some(place) = cfg.places.get(op.place as usize) else { return };
    let projections = &cfg.projections[place.projection_start as usize..(place.projection_start + place.projection_len) as usize];
    let has_index = projections.iter().any(|p| p.kind == SC_PROJ_INDEX);
    let pointer_close = subject.is_some_and(|id| matches!(c.types.get(c.ty_of(id)), Ty::Ptr { .. }));
    // Method resolution can type an explicit dereference receiver as the pointee.
    let pointer_alias = pointer_close || subject.is_some_and(|id| explicit_pointer_deref(c, id));
    let borrowed = subject.and_then(|id| c.vec_buf_elem(c.ty_of(id)))
        .is_some_and(|(_, _, elem)| facts.escape(elem) && !facts.owns(elem));
    if tk != u64::MAX && root_kind(trk) != SC_ROOT_TEMP && !has_index {
        if emit_it && st.trust == 0 {
            let ci = event(&st.closed, tk).or_else(|| (trk != tk).then(|| event(&st.closed, trk)).flatten());
            let previous = ci.map(|i| st.closed[i].span).or_else(|| storage::closed_target(st, tk));
            if let Some(previous) = previous && previous != op.span {
                emit(out, diag(DIAG_DBL_CLOSE, cfg, trk, op.span, ScfgSpan::default(), previous));
            }
            else if let Some(i) = event(&st.moved, tk).or_else(|| (trk != tk).then(|| event(&st.moved, trk)).flatten()) {
                emit(out, diag(DIAG_CLOSE_MOVED, cfg, trk, op.span, ScfgSpan::default(), st.moved[i].span));
            } else if tk == trk && let Some(e) = st.closed.iter().find(|e| root_only(e.key) == trk && field_tag(e.key) != 0) {
                emit(out, diag(DIAG_DBL_CLOSE, cfg, trk, op.span, ScfgSpan::default(), e.span));
            }
        }
        let _ = add_event(&mut st.closed, tk, op.span); st.end_lifetime(tk, op.span);
        if borrowed && !pointer_alias { return; }
        let deps = st.deps.clone();
        let exact = tk != trk && deps.iter().any(|d| d.place == tk && d.closes_target());
        if !owned && pointer_alias {
            if let Some(subject) = subject {
                let start = pointer_source(c, cfg, op, subject);
                let subject_key = alias::expr_key(c, cfg, subject, 0);
                close_alias_chain(cfg, st, &deps, start, tk, trk, subject_key, op.span, emit_it, out);
            }
        } else if !owned {
            if !exact && projections.last().is_some_and(|p| p.kind == SC_PROJ_FIELD) {
                for d in &deps {
                    if d.place != trk || d.target == trk || !d.closes_target() || d.storage.is_some() { continue; }
                    let field = copy_dep_place(tk, d.target, trk).unwrap_or(d.target | (1 << 52));
                    mark_closed(cfg, st, field, op.span, emit_it, out);
                    for child in &deps {
                        if child.place == field && child.target != field && child.closes_target() {
                            mark_closed(cfg, st, child.target, op.span, false, out);
                        }
                    }
                }
            }
            if tk == trk {
                for d in &deps {
                    if d.place != tk || d.target == tk || d.target == trk || !d.closes_target() || d.storage.is_some() { continue; }
                    mark_closed(cfg, st, d.target, op.span, emit_it, out);
                    for child in &deps {
                        if child.place == d.target && child.target != d.target && child.closes_target() {
                            mark_closed(cfg, st, child.target, op.span, false, out);
                        }
                    }
                }
            }
        }
    } else if tk != u64::MAX && root_kind(trk) == SC_ROOT_TEMP && !has_index && !owned && pointer_alias {
        if let Some(subject) = subject {
            let deps = st.deps.clone();
            let start = pointer_source(c, cfg, op, subject);
            let subject_key = alias::expr_key(c, cfg, subject, 0);
            close_alias_chain(cfg, st, &deps, start, tk, trk, subject_key, op.span, emit_it, out);
        }
    } else if tk != u64::MAX && has_index && !owned {
        let index = projections.iter().filter(|p| p.kind == SC_PROJ_INDEX).filter_map(|p| {
            match c.program.arena.exprs.get(p.value as usize) { Some((Expr::Int(n), _)) => Some(*n), _ => None }
        }).next_back();
        let field = index.map(|i| compose_field(trk, i));
        let deps = st.deps.clone();
        for d in deps {
            if (field.map_or_else(|| root_only(d.place) == trk, |field| d.place == field)) && d.target != trk && d.closes_target() {
                mark_closed(cfg, st, d.target, op.span, false, out);
            }
        }
    }
}
