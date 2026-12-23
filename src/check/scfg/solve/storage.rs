//! Track partial cleanup of embedded owning values in indexed storage.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct StorageRef { pub(super) place: u32, pub(super) tail: u32 }
#[derive(Clone, Debug, PartialEq, Eq)]
enum StorageStep { Field(u32), Index(Option<u64>) }
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PartialClose { pub(super) owner: u64, path: Vec<StorageStep>, pub(super) span: ScfgSpan }

fn projections(cfg: &Scfg, pid: u32) -> &[ScfgProjection] {
    cfg.places.get(pid as usize).map_or(&[], |p|
        &cfg.projections[p.projection_start as usize..(p.projection_start + p.projection_len) as usize])
}
fn append_fields(c: &Checked, mut reference: StorageRef, tail: &[ScfgProjection]) -> Option<StorageRef> {
    for p in tail {
        match p.kind {
            SC_PROJ_DEREF => continue,
            SC_PROJ_FIELD if p.value < 31 && !matches!(c.types.get(c.ty_of(ExprId(p.origin_expr))), Ty::Ptr { .. }) => {
                let next = u64::from(reference.tail) * 31 + u64::from(p.value) + 1;
                if next > 0x0fff_ffff { return None; }
                reference.tail = next as u32;
            }
            _ => return None,
        }
    }
    Some(reference)
}

pub(super) fn references(c: &Checked, cfg: &Scfg, st: &State, pid: u32) -> Vec<(u64, StorageRef)> {
    let ps = projections(cfg, pid);
    let root = root_key(cfg, pid);
    if root == u64::MAX { return vec![]; }
    if !ps.iter().any(|p| p.kind == SC_PROJ_INDEX) && !st.deps.iter().any(|d| d.storage.is_some()) { return vec![]; }
    let mut prefix = root;
    let mut found = Vec::new();
    for i in 0..=ps.len() {
        let mut expression = ps.get(i.saturating_sub(1)).map(|p| ExprId(p.origin_expr));
        if i == 0 {
            while let Some(id) = expression {
                expression = match c.program.arena.exprs.get(id.0 as usize).map(|(e, _)| e) {
                    Some(Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base)) => Some(*base),
                    _ => break,
                };
            }
            if expression.is_none() { expression = cfg.expr_places.iter().find_map(|(&id, &p)|
                (place_key(cfg, p) == root && projections(cfg, p).is_empty()).then_some(ExprId(id))); }
        }
        let pointer = expression.is_some_and(|id| matches!(c.types.get(c.ty_of(id)), Ty::Ptr { .. }));
        let matches: Vec<_> = st.deps.iter().filter(|d| pointer && d.place == prefix && d.physical() && d.generation == 0).filter_map(|d|
            append_fields(c, d.storage?, &ps[i..]).map(|reference| (root_only(d.target), reference))).collect();
        if !matches.is_empty() { found = matches; }
        let Some(p) = ps.get(i) else { break };
        match p.kind { SC_PROJ_FIELD => prefix = compose_field(prefix, u64::from(p.value)), SC_PROJ_DEREF => {}, _ => break }
    }
    if !found.is_empty() { found.sort_by_key(|(owner, r)| (*owner, r.place, r.tail)); found.dedup(); return found; }
    let indices: Vec<_> = ps.iter().filter(|p| p.kind == SC_PROJ_INDEX).collect();
    if indices.len() != 1 || ps.iter().any(|p| p.kind == SC_PROJ_DEREF
        || p.kind == SC_PROJ_FIELD && matches!(c.types.get(c.ty_of(ExprId(p.origin_expr))), Ty::Ptr { .. })) { return vec![]; }
    let Some((Expr::Index { base, .. }, _)) = c.program.arena.exprs.get(indices[0].origin_expr as usize) else { return vec![] };
    if matches!(c.types.get(c.ty_of(ExprId(indices[0].origin_expr))), Ty::Ptr { .. }) { return vec![]; }
    let ty = c.ty_of(*base);
    if !matches!(c.types.get(ty), Ty::Array { .. }) && c.vec_buf_elem(ty).is_none() { return vec![]; }
    let mut expression = *base;
    while let Expr::Field { base, .. } = c.program.arena.get_expr(expression).0 { expression = *base; }
    if matches!(c.types.get(c.ty_of(expression)), Ty::Ptr { .. } | Ty::Slice { .. }) { return vec![]; }
    vec![(root, StorageRef { place: pid, tail: 0 })]
}

fn storage_path(c: &Checked, cfg: &Scfg, reference: StorageRef) -> Vec<StorageStep> {
    let mut path: Vec<_> = projections(cfg, reference.place).iter().filter_map(|p| match p.kind {
        SC_PROJ_FIELD => Some(StorageStep::Field(p.value)),
        SC_PROJ_INDEX => Some(StorageStep::Index(match c.program.arena.exprs.get(p.value as usize) {
            Some((Expr::Int(n), _)) => Some(*n), _ => None,
        })),
        _ => None,
    }).collect();
    let mut suffix = Vec::new(); let mut tag = reference.tail;
    while tag != 0 { suffix.push(StorageStep::Field((tag - 1) % 31)); tag = (tag - 1) / 31; }
    path.extend(suffix.into_iter().rev()); path
}
fn path_prefix(a: &[StorageStep], b: &[StorageStep]) -> bool {
    a.len() <= b.len() && a.iter().zip(b).all(|(a, b)| match (a, b) {
        (StorageStep::Field(a), StorageStep::Field(b)) => a == b,
        (StorageStep::Index(a), StorageStep::Index(b)) => a.is_none() || b.is_none() || a == b,
        _ => false,
    })
}

pub(super) fn closed_target(st: &State, key: u64) -> Option<ScfgSpan> {
    if key == u64::MAX { return None; }
    let mut fields = Vec::new(); let mut tag = field_tag(key);
    while tag != 0 { fields.push(StorageStep::Field(((tag - 1) % 31) as u32)); tag = (tag - 1) / 31; }
    fields.reverse();
    st.partial_closed.iter().find(|e| e.owner == root_only(key)
        && ((key & (1 << 52) != 0) || path_prefix(&fields, &e.path))).map(|e| e.span)
}

pub(super) fn bind(st: &mut State, dst: u64, refs: &[(u64, StorageRef)]) {
    if refs.is_empty() { return; }
    let old = st.deps.clone();
    for &(owner, reference) in refs {
        let matching: Vec<_> = old.iter().copied().filter(|d| d.place == dst && root_only(d.target) == owner).collect();
        swap_retain(&mut st.deps, |d| d.place != dst || root_only(d.target) != owner || d.storage.is_some());
        if matching.is_empty() {
            let _ = add_dep(st, Dep { place: dst, target: owner, kind: 1, storage: Some(reference), ..Dep::default() });
        } else { for d in matching { let _ = add_dep(st, Dep { storage: Some(reference), ..d }); } }
    }
}

pub(super) fn close(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) -> bool {
    let refs = references(c, cfg, st, op.place);
    let owned = !refs.is_empty();
    for (owner, reference) in refs {
        let path = storage_path(c, cfg, reference);
        if emit_it && st.trust == 0 && let Some(e) = st.partial_closed.iter().find(|e| e.owner == owner
            && (path_prefix(&e.path, &path) || path_prefix(&path, &e.path))) {
            emit(out, diag(DIAG_DBL_CLOSE, cfg, owner, op.span, ScfgSpan::default(), e.span));
        }
        if !st.partial_closed.iter().any(|e| e.owner == owner && e.path == path) {
            st.partial_closed.push(PartialClose { owner, path, span: op.span });
        }
    }
    owned
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{Arena, Program};
    use crate::span::{DiagBag, SourceMap};

    fn storage_findings(operation: &str) -> Vec<Diag> {
        let source = format!("struct Leaf: n uint\nLeaf.close(): _=n\nstruct Wrap: item,other Leaf\nstruct Record: w Wrap\nstruct Link: p *Record\nf() {{ use v=[Record{{Wrap{{Leaf{{1}},Leaf{{2}}}}}},Record{{Wrap{{Leaf{{3}},Leaf{{4}}}}}}]; q=&v[0]; {operation} }}\n");
        let mut sm = SourceMap::new();
        let file = sm.add("storage.qq", None, source.clone());
        let mut diags = DiagBag::default();
        let mut arena = Arena::default();
        let tokens = crate::lexer::lex(file, &source, &mut diags);
        let module = crate::parser::parse_module("storage".into(), file, &tokens, &mut arena, &mut diags);
        let c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
        assert!(diags.items.iter().all(|d| d.code.starts_with("E12") || d.code.starts_with("E13")), "{}", diags.render_json(&sm));
        let facts = Facts::new(&c);
        let sum = super::super::super::summary::build_summaries(&c, &sm, &facts);
        let sig = c.fns.iter().find(|f| f.name == "f").unwrap();
        let body = &c.fn_bodies.iter().find(|(fid, ..)| *fid == sig.id).unwrap().4;
        let cfg = super::super::super::lower_fn(&c, &sm, &facts, sig, body);
        solve_cfg(&c, &cfg, &sum, &facts).diags
    }

    #[test]
    fn owned_storage_cleanup_tracks_paths_and_replacement() {
        for close in ["drop_val(&q.w.item)", "q.w.item.close()", "(*q).w.item.close()", "h=Link{q}; h.p.w.item.close()"] {
            assert!(storage_findings(close).iter().any(|d| d.kind == DIAG_DBL_CLOSE), "{close}");
        }
        assert!(storage_findings("q.w.item=Leaf{5}; _=q.w.other.n").is_empty());
        assert!(storage_findings("drop_val(&q.w.item); drop_val(&v)").iter().any(|d| d.kind == DIAG_DBL_CLOSE));
        for operation in ["trust { drop_val(&q.w.item); q.w.item=Leaf{5} }", "trust { q.w.item.close(); q.w.item=Leaf{5} }; _=q.w.other.n",
            "drop_val(&q.w.item); q.w.item=Leaf{5}", "drop_val(&q.w.item); q.w.other=Leaf{5}", "r=&v[1]; drop_val(&q.w.item); r.w.item=Leaf{5}"] {
            assert!(storage_findings(operation).iter().any(|d| d.kind == DIAG_DBL_CLOSE), "{operation}");
        }
    }

}
