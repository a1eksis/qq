//! Separate receiver backing lifetimes from field mutation epochs.
use super::*;

pub(super) fn direct_vector_field(c: &Checked, key: u64, ty: crate::types::TyId) -> bool {
    root_kind(key) == SC_ROOT_PARAM && (1..=31).contains(&field_tag(key)) && key & (1 << 52) == 0
        && c.vec_buf_elem(ty).is_some_and(|(sid, ptr, _)| !ptr && c.types.structs[sid.0 as usize].name != "Buf")
}

pub(super) fn vec_receiver(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp, recv: Option<ExprId>, vec: VecOp) -> Option<u64> {
    let recv = recv?;
    let (_, pointer, elem) = c.vec_buf_elem(c.ty_of(recv))?;
    if !is_view_ty(c, elem) { return None; }
    let key = place_key(cfg, op.place);
    if !pointer || vec != VecOp::Item && reach::retained_table(c, cfg, st, op, recv, key, false) { return Some(key); }
    let mut targets = st.source_deps(key).filter(|d| d.physical());
    let d = targets.next()?;
    (d.address && !d.conditional && d.generation == 0 && targets.next().is_none()).then_some(d.target)
}

// Only a unique receiver replaces the contents of the entire vector.
pub(super) fn cleared_vector(c: &Checked, cfg: &Scfg, st: &State, key: u64, id: ExprId) -> bool {
    match c.program.arena.get_expr(id).0 {
        Expr::Ident(_) => key == root_only(key) && root_kind(key) == SC_ROOT_LOCAL,
        Expr::Field { base, .. } => direct_vector_field(c, key, c.ty_of(id))
            && copy::incoming_parameter(c, cfg, st, *base, root_only(key)),
        _ => false,
    }
}

pub(super) fn receiver_keys(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp) -> Vec<u64> {
    let expr = receiver(c, op);
    let key = place_key(cfg, op.place);
    if expr.is_some_and(|id| reach::retained_table(c, cfg, st, op, id, key, true)) { return vec![key]; }
    let vector = expr.is_some_and(|id| {
        let ty = c.ty_of(id);
        let Some((sid, ptr, elem)) = c.vec_buf_elem(ty) else { return false };
        let eligible = if ptr { matches!(c.types.get(elem), Ty::Str) } else { direct_vector_field(c, key, ty) };
        eligible && direct_call_id(c, op.origin_expr).is_some_and(|fid| {
            let f = &c.fns[fid as usize];
            f.recv == Some(sid) && f.module == c.types.structs[sid.0 as usize].module
        })
    });
    collect_keys(c, cfg, st, op.place, expr, vector, true)
}

pub(super) fn slot_keys(c: &Checked, cfg: &Scfg, st: &State, pid: u32, expression: Option<ExprId>) -> Vec<u64> {
    collect_keys(c, cfg, st, pid, expression, false, false)
}

fn collect_keys(c: &Checked, cfg: &Scfg, st: &State, pid: u32, expression: Option<ExprId>, vector: bool, method: bool) -> Vec<u64> {
    let mut keys = vec![place_key(cfg, pid)];
    let Some(id) = expression else { return keys };
    let expression_key = alias::expr_key(c, cfg, id, 0);
    if expression_key != u64::MAX && expression_key != keys[0] { keys.push(expression_key); }
    if !has_ptr_base(c, id.0) { return keys; }
    let mut index = 0;
    while index < keys.len() {
        let key = keys[index];
        index += 1;
        let base = slot_base(&st.deps, key);
        for &d in &st.deps {
            if method && (key == keys[0] || key == expression_key)
                && retained_param(c, cfg, keys[0], expression_key, id.0, d) { continue; }
            // A retained string shares the lifetime of the input bytes.
            if vector && (d.place == key && d.kind == 0 && input_string(c, cfg, d)
                || key == keys[0] && root_only(d.place) == root_only(key) && string_field(c, cfg, d)) { continue; }
            if let Some(target) = slot_target(key, d, base) && !keys.contains(&target) {
                keys.push(target);
            }
        }
    }
    keys
}

// A projected receiver may start at a pointer field. Use the closest
// selector and project only the suffix below it.
pub(super) fn slot_base(deps: &[Dep], key: u64) -> Option<u64> {
    let root = root_only(key);
    if key == root || key & (1 << 52) != 0 { return None; }
    let mut base = None;
    for &d in deps {
        if d.place == key { return Some(key); }
        if d.place == root || d.place & (1 << 52) != 0 || !d.physical() { continue; }
        if field_tag(d.place) < field_tag(key) && overlap(key, d.place) && Some(d.place) > base {
            base = Some(d.place);
        }
    }
    base
}

pub(super) fn slot_target(key: u64, d: Dep, base: Option<u64>) -> Option<u64> {
    if !d.physical() { return None; }
    if d.place == key { return Some(d.target); }
    let root = root_only(key);
    if base.is_some_and(|k| d.place != k) || root_only(d.place) != root { return None; }
    if key == root { return Some(d.target); }
    if key & (1 << 52) == 0 && (d.place == root || Some(d.place) == base) && (d.address || d.generation == 0)
        && let Some(target) = copy_dep_place(key, d.target, d.place)
        && target & (1 << 52) == 0 {
        return Some(target);
    }
    // Collapse ambiguous paths to one wildcard per owner across cycles.
    Some(root_only(d.target) | (1 << 52))
}

pub(super) fn has_ptr_base(c: &Checked, mut eid: u32) -> bool {
    for _ in 0..16 {
        if eid == SC_NO { return false; }
        if matches!(expr_ty(c, eid).map(|t| c.types.get(t)), Some(Ty::Ptr { .. })) { return true; }
        let Some((ex, _)) = c.program.arena.exprs.get(eid as usize) else { return false };
        eid = match *ex {
            Expr::Field { base, .. } | Expr::Deref(base) | Expr::Index { base, .. } => base.0,
            Expr::Ident(_) if matches!(c.expr_res.get(&ExprId(eid)), Some(ExprRes::WithField(..))) => return true,
            _ => return false,
        };
    }
    false
}

// A helper can write through a pointer after its alternatives join. Keep
// the receiver loans and read the elements of every possible table.
pub(super) fn joined_table(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp, dst: u64, vec: VecOp, recv: Option<ExprId>) {
    let Some((_, true, elem)) = recv.and_then(|id| c.vec_buf_elem(c.ty_of(id))) else { return; };
    if !is_view_ty(c, elem) { return; }
    let key = place_key(cfg, op.place);
    let tables: Vec<_> = st.source_deps(key).filter(|d| d.physical() && d.address).map(|d| d.target).collect();
    for table in tables {
        if vec == VecOp::Slice { projection::borrow_table(st, dst, table, op.span); }
        else { projection::copy_elements(st, dst, table, false); }
    }
}

// A slice from a vector field follows the selected owner through a copied pointer.
// Keep the receiver loan as well so a subsequent move or close remains visible.
fn vector_field(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp, dst: u64) -> bool {
    let key = place_key(cfg, op.place);
    if root_kind(key) != SC_ROOT_LOCAL || field_tag(key) == 0 || key & (1 << 52) != 0
        || !direct_call_id(c, op.origin_expr).is_some_and(|i| vec_op(c, &c.fns[i as usize]) == VecOp::Slice) { return false; }
    let Some((keys, 1, true)) = assign::selection(c, cfg, &st.deps, op.place, false, false) else { return false };
    let [slot, target] = keys[..] else { return false };
    if slot != root_only(key) || root_kind(target) != SC_ROOT_PARAM || field_tag(target) == 0
        || st.deps.iter().any(|d| overlap(d.place, target) || d.place != slot && overlap(d.place, key)) { return false; }
    let _ = add_dep(st, Dep { place: dst, target, origin: op.span, ..Dep::default() });
    let _ = add_dep(st, Dep { place: dst, target: key, origin: op.span, kind: 3, ..Dep::default() });
    true
}

// Incoming pointer roots have no self-dependency to follow in effect().
pub(super) fn mutate_incoming_fields(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp, arena: bool) {
    let Some(expression) = receiver(c, op) else { return };
    let Ty::Ptr { inner, .. } = *c.types.get(c.ty_of(expression)) else { return };
    let Ty::Struct(sid) = *c.types.get(inner) else { return };
    if !direct_call_id(c, op.origin_expr).is_some_and(|fid| c.fns[fid as usize].recv == Some(sid)) { return; }
    let key = expr_key(c, cfg, expression, 0);
    let except = if key == u64::MAX { place_key(cfg, op.place) } else { key };
    for key in receiver_keys(c, cfg, st, op) {
        if root_kind(key) != SC_ROOT_PARAM { continue; }
        let root = root_only(key);
        let exact = key != root && st.deps.iter().any(|d| d.place == key);
        // Existing selectors describe the current pointer after a replacement.
        if st.deps.iter().any(|d| d.physical() && (d.place == key || (!exact && d.place == root))) { continue; }
        // Exact field keys preserve ancestor address loans. Wider loans overlap these fields.
        for i in 0..c.types.structs[sid.0 as usize].fields.len() {
            let field = compose_field(key, i as u64);
            if field & (1 << 52) == 0 { st.inval_except(field, except, op.span, arena); }
        }
    }
}

pub(super) fn returned(c: &Checked, cfg: &Scfg, st: &mut State, facts: &Facts, sum: &Summary,
                       summary: super::super::super::summary::FnSummary, op: ScfgOp) -> bool {
    let dst = place_key(cfg, op.dst);
    let Some(expression) = receiver(c, op) else { return false; };
    let recv = c.ty_of(expression);
    // A rebound Vec or Buf still controls the lifetime of views of its backing.
    if let Some(view) = expr_ty(c, op.origin_expr)
        && c.types.is_slice_like(view)
        && let Some((_, pointer, elem)) = c.vec_buf_elem(recv)
        && c.types.elem_ty(view) == Some(elem) {
        if !pointer && is_scalar_ty(c, elem) && vector_field(c, cfg, st, op, dst) { return true; }
        let field = compose_field(place_key(cfg, op.place), 0);
        // Borrowed storage can outlive a local copy of its handle.
        if !(pointer && local_temp(field)) && st.deps.iter().any(|d| d.place == field && d.physical()) {
            let _ = add_dep(st, Dep { place: dst, target: field, origin: op.span, ..Dep::default() });
        }
    }
    if summary.ret_self_fmask == 0 || summary.ret_self_fmask & (1 << 63) != 0 { return false; }
    let ty = match *c.types.get(recv) { Ty::Ptr { inner, .. } => inner, _ => recv };
    let Ty::Struct(sid) = c.types.get(ty) else { return false; };
    let fields = &c.types.structs[sid.0 as usize].fields;
    if facts.owns(ty) {
        // A raw pointer has no extent of its own. Track scalar cleanup fields
        // when it comes from the owner's pointer, keeping sized views independent.
        let mut metadata = summary.ret_self_anchor;
        if expr_ty(c, op.origin_expr).is_some_and(|t| matches!(c.types.get(t), Ty::Ptr { .. }))
            && fields.iter().take(63).enumerate().any(|(i, field)| summary.ret_self_fmask & (1 << i) != 0
                && matches!(c.types.get(field.ty), Ty::Ptr { .. }))
            && let Some(fid) = facts.cleanup.method(c, ty) {
            metadata |= sum.fns[fid.0 as usize].cleanup_reads;
        }
        if metadata != 0 {
            for key in receiver_keys(c, cfg, st, op) {
                for (i, field) in fields.iter().take(63).enumerate() {
                    if metadata & ((1 << i) | (1 << 63)) == 0 || !is_scalar_ty(c, field.ty) { continue; }
                    let target = compose_field(key, i as u64);
                    let _ = add_dep(st, Dep { place: dst, target, origin: op.span, epoch: true, ..Dep::default() });
                }
            }
        }
        return false;
    }
    let roots = receiver_keys(c, cfg, st, op);
    let handle = place_key(cfg, op.place);
    // A copied pointer is a local slot, but its projected fields live in the caller.
    // Keep the slot's mutation epoch only when a definite backing is also tracked.
    let borrowed = summary.ret_self_anchor != 0 && root_kind(handle) == SC_ROOT_LOCAL
        && roots.len() > 1 && handle & (1 << 52) == 0
        && matches!(c.program.arena.get_expr(expression).0, Expr::Ident(_) | Expr::Field { .. })
        && assign::selection(c, cfg, &st.deps, op.place, false, matches!(c.types.get(recv), Ty::Ptr { .. }))
            .is_some_and(|(keys, first, definite)| {
                if !definite || first != 1 || keys.len() != 2 { return false; }
                let target = keys[1];
                if root_kind(target) != SC_ROOT_PARAM || !roots.contains(&target) { return false; }
                let slot = (target & 0x00ff_ffff) as usize;
                cfg.function(c).is_some_and(|f| if slot == 0 { f.recv.is_some() } else {
                    f.params.get(slot - 1).is_some_and(|p| matches!(c.types.get(p.1), Ty::Ptr { .. }))
                })
            });
    let mut pending = Vec::new();
    for root in roots {
        for i in 0..63 {
            if summary.ret_self_fmask & (1 << i) == 0 || i >= fields.len() { continue; }
            let key = compose_field(root, i as u64);
            let mut copied = false;
            for d in &st.deps {
                if copy_dep_place(d.place, dst, key).is_some() && d.target != dst {
                    pending.push(Dep { place: dst, address: false, ..*d });
                    copied = true;
                }
            }
            if !copied {
                // Root summaries provide conservative content when field paths are unavailable.
                pending.extend(st.deps.iter().copied().filter(|d| d.place == root && !d.address && d.target != dst)
                    .map(|d| Dep { place: dst, address: false, ..d }));
            }
            let lifetime = summary.ret_self_anchor & (1 << i) != 0 && !(borrowed && root == handle);
            pending.push(Dep { place: dst, target: key, origin: op.span, epoch: !lifetime, ..Dep::default() });
        }
    }
    for dep in pending { let _ = add_dep(st, dep); }
    true
}

pub(super) fn inline_storage(c: &Checked, ty: crate::types::TyId, depth: u8) -> bool {
    if depth >= 8 { return true; }
    let ty = match *c.types.get(ty) { Ty::Ptr { inner, .. } => inner, _ => ty };
    match *c.types.get(ty) {
        Ty::Array { .. } => true,
        Ty::Struct(s) => c.types.structs[s.0 as usize].fields.iter().any(|f| inline_storage(c, f.ty, depth + 1)),
        _ => false,
    }
}

// The receiver itself is borrowed. An explicit by-value argument has its own
// storage in this frame, whereas self and incoming pointers refer to the caller.
fn frame_storage(c: &Checked, cfg: &Scfg, key: u64) -> bool {
    if root_kind(key) != SC_ROOT_PARAM { return local_temp(key); }
    let slot = key & 0x00ff_ffff;
    slot != 0 && slot < SC_CAPTURE_BASE && cfg.function(c).and_then(|f| f.params.get(slot as usize - 1))
        .is_some_and(|p| !matches!(c.types.get(p.1), Ty::Ptr { .. }))
}

pub(super) fn global_receiver(c: &Checked, cfg: &Scfg, st: &State, op: ScfgOp, id: ExprId, out: &mut Vec<Diag>) {
    let key = place_key(cfg, op.place);
    if !has_ptr_base(c, id.0) {
        if frame_storage(c, cfg, key) { emit(out, diag(DIAG_ESCAPE, cfg, key, op.span, op.span, op.span)); }
        return;
    }
    // A pointer field publishes its pointee, never the intermediate pointer slots.
    let ptr = matches!(c.types.get(c.ty_of(id)), Ty::Ptr { .. });
    if let Some((keys, first, _)) = assign::selection(c, cfg, &st.deps, op.place, true, ptr) && first > 0 {
        if let Some(&target) = keys[first..].iter().find(|&&k| k != key && frame_storage(c, cfg, k)) {
            emit(out, diag(DIAG_ESCAPE, cfg, target, op.span, op.span, op.span));
        }
        return;
    }
    // Explicit dereferences can be materialized into a temporary without a loan.
    let expr = alias::expr_key(c, cfg, id, 0);
    if let Some(d) = st.deps.iter().find(|d| (d.place == key || d.place == expr)
        && d.lifetime() && (local_temp(d.target) || d.address && frame_storage(c, cfg, d.target))) {
        emit(out, diag(DIAG_ESCAPE, cfg, d.target, op.span, d.origin, op.span));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::tests::findings;

    const CURSOR: &str = "struct Cursor: src str,pos uint\nCursor.next() str { t=src[pos..pos+1]; pos++; t }\nCursor.reset(clear bool) { if clear { src=\"\" }; pos=0 }\nCursor.bits() uint { pos++; popcnt(clear()) }\nCursor.clear() uint { src=\"\"; 0 }\n";

    #[test]
    fn receiver_descriptor_epochs_track_writes_without_extending_lifetimes() {
        for write in ["p.src=\"ab\"", "p=Cursor{src=\"ab\"}", "p.reset(true)", "_=p.bits()"] {
            let source = format!("{CURSOR}f() uint {{ p=Cursor{{src=\"qx\"}}; a=p.next(); {write}; a.len }}\n");
            assert!(findings(&source).iter().any(|d| d.kind == DIAG_VIEW_MUT), "{source}");
        }
        let scalar = "struct R: n uint\nR.ptr() *uint: &n\nR.set(): n=3\nf() uint { r=R{1}; p=r.ptr(); r.set(); *p }\n";
        assert!(findings(scalar).iter().any(|d| d.kind == DIAG_VIEW_MUT));
        let scalar = "struct R: n uint\nR.ptr() *uint: &n\nf() uint { r=R{1}; p=r.ptr(); r.n=3; *p }\n";
        assert!(findings(scalar).iter().any(|d| d.kind == DIAG_VIEW_MUT));
        let source = format!("{CURSOR}f(input str) str {{ p=Cursor{{src=input}}; a=p.next(); _=p.next(); p.pos=0; a }}\n");
        assert!(findings(&source).is_empty(), "{source}");
    }

    #[test]
    fn selected_receiver_fields_preserve_backing_and_inline_storage() {
        let decl = "struct Record: spare []uint,src []uint\nRecord.view() []uint: src\n";
        let source = format!("{decl}f(input []uint) []uint {{ a=[1,2]; r=Record{{a[:] input}}; r.view() }}\n");
        assert!(findings(&source).is_empty(), "{source}");
        let source = "struct Cell: data byte[3]\nstruct Entry: label str,cell Cell\nEntry.view() str: cell.data[:] as str\nf(input str) str { item=Entry{input Cell{}}; item.view() }\n";
        assert!(findings(source).iter().any(|d| d.kind == DIAG_ESCAPE));
        for (returned, escapes) in [("ptr", false), ("&ptr", true)] {
            let ty = if escapes { "**uint" } else { "*uint" };
            let source = format!("struct Record: ptr *uint\nRecord.get() {ty}: {returned}\nf(input *uint) {ty} {{ r=Record{{input}}; r.get() }}\n");
            assert_eq!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE), escapes, "{source}");
        }
    }
    #[test]
    fn receiver_addresses_follow_backing_after_dereference() {
        for (decl, ret, value, param) in [
            ("struct R: src []uint", "*uint", "&src[0]", "input []uint"),
            ("struct Cell: n uint\nstruct R: src *Cell", "*uint", "&src.n", "input *Cell"),
            ("struct R: src str[1]", "str", "src[0]", "input str[1]"),
            ("struct Inner: pad uint[2],text str\nstruct R: src Inner", "str", "src.text", "input Inner"),
        ] {
            let source = format!("{decl}\nR.get() {ret}: {value}\nf({param}) {ret} {{ r=R{{input}}; r.get() }}\n");
            assert!(findings(&source).is_empty(), "{source}");
        }
        let source = "struct R: src str\nR.view() str: src\nstruct Holder: text str\nf(input str) Holder { r=R{input}; h Holder; h.text=r.view(); r.src=\"\"; h }\n";
        assert!(findings(source).iter().any(|d| d.kind == DIAG_VIEW_MUT));
    }

    #[test]
    fn temporary_addresses_keep_owner_storage_and_scalar_reads_copy() {
        let decl = "struct Owner: data uint[2]\nOwner.close(): _=data[0]\nmake() Owner: Owner{[1,2]}\nstruct Holder: p const *uint\nkeep(h *Holder,p const *uint): h.p=p\n";
        let source = format!("{decl}f() uint {{ n=1; h=Holder{{&n}}; keep(&h,&make().data[0]); *h.p }}\n");
        assert!(findings(&source).iter().any(|d| matches!(d.kind, DIAG_ESCAPE | DIAG_VIEW_CLOSED | DIAG_VIEW_MUT)), "{source}");
        let source = format!("{decl}f() uint {{ n=make().data[0]; n }}\n");
        assert!(findings(&source).is_empty(), "{source}");
    }

    #[test]
    fn receiver_storage_survives_explicit_dereferences_and_pointer_aliases() {
        for body in ["&n", "&self.n", "&(*self).n", "q=self; &q.n", "q=self as *R; &q.n"] {
            let source = format!("struct R: n uint\nR.ptr() *uint {{ {body} }}\nf() *uint {{ r=R{{1}}; r.ptr() }}\n");
            assert!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE), "{source}");
        }
        let source = "struct R: n uint\nR.ptr() const *uint { p=&self; q const *R=*p; &q.n }\nf() const *uint { r=R{1}; r.ptr() }\n";
        assert!(findings(source).iter().any(|d| d.kind == DIAG_ESCAPE), "{source}");
        for body in ["data", "return data", "v []uint=data; v", "q=self; q.data", "if true { data } else { data }"] {
            let source = format!("struct R: data uint[2]\nR.view() []uint {{ {body} }}\nf() []uint {{ r=R{{[1,2]}}; r.view() }}\n");
            assert!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE), "{source}");
        }
    }

    #[test]
    fn receiver_value_copies_preserve_external_descriptor_backing() {
        for body in ["src", "*(&src)", "p=&src; *p"] {
            let source = format!("struct R: src str\nR.get() str {{ {body} }}\nf(input str) str {{ r=R{{input}}; r.get() }}\n");
            assert!(findings(&source).is_empty(), "{source}");
        }
        let source = "struct Inner: data uint[2],label str\nstruct R: inner Inner\nR.get() Inner: inner\nf(input str) Inner { r=R{Inner{[1,2],input}}; r.get() }\n";
        assert!(findings(source).is_empty(), "{source}");
        let source = "struct Inner: n uint\nInner.ptr() *uint: &n\nstruct R: inner Inner\nR.get() *uint: inner.ptr()\nf() *uint { r=R{Inner{1}}; r.get() }\n";
        assert!(findings(source).iter().any(|d| d.kind == DIAG_ESCAPE), "{source}");
        let source = "struct Inner: n uint\nInner.ptr() *uint: &n\nstruct R: inner *Inner\nR.get() *uint: inner.ptr()\nf(input *Inner) *uint { r=R{input}; r.get() }\n";
        assert!(findings(source).is_empty(), "{source}");
    }

}

#[cfg(test)]
#[path = "receiver/incoming_tests.rs"]
mod incoming_tests;

// A rejected Cell.get already diagnosed its receiver. Suppress only the same
// invalidation on a uniquely bound result, keeping the solver's loans intact.
pub(in super::super) fn cell_reads(c: &Checked, cfg: &Scfg, rows: &mut Vec<Diag>) {
    use crate::check::safety::thread;
    if rows.len() < 3 || !rows.iter().any(|d| d.kind == DIAG_CELL_VIEW) { return; }
    for pair in cfg.ops.windows(2) {
        let (get, bind) = (pair[0], pair[1]);
        if get.kind != SC_CALL || bind.kind != SC_ASSIGN || get.dst == SC_NO || get.dst != bind.src
            || get.block != bind.block || get.origin_expr != bind.origin_expr { continue; }
        let key = place_key(cfg, bind.dst);
        if key != root_only(key) || root_kind(key) != SC_ROOT_LOCAL { continue; }
        let Some(fid) = direct_call_id(c, get.origin_expr) else { continue };
        let f = &c.fns[fid as usize];
        let Some(sid) = f.recv else { continue };
        if f.name != "get" || f.module != c.types.structs[sid.0 as usize].module { continue; }
        let Some(elem) = thread::cell_generic_elem(&c.types, &c.program.modules, sid, "Cell") else { continue };
        if thread::is_view_free_ty(&c.types, &c.program.modules, elem, &mut Vec::new()) { continue; }
        let receiver = place_key(cfg, get.place);
        if key == receiver { continue; }
        let Some(cause) = rows.iter().find(|d| d.kind == DIAG_VIEW_MUT && d.place == receiver
            && (d.primary.file, d.primary.line, d.primary.col) == (get.span.file, get.span.line, get.span.col)) else { continue };
        let (origin, invalidation) = (cause.origin, cause.invalidation);
        if cfg.ops.iter().filter(|o| o.dst != SC_NO && root_key(cfg, o.dst) == key).count() != 1 { continue; }
        rows.retain(|d| d.kind != DIAG_VIEW_MUT || d.place != key || d.origin != origin || d.invalidation != invalidation);
    }
}
