//! Projection information for a borrow directly into a local's inline Buf or numeric Vec.
use super::fx::NO_TY;
use super::collect::Checker;
use super::safety_state::{OwnerPair, SCtx, State, Storage, VarId};
use super::safety::cursor;
use super::*;

// A parameter row survives scalar sibling writes. Its low bits identify a
// direct inline Vec field (one-based), or zero for indirect and joined views.
const PARAM_VEC: usize = 1 << (usize::BITS - 1);

pub(super) fn param_vec(f: usize) -> bool { (PARAM_VEC..usize::MAX).contains(&f) }

pub(super) fn join_slot(a: usize, b: usize) -> Option<usize> {
    if a == b { Some(a) } else { (param_vec(a) && param_vec(b)).then_some(PARAM_VEC) }
}

pub(super) fn disjoint(write: usize, view: usize) -> bool {
    // A scalar write cannot relocate inline numeric storage or a projected byte view.
    if write == cursor::ADVANCE { return view < PARAM_VEC; }
    view != cursor::VIEW && write != view && (write < PARAM_VEC || view > PARAM_VEC && view != usize::MAX)
}

impl State {
    pub(super) fn retained_param(&self, v: VarId) -> bool {
        !self.retained.is_empty() && (self.retained.contains(&v) ||
            self.borrows.get(&v).is_some_and(|r| r.iter().any(|a| self.retained.contains(a))))
    }

    // Stop proving disjointness on an indirect write. If the proof was already
    // used, even a derived view that lost its projection must be invalidated.
    pub(super) fn invalidate_param_views(&mut self, owner: Option<VarId>, site: Option<Span>) {
        if (self.param_views | self.param_roots) == 0 { return; }
        let mut active = self.param_views;
        self.fields.retain(|_, field| !param_vec(*field));
        if owner.is_some_and(|v| self.param_alias.contains(&v) || self.retained_param(v)) { active |= self.param_roots; }
        if active == 0 { return; }
        for (&src, roots) in &self.borrows {
            if Some(src) == owner { continue; }
            if let Some(&root) = roots.iter().find(|&&r| r < 64 && active & (1 << r) != 0) {
                let o = owner.unwrap_or(root);
                // Allow a concrete write to supply the first reliable location.
                let prev = self.invalidated.entry(src).or_insert((o, site));
                if prev.0 != o || prev.1.is_none() { *prev = (o, site); }
            }
        }
    }

    pub(super) fn separate_storage(&self, a: VarId, b: VarId, isolated: bool) -> bool {
        if self.independent.len() < 2 { return false; }
        let field = |v| {
            let info = self.independent.get(&v)?;
            if (isolated && !info.isolated) || self.glob_alias.contains_key(&v) || self.arena_borrows.contains_key(&v) { return None; }
            let owners = self.borrows.get(&v)?;
            if owners.len() != 1 { return None; }
            Some((*owners.iter().next()?, info.mask))
        };
        matches!((field(a), field(b)), (Some((x,m)), Some((y,n))) if x == y && m & n == 0)
    }

    /// A join can retain a field only if all incoming borrows from that root agree.
    pub(super) fn merge_fields(&mut self, other: &Self) {
        self.merge_inherited(other);
        self.param_views |= other.param_views;
        self.param_roots |= other.param_roots;
        for p in &other.pointers { if !self.pointers.contains(p) { self.pointers.push(p.clone()); } }
        self.independent.retain(|v, info| {
            let Some(b) = other.independent.get(v) else { return false };
            info.mask &= b.mask;
            info.isolated &= b.isolated;
            info.mask != 0
        });
        if self.fields.is_empty() && other.fields.is_empty() { return; }
        self.fields.retain(|&(v, root), field| {
            if !other.borrows.get(&v).is_some_and(|s| s.contains(&root)) { return true; }
            let Some(slot) = other.fields.get(&(v, root)).and_then(|&f| join_slot(*field, f)) else { return false };
            *field = slot;
            true
        });
        for (&(v, root), &field) in &other.fields {
            if !self.borrows.get(&v).is_some_and(|s| s.contains(&root)) {
                self.fields.insert((v, root), field);
            }
        }
    }
}

impl Checker<'_> {
    pub(super) fn copied_row(&self, ty: TyId) -> bool { ty == self.types.str_ || self.flat_record(ty, true) }

    fn flat_record(&self, elem: TyId, strings: bool) -> bool {
        if elem == NO_TY { return false; }
        let Ty::Struct(sid) = *self.types.get(elem) else { return false };
        self.types.structs[sid.0 as usize].fields.iter().all(|f|
            f.ty != NO_TY && (matches!(self.types.get(f.ty), Ty::Int { .. } | Ty::Bool | Ty::Float { .. })
                || (strings && f.ty == self.types.str_))
        )
    }

    pub(super) fn has_indexed_views(&self, sid: StructId) -> bool {
        self.types.structs[sid.0 as usize].fields.iter().any(|f| {
            f.ty != NO_TY && self.vec_buf_elem(f.ty).is_some_and(|(_, _, elem)| {
                elem != NO_TY && super::safety_util::is_escape_ty(&self.types, elem, &mut Vec::new())
            })
        })
    }

    // A repeated field graph can be exponentially large. Assume storage on exhaustion.
    fn has_byte_storage(&self, sid: StructId, budget: &mut u8) -> bool {
        if *budget == 0 { return true; }
        *budget -= 1;
        self.types.structs[sid.0 as usize].fields.iter().any(|f| {
            if f.ty == NO_TY { return false; }
            if let Some((_, _, elem)) = self.vec_buf_elem(f.ty) { return elem == self.types.u8_; }
            matches!(self.types.get(f.ty), Ty::Struct(child) if self.has_byte_storage(*child, budget))
        })
    }

    // Carry byte storage through a pointer argument, or an owned field of
    // an aggregate holding views. A local writer's input strings stay independent.
    pub(super) fn transfers_storage(&self, arena: &Arena, id: ExprId) -> bool {
        let Expr::AddrOf(field) = arena.get_expr(id).0 else { return true };
        let ty = self.expr_ty[field.0 as usize];
        if matches!(self.expr_res.get(field), Some(ExprRes::FieldAccess(..) | ExprRes::SelfField(..)))
            && ty != NO_TY && self.vec_buf_elem(ty).is_some_and(|v| v.2 == self.types.u8_) {
            return self.is_backing(arena, *field);
        }
        true
    }

    // Track writes through an element separately from mutations of the vector.
    pub(super) fn record_vector(&self, ty: TyId) -> bool {
        ty != NO_TY && self.vec_buf_elem(ty).is_some_and(|(_, _, e)|
            e != NO_TY && matches!(self.types.get(e), Ty::Struct(_)))
    }

    pub(super) fn mutates_storage(&self, arena: &Arena, id: ExprId) -> bool {
        if matches!(self.expr_res.get(&id), Some(ExprRes::Local(_))) {
            let ty = self.expr_ty[id.0 as usize];
            return ty != NO_TY && self.vec_buf_elem(ty).is_some_and(|(_, ptr, elem)| ptr && elem == self.types.u8_);
        }
        self.is_backing(arena, id)
    }

    pub(super) fn is_backing(&self, arena: &Arena, mut id: ExprId) -> bool {
        if !matches!(self.expr_res.get(&id), Some(ExprRes::FieldAccess(..) | ExprRes::SelfField(..))) { return false; }
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY { return false; }
        if let Some((_, _, elem)) = self.vec_buf_elem(ty) {
            if elem != self.types.u8_ { return false; }
        } else if !matches!(self.types.get(ty), Ty::Struct(s) if self.has_byte_storage(*s, &mut 64)) { return false; }
        loop {
            match self.expr_res.get(&id) {
                Some(ExprRes::SelfField(sid, _)) => return self.has_indexed_views(*sid),
                Some(ExprRes::FieldAccess(sid, _)) if self.has_indexed_views(*sid) => return true,
                Some(ExprRes::FieldAccess(..)) => {
                    let Expr::Field { base, .. } = arena.get_expr(id).0 else { return false };
                    id = *base;
                }
                _ => return false,
            }
        }
    }

    pub(super) fn invalidate_storage(&self, arena: &Arena, sum: &super::safety_sum::SafetySummaries, sc: &SCtx, st: &mut State, id: ExprId, span: Span) {
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY || st.arena_borrows.is_empty() { return; }
        let Some((sid, ptr)) = self.types.struct_id_of(ty) else { return };
        if !self.has_indexed_views(sid) || !self.has_byte_storage(sid, &mut 64) { return; }
        if !ptr && let Some(ExprRes::Local(n)) = self.expr_res.get(&id) && let Some(v) = sc.lookup(n) {
            self.invalidate_arena_owner(st, v, None, Some(span));
        } else { self.invalidate_target_arena(arena, sum, sc, st, id, span); }
    }

    pub(super) fn returned_view(&self, id: ExprId, arg: ExprId) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        let at = self.expr_ty[arg.0 as usize];
        self.copied_row(ty) && at != NO_TY
            && self.types.struct_id_of(at).is_some_and(|(s, p)| p && self.has_indexed_views(s))
    }

    // An indexed copy can outlive the vector allocation. Keep the aggregate alive
    // for its strings, and track ordinary mutations for mutable or nested payloads.
    pub(super) fn index_owners(&self, arena: &Arena, base: ExprId, sum: &super::safety_sum::SafetySummaries, sc: &SCtx, st: &State, out: &mut OwnerPair) {
        let ty = self.expr_ty[base.0 as usize];
        // (*v)[i] and v[i] copy the same element from a direct vector parameter.
        if let Expr::Deref(inner) = arena.get_expr(base).0 && self.parameter_root(*inner, sc, st).is_some()
            && ty != NO_TY && self.vec_buf_elem(ty).is_some_and(|(_, _, elem)| self.copied_row(elem)) {
            return self.collect_owners(arena, *inner, sum, sc, st, out);
        }
        if ty != NO_TY && let Some((_, _, elem)) = self.vec_buf_elem(ty)
            && let Some(ExprRes::FieldAccess(sid, _) | ExprRes::SelfField(sid, _)) = self.expr_res.get(&base)
        {
            // A pointer taken from arena storage depends on its lifetime, not on other allocations.
            let arena_ptr = elem != NO_TY && matches!(self.types.get(elem), Ty::Ptr { .. })
                && sum.is_ar.get(sid.0 as usize) == Some(&true);
            let strong = !arena_ptr && !self.copied_row(elem);
            let dest = if strong { &mut out.0 } else { &mut out.1 };
            self.collect_place_owners(arena, base, sum, sc, st, dest);
        }
        self.collect_owners(arena, base, sum, sc, st, out);
    }

    pub(super) fn parameter_root(&self, id: ExprId, sc: &SCtx, st: &State) -> Option<VarId> {
        let Some(ExprRes::Local(n)) = self.expr_res.get(&id) else { return None };
        let root = sc.lookup(n)?;
        (root < 64 && sc.params.contains_key(&root) && !st.param_alias.contains(&root) && !st.alias.contains(&root)
            && !st.borrows.contains_key(&root) && !st.arena_borrows.contains_key(&root)
            && !st.glob_alias.contains_key(&root) && self.is_ty(id, |t| matches!(t, Ty::Ptr { .. }))).then_some(root)
    }

    fn parameter_row(&self, arena: &Arena, value: ExprId, sc: &SCtx, st: &State) -> Option<(VarId, usize)> {
        let Expr::Index { base, .. } = arena.get_expr(value).0 else { return None };
        let ty = self.expr_ty[base.0 as usize];
        if ty == NO_TY { return None; }
        let (_, false, elem) = self.vec_buf_elem(ty)? else { return None };
        if !self.flat_record(elem, true) { return None; }
        let (mut cur, mut slot) = (*base, 0);
        while let Expr::Field { base: parent, .. } = arena.get_expr(cur).0 {
            let Some(&ExprRes::FieldAccess(_, f)) = self.expr_res.get(&cur) else { return None };
            slot = if cur == *base { f + 1 } else { 0 };
            cur = *parent;
        }
        Some((self.parameter_root(cur, sc, st)?, PARAM_VEC | slot))
    }

    pub(super) fn row_write(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State) -> Option<(VarId, usize)> {
        let (root, field) = self.parameter_row(arena, id, sc, st)?;
        if field == PARAM_VEC || st.param_views & !(1 << root) != 0 { return None; }
        // A different pointer parameter might alias this one.
        let mut sibling = false;
        for (&(_, owner), &tag) in &st.fields {
            if !param_vec(tag) { continue; }
            if owner != root { return None; }
            sibling |= disjoint(field, tag);
        }
        sibling.then_some((root, field))
    }

    /// Scalar fields and inline numeric buffers have no mutable interior alias.
    pub(super) fn inline_field(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State, rows: bool) -> Option<(VarId, usize)> {
        let Expr::Field { base, .. } = arena.get_expr(id).0 else { return None };
        let Some(&ExprRes::FieldAccess(_, mut field)) = self.expr_res.get(&id) else { return None };
        // Keep the outer slot only. Two paths in the same branch still conflict.
        let mut cur = *base;
        while let Expr::Field { base: parent, .. } = arena.get_expr(cur).0 {
            let Some(&ExprRes::FieldAccess(_, f)) = self.expr_res.get(&cur) else { return None };
            if !self.is_ty(cur, |t| matches!(t, Ty::Struct(_))) { return None; }
            field = f;
            cur = *parent;
        }
        let Some(ExprRes::Local(name)) = self.expr_res.get(&cur) else { return None };
        let root = sc.lookup(name)?;
        let nested = cur != *base;
        if nested && (st.param_views != 0 || st.retained_param(root)) { return None; }
        if st.borrows.contains_key(&root) || st.arena_borrows.contains_key(&root) || st.glob_alias.contains_key(&root) {
            return None;
        }
        let distinct = self.is_ty(cur, |t| match *t {
            Ty::Struct(_) => self.numeric_storage(id, rows) && (!nested || self.isolated(self.expr_ty[cur.0 as usize], &mut 32, rows)),
            Ty::Ptr { inner, .. } => (!nested && self.is_ty(id, |t| matches!(t, Ty::Int { .. } | Ty::Bool | Ty::Float { .. })))
                || (self.numeric_storage(id, rows) && self.parameter_root(cur, sc, st).is_some() && self.isolated(inner, &mut 32, rows)),
            _ => false,
        });
        distinct.then_some((root, field))
    }

    pub(super) fn numeric_element(&self, elem: TyId, rows: bool) -> bool {
        elem != NO_TY && (matches!(self.types.get(elem), Ty::Int { .. } | Ty::Bool | Ty::Float { .. }) || (rows && self.flat_record(elem, false)))
    }

    // A sibling can contain a view into this field. Restrict this proof to
    // scalars, numeric storage and inline records containing only those.
    pub(super) fn isolated_storage(&self, ty: TyId, budget: &mut u8) -> bool { self.isolated(ty, budget, false) }

    fn isolated(&self, ty: TyId, budget: &mut u8, rows: bool) -> bool {
        if ty == NO_TY || *budget == 0 { return false; }
        *budget -= 1;
        match *self.types.get(ty) {
            Ty::Int { .. } | Ty::Bool | Ty::Float { .. } => true,
            Ty::Struct(sid) => {
                if let Some((_, _, elem)) = self.vec_buf_elem(ty) {
                    return self.numeric_element(elem, rows);
                }
                self.types.structs[sid.0 as usize].fields.iter().all(|f| self.isolated(f.ty, budget, rows))
            }
            _ => false,
        }
    }

    /// A plain move to a fresh binding preserves a Buf/Vec allocation. Re-root
    /// its direct views before consume_place invalidates all remaining borrows.
    pub(super) fn move_views(&self, sc: &mut SCtx, st: &mut State, value: ExprId, ty: TyId, key: (u32, u32), name: &str) {
        if st.fields.is_empty() || self.expr_ty[value.0 as usize] != ty { return; }
        let Some(ExprRes::Local(n)) = self.expr_res.get(&value) else { return };
        let Some(src) = sc.lookup(n) else { return };
        let mut transfers = Vec::new();
        st.fields.retain(|&(v, owner), field| {
            if owner != src || *field == cursor::VIEW || param_vec(*field) || v as usize >= sc.vid_name.len() { return true; }
            transfers.push((v, *field));
            false
        });
        if transfers.is_empty() { return; }
        let dst = sc.intern_vid(key, name);
        for (v, f) in transfers {
            let Some(roots) = st.borrows.get_mut(&v) else { continue };
            roots.remove(&src);
            if roots.insert(dst) { st.fields.insert((v, dst), f); }
            else if st.fields.get(&(v, dst)) != Some(&f) { st.fields.remove(&(v, dst)); }
        }
    }

    // Only by-value standard storage with no links to existing borrows.
    fn independent_storage(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY { return false; }
        let Some((sid, false, elem)) = self.vec_buf_elem(ty) else { return false };
        if !matches!(self.types.get(elem), Ty::Int { .. } | Ty::Bool | Ty::Float { .. } | Ty::Str) { return false; }
        if let Some(ExprRes::Local(name)) = self.expr_res.get(&id) {
            let Some(v) = sc.lookup(name) else { return false };
            return st.moved.contains(&v) && !sc.params.contains_key(&v) && !st.alias.contains(&v)
                && !st.param_alias.contains(&v) && !st.borrows.contains_key(&v) && !st.arena_borrows.contains_key(&v)
                && !st.glob_alias.contains_key(&v) && !st.borrows.values().any(|refs| refs.contains(&v));
        }
        let Expr::Call { callee, .. } = arena.get_expr(id).0 else { return false };
        let Some(ExprRes::Fn(fid)) = self.expr_res.get(callee) else { return false };
        self.storage_constructor(sid, *fid)
    }

    pub(super) fn storage_constructor(&self, sid: StructId, fid: FnId) -> bool {
        let f = &self.fns[fid.0 as usize];
        f.module == self.types.structs[sid.0 as usize].module &&
            matches!(f.name.split('$').next(), Some("new" | "with_cap" | "buf_new" | "buf_with_cap"))
    }

    /// The direct field path still participates in alias checking. Only inherited
    /// owners from unrelated fields are excluded, never a pointer projection.
    pub(super) fn independent_receiver(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State) -> bool {
        if st.independent.is_empty() { return false; }
        let Expr::Field { base, .. } = arena.get_expr(id).0 else { return false };
        let Some(&ExprRes::FieldAccess(_, slot)) = self.expr_res.get(&id) else { return false };
        let Some(ExprRes::Local(name)) = self.expr_res.get(base) else { return false };
        slot < 64 && self.is_ty(*base, |t| matches!(t, Ty::Struct(_))) &&
            sc.lookup(name).and_then(|v| st.independent.get(&v)).is_some_and(|info| info.mask & (1 << slot) != 0)
    }

    pub(super) fn bind_field(&self, arena: &Arena, vid: VarId, value: ExprId, sc: &SCtx, st: &mut State) {
        let ty = self.expr_ty[value.0 as usize];
        // Moving a local vector transfers the references, not the storage of a parameter.
        if !st.retained.is_empty() && let Some(ExprRes::Local(n)) = self.expr_res.get(&value)
            && let Some(src) = sc.lookup(n) && st.retained.contains(&src)
            && !sc.params.contains_key(&src) && !st.param_alias.contains(&src)
            && ty != NO_TY && matches!(self.vec_buf_elem(ty), Some((_, false, _))) {
            st.param_alias.remove(&vid);
            st.retained.insert(vid);
        }
        if let Some(ExprRes::Local(n)) = self.expr_res.get(&value)
            && let Some(root) = sc.lookup(n)
            && root != vid && sc.params.contains_key(&root)
            && !st.borrows.contains_key(&root) && !st.arena_borrows.contains_key(&root) && !st.glob_alias.contains_key(&root)
            && ty != NO_TY
            && let Some((sid, true)) = self.types.struct_id_of(ty)
            && self.has_indexed_views(sid)
        {
            st.borrows.entry(vid).or_default().insert(root);
        }
        let Some(roots) = st.borrows.get(&vid) else { return };
        if st.arena_borrows.contains_key(&vid) { return; }
        // For a direct pointer the mask marks the field it names. A join intersects these proofs.
        if roots.len() == 1 && let Expr::AddrOf(field) = arena.get_expr(value).0
            && let Some(ExprRes::FieldAccess(_, slot)) = self.expr_res.get(field) && *slot < 64
            && let Expr::Field {base, ..} = arena.get_expr(*field).0
            && let Some(ExprRes::Local(name)) = self.expr_res.get(base)
            && let Some(owner) = sc.lookup(name) && roots.contains(&owner) && owner != vid
            && !st.borrows.contains_key(&owner)
        {
            let isolated = self.isolated_storage(self.expr_ty[field.0 as usize], &mut 32);
            st.independent.insert(vid, Storage { mask: 1 << slot, isolated });
        }
        if let Expr::StructLit { fields, .. } = arena.get_expr(value).0
            && self.expr_ty[value.0 as usize] != NO_TY
            && let Ty::Struct(sid) = *self.types.get(self.expr_ty[value.0 as usize])
        {
            let si = &self.types.structs[sid.0 as usize];
            let mut mask = 0;
            for (i, f) in fields.iter().enumerate() {
                let slot = match &f.name { Some(n) => si.field_index(n), None => Some(i) };
                if let Some(k) = slot && k < 64
                    && si.fields.get(k).is_some_and(|fd| fd.ty == self.expr_ty[f.value.0 as usize])
                    && self.independent_storage(arena, f.value, sc, st)
                {
                    mask |= 1 << k;
                }
            }
            if mask != 0 { st.independent.insert(vid, Storage { mask, isolated: false }); }
        }
        for &root in roots {
            // A branch can keep the parameter owner without a single field projection.
            if root < 64 && sc.params.contains_key(&root)
                && self.is_ty(value, |t| matches!(t, Ty::Ptr { inner, .. } if self.flat_record(*inner, true))) {
                st.param_roots |= 1 << root;
            }
            if let Some(f) = self.view_slot(arena, value, root, sc, st) {
                if param_vec(f) { st.param_roots |= 1 << root; }
                st.fields.insert((vid, root), f);
            }
        }
    }

    pub(super) fn view_slot(&self, arena: &Arena, mut value: ExprId, root: VarId, sc: &SCtx, st: &State) -> Option<usize> {
        // A subslice stays in its base allocation, including through a named view.
        while let Expr::Slice { base, .. } = arena.get_expr(value).0
            && self.is_ty(*base, |t| matches!(t, Ty::Str | Ty::Bytes | Ty::Slice { .. })) {
            value = *base;
        }
        if let Some(v) = self.view_source(arena, value, sc) { return st.fields.get(&(v, root)).copied(); }
        if self.cursor_view(arena, value, root, sc) { return Some(cursor::VIEW); }
        let base = match arena.get_expr(value).0 {
            Expr::AddrOf(i) => return self.parameter_row(arena, *i, sc, st).and_then(|(v, f)| (root == v).then_some(f)),
            Expr::Slice { base, .. } => *base,
            Expr::Call { args, .. } if args.is_empty() => {
                let Some(ExprRes::MethodCall { recv, func }) = self.expr_res.get(&value) else { return None };
                if !matches!(self.fns[func.0 as usize].name.as_str(), "as_str" | "as_slice") { return None; }
                *recv
            }
            _ => return None,
        };
        // usize::MAX denotes the complete allocation of a standalone Buf or Vec.
        let pair = match self.expr_res.get(&base) {
            Some(ExprRes::Local(n)) if self.scalar_storage(base) => sc.lookup(n).map(|v| (v, usize::MAX)),
            _ => self.inline_field(arena, base, sc, st, false),
        };
        pair.and_then(|(src, field)| (src == root).then_some(field))
    }

    pub(super) fn vec_has_mut_ptr(&self, ty: TyId) -> bool {
        self.vec_buf_elem(ty).is_some_and(|(_, _, elem)|
            super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), elem, &mut Vec::new()))
    }

    // A stored pointer parameter can lack local borrow edges.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn retain_vec_param(&self, arena: &Arena, mut dst: ExprId, v: VarId, src: ExprId, sum: &super::safety_sum::SafetySummaries, sc: &SCtx, st: &mut State) {
        let ptr = loop {
            let ty = self.expr_ty[dst.0 as usize];
            if ty != NO_TY && let Some((_, ptr, _)) = self.vec_buf_elem(ty) { break ptr; }
            let (Expr::Field { base, .. } | Expr::Index { base, .. }) = arena.get_expr(dst).0 else { return };
            dst = *base;
        };
        if !super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), self.expr_ty[src.0 as usize], &mut Vec::new())
            || !self.is_param_alias_expr(arena, src, sum, sc, st) { return; }
        if st.retained.insert(v) && ptr && let Some(owners) = st.borrows.get(&v) { st.retained.extend(owners); }
        if !self.vec_has_mut_ptr(self.expr_ty[dst.0 as usize]) || !self.is_ty(src, |t| matches!(t, Ty::Struct(_))) { return; }
        self.store_origins(arena, src, v, sum, sc, st);
    }

    // A destructor can write through the parameter stored inside an element.
    pub(super) fn drop_retained(&self, st: &mut State, vid: VarId, ty: TyId, sum: &super::safety_sum::SafetySummaries, site: Option<Span>) {
        if (st.param_alias.contains(&vid) || st.retained_param(vid)) && ty != NO_TY
            && self.vec_buf_elem(ty).is_some_and(|(_, _, elem)| sum.is_owning_ty(&self.types, elem)) {
            st.invalidate_param_views(Some(vid), site);
            if st.retained.contains(&vid) && let Some(saved) = st.borrows.get(&vid) {
                for (&src, roots) in &st.borrows {
                    if src != vid && !roots.is_disjoint(saved) {
                        super::safety_state::record_invalidation(&mut st.invalidated, src, vid, site);
                    }
                }
            }
        }
    }

    // The callee keeps a view of the source. A pointer parameter can itself name the owner.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn retain_arg(&mut self, arena: &Arena, id: ExprId, dst: ExprId, root: Option<VarId>, src: ExprId, owners: &OwnerPair, sum: &super::safety_sum::SafetySummaries, sc: &mut SCtx, st: &mut State) {
        self.share_store((arena, sum), dst, root, sc, st, owners);
        if let Some(v) = root {
            st.add_owners(v, owners);
            self.retain_slot(arena, dst, v, src, sum, sc, st);
            self.retain_vec_param(arena, dst, v, src, sum, sc, st);
        }
        // A pointer field names separate storage, even when its containing record is local.
        if self.is_ty(dst, |t| matches!(t, Ty::Ptr { .. })) && !self.is_local_expr(dst) { return; }
        if !self.is_ty(src, |t| matches!(t, Ty::Ptr { inner, .. } if sum.is_owning_ty(&self.types, *inner))) { return; }
        let Some((sid, _)) = self.types.struct_id_of(self.expr_ty[src.0 as usize]) else { return };
        if sum.has_ar[sid.0 as usize] { return; }
        let Some(v) = root.or_else(|| self.pointer_root(arena, dst, sc)) else { return };
        if root.is_none() { st.add_owners(v, owners); }
        if !sc.in_trust && owners.0.contains(&v)
            && let Expr::AddrOf(inner) = arena.get_expr(src).0 && self.pointer_root(arena, *inner, sc) == Some(v)
        {
            self.emit_e132(sc, id.0, arena.get_expr(id).1, format!("cannot store a borrow of '{}' into itself", sc.name_of(v)));
        }
        if let Some(ExprRes::Local(name)) = self.expr_res.get(&src)
            && let Some(owner) = sc.lookup(name) && sc.params.contains_key(&owner) && owner != v
        {
            st.independent.remove(&v);
            st.borrows.entry(v).or_default().insert(owner);
        }
    }
}
