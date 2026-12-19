//! Projection information for a borrow directly into a local's inline Buf or numeric Vec.
use super::fx::NO_TY;
use super::safety_borrow::{PlaceBorrow, PlaceKey};
use super::safety_state::paths_overlap;
use super::safety_sum::SafetySummaries;
use super::collect::Checker;
use super::safety_state::{OwnerPair, SCtx, State, Storage, VarId};
use super::*;

// Distinct from direct fields and standalone buffers. This projection may
// survive a scalar sibling write but never moves with a copied pointer.
pub(super) const PARAM_VEC: usize = usize::MAX - 1;

impl State {
    // Stop proving disjointness on an indirect write. If the proof was already
    // used, even a derived view that lost its projection must be invalidated.
    pub(super) fn invalidate_param_views(&mut self, owner: Option<VarId>) {
        if self.param_views == 0 && self.fields.is_empty() { return; }
        let mut active = self.param_views;
        self.fields.retain(|&(_, root), field| {
            if *field != PARAM_VEC { return true; }
            if root < 64 && owner.is_some_and(|v| self.param_alias.contains(&v)) { active |= 1 << root; }
            false
        });
        if active == 0 { return; }
        for (&src, roots) in &self.borrows {
            if Some(src) == owner { continue; }
            if let Some(&root) = roots.iter().find(|&&r| r < 64 && active & (1 << r) != 0) {
                self.invalidated.insert(src, owner.unwrap_or(root));
            }
        }
    }

    pub(super) fn add_owners(&mut self, vid: VarId, owners: &OwnerPair) {
        if !owners.0.is_empty() || !owners.1.is_empty() { self.independent.remove(&vid); }
        if !self.fields.is_empty() { for &o in &owners.0 { self.fields.remove(&(vid, o)); } }
        if !owners.0.is_empty() { self.borrows.entry(vid).or_default().extend(owners.0.iter().copied()); }
        if !owners.1.is_empty() { self.arena_borrows.entry(vid).or_default().extend(owners.1.iter().copied()); }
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
        self.param_views |= other.param_views;
        for p in &other.pointers { if !self.pointers.contains(p) { self.pointers.push(p.clone()); } }
        self.independent.retain(|v, info| {
            let Some(b) = other.independent.get(v) else { return false };
            info.mask &= b.mask;
            info.isolated &= b.isolated;
            info.mask != 0
        });
        if self.fields.is_empty() && other.fields.is_empty() { return; }
        self.fields.retain(|&(v, root), field| {
            !other.borrows.get(&v).is_some_and(|s| s.contains(&root))
                || other.fields.get(&(v, root)) == Some(field)
        });
        for (&(v, root), &field) in &other.fields {
            if !self.borrows.get(&v).is_some_and(|s| s.contains(&root)) {
                self.fields.insert((v, root), field);
            }
        }
    }
}

impl Checker<'_> {
    fn flat_record(&self, elem: TyId) -> bool {
        if elem == NO_TY { return false; }
        let Ty::Struct(sid) = *self.types.get(elem) else { return false };
        self.types.structs[sid.0 as usize].fields.iter().all(|f|
            f.ty != NO_TY && matches!(self.types.get(f.ty), Ty::Int { .. } | Ty::Bool | Ty::Float { .. } | Ty::Str)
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

    pub(super) fn invalidate_storage(&self, arena: &Arena, sum: &super::safety_sum::SafetySummaries, sc: &SCtx, st: &mut State, id: ExprId) {
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY || st.arena_borrows.is_empty() { return; }
        let Some((sid, ptr)) = self.types.struct_id_of(ty) else { return };
        if !self.has_indexed_views(sid) || !self.has_byte_storage(sid, &mut 64) { return; }
        if !ptr && let Some(ExprRes::Local(n)) = self.expr_res.get(&id) && let Some(v) = sc.lookup(n) {
            self.invalidate_arena_owner(st, v, None);
        } else { self.invalidate_target_arena(arena, sum, sc, st, id); }
    }

    pub(super) fn returned_view(&self, id: ExprId, arg: ExprId) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        let at = self.expr_ty[arg.0 as usize];
        (ty == self.types.str_ || self.flat_record(ty)) && at != NO_TY
            && self.types.struct_id_of(at).is_some_and(|(s, p)| p && self.has_indexed_views(s))
    }

    // An indexed copy can outlive the vector allocation. Keep the aggregate alive
    // for its strings, and track ordinary mutations for mutable or nested payloads.
    pub(super) fn index_owners(&self, arena: &Arena, base: ExprId, sum: &super::safety_sum::SafetySummaries, sc: &SCtx, st: &State, out: &mut OwnerPair) {
        let ty = self.expr_ty[base.0 as usize];
        if ty != NO_TY && let Some((_, _, elem)) = self.vec_buf_elem(ty)
            && let Some(ExprRes::FieldAccess(sid, _) | ExprRes::SelfField(sid, _)) = self.expr_res.get(&base)
        {
            // A pointer taken from arena storage depends on its lifetime, not on other allocations.
            let arena_ptr = elem != NO_TY && matches!(self.types.get(elem), Ty::Ptr { .. })
                && sum.is_ar.get(sid.0 as usize) == Some(&true);
            let strong = !arena_ptr && elem != self.types.str_ && !self.flat_record(elem);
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

    fn parameter_view(&self, arena: &Arena, value: ExprId, root: VarId, sc: &SCtx, st: &State) -> Option<usize> {
        let Expr::Index { base, .. } = arena.get_expr(value).0 else { return None };
        let ty = self.expr_ty[base.0 as usize];
        if ty == NO_TY { return None; }
        let (_, false, elem) = self.vec_buf_elem(ty)? else { return None };
        if !self.flat_record(elem) { return None; }
        let mut cur = *base;
        while let Expr::Field { base, .. } = arena.get_expr(cur).0 {
            if !matches!(self.expr_res.get(&cur), Some(ExprRes::FieldAccess(..))) { return None; }
            cur = *base;
        }
        (self.parameter_root(cur, sc, st)? == root).then_some(PARAM_VEC)
    }

    /// Scalar fields and inline numeric buffers have no mutable interior alias.
    pub(super) fn inline_field(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State) -> Option<(VarId, usize)> {
        let Expr::Field { base, .. } = arena.get_expr(id).0 else { return None };
        let Some(&ExprRes::FieldAccess(_, field)) = self.expr_res.get(&id) else { return None };
        let Some(ExprRes::Local(name)) = self.expr_res.get(base) else { return None };
        let root = sc.lookup(name)?;
        if st.borrows.contains_key(&root) || st.arena_borrows.contains_key(&root) || st.glob_alias.contains_key(&root) {
            return None;
        }
        let distinct = self.is_ty(*base, |t| match *t {
            Ty::Struct(_) => self.scalar_storage(id),
            Ty::Ptr { inner, .. } => self.is_ty(id, |t| matches!(t, Ty::Int { .. } | Ty::Bool | Ty::Float { .. }))
                || (self.scalar_storage(id) && self.parameter_root(*base, sc, st).is_some() && self.isolated_storage(inner, &mut 32)),
            _ => false,
        });
        distinct.then_some((root, field))
    }

    // A sibling can contain a view into this field. Restrict this proof to
    // scalars, numeric storage and inline records containing only those.
    fn isolated_storage(&self, ty: TyId, budget: &mut u8) -> bool {
        if ty == NO_TY || *budget == 0 { return false; }
        *budget -= 1;
        match *self.types.get(ty) {
            Ty::Int { .. } | Ty::Bool | Ty::Float { .. } => true,
            Ty::Struct(sid) => {
                if let Some((_, _, elem)) = self.vec_buf_elem(ty) {
                    return elem != NO_TY && matches!(self.types.get(elem), Ty::Int { .. } | Ty::Bool | Ty::Float { .. });
                }
                self.types.structs[sid.0 as usize].fields.iter().all(|f| self.isolated_storage(f.ty, budget))
            }
            _ => false,
        }
    }

    fn scalar_storage(&self, id: ExprId) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        ty != NO_TY && self.vec_buf_elem(ty).is_some_and(|(_, ptr, elem)| {
            !ptr && matches!(self.types.get(elem), Ty::Int { .. } | Ty::Bool | Ty::Float { .. })
        })
    }

    /// A plain move to a fresh binding preserves a Buf/Vec allocation. Re-root
    /// its direct views before consume_place invalidates all remaining borrows.
    pub(super) fn move_views(&self, sc: &mut SCtx, st: &mut State, value: ExprId, ty: TyId, key: (u32, u32), name: &str) {
        if st.fields.is_empty() || self.expr_ty[value.0 as usize] != ty { return; }
        let Some(ExprRes::Local(n)) = self.expr_res.get(&value) else { return };
        let Some(src) = sc.lookup(n) else { return };
        let mut transfers = Vec::new();
        st.fields.retain(|&(v, owner), field| {
            if owner != src || *field == PARAM_VEC || v as usize >= sc.vid_name.len() { return true; }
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
            if let Some(f) = self.view_slot(arena, value, root, sc, st) {
                st.fields.insert((vid, root), f);
            }
        }
    }

    pub(super) fn view_slot(&self, arena: &Arena, value: ExprId, root: VarId, sc: &SCtx, st: &State) -> Option<usize> {
        if let Some(ExprRes::Local(name)) = self.expr_res.get(&value) {
            return st.fields.get(&(sc.lookup(name)?, root)).copied();
        }
        let base = match arena.get_expr(value).0 {
            Expr::AddrOf(i) => return self.parameter_view(arena, *i, root, sc, st),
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
            _ => self.inline_field(arena, base, sc, st),
        };
        pair.and_then(|(src, field)| (src == root).then_some(field))
    }
}

impl Checker<'_> {
    // The callee keeps a view of the source. A pointer parameter can itself name the owner.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn retain_arg(&mut self, arena: &Arena, id: ExprId, dst: ExprId, root: Option<VarId>, src: ExprId, owners: &OwnerPair, sum: &super::safety_sum::SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if let Some(v) = root { st.add_owners(v, owners); }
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

impl Checker<'_> {
    // Distinct addresses of sibling fields can be passed together to a non-retaining helper.
    fn sibling_args(&self, (arena, sum, st): (&Arena, &SafetySummaries, &State), sc: &SCtx, id: ExprId, i: usize, j: usize) -> bool {
        let Some(ExprRes::Fn(fid)) = self.expr_res.get(&id) else { return false };
        let sig = &self.fns[fid.0 as usize];
        if sig.recv.is_some() || sig.recv_enum.is_some() || sig.params.len() >= 64 || !sum.fn_stores_arg[fid.0 as usize].is_empty() { return false; }
        let Expr::Call { args, .. } = arena.get_expr(id).0 else { return false };
        let field = |idx| {
            let arg: &CallArg = args.get(idx)?;
            let ty = self.expr_ty[arg.value.0 as usize];
            if ty == NO_TY { return None; }
            let Ty::Ptr {inner, ..} = *self.types.get(ty) else { return None };
            // Distinct inline addresses need not imply distinct stored pointers.
            if super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), inner, &mut Vec::new()) { return None; }
            let ExprRes::Local(name) = self.expr_res.get(&arg.value)? else { return None };
            sc.lookup(name)
        };
        matches!((field(i), field(j)), (Some(a), Some(b)) if st.separate_storage(a, b, false))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn report_aliasing(&mut self, id: ExprId, groups: &[Vec<PlaceBorrow>], muts: &[Vec<PlaceBorrow>], reads: &[Vec<PlaceKey>], arena_g: &[Vec<PlaceKey>], arena_slot: &[bool], check_pairs: bool, call: Option<(&Arena, &SafetySummaries, &State)>, sc: &mut SCtx, span: Span) {
        for i in 0..groups.len() {
            for j in 0..groups.len() {
                if i == j { continue; }
                let mut hit = if check_pairs && i < j {
                    groups[i].iter().find_map(|(r1, dn, p1, m1)| groups[j].iter().any(|(r2, _, p2, m2)| (*m1 || *m2) && r1 == r2 && paths_overlap(p1, p2)).then_some(dn.as_str()))
                } else { None };
                if hit.is_some() && call.is_some_and(|ctx| self.sibling_args(ctx, sc, id, i, j)) { hit = None; }
                if hit.is_none() && check_pairs && !arena_g[i].is_empty() && !arena_slot[j] {
                    hit = arena_g[i].iter().find_map(|(r1, dn, p1)| groups[j].iter().any(|(r2, _, p2, m2)| *m2 && r1 == r2 && paths_overlap(p1, p2)).then_some(dn.as_str()));
                }
                if hit.is_none() && !muts[j].is_empty() {
                    hit = muts[j].iter().find_map(|(r2, dn, p2, _)| (groups[i].iter().any(|(r1, _, p1, _)| r1 == r2 && paths_overlap(p1, p2)) && !call.is_some_and(|ctx| self.can_reserve(ctx, sc, id, i, j))
                        || reads[i].iter().any(|(r1, _, p1)| r1 == r2 && paths_overlap(p1, p2))
                        || arena_g[i].iter().any(|(r1, _, p1)| r1 == r2 && paths_overlap(p1, p2))).then_some(dn.as_str()));
                }
                if let Some(dn) = hit {
                    self.emit_e132(sc, id.0, span, format!("cannot borrow '{dn}' as mutable while also borrowed in the same call"));
                    return;
                }
            }
        }
    }
}
