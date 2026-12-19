//! Projection information for a borrow directly into a local's inline Buf or numeric Vec.
use super::{fx::{FxSet, NO_TY}, safety_sum::SafetySummaries};
use super::collect::Checker;
use super::safety_state::{OwnerPair, SCtx, State, VarId};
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

    /// A join can retain a field only if all incoming borrows from that root agree.
    pub(super) fn merge_fields(&mut self, other: &Self) {
        self.param_views |= other.param_views;
        for &p in &other.pointers { if !self.pointers.contains(&p) { self.pointers.push(p); } }
        self.independent.retain(|v, mask| {
            *mask &= other.independent.get(v).copied().unwrap_or(0);
            *mask != 0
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
        let scalar = self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. }))
            && self.is_ty(id, |t| matches!(t, Ty::Int { .. } | Ty::Bool | Ty::Float { .. }));
        (scalar || (self.is_ty(*base, |t| matches!(t, Ty::Struct(_))) && self.scalar_storage(id))).then_some((root, field))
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
            sc.lookup(name).and_then(|v| st.independent.get(&v)).is_some_and(|mask| mask & (1 << slot) != 0)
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
            if mask != 0 { st.independent.insert(vid, mask); }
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

// Preserve pointer fields separately from views. Mutating the pointee does
// not invalidate the wrapper itself, and different fields can point elsewhere.
impl Checker<'_> {
    #[allow(clippy::too_many_arguments)]
    fn pointer_arg(&self, arena: &Arena, sum: &SafetySummaries, sc: &SCtx, st: &mut State, vid: VarId, slot: usize, value: ExprId) {
        let ty = self.expr_ty[value.0 as usize];
        if ty == NO_TY || !matches!(self.types.get(ty), Ty::Ptr { inner, .. } if matches!(self.types.get(*inner), Ty::Struct(_)) && sum.is_owning_ty(&self.types, *inner)) { return; }
        if let Expr::Field { .. } = arena.get_expr(value).0 {
            let mut roots = FxSet::default();
            self.pointer_roots(arena, value, sc, st, &mut roots);
            for owner in roots {
                if !st.pointers.contains(&(vid, slot, owner)) { st.pointers.push((vid, slot, owner)); }
            }
            return;
        }
        let source = if let Expr::AddrOf(v) = arena.get_expr(value).0 { *v } else { value };
        let Some(ExprRes::Local(name)) = self.expr_res.get(&source) else { return };
        let Some(v) = sc.lookup(name) else { return };
        if (source != value || sc.params.contains_key(&v)) && !st.pointers.contains(&(vid, slot, v)) {
            st.pointers.push((vid, slot, v));
        }
        if source == value && let Some(bs) = st.borrows.get(&v) {
            for &owner in bs {
                let edge = (vid, slot, owner);
                if !st.pointers.contains(&edge) { st.pointers.push(edge); }
            }
        }
    }

    pub(super) fn bind_checked_value(&self, arena: &Arena, vid: VarId, value: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        self.bind_globals(arena, vid, value, sc, st);
        if !self.is_ty(value, |t| matches!(t, Ty::Struct(_))) { return; }
        if let Some(ExprRes::Local(n)) = self.expr_res.get(&value) && sc.lookup(n) == Some(vid) { return; }
        // Build with a temporary source so h=Holder{h.p} reads the old mapping.
        self.pointer_value(arena, (VarId::MAX, None), value, sum, sc, st);
        st.pointers.retain_mut(|e| {
            if e.0 == vid { return false; }
            if e.0 == VarId::MAX { e.0 = vid; }
            true
        });
    }

    pub(super) fn pointer_value(&self, arena: &Arena, dest: (VarId, Option<usize>), value: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        let ty = self.expr_ty[value.0 as usize];
        if ty == NO_TY { return; }
        let (vid, field) = dest;
        let si = match (self.types.get(ty), field) {
            (Ty::Struct(sid), None) => Some(&self.types.structs[sid.0 as usize]),
            (Ty::Ptr { .. }, Some(k)) => {
                if !matches!(arena.get_expr(value).0, Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Call { .. }) {
                    self.pointer_arg(arena, sum, sc, st, vid, k, value);
                    return;
                }
                None
            }
            _ => return,
        };
        let tail = |body: &[StmtId], st: &mut State| {
            if let Some(&last) = body.last() && let Stmt::Expr(v) = arena.get_stmt(last).0 {
                self.pointer_value(arena, dest, *v, sum, sc, st);
            }
        };
        match arena.get_expr(value).0 {
            Expr::StructLit { fields, .. } => for (i, f) in fields.iter().enumerate() {
                let slot = match &f.name { Some(n) => si.and_then(|s| s.field_index(n)), None => Some(i) };
                if let Some(k) = slot { self.pointer_value(arena, (vid, Some(k)), f.value, sum, sc, st); }
            },
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                tail(then_body, st);
                tail(else_body, st);
                for (_, _, b) in elifs { tail(b, st); }
            }
            Expr::MatchExpr { arms, .. } => for a in arms { tail(&a.body, st); },
            Expr::Call { args, .. } => {
                let Some(ExprRes::Fn(func) | ExprRes::MethodCall {func, ..}) = self.expr_res.get(&value) else { return };
                let fm = sum.fn_ret_borrows[func.0 as usize];
                if fm == 0 && args.len() < 64 { return; }
                for (i, arg) in args.iter().enumerate() {
                    let pi = self.call_arg_order.get(&value).and_then(|o| o.get(i).copied()).unwrap_or(i);
                    if pi < 63 && fm & (1 << (pi+1)) == 0 { continue; }
                    if !self.is_ty(arg.value, |t| matches!(t, Ty::Ptr { .. })) { continue; }
                    let at = self.expr_ty[arg.value.0 as usize];
                    if let Some(si) = si {
                        for (slot, f) in si.fields.iter().enumerate() {
                            if f.ty == at { self.pointer_value(arena, (vid, Some(slot)), arg.value, sum, sc, st); }
                        }
                    } else if ty == at { self.pointer_value(arena, dest, arg.value, sum, sc, st); }
                }
            }
            Expr::Ident(name) if self.is_local_expr(value) => if let Some(v) = sc.lookup(name) {
                for i in 0..st.pointers.len() {
                    let (from, field, owner) = st.pointers[i];
                    if from == v && !st.pointers.contains(&(vid, field, owner)) { st.pointers.push((vid, field, owner)); }
                }
            },
            _ => {}
        }
    }

    pub(super) fn pointer_field(&self, arena: &Arena, id: ExprId, sc: &SCtx) -> Option<(VarId, usize, bool)> {
        let Expr::Field { base, .. } = arena.get_expr(id).0 else { return None };
        let Some(&ExprRes::FieldAccess(_, slot)) = self.expr_res.get(&id) else { return None };
        let mut root = *base;
        while let Expr::Deref(next) = arena.get_expr(root).0 { root = *next; }
        let Some(ExprRes::Local(name)) = self.expr_res.get(&root) else { return None };
        if !self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) { return None; }
        Some((sc.lookup(name)?, slot, self.is_ty(root, |t| matches!(t, Ty::Ptr { .. }))))
    }

    pub(super) fn write_pointer(&self, arena: &Arena, target: ExprId, val: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        let Some((mut vid, slot, ptr)) = self.pointer_field(arena, target, sc) else { return };
        if ptr && let Some(owners) = st.borrows.get(&vid)
        {
            let mut wrappers = owners.iter().copied().filter(|&owner| st.pointers.iter().any(|e| e.0 == owner));
            let first = wrappers.next();
            if wrappers.next().is_some() || (first.is_none() && owners.len() > 1) {
                for v in owners.clone() { self.pointer_value(arena, (v, Some(slot)), val, sum, sc, st); }
                return;
            }
            if let Some(v) = first.or_else(|| owners.iter().copied().next()) { vid = v; }
        }
        self.pointer_value(arena, (VarId::MAX, Some(slot)), val, sum, sc, st);
        st.pointers.retain_mut(|e| {
            if e.0 == vid && e.1 == slot { return false; }
            if e.0 == VarId::MAX { e.0 = vid; }
            true
        });
    }

    pub(super) fn pointer_roots(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State, out: &mut FxSet<VarId>) {
        if st.pointers.is_empty() { return; }
        let Some((vid, slot, ptr)) = self.pointer_field(arena, id, sc) else { return };
        for &(from, field, owner) in &st.pointers {
            if field == slot && (from == vid || ptr && st.borrows.get(&vid).is_some_and(|bs| bs.contains(&from))) { out.insert(owner); }
        }
    }

    // A forwarding body that only calls h.field.method() can mutate one slot.
    fn forwarded_slot(&self, arena: &Arena, f: FnId, pi: usize) -> Option<usize> {
        let (fid, _, req, ens, body) = self.fn_bodies.get(f.0 as usize)?;
        if *fid != f || !req.is_empty() || !ens.is_empty() || body.len() != 1 { return None; }
        let (Stmt::Expr(call) | Stmt::Return(Some(call))) = arena.get_stmt(body[0]).0 else { return None };
        let ExprRes::MethodCall {recv, func} = self.expr_res.get(call)? else { return None };
        if !self.fns[func.0 as usize].params.is_empty() { return None; }
        let Expr::Field {base, ..} = arena.get_expr(*recv).0 else { return None };
        let ExprRes::FieldAccess(_, slot) = self.expr_res.get(recv)? else { return None };
        let ExprRes::Local(name) = self.expr_res.get(base)? else { return None };
        (*name == self.fns[f.0 as usize].params.get(pi)?.0).then_some(*slot)
    }

    // A mutation through a value argument acts on its pointers.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn mutate_wrapper(&mut self, arena: &Arena, id: ExprId, f: FnId, pi: usize, key: u32, span: Span, sc: &mut SCtx, st: &mut State) {
        if !self.is_ty(id, |t| matches!(t, Ty::Struct(_))) { return; }
        if let Some(ExprRes::Local(n)) = self.expr_res.get(&id) && let Some(v) = sc.lookup(n) {
            let slot = self.forwarded_slot(arena, f, pi);
            for i in 0..st.pointers.len() {
                let (src, field, owner) = st.pointers[i];
                if src == v && slot.is_none_or(|k| k == field) {
                    self.invalidate_owner(sc, st, owner, None, key, span);
                    self.invalidate_arena_owner(st, owner, None);
                }
            }
        }
    }
}
