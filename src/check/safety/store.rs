//! Indirect-store borrow/arena propagation and stack-escape tainting.
use super::*;

#[derive(Clone, Copy)]
enum Step { Deref, Slice }

fn has_const_view(types: &TypeArena, ty: TyId, seen: &mut Vec<TyId>) -> bool {
    if ty == NO_TY || seen.contains(&ty) { return false; }
    seen.push(ty);
    match *types.get(ty) {
        Ty::Str | Ty::Ptr { is_const: true, .. } => true,
        Ty::Opt(i) | Ty::Array { inner: i, .. } => has_const_view(types, i, seen),
        Ty::Struct(s) => types.structs[s.0 as usize].fields.iter().any(|f| has_const_view(types, f.ty, seen)),
        Ty::Enum(e) => types.enums[e.0 as usize].variants.iter().any(|v| v.fields.iter().any(|(_, ft, _)| has_const_view(types, *ft, seen))),
        _ => false,
    }
}

impl Checker<'_> {
    pub(in super::super) fn note_const_view(&self, vid: VarId, ty: TyId, st: &mut State) {
        if ty != NO_TY && has_const_view(&self.types, ty, &mut Vec::new()) { st.const_views.insert(vid); }
    }

    /// Keep only DAG-minimal targets in `cand` so a transitive owner `b0` (borrowed by `s`)
    /// is not conflated with the direct pointee `s` when `*p = rhs` updates `s`.
    fn direct_borrow_targets(st: &State, cand: &FxSet<VarId>) -> Vec<VarId> {
        let mut out = Vec::new();
        for &o in cand {
            if o & SLICE_PARAM != 0 { continue; }
            let shadowed = cand.iter().any(|&u| {
                u != o && (u & SLICE_PARAM == 0)
                    && st.borrows.get(&u).is_some_and(|bs| bs.contains(&o))
                    && !st.borrows.get(&o).is_some_and(|bs| bs.contains(&u))
            });
            if !shadowed { out.push(o); }
        }
        out
    }

    /// Resolve all local `VarId`s whose memory can be written through an indirect target
    /// (`*p`, `p.f`, `sl[i]`, `v.as_slice()[i]`, `**pp`), plus whether a deref reaches a param/global.
    pub(in super::super) fn indirect_store_targets(
        &self,
        arena: &Arena,
        target: ExprId,
        sum: &SafetySummaries,
        sc: &SCtx,
        st: &State,
    ) -> (Vec<VarId>, Option<&'static str>) {
        let mut steps = Vec::new();
        let mut cur = target;
        loop {
            match *arena.get_expr(cur).0 {
                Expr::Deref(b) => { steps.push(Step::Deref); cur = b; }
                Expr::Field { base, .. } => {
                    if self.is_ty(base, |t| matches!(t, Ty::Ptr { .. })) { steps.push(Step::Deref); }
                    cur = base;
                }
                Expr::Index { base, .. } => {
                    if self.is_ty(base, |t| matches!(t, Ty::Ptr { .. })) {
                        steps.push(Step::Deref);
                        cur = base;
                    } else if self.is_ty(base, |t| matches!(t, Ty::Slice(_) | Ty::Bytes)) {
                        steps.push(Step::Slice);
                        cur = Self::store_base(arena, base);
                    } else {
                        cur = base;
                    }
                }
                Expr::Slice { base, .. } => { steps.push(Step::Slice); cur = base; }
                Expr::Cast { inner, .. } | Expr::AddrOf(inner) | Expr::Try(inner) => cur = inner,
                _ => break,
            }
        }
        if steps.is_empty() { return (Vec::new(), None); }
        steps.reverse();
        let mut cur_vids: Vec<VarId> = Vec::new();
        let mut esc_kind: Option<&'static str> = None;
        let first_step = steps[0];
        if let Some(v) = self.local_root_vid(arena, cur, sc) {
            cur_vids.push(v);
        } else {
            let own = self.expr_owners(arena, cur, sum, sc, st).0;
            cur_vids = Self::direct_borrow_targets(st, &own);
            // Already resolved one level via expr_owners of the non-local expression (e.g. v.as_slice()).
            steps.remove(0);
            if cur_vids.is_empty() && matches!(first_step, Step::Deref | Step::Slice) {
                if self.is_param_alias_expr(arena, cur, sum, sc, st) { esc_kind = Some("dereferenced parameter"); }
                let mut gs = FxSet::default();
                self.expr_globals(arena, cur, sc, st, &mut gs);
                if !gs.is_empty() { esc_kind = Some("global variable"); }
            }
        }
        for step in steps {
            let mut next = FxSet::default();
            for &v in &cur_vids {
                if let Some(bs) = st.borrows.get(&v) { next.extend(bs.iter().copied()); }
                let has_local = next.iter().any(|&o| o & SLICE_PARAM == 0);
                if !has_local {
                    if st.glob_alias.contains_key(&v) { esc_kind = Some("global variable"); }
                    else if sc.params.get(&v) == Some(&true) || st.param_alias.contains(&v) {
                        esc_kind = Some("dereferenced parameter");
                    } else if matches!(step, Step::Slice) {
                        next.insert(v);
                    }
                }
            }
            cur_vids = Self::direct_borrow_targets(st, &next);
        }
        (cur_vids, esc_kind)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn store_indirect_owners(
        &self,
        arena: &Arena,
        target: ExprId,
        dst: Option<VarId>,
        sum: &SafetySummaries,
        sc: &SCtx,
        st: &mut State,
        own: &OwnerPair,
    ) {
        if own.0.is_empty() && own.1.is_empty() { return; }
        let (targets, _) = self.indirect_store_targets(arena, target, sum, sc, st);
        for v in targets {
            if Some(v) == dst || own.0.contains(&v) || own.1.contains(&v) { continue; }
            st.add_owners(v, own);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn taint_assign_escape(
        &mut self,
        arena: &Arena,
        target: ExprId,
        value: ExprId,
        sum: &SafetySummaries,
        sc: &mut SCtx,
        st: &mut State,
    ) {
        if self.is_escape_expr_ty(target)
            && let Some(kind) = self.escape_store_target(arena, target, sum, sc, st, false)
        {
            self.emit_e122(sc, arena.get_expr(value).1, format!("cannot store reference to local stack variable into {kind} (dangling pointer)"));
            return;
        }
        if let Some(root) = self.local_root_vid(arena, target, sc) {
            st.alias.insert(root);
        }
        if !self.is_escape_expr_ty(target) { return; }
        let (targets, esc) = self.indirect_store_targets(arena, target, sum, sc, st);
        if targets.is_empty() && let Some(kind) = esc {
            self.emit_e122(sc, arena.get_expr(value).1, format!("cannot store reference to local stack variable into {kind} (dangling pointer)"));
            return;
        }
        for v in targets { st.alias.insert(v); }
    }

    pub(in super::super) fn taint_local_targets(
        &self,
        arena: &Arena,
        target: ExprId,
        sum: &SafetySummaries,
        sc: &SCtx,
        st: &mut State,
    ) {
        if let Some(r) = self.local_root_vid(arena, target, sc) {
            st.alias.insert(r);
            if self.is_ty(target, |t| matches!(t, Ty::Ptr { .. } | Ty::Slice(_) | Ty::Bytes))
                && let Some(bs) = st.borrows.get(&r)
            {
                for v in Self::direct_borrow_targets(st, bs) { st.alias.insert(v); }
            }
            return;
        }
        let (targets, _) = self.indirect_store_targets(arena, target, sum, sc, st);
        for v in targets { st.alias.insert(v); }
    }
}
