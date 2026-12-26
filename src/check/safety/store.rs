//! Indirect-store borrow/arena propagation and stack-escape tainting.
use super::*;

#[derive(Clone, Copy)]
enum Step { Deref, Slice }

// Mutable descriptors can carry immutable payloads without freezing the descriptor table.
const INDIRECT_VIEW: VarId = 1 << 31;

fn has_const_view(types: &TypeArena, ty: TyId, seen: &mut Vec<TyId>, indirect: bool) -> bool {
    if ty == NO_TY || seen.contains(&ty) { return false; }
    seen.push(ty);
    match *types.get(ty) {
        Ty::Str | Ty::Ptr { is_const: true, .. } | Ty::Slice { is_const: true, .. } => true,
        Ty::Slice { inner: i, .. } | Ty::Ptr { inner: i, .. } if indirect => has_const_view(types, i, seen, true),
        Ty::Opt(i) | Ty::Array { inner: i, .. } => has_const_view(types, i, seen, indirect),
        Ty::Struct(s) => types.structs[s.0 as usize].fields.iter().any(|f| has_const_view(types, f.ty, seen, indirect)),
        Ty::Enum(e) => types.enums[e.0 as usize].variants.iter().any(|v| v.fields.iter().any(|(_, ft, _)| has_const_view(types, *ft, seen, indirect))),
        _ => false,
    }
}

impl State {
    pub(in super::super) fn reads_const_view(&self, vid: VarId, owner: VarId) -> bool {
        self.const_views.contains(&vid) || owner & ROW_TABLE == 0 && self.const_views.contains(&(vid | INDIRECT_VIEW))
    }

    pub(in super::super) fn add_owners(&mut self, vid: VarId, owners: &OwnerPair) {
        if !owners.0.is_empty() || !owners.1.is_empty() { self.independent.remove(&vid); }
        if !self.inherited.is_empty() { for &o in &owners.0 { self.inherited.remove(&(vid, o)); } }
        if !self.fields.is_empty() { for &o in &owners.0 { self.fields.remove(&(vid, o)); } }
        if !owners.0.is_empty() { self.borrows.entry(vid).or_default().extend(owners.0.iter().copied()); }
        if !owners.1.is_empty() { self.arena_borrows.entry(vid).or_default().extend(owners.1.iter().copied()); }
    }

    /// A dependency inherited from a pointee is a lifetime constraint, not another address.
    pub(in super::super) fn merge_inherited(&mut self, other: &Self) {
        self.inherited.retain(|&(v, root)| {
            other.inherited.contains(&(v, root)) || !other.borrows.get(&v).is_some_and(|s| s.contains(&root))
        });
        for &(v, root) in &other.inherited {
            if !self.borrows.get(&v).is_some_and(|s| s.contains(&root)) {
                self.inherited.insert((v, root));
            }
        }
    }
}

impl Checker<'_> {
    // Snapshot both kinds of edges together, before arm-local names go out of scope.
    pub(in super::super) fn save_tail_owners(&self, arena: &Arena, id: ExprId, owners: OwnerPair, sum: &SafetySummaries, sc: &mut SCtx, st: &State) {
        let mut via = FxSet::default();
        if !owners.0.is_empty() && (self.is_ty(id, |t| matches!(t, Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Iface(_) | Ty::Closure { .. }))
            || self.is_wrapper_target(self.expr_ty[id.0 as usize]))
        {
            for &r in &owners.0 {
                if self.inherited_owner(arena, id, sum, sc, st, r) { via.insert(r); }
            }
        }
        sc.tail_owners.insert(id, (owners, via));
    }
}

impl Checker<'_> {
    pub(in super::super) fn note_const_view(&self, vid: VarId, ty: TyId, st: &mut State) {
        if ty == NO_TY || st.const_views.contains(&vid) { return; }
        match self.types.get(ty) {
            Ty::Str | Ty::Ptr { is_const: true, .. } | Ty::Slice { is_const: true, .. } => { st.const_views.insert(vid); return; }
            Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Struct(_) | Ty::Enum(_) | Ty::Array { .. } | Ty::Opt(_) => {}
            _ => return,
        }
        let mut seen = Vec::new();
        if has_const_view(&self.types, ty, &mut seen, false) { st.const_views.insert(vid); return; }
        seen.clear();
        if has_const_view(&self.types, ty, &mut seen, true) { st.const_views.insert(vid | INDIRECT_VIEW); }
    }

    /// Resolve all local `VarId`s whose memory can be written through an indirect target
    /// (`*p`, `p.f`, `sl[i]`, `v.as_slice()[i]`, `**pp`), plus whether a deref reaches a param/global.
    fn indirect_store_chain(&self, arena: &Arena, target: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> (Vec<VarId>, Vec<VarId>, Option<&'static str>) {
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
                    } else if self.is_ty(base, |t| matches!(t, Ty::Slice { .. } | Ty::Bytes)) {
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
        if steps.is_empty() { return (Vec::new(), Vec::new(), None); }
        steps.reverse();
        let mut cur_vids: Vec<VarId> = Vec::new();
        let mut esc_kind: Option<&'static str> = None;
        let first_step = steps[0];
        if let Some(v) = self.local_root_vid(arena, cur, sc) {
            cur_vids.push(v);
        } else {
            let own = self.expr_owners(arena, cur, sum, sc, st).0;
            for v in own {
                if super::globals::is_global_owner(v) { esc_kind = Some("global variable"); }
                else if v & SLICE_PARAM == 0 { cur_vids.push(v); }
            }
            // Already resolved one level via expr_owners of the non-local expression (e.g. v.as_slice()).
            steps.remove(0);
            if cur_vids.is_empty() && matches!(first_step, Step::Deref | Step::Slice) {
                if self.is_param_alias_expr(arena, cur, sum, sc, st) { esc_kind = Some("dereferenced parameter"); }
                let mut gs = FxSet::default();
                self.expr_globals(arena, cur, sc, st, &mut gs);
                if !gs.is_empty() { esc_kind = Some("global variable"); }
            }
        }
        let mut chain = Vec::new();
        for step in steps {
            let mut next = FxSet::default();
            for &v in &cur_vids {
                let mut has_local = false;
                if let Some(bs) = st.borrows.get(&v) {
                    for &o in bs {
                        if super::globals::is_global_owner(o) { esc_kind = Some("global variable"); }
                        else if o & SLICE_PARAM == 0 && !st.inherited.contains(&(v, o)) {
                            next.insert(o);
                            has_local = true;
                        }
                    }
                }
                if !has_local {
                    if st.glob_alias.contains_key(&v) { esc_kind = Some("global variable"); }
                    else if sc.is_esc_param(v) || st.param_alias.contains(&v) {
                        esc_kind = Some("dereferenced parameter");
                    } else if matches!(step, Step::Slice) {
                        next.insert(v);
                    }
                }
            }
            chain.extend(cur_vids.iter().copied());
            cur_vids.clear();
            cur_vids.extend(next);
        }
        (cur_vids, chain, esc_kind)
    }

    pub(in super::super) fn indirect_store_targets(&self, arena: &Arena, target: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> (Vec<VarId>, Option<&'static str>) {
        let (tgts, _, esc) = self.indirect_store_chain(arena, target, sum, sc, st);
        (tgts, esc)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn store_indirect_owners(&self, arena: &Arena, target: ExprId, dst: Option<VarId>, sum: &SafetySummaries, sc: &SCtx, st: &mut State, own: &OwnerPair) {
        if own.0.is_empty() && own.1.is_empty() { return; }
        let (tgts, chain, _) = self.indirect_store_chain(arena, target, sum, sc, st);
        for &v in &tgts { if Some(v) != dst { Self::add_owners_other(st, v, own, None); } }
        if !own.1.is_empty() {
            for v in chain {
                if Some(v) == dst || tgts.contains(&v) || sc.params.contains_key(&v) { continue; }
                for &o in &own.1 { if o != v { st.arena_borrows.entry(v).or_default().insert(o); } }
            }
        }
    }

    // Replacing a string in a flat record cannot mutate its backing buffer.
    // Check the original argument, before peeling an address or a projection.
    pub(in super::super) fn writes_view_record(&self, sum: &SafetySummaries, st: &State, arg: ExprId) -> bool {
        !st.inherited.is_empty() && self.is_local_expr(arg) && self.view_record_ptr(sum, arg)
    }

    pub(in super::super) fn view_record_ptr(&self, sum: &SafetySummaries, arg: ExprId) -> bool {
        self.is_ty(arg, |t| matches!(t, Ty::Ptr { inner, is_const: false }
            if *inner != NO_TY && matches!(self.types.get(*inner), Ty::Struct(_))
            && self.copied_row(*inner) && self.shared_views(sum, *inner)))
    }

    // Apply the union of all possible targets' store rows. Only direct pointees of a
    // receiver or mutable argument are written, never their inherited dependencies.
    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn indirect_stores(&mut self, arena: &Arena, id: ExprId, recv: Option<ExprId>, args: &[CallArg], ord: Option<&[usize]>, owners: &[OwnerPair], rows: &[u64], sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if owners.is_empty() || rows.is_empty() && args.len() < 63 { return; }
        let Expr::Call { callee, .. } = *arena.get_expr(id).0 else { return };
        let limit = if self.is_ty(callee, |t| matches!(t, Ty::Closure { .. })) { 63 } else { 64 };
        // The receiver snapshot follows the explicit arguments and represents slot 0.
        let slot = |i: usize| match args.get(i) {
            Some(arg) => (ord.and_then(|o| o.get(i)).copied().unwrap_or(i) + 1, arg.value),
            None => (0, recv.unwrap()),
        };
        for (di, origins) in owners.iter().enumerate() {
            let (d, target) = slot(di);
            let row = if d >= limit { u64::MAX } else { rows.get(d).copied().unwrap_or(0) };
            if row == 0 && args.len() < limit { continue; }
            if d != 0 {
                let Some(ty) = self.call_param_type(callee, self.expr_res.get(&id), d - 1) else { continue };
                if !matches!(self.types.get(ty), Ty::Ptr { .. } | Ty::Slice { .. })
                    || !can_store_escape(&self.types, self.mod_meta(), ty, &mut Vec::new())
                {
                    if self.is_wrapper_target(ty) {
                        for (si, own) in owners.iter().enumerate() {
                            let (s, src) = slot(si);
                            if d != s && (s >= limit || row & (1 << s) != 0) { self.check_temporary_view(arena, src, sum, sc); self.retain_wrapper(arena, target, own, sum, sc, st); }
                        }
                    }
                    continue;
                }
            }
            let base = Self::store_base(arena, peel_casts(arena, target));
            let place = if let Expr::AddrOf(p) = *arena.get_expr(base).0 { p } else { base };
            let root = self.local_root_vid(arena, place, sc);
            let mut through = Vec::new();
            if place == base || root.is_none() {
                through.extend(origins.0.iter().copied().filter(|&v| v & SLICE_PARAM == 0 && !super::globals::is_global_owner(v) && !root.is_some_and(|r| st.inherited.contains(&(r, v)))));
            }
            let wrap_pl = self.is_wrapper_target(self.expr_ty[place.0 as usize])
                || self.is_ty(target, |t| matches!(t, Ty::Ptr { inner, .. } | Ty::Slice { inner, .. } if self.is_writable_field(*inner)));
            for (si, own) in owners.iter().enumerate() {
                let (s, src) = slot(si);
                if d == s || s < limit && row & (1 << s) == 0 { continue; }
                self.check_temporary_view(arena, src, sum, sc); self.retain_through(arena, id, (place, root, &through), (src, own, None), sum, sc, st);
                if wrap_pl { self.retain_wrapper(arena, place, own, sum, sc, st); }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn retain_through(
        &mut self, arena: &Arena, id: ExprId,
        (place, root, through): (ExprId, Option<VarId>, &[VarId]),
        (src, own, skip): (ExprId, &OwnerPair, Option<VarId>),
        sum: &SafetySummaries, sc: &mut SCtx, st: &mut State,
    ) {
        let projected = !through.is_empty() && matches!(self.expr_res.get(&id), Some(ExprRes::Fn(_) | ExprRes::MethodCall { .. }))
            && matches!(self.expr_res.get(&peel_casts(arena, place)), Some(ExprRes::FieldAccess(..)));
        for &v in through {
            let ptr_param = sc.params.contains_key(&v);
            Self::add_owners_other(st, v, own, if projected { skip } else { None });
            if ptr_param {
                for &o in &own.0 { if o != v && !through.contains(&o) { st.inherited.insert((v, o)); } }
            }
        }
        self.retain_arg(arena, id, place, root, src, own, sum, sc, st);
        if !through.is_empty() && let Some(r) = root {
            for &v in &own.0 { if !through.contains(&v) { st.inherited.insert((r, v)); } }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn taint_assign_escape(&mut self, arena: &Arena, target: ExprId, value: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if self.is_escape_expr_ty(target)
            && let Some(kind) = self.escape_store_target(arena, target, sum, sc, st, false)
        {
            self.store_escape(arena, (value, target), kind, sum, sc, st);
            return;
        }
        if let Some(root) = self.local_root_vid(arena, target, sc) {
            st.alias.insert(root);
        }
        if !self.is_escape_expr_ty(target) { return; }
        let (targets, esc) = self.indirect_store_targets(arena, target, sum, sc, st);
        if targets.is_empty() && let Some(kind) = esc {
            self.store_escape(arena, (value, target), kind, sum, sc, st);
            return;
        }
        for v in targets { st.alias.insert(v); }
    }

    fn push_local_borrows(st: &State, v: VarId, work: &mut Vec<VarId>) {
        if let Some(bs) = st.borrows.get(&v) {
            for &o in bs { if o != v && o & SLICE_PARAM == 0 && !super::globals::is_global_owner(o) && !st.inherited.contains(&(v, o)) && !work.contains(&o) { work.push(o); } }
        }
    }

    pub(in super::super) fn taint_local_targets(&self, arena: &Arena, target: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) -> Option<&'static str> {
        let mut work = Vec::new();
        let root = self.local_root_vid(arena, target, sc);
        let root_tt = root.map_or(NO_TY, |_| self.expr_ty[target.0 as usize]);
        if let Some(r) = root { work.push(r); }
        else { for v in self.indirect_store_targets(arena, target, sum, sc, st).0 { if !work.contains(&v) { work.push(v); } } }
        let (mut i, mut esc) = (0, None);
        while i < work.len() {
            let v = work[i];
            st.alias.insert(v);
            let vty = sc.var_ty(v);
            let writable = vty == NO_TY || self.is_writable_field(vty);
            if i > 0 && writable {
                if st.glob_alias.contains_key(&v) { esc = Some("global variable"); }
                else if sc.is_esc_param(v) || st.param_alias.contains(&v) { esc.get_or_insert("dereferenced parameter"); }
            }
            if writable || (i == 0 && root_tt != NO_TY && matches!(self.types.get(root_tt), Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Bytes)) {
                let mut had_ptr = false;
                for &(src, _, owner, _) in &st.pointers {
                    if src == v && owner != v && !st.inherited.contains(&(v, owner)) { had_ptr = true; if !work.contains(&owner) { work.push(owner); } }
                }
                if !had_ptr && ((i == 0 && root.is_some()) || (vty != NO_TY && matches!(self.types.get(vty), Ty::Ptr { inner, is_const: false } if matches!(self.types.get(*inner), Ty::Ptr { .. })))) {
                    Self::push_local_borrows(st, v, &mut work);
                }
            }
            i += 1;
        }
        esc
    }

    pub(in super::super) fn can_receive_escape(&self, ty: TyId) -> bool {
        fn rec(types: &TypeArena, m: ModMeta<'_>, ty: TyId, seen: &mut Vec<TyId>) -> bool {
            if ty == NO_TY || seen.contains(&ty) { return false; }
            seen.push(ty);
            match *types.get(ty) {
                Ty::Ptr { is_const: false, .. } | Ty::Iface(_) | Ty::Closure { .. } => true,
                Ty::Ptr { is_const: true, inner } if super::thread::has_interior_mut(types, m, inner, &mut Vec::new()) => true,
                Ty::Slice { inner: i, .. } => is_escape_ty(types, i, &mut Vec::new()),
                Ty::Opt(i) | Ty::Array { inner: i, .. } => rec(types, m, i, seen),
                Ty::Struct(s) => vec_buf_elem_with(types, ty, |i| &m[i].name, |i| m[i].is_std).map(|(_, _, et)| et)
                    .or_else(|| super::thread::box_elem(types, m, ty))
                    .map_or_else(
                        || types.structs[s.0 as usize].fields.iter().any(|f| rec(types, m, f.ty, seen)),
                        |et| is_escape_ty(types, et, &mut Vec::new()),
                    ),
                Ty::Enum(e) => types.enums[e.0 as usize].variants.iter().any(|v| v.fields.iter().any(|(_, ft, _)| rec(types, m, *ft, seen))),
                _ => false,
            }
        }
        rec(&self.types, self.mod_meta(), ty, &mut Vec::new())
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn taint_escape_arg(&mut self, arena: &Arena, target: ExprId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        match arena.get_expr(target).0 {
            Expr::AddrOf(p) | Expr::Cast { inner: p, .. } | Expr::Try(p) => self.taint_escape_arg(arena, *p, span, sum, sc, st),
            Expr::StructLit { fields, .. } => for f in fields {
                let ft = self.expr_ty[f.value.0 as usize];
                if ft != NO_TY && self.can_receive_escape(ft) { self.taint_escape_arg(arena, f.value, span, sum, sc, st); }
            },
            Expr::ArrayLit(es) => for &e in es {
                let et = self.expr_ty[e.0 as usize];
                if et != NO_TY && self.can_receive_escape(et) { self.taint_escape_arg(arena, e, span, sum, sc, st); }
            },
            Expr::Call { args, .. } if matches!(self.expr_res.get(&target), Some(ExprRes::EnumConstruct(..))) => for a in args {
                let at = self.expr_ty[a.value.0 as usize];
                if at != NO_TY && self.can_receive_escape(at) { self.taint_escape_arg(arena, a.value, span, sum, sc, st); }
            },
            Expr::Slice { base, .. } => {
                let bt = self.expr_ty[base.0 as usize];
                if bt != NO_TY && let Ty::Array { inner, .. } = *self.types.get(bt) && !contains_mut_ptr(&self.types, inner, &mut Vec::new()) {
                    if let Some(k) = self.taint_local_targets(arena, *base, sum, sc, st) { self.emit_e122(sc, span, format!("cannot store reference to local stack variable into {k} (dangling pointer)")); }
                } else { self.taint_escape_arg(arena, *base, span, sum, sc, st); }
            }
            _ => if !self.taint_closure_escape(arena, target, span, sum, sc, st) { self.taint_escape_target(arena, target, span, sum, sc, st); }
        }
    }

    // Only result paths contribute. A method can return a fresh value even on a const receiver.
    pub(in super::super) fn is_const_rooted(&self, arena: &Arena, mut id: ExprId, sum: &SafetySummaries, sc: &SCtx) -> bool {
        let rooted = |e| self.is_const_rooted(arena, e, sum, sc);
        let tail = |body: &[StmtId]| body.last().is_some_and(|&s|
            matches!(arena.get_stmt(s).0, Stmt::Expr(e) if rooted(*e)));
        let mut addr = false;
        loop {
            if self.const_arr_exprs.contains(&id) || (!addr && self.is_ty(id, |t| matches!(t, Ty::Ptr { is_const: true, .. } | Ty::Slice { is_const: true, .. } | Ty::Str))) { return true; }
            addr = false;
            match self.expr_res.get(&id) {
                Some(ExprRes::ConstArray(_)) => return true,
                Some(ExprRes::WithField(wn, ..)) => return sc.with_roots.get(wn).is_some_and(|w| w.is_const),
                Some(ExprRes::Local(n)) if !sc.match_owners.is_empty() => return sc.lookup(n).is_some_and(|v| sc.match_owners.contains(&(v, true))),
                _ => {}
            }
            match arena.get_expr(id).0 {
                Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base) | Expr::Try(base)
                | Expr::Slice { base, .. } | Expr::Cast { inner: base, .. } => id = *base,
                Expr::AddrOf(base) => { id = *base; addr = true; }
                Expr::Call { .. } => match self.expr_res.get(&id) {
                    Some(ExprRes::MethodCall { recv, func }) if (sum.fn_ret_borrows[func.0 as usize] | sum.fn_ret_arena[func.0 as usize]) & 1 != 0 => id = *recv,
                    Some(ExprRes::IfaceCall { recv, iface, method }) => return rooted(*recv) && self.iface_receiver(sum, *iface, *method, true),
                    _ => return false,
                },
                Expr::Coalesce { lhs, rhs } => return rooted(*lhs) || rooted(*rhs),
                Expr::IfExpr { then_body, elifs, else_body, .. } => return tail(then_body) || tail(else_body) || elifs.iter().any(|(_, _, b)| tail(b)),
                Expr::MatchExpr { arms, .. } => return arms.iter().any(|arm| tail(&arm.body)),
                Expr::Catch { inner, arms, .. } => return rooted(*inner) || arms.iter().any(|arm| tail(&arm.body)),
                _ => return false,
            }
        }
    }

    pub(in super::super) fn slot_readonly(sum: &SafetySummaries, f: FnId, slot: usize) -> bool {
        Self::slot_nonretaining(sum, f, slot) && !sum.mutates_slot(f, slot)
    }

    pub(in super::super) fn slot_nonretaining(sum: &SafetySummaries, f: FnId, slot: usize) -> bool {
        slot < 64 && !sum.closes_slot(f, slot) && !sum.stores_to_global(f, slot)
            && (sum.fn_ret_borrows[f.0 as usize] | sum.fn_ret_arena[f.0 as usize]) & (1u64 << slot) == 0
            && !sum.fn_stores_arg[f.0 as usize].iter().any(|row| row & (1u64 << slot) != 0)
    }

    pub(in super::super) fn ty_has_inline_array(&self, ty: TyId, seen: &mut Vec<TyId>) -> bool {
        if ty == NO_TY || seen.contains(&ty) { return false; }
        seen.push(ty);
        match *self.types.get(ty) {
            Ty::Array { .. } => true,
            Ty::Opt(i) => self.ty_has_inline_array(i, seen),
            Ty::Struct(sid) => self.types.structs[sid.0 as usize].fields.iter().any(|f| self.ty_has_inline_array(f.ty, seen)),
            Ty::Enum(eid) => self.types.enums[eid.0 as usize].variants.iter().any(|v| v.fields.iter().any(|(_, t, _)| self.ty_has_inline_array(*t, seen))),
            _ => false,
        }
    }

    pub(in super::super) fn trusted_pack_field(&self, arena: &Arena, val: ExprId, ft: TyId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> bool {
        let ty = if ft != NO_TY { ft } else { self.expr_ty[val.0 as usize] };
        let inner = if ty == NO_TY { NO_TY } else { self.types.unwrap_opts(ty) };
        if inner == NO_TY || !self.types.is_slice_like(inner) || self.owner_view(val, ft)
            || matches!(arena.get_expr(val).0, Expr::ArrayLit(_)) || self.temp_array_slice(arena, val, sc)
        { return false; }
        let mut cur = val;
        loop {
            match arena.get_expr(cur).0 {
                Expr::Slice { base, .. } if self.is_ty(*base, |t| matches!(t, Ty::Array { .. })) => return false,
                Expr::Slice { base: b, .. } | Expr::Cast { inner: b, .. } => cur = *b,
                _ => break,
            }
        }
        let (owners, arenas) = self.binding_owners(arena, val, ft, sum, sc, st);
        (!owners.is_empty() || !arenas.is_empty())
            && owners.union(&arenas).all(|&v| (sc.is_own_param(v) && !self.ty_has_inline_array(sc.var_ty(v), &mut Vec::new()))
                || (v & SLICE_PARAM) != 0 || super::globals::is_global_owner(v))
    }

    pub(in super::super) fn trusted_pack_direct_owner(&self, arena: &Arena, (id, fi): (ExprId, usize), f: &LitField, sum: &SafetySummaries, sc: &SCtx, st: &State) -> Option<VarId> {
        if !sc.in_trust || !matches!(arena.get_expr(f.value).0, Expr::Ident(_)) { return None; }
        let Some(ExprRes::Local(n)) = self.expr_res.get(&f.value) else { return None };
        let v = sc.lookup(n)?;
        if !sc.is_own_param(v) || st.moved.contains(&v) || st.closed.contains(&v) { return None; }
        let vt = sc.var_ty(v);
        let ft = self.struct_field_type(id, fi, f);
        if vt == NO_TY || ft == NO_TY || vt != self.types.unwrap_opts(ft)
            || !sum.is_owning_ty(&self.types, vt) || self.ty_has_inline_array(vt, &mut Vec::new())
        { return None; }
        Some(v)
    }

    pub(in super::super) fn trusted_own_param_pack(&self, arena: &Arena, (id, ret_pos): (ExprId, bool), packed: &[VarId], sum: &SafetySummaries, sc: &SCtx, st: &State) -> bool {
        if !sc.in_trust || packed.is_empty() { return false; }
        let (owners, arenas) = self.binding_owners(arena, id, NO_TY, sum, sc, st);
        (!owners.is_empty() || !arenas.is_empty())
            && owners.union(&arenas).all(|&v| {
                let live_unmoved = ret_pos && !st.moved.contains(&v) && !st.closed.contains(&v);
                (sc.is_own_param(v) && (live_unmoved || (packed.contains(&v) && st.moved.contains(&v))))
                    || (v & SLICE_PARAM) != 0 || super::globals::is_global_owner(v)
            })
            && owners.union(&arenas).any(|&v| sc.is_own_param(v) && packed.contains(&v) && st.moved.contains(&v))
    }
}
