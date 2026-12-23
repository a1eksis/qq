use super::{collect::Checker, fx::*, safety_state::*, safety_sum::*, safety_util::*, *};

mod projection;

pub(super) type PlaceKey = (String, String, String);
pub(super) type PlaceBorrow = (String, String, String, super::safety_alias::Access);

impl Checker<'_> {
    pub(super) fn owning_field_view(&self, id: ExprId, sid: StructId, sum: &SafetySummaries, sc: &SCtx) -> bool {
        !sc.in_trust && !sc.fn_has_mem
            && sc.auto.caller.is_none_or(|f| self.fns[f.0 as usize].inferred_effects.0 & Effects::MEM.0 == 0)
            && sum.owning.get(sid.0 as usize).copied().unwrap_or(false)
            && !self.is_ty(id, |t| matches!(t, Ty::Ptr { .. }))
            && self.is_escape_expr_ty(id) && !sum.is_owning_expr(&self.types, &self.expr_ty, id)
    }

    pub(super) fn expr_owners(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> OwnerPair {
        let mut out = (FxSet::default(), FxSet::default());
        if self.is_escape_expr_ty(id) { self.collect_owners(arena, id, sum, sc, st, &mut out); }
        out
    }

    // An array copied into another array owns separate storage. Coercion to a slice borrows it.
    pub(super) fn binding_owners(&self, arena: &Arena, id: ExprId, dest: TyId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> OwnerPair {
        let mut own = self.expr_owners(arena, id, sum, sc, st);
        if self.array_view(id, dest) {
            self.collect_place_owners(arena, id, sum, sc, st, &mut own.0);
        }
        own
    }

    pub(super) fn collect_place_owners(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut FxSet<VarId>) {
        match arena.get_expr(id).0 {
            Expr::Ident(n) if self.is_local_expr(id) => {
                if let Some(v) = sc.lookup(n) {
                    out.insert(v);
                    // A pointer copy can still name a parameter's inline storage.
                    if st.param_alias.contains(&v) { out.extend(st.pointer_targets(v).map(|(root, _)| root)); }
                    if let Some(bs) = st.borrows.get(&v) { out.extend(bs.iter().copied()); }
                }
            }
            Expr::Ident(_) if matches!(self.expr_res.get(&id), Some(ExprRes::SelfField(..))) => {
                if let Some(sv) = sc.self_vid { out.insert(sv); }
            }
            Expr::Ident(_) if let Some(ExprRes::WithField(wn, ..)) = self.expr_res.get(&id) => {
                let v = sc.with_roots.get(wn).and_then(|w| w.vid).or_else(|| sc.lookup(wn));
                if let Some(vid) = v {
                    out.insert(vid);
                    if let Some(bs) = st.borrows.get(&vid) { out.extend(bs.iter().copied()); }
                }
            }
            Expr::Ident(_) if let Some(ExprRes::Capture(ci, _)) = self.expr_res.get(&id) => {
                if let Some(&v) = sc.cap_vids.get(*ci) { out.insert(v); }
            }
            Expr::Ident(_) if let Some(ExprRes::Global(gid)) = self.expr_res.get(&id) => {
                out.insert(super::safety::globals::global_owner(gid.0));
            }
            Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Slice { base, .. } => { self.pointer_roots(arena, id, sum, sc, st, out); self.collect_place_owners(arena, *base, sum, sc, st, out); }
            Expr::Deref(inner) => {
                let before = out.len();
                out.extend(self.expr_owners(arena, *inner, sum, sc, st).0);
                self.collect_ptr_borrows(arena, *inner, sc, st, out);
                if out.len() == before { self.collect_place_owners(arena, *inner, sum, sc, st, out); }
            }
            Expr::Call { .. } | Expr::StructLit { .. } | Expr::ArrayLit(_) | Expr::IfExpr { .. }
            | Expr::MatchExpr { .. } | Expr::Catch { .. } | Expr::Trust { .. } | Expr::Coalesce { .. } => {
                out.extend(self.expr_owners(arena, id, sum, sc, st).0);
            }
            Expr::Cast { inner, .. } | Expr::AddrOf(inner) | Expr::Try(inner) => self.collect_place_owners(arena, *inner, sum, sc, st, out),
            _ => {}
        }
    }

    pub(super) fn collect_ptr_borrows(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State, out: &mut FxSet<VarId>) {
        match arena.get_expr(id).0 {
            Expr::Ident(n) if self.is_local_expr(id) => {
                if let Some(v) = sc.lookup(n) && let Some(bs) = st.borrows.get(&v) {
                    let is_p = sc.params.contains_key(&v);
                    out.extend(bs.iter().copied().filter(|&o| !(is_p && st.inherited.contains(&(v, o)))));
                }
            }
            Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base) | Expr::Cast { inner: base, .. } => {
                self.collect_ptr_borrows(arena, *base, sc, st, out);
            }
            Expr::StructLit { fields, .. } => for f in fields { self.collect_ptr_borrows(arena, f.value, sc, st, out); },
            Expr::ArrayLit(es) => for &e in es { self.collect_ptr_borrows(arena, e, sc, st, out); },
            Expr::Call { args, .. } if matches!(self.expr_res.get(&id), Some(ExprRes::EnumConstruct(..))) => for a in args { self.collect_ptr_borrows(arena, a.value, sc, st, out); },
            _ => {}
        }
    }

    fn collect_place_arena(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut FxSet<VarId>) {
        match arena.get_expr(id).0 {
            Expr::Ident(n) if self.is_local_expr(id) => if let Some(v) = sc.lookup(n) && let Some(bs) = st.arena_borrows.get(&v) { out.extend(bs.iter().copied()); },
            Expr::Ident(_) if let Some(ExprRes::WithField(wn, ..)) = self.expr_res.get(&id) => {
                if let Some(v) = sc.with_roots.get(wn).and_then(|w| w.vid).or_else(|| sc.lookup(wn)) && let Some(bs) = st.arena_borrows.get(&v) { out.extend(bs.iter().copied()); }
            }
            Expr::Field { base: b, .. } | Expr::Index { base: b, .. } | Expr::Slice { base: b, .. } | Expr::Deref(b) | Expr::Cast { inner: b, .. } | Expr::AddrOf(b) | Expr::Try(b) => self.collect_place_arena(arena, *b, sum, sc, st, out),
            _ => out.extend(self.expr_owners(arena, id, sum, sc, st).1),
        }
    }

    pub(super) fn collect_owners(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut OwnerPair) {
        let prior = (!st.borrows.is_empty() && self.copied_row(self.expr_ty[id.0 as usize])).then(|| std::mem::take(&mut out.0));
        self.all_owners(arena, id, sum, sc, st, out);
        if let Some(prev) = prior { out.0.retain(|v| v & ROW_TABLE == 0); out.0.extend(prev); }
    }

    fn stored_owners(&self, arena: &Arena, (id, dst): (ExprId, TyId), sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut OwnerPair) {
        self.collect_owners(arena, id, sum, sc, st, out);
        if self.array_view(id, dst) { self.collect_place_owners(arena, id, sum, sc, st, &mut out.0); }
    }

    fn all_owners(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut OwnerPair) {
        use RuntimeFn as R;
        match arena.get_expr(id).0 {
            Expr::AddrOf(inner) => {
                self.collect_place_owners(arena, *inner, sum, sc, st, &mut out.0);
                self.collect_place_arena(arena, *inner, sum, sc, st, &mut out.1);
            }
            Expr::Ident(n) if self.is_local_expr(id) => {
                if let Some(v) = sc.lookup(n) {
                    if let Some(bs) = st.borrows.get(&v) { out.0.extend(bs.iter().copied()); }
                    if let Some(bs) = st.arena_borrows.get(&v) { out.1.extend(bs.iter().copied()); }
                    if self.expr_iface_box.contains_key(&id) && self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) { out.0.insert(v); }
                }
            }
            Expr::Ident(_) if let Some(ExprRes::WithField(wn, sid, _)) = self.expr_res.get(&id) => {
                if let Some(v) = sc.with_roots.get(wn).and_then(|w| w.vid).or_else(|| sc.lookup(wn)) {
                    if let Some(bs) = st.borrows.get(&v) { out.0.extend(bs.iter().copied()); }
                    if let Some(bs) = st.arena_borrows.get(&v) { out.1.extend(bs.iter().copied()); }
                }
                if self.owning_field_view(id, *sid, sum, sc) { self.collect_place_owners(arena, id, sum, sc, st, &mut out.1); }
            }
            Expr::Ident(_) if let Some(ExprRes::SelfField(sid, _)) = self.expr_res.get(&id) => {
                if self.owning_field_view(id, *sid, sum, sc) { self.collect_place_owners(arena, id, sum, sc, st, &mut out.1); }
            }
            Expr::Slice { base, .. } => {
                if self.is_ty(*base, |t| matches!(t, Ty::Array { .. }))
                    || self.expr_ty[base.0 as usize] != NO_TY && self.vec_buf_elem(self.expr_ty[base.0 as usize]).is_some()
                {
                    self.collect_place_owners(arena, *base, sum, sc, st, &mut out.0);
                }
                self.collect_owners(arena, *base, sum, sc, st, out);
            }
            Expr::Field { base, name } => {
                self.pointer_roots(arena, id, sum, sc, st, &mut out.0);
                if name == "ptr" { self.collect_place_owners(arena, *base, sum, sc, st, &mut out.0); }
                else if self.is_escape_expr_ty(id) && !self.copy_row(arena, *base, sum, sc, st, out) {
                    if matches!(self.expr_res.get(&id), Some(ExprRes::FieldAccess(sid, _)) if self.owning_field_view(id, *sid, sum, sc)) {
                        self.collect_place_owners(arena, *base, sum, sc, st, &mut out.1);
                    }
                    self.collect_owners(arena, *base, sum, sc, st, out);
                }
            }
            Expr::Index { base, .. } => if self.is_escape_expr_ty(id) { self.index_owners(arena, *base, sum, sc, st, out); },
            Expr::Deref(ptr) if self.is_escape_expr_ty(id) => {
                if !self.copy_row(arena, *ptr, sum, sc, st, out) {
                    self.collect_place_owners(arena, id, sum, sc, st, &mut out.0);
                    self.collect_place_arena(arena, *ptr, sum, sc, st, &mut out.1);
                }
            }
            Expr::Cast { inner, .. } => self.stored_owners(arena, (*inner, self.expr_ty[id.0 as usize]), sum, sc, st, out),
            Expr::Try(base) => self.collect_owners(arena, *base, sum, sc, st, out),
            Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } | Expr::Coalesce { lhs, rhs } => {
                self.collect_owners(arena, *lhs, sum, sc, st, out);
                self.collect_owners(arena, *rhs, sum, sc, st, out);
            }
            Expr::ArrayLit(es) => {
                let et = self.array_element_type(id);
                for &e in es { self.stored_owners(arena, (e, et), sum, sc, st, out); }
            }
            Expr::StructLit { fields, .. } => for (i, f) in fields.iter().enumerate() {
                self.stored_owners(arena, (f.value, self.array_field_type(arena, id, i, f)), sum, sc, st, out);
            },
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                for b in [then_body.as_slice(), else_body.as_slice()] { self.collect_tail_owners(arena, b, sum, sc, st, out); }
                for (_, _, b) in elifs { self.collect_tail_owners(arena, b, sum, sc, st, out); }
            }
            Expr::MatchExpr { arms, .. } => for a in arms { self.collect_tail_owners(arena, &a.body, sum, sc, st, out); },
            Expr::Catch { inner, arms, .. } => {
                self.collect_owners(arena, *inner, sum, sc, st, out);
                for a in arms { self.collect_tail_owners(arena, &a.body, sum, sc, st, out); }
            }
            Expr::Trust { body, .. } => self.collect_tail_owners(arena, body, sum, sc, st, out),
            Expr::Lambda { .. } => if let Some(ExprRes::Closure { captures, .. }) = self.expr_res.get(&id) {
                for (cn, oci, is_s) in captures {
                    if let Some(ci) = oci { if let Some(&v) = sc.cap_vids.get(*ci) { out.0.insert(v); } }
                    else if *is_s { if let Some(sv) = sc.self_vid { out.0.insert(sv); } }
                    else if let Some(v) = sc.lookup(cn) {
                        out.0.insert(v);
                        if let Some(bs) = st.borrows.get(&v) { out.0.extend(bs.iter().copied()); }
                        if let Some(bs) = st.arena_borrows.get(&v) { out.1.extend(bs.iter().copied()); }
                    }
                }
            },
            Expr::Call { callee, args, .. } => match self.expr_res.get(&id) {
                Some(ExprRes::Builtin(Builtin::Rt(R::Alloc | R::Realloc) | Builtin::Arg | Builtin::Getenv | Builtin::ReadDir | Builtin::RealPath)) => {}
                Some(ExprRes::Builtin(Builtin::Load | Builtin::Cast(_))) => if let Some(a) = args.first() { self.collect_owners(arena, a.value, sum, sc, st, out); },
                res @ Some(ExprRes::EnumConstruct(..)) => for (i, a) in args.iter().enumerate() {
                    self.collect_owners(arena, a.value, sum, sc, st, out);
                    let ty = self.expr_ty[a.value.0 as usize];
                    let pi = self.call_arg_order.get(&id).and_then(|o| o.get(i).copied()).unwrap_or(i);
                    if self.named_array_arg(a.value, *callee, res, pi)
                        || ty != NO_TY && matches!(*self.types.get(ty), Ty::Ptr { inner, .. } if sum.is_owning_ty(&self.types, inner)) {
                        self.collect_place_owners(arena, a.value, sum, sc, st, &mut out.0);
                    }
                },
                Some(ExprRes::MethodCall { recv, func }) => self.collect_call_owners(arena, id, Some(*recv), *func, args, sum, sc, st, out),
                Some(ExprRes::Fn(func)) => self.collect_call_owners(arena, id, None, *func, args, sum, sc, st, out),
                Some(ExprRes::Builtin(_) | ExprRes::PushFStr { .. }) => {}
                res => {
                    if let Some(f) = self.known_fn(*callee, args.len()) {
                        return self.collect_call_owners(arena, id, None, f, args, sum, sc, st, out);
                    }
                    if let Some(ExprRes::IfaceCall { recv, iface, method }) = res {
                        self.collect_place_owners(arena, *recv, sum, sc, st, &mut out.0);
                        super::safety::globals::push_global_owners(sum.globals.iface_ret_mask(*iface, *method), &mut out.0);
                    } else if self.is_ty(*callee, |t| matches!(t, Ty::Closure { .. }) | matches!(t, Ty::FnPtr { .. })) && self.is_escape_expr_ty(id) {
                        if self.is_ty(*callee, |t| matches!(t, Ty::Closure { .. })) { self.collect_owners(arena, *callee, sum, sc, st, out); }
                        super::safety::globals::push_global_owners(sum.globals.fnptr_ret_mask(self.expr_ty[callee.0 as usize]), &mut out.0);
                    }
                    for (i, a) in args.iter().enumerate() {
                        self.collect_owners_any(arena, a.value, sum, sc, st, &mut out.0);
                        let pi = self.call_arg_order.get(&id).and_then(|o| o.get(i).copied()).unwrap_or(i);
                        if self.named_array_arg(a.value, *callee, res, pi) {
                            self.collect_place_owners(arena, a.value, sum, sc, st, &mut out.0);
                        }
                    }
                }
            },
            _ => {}
        }
    }

    fn collect_owners_any(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut FxSet<VarId>) {
        if self.is_escape_expr_ty(id) {
            let mut tmp = (FxSet::default(), FxSet::default());
            self.collect_owners(arena, id, sum, sc, st, &mut tmp);
            out.extend(tmp.0); out.extend(tmp.1);
            if self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) { self.collect_place_owners(arena, id, sum, sc, st, out); }
        }
    }

    pub(super) fn collect_tail_owners(&self, arena: &Arena, body: &[StmtId], sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut OwnerPair) {
        let Some(&last) = body.last() else { return };
        match arena.get_stmt(last).0 {
            Stmt::Expr(e) => if let Some(((b, a), _)) = sc.tail_owners.get(e) {
                out.0.extend(b.iter().copied());
                out.1.extend(a.iter().copied());
            } else { self.collect_owners(arena, *e, sum, sc, st, out); },
            Stmt::Trust { body: b, .. } => self.collect_tail_owners(arena, b, sum, sc, st, out),
            Stmt::If { then_body, elifs, else_body, .. } => {
                self.collect_tail_owners(arena, then_body, sum, sc, st, out);
                for (_, _, b) in elifs { self.collect_tail_owners(arena, b, sum, sc, st, out); }
                self.collect_tail_owners(arena, else_body, sum, sc, st, out);
            }
            Stmt::Match { arms, .. } => for a in arms { self.collect_tail_owners(arena, &a.body, sum, sc, st, out); },
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_call_owners(&self, arena: &Arena, id: ExprId, recv: Option<ExprId>, func: FnId, args: &[CallArg], sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut OwnerPair) {
        let (fm, fa, fg) = (sum.fn_ret_borrows[func.0 as usize], sum.fn_ret_arena[func.0 as usize], sum.globals.fn_ret_mask(func));
        if fg != 0 { super::safety::globals::push_global_owners(fg, &mut out.0); }
        if fm == 0 && fa == 0 { return; }
        if recv.is_none() && let Some(sv) = sc.self_vid {
            if fm & 1 != 0 { out.0.insert(sv); }
            if fa & 1 != 0 { out.1.insert(sv); }
        }
        if let Some(r) = recv {
            if fm & 1 != 0 {
                if self.is_uninit_method(func, "take") || self.is_uninit_method(func, "take_live") || self.is_cell_method(func, "get") || self.is_cell_method(func, "replace") || self.pure_cursor_recv(arena, r, func, sum, sc) { self.collect_owners(arena, r, sum, sc, st, out); }
                else { self.collect_place_owners(arena, r, sum, sc, st, &mut out.0); }
            }
            if fa & 1 != 0 { self.collect_place_owners(arena, r, sum, sc, st, &mut out.1); }
        }
        for (ai, a) in args.iter().enumerate() {
            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let bit = 1u64 << (pi.min(62) + 1);
            if fm & bit != 0 {
                self.collect_owners(arena, a.value, sum, sc, st, out);
                let params = &self.fns[func.0 as usize].params;
                let pt = params.get(pi).map_or(NO_TY, |p| p.1);
                self.returned_pointer((arena, sum, st), sc, id, a.value, &mut out.0);
                if self.array_view(a.value, pt) { self.collect_place_owners(arena, a.value, sum, sc, st, &mut out.0); }
                // Only the result gets an origin when it borrows exactly this str as const []byte.
                if fm == bit && fa == 0 && params.len() <= 63 && self.expr_ty[a.value.0 as usize] == self.types.str_
                    && pt != NO_TY && matches!(self.types.get(pt), Ty::Slice { inner, is_const: true } if *inner == self.types.u8_)
                    && self.is_ty(id, |t| matches!(t, Ty::Struct(_)))
                    && sc.auto.caller.is_some_and(|f| self.fns[f.0 as usize].params.len() <= 63)
                    && let Some(ExprRes::Local(n)) = self.expr_res.get(&a.value) && let Some(p) = sc.lookup(n)
                    && sc.params.get(&p) == Some(&true) && !st.alias.contains(&p) && !st.param_alias.contains(&p)
                { out.0.insert(SLICE_PARAM | p); }
                if self.returned_view(id, a.value) { self.collect_place_owners(arena, a.value, sum, sc, st, &mut out.1); }
            }
            if fa & bit != 0 {
                let mut tmp = (FxSet::default(), FxSet::default());
                self.collect_owners(arena, a.value, sum, sc, st, &mut tmp);
                out.1.extend(tmp.0); out.1.extend(tmp.1);
            }
        }
    }

    pub(super) fn peel_place_segs(&self, arena: &Arena, mut cur: ExprId, allow_cast: bool) -> (ExprId, Vec<String>, bool) {
        let mut segs = Vec::new();
        let mut dynamic = false;
        while !matches!(self.expr_res.get(&cur), Some(ExprRes::SelfField(..) | ExprRes::Global(..) | ExprRes::WithField(..))) {
            match arena.get_expr(cur).0 {
                Expr::Field { base, name } => { segs.push(format!(".{name}")); cur = *base; }
                Expr::Index { base, idx, .. } => {
                    if let Expr::Int(k) = arena.get_expr(*idx).0 { segs.push(format!("[{k}]")); }
                    else { segs.clear(); dynamic = true; }
                    cur = *base;
                }
                // (*p).field and p.field denote the same place.
                Expr::Deref(inner) if !allow_cast && !segs.is_empty() => cur = *inner,
                Expr::Cast { inner, .. } if allow_cast => cur = *inner,
                _ => break,
            }
        }
        (cur, segs, dynamic)
    }

    pub(super) fn join_segs(mut segs: Vec<String>, head: Option<&str>) -> String {
        if let Some(h) = head { segs.push(format!(".{h}")); }
        segs.reverse();
        segs.concat()
    }

    pub(super) fn collect_place_keys(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State, out: &mut Vec<(String, String, String)>) {
        let (cur, segs, _) = self.peel_place_segs(arena, id, true);
        let push_borrows = |vid: VarId, out: &mut Vec<(String, String, String)>| {
            if let Some(bs) = st.borrows.get(&vid) {
                let is_p = sc.params.contains_key(&vid);
                for &o in bs { if !(is_p && st.inherited.contains(&(vid, o))) { out.push((super::safety::globals::owner_key(o), sc.name_of(o).to_string(), String::new())); } }
            }
        };
        match self.expr_res.get(&cur) {
            Some(ExprRes::SelfField(sid, idx)) => {
                let k = sc.self_vid.map_or_else(|| "#self".into(), |v| format!("#{v}"));
                return out.push((k, "self".into(), Self::join_segs(segs, Some(&self.types.structs[sid.0 as usize].fields[*idx].name))));
            }
            Some(ExprRes::Global(gid)) => return out.push((format!("@g{}", gid.0), self.globals[gid.0 as usize].name.clone(), Self::join_segs(segs, None))),
            Some(ExprRes::WithField(wn, sid, idx)) => {
                let path = Self::join_segs(segs, Some(&self.types.structs[sid.0 as usize].fields[*idx].name));
                if let Some(vid) = sc.with_roots.get(wn).and_then(|w| w.vid).or_else(|| sc.lookup(wn)) {
                    out.push((format!("#{vid}"), sc.name_of(vid).to_string(), path));
                    push_borrows(vid, out);
                } else {
                    out.push((wn.clone(), wn.clone(), path));
                }
                return;
            }
            _ => {}
        }
        match arena.get_expr(cur).0 {
            Expr::Ident(n) if self.is_local_expr(cur) => if let Some(vid) = sc.lookup(n) {
                let path = Self::join_segs(segs, None);
                if self.is_ty(cur, |t| matches!(t, Ty::Ptr { .. })) {
                    if !path.is_empty() { push_borrows(vid, out); }
                    if let Some(gs) = st.glob_alias.get(&vid) {
                        for &g in gs { out.push((format!("@g{g}"), self.globals[g as usize].name.clone(), path.clone())); }
                    }
                }
                out.push((format!("#{vid}"), n.clone(), path));
            },
            Expr::Deref(inner) => {
                let mut tmp = Vec::new();
                self.collect_place_keys(arena, *inner, sc, st, &mut tmp);
                for (rk, dn, _) in tmp { out.push((rk, dn, String::new())); }
                let mut bs = FxSet::default();
                self.collect_ptr_borrows(arena, *inner, sc, st, &mut bs);
                for o in bs { out.push((super::safety::globals::owner_key(o), sc.name_of(o).to_string(), String::new())); }
            }
            _ => {}
        }
    }

    pub(super) fn push_keys(&self, arena: &Arena, id: ExprId, is_mut: bool, sc: &SCtx, st: &State, out: &mut Vec<PlaceBorrow>) {
        let mut ks = Vec::new();
        self.collect_place_keys(arena, id, sc, st, &mut ks);
        for (rk, dn, p) in ks { out.push((rk, dn, p, is_mut.into())); }
    }

    pub(super) fn call_param_type(&self, callee: ExprId, res: Option<&ExprRes>, pi: usize) -> Option<TyId> {
        match res {
            Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) => self.fns[f.0 as usize].params.get(pi).map(|p| p.1),
            Some(ExprRes::IfaceCall { iface, method, .. }) => self.types.ifaces[iface.0 as usize].methods[*method].params.get(pi).map(|p| p.1),
            Some(ExprRes::ExternFn(e)) => self.externs[e.0 as usize].params.get(pi).map(|p| p.1),
            Some(ExprRes::EnumConstruct(eid, vi)) => self.types.enums[eid.0 as usize].variants[*vi as usize].fields.get(pi).map(|p| p.1),
            Some(ExprRes::Builtin(_) | ExprRes::PushFStr { .. }) => None,
            _ => {
                let ct = self.expr_ty[callee.0 as usize];
                if ct == NO_TY { return None; }
                match self.types.get(ct) {
                    Ty::FnPtr { params, .. } | Ty::Closure { params, .. } => params.get(pi).copied(),
                    _ => None,
                }
            }
        }
    }

    pub(super) fn call_arg_is_mut(&self, callee: ExprId, res: Option<&ExprRes>, pi: usize) -> bool {
        match res {
            Some(ExprRes::EnumConstruct(..)) => self.call_param_type(callee, res, pi).is_some_and(|t| contains_mut_ptr(&self.types, t, &mut Vec::new())),
            Some(ExprRes::Builtin(Builtin::DropVal(Some(_)) | Builtin::Store | Builtin::MemZero | Builtin::MemCopy | Builtin::Rt(RuntimeFn::Free | RuntimeFn::Realloc | RuntimeFn::SysRandom | RuntimeFn::Sha256Block))) => pi == 0,
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::ReadFd))) => pi == 1,
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::PollFds))) => pi == 2,
            Some(ExprRes::Builtin(_) | ExprRes::PushFStr { .. }) => false,
            _ => self.call_param_type(callee, res, pi).is_some_and(|t| contains_mut_ptr(&self.types, t, &mut Vec::new())),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn escape_store_target(&self, arena: &Arena, mut id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, allow_direct_param: bool) -> Option<&'static str> {
        let mut derefed = allow_direct_param;
        loop {
            match self.expr_res.get(&id) {
                Some(ExprRes::Global(_)) => return Some("global variable"),
                Some(ExprRes::Capture(..)) => return Some("captured outer variable"),
                Some(ExprRes::SelfField(_, _)) => return Some("receiver field"),
                Some(ExprRes::WithField(wn, _, _)) => {
                    let is_p = sc.with_roots.get(wn).is_some_and(|w| w.is_param_esc)
                        || sc.lookup(wn).is_some_and(|v| sc.params.get(&v) == Some(&true) || st.param_alias.contains(&v));
                    return is_p.then_some("dereferenced parameter");
                }
                Some(ExprRes::Local(n)) => {
                    return derefed.then(|| sc.lookup(n).and_then(|v| {
                        if sc.params.get(&v) == Some(&true) || st.param_alias.contains(&v) { Some("dereferenced parameter") }
                        else if st.glob_alias.contains_key(&v) { Some("global variable") } else { None }
                    })).flatten();
                }
                _ => {}
            }
            match arena.get_expr(id).0 {
                Expr::Deref(b) => { derefed = true; id = *b; }
                Expr::Field { base, .. } => { if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) { derefed = true; } id = *base; }
                Expr::Index { base, .. } => {
                    let bt = self.expr_ty[base.0 as usize];
                    if bt != NO_TY && (matches!(self.types.get(bt), Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Bytes) || self.vec_buf_elem(bt).is_some()) { derefed = true; }
                    id = *base;
                }
                Expr::Cast { inner, .. } => id = *inner,
                _ => {
                    if !derefed { return None; }
                    if self.is_param_alias_expr(arena, id, sum, sc, st) { return Some("dereferenced parameter"); }
                    let mut gs = FxSet::default();
                    self.expr_globals(arena, id, sc, st, &mut gs);
                    return (!gs.is_empty()).then_some("global variable");
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn taint_escape_target(&mut self, arena: &Arena, target: ExprId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if let Some(kind) = self.escape_store_target(arena, target, sum, sc, st, true) {
            self.emit_e122(sc, span, format!("cannot store reference to local stack variable into {kind} (dangling pointer)"));
        } else {
            self.taint_local_targets(arena, target, sum, sc, st);
        }
    }

    pub(super) fn is_param_alias_expr(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> bool {
        if !self.is_escape_expr_ty(id) { return false; }
        match self.expr_res.get(&id) {
            Some(ExprRes::Local(n)) => sc.lookup(n).is_some_and(|v| sc.params.get(&v) == Some(&true) || st.param_alias.contains(&v) || st.retained_param(v)),
            Some(ExprRes::SelfField(..)) | Some(ExprRes::Global(_)) | Some(ExprRes::Capture(..)) => true,
            Some(ExprRes::WithField(wn, ..)) => sc.with_roots.get(wn).is_some_and(|w| w.is_param_esc),
            _ => match arena.get_expr(id).0 {
                Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Slice { base, .. } | Expr::Cast { inner: base, .. } | Expr::Deref(base) | Expr::Try(base) => self.is_param_alias_expr(arena, *base, sum, sc, st),
                Expr::AddrOf(inner) => (self.is_ty(*inner, |t| matches!(t, Ty::Struct(_))) || matches!(self.expr_res.get(inner), Some(ExprRes::Capture(..)))) && self.escape_store_target(arena, *inner, sum, sc, st, true).is_some(),
                Expr::StructLit { fields, .. } => fields.iter().any(|f| self.is_param_alias_expr(arena, f.value, sum, sc, st)),
                Expr::ArrayLit(es) => es.iter().any(|&e| self.is_param_alias_expr(arena, e, sum, sc, st)),
                Expr::Coalesce { lhs, rhs } | Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } => self.is_param_alias_expr(arena, *lhs, sum, sc, st) || self.is_param_alias_expr(arena, *rhs, sum, sc, st),
                Expr::IfExpr { then_body, elifs, else_body, .. } => [then_body.as_slice(), else_body.as_slice()].into_iter().chain(elifs.iter().map(|(_, _, b)| b.as_slice())).any(|b| b.last().is_some_and(|s| matches!(arena.get_stmt(*s).0, Stmt::Expr(e) if self.is_param_alias_expr(arena, *e, sum, sc, st)))),
                Expr::MatchExpr { arms, .. } => arms.iter().any(|a| a.body.last().is_some_and(|s| matches!(arena.get_stmt(*s).0, Stmt::Expr(e) if self.is_param_alias_expr(arena, *e, sum, sc, st)))),
                Expr::Trust { body, .. } => body.last().is_some_and(|s| matches!(arena.get_stmt(*s).0, Stmt::Expr(e) if self.is_param_alias_expr(arena, *e, sum, sc, st))),
                Expr::Catch { inner, arms, .. } => self.is_param_alias_expr(arena, *inner, sum, sc, st) || arms.iter().any(|a| a.body.last().is_some_and(|s| matches!(arena.get_stmt(*s).0, Stmt::Expr(e) if self.is_param_alias_expr(arena, *e, sum, sc, st)))),
                Expr::Call { args, .. } => match self.expr_res.get(&id) {
                    Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::Alloc | RuntimeFn::Realloc) | Builtin::Arg | Builtin::Getenv | Builtin::ReadDir | Builtin::RealPath)) => false,
                    Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) => {
                        let m = sum.fn_ret_borrows[f.0 as usize] | sum.fn_ret_arena[f.0 as usize];
                        let rm = matches!(self.expr_res.get(&id), Some(ExprRes::MethodCall { recv, .. }) if (m & 1 != 0) && self.is_param_alias_expr(arena, *recv, sum, sc, st));
                        rm || args.iter().enumerate().any(|(ai, a)| {
                            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
                            (pi >= 63 || m & (1u64 << (pi + 1)) != 0) && self.is_param_alias_expr(arena, a.value, sum, sc, st)
                        })
                    }
                    Some(ExprRes::IfaceCall { recv, .. }) => self.is_param_alias_expr(arena, *recv, sum, sc, st) || args.iter().any(|a| self.is_param_alias_expr(arena, a.value, sum, sc, st)),
                    _ => args.iter().any(|a| self.is_param_alias_expr(arena, a.value, sum, sc, st)),
                },
                _ => false,
            },
        }
    }
}
