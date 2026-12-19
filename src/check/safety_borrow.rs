use super::{collect::Checker, fx::*, safety_state::*, safety_sum::*, safety_util::*, *};

pub(super) type PlaceKey = (String, String, String);
pub(super) type PlaceBorrow = (String, String, String, bool);

impl Checker<'_> {
    pub(super) fn expr_owners(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> OwnerPair {
        let mut out = (FxSet::default(), FxSet::default());
        let et = self.expr_ty[id.0 as usize];
        if et != NO_TY && is_escape_ty(&self.types, et, &mut Vec::new()) {
            self.collect_owners(arena, id, sum, sc, st, &mut out);
        }
        out
    }

    pub(super) fn collect_place_owners(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut FxSet<VarId>) {
        match arena.get_expr(id).0 {
            Expr::Ident(n) if self.is_local_expr(id) => {
                if let Some(v) = sc.lookup(n) {
                    out.insert(v);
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

    fn collect_ptr_borrows(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State, out: &mut FxSet<VarId>) {
        match arena.get_expr(id).0 {
            Expr::Ident(n) if self.is_local_expr(id) => {
                if let Some(v) = sc.lookup(n) && let Some(bs) = st.borrows.get(&v) { out.extend(bs.iter().copied()); }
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
                else if self.is_escape_expr_ty(id) { self.collect_owners(arena, *base, sum, sc, st, out); }
            }
            Expr::Index { base, .. } => if self.is_escape_expr_ty(id) { self.index_owners(arena, *base, sum, sc, st, out); },
            Expr::Deref(inner) if self.is_ty(id, |t| matches!(t, Ty::Enum(_))) => {
                self.collect_place_owners(arena, id, sum, sc, st, &mut out.0);
                self.collect_place_arena(arena, *inner, sum, sc, st, &mut out.1);
            }
            Expr::Cast { inner: base, .. } | Expr::Try(base) => self.collect_owners(arena, *base, sum, sc, st, out),
            Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } | Expr::Coalesce { lhs, rhs } => {
                self.collect_owners(arena, *lhs, sum, sc, st, out);
                self.collect_owners(arena, *rhs, sum, sc, st, out);
            }
            Expr::ArrayLit(es) => for &e in es { self.collect_owners(arena, e, sum, sc, st, out); },
            Expr::StructLit { fields, .. } => for f in fields { self.collect_owners(arena, f.value, sum, sc, st, out); },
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
                Some(ExprRes::EnumConstruct(..)) => for a in args {
                    self.collect_owners(arena, a.value, sum, sc, st, out);
                    let ty = self.expr_ty[a.value.0 as usize];
                    if ty != NO_TY && let Ty::Ptr { inner, .. } = *self.types.get(ty) && sum.is_owning_ty(&self.types, inner) {
                        self.collect_place_owners(arena, a.value, sum, sc, st, &mut out.0);
                    }
                },
                Some(ExprRes::MethodCall { recv, func }) => self.collect_call_owners(arena, id, Some(*recv), *func, args, sum, sc, st, out),
                Some(ExprRes::Fn(func)) => self.collect_call_owners(arena, id, None, *func, args, sum, sc, st, out),
                Some(ExprRes::IfaceCall { recv, .. }) => {
                    self.collect_place_owners(arena, *recv, sum, sc, st, &mut out.0);
                    for a in args { self.collect_owners_any(arena, a.value, sum, sc, st, &mut out.0); }
                }
                Some(ExprRes::Builtin(_) | ExprRes::PushFStr { .. }) => {}
                _ => {
                    if self.is_ty(*callee, |t| matches!(t, Ty::Closure { .. })) && self.is_escape_expr_ty(id) {
                        self.collect_owners(arena, *callee, sum, sc, st, out);
                    }
                    for a in args { self.collect_owners_any(arena, a.value, sum, sc, st, &mut out.0); }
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
            Stmt::Expr(e) => if let Some((b, a)) = sc.tail_owners.get(e) {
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
        let (fm, fa) = (sum.fn_ret_borrows[func.0 as usize], sum.fn_ret_arena[func.0 as usize]);
        if fm == 0 && fa == 0 { return; }
        if recv.is_none() && let Some(sv) = sc.self_vid {
            if fm & 1 != 0 { out.0.insert(sv); }
            if fa & 1 != 0 { out.1.insert(sv); }
        }
        if let Some(r) = recv {
            if fm & 1 != 0 { self.collect_place_owners(arena, r, sum, sc, st, &mut out.0); }
            if fa & 1 != 0 { self.collect_place_owners(arena, r, sum, sc, st, &mut out.1); }
        }
        for (ai, a) in args.iter().enumerate() {
            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            if pi < 63 {
                let bit = 1u64 << (pi + 1);
                if fm & bit != 0 { self.collect_owners(arena, a.value, sum, sc, st, out);
                    if self.returned_view(id, a.value) { self.collect_place_owners(arena, a.value, sum, sc, st, &mut out.1); } }
                if fa & bit != 0 {
                    let mut tmp = (FxSet::default(), FxSet::default());
                    self.collect_owners(arena, a.value, sum, sc, st, &mut tmp);
                    out.1.extend(tmp.0); out.1.extend(tmp.1);
                }
            }
        }
    }

    fn peel_place_segs(&self, arena: &Arena, mut cur: ExprId, allow_cast: bool) -> (ExprId, Vec<String>) {
        let mut segs = Vec::new();
        while !matches!(self.expr_res.get(&cur), Some(ExprRes::SelfField(..) | ExprRes::Global(..) | ExprRes::WithField(..))) {
            match arena.get_expr(cur).0 {
                Expr::Field { base, name } => { segs.push(format!(".{name}")); cur = *base; }
                Expr::Index { base, idx, .. } => {
                    if let Expr::Int(k) = arena.get_expr(*idx).0 { segs.push(format!("[{k}]")); } else { segs.clear(); }
                    cur = *base;
                }
                // (*p).field and p.field denote the same place.
                Expr::Deref(inner) if !allow_cast && !segs.is_empty() => cur = *inner,
                Expr::Cast { inner, .. } if allow_cast => cur = *inner,
                _ => break,
            }
        }
        (cur, segs)
    }

    fn join_segs(mut segs: Vec<String>, head: Option<&str>) -> String {
        if let Some(h) = head { segs.push(format!(".{h}")); }
        segs.reverse();
        segs.concat()
    }

    /// Returns `(var_id, path)` for close-tracking on a place expression (`v`, `s.v`, `arr[0]`, `arr[i]`).
    pub(super) fn extract_var_path(&self, arena: &Arena, id: ExprId, sc: &SCtx) -> Option<(VarId, String)> {
        let (cur, segs) = self.peel_place_segs(arena, id, false);
        match self.expr_res.get(&cur)? {
            ExprRes::SelfField(sid, idx) => sc.self_vid.map(|v| (v, Self::join_segs(segs, Some(&self.types.structs[sid.0 as usize].fields[*idx].name)))),
            ExprRes::Local(n) => sc.lookup(n).map(|v| (v, Self::join_segs(segs, None))),
            _ => None,
        }
    }

    pub(super) fn collect_place_keys(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State, out: &mut Vec<(String, String, String)>) {
        let (cur, segs) = self.peel_place_segs(arena, id, true);
        let push_borrows = |vid: VarId, out: &mut Vec<(String, String, String)>| {
            if let Some(bs) = st.borrows.get(&vid) {
                for &o in bs { out.push((format!("#{o}"), sc.name_of(o).to_string(), String::new())); }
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
                for o in bs { out.push((format!("#{o}"), sc.name_of(o).to_string(), String::new())); }
            }
            _ => {}
        }
    }

    pub(super) fn push_keys(&self, arena: &Arena, id: ExprId, is_mut: bool, sc: &SCtx, st: &State, out: &mut Vec<PlaceBorrow>) {
        let mut ks = Vec::new();
        self.collect_place_keys(arena, id, sc, st, &mut ks);
        for (rk, dn, p) in ks { out.push((rk, dn, p, is_mut)); }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_recv_borrows(&self, arena: &Arena, r: ExprId, rm: bool, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut Vec<PlaceBorrow>) {
        let before = out.len();
        self.push_keys(arena, r, rm, sc, st, out);
        let mut bs = FxSet::default();
        if !self.independent_receiver(arena, r, sc, st) { self.collect_ptr_borrows(arena, r, sc, st, &mut bs); }
        if out.len() == before && bs.is_empty() { bs.extend(self.expr_owners(arena, r, sum, sc, st).0); }
        for o in bs { out.push((format!("#{o}"), sc.name_of(o).to_string(), String::new(), rm)); }
        let mut gs = FxSet::default();
        self.expr_globals(arena, r, sc, st, &mut gs);
        for g in gs { out.push((format!("@g{g}"), self.globals[g as usize].name.clone(), String::new(), rm)); }
    }

    pub(super) fn call_arg_is_mut(&self, callee: ExprId, res: Option<&ExprRes>, pi: usize) -> bool {
        let mp = |t: TyId| matches!(self.types.get(t), Ty::Ptr { is_const: false, .. } | Ty::Slice(_) | Ty::Bytes);
        match res {
            Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) => self.fns[f.0 as usize].params.get(pi).is_some_and(|(_, t, _)| mp(*t)),
            Some(ExprRes::IfaceCall { iface, method, .. }) => self.types.ifaces[iface.0 as usize].methods[*method].params.get(pi).is_some_and(|(_, t)| mp(*t)),
            Some(ExprRes::ExternFn(e)) => self.externs[e.0 as usize].params.get(pi).is_some_and(|(_, t)| mp(*t)),
            Some(ExprRes::EnumConstruct(eid, vi)) => self.types.enums[eid.0 as usize].variants[*vi as usize].fields.get(pi).is_some_and(|(_, t, _)| contains_mut_ptr(&self.types, *t, &mut Vec::new())),
            Some(ExprRes::Builtin(Builtin::DropVal(Some(_)) | Builtin::Store | Builtin::MemZero | Builtin::MemCopy | Builtin::Rt(RuntimeFn::Free | RuntimeFn::Realloc | RuntimeFn::SysRandom | RuntimeFn::Sha256Block))) => pi == 0,
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::ReadFd))) => pi == 1,
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::PollFds))) => pi == 2,
            Some(ExprRes::Builtin(_) | ExprRes::PushFStr { .. }) => false,
            _ => {
                let ct = self.expr_ty[callee.0 as usize];
                ct != NO_TY && matches!(self.types.get(ct), Ty::FnPtr { params, .. } | Ty::Closure { params, .. } if params.get(pi).copied().is_some_and(mp))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_arg_borrows(&self, arena: &Arena, arg: ExprId, is_mut: bool, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut Vec<PlaceBorrow>) {
        let is_boxed_iface = self.expr_iface_box.contains_key(&arg) || self.is_ty(arg, |t| matches!(t, Ty::Iface(_) | Ty::Closure { .. }));
        let eff_mut = is_mut || is_boxed_iface;
        let push_elem = |e: ExprId, out: &mut Vec<PlaceBorrow>| {
            let em = eff_mut || self.is_ty(e, |t| matches!(t, Ty::Ptr { is_const: false, .. } | Ty::Iface(_) | Ty::Closure { .. }));
            self.push_arg_borrows(arena, e, em, sum, sc, st, out);
        };
        match arena.get_expr(arg).0 {
            Expr::AddrOf(inner) => { self.push_keys(arena, *inner, eff_mut, sc, st, out); return; }
            Expr::Field { base, name } if name == "ptr" && matches!(self.expr_res.get(base), Some(ExprRes::SelfField(..) | ExprRes::Global(..))) => {
                let bt = self.expr_ty[base.0 as usize];
                if bt != NO_TY && (matches!(self.types.get(bt), Ty::Array { .. }) || self.vec_buf_elem(bt).is_some()) {
                    self.push_keys(arena, *base, eff_mut, sc, st, out); return;
                }
            }
            Expr::Cast { inner, .. } => { self.push_arg_borrows(arena, *inner, eff_mut, sum, sc, st, out); return; }
            Expr::StructLit { fields, .. } => { for f in fields { push_elem(f.value, out); } return; }
            Expr::ArrayLit(es) => { for &e in es { push_elem(e, out); } return; }
            Expr::Call { args, .. } if matches!(self.expr_res.get(&arg), Some(ExprRes::EnumConstruct(..))) => { for a in args { push_elem(a.value, out); } return; }
            _ => {}
        }
        let t = self.expr_ty[arg.0 as usize];
        if t == NO_TY || !is_escape_ty(&self.types, t, &mut Vec::new()) { return; }
        let mut_t = eff_mut || matches!(self.types.get(t), Ty::Iface(_) | Ty::Closure { .. });
        if let Expr::Ident(n) = arena.get_expr(arg).0 && self.is_local_expr(arg) && let Some(vid) = sc.lookup(n) {
            out.push((format!("#{vid}"), n.clone(), String::new(), mut_t));
            if let Some(bs) = st.borrows.get(&vid) {
                for &o in bs { out.push((format!("#{o}"), sc.name_of(o).to_string(), String::new(), mut_t)); }
            }
            if let Some(gs) = st.glob_alias.get(&vid) {
                for &g in gs { out.push((format!("@g{g}"), self.globals[g as usize].name.clone(), String::new(), mut_t)); }
            }
            return;
        }
        for o in self.expr_owners(arena, arg, sum, sc, st).0 {
            out.push((format!("#{o}"), sc.name_of(o).to_string(), String::new(), mut_t));
        }
        let mut gs = FxSet::default();
        self.expr_globals(arena, arg, sc, st, &mut gs);
        for g in gs { out.push((format!("@g{g}"), self.globals[g as usize].name.clone(), String::new(), mut_t)); }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_call_aliasing(&mut self, arena: &Arena, id: ExprId, callee: ExprId, args: &[CallArg], res: Option<&ExprRes>, sum: &SafetySummaries, sc: &mut SCtx, st: &State, span: Span) {
        if sc.in_trust { return; }
        let cap = args.len() + 1;
        let (mut groups, mut muts, mut reads, mut arena_g, mut arena_slot) = (
            Vec::<Vec<PlaceBorrow>>::with_capacity(cap), Vec::<Vec<PlaceBorrow>>::with_capacity(cap),
            Vec::<Vec<PlaceKey>>::with_capacity(cap), Vec::<Vec<PlaceKey>>::with_capacity(cap), Vec::<bool>::with_capacity(cap),
        );
        let push_ag = |e: ExprId, ag: &mut Vec<PlaceKey>| {
            for o in self.expr_owners(arena, e, sum, sc, st).1 { ag.push((format!("#{o}"), sc.name_of(o).to_string(), String::new())); }
        };
        if let Some((r, rm, aslot)) = match res {
            Some(ExprRes::MethodCall { recv, func }) => Some((*recv, sum.fn_mutates_self[func.0 as usize], !sum.closes_slot(*func, 0) && !sum.arena_mutates_slot(*func, 0) && !self.in_ar_place(arena, &sum.is_ar, *recv))),
            Some(ExprRes::IfaceCall { recv, .. }) => Some((*recv, true, false)),
            _ => None,
        } {
            let (mut g, mut m, mut rd, mut ag) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            self.push_recv_borrows(arena, r, rm, sum, sc, st, &mut g);
            self.collect_expr_muts(arena, r, sum, sc, st, &mut m, &mut rd);
            push_ag(r, &mut ag); groups.push(g); muts.push(m); reads.push(rd); arena_g.push(ag); arena_slot.push(aslot);
        } else if !args.is_empty() && let Some((g, aslot)) = self.implicit_borrow(res, sum, sc) {
            groups.push(vec![g]); muts.push(Vec::new()); reads.push(Vec::new()); arena_g.push(Vec::new()); arena_slot.push(aslot);
        }
        for (ai, a) in args.iter().enumerate() {
            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let aslot = matches!(res, Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) if !sum.closes_slot(*f, pi + 1) && !sum.arena_mutates_slot(*f, pi + 1) && !self.in_ar_place(arena, &sum.is_ar, a.value));
            let (mut g, mut m, mut rd, mut ag) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            // A callee may close a transferred owner while reading another argument.
            let exclusive = self.call_arg_is_mut(callee, res, pi) || sum.is_owning_expr(&self.types, &self.expr_ty, a.value);
            self.push_arg_borrows(arena, a.value, exclusive, sum, sc, st, &mut g);
            self.collect_expr_muts(arena, a.value, sum, sc, st, &mut m, &mut rd);
            push_ag(a.value, &mut ag); groups.push(g); muts.push(m); reads.push(rd); arena_g.push(ag); arena_slot.push(aslot);
        }
        self.report_aliasing(id, &groups, &muts, &reads, &arena_g, &arena_slot, true, Some((arena, sum, st)), sc, span);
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
                    return (derefed && sc.lookup(n).is_some_and(|v| sc.params.get(&v) == Some(&true) || st.param_alias.contains(&v)))
                        .then_some("dereferenced parameter");
                }
                _ => {}
            }
            match arena.get_expr(id).0 {
                Expr::Deref(b) => { derefed = true; id = *b; }
                Expr::Field { base, .. } => { if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) { derefed = true; } id = *base; }
                Expr::Index { base, .. } => {
                    let bt = self.expr_ty[base.0 as usize];
                    if bt != NO_TY && (matches!(self.types.get(bt), Ty::Ptr { .. } | Ty::Slice(_) | Ty::Bytes) || self.vec_buf_elem(bt).is_some()) { derefed = true; }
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
        } else if let Some(r) = self.local_root_vid(arena, target, sc) {
            st.alias.insert(r);
        }
    }

    pub(super) fn is_param_alias_expr(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> bool {
        if !self.is_escape_expr_ty(id) { return false; }
        match self.expr_res.get(&id) {
            Some(ExprRes::Local(n)) => sc.lookup(n).is_some_and(|v| sc.params.get(&v) == Some(&true) || st.param_alias.contains(&v)),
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
