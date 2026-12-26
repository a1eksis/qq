//! Resolve close paths at the binding site so a later shadow cannot retarget a `with`.
use super::{collect::Checker, fx::NO_TY, safety_alias::Writer, safety_state::*, *};

#[derive(Clone)]
pub(super) struct BoundPlace {
    pub vid: VarId,
    pub path: String,
    dynamic: bool,
}

impl Checker<'_> {

    pub(super) fn named_array_arg(&self, id: ExprId, callee: ExprId, res: Option<&ExprRes>, pi: usize) -> bool {
        self.is_borrowed_view(id, self.view_param_type(id, callee, res, pi))
    }

    // Named field order can differ from the declaration.
    pub(super) fn struct_field_type(&self, id: ExprId, i: usize, f: &LitField) -> TyId {
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY { return NO_TY; }
        let Ty::Struct(sid) = *self.types.get(ty) else { return NO_TY };
        let si = &self.types.structs[sid.0 as usize];
        let k = f.name.as_ref().and_then(|n| si.field_index(n)).unwrap_or(i);
        si.fields.get(k).map_or(NO_TY, |fd| fd.ty)
    }

    pub(super) fn array_element_type(&self, id: ExprId) -> TyId {
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY { NO_TY } else { self.types.elem_ty(ty).unwrap_or(NO_TY) }
    }
    // Recover the declaration only on a diagnostic. Reassignment may change
    // the borrow, but never the statement which introduced the local.
    pub(super) fn view_site(&self, arena: &Arena, sc: &SCtx, v: VarId) -> Option<Span> {
        let (&(kind, id), _) = sc.decl_vids.iter().find(|(_, local)| **local == v)?;
        let site = match kind {
            1..=3 | 6 | 7 => match arena.get_stmt(StmtId(id)) {
                (Stmt::Assign { target, .. }, _) => arena.get_expr(*target).1,
                (_, site) => site,
            },
            4 => {
                // Conditional bindings are keyed by condition, not statement.
                let mut sites = self.stmt_var_ty.keys().filter_map(|&sid| match arena.get_stmt(sid) {
                    (Stmt::If { cond_bind: Some(_), cond, .. } | Stmt::While { bind: Some(_), cond, .. }, site)
                        if cond.0 == id => Some(site),
                    _ => None,
                });
                let site = sites.next()?;
                if sites.any(|s| s != site) { return None; }
                site
            }
            _ => return None,
        };
        (site.end > site.start).then_some(site)
    }

    pub(super) fn is_lock_guard(&self, ty: TyId) -> bool {
        if ty == NO_TY { return false; }
        let Ty::Struct(sid) = *self.types.get(ty) else { return false };
        self.types.structs[sid.0 as usize].generic_origin.as_ref()
            .is_some_and(|(m, n, _)| n == "LockGuard" && super::lambda::is_par_mod(self.mod_meta(), *m))
    }

    // A guard write reaches both the guard and its lock. Only a view through
    // this guard should name it. Direct lock borrows keep the lock as writer.
    pub(super) fn view_guard(&self, sc: &SCtx, st: &State, writer: Option<Writer>, view: VarId, owner: VarId) -> Option<VarId> {
        let Writer::Local(v, guard) = writer? else { return None };
        let g = guard.unwrap_or(v);
        if !self.is_lock_guard(sc.var_ty(g)) || !st.borrows.get(&view)?.contains(&g) { return None; }
        (g == owner || st.borrows.get(&g).is_some_and(|roots| roots.contains(&owner))).then_some(g)
    }

    pub(super) fn stale_use_msg(&self, sc: &SCtx, reported: VarId, name: &str) -> String {
        let mut msg = Self::invalidation_msg(sc.name_of(reported), Some(format_args!("use of '{name}'")));
        if self.is_lock_guard(sc.var_ty(reported)) { msg.push_str(" (finish using the view before writing through or closing the guard)"); }
        msg
    }

    pub(super) fn with_copy_root(&self, arena: &Arena, mut id: ExprId, sc: &SCtx) -> bool {
        loop {
            if let Some(ExprRes::WithField(wn, ..)) = self.expr_res.get(&id) {
                return sc.with_roots.get(wn).is_some_and(|w| w.is_local_esc);
            }
            match arena.get_expr(id).0 {
                Expr::Field { base, .. } if self.is_ty(*base, |t| matches!(t, Ty::Struct(_))) => id = *base,
                Expr::Index { base, .. } if self.is_ty(*base, |t| matches!(t, Ty::Array { .. })) => id = *base,
                Expr::AddrOf(inner) | Expr::Cast { inner, .. } => id = *inner,
                _ => return false,
            }
        }
    }

    pub(super) fn local_root_vid(&self, arena: &Arena, id: ExprId, sc: &SCtx) -> Option<VarId> {
        self.place_root(arena, id, sc, false)
    }

    // A pointer to a vector names a binding, but never owns its indexed storage.
    pub(super) fn place_root(&self, arena: &Arena, mut id: ExprId, sc: &SCtx, owned: bool) -> Option<VarId> {
        loop {
            match arena.get_expr(id).0 {
                Expr::Ident(n) => return self.is_local_expr(id).then(|| sc.lookup(n)).flatten(),
                Expr::Field { base, .. } if self.is_ty(*base, |t| matches!(t, Ty::Struct(_))) => id = *base,
                Expr::Index { base, .. } => {
                    let bt = self.expr_ty[base.0 as usize];
                    if bt == NO_TY { return None; }
                    if !matches!(self.types.get(bt), Ty::Array { .. })
                        && !self.vec_buf_elem(bt).is_some_and(|(_, ptr, _)| !owned || !ptr) { return None; }
                    id = *base;
                }
                Expr::AddrOf(inner) | Expr::Cast { inner, .. } => id = *inner,
                _ => return None,
            }
        }
    }

    fn inline_record(&self, ty: TyId) -> bool {
        matches!(self.types.get(ty), Ty::Struct(s) if !self.types.structs[s.0 as usize].packed)
    }

    fn pointee_owner(&self, sc: &mut SCtx, name: &str) -> Option<VarId> {
        if sc.in_trust || sc.defer_base != 0 { return None; }
        sc.auto.proof_uses += 1;
        sc.auto.pointees.get(&sc.lookup(name)?).copied()
    }

    // Only fresh address bindings can prove the pointee. Rebinding a pointer
    // or taking its address retires the proof, even on a conditional path.
    pub(super) fn projected_root(&self, arena: &Arena, mut id: ExprId, sc: &mut SCtx) -> Option<VarId> {
        loop {
            match self.expr_res.get(&id) {
                Some(ExprRes::Local(n)) => return sc.lookup(n),
                Some(ExprRes::WithField(slot, ..)) => return sc.with_roots.get(slot)?.owner,
                _ => {}
            }
            let base = match arena.get_expr(id).0 {
                Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base) => *base,
                _ => return None,
            };
            let ty = self.expr_ty[base.0 as usize];
            if ty == super::fx::NO_TY { return None; }
            if let Ty::Ptr { inner, .. } = *self.types.get(ty) {
                if !matches!(arena.get_expr(id).0, Expr::Deref(_)) && !self.inline_record(inner) { return None; }
                let ExprRes::Local(n) = self.expr_res.get(&base)? else { return None };
                return self.pointee_owner(sc, n);
            }
            if !matches!(self.types.get(ty), Ty::Array { .. }) && !self.inline_record(ty) { return None; }
            id = base;
        }
    }

    // Only direct parameters and fields can be reinitialised after an explicit drop.
    // Taking the address of a packed field can itself require a new effect.
    pub(super) fn replacement_error(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State) -> String {
        let place = match (arena.get_expr(id).0, self.expr_res.get(&id)) {
            (Expr::Deref(p), _) => self.parameter_root(*p, sc, st).map(|v| (v, sc.name_of(v).to_owned())),
            (Expr::Field { base, name }, Some(ExprRes::FieldAccess(s, _))) if !self.types.structs[s.0 as usize].packed =>
                self.parameter_root(*base, sc, st).map(|v| (v, format!("&{}.{name}", sc.name_of(v)))),
            (Expr::Ident(name), Some(ExprRes::SelfField(s, _))) if !self.types.structs[s.0 as usize].packed =>
                sc.self_vid.map(|v| (v, format!("&{name}"))),
            _ => None,
        };
        let reason = "cannot drop the old value automatically";
        let target = self.extract_var_path(arena, id, sc)
            .or_else(|| place.as_ref().map(|&(v, _)| (v, String::new())));
        if let Some((v, path)) = target {
            if st.is_path_deferred(v, &path) {
                return format!("{reason} (cleanup is deferred, mutate in place)");
            }
            if st.is_path_closed(v, &path) {
                return format!("{reason} (make cleanup consistent on every path before assigning)");
            }
        }
        if let Some((_, arg)) = place {
            return format!("{reason} (prepare the replacement, then call 'drop_val({arg})' before assigning)");
        }
        format!("{reason} (mutate in place or assign directly to the owner)")
    }

    // A by-value `with` holds a copy. Only a pointer can designate an existing
    // owner. Resolve its storage now, before a shadow can change name lookup.
    pub(super) fn with_owner(&self, arena: &Arena, id: ExprId, sc: &mut SCtx) -> (Option<VarId>, bool) {
        if !self.is_ty(id, |t| matches!(t, Ty::Ptr { inner, .. } if self.inline_record(*inner))) { return (None, false); }
        if let Expr::AddrOf(base) = arena.get_expr(id).0 {
            let named = matches!(self.expr_res.get(base), Some(ExprRes::Local(_) | ExprRes::SelfField(..)));
            return (self.projected_root(arena, *base, sc), named);
        }
        let Some(ExprRes::Local(name)) = self.expr_res.get(&id) else { return (None, false) };
        (self.pointee_owner(sc, name), true)
    }

    pub(super) fn named_with_base(&self, id: ExprId, sc: &SCtx) -> Option<VarId> {
        let ExprRes::WithField(slot, ..) = self.expr_res.get(&id)? else { return None };
        let w = sc.with_roots.get(slot)?;
        w.named.then_some(w.place.as_ref()?.vid)
    }

    // A named pointer can refer to a field of another owner. Snapshot that projection
    // at the with statement, before a local of the same name can shadow the pointer.
    pub(super) fn with_aliases(&self, arena: &Arena, id: ExprId, place: Option<&BoundPlace>, sum: &super::safety_sum::SafetySummaries, sc: &SCtx, st: &State) -> Vec<(VarId, String)> {
        let mut aliases = Vec::new();
        let Some(p) = place else { return aliases };
        if p.dynamic || !self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) { return aliases; }
        for (v, _, via) in self.pointer_values(arena, id, sum, sc, st, false) {
            if v == p.vid { continue; }
            let dest = (v, via.map_or_else(String::new, |p| p.path.clone()));
            if !aliases.contains(&dest) { aliases.push(dest); }
        }
        aliases
    }

    pub(super) fn close_with_aliases(&mut self, arena: &Arena, target: ExprId, id: ExprId, close: (ExprId, &str, Span), sc: &mut SCtx, st: &mut State) {
        let Some(ExprRes::WithField(slot, ..)) = self.expr_res.get(&id) else { return };
        let Some(w) = sc.with_roots.get(slot) else { return };
        let Some(p) = &w.place else { return };
        if w.aliases.is_empty() { return; }
        let Some((vid, path)) = self.extract_var_path(arena, target, sc) else { return };
        let Some(suffix) = path.strip_prefix(&p.path) else { return };
        let (cid, kind, span) = close;
        let aliases = w.aliases.clone();
        if aliases.len() > 1 && self.check_close_roots(sc, st, cid, span, aliases.iter().map(|p| p.0)) { return; }
        for (owner, mut prefix) in aliases {
            prefix.push_str(suffix);
            self.close_vid(cid, owner, &prefix, span, sc, st, kind, cid.0 | (1 << 30), Some(vid));
        }
    }

    pub(super) fn with_place(&self, arena: &Arena, id: ExprId, sc: &SCtx) -> Option<BoundPlace> {
        let place = match arena.get_expr(id).0 {
            Expr::AddrOf(inner) => match arena.get_expr(*inner).0 { Expr::Deref(p) => *p, _ => *inner },
            _ => id,
        };
        self.bound_place(arena, place, sc, &[])
    }

    pub(super) fn bound_place(&self, arena: &Arena, id: ExprId, sc: &SCtx, inner: &[&str]) -> Option<BoundPlace> {
        let (root, segs, dynamic) = self.peel_place_segs(arena, id, false);
        let (vid, path) = match self.expr_res.get(&root)? {
            ExprRes::Local(n) if !inner.contains(&n.as_str()) => (sc.lookup(n)?, Self::join_segs(segs, None)),
            ExprRes::SelfField(sid, idx) => (sc.self_vid?, Self::join_segs(segs, Some(&self.types.structs[sid.0 as usize].fields[*idx].name))),
            ExprRes::WithField(key, sid, idx) => {
                let name = &self.types.structs[sid.0 as usize].fields[*idx].name;
                let Some(w) = sc.with_roots.get(key) else {
                    let vid = self.use_param_vid(sc, key, *sid)?;
                    return Some(BoundPlace { vid, path: Self::join_segs(segs, Some(name)), dynamic });
                };
                let p = w.place.as_ref()?;
                // A dynamic index already collapsed the projection to its containing array.
                if p.dynamic { return Some(p.clone()); }
                let mut path = p.path.clone();
                path.push_str(&Self::join_segs(segs, Some(name)));
                (p.vid, path)
            }
            _ => return None,
        };
        Some(BoundPlace { vid, path, dynamic })
    }

    pub(super) fn extract_var_path(&self, arena: &Arena, id: ExprId, sc: &SCtx) -> Option<(VarId, String)> {
        self.bound_place(arena, id, sc, &[]).map(|p| (p.vid, p.path))
    }

    // A receiver is borrowed before its arguments run. A by-value transfer
    // inside a later argument is a move even when the callee never mutates it.
    pub(super) fn check_receiver_live(&mut self, arena: &Arena, recv: ExprId, span: Span, sc: &mut SCtx, st: &State) {
        let Some((v, path)) = self.extract_var_path(arena, recv, sc) else { return };
        if st.closed.contains(&v) || (!path.is_empty() && st.is_path_closed(v, &path)) {
            self.emit_e123(sc, recv, span, format!("use of closed/freed variable '{}'", sc.name_of(v)));
        } else if st.moved.contains(&v) {
            self.emit_e123(sc, recv, span, format!("use of moved owning value '{}'", sc.name_of(v)));
        }
    }

    pub(super) fn check_closed_field(&mut self, arena: &Arena, id: ExprId, sc: &mut SCtx, st: &State) {
        if !st.closed_paths.is_empty() && let Some((v, path)) = self.extract_var_path(arena, id, sc)
            && !path.is_empty() && !st.closed.contains(&v) && st.is_path_closed(v, &path) {
            self.emit_e123(sc, id, arena.get_expr(id).1, format!("use of closed field '{}{path}'", sc.name_of(v)));
        }
    }

    pub(super) fn read_bound_field(&mut self, arena: &Arena, id: ExprId, sc: &mut SCtx, st: &State, projected: bool, dest: Dest) -> bool {
        let (root, esc, read) = match self.expr_res.get(&id) {
            Some(ExprRes::SelfField(..)) => (sc.self_vid, false, dest != Dest::Place),
            Some(ExprRes::WithField(key, ..)) if let Some(w) = sc.with_roots.get(key) => {
                let arr_esc = self.is_ty(id, |t| matches!(t, Ty::Array { .. })) && !(dest == Dest::Return && self.returns_array(id, sc));
                let esc = (w.is_local_esc && arr_esc)
                    || (self.is_escape_expr_ty(id) && (w.val_esc || w.vid.is_some_and(|v| st.alias.contains(&v))));
                (w.place.as_ref().map(|p| p.vid), esc, true)
            }
            Some(ExprRes::WithField(key, sid, _)) => (self.use_param_vid(sc, key, *sid), false, true),
            _ => return false,
        };
        if let Some(v) = root {
            let span = arena.get_expr(id).1;
            if st.closed.contains(&v) { self.emit_e123(sc, id, span, format!("use of closed/freed variable '{}'", sc.name_of(v))); }
            else if st.moved.contains(&v) { self.emit_e123(sc, id, span, format!("use of moved owning value '{}'", sc.name_of(v))); }
            else if !projected { self.check_closed_field(arena, id, sc, st); }
            if read && !st.intra.is_empty() { self.intra_check_read(arena, id, sc, st); }
        }
        esc
    }
}
