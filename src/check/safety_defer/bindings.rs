//! Keep the pointer bindings read by a deferred close stable until it runs.
use super::*;

#[derive(Clone, Copy)]
pub(in crate::check) struct PendingCleanupNote { diag: usize, vid: VarId, deferred: bool }

fn cleanup_origin<'a>(arena: &Arena, mut items: impl Iterator<Item = &'a Cleanup>, vid: VarId, deferred: bool) -> Option<crate::span::EffectOrigin> {
    let span = items.find_map(|item| match item {
        Cleanup::Raii { bind_vid, span, .. } if !deferred && *bind_vid == vid => Some(*span),
        Cleanup::Defer { sid, managed, .. } if deferred && managed.contains(&vid) => Some(arena.get_stmt(*sid).1),
        _ => None,
    })?;
    Some(crate::span::EffectOrigin { span, reason: "cleanup scheduled here".into(), chain: Vec::new() })
}

impl Checker<'_> {
    pub(super) fn report_cleanup_view(&mut self, arena: &Arena, sc: &mut SCtx, (span, eid, owners): (Span, ExprId, &OwnerPair), inv: Invalidation, view: Option<VarId>) {
        let name = sc.name_of(inv.reported);
        let mut roots = owners.0.iter().chain(&owners.1);
        let site = if inv.mutation.is_none() && inv.own == inv.reported && roots.next() == Some(&inv.own)
            && roots.all(|&v| v == inv.own) && name != "?" && !name.contains('$') { self.view_site(arena, sc, inv.own) } else { None };
        let msg = if site.is_some() {
            format!("scope cleanup closes '{name}' before this view can be used (keep the owner alive or make an owned copy)")
        } else { Self::invalidation_msg(name, None) };
        let n = self.diags.items.len();
        self.emit_e130(sc, eid.0 | (1 << 28), span, msg, inv.mutation, view.map(|v| (arena, v)));
        if let Some(span) = site && let Some(d) = self.diags.items.get_mut(n) {
            d.origin = Some(crate::span::EffectOrigin { span, reason: "owner declared here".into(), chain: Vec::new() });
        }
    }

    pub(super) fn report_managed_move(&mut self, arena: &Arena, (id, span): (ExprId, Span), sc: &mut SCtx, vid: VarId, raii: bool, deferred: bool) {
        if !sc.seen_e123.insert(id.0) { return; }
        let name = sc.name_of(vid);
        let msg = if raii && deferred {
            format!("cannot move '{name}' with both 'use' and 'defer' scheduled (remove both to transfer ownership)")
        } else if deferred {
            format!("cannot move '{name}' while a 'defer' needs it (borrow it or let the new owner handle cleanup)")
        } else {
            format!("cannot move '{name}' from a 'use' binding (bind without 'use' to transfer ownership)")
        };
        let origin = cleanup_origin(arena, sc.cleanups.iter().flatten().rev(), vid, deferred);
        let diag = self.diags.items.len();
        self.diags.error("E123", span, msg);
        if origin.is_none() && sc.defer_base != 0 {
            // The running defer's frame is detached. Resolve only if an earlier cleanup is still pending.
            sc.pending_cleanup_notes.push(PendingCleanupNote { diag, vid, deferred });
        }
        self.diags.items[diag].origin = origin;
    }

    pub(super) fn finish_cleanup_notes(&mut self, arena: &Arena, sc: &mut SCtx, mark: usize, pending: &[Cleanup]) {
        let mut keep = mark;
        for i in mark..sc.pending_cleanup_notes.len() {
            let note = sc.pending_cleanup_notes[i];
            if let Some(origin) = cleanup_origin(arena, pending.iter().rev(), note.vid, note.deferred) {
                self.diags.items[note.diag].origin = Some(origin);
            } else if sc.defer_base != 0 {
                // An enclosing defer can also have detached its frame.
                sc.pending_cleanup_notes[keep] = note;
                keep += 1;
            }
        }
        sc.pending_cleanup_notes.truncate(keep);
    }

    pub(super) fn guard_call_update(&self, arena: &Arena, call: ExprId, target: ExprId, sum: &SafetySummaries) -> bool {
        match self.expr_res.get(&call) {
            Some(ExprRes::MethodCall { recv, func } | ExprRes::PushFStr { recv: Some(recv), push_fn: func, .. }) if *recv == target =>
                !sum.closes_slot(*func, 0) && !sum.stores_to_global(*func, 0),
            Some(ExprRes::Fn(func) | ExprRes::MethodCall { func, .. }) => {
                let Expr::Call { args, .. } = arena.get_expr(call).0 else { return false };
                let ord = self.call_arg_order.get(&call);
                args.iter().enumerate().any(|(ai, a)| {
                    let pl = if let Expr::AddrOf(p) = arena.get_expr(a.value).0 { *p } else { a.value };
                    let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
                    pl == target && !sum.closes_slot(*func, pi + 1) && !sum.stores_to_global(*func, pi + 1)
                })
            }
            _ => false,
        }
    }

    // A write through the final pointer still updates the same object.
    fn defer_pin(&self, arena: &Arena, sc: &SCtx, recv: ExprId, path: &str) -> Option<usize> {
        let mut id = recv;
        loop {
            if self.is_ty(id, |t| matches!(t, Ty::Ptr { .. } | Ty::Iface(_))) {
                return Some(if id == recv { path.len() } else { self.extract_var_path(arena, id, sc)?.1.len() });
            }
            id = match *arena.get_expr(id).0 {
                Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base) => base,
                _ => return None,
            };
        }
    }

    pub(in super::super) fn check_defer_write(&mut self, arena: &Arena, target: ExprId, sc: &mut SCtx, st: &State, span: Span) {
        if !self.is_ty(target, |t| matches!(t, Ty::Ptr { .. } | Ty::Iface(_) | Ty::Struct(_) | Ty::Array { .. })) { return; }
        let mut id = target;
        while let Expr::Deref(inner) = arena.get_expr(id).0 { id = *inner; }
        let Some((v, path)) = self.extract_var_path(arena, id, sc) else { return };
        if st.deferred_paths.iter().any(|((root, p), &pin)| {
            let prefix = path.len() < pin || (path.len() == pin && id == target);
            *root == v && pin != 0 && prefix && paths_overlap(&path, p)
        }) {
            let name = sc.name_of(v);
            self.emit_e123(sc, target, span, format!("cannot reassign '{name}{path}' while managed by 'use'/'defer'"));
        }
    }

    fn defer_call(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, mut add: impl FnMut(ExprId)) {
        let Expr::Call { callee, args, .. } = arena.get_expr(id).0 else { return };
        let res = self.expr_res.get(&id);
        let f = match res {
            Some(ExprRes::MethodCall { recv, .. } | ExprRes::IfaceCall { recv, .. })
                if self.is_receiver_cleanup(arena.get_expr(*callee).0, args, res)
                => return add(*recv),
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::Free) | Builtin::DropVal(Some(_)))) if args.len() == 1
                => return add(peel_casts(arena, args[0].value)),
            Some(ExprRes::MethodCall { recv, func }) => {
                if sum.must_close_slot(*func, 0) { add(*recv); }
                *func
            }
            Some(ExprRes::Fn(f)) => *f,
            _ => return,
        };
        let order = self.call_arg_order.get(&id);
        for (i, arg) in args.iter().enumerate() {
            let p = order.and_then(|o| o.get(i)).copied().unwrap_or(i);
            if p < 63 && sum.must_close_slot(f, p + 1) { add(peel_casts(arena, arg.value)); }
        }
    }

    // Locals declared inside the deferred block must not pin same-named outer bindings.
    fn defer_closes<'a>(&self, arena: &'a Arena, body: &[StmtId], sum: &SafetySummaries, inner: &mut Vec<&'a str>, visit: &mut impl FnMut(ExprId, &[&str])) {
        for &sid in body {
            let mark = inner.len();
            let mut nested = |b: &[StmtId], names: &mut Vec<&'a str>| {
                self.defer_closes(arena, b, sum, names, visit);
                names.truncate(mark);
            };
            match arena.get_stmt(sid).0 {
                Stmt::Expr(e) => self.defer_call(arena, *e, sum, |ce| visit(ce, inner)),
                Stmt::DeclVar { name, .. } | Stmt::UseBind { name, .. } => inner.push(name),
                Stmt::Unpack { names, shadow: true, .. } => inner.extend(names.iter().filter(|n| *n != "_").map(String::as_str)),
                Stmt::If { cond_bind, then_body, elifs, else_body, .. } => {
                    inner.extend(cond_bind.as_deref()); nested(then_body, inner);
                    for (bind, _, b) in elifs { inner.extend(bind.as_deref()); nested(b, inner); }
                    nested(else_body, inner);
                }
                Stmt::Match { arms, .. } => for a in arms {
                    let pat = match &a.pat { Pattern::Or(ps) => ps.first().unwrap_or(&a.pat), p => p };
                    if let Pattern::Variant { binds, .. } = pat { inner.extend(binds.iter().map(String::as_str)); }
                    nested(&a.body, inner);
                },
                Stmt::While { bind, body, .. } => { inner.extend(bind.as_deref()); nested(body, inner); }
                Stmt::ForRange { var, body, .. } | Stmt::ForIter { var, body, .. } => { inner.push(var); nested(body, inner); }
                Stmt::Trust { body, .. } | Stmt::Defer(body) => nested(body, inner),
                _ => {}
            }
        }
    }

    pub(in super::super) fn register_defer(&self, arena: &Arena, sid: StmtId, body: &[StmtId], sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        let (mut managed, mut managed_paths) = (Vec::new(), Vec::new());
        self.defer_closes(arena, body, sum, &mut Vec::new(), &mut |mut ce, inner| {
            while let Expr::Deref(inner) = arena.get_expr(ce).0 { ce = *inner; }
            if let Some(place) = self.bound_place(arena, ce, sc, inner) {
                let (v, p) = (place.vid, place.path);
                if p.is_empty() {
                    // A deferred close reads its receiver at exit. Keep both the binding and its targets.
                    if st.deferred.insert(v) { managed.push(v); }
                    if self.is_ty(ce, |t| matches!(t, Ty::Ptr { .. })) && let Some(bs) = st.borrows.get(&v) {
                        for &o in bs { if st.deferred.insert(o) { managed.push(o); } }
                    }
                } else {
                    let pin = self.defer_pin(arena, sc, ce, &p);
                    if pin.is_some() && st.deferred.insert(v) { managed.push(v); }
                    if let std::collections::hash_map::Entry::Vacant(entry) = st.deferred_paths.entry((v, p.clone())) {
                        entry.insert(pin.unwrap_or(0));
                        managed_paths.push((v, p));
                    }
                }
            }
        });
        if let Some(top) = sc.cleanups.last_mut() {
            // Later declarations go in a new scope. Each with root already has a unique statement key.
            top.push(Cleanup::Defer { sid, depth: sc.scopes.len(), in_trust: sc.in_trust, managed, managed_paths });
            sc.scopes.push(FxMap::default());
        }
    }
}
