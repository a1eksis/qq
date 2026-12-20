//! Keep the pointer bindings read by a deferred close stable until it runs.
use super::*;

impl Checker<'_> {
    // A write through the final pointer still updates the same object.
    fn defer_pin(&self, arena: &Arena, sc: &SCtx, recv: ExprId, path: &str) -> Option<usize> {
        let mut id = recv;
        loop {
            if self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) {
                return Some(if id == recv { path.len() } else { self.extract_var_path(arena, id, sc)?.1.len() });
            }
            id = match *arena.get_expr(id).0 {
                Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base) => base,
                _ => return None,
            };
        }
    }

    pub(in super::super) fn check_defer_write(&mut self, arena: &Arena, target: ExprId, sc: &mut SCtx, st: &State, span: Span) {
        if !self.is_ty(target, |t| matches!(t, Ty::Ptr { .. } | Ty::Struct(_) | Ty::Array { .. })) { return; }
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

    pub(in super::super) fn register_defer(&self, arena: &Arena, sid: StmtId, body: &[StmtId], sc: &mut SCtx, st: &mut State) {
        let mut closes = Vec::new();
        collect_defer_closes(arena, &self.expr_res, body, &mut closes);
        let (mut managed, mut managed_paths) = (Vec::new(), Vec::new());
        for mut ce in closes {
            while let Expr::Deref(inner) = arena.get_expr(ce).0 { ce = *inner; }
            if let Some((v, p)) = self.extract_var_path(arena, ce, sc) {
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
        }
        if let Some(top) = sc.cleanups.last_mut() {
            // Later declarations go in a new scope. Each with root already has a unique statement key.
            top.push(Cleanup::Defer { sid, depth: sc.scopes.len(), in_trust: sc.in_trust, managed, managed_paths });
            sc.scopes.push(FxMap::default());
        }
    }
}
