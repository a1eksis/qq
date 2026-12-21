//! E134 at SDK boundaries. Send also informs cleanup and does not imply shared access.
use super::*;

impl Checker<'_> {
    pub(in super::super) fn check_chan_send(&mut self, ty: TyId, span: Span, sc: &mut SCtx) {
        if sc.in_trust || sc.fn_has_mem || sc.skip_send { return; }
        if let Some(msg) = self.thread_error(ty, false, &mut Vec::new())
            && sc.seen_e134.insert((span.file.0, span.start))
        {
            self.diags.error("E134", span, msg);
        }
    }

    // An ordinary value can contain a Shared even under another transfer handle.
    // The same payload can occur behind a lock and in a directly shared field.
    fn thread_error(&self, ty: TyId, shared: bool, seen: &mut Vec<(TyId, bool)>) -> Option<String> {
        if ty == NO_TY || seen.contains(&(ty, shared)) { return None; }
        seen.push((ty, shared));
        let mm = self.mod_meta();
        let sync_error = || format!("'{}' does not support shared reads (requires Sync)", self.types.display(ty));
        if let Some((name, args)) = send_container_args(&self.types, mm, ty) {
            if let Some(&bad) = args.iter().find(|&&t| !is_send_ty(&self.types, mm, t, &mut Vec::new())) {
                return Some(format!("'{name}<{}>' requires a Send element type", self.types.display(bad)));
            }
            if shared && !matches!(name, "Shared" | "SharedLock" | "OneShot") { return Some(sync_error()); }
            // The mutex protects the contents of a SharedLock or OneShot.
            return args.iter().find_map(|&t| self.thread_error(t, name == "Shared", seen));
        }
        if matches!(self.types.get(ty), Ty::Struct(_)) && let Some((_, _, elem)) = self.vec_buf_elem(ty) {
            return self.thread_error(elem, shared, seen);
        }
        if shared && self.explicit_close(ty) { return Some(sync_error()); }
        match *self.types.get(ty) {
            Ty::Ptr { inner, .. } | Ty::Opt(inner) | Ty::Slice { inner, .. } | Ty::Array { inner, .. } =>
                self.thread_error(inner, shared, seen),
            Ty::Struct(sid) => self.types.structs[sid.0 as usize].fields.iter()
                .find_map(|f| self.thread_error(f.ty, shared, seen)),
            Ty::Enum(eid) => self.types.enums[eid.0 as usize].variants.iter().flat_map(|v| &v.fields)
                .find_map(|f| self.thread_error(f.1, shared, seen)),
            _ => None,
        }
    }

    pub(in super::super) fn check_par_call_send(&mut self, func: FnId, span: Span, sc: &mut SCtx) {
        if sc.in_trust || sc.fn_has_mem || sc.skip_send { return; }
        let sig = &self.fns[func.0 as usize];
        let mm = self.mod_meta();
        if !is_par_mod(mm, sig.module) { return; }
        let name = sig.name.split('$').next().unwrap_or(&sig.name);
        if !matches!(name, "go" | "go_void" | "pool_submit" | "for_each" | "map" | "reduce" | "join"
            | "join2" | "shared" | "shared_lock" | "locked" | "oneshot") { return; }
        let Some(subst) = self.fn_type_subst.get(&func) else { return };
        let mut tys: Vec<(&str, TyId)> = subst.iter().map(|(k, &v)| (k.as_str(), v)).collect();
        tys.sort_by_key(|(k, _)| *k);
        let error = if let Some(&(_, bad)) = tys.iter().find(|&&(_, t)| !is_send_ty(&self.types, mm, t, &mut Vec::new())) {
            Some(format!("'par.{name}' requires a Send type argument, got '{}'", self.types.display(bad)))
        } else {
            tys.into_iter().find_map(|(param, ty)| {
                let shared = matches!(name, "shared" | "for_each" | "reduce") || (name == "map" && param == "T");
                self.thread_error(ty, shared, &mut Vec::new())
            })
        };
        if let Some(msg) = error && sc.seen_e134.insert((span.file.0, span.start)) {
            self.diags.error("E134", span, msg);
        }
    }
}
