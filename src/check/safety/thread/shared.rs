use super::*;

enum ThreadIssue<'a> {
    Text(String),
    Sync { ty: TyId, close: bool, fields: Vec<&'a str> },
}

impl<'a> ThreadIssue<'a> {
    // Collect names only as a failed check returns. An opaque field resets the path.
    fn at_field(mut self, name: Option<&'a str>) -> Self {
        if let Self::Sync { fields, .. } = &mut self {
            if let Some(name) = name { fields.push(name); } else { fields.clear(); }
        }
        self
    }
}

impl Checker<'_> {
    pub(in crate::check) fn check_chan_send(&mut self, ty: TyId, span: Span, sc: &mut SCtx) {
        self.check_call_send(ty, span, sc, None);
    }

    pub(in crate::check) fn check_call_send(&mut self, ty: TyId, span: Span, sc: &mut SCtx, callee: Option<ExprId>) {
        if sc.in_trust || sc.fn_has_mem || sc.skip_send { return; }
        if let Some(mut msg) = self.thread_error(ty, 0, &mut Vec::new())
            && sc.seen_e134.insert((span.file.0, span.start))
        {
            if callee.is_some_and(|f| self.can_lock_shared_payload(f)) {
                msg.push_str(" (use par.shared_lock and read via .with)");
            }
            // Later implicit cleanup specializations can have different origins across stages.
            let at = sc.auto.caller.filter(|_| self.legacy_safety_runs == 1)
                .and_then(|f| self.fn_inst_span.get(&f).copied()).filter(|at|
                    self.sm.files.get(span.file.0 as usize).is_some_and(|f| f.in_sdk)
                        && self.sm.files.get(at.file.0 as usize).is_some_and(|f| !f.in_sdk));
            if let Some(at) = at && self.diags.items.iter().any(|d|
                d.code == "E134" && d.span.file == at.file && d.span.start == at.start && d.msg == msg)
            {
                return;
            }
            self.diags.error("E134", at.unwrap_or(span), msg);
        }
    }

    fn can_lock_shared_payload(&self, id: ExprId) -> bool {
        let Some(&ExprRes::Fn(fid)) = self.expr_res.get(&id) else { return false };
        let sig = &self.fns[fid.0 as usize];
        let modules = self.mod_meta();
        if !is_par_mod(modules, sig.module) || sig.name.split('$').next() != Some("shared") { return false; }
        self.fn_type_subst.get(&fid).and_then(|s| s.get("T")).is_some_and(|&ty|
            is_send_ty(&self.types, modules, ty, &mut Vec::new())
                && self.thread_issue(ty, 2, &mut Vec::new()).is_none())
    }

    pub(super) fn thread_error(&self, ty: TyId, mode: u8, seen: &mut Vec<(TyId, u8)>) -> Option<String> {
        Some(match self.thread_issue(ty, mode, seen)? {
            ThreadIssue::Text(msg) => msg,
            ThreadIssue::Sync { ty, close, fields } => {
                let reason = if close { " defines close() and" } else { "" };
                let mut msg = format!("'{}'", self.diagnostic_type(ty));
                if !fields.is_empty() {
                    msg.push_str(" in field '");
                    for (i, name) in fields.into_iter().rev().enumerate() {
                        if i > 0 { msg.push('.'); }
                        msg.push_str(name);
                    }
                    msg.push('\'');
                }
                msg.push_str(reason);
                msg.push_str(" does not support shared reads (requires Sync)");
                msg
            }
        })
    }

    fn thread_source_field(&self, ty: TyId) -> bool {
        let Some((sid, false)) = self.types.source_record(ty) else { return false };
        let s = &self.types.structs[sid.0 as usize];
        let mi = s.generic_origin.as_ref().map_or(s.module, |(mi, _, _)| *mi);
        self.mod_meta().get(mi).is_some_and(|m| !m.is_std) && !s.name.starts_with("__tup$")
    }

    // An ordinary value can contain a Shared even under another transfer handle.
    // The same payload can occur behind a lock and in a directly shared field.
    // mode: 0 = ordinary, 1 = local Chan, 2 = across thread boundary (Send), 3 = shared reads (Sync).
    fn thread_issue(&self, ty: TyId, mode: u8, seen: &mut Vec<(TyId, u8)>) -> Option<ThreadIssue<'_>> {
        if ty == NO_TY || seen.contains(&(ty, mode)) { return None; }
        seen.push((ty, mode));
        let shared = mode == 3;
        let mm = self.mod_meta();
        let sync_error = |close| ThreadIssue::Sync { ty, close, fields: Vec::new() };
        if let Some((name, args)) = send_container_args(&self.types, mm, ty) {
            if let Some(&bad) = args.iter().find(|&&t| !is_send_ty(&self.types, mm, t, &mut Vec::new())) {
                return Some(ThreadIssue::Text(format!("'{name}<{}>' requires a Send element type", self.diagnostic_type(bad))));
            }
            if shared && !matches!(name, "Shared" | "SharedLock" | "OneShot" | "SyncCell" | "Chan") { return Some(sync_error(false)); }
            // SharedLock, OneShot and Chan serialize access. SyncCell is an audited Sync boundary.
            let next = if name == "Shared" { 3 } else if mode == 0 && name == "Chan" { 1 } else { 2 };
            return args.iter().find_map(|&t| self.thread_issue(t, next, seen));
        }
        if matches!(self.types.get(ty), Ty::Struct(_)) && let Some((_, _, elem)) = self.vec_buf_elem(ty) {
            return self.thread_issue(elem, mode, seen);
        }
        if let Ty::Struct(sid) = *self.types.get(ty) && let Some(elem) = cell_generic_elem(&self.types, mm, sid, "Cell") {
            if !is_view_free_ty(&self.types, mm, elem, &mut Vec::new()) {
                return Some(ThreadIssue::Text(format!("'Cell<{}>' requires a view-free element type (cannot hold borrowed views or pointers)", self.diagnostic_type(elem))));
            }
            if shared { return Some(sync_error(false)); }
            return self.thread_issue(elem, mode, seen);
        }
        if shared && matches!(*self.types.get(ty), Ty::Struct(sid) if is_no_sync_struct(&self.types, mm, sid)) {
            return Some(sync_error(false));
        }
        if shared && self.explicit_close(ty) { return Some(sync_error(self.thread_source_field(ty))); }
        if mode >= 2 && self.close_uses_state(ty) {
            return Some(ThreadIssue::Text(format!("'{}' has a 'close()' method with 'uses state' and cannot run across threads (synchronize global state with atomics or a mutex)", self.diagnostic_type(ty))));
        }
        match *self.types.get(ty) {
            Ty::FnPtr { ret, .. } => {
                if mode > 0 && self.fnptr_uses_state(ty) {
                    return Some(ThreadIssue::Text(format!(
                        "'{}' may access mutable global state ('uses state') across threads", self.diagnostic_type(ty)
                    )));
                }
                if mode >= 2 { self.thread_issue(ret, 2, seen).map(|issue| issue.at_field(None)) } else { None }
            }
            Ty::Ptr { inner, .. } | Ty::Opt(inner) | Ty::Slice { inner, .. } | Ty::Array { inner, .. } =>
                self.thread_issue(inner, mode, seen),
            Ty::Struct(sid) => {
                if mode > 0 && let Some(fid) = self.types.owned_invoke(sid)
                    && (self.fns[fid.0 as usize].effective_effects().0 & Effects::STATE.0) != 0
                {
                    return Some(ThreadIssue::Text("owned closure with 'uses state' cannot run across threads (use par.SharedLock)".into()));
                }
                self.types.structs[sid.0 as usize].fields.iter()
                    .find_map(|f| self.thread_issue(f.ty, mode, seen).map(|issue| {
                        issue.at_field(self.thread_source_field(ty).then_some(f.name.as_str()))
                    }))
            }
            Ty::Enum(eid) => self.types.enums[eid.0 as usize].variants.iter().flat_map(|v| &v.fields)
                .find_map(|f| self.thread_issue(f.1, mode, seen).map(|issue| issue.at_field(None))),
            _ => None,
        }
    }
}
