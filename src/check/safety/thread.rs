//! E134 at SDK boundaries. Send also informs cleanup and does not imply shared access.
use super::*;

pub(in super::super) fn is_view_free_ty(types: &TypeArena, m: ModMeta<'_>, ty: TyId, seen: &mut Vec<TyId>) -> bool {
    if ty == NO_TY || seen.contains(&ty) { return true; }
    seen.push(ty);
    match *types.get(ty) {
        Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Bytes | Ty::Iface(_) | Ty::Str | Ty::Closure { .. } => false,
        Ty::Opt(i) | Ty::Array { inner: i, .. } => is_view_free_ty(types, m, i, seen),
        Ty::Struct(sid) => {
            if types.erased_signature(ty).is_some() { return true; }
            if let Some((_, _, et)) = vec_buf_elem_with(types, ty, |i| &m[i].name, |i| m[i].is_std) { return is_view_free_ty(types, m, et, seen); }
            if let Some(et) = box_elem(types, m, ty) { return is_view_free_ty(types, m, et, seen); }
            if let Some((_, args)) = send_container_args(types, m, ty) { return args.iter().all(|&et| is_view_free_ty(types, m, et, seen)); }
            let s = &types.structs[sid.0 as usize];
            if let Some(mn) = std_short_name(m, s.module) {
                if mn == "map" && s.name == "U64Map" || mn == "mem" && s.name == "Arena" { return true; }
                if mn == "map" && s.name == "StrMap" { return false; }
                if let Some((om, on, args)) = &s.generic_origin && std_short_name(m, *om) == Some("map") && on == "Map" {
                    return args.iter().all(|&et| is_view_free_ty(types, m, et, seen));
                }
            }
            s.fields.iter().all(|f| is_view_free_ty(types, m, f.ty, seen))
        }
        Ty::Enum(eid) => types.enums[eid.0 as usize].variants.iter().all(|v| v.fields.iter().all(|(_, ft, _)| is_view_free_ty(types, m, *ft, seen))),
        _ => true,
    }
}

impl Checker<'_> {
    pub(in super::super) fn check_binding_send(&mut self, arena: &Arena, value: Option<ExprId>, ty: TyId, span: Span, sc: &mut SCtx) {
        // Calls and record literals check their own types. Optionals check the same payload.
        if let Some(id) = value && matches!(arena.get_expr(id).0, Expr::Call { .. } | Expr::StructLit { .. }) {
            let from = self.expr_ty[id.0 as usize];
            if from == ty || from != NO_TY && ty != NO_TY && self.types.unwrap_opts(from) == self.types.unwrap_opts(ty) { return; }
        }
        self.check_chan_send(ty, span, sc);
    }

    pub(in super::super) fn check_chan_send(&mut self, ty: TyId, span: Span, sc: &mut SCtx) {
        if sc.in_trust || sc.fn_has_mem || sc.skip_send { return; }
        if let Some(msg) = self.thread_error(ty, 0, &mut Vec::new())
            && sc.seen_e134.insert((span.file.0, span.start))
        {
            self.diags.error("E134", span, msg);
        }
    }

    fn fnptr_uses_state(&self, ty: TyId) -> bool {
        if self.globals.is_empty() { return false; }
        let Ty::FnPtr { params, ret } = self.types.get(ty) else { return false };
        self.expr_res.values().any(|r| {
            let ExprRes::FnVal(fid) = *r else { return false };
            let s = &self.fns[fid.0 as usize];
            (s.effective_effects().0 & Effects::STATE.0) != 0
                && !s.fallible && s.errs.is_empty() && s.recv.is_none() && s.ret == *ret
                && s.params.len() == params.len()
                && s.params.iter().zip(params).all(|((_, pt, _), p)| self.types.fn_param_accepts(*pt, *p))
        })
    }

    fn close_uses_state(&self, ty: TyId) -> bool {
        if self.globals.is_empty() || ty == NO_TY { return false; }
        let (direct, origin, module, name) = match *self.types.get(ty) {
            Ty::Struct(id) => {
                let s = &self.types.structs[id.0 as usize];
                (self.method_map[id.0 as usize].get("close"), &s.generic_origin, s.module, &s.name)
            }
            Ty::Enum(id) => {
                let e = &self.types.enums[id.0 as usize];
                (self.enum_method_map.get(&(id, "close".into())), &e.generic_origin, e.module, &e.name)
            }
            _ => return false,
        };
        if let Some(&fid) = direct {
            let s = &self.fns[fid.0 as usize];
            return s.params.is_empty() && (s.effective_effects().0 & Effects::STATE.0) != 0;
        }
        let (mi, nm) = origin.as_ref().map_or((module, name), |(mi, nm, _)| (*mi, nm));
        self.generic_methods.get(&(mi, nm.clone(), "close".into()))
            .is_some_and(|f| f.params.is_empty() && f.effects.iter().any(|e| e == "state"))
    }

    // An ordinary value can contain a Shared even under another transfer handle.
    // The same payload can occur behind a lock and in a directly shared field.
    // mode: 0 = ordinary, 1 = local Chan, 2 = across thread boundary (Send), 3 = shared reads (Sync).
    fn thread_error(&self, ty: TyId, mode: u8, seen: &mut Vec<(TyId, u8)>) -> Option<String> {
        if ty == NO_TY || seen.contains(&(ty, mode)) { return None; }
        seen.push((ty, mode));
        let shared = mode == 3;
        let mm = self.mod_meta();
        let sync_error = || format!("'{}' does not support shared reads (requires Sync)", self.diagnostic_type(ty));
        if let Some((name, args)) = send_container_args(&self.types, mm, ty) {
            if let Some(&bad) = args.iter().find(|&&t| !is_send_ty(&self.types, mm, t, &mut Vec::new())) {
                return Some(format!("'{name}<{}>' requires a Send element type", self.diagnostic_type(bad)));
            }
            if shared && !matches!(name, "Shared" | "SharedLock" | "OneShot" | "SyncCell" | "Chan") { return Some(sync_error()); }
            // SharedLock, OneShot and Chan serialize access. SyncCell is an audited Sync boundary.
            let next = if name == "Shared" { 3 } else if mode == 0 && name == "Chan" { 1 } else { 2 };
            return args.iter().find_map(|&t| self.thread_error(t, next, seen));
        }
        if matches!(self.types.get(ty), Ty::Struct(_)) && let Some((_, _, elem)) = self.vec_buf_elem(ty) {
            return self.thread_error(elem, mode, seen);
        }
        if let Ty::Struct(sid) = *self.types.get(ty) && let Some(elem) = cell_generic_elem(&self.types, mm, sid, "Cell") {
            if !is_view_free_ty(&self.types, mm, elem, &mut Vec::new()) {
                return Some(format!("'Cell<{}>' requires a view-free element type (cannot hold borrowed views or pointers)", self.diagnostic_type(elem)));
            }
            if shared { return Some(sync_error()); }
            return self.thread_error(elem, mode, seen);
        }
        if shared && matches!(*self.types.get(ty), Ty::Struct(sid) if is_no_sync_struct(&self.types, mm, sid)) {
            return Some(sync_error());
        }
        if shared && self.explicit_close(ty) { return Some(sync_error()); }
        if mode >= 2 && self.close_uses_state(ty) {
            return Some(format!("'{}' has a 'close()' method with 'uses state' and cannot run across threads (synchronize global state with atomics or a mutex)", self.diagnostic_type(ty)));
        }
        match *self.types.get(ty) {
            Ty::FnPtr { ret, .. } => {
                if mode > 0 && self.fnptr_uses_state(ty) {
                    return Some(format!(
                        "'{}' may access mutable global state ('uses state') across threads", self.diagnostic_type(ty)
                    ));
                }
                if mode >= 2 { self.thread_error(ret, 2, seen) } else { None }
            }
            Ty::Ptr { inner, .. } | Ty::Opt(inner) | Ty::Slice { inner, .. } | Ty::Array { inner, .. } =>
                self.thread_error(inner, mode, seen),
            Ty::Struct(sid) => {
                if mode > 0 && let Some(fid) = self.types.owned_invoke(sid)
                    && (self.fns[fid.0 as usize].effective_effects().0 & Effects::STATE.0) != 0
                {
                    return Some("owned closure with 'uses state' cannot run across threads (use par.SharedLock)".into());
                }
                self.types.structs[sid.0 as usize].fields.iter()
                    .find_map(|f| self.thread_error(f.ty, mode, seen))
            }
            Ty::Enum(eid) => self.types.enums[eid.0 as usize].variants.iter().flat_map(|v| &v.fields)
                .find_map(|f| self.thread_error(f.1, mode, seen)),
            _ => None,
        }
    }

    fn par_worker_state_error(&self, func: FnId, name: &str, call: Option<(ExprId, &[CallArg])>) -> Option<String> {
        if self.globals.is_empty() || !matches!(name, "go" | "go_void" | "pool_submit" | "for_each" | "map" | "reduce" | "join" | "join2") {
            return None;
        }
        let sig = &self.fns[func.0 as usize];
        let bad = if let Some((cid, args)) = call {
            let ord = self.call_arg_order.get(&cid);
            args.iter().enumerate().any(|(ai, a)| {
                let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
                let Some(&(_, pt, _)) = sig.params.get(pi) else { return false };
                if !matches!(self.types.get(pt), Ty::FnPtr { .. }) { return false; }
                match self.expr_res.get(&a.value) {
                    Some(&ExprRes::FnVal(fid)) => (self.fns[fid.0 as usize].effective_effects().0 & Effects::STATE.0) != 0,
                    _ => self.fnptr_uses_state(pt),
                }
            })
        } else {
            sig.params.iter().any(|&(_, pt, _)| matches!(self.types.get(pt), Ty::FnPtr { .. }) && self.fnptr_uses_state(pt))
        };
        bad.then(|| format!("'par.{name}' worker cannot access mutable global state ('uses state') across threads"))
    }

    pub(in super::super) fn check_par_call_send(&mut self, func: FnId, call: Option<(ExprId, &[CallArg])>, span: Span, sc: &mut SCtx) {
        if sc.in_trust || sc.fn_has_mem || sc.skip_send { return; }
        let sig = &self.fns[func.0 as usize];
        let mm = self.mod_meta();
        if !is_par_mod(mm, sig.module) { return; }
        let name = sig.name.split('$').next().unwrap_or(&sig.name);
        if !matches!(name, "go" | "go_void" | "spawn" | "pool_submit" | "pool_spawn"
            | "for_each" | "map" | "reduce" | "join" | "join2" | "shared" | "shared_lock" | "locked" | "oneshot" | "with" | "with_mut") { return; }
        let Some(subst) = self.fn_type_subst.get(&func) else { return };
        let mut tys: Vec<(&str, TyId)> = subst.iter().map(|(k, &v)| (k.as_str(), v)).collect();
        tys.sort_by_key(|(k, _)| *k);
        let error = if let Some(&(_, bad)) = tys.iter().find(|&&(_, t)| !is_send_ty(&self.types, mm, t, &mut Vec::new())) {
            if let Ty::Struct(sid) = *self.types.get(bad)
                && self.types.owned_invoke(sid).is_some() && self.types.erased_signature(bad).is_none()
                && let Some(field) = self.types.structs[sid.0 as usize].fields.iter()
                    .find(|f| !is_send_ty(&self.types, mm, f.ty, &mut Vec::new()))
            {
                Some(format!("'par.{name}' requires a Send closure, capture '{}' has type '{}'",
                    field.name, self.diagnostic_type(field.ty)))
            } else {
                Some(format!("'par.{name}' requires a Send type argument, got '{}'", self.diagnostic_type(bad)))
            }
        } else {
            tys.into_iter().find_map(|(param, ty)| {
                let shared = matches!(name, "shared" | "for_each" | "reduce") || (name == "map" && param == "T");
                self.thread_error(ty, if shared { 3 } else { 2 }, &mut Vec::new())
            }).or_else(|| self.par_worker_state_error(func, name, call))
        };
        if let Some(msg) = error && sc.seen_e134.insert((span.file.0, span.start)) {
            self.diags.error("E134", span, msg);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn reject_indexed_close(&mut self, arena: &Arena, call_id: ExprId, target: ExprId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &State, kind: &str) -> bool {
        if sc.in_trust || sc.fn_has_mem || kind != "close" { return false; }
        let mut cur = target;
        while let Expr::AddrOf(i) | Expr::Cast { inner: i, .. } | Expr::Try(i) = *arena.get_expr(cur).0 { cur = i; }
        let tt = self.expr_ty[cur.0 as usize];
        let own_tgt = tt != NO_TY && (sum.is_owning_ty(&self.types, tt)
            || matches!(*self.types.get(tt), Ty::Ptr { inner, .. } if sum.is_owning_ty(&self.types, inner)));
        if !own_tgt { return false; }
        let mut stepped = false;
        loop {
            match *arena.get_expr(cur).0 {
                Expr::AddrOf(i) | Expr::Cast { inner: i, .. } | Expr::Try(i) => cur = i,
                Expr::Deref(i) | Expr::Field { base: i, .. } => { stepped = true; cur = i; }
                Expr::Index { base, idx, .. } => {
                    if self.indirect_slot(arena, cur) || !sum.is_owning_expr(&self.types, &self.expr_ty, cur) { return false; }
                    if self.is_ty(base, |t| matches!(t, Ty::Slice { .. })) {
                        self.emit_e123(sc, call_id, span, "cannot manually close element of borrowed slice".into());
                        return true;
                    }
                    if self.vec_buf_elem(self.expr_ty[base.0 as usize]).is_some() {
                        self.emit_e123(sc, call_id, span, "cannot manually close element of container".into());
                        return true;
                    }
                    if !matches!(arena.get_expr(idx).0, Expr::Int(_)) {
                        self.emit_e123(sc, call_id, span, "cannot manually close dynamically indexed owning element".into());
                        return true;
                    }
                    return false;
                }
                Expr::Call { .. } if self.is_ty(cur, |t| matches!(t, Ty::Ptr { .. })) => {
                    if stepped {
                        self.emit_e123(sc, call_id, span, "cannot manually close value borrowed from call result".into());
                        return true;
                    }
                    let ct = self.expr_ty[cur.0 as usize];
                    let ow = self.expr_owners(arena, cur, sum, sc, st).0;
                    if ow.is_empty() {
                        self.emit_e123(sc, call_id, span, "cannot manually close value borrowed from call result".into());
                        return true;
                    }
                    return ow.into_iter().any(|o| self.reject_container_elem_close(call_id, ct, o, span, sum, sc, kind, true, false));
                }
                _ => return false,
            }
        }
    }

    fn is_elem_container_ty(&self, ty: TyId) -> bool {
        if ty == NO_TY { return false; }
        if matches!(self.types.get(ty), Ty::Slice { .. }) || self.vec_buf_elem(ty).is_some() { return true; }
        let Ty::Struct(sid) = *self.types.get(ty) else { return false };
        self.types.structs[sid.0 as usize].generic_origin.as_ref().is_some_and(|(om, name, _)| matches!(
            (std_short_name(self.mod_meta(), *om), name.as_str()),
            (Some("box"), "Box") | (Some("map"), "Map") | (Some("owned_map"), "OwnedStrMap")
            | (Some("collections"), "Deque" | "Heap")
        ))
    }

    pub(in super::super) fn elem_container_owner(&self, owner: VarId, sc: &SCtx) -> bool {
        if super::globals::is_global_owner(owner) {
            return owner == super::globals::GLOBAL_ANY || self.globals.get((owner & !super::globals::GLOBAL_OWNER) as usize).is_some_and(|g| self.is_elem_container_ty(g.ty));
        }
        if owner & SLICE_PARAM != 0 { return true; }
        let mut oty = sc.var_ty(owner);
        while oty != NO_TY && sc.params.contains_key(&owner) && let Ty::Ptr { inner: p, .. } = *self.types.get(oty) { oty = p; }
        self.is_elem_container_ty(oty)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn reject_container_ptr_close(&mut self, call_id: ExprId, tt: TyId, owner: VarId, paths: &FxSet<String>, span: Span, sum: &SafetySummaries, sc: &mut SCtx, kind: &str) -> bool {
        let ct = self.elem_container_owner(owner, sc);
        let non_empty = paths.iter().any(|p| !p.is_empty());
        if !paths.iter().any(String::is_empty) && !ct { return false; }
        self.reject_container_elem_close(call_id, tt, owner, span, sum, sc, kind, true, ct && non_empty)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn reject_container_elem_close(&mut self, call_id: ExprId, tt: TyId, owner: VarId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, kind: &str, all_vars: bool, projected: bool) -> bool {
        if sc.in_trust || sc.fn_has_mem || kind != "close" { return false; }
        let Ty::Ptr { inner, .. } = *self.types.get(tt) else { return false };
        if !sum.is_owning_ty(&self.types, inner) { return false; }
        let mismatch = if projected {
            true
        } else if !all_vars {
            let mut oty = sc.var_ty(owner);
            while oty != NO_TY && sc.params.contains_key(&owner) && let Ty::Ptr { inner: p, .. } = *self.types.get(oty) { oty = p; }
            sc.auto.ids.get(&owner).is_some_and(|&id| self.drops.implicit.owners[id].ty != inner)
                || (oty != NO_TY && oty != inner && self.is_elem_container_ty(oty))
        } else if super::globals::is_global_owner(owner) {
            owner == super::globals::GLOBAL_ANY
                || self.globals.get((owner & !super::globals::GLOBAL_OWNER) as usize)
                    .is_some_and(|g| sum.is_owning_ty(&self.types, g.ty) && g.ty != inner)
        } else if owner & SLICE_PARAM != 0 {
            true
        } else {
            let mut oty = sc.var_ty(owner);
            while oty != NO_TY && sc.params.contains_key(&owner) && let Ty::Ptr { inner: p, .. } = *self.types.get(oty) { oty = p; }
            if oty != NO_TY { (sum.is_owning_ty(&self.types, oty) || matches!(self.types.get(oty), Ty::Slice { .. })) && oty != inner }
            else if sc.self_vid == Some(owner) {
                sc.auto.caller.and_then(|f| self.fns[f.0 as usize].recv)
                    .is_some_and(|sid| !matches!(*self.types.get(inner), Ty::Struct(isid) if isid == sid))
            } else { sc.auto.ids.get(&owner).is_some_and(|&id| self.drops.implicit.owners[id].ty != inner) }
        };
        if mismatch {
            self.emit_e123(sc, call_id, span, format!("cannot manually close element borrowed from '{}'", sc.name_of(owner)));
            return true;
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn reject_borrowed_elem_close(&mut self, call_id: ExprId, tt: TyId, root: &Option<(VarId, String)>, st: &State, span: Span, sum: &SafetySummaries, sc: &mut SCtx, kind: &str) -> bool {
        let Some((rv, _)) = root else { return false };
        let Some(bs) = st.borrows.get(rv) else { return false };
        for &o in bs {
            if o != *rv {
                if super::globals::is_global_owner(o)
                    && !sc.in_trust && !sc.fn_has_mem && kind == "close"
                    && let Ty::Ptr { inner, .. } = *self.types.get(tt)
                    && sum.is_owning_ty(&self.types, inner)
                {
                    self.emit_e123(sc, call_id, span, format!("cannot manually close element borrowed from '{}'", sc.name_of(o)));
                    return true;
                }
                if self.reject_container_elem_close(call_id, tt, o, span, sum, sc, kind, true, false) { return true; }
            }
        }
        false
    }

    pub(in super::super) fn is_uninit_method(&self, func: FnId, name: &str) -> bool {
        let sig = &self.fns[func.0 as usize];
        sig.name == name
            && sig.recv.is_some_and(|sid| {
                let si = &self.types.structs[sid.0 as usize];
                si.module == sig.module && is_uninit_struct(&self.types, self.mod_meta(), sid)
            })
    }

    pub(in super::super) fn cell_method_elem(&self, func: FnId, struct_name: &str, name: &str) -> Option<TyId> {
        let sig = &self.fns[func.0 as usize];
        if sig.name != name { return None; }
        let sid = sig.recv?;
        let si = &self.types.structs[sid.0 as usize];
        if si.module != sig.module { return None; }
        cell_generic_elem(&self.types, self.mod_meta(), sid, struct_name)
    }

    pub(in super::super) fn is_cell_method(&self, func: FnId, name: &str) -> bool {
        self.cell_method_elem(func, "Cell", name).is_some()
    }

    pub(in super::super) fn is_std_clear_method(&self, func: FnId) -> bool {
        let sig = &self.fns[func.0 as usize];
        if sig.name != "clear" || !sig.params.is_empty() { return false; }
        let Some(sid) = sig.recv else { return false };
        let si = &self.types.structs[sid.0 as usize];
        if si.module != sig.module { return false; }
        let base = si.generic_origin.as_ref().map_or(si.name.as_str(), |(_, n, _)| n.as_str());
        matches!((std_short_name(self.mod_meta(), si.module), base),
            (Some("vec"), "Vec") | (Some("map"), "Map" | "StrMap" | "U64Map") | (Some("str"), "Buf")
            | (Some("collections"), "StrSet" | "U64Set" | "Deque" | "Heap") | (Some("owned_map"), "OwnedStrMap"))
    }

    pub(in super::super) fn clear_container_borrows(&self, arena: &Arena, recv: ExprId, func: FnId, sc: &SCtx, st: &mut State) {
        if !self.is_std_clear_method(func) { return; }
        let Expr::Ident(n) = arena.get_expr(recv).0 else { return };
        if !self.is_local_expr(recv) { return; }
        let Some(v) = sc.lookup(n) else { return };
        if sc.params.contains_key(&v) || st.invalidated.contains_key(&v) { return; }
        st.alias.remove(&v); st.param_alias.remove(&v); st.retained.remove(&v); st.independent.remove(&v);
        if !st.borrows.is_empty() {
            if !st.fields.is_empty() && let Some(old) = st.borrows.get(&v) { for &o in old { st.fields.remove(&(v, o)); } }
            st.borrows.remove(&v);
        }
        if !st.inherited.is_empty() { st.inherited.retain(|&(x, _)| x != v); }
        if !st.arena_borrows.is_empty() { st.arena_borrows.remove(&v); }
        if !st.glob_alias.is_empty() { st.glob_alias.remove(&v); }
        if !st.pointers.is_empty() { st.pointers.retain(|&(x, _, _, _)| x != v); }
    }

    pub(in super::super) fn is_sync_cell_method(&self, func: FnId, name: &str) -> bool {
        self.cell_method_elem(func, "SyncCell", name).is_some()
    }

    pub(in super::super) fn map_entry_val(&self, func: FnId) -> Option<TyId> {
        let sig = &self.fns[func.0 as usize];
        if sig.name != "entry" { return None; }
        let si = &self.types.structs[sig.recv?.0 as usize];
        if si.module != sig.module { return None; }
        let (orig_m, orig_name, args) = si.generic_origin.as_ref()?;
        (orig_name == "Map" && args.len() == 2 && std_short_name(self.mod_meta(), *orig_m) == Some("map")).then_some(args[1])
    }

    pub(in super::super) fn is_interior_ptr(&self, arena: &Arena, id: ExprId, fl: &FlowCtx<'_>) -> bool {
        let tail = |body: &[StmtId]| body.last().is_some_and(|&s|
            matches!(arena.get_stmt(s).0, Stmt::Expr(e) if self.is_interior_ptr(arena, *e, fl)));
        match arena.get_expr(id).0 {
            Expr::Call { .. } => match self.expr_res.get(&id) {
                Some(ExprRes::MethodCall { func, .. }) if self.is_sync_cell_method(*func, "as_ptr") || self.is_sync_cell_method(*func, "as_const_ptr") => true,
                Some(ExprRes::MethodCall { recv, func }) if self.is_uninit_method(*func, "as_ptr") || self.is_uninit_method(*func, "as_const_ptr") => self.is_interior_target(arena, *recv, fl),
                _ => false,
            },
            Expr::Ident(n) if matches!(self.expr_res.get(&id), Some(ExprRes::Local(_))) => {
                fl.interior_ptrs.contains(n) && !fl.non_interior_ptrs.contains(n)
            }
            Expr::AddrOf(inner) => self.is_interior_target(arena, *inner, fl),
            Expr::Slice { base, .. } => self.is_interior_target(arena, *base, fl),
            Expr::Cast { inner, .. } | Expr::Try(inner) => self.is_interior_ptr(arena, *inner, fl),
            Expr::Trust { body, .. } => tail(body),
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                !else_body.is_empty() && tail(then_body) && tail(else_body) && elifs.iter().all(|(_, _, b)| tail(b))
            }
            Expr::MatchExpr { arms, .. } => !arms.is_empty() && arms.iter().all(|a| tail(&a.body)),
            _ => false,
        }
    }

    pub(in super::super) fn is_interior_target(&self, arena: &Arena, id: ExprId, fl: &FlowCtx<'_>) -> bool {
        match self.expr_res.get(&id) {
            Some(ExprRes::Local(n) | ExprRes::WithField(n, ..)) => fl.interior_ptrs.contains(n) && !fl.non_interior_ptrs.contains(n),
            _ => match arena.get_expr(id).0 {
                Expr::Deref(p) => self.is_interior_ptr(arena, *p, fl),
                Expr::Field { base, .. } => if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) {
                    self.is_interior_ptr(arena, *base, fl)
                } else {
                    self.is_interior_target(arena, *base, fl)
                },
                Expr::Index { base, .. } => if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Bytes)) {
                    self.is_interior_ptr(arena, *base, fl)
                } else {
                    self.is_interior_target(arena, *base, fl)
                },
                Expr::Cast { inner, .. } | Expr::Try(inner) | Expr::AddrOf(inner) => self.is_interior_target(arena, *inner, fl),
                Expr::Call { .. } => self.is_interior_ptr(arena, id, fl),
                _ => false,
            },
        }
    }
}

#[inline] pub(in super::super) fn is_cell_mod(m: ModMeta<'_>, mi: usize) -> bool { std_short_name(m, mi) == Some("cell") }
pub(in super::super) fn is_no_sync_struct(types: &TypeArena, m: ModMeta<'_>, sid: StructId) -> bool {
    types.structs.get(sid.0 as usize).is_some_and(|si| si.name == "NoSync" && is_cell_mod(m, si.module))
}
pub(in super::super) fn cell_generic_elem(types: &TypeArena, m: ModMeta<'_>, sid: StructId, want: &str) -> Option<TyId> {
    types.structs.get(sid.0 as usize).and_then(|si| si.generic_origin.as_ref().and_then(|(orig_m, name, args)| {
        (name == want && args.len() == 1 && is_cell_mod(m, *orig_m)).then_some(args[0])
    }))
}
pub(in super::super) fn is_cell_struct(types: &TypeArena, m: ModMeta<'_>, sid: StructId) -> bool { cell_generic_elem(types, m, sid, "Cell").is_some() }
pub(in super::super) fn is_sync_cell_struct(types: &TypeArena, m: ModMeta<'_>, sid: StructId) -> bool { cell_generic_elem(types, m, sid, "SyncCell").is_some() }
pub(in super::super) fn is_interior_mut_struct(types: &TypeArena, m: ModMeta<'_>, sid: StructId) -> bool { is_cell_struct(types, m, sid) || is_sync_cell_struct(types, m, sid) }

pub(in super::super) fn has_interior_mut(types: &TypeArena, m: ModMeta<'_>, ty: TyId, seen: &mut Vec<TyId>) -> bool {
    if ty == NO_TY || seen.contains(&ty) { return false; }
    seen.push(ty);
    match *types.get(ty) {
        Ty::Opt(i) | Ty::Array { inner: i, .. } => has_interior_mut(types, m, i, seen),
        Ty::Struct(sid) => is_interior_mut_struct(types, m, sid)
            || types.structs[sid.0 as usize].fields.iter().any(|f| has_interior_mut(types, m, f.ty, seen)),
        Ty::Enum(eid) => types.enums[eid.0 as usize].variants.iter().any(|v| v.fields.iter().any(|(_, ft, _)| has_interior_mut(types, m, *ft, seen))),
        _ => false,
    }
}

pub(in super::super) fn is_writable_ptr(types: &TypeArena, m: ModMeta<'_>, ty: &Ty) -> bool {
    matches!(*ty, Ty::Ptr { is_const: false, .. })
        || matches!(*ty, Ty::Ptr { is_const: true, inner } if has_interior_mut(types, m, inner, &mut Vec::new()))
}

pub(in super::super) fn is_uninit_struct(types: &TypeArena, m: ModMeta<'_>, sid: StructId) -> bool {
    types.structs.get(sid.0 as usize).is_some_and(|si| {
        si.generic_origin.as_ref().is_some_and(|(orig_m, name, args)| {
            name == "Uninit" && args.len() == 1 && std_short_name(m, *orig_m) == Some("mem")
        })
    })
}

pub(in super::super) fn box_elem(types: &TypeArena, m: ModMeta<'_>, ty: TyId) -> Option<TyId> {
    let Ty::Struct(sid) = *types.get(ty) else { return None };
    let si = types.structs.get(sid.0 as usize)?;
    si.generic_origin.as_ref().and_then(|(orig_m, name, args)| {
        (name == "Box" && args.len() == 1 && std_short_name(m, *orig_m) == Some("box")).then_some(args[0])
    })
}

impl SafetySummaries {
    pub(in super::super) fn is_move_ty(&self, types: &TypeArena, ty: TyId) -> bool {
        super::super::layout::value_node(types, ty, false).is_some_and(|i| self.non_copy[i])
    }

    #[inline]
    pub(in super::super) fn is_move_expr(&self, types: &TypeArena, expr_ty: &[TyId], id: ExprId) -> bool {
        expr_ty[id.0 as usize] != NO_TY && self.is_move_ty(types, expr_ty[id.0 as usize])
    }
}
