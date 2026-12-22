//! E134 at SDK boundaries. Send also informs cleanup and does not imply shared access.
use super::*;

impl Checker<'_> {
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

    // An ordinary value can contain a Shared even under another transfer handle.
    // The same payload can occur behind a lock and in a directly shared field.
    // mode: 0 = ordinary, 1 = across thread boundary (Send), 2 = shared reads (Sync).
    fn thread_error(&self, ty: TyId, mode: u8, seen: &mut Vec<(TyId, u8)>) -> Option<String> {
        if ty == NO_TY || seen.contains(&(ty, mode)) { return None; }
        seen.push((ty, mode));
        let shared = mode == 2;
        let mm = self.mod_meta();
        let sync_error = || format!("'{}' does not support shared reads (requires Sync)", self.diagnostic_type(ty));
        if let Some((name, args)) = send_container_args(&self.types, mm, ty) {
            if let Some(&bad) = args.iter().find(|&&t| !is_send_ty(&self.types, mm, t, &mut Vec::new())) {
                return Some(format!("'{name}<{}>' requires a Send element type", self.diagnostic_type(bad)));
            }
            if shared && !matches!(name, "Shared" | "SharedLock" | "OneShot" | "SyncCell") { return Some(sync_error()); }
            // The mutex protects SharedLock/OneShot; SyncCell is an audited Sync boundary.
            return args.iter().find_map(|&t| self.thread_error(t, if name == "Shared" { 2 } else { 1 }, seen));
        }
        if matches!(self.types.get(ty), Ty::Struct(_)) && let Some((_, _, elem)) = self.vec_buf_elem(ty) {
            return self.thread_error(elem, mode, seen);
        }
        if shared && matches!(*self.types.get(ty), Ty::Struct(sid) if is_no_sync_struct(&self.types, mm, sid) || is_cell_struct(&self.types, mm, sid)) {
            return Some(sync_error());
        }
        if shared && self.explicit_close(ty) { return Some(sync_error()); }
        match *self.types.get(ty) {
            Ty::FnPtr { .. } if mode > 0 && self.fnptr_uses_state(ty) => Some(format!(
                "'{}' may access mutable global state ('uses state') across threads", self.diagnostic_type(ty)
            )),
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
            | "for_each" | "map" | "reduce" | "join" | "join2" | "shared" | "shared_lock" | "locked" | "oneshot") { return; }
        let Some(subst) = self.fn_type_subst.get(&func) else { return };
        let mut tys: Vec<(&str, TyId)> = subst.iter().map(|(k, &v)| (k.as_str(), v)).collect();
        tys.sort_by_key(|(k, _)| *k);
        let error = if let Some(&(_, bad)) = tys.iter().find(|&&(_, t)| !is_send_ty(&self.types, mm, t, &mut Vec::new())) {
            if let Ty::Struct(sid) = *self.types.get(bad)
                && self.types.owned_invoke(sid).is_some()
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
                self.thread_error(ty, if shared { 2 } else { 1 }, &mut Vec::new())
            }).or_else(|| self.par_worker_state_error(func, name, call))
        };
        if let Some(msg) = error && sc.seen_e134.insert((span.file.0, span.start)) {
            self.diags.error("E134", span, msg);
        }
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

#[inline]
pub(in super::super) fn is_cell_mod(m: ModMeta<'_>, mi: usize) -> bool {
    std_short_name(m, mi) == Some("cell")
}

pub(in super::super) fn is_no_sync_struct(types: &TypeArena, m: ModMeta<'_>, sid: StructId) -> bool {
    types.structs.get(sid.0 as usize).is_some_and(|si| si.name == "NoSync" && is_cell_mod(m, si.module))
}

pub(in super::super) fn cell_generic_elem(types: &TypeArena, m: ModMeta<'_>, sid: StructId, want: &str) -> Option<TyId> {
    types.structs.get(sid.0 as usize).and_then(|si| {
        si.generic_origin.as_ref().and_then(|(orig_m, name, args)| {
            (name == want && args.len() == 1 && is_cell_mod(m, *orig_m)).then_some(args[0])
        })
    })
}

pub(in super::super) fn is_cell_struct(types: &TypeArena, m: ModMeta<'_>, sid: StructId) -> bool {
    cell_generic_elem(types, m, sid, "Cell").is_some()
}

pub(in super::super) fn is_sync_cell_struct(types: &TypeArena, m: ModMeta<'_>, sid: StructId) -> bool {
    cell_generic_elem(types, m, sid, "SyncCell").is_some()
}

pub(in super::super) fn is_interior_mut_struct(types: &TypeArena, m: ModMeta<'_>, sid: StructId) -> bool {
    is_cell_struct(types, m, sid) || is_sync_cell_struct(types, m, sid)
}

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

impl SafetySummaries {
    pub(in super::super) fn is_move_ty(&self, types: &TypeArena, ty: TyId) -> bool {
        super::super::layout::value_node(types, ty, false).is_some_and(|i| self.non_copy[i])
    }

    #[inline]
    pub(in super::super) fn is_move_expr(&self, types: &TypeArena, expr_ty: &[TyId], id: ExprId) -> bool {
        expr_ty[id.0 as usize] != NO_TY && self.is_move_ty(types, expr_ty[id.0 as usize])
    }
}
