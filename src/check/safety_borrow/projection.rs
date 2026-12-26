use super::*;
use super::super::{implicit::LIVE, safety::cursor, safety_field::param_vec};

impl SCtx {
    #[inline] pub(in super::super) fn is_ref_param(&self, v: VarId) -> bool { self.params.get(&v) == Some(&2) }
    #[inline] pub(in super::super) fn is_own_param(&self, v: VarId) -> bool { matches!(self.params.get(&v), Some(3 | 4)) }
    #[inline] pub(in super::super) fn is_esc_param(&self, v: VarId) -> bool { matches!(self.params.get(&v), Some(2 | 4)) }
}

impl Checker<'_> {
    pub(in super::super) fn param_kind(&self, sum: &SafetySummaries, ty: TyId, seen: &mut Vec<TyId>) -> u8 {
        if sum.is_owning_ty(&self.types, ty) {
            if super::super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), ty, seen) { 4 } else { 3 }
        } else if is_escape_ty(&self.types, ty, seen) { 2 } else { 1 }
    }
}

impl State {
    pub(in super::super) fn attach_moved_views(&mut self, dst: VarId, links: Vec<(VarId, usize)>) {
        for (view, field) in links {
            let Some(roots) = self.borrows.get_mut(&view) else { continue };
            if roots.insert(dst) {
                self.fields.insert((view, dst), field);
            } else if self.fields.get(&(view, dst)) != Some(&field) {
                self.fields.remove(&(view, dst));
            }
        }
    }
}

impl Checker<'_> {
    // A fresh binding can take the allocation's views immediately.
    pub(in super::super) fn move_views(
        &self, sc: &mut SCtx, st: &mut State, value: ExprId, ty: TyId, key: (u32, u32), name: &str,
    ) {
        let links = self.take_moved_views(sc, st, value, ty, None);
        if !links.is_empty() { st.attach_moved_views(sc.intern_vid(key, name), links); }
    }

    fn can_rehome_views(&self, sc: &SCtx, st: &State, src: VarId, dst: VarId, ty: TyId) -> bool {
        let local_owner = |v: VarId| {
            !sc.params.contains_key(&v)
                && !st.borrows.contains_key(&v)
                && !st.arena_borrows.contains_key(&v)
                && !st.glob_alias.contains_key(&v)
        };
        // Replacement handles vacant and conditionally live destinations too.
        src != dst && st.live.get(&src) == Some(&LIVE) && st.live.contains_key(&dst)
            && local_owner(src) && local_owner(dst) && self.isolated_storage(ty, &mut 32)
    }

    // On replacement, detach only single-root views until the old destination
    // has been invalidated. All other borrows still observe both invalidations.
    pub(in super::super) fn take_moved_views(
        &self, sc: &SCtx, st: &mut State, value: ExprId, ty: TyId, replacing: Option<VarId>,
    ) -> Vec<(VarId, usize)> {
        let mut links = Vec::new();
        if st.fields.is_empty() || self.expr_ty[value.0 as usize] != ty { return links; }
        let Some(ExprRes::Local(n)) = self.expr_res.get(&value) else { return links };
        let Some(src) = sc.lookup(n) else { return links };
        if let Some(dst) = replacing && !self.can_rehome_views(sc, st, src, dst, ty) {
            return links;
        }
        st.fields.retain(|&(view, owner), field| {
            if owner != src || *field == cursor::VIEW || param_vec(*field) || view as usize >= sc.vid_name.len() {
                return true;
            }
            let Some(roots) = st.borrows.get_mut(&view) else { return false };
            if replacing.is_some() {
                if roots.len() != 1 || !roots.contains(&src) { return true; }
                if st.invalidated.contains_key(&view) || st.arena_borrows.contains_key(&view)
                    || st.glob_alias.contains_key(&view) { return true; }
            }
            roots.remove(&src);
            links.push((view, *field));
            false
        });
        links
    }

    // Inline arrays copy their elements. A slice also borrows the storage itself.
    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn stored_escape(&self, arena: &Arena, id: ExprId, dst: TyId, escapes: bool, sum: &SafetySummaries, sc: &SCtx, st: &State) -> bool {
        if dst == NO_TY { return escapes; }
        let inner = self.types.unwrap_opts(dst);
        if self.types.is_slice_like(inner) {
            return escapes || matches!(arena.get_expr(id).0, Expr::ArrayLit(_))
                || self.temp_array_slice(arena, id, sc)
                || self.owner_view_escapes(arena, id, dst, sum, sc, st);
        }
        escapes && (inner != self.expr_ty[id.0 as usize] || self.array_contents_escape(id, sc, st))
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn safety_coalesce(&mut self, arena: &Arena, id: ExprId, lhs: ExprId, rhs: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, dest: Dest) -> bool {
        let ety = self.expr_ty[id.0 as usize];
        let nd = dest.nested();
        let ld = if self.is_borrowed_view(lhs, ety) { Dest::Read } else { nd };
        let rd = if self.is_borrowed_view(rhs, ety) { Dest::Read } else { nd };
        let le = self.safety_expr(arena, lhs, sum, sc, st, ld);
        let le = self.stored_escape(arena, lhs, ety, le, sum, sc, st);
        let skipped = (rd.takes() || super::super::fstr::may_exit(arena, rhs)).then(|| st.clone());
        let re = self.safety_expr(arena, rhs, sum, sc, st, rd);
        let re = self.stored_escape(arena, rhs, ety, re, sum, sc, st);
        if let Some(prev) = skipped {
            if st.diverged { *st = prev; } else { st.union_from(&prev); }
        }
        le || re
    }

    pub(in super::super) fn global_escape(&mut self, sc: &mut SCtx, span: Span, arg: Span, ai: usize, kind: &str, ptr_reports: std::ops::Range<usize>) {
        let msg = format!("{kind} may store a local reference in a global (pass a value or borrow global data)");
        let origin = crate::span::EffectOrigin {
            span: arg, reason: format!("argument {} borrows local data", ai + 1), chain: Vec::new(),
        };
        // A free call can also store through a parameter. Prefer the known
        // global escape without reordering the state updates or reporting twice.
        if let Some(d) = self.diags.items[ptr_reports].iter_mut().find(|d| d.code == "E122" && d.span == span && d.origin.is_none()) {
            d.msg = msg;
            d.origin = Some(origin);
        } else { self.emit_e122_origin(sc, span, msg, Some(origin)); }
    }

    // A view can depend on several bindings. Name a declaration only when
    // the borrow and arena analyses agree on a single source.
    fn escape_source(&self, arena: &Arena, id: ExprId, ret: TyId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> Option<(TyId, crate::span::EffectOrigin)> {
        let (owners, arenas) = self.binding_owners(arena, id, ret, sum, sc, st);
        let mut roots = owners.union(&arenas);
        roots.next().filter(|_| roots.next().is_none()).and_then(|&v| {
            let name = sc.name_of(v);
            if name.contains('$') || name == "?" { return None; }
            Some((sc.var_ty(v), crate::span::EffectOrigin {
                span: self.view_site(arena, sc, v)?, reason: format!("local '{name}' declared here"), chain: Vec::new(),
            }))
        })
    }

    pub(in super::super) fn store_escape(&mut self, arena: &Arena, (value, target): (ExprId, ExprId), kind: &str, sum: &SafetySummaries, sc: &mut SCtx, st: &State) {
        let origin = self.escape_source(arena, value, self.expr_ty[target.0 as usize], sum, sc, st).map(|(_, o)| o);
        let msg = match kind {
            "global variable" => "cannot store a local reference in a global (copy the value or borrow global data)",
            "receiver field" => "cannot store a local reference in a receiver field (copy the value or borrow data that outlives the receiver)",
            "captured outer variable" => "cannot store a local reference in a captured variable (copy the value or return it from the closure)",
            _ => "cannot store a local reference through a parameter (copy the value or borrow from the caller)",
        };
        self.emit_e122_origin(sc, arena.get_expr(value).1, msg.into(), origin);
    }

    pub(in super::super) fn return_escape(&mut self, arena: &Arena, id: ExprId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &State) {
        let ret = sc.auto.caller.map_or(NO_TY, |f| self.fns[f.0 as usize].ret);
        let source = self.escape_source(arena, id, ret, sum, sc, st);
        let ty = source.as_ref().map_or(NO_TY, |(t, _)| *t);
        let result = if ret == NO_TY { NO_TY } else { self.types.unwrap_opts(ret) };
        let view = result != NO_TY && self.types.is_slice_like(result);
        let hint = if view && ty != NO_TY && matches!(self.types.get(ty), Ty::Array { .. }) {
            "return the array by value and slice it in the caller"
        } else if result == self.types.str_ {
            "return str.Buf and take the view in the caller"
        } else if view && ty != NO_TY && self.vec_buf_elem(ty).is_some_and(|(_, ptr, _)| !ptr) {
            "return the buffer and take the view in the caller"
        } else if result != NO_TY && matches!(self.types.get(result), Ty::Closure { .. }) {
            "use a 'move' closure with OwnedFn or keep it local"
        } else if result != NO_TY && matches!(self.types.get(result), Ty::Ptr { .. }) {
            "return the value itself or borrow from a parameter"
        } else { "return owned data or borrow from a parameter" };
        let msg = format!("returned value refers to local or temporary storage ({hint})");
        self.emit_e122_origin(sc, span, msg, source.map(|(_, origin)| origin));
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn safety_catch(&mut self, arena: &Arena, id: ExprId, inner: ExprId, arms: &[CatchArm], propagate: bool, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, dest: Dest) -> bool {
        let ety = self.expr_ty[id.0 as usize];
        let ret_pos = dest == Dest::Return;
        let prev = std::mem::replace(&mut sc.arm_view_ty, NO_TY);
        let id_dest = if self.is_borrowed_view(inner, ety) { Dest::Read } else { dest.nested() };
        let ie = self.safety_expr(arena, inner, sum, sc, st, id_dest);
        let ie = self.stored_escape(arena, inner, ety, ie, sum, sc, st);
        if propagate && self.catch_has_unhandled(inner, arms) { self.check_exit(arena, sum, sc, st); }
        let base_st = st.clone();
        let mut ae = false;
        if !ret_pos && ety != NO_TY && self.types.is_slice_like(self.types.unwrap_opts(ety)) { sc.arm_view_ty = ety; }
        for (ai, a) in arms.iter().enumerate() {
            let mut as_ = base_st.clone();
            if let Some(b) = &a.bind {
                sc.scopes.push(FxMap::default()); let vid = sc.def_var((id.0 | 0x4000_0000, ai as u32), b);
                sc.set_var_ty(vid, self.types.str_); as_.bind(vid, false, false, Default::default());
            }
            ae |= self.safety_block(arena, &a.body, sum, sc, &mut as_, dest);
            if a.bind.is_some() { sc.scopes.pop(); }
            if !as_.diverged { st.union_from(&as_); }
        }
        sc.arm_view_ty = prev;
        if ret_pos && !st.diverged && sc.esc_ret && ie {
            self.return_escape(arena, inner, span, sum, sc, st);
        }
        ie || ae
    }

    // A named array also reports the address of its own slot. Only the elements travel with a copy.
    pub(in super::super) fn array_contents_escape(&self, id: ExprId, sc: &SCtx, st: &State) -> bool {
        if !self.is_ty(id, |t| matches!(t, Ty::Array { .. })) { return true; }
        if let Some(ExprRes::Local(n)) = self.expr_res.get(&id) && let Some(v) = sc.lookup(n) {
            return st.alias.contains(&v);
        }
        if let Some(ExprRes::WithField(wn, ..)) = self.expr_res.get(&id) && let Some(w) = sc.with_roots.get(wn) {
            return w.val_esc || w.vid.is_some_and(|v| st.alias.contains(&v));
        }
        self.is_escape_expr_ty(id)
    }

    pub(in super::super) fn returns_array(&self, id: ExprId, sc: &SCtx) -> bool {
        sc.auto.caller.is_some_and(|f| {
            let ret = self.fns[f.0 as usize].ret;
            ret != NO_TY && self.types.unwrap_opts(ret) == self.expr_ty[id.0 as usize] && self.is_ty(id, |t| matches!(t, Ty::Array { .. }))
        })
    }

    fn descriptor(&self, id: ExprId) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        self.is_ty(id, |t| matches!(t, Ty::Str | Ty::Bytes | Ty::Slice { .. } | Ty::Ptr { .. }))
            || self.copied_row(ty) && !self.explicit_close(ty)
    }

    pub(in super::super) fn descriptor_local(&self, id: ExprId, sc: &SCtx) -> Option<VarId> {
        let ExprRes::Local(name) = self.expr_res.get(&id)? else { return None };
        if !self.descriptor(id) { return None; }
        sc.lookup(name)
    }

    // A load through a fresh &local copies its value, not the address of the slot.
    // Pointee proofs expire on rebind or address-taking, including on conditional paths.
    pub(in super::super) fn view_source(&self, arena: &Arena, id: ExprId, sc: &SCtx) -> Option<VarId> {
        if let Some(ExprRes::Local(name)) = self.expr_res.get(&id) { return sc.lookup(name); }
        if let Expr::AddrOf(place) = arena.get_expr(id).0 && self.is_ty(*place, |t| matches!(t, Ty::Str)) {
            return self.descriptor_local(*place, sc);
        }
        let Expr::Deref(ptr) = arena.get_expr(id).0 else { return None };
        if let Expr::AddrOf(place) = arena.get_expr(*ptr).0 { return self.descriptor_local(*place, sc); }
        if sc.in_trust || !sc.loops.is_empty() || sc.defer_base != 0 || !self.descriptor(id) { return None; }
        let ExprRes::Local(name) = self.expr_res.get(ptr)? else { return None };
        sc.auto.pointees.get(&sc.lookup(name)?).copied()
    }

    pub(in super::super) fn deref_escapes(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State) -> bool {
        // A proven slot load has the same escape bit as reading the local directly.
        // Borrow and arena dependencies are collected independently.
        self.is_ty(id, |t| matches!(t, Ty::Array { .. })) || self.is_escape_expr_ty(id) && self.view_source(arena, id, sc).is_none_or(|v| st.alias.contains(&v))
    }

    // Require a single proven origin. Other payloads keep all mutable dependencies.
    fn copied_param_row(&self, ptr: ExprId, sc: &SCtx, st: &State) -> Option<VarId> {
        if st.param_roots == 0 { return None; }
        let ExprRes::Local(n) = self.expr_res.get(&ptr)? else { return None };
        let v = sc.lookup(n)?;
        let roots = st.borrows.get(&v)?;
        let root = *roots.iter().next()?;
        if roots.len() != 1 || !param_vec(*st.fields.get(&(v, root))?) { return None; }
        (!st.alias.contains(&root) && !st.param_alias.contains(&root)
            && !st.borrows.contains_key(&root) && !st.arena_borrows.contains_key(&root)
            && !st.glob_alias.contains_key(&root)).then_some(root)
    }

    // Both r.text and (*r).text copy a view whose lifetime follows its backing table.
    pub(super) fn copy_row(&self, arena: &Arena, ptr: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut OwnerPair) -> bool {
        if !self.is_ty(ptr, |t| matches!(t, Ty::Ptr { inner, .. } if self.copied_row(*inner))) { return false; }
        if let Expr::AddrOf(place) = arena.get_expr(ptr).0 && matches!(arena.get_expr(*place).0, Expr::Index { .. }) {
            self.collect_owners(arena, *place, sum, sc, st, out);
        } else {
            let Some(root) = self.copied_param_row(ptr, sc, st) else { return false; };
            out.1.insert(root);
            self.collect_place_arena(arena, ptr, sum, sc, st, &mut out.1);
        }
        true
    }

    pub(in super::super) fn is_param_alias_expr(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> bool {
        if !self.is_escape_expr_ty(id) { return false; }
        match self.expr_res.get(&id) {
            Some(ExprRes::Local(n)) => sc.lookup(n).is_some_and(|v| sc.is_esc_param(v) || st.param_alias.contains(&v) || st.retained_param(v)),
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

    pub(in super::super) fn recv_arg_owners(&self, arena: &Arena, recv: ExprId, res: Option<&ExprRes>, sum: &SafetySummaries, sc: &SCtx, st: &State) -> OwnerPair {
        let mut own = self.expr_owners(arena, recv, sum, sc, st);
        let export = match res {
            Some(ExprRes::IfaceCall { .. }) => true,
            Some(ExprRes::MethodCall { func, .. }) => sum.fn_self_export.get(func.0 as usize).copied().unwrap_or(true),
            _ => false,
        };
        if export {
            if self.is_ty(recv, |t| matches!(t, Ty::Ptr { .. })) { self.collect_deref_owners(arena, recv, sum, sc, st, &mut own.0); }
            else { self.collect_place_owners(arena, recv, sum, sc, st, &mut own.0); }
            self.collect_place_arena(arena, recv, sum, sc, st, &mut own.1);
        }
        own
    }

    // Distinguish methods that derive a fresh borrow of self's own storage or address from
    // methods that only forward pre-existing view fields already tracked in receiver borrows.
    pub(in super::super) fn compute_self_exports(&self, arena: &Arena, sum: &mut SafetySummaries) {
        let mut cands = Vec::new();
        for (bi, (fid, _, _, _, body)) in self.fn_bodies.iter().enumerate() {
            let fi = fid.0 as usize;
            let sig = &self.fns[fi];
            if sig.recv.is_none() && sig.recv_enum.is_none() { continue; }
            if sum.fn_stores_arg[fi].iter().skip(1).any(|&row| row & 1 != 0) && !body.is_empty() {
                cands.push((bi, fi));
            }
        }
        if cands.is_empty() { return; }
        for _ in 0..16 {
            let mut changed = false;
            for &(bi, fi) in &cands {
                if sum.fn_self_export[fi] { continue; }
                let body = &self.fn_bodies[bi].4;
                if self.stmts_export_self(arena, body, sum, false) {
                    sum.fn_self_export[fi] = true;
                    changed = true;
                }
            }
            if !changed { break; }
        }
    }

    fn stmts_export_self(&self, arena: &Arena, body: &[StmtId], sum: &SafetySummaries, in_trust: bool) -> bool {
        body.iter().any(|&sid| match arena.get_stmt(sid).0 {
            Stmt::Expr(e) | Stmt::With(e) | Stmt::UseBind { value: e, .. } | Stmt::Unpack { value: e, .. } => self.expr_exports_self(arena, *e, sum, in_trust),
            Stmt::Assign { target, value, .. } => self.expr_exports_self(arena, *target, sum, in_trust) || self.expr_exports_self(arena, *value, sum, in_trust)
                || (self.borrow_view(*value, self.expr_ty[target.0 as usize]) && self.self_place(arena, *value)),
            Stmt::DeclVar { value: Some(e), .. } => self.expr_exports_self(arena, *e, sum, in_trust)
                || (self.stmt_var_ty.get(&sid).is_some_and(|&t| self.borrow_view(*e, t)) && self.self_place(arena, *e)),
            Stmt::Return(Some(e)) => self.expr_exports_self(arena, *e, sum, in_trust),
            Stmt::Guard { cond, action } => self.expr_exports_self(arena, *cond, sum, in_trust)
                || matches!(action, GuardAction::Return(Some(e)) if self.expr_exports_self(arena, *e, sum, in_trust)),
            Stmt::If { cond, then_body, elifs, else_body, .. } => self.expr_exports_self(arena, *cond, sum, in_trust)
                || self.stmts_export_self(arena, then_body, sum, in_trust)
                || elifs.iter().any(|(_, c, b)| self.expr_exports_self(arena, *c, sum, in_trust) || self.stmts_export_self(arena, b, sum, in_trust))
                || self.stmts_export_self(arena, else_body, sum, in_trust),
            Stmt::While { cond, body, .. } => self.expr_exports_self(arena, *cond, sum, in_trust) || self.stmts_export_self(arena, body, sum, in_trust),
            Stmt::ForRange { start, end, filter, body, .. } => self.expr_exports_self(arena, *start, sum, in_trust)
                || self.expr_exports_self(arena, *end, sum, in_trust)
                || filter.is_some_and(|e| self.expr_exports_self(arena, e, sum, in_trust))
                || self.stmts_export_self(arena, body, sum, in_trust),
            Stmt::ForIter { iter, filter, body, .. } => self.expr_exports_self(arena, *iter, sum, in_trust)
                || filter.is_some_and(|e| self.expr_exports_self(arena, e, sum, in_trust))
                || self.stmts_export_self(arena, body, sum, in_trust),
            Stmt::Match { scrut, arms } => self.expr_exports_self(arena, *scrut, sum, in_trust)
                || arms.iter().any(|a| self.stmts_export_self(arena, &a.body, sum, in_trust)),
            Stmt::Defer(b) => self.stmts_export_self(arena, b, sum, in_trust),
            Stmt::Trust { body: b, .. } => self.stmts_export_self(arena, b, sum, true),
            _ => false,
        })
    }

    fn self_place(&self, arena: &Arena, id: ExprId) -> bool {
        match self.expr_res.get(&id) {
            Some(ExprRes::SelfField(..)) => return true,
            Some(ExprRes::Local(n)) if n == "self" => return true,
            _ => {}
        }
        match arena.get_expr(id).0 {
            Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Slice { base, .. } | Expr::Cast { inner: base, .. } | Expr::Try(base) => self.self_place(arena, *base),
            _ => false,
        }
    }

    fn expr_exports_self(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, in_trust: bool) -> bool {
        if in_trust && matches!(self.expr_res.get(&id), Some(ExprRes::SelfField(..)))
            && self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) { return true; }
        match arena.get_expr(id).0 {
            Expr::AddrOf(inner) => {
                let inner_ty = self.expr_ty[inner.0 as usize];
                let scalar_val = inner_ty != NO_TY && !is_escape_ty(&self.types, inner_ty, &mut Vec::new()) && !sum.is_owning_ty(&self.types, inner_ty);
                (!scalar_val && self.self_place(arena, *inner)) || self.expr_exports_self(arena, *inner, sum, in_trust)
            }
            Expr::Field { base, name } => (name == "ptr" && self.is_ty(*base, |t| matches!(t, Ty::Array { .. })) && self.self_place(arena, *base))
                || self.expr_exports_self(arena, *base, sum, in_trust),
            Expr::Slice { base, start, end } => {
                let is_arr_or_own = self.is_ty(*base, |t| matches!(t, Ty::Array { .. })) || sum.is_owning_expr(&self.types, &self.expr_ty, *base);
                (is_arr_or_own && self.self_place(arena, *base))
                    || self.expr_exports_self(arena, *base, sum, in_trust)
                    || start.is_some_and(|e| self.expr_exports_self(arena, e, sum, in_trust))
                    || end.is_some_and(|e| self.expr_exports_self(arena, e, sum, in_trust))
            }
            Expr::Unary { inner, .. } | Expr::Deref(inner) | Expr::Try(inner) => self.expr_exports_self(arena, *inner, sum, in_trust),
            Expr::Cast { inner, .. } => (self.borrow_view(*inner, self.expr_ty[id.0 as usize]) && self.self_place(arena, *inner))
                || self.expr_exports_self(arena, *inner, sum, in_trust),
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } => self.expr_exports_self(arena, *lhs, sum, in_trust) || self.expr_exports_self(arena, *rhs, sum, in_trust),
            Expr::Index { base, idx, .. } => self.expr_exports_self(arena, *base, sum, in_trust) || self.expr_exports_self(arena, *idx, sum, in_trust),
            Expr::ArrayLit(es) | Expr::ChainedCmp { vals: es, .. } => es.iter().any(|&e| self.expr_exports_self(arena, e, sum, in_trust)),
            Expr::StructLit { fields, .. } => fields.iter().enumerate().any(|(i, f)| {
                (self.borrow_view(f.value, self.view_field_type(arena, id, i, f)) && self.self_place(arena, f.value))
                    || self.expr_exports_self(arena, f.value, sum, in_trust)
            }),
            Expr::InList { val, items } => self.expr_exports_self(arena, *val, sum, in_trust) || items.iter().any(|&e| self.expr_exports_self(arena, e, sum, in_trust)),
            Expr::FStr(ps) => ps.iter().any(|p| matches!(p, FPart::Expr(e, _) if self.expr_exports_self(arena, *e, sum, in_trust))),
            Expr::IfExpr { cond, then_body, elifs, else_body, .. } => self.expr_exports_self(arena, *cond, sum, in_trust)
                || self.stmts_export_self(arena, then_body, sum, in_trust)
                || elifs.iter().any(|(_, c, b)| self.expr_exports_self(arena, *c, sum, in_trust) || self.stmts_export_self(arena, b, sum, in_trust))
                || self.stmts_export_self(arena, else_body, sum, in_trust),
            Expr::MatchExpr { scrut, arms } => self.expr_exports_self(arena, *scrut, sum, in_trust) || arms.iter().any(|a| self.stmts_export_self(arena, &a.body, sum, in_trust)),
            Expr::Catch { inner, arms, .. } => self.expr_exports_self(arena, *inner, sum, in_trust) || arms.iter().any(|a| self.stmts_export_self(arena, &a.body, sum, in_trust)),
            Expr::Trust { body, .. } => self.stmts_export_self(arena, body, sum, true),
            Expr::Lambda { body, .. } => self.stmts_export_self(arena, body, sum, in_trust),
            Expr::Call { callee, args, .. } => {
                let res = self.expr_res.get(&id);
                match res {
                    Some(ExprRes::MethodCall { recv, func }) => {
                        let fi = func.0 as usize;
                        let ret_self = (sum.fn_ret_borrows[fi] | sum.fn_ret_arena[fi]) & 1 != 0;
                        let exp_self = sum.fn_self_export.get(fi).copied().unwrap_or(false);
                        let by_val = self.is_uninit_method(*func, "take") || self.is_uninit_method(*func, "take_live")
                            || self.is_cell_method(*func, "get") || self.is_cell_method(*func, "replace")
                            || self.pure_cursor_method(self.expr_ty[recv.0 as usize], *func);
                        if self.self_place(arena, *recv) && ((!by_val && ret_self && (sum.is_owning_expr(&self.types, &self.expr_ty, *recv) || self.is_ty(*recv, |t| matches!(t, Ty::Ptr { .. })))) || exp_self) {
                            return true;
                        }
                    }
                    Some(ExprRes::Fn(func)) => {
                        let fi = func.0 as usize;
                        if (self.fns[fi].recv.is_some() || self.fns[fi].recv_enum.is_some())
                            && ((sum.fn_ret_borrows[fi] | sum.fn_ret_arena[fi]) & 1 != 0 || sum.fn_self_export.get(fi).copied().unwrap_or(false))
                        {
                            return true;
                        }
                    }
                    Some(ExprRes::IfaceCall { recv, .. }) if self.self_place(arena, *recv) => return true,
                    _ => {}
                }
                if self.expr_exports_self(arena, *callee, sum, in_trust) { return true; }
                let ord = self.call_arg_order.get(&id);
                for (ai, a) in args.iter().enumerate() {
                    let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
                    let pt = self.view_param_type(a.value, *callee, res, pi);
                    if self.borrow_view(a.value, pt) && self.self_place(arena, a.value) { return true; }
                    if matches!(self.expr_res.get(&a.value), Some(ExprRes::Local(n)) if n == "self") { return true; }
                    if self.expr_exports_self(arena, a.value, sum, in_trust) { return true; }
                }
                false
            }
            _ => false,
        }
    }
}
