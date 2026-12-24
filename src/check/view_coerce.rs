//! Implicit read-only view coercion (`Buf -> str`, `Vec<T> -> const []T`, and `Buf == str`).

use super::{collect::Checker, fx::NO_TY, safety_state::*, safety_sum::SafetySummaries, *};

impl Checker<'_> {
    /// True iff `ty` is `std/str.Buf`, `*str.Buf`, or `const *str.Buf`.
    pub(crate) fn is_str_buf_ty(&self, ty: TyId) -> bool {
        ty != NO_TY
            && self
                .vec_buf_elem(ty)
                .is_some_and(|(sid, _, elem)| elem == self.types.u8_ && self.is_str_buf(sid))
    }

    /// True iff `ty` is a byte view (`str`, `bytes`, `[]byte`, `const []byte`) or `str.Buf` / `*str.Buf`.
    pub(crate) fn is_byte_cmp_ty(&self, ty: TyId) -> bool {
        ty != NO_TY
            && ((self.types.is_slice_like(ty) && self.types.elem_ty(ty) == Some(self.types.u8_))
                || self.is_str_buf_ty(ty))
    }

    /// True iff `id` in return position is an implicit owner-to-view borrow (not moved out).
    pub(super) fn ret_owner_view(&self, id: ExprId, ret_pos: bool, sc: &SCtx) -> bool {
        ret_pos && sc.auto.caller.is_some_and(|f| self.owner_view(id, self.fns[f.0 as usize].ret))
    }

    /// True iff `id` in return position escapes local or temporary view storage.
    pub(super) fn ret_view_escapes(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> bool {
        sc.auto.caller.is_some_and(|f| {
            let rt = self.fns[f.0 as usize].ret;
            (self.types.is_slice_like(self.types.unwrap_opts(rt)) && self.temp_array_slice(arena, id, sc))
                || self.owner_view_escapes(arena, id, rt, sum, sc, st)
        })
    }

    /// Plan pending cleanup for temporary owners in binary `==` / `!=` byte comparisons.
    pub(super) fn plan_cmp_views(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, id: ExprId, lhs: ExprId, rhs: ExprId) {
        self.plan_arg_view(arena, sc, sum, id, 0, lhs);
        self.plan_arg_view(arena, sc, sum, id, 1, rhs);
        if self.is_str_cmp(self.expr_ty[lhs.0 as usize], self.expr_ty[rhs.0 as usize]) {
            self.plan_owner_view(arena, sc, sum, id, 0, lhs, self.types.str_);
            self.plan_owner_view(arena, sc, sum, id, 1, rhs, self.types.str_);
        }
    }

    /// Plan pending cleanup for temporary byte owners in `x in [...]`.
    pub(super) fn plan_in_list_view(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, id: ExprId, val: ExprId, items: &[ExprId]) {
        if self.is_byte_cmp_ty(self.expr_ty[val.0 as usize]) {
            self.plan_arg_view(arena, sc, sum, id, 0, val);
            self.plan_owner_view(arena, sc, sum, id, 0, val, self.types.str_);
            for (i, &it) in items.iter().enumerate() {
                self.plan_arg_view(arena, sc, sum, id, i + 1, it);
                self.plan_owner_view(arena, sc, sum, id, i + 1, it, self.types.str_);
            }
        }
    }

    /// True iff `from` implicitly coerces to read-only view `to` (`Buf -> str`/`const []byte`, `Vec<T> -> const []T`).
    pub(super) fn is_owner_view(&self, from: TyId, to: TyId) -> bool {
        if from == NO_TY || to == NO_TY || from == self.types.error || to == self.types.error {
            return false;
        }
        let to_in = self.types.unwrap_opts(to);
        let elem = match *self.types.get(to_in) {
            Ty::Str => self.types.u8_,
            Ty::Slice { is_const: true, inner } => inner,
            _ => return false,
        };
        self.vec_buf_elem(from).is_some_and(|(_, _, e)| e == elem)
    }

    pub(super) fn owner_view(&self, id: ExprId, dest: TyId) -> bool {
        self.is_owner_view(self.expr_ty[id.0 as usize], dest)
    }

    /// True iff `id` is coerced to a read-only view from an array, `Buf`, or `Vec<T>`.
    pub(super) fn borrow_view(&self, id: ExprId, dest: TyId) -> bool {
        self.array_view(id, dest) || self.owner_view(id, dest)
    }

    /// Expected destination type for an array or `Buf`/`Vec` expression passed to a parameter.
    pub(super) fn view_param_type(&self, id: ExprId, callee: ExprId, res: Option<&ExprRes>, pi: usize) -> TyId {
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY || (!matches!(self.types.get(ty), Ty::Array { .. }) && self.vec_buf_elem(ty).is_none()) {
            return NO_TY;
        }
        self.call_param_type(callee, res, pi).unwrap_or(NO_TY)
    }

    /// Expected destination type for a struct literal field coerced from an array, `Buf`, or `Vec`.
    pub(super) fn view_field_type(&self, arena: &Arena, id: ExprId, i: usize, f: &LitField) -> TyId {
        let ty = self.expr_ty[f.value.0 as usize];
        if !self.is_ty(f.value, |t| matches!(t, Ty::Array { .. }))
            && !matches!(arena.get_expr(f.value).0, Expr::ArrayLit(_))
            && (ty == NO_TY || self.vec_buf_elem(ty).is_none())
        {
            return NO_TY;
        }
        self.struct_field_type(id, i, f)
    }

    /// True iff `id` borrows its place as a view rather than moving/copying it.
    pub(super) fn is_borrowed_view(&self, id: ExprId, ty: TyId) -> bool {
        (self.array_view(id, ty) && self.is_local_expr(id)) || self.owner_view(id, ty)
    }

    /// Destination mode for coercing `id` to `ty`: keeps named places borrowed without moving them.
    pub(super) fn view_dest(&self, id: ExprId, ty: TyId, sum: &SafetySummaries) -> Dest {
        if self.array_view(id, ty) && self.is_local_expr(id) {
            return Dest::Read;
        }
        if self.owner_view(id, ty) {
            if self.drops.implicit.temps.contains_key(&id)
                && sum.is_owning_expr(&self.types, &self.expr_ty, id)
            {
                return Dest::Move;
            }
            return Dest::Read;
        }
        Dest::Move
    }

    /// True iff an owner coerced directly to a view escapes its local or temporary storage.
    pub(super) fn owner_view_escapes(&self, arena: &Arena, id: ExprId, dest: TyId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> bool {
        if !self.owner_view(id, dest) {
            return false;
        }
        let bt = self.expr_ty[id.0 as usize];
        let Some((_, is_ptr, _)) = self.vec_buf_elem(bt) else { return false };
        let rvid = self.local_root_vid(arena, id, sc);
        let is_temp = rvid.is_none() && !is_ptr && self.escape_store_target(arena, id, sum, sc, st, true).is_none();
        is_temp
            || (!is_ptr && rvid.is_some_and(|v| sc.params.get(&v) != Some(&true) || self.is_local_expr(id)))
            || rvid.is_some_and(|v| st.alias.contains(&v) || st.raii.contains(&v) || st.deferred.contains(&v))
    }

    /// Reject keeping a coerced view of a temporary `Buf`/`Vec` owner (E122).
    pub(super) fn check_temp_owner_view(&mut self, arena: &Arena, id: ExprId, dst: TyId, sum: &SafetySummaries, sc: &mut SCtx) {
        if sc.in_trust || sc.fn_has_mem {
            return;
        }
        if self.owner_view(id, dst) && self.temporary_owner(arena, id, sum).is_some() {
            self.emit_e122(sc, arena.get_expr(id).1, "cannot keep a view of a temporary owner (bind the owner first)".into());
            return;
        }
        self.check_temporary_view(arena, id, sum, sc);
    }

    /// Reject calling a view-retaining function with a temporary `Buf`/`Vec` coerced via D1 (E122).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_call_temp_owner_view(
        &mut self,
        arena: &Arena,
        func: FnId,
        slot: usize,
        arg: ExprId,
        pt: TyId,
        sum: &SafetySummaries,
        sc: &mut SCtx,
    ) {
        if sc.in_trust || sc.fn_has_mem || !self.owner_view(arg, pt) {
            return;
        }
        if self.temporary_owner(arena, arg, sum).is_some() && self.may_keep_view(sum, func, slot) {
            self.emit_e122(sc, arena.get_expr(arg).1, "cannot keep a view of a temporary owner (bind the owner first)".into());
        }
    }

    /// True iff an indirect call (`iface`, `fnptr`, or `closure`) may retain a view passed at `slot`.
    pub(super) fn indirect_may_keep_view(&self, call: ExprId, slot: usize, limit: usize, gm: u64, stores: &[u64]) -> bool {
        self.is_escape_expr_ty(call)
            || slot >= limit
            || gm & (1u64 << slot) != 0
            || stores.iter().any(|&row| row & (1u64 << slot) != 0)
    }

    /// Reject passing a D1-coerced temporary `Buf`/`Vec` to an indirect call that may retain the view (E122).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_indirect_temp_owner_view(
        &mut self, arena: &Arena, call: ExprId, arg: ExprId, pi: usize,
        limit: usize, gm: u64, stores: &[u64], sum: &SafetySummaries, sc: &mut SCtx,
    ) {
        if sc.in_trust || sc.fn_has_mem { return; }
        let Expr::Call { callee, .. } = *arena.get_expr(call).0 else { return };
        let Some(pt) = self.call_param_type(callee, self.expr_res.get(&call), pi) else { return };
        if self.owner_view(arg, pt) && self.temporary_owner(arena, arg, sum).is_some()
            && self.indirect_may_keep_view(call, pi + 1, limit, gm, stores)
        {
            self.emit_e122(sc, arena.get_expr(arg).1, "cannot keep a view of a temporary owner (bind the owner first)".into());
        }
    }

    /// True iff builtin `b` accepts a borrowed `str` view at argument index `pi`.
    pub(super) fn is_str_builtin_arg(b: Builtin, pi: usize) -> bool {
        use RuntimeFn as R;
        (pi == 0 && matches!(
            b,
            Builtin::Rt(
                R::PrintStr | R::EprintStr | R::OpenFd | R::Stat | R::FileExists | R::RemoveFile
                    | R::Mkdir | R::ChmodExec | R::PathKind | R::RemoveDir | R::TcpListen | R::TcpConnect
            ) | Builtin::Getenv | Builtin::ReadDir | Builtin::RealPath
        )) || (pi < 2 && matches!(b, Builtin::Rt(R::Rename)))
            || (matches!(pi, 2 | 3) && matches!(b, Builtin::Rt(R::FsAt)))
    }

    /// Plan pending cleanup when a temporary `Buf`/`Vec` is passed directly as a read-only view.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn plan_owner_view(
        &mut self,
        arena: &Arena,
        sc: &SCtx,
        sum: &SafetySummaries,
        call: ExprId,
        ai: usize,
        arg: ExprId,
        pt: TyId,
    ) {
        if sc.auto.caller.is_none() || !self.owner_view(arg, pt) {
            return;
        }
        if !sum.is_owning_expr(&self.types, &self.expr_ty, arg) {
            return;
        }
        if !self.fresh_base(arena, arg, self.scalar_storage(arg), sum) && !self.fresh_buf_method(sum, arg) {
            return;
        }
        match self.expr_res.get(&call) {
            Some(&ExprRes::Fn(f) | &ExprRes::MethodCall { func: f, .. }) => {
                let slot = 1 + self.call_arg_order.get(&call).and_then(|ord| ord.get(ai)).copied().unwrap_or(ai);
                if !self.accepts_format_views(f) || self.may_keep_view(sum, f, slot) {
                    return;
                }
            }
            Some(ExprRes::IfaceCall { iface, method, .. }) => {
                let slot = 1 + self.call_arg_order.get(&call).and_then(|ord| ord.get(ai)).copied().unwrap_or(ai);
                let (gm, stores) = sum.iface_summary.get(&(*iface, *method))
                    .map_or((u64::MAX, &[u64::MAX; 64][..]), |e| (e.global, e.stores.as_slice()));
                if self.indirect_may_keep_view(call, slot, 64, gm, stores) { return; }
            }
            Some(ExprRes::Builtin(b)) if Self::is_str_builtin_arg(*b, ai) => {}
            None if matches!(arena.get_expr(call).0, Expr::Binary { op: BinOp::Eq | BinOp::Ne, .. } | Expr::InList { .. }) => {}
            None if matches!(arena.get_expr(call).0, Expr::Call { callee, .. } if self.is_ty(*callee, |t| matches!(t, Ty::FnPtr { .. } | Ty::Closure { .. }))) => {
                let Expr::Call { callee, args, .. } = arena.get_expr(call).0 else { return };
                let slot = 1 + self.call_arg_order.get(&call).and_then(|ord| ord.get(ai)).copied().unwrap_or(ai);
                if let Some(f) = self.known_fn(*callee, args.len()) {
                    if !self.accepts_format_views(f) || self.may_keep_view(sum, f, slot) { return; }
                } else {
                    let ct = self.expr_ty[callee.0 as usize];
                    let limit = if matches!(self.types.get(ct), Ty::Closure { .. }) { 63 } else { 64 };
                    let gm = sum.fnptr_glob.get(&ct).copied().unwrap_or(u64::MAX);
                    let stores = sum.fnptr_stores.get(&ct).map_or(&[u64::MAX; 64][..], Vec::as_slice);
                    if self.indirect_may_keep_view(call, slot, limit, gm, stores) { return; }
                }
            }
            Some(ExprRes::FStr { parts, .. }) => {
                let push = &self.fns[parts[ai].0 as usize];
                if push.name != "push" || !push.recv.is_some_and(|sid| self.is_str_buf(sid)) {
                    return;
                }
            }
            None if self.expr_ty[call.0 as usize] == self.types.void && matches!(arena.get_expr(call).0, Expr::FStr(_)) => {}
            _ => return,
        }
        if let Expr::Binary { lhs, .. } = *arena.get_expr(call).0 {
            self.drop_scoped_temp(arena, sc, arg, super::implicit::Temp::Pending, (ai == 1).then_some(lhs));
        } else { self.drop_temp(arena, sc, arg, sc.in_trust, super::implicit::Temp::Pending); }
    }

    /// Evaluate lazy `x in [...]` items, moving pending temporary byte owners into their cleanup slots.
    pub(super) fn lazy_in_items(&mut self, arena: &Arena, items: &[ExprId], sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        let mut skipped = None;
        for (i, &it) in items.iter().enumerate() {
            let d = self.receiver_dest(it, sum);
            if i >= 1 && (d.takes() || super::fstr::may_exit(arena, it)) {
                State::merge_into(&mut skipped, st.clone());
            }
            self.safety_expr(arena, it, sum, sc, st, d);
        }
        if let Some(prev) = skipped {
            if st.diverged { *st = prev; } else { st.union_from(&prev); }
        }
    }

    /// Run `safety_if`/`safety_match`/`safety_block` for value-producing control expressions,
    /// propagating any slice/str arm view target type so coerced `Buf`/`Vec` arms stay borrowed.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_block_expr(
        &mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, dest: Dest,
    ) -> Option<bool> {
        let ety = self.expr_ty[id.0 as usize];
        let prev = sc.arm_view_ty;
        if dest != Dest::Return && ety != NO_TY && self.types.is_slice_like(self.types.unwrap_opts(ety)) {
            sc.arm_view_ty = ety;
        }
        let res = match arena.get_expr(id).0 {
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => Some(self.safety_if(
                arena, &super::stmt::IfParts { cond_bind, cond: *cond, then_body, elifs, else_body }, sum, sc, st, dest,
            )),
            Expr::MatchExpr { scrut, arms } => Some(self.safety_match(arena, *scrut, arms, sum, sc, st, dest)),
            Expr::Trust { body, .. } => {
                let pt = sc.in_trust; sc.in_trust = true;
                let r = self.safety_block(arena, body, sum, sc, st, dest);
                sc.in_trust = pt;
                Some(r)
            }
            _ => None,
        };
        sc.arm_view_ty = prev;
        res
    }

    /// Evaluate a tail `Stmt::Expr(e)` inside a block, handling implicit `Buf`/`Vec` arm view coercion.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_tail_expr(
        &mut self, arena: &Arena, e: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, dest: Dest,
    ) -> bool {
        let vt = sc.arm_view_ty;
        let arm_view = vt != NO_TY && !dest.discards() && dest != Dest::Return && self.owner_view(e, vt);
        if arm_view {
            self.check_temp_owner_view(arena, e, vt, sum, sc);
        }
        let r = self.safety_expr(arena, e, sum, sc, st, if arm_view { Dest::Read } else { dest });
        if dest == Dest::Return && !st.diverged
            && !matches!(arena.get_expr(e).0, Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Trust { .. })
        {
            sc.ret_snap = self.capture_ret_snap(arena, e, sum, sc, st);
        }
        r || (arm_view && self.owner_view_escapes(arena, e, vt, sum, sc, st))
    }

    /// Snapshot arm tail owners (including coerced `Buf`/`Vec` arm views) before leaving block scope.
    pub(super) fn snapshot_arm_owners(&self, arena: &Arena, stmts: &[StmtId], vt: TyId, sum: &SafetySummaries, sc: &mut SCtx, st: &State) {
        if let Some(&s) = stmts.last() && let Stmt::Expr(e) = arena.get_stmt(s).0
            && (self.is_escape_expr_ty(*e) || self.owner_view(*e, vt))
        {
            let own = self.binding_owners(arena, *e, vt, sum, sc, st);
            self.save_tail_owners(arena, *e, own, sum, sc, st);
        }
    }

    /// True iff a comparison `a == b` / `a != b` compares byte slices or `str.Buf` values (pointer == pointer keeps pointer identity).
    pub(crate) fn is_str_cmp(&self, lt: TyId, rt: TyId) -> bool {
        if matches!(self.types.get(lt), Ty::Ptr { .. }) && matches!(self.types.get(rt), Ty::Ptr { .. }) {
            return false;
        }
        (self.types.is_slice_like(lt) || self.is_str_buf_ty(lt))
            && (self.types.is_slice_like(rt) || self.is_str_buf_ty(rt))
    }
}
