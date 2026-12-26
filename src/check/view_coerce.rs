//! Implicit read-only view coercion (`Buf -> str`, `Vec<T> -> const []T`, and `Buf == str`).

use super::{collect::Checker, fx::NO_TY, safety_state::*, safety_sum::SafetySummaries, *};

pub(super) const TEMP_VIEW: &str = "cannot keep a view of a temporary owner (bind the owner first)";

impl Checker<'_> {
    /// True iff `ty` is `std/str.Buf`, `*str.Buf`, or `const *str.Buf`.
    pub(crate) fn is_str_buf_ty(&self, ty: TyId) -> bool {
        ty != NO_TY && self.vec_buf_elem(ty).is_some_and(|(sid, _, elem)| elem == self.types.u8_ && self.is_str_buf(sid))
    }
    /// True iff `ty` is a byte view (`str`, `bytes`, `[]byte`, `const []byte`) or `str.Buf` / `*str.Buf`.
    pub(crate) fn is_byte_cmp_ty(&self, ty: TyId) -> bool {
        ty != NO_TY && ((self.types.is_slice_like(ty) && self.types.elem_ty(ty) == Some(self.types.u8_)) || self.is_str_buf_ty(ty))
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

    // Only standard view getters preserve the storage across a slice.
    pub(super) fn slice_source(&self, arena: &Arena, id: ExprId) -> ExprId {
        let source = Self::store_base(arena, id);
        if source == id { id } else { self.view_getter(source).unwrap_or(source) }
    }

    pub(super) fn view_getter(&self, source: ExprId) -> Option<ExprId> {
        let &ExprRes::MethodCall { recv, func } = self.expr_res.get(&source)? else { return None };
        let f = &self.fns[func.0 as usize];
        let ty = self.expr_ty[recv.0 as usize];
        let (sid, is_ptr, elem) = self.vec_buf_elem(ty)?;
        if is_ptr || f.module != self.types.structs[sid.0 as usize].module || f.recv.is_none()
            || !self.modules[f.module].is_std || f.is_private || f.fallible || !f.params.is_empty() { return None; }
        match f.name.as_str() {
            "as_str" if self.is_str_buf(sid) && f.ret == self.types.str_ => Some(recv),
            "as_slice" if matches!(self.types.get(f.ret), Ty::Slice { is_const: false, inner } if *inner == elem) => Some(recv),
            "as_const_slice" if matches!(self.types.get(f.ret), Ty::Slice { is_const: true, inner } if *inner == elem) => Some(recv),
            _ => None,
        }
    }

    pub(super) fn field_root(&self, arena: &Arena, mut root: ExprId) -> ExprId {
        while let Expr::Field { base, .. } = *arena.get_expr(root).0
            && matches!(self.expr_res.get(&root), Some(ExprRes::FieldAccess(..)))
            && self.is_ty(base, |t| matches!(t, Ty::Struct(_))) { root = base; }
        root
    }

    // A projected buffer needs the whole fresh record until its consumer finishes.
    fn view_parts(&self, arena: &Arena, id: ExprId) -> (ExprId, ExprId) {
        let source = self.slice_source(arena, id);
        (source, if source == id { source } else { self.field_root(arena, source) })
    }

    // Comparisons hold the left view across the right operand. Membership
    // holds the subject across all items, releasing each item before the next.
    pub(super) fn byte_cleanup(&self, arena: &Arena, id: ExprId) -> Option<ExprId> {
        if self.globals.is_empty() || self.drops.implicit.temps.is_empty() || !self.is_byte_cmp_ty(self.expr_ty[id.0 as usize]) { return None; }
        let mut owner = self.view_parts(arena, id).1;
        if owner == id && self.expr_ty[id.0 as usize] == self.types.str_
            && let Some(&ExprRes::MethodCall { recv, .. }) = self.expr_res.get(&id) { owner = recv; }
        let owner = self.indexed_array_root(arena, owner).unwrap_or(owner);
        matches!(self.drops.implicit.temps.get(&owner), Some((_, super::implicit::Temp::Pending))).then_some(owner)
    }

    pub(super) fn plan_cmp_views(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, id: ExprId, lhs: ExprId, rhs: ExprId) {
        let bytes = self.is_str_cmp(self.expr_ty[lhs.0 as usize], self.expr_ty[rhs.0 as usize]);
        for (ai, arg) in [lhs, rhs].into_iter().enumerate() {
            let _ = self.plan_arg_view(arena, sc, sum, id, ai, arg);
            if bytes { self.plan_owner_view(arena, sc, sum, id, ai, self.view_parts(arena, arg), self.types.str_, false); }
        }
    }

    pub(super) fn plan_in_list_view(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, id: ExprId, val: ExprId, items: &[ExprId]) {
        if !self.is_byte_cmp_ty(self.expr_ty[val.0 as usize]) { return; }
        for (ai, arg) in std::iter::once(val).chain(items.iter().copied()).enumerate() {
            let _ = self.plan_arg_view(arena, sc, sum, id, ai, arg);
            self.plan_owner_view(arena, sc, sum, id, ai, self.view_parts(arena, arg), self.types.str_, false);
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
            || (!is_ptr && rvid.is_some_and(|v| !sc.is_ref_param(v) || self.is_local_expr(id)))
            || rvid.is_some_and(|v| st.alias.contains(&v) || st.raii.contains(&v) || st.deferred.contains(&v))
    }

    /// Reject keeping a coerced view of a temporary `Buf`/`Vec` owner (E122).
    pub(super) fn check_temp_owner_view(&mut self, arena: &Arena, id: ExprId, dst: TyId, sum: &SafetySummaries, sc: &mut SCtx) {
        self.check_temp_view(arena, id, dst, sum, sc, TEMP_VIEW);
    }

    pub(super) fn check_temp_view(&mut self, arena: &Arena, id: ExprId, dst: TyId, sum: &SafetySummaries, sc: &mut SCtx, msg: &'static str) {
        if sc.in_trust || sc.fn_has_mem {
            return;
        }
        if self.owner_view(id, dst) && self.temporary_owner(arena, id, sum).is_some() {
            self.emit_e122(sc, arena.get_expr(id).1, msg.into());
            return;
        }
        self.check_projection_view(arena, id, sum, sc, msg);
    }

    // A scalar field of an indexed record still reads the slice backing.
    pub(super) fn slice_read_root(&self, arena: &Arena, root: ExprId) -> Option<ExprId> {
        let view = match *arena.get_expr(root).0 {
            Expr::Index { base, .. } if self.is_ty(root, |t| matches!(t, Ty::Struct(_))) => base,
            _ => root,
        };
        let source = self.slice_source(arena, view);
        (source != view).then(|| self.field_root(arena, source))
    }

    // Keep the owner through all slice bounds and the final independent read.
    // A discarded slice is itself the consumer. A stored view has no such scope.
    pub(super) fn plan_slice_read(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries,
                                  read: ExprId, root: ExprId, dest: Dest) -> Option<ExprId> {
        if dest == Dest::Place || sc.auto.caller.is_none() || !sum.is_owning_expr(&self.types, &self.expr_ty, root) { return None; }
        let independent = match arena.get_expr(read).0 {
            Expr::Slice { .. } => dest.discards(),
            Expr::Index { .. } => self.independent_scalar(self.expr_ty[read.0 as usize]),
            _ => matches!(self.expr_res.get(&read), Some(ExprRes::SliceLen))
                || matches!(self.expr_res.get(&read), Some(ExprRes::FieldAccess(..))) && self.independent_scalar(self.expr_ty[read.0 as usize]),
        };
        let ty = self.expr_ty[root.0 as usize];
        if !independent || !self.fresh_base(arena, root, ty != NO_TY && self.vec_buf_elem(ty).is_some(), sum) { return None; }
        self.drop_scoped_temp(arena, sc, root, super::implicit::Temp::Pending, None);
        Some(root)
    }

    // Only explicit slices can pass writable storage. Element writes do
    // not extend the borrow, but closing, retaining or returning it does.
    fn writable_slice(&self, owner: ExprId, arg: ExprId, pt: TyId) -> bool {
        if owner == arg || pt == NO_TY { return false; }
        let dst = self.types.unwrap_opts(pt);
        let ty = self.expr_ty[owner.0 as usize];
        ty != NO_TY && matches!(self.types.get(dst), Ty::Bytes | Ty::Slice { is_const: false, .. })
            && self.vec_buf_elem(ty).is_some_and(|(_, ptr, elem)| !ptr && Some(elem) == self.types.elem_ty(dst))
    }

    /// Reject calls retaining an implicit or sliced view of a temporary owner (E122).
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
        if sc.in_trust || sc.fn_has_mem { return; }
        let source = self.slice_source(arena, arg);
        let writable = self.writable_slice(source, arg, pt);
        let direct = (writable || self.owner_view(source, pt)) && self.temporary_owner(arena, source, sum).is_some();
        if (direct || self.has_temp_view(arena, arg, sum, sc.auto.cloop > 0, 0))
            && self.may_keep_call_view(sum, func, slot, writable)
        {
            self.emit_e122(sc, arena.get_expr(arg).1, TEMP_VIEW.into());
        }
    }

    /// True iff an indirect call (`iface`, `fnptr`, or `closure`) may retain a view passed at `slot`.
    pub(super) fn indirect_may_keep_view(&self, call: ExprId, slot: usize, limit: usize, gm: u64, stores: &[u64]) -> bool {
        self.is_escape_expr_ty(call)
            || slot >= limit
            || gm & (1u64 << slot) != 0
            || stores.iter().any(|&row| row & (1u64 << slot) != 0)
    }

    /// Reject indirect calls retaining an implicit or sliced view of a temporary owner (E122).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_indirect_temp_owner_view(
        &mut self, arena: &Arena, call: ExprId, arg: ExprId, pi: usize,
        limit: usize, gm: u64, stores: &[u64], sum: &SafetySummaries, sc: &mut SCtx,
    ) {
        if sc.in_trust || sc.fn_has_mem { return; }
        let Expr::Call { callee, .. } = *arena.get_expr(call).0 else { return };
        let Some(pt) = self.call_param_type(callee, self.expr_res.get(&call), pi) else { return };
        let source = self.slice_source(arena, arg);
        let direct = (self.owner_view(source, pt) || self.writable_slice(source, arg, pt))
            && self.temporary_owner(arena, source, sum).is_some();
        if (direct || self.has_temp_view(arena, arg, sum, sc.auto.cloop > 0, 0))
            && self.indirect_may_keep_view(call, pi + 1, limit, gm, stores)
        {
            self.emit_e122(sc, arena.get_expr(arg).1, TEMP_VIEW.into());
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

    // A slice borrows the successful producer, including any try. The slice
    // itself needs no implicit coercion and still evaluates its own bounds.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn plan_call_view(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries,
                                 call: ExprId, callee: ExprId, ai: usize, pi: usize, arg: ExprId) -> (TyId, ExprId) {
        if let Expr::AddrOf(place) = *arena.get_expr(arg).0 {
            self.plan_arg_address(arena, sc, sum, call, pi, place);
        }
        let planned_owner = self.plan_arg_view(arena, sc, sum, call, ai, arg);
        let (source, owner) = self.view_parts(arena, arg);
        let pt = self.view_param_type(source, callee, self.expr_res.get(&call), pi);
        self.plan_owner_view(arena, sc, sum, call, ai, (source, owner), pt, self.writable_slice(source, arg, pt));
        (if source == arg { pt } else { NO_TY }, planned_owner.unwrap_or(owner))
    }

    // A later argument can exit through this cleanup. On success its
    // mutations take effect after the callee has written any outputs.
    pub(super) fn pending_view(&self, sc: &mut SCtx, sum: &SafetySummaries, owner: ExprId, later: bool) -> u64 {
        let Some(&(method, super::implicit::Temp::Pending)) = self.drops.implicit.temps.get(&owner) else { return 0 };
        let mask = self.close_globals_mask(sum, method);
        if later && mask != 0 { self.pending_receiver(sc, owner, sum); }
        mask
    }

    /// Keep the temporary owner of an implicit view or explicit slice until dispatch.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn plan_owner_view(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, call: ExprId, ai: usize, (source, arg): (ExprId, ExprId), pt: TyId, writable: bool) {
        if sc.auto.caller.is_none() || !(writable || self.owner_view(source, pt)) || !sum.is_owning_expr(&self.types, &self.expr_ty, arg) { return; }
        let ty = self.expr_ty[arg.0 as usize];
        if !self.fresh_base(arena, arg, ty != NO_TY && self.vec_buf_elem(ty).is_some(), sum) && !self.fresh_buf_method(sum, arg) {
            return;
        }
        match self.expr_res.get(&call) {
            Some(&ExprRes::Fn(f) | &ExprRes::MethodCall { func: f, .. }) => {
                let slot = 1 + self.call_arg_order.get(&call).and_then(|ord| ord.get(ai)).copied().unwrap_or(ai);
                if !self.accepts_format_views(f) || self.may_keep_call_view(sum, f, slot, writable) {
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
                    if !self.accepts_format_views(f) || self.may_keep_call_view(sum, f, slot, writable) { return; }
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

    fn has_cmp_view(&self, ty: TyId, depth: u8) -> bool {
        if ty == NO_TY || ty == self.types.error || depth > 32 { return false; }
        match *self.types.get(ty) {
            Ty::Str | Ty::Bytes | Ty::Slice { .. } => true,
            Ty::Opt(i) | Ty::Array { inner: i, .. } => self.has_cmp_view(i, depth + 1),
            Ty::Struct(sid) => self.types.structs[sid.0 as usize].fields.iter().any(|f| self.has_cmp_view(f.ty, depth + 1)),
            _ => false,
        }
    }
    pub(super) fn cmp_reads_view(&self, lhs: ExprId, rhs: ExprId) -> bool {
        let (lt, rt) = (self.expr_ty[lhs.0 as usize], self.expr_ty[rhs.0 as usize]);
        lt != NO_TY && (self.has_cmp_view(lt, 0) || (rt != NO_TY && self.is_str_cmp(lt, rt)))
    }
    pub(super) fn pin_cmp_view(&self, arena: &Arena, lhs: ExprId, reads: bool, sum: &SafetySummaries, sc: &SCtx, st: &mut State) -> Option<(VarId, Option<VarId>)> {
        if !reads || st.diverged { return None; }
        let lt = self.expr_ty[lhs.0 as usize];
        let own = self.binding_owners(arena, lhs, if self.is_str_buf_ty(lt) { self.types.str_ } else { NO_TY }, sum, sc, st);
        if own.0.is_empty() && own.1.is_empty() { return None; }
        let mut sent = super::safety_defer::RET_SENTINEL - 65536;
        while st.borrows.contains_key(&sent) || st.arena_borrows.contains_key(&sent) { sent -= 1; }
        st.invalidated.remove(&sent);
        let froot = (own.0.len() == 1 && own.1.is_empty()).then(|| {
            let root = *own.0.iter().next().unwrap();
            let f = self.view_slot(arena, lhs, root, sum, sc, st)
                .or_else(|| self.is_str_buf_ty(lt).then(|| self.index_slot(arena, lhs, sc, st, false).and_then(|(v, f)| (v == root).then_some(f))).flatten())?;
            st.fields.insert((sent, root), f);
            if root < 64 && super::safety_field::param_vec(f) { st.param_roots |= 1 << root; st.param_views |= 1 << root; }
            Some(root)
        }).flatten();
        if !own.0.is_empty() { st.borrows.insert(sent, own.0); }
        if !own.1.is_empty() { st.arena_borrows.insert(sent, own.1); }
        st.const_views.insert(sent);
        Some((sent, froot))
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_cmp_view(&mut self, arena: &Arena, id: ExprId, lhs: ExprId, (sent, froot): (VarId, Option<VarId>), report: bool, unpin: bool, sc: &mut SCtx, st: &mut State) {
        if report && !st.diverged && let Some(Invalidation { reported, mutation, .. }) = st.invalidated.get(&sent).copied() {
            let msg = format!("compared view invalidated by mutation of '{}'", sc.name_of(reported));
            let view = (!self.is_str_buf_ty(self.expr_ty[lhs.0 as usize]) && self.is_local_expr(lhs)).then(|| match arena.get_expr(lhs).0 {
                Expr::Ident(n) => sc.lookup(n).map(|v| (arena, v)), _ => None,
            }).flatten();
            self.emit_e130(sc, id.0, arena.get_expr(lhs).1, msg, mutation, view);
        }
        if unpin {
            st.invalidated.remove(&sent); st.borrows.remove(&sent); st.arena_borrows.remove(&sent); st.const_views.remove(&sent);
            if let Some(root) = froot { st.fields.remove(&(sent, root)); }
        }
    }
    /// Evaluate lazy `x in [...]` items, moving pending temporary byte owners into their cleanup slots.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn lazy_in_items(&mut self, arena: &Arena, id: ExprId, val: ExprId, items: &[ExprId], sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        let guard = self.byte_cleanup(arena, val).and_then(|v| self.pending_receiver(sc, v, sum));
        let reads = items.iter().any(|&it| self.cmp_reads_view(val, it));
        let pin = self.pin_cmp_view(arena, val, reads, sum, sc, st);
        let mut skipped = None;
        for (i, &it) in items.iter().enumerate() {
            let d = self.receiver_dest(it, sum);
            if i >= 1 && (d.takes() || super::fstr::may_exit(arena, it)) {
                State::merge_into(&mut skipped, st.clone());
            }
            self.safety_expr(arena, it, sum, sc, st, d);
            if let Some(p) = pin { self.check_cmp_view(arena, id, val, p, true, false, sc, st); }
            if let Some(v) = self.byte_cleanup(arena, it) { self.invalidate_temp(arena, v, sum, sc, st); }
        }
        if let Some(prev) = skipped {
            if st.diverged { *st = prev; } else { st.union_from(&prev); }
        }
        if let Some(p) = pin { self.check_cmp_view(arena, id, val, p, false, true, sc, st); }
        self.finish_receiver(arena, guard, sum, sc, st);
    }

    /// Run `safety_if`/`safety_match`/`safety_block` for value-producing control expressions,
    /// propagating any slice/str arm view target type so coerced `Buf`/`Vec` arms stay borrowed.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_block_expr(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, dest: Dest) -> Option<bool> {
        let ety = self.expr_ty[id.0 as usize];
        let prev = sc.arm_view_ty;
        sc.arm_view_ty = if dest != Dest::Return && ety != NO_TY && self.types.is_slice_like(self.types.unwrap_opts(ety)) { ety } else { NO_TY };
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
    pub(super) fn safety_tail_expr(&mut self, arena: &Arena, e: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, dest: Dest) -> bool {
        let vt = sc.arm_view_ty;
        let active_vt = vt != NO_TY && !dest.discards() && dest != Dest::Return;
        let arm_view = active_vt && self.owner_view(e, vt);
        if arm_view { self.check_temp_owner_view(arena, e, vt, sum, sc); }
        let borrowed = arm_view || (active_vt && self.is_borrowed_view(e, vt));
        sc.arm_view_ty = NO_TY;
        let r = self.safety_expr(arena, e, sum, sc, st, if borrowed { Dest::Read } else { dest });
        sc.arm_view_ty = vt;
        if dest == Dest::Return && !st.diverged && !matches!(arena.get_expr(e).0, Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Trust { .. }) {
            sc.ret_snap = self.capture_ret_snap(arena, e, sum, sc, st);
        }
        if active_vt { self.stored_escape(arena, e, vt, r, sum, sc, st) } else { r }
    }

    /// Snapshot arm tail owners (including coerced `Buf`/`Vec` arm views) before leaving block scope.
    pub(super) fn snapshot_arm_owners(&self, arena: &Arena, stmts: &[StmtId], vt: TyId, sum: &SafetySummaries, sc: &mut SCtx, st: &State) {
        if let Some(&s) = stmts.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 && (self.is_escape_expr_ty(*e) || self.owner_view(*e, vt)) {
            let own = self.binding_owners(arena, *e, vt, sum, sc, st);
            self.save_tail_owners(arena, *e, own, sum, sc, st);
        }
    }

    /// True iff a comparison `a == b` / `a != b` compares byte slices or `str.Buf` values (pointer == pointer keeps pointer identity).
    pub(crate) fn is_str_cmp(&self, lt: TyId, rt: TyId) -> bool {
        if matches!(self.types.get(lt), Ty::Ptr { .. }) && matches!(self.types.get(rt), Ty::Ptr { .. }) { return false; }
        (self.types.is_slice_like(lt) || self.is_str_buf_ty(lt)) && (self.types.is_slice_like(rt) || self.is_str_buf_ty(rt))
    }
}
