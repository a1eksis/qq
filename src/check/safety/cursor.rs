//! A byte view can outlive a cursor advance. Keep the original owner and
//! every transitive borrow, and exempt only the receiver's scalar writes.
use super::*;
use super::super::fstr::may_exit;

// Disjoint from zero-based field slots, tagged parameter rows and whole values.
pub(in super::super) const VIEW: usize = usize::MAX / 2;
pub(in super::super) const ADVANCE: usize = VIEW - 1;

impl Checker<'_> {
    fn byte_view(&self, id: ExprId) -> bool {
        self.is_ty(id, |t| matches!(t, Ty::Str)
            || matches!(t, Ty::Slice { is_const: true, inner } if *inner == self.types.u8_))
    }

    pub(in super::super) fn number(&self, id: ExprId) -> bool {
        self.is_ty(id, |t| matches!(t, Ty::Int { .. } | Ty::Bool | Ty::Float { .. }))
    }

    fn counter(&self, a: &Arena, id: ExprId) -> bool {
        self.number(id) && (self.direct_self_slot(a, id).is_some() || matches!(self.expr_res.get(&id), Some(ExprRes::Local(_))))
    }

    pub(super) fn direct_self_slot(&self, a: &Arena, id: ExprId) -> Option<usize> {
        match self.expr_res.get(&id)? {
            ExprRes::SelfField(_, slot) => Some(*slot),
            ExprRes::FieldAccess(_, slot) if let Expr::Field { base, .. } = a.get_expr(id).0 =>
                matches!(self.expr_res.get(base), Some(ExprRes::Local(n)) if n == "self").then_some(*slot),
            _ => None,
        }
    }

    fn cursor_base(a: &Arena, mut id: ExprId) -> Option<ExprId> {
        while let Expr::Slice { base, start, end } = *a.get_expr(id).0 {
            if start.is_some_and(|i| may_exit(a, i)) || end.is_some_and(|i| may_exit(a, i)) { return None; }
            id = base;
        }
        Some(id)
    }

    // Follow a single projection, including a read through a standard Buf.
    fn byte_source(&self, a: &Arena, mut id: ExprId) -> bool {
        if !self.byte_view(id) { return false; }
        if let Expr::Cast { inner, .. } = *a.get_expr(id).0 { id = inner; }
        let Some(id) = Self::cursor_base(a, id) else { return false };
        if self.byte_view(id) && self.direct_self_slot(a, id).is_some() { return true; }
        matches!(a.get_expr(id).0, Expr::Call { args, .. } if args.is_empty())
            && matches!(self.expr_res.get(&id), Some(ExprRes::MethodCall { recv, func })
                if self.direct_self_slot(a, *recv).is_some() && self.scalar_storage(*recv)
                    && self.vec_buf_elem(self.expr_ty[recv.0 as usize]).is_some_and(|v| v.2 == self.types.u8_)
                    && matches!(self.fns[func.0 as usize].name.as_str(), "as_str" | "as_slice"))
    }

    // Require a straight-line return with at most one binding of the returned
    // value. Control flow and side effects in other expressions lose this proof.
    fn byte_return(&self, a: &Arena, fid: FnId) -> bool {
        let Some((f, _, req, ens, body)) = self.fn_bodies.get(fid.0 as usize) else { return false };
        let sig = &self.fns[fid.0 as usize];
        if *f != fid || !req.is_empty() || !ens.is_empty() || sig.has_trust || sig.has_arena_trust
            || sig.declared_effects.0 & Effects::MEM.0 != 0 { return false; }
        let Some((&last, prefix)) = body.split_last() else { return false };
        let (Stmt::Expr(ret) | Stmt::Return(Some(ret))) = *a.get_stmt(last).0 else { return false };
        let mut init = None;
        for &sid in prefix {
            if let Some(value) = self.local_init(a, sid, ret) {
                if init.replace(value).is_some() { return false; }
                continue;
            }
            match *a.get_stmt(sid).0 {
                Stmt::Guard { cond, action: GuardAction::Fail(_) } if !may_exit(a, cond) => {}
                Stmt::IncDec { target, .. } if self.counter(a, target) => {}
                Stmt::Assign { target, value, .. } if self.counter(a, target) && !may_exit(a, value) => {}
                Stmt::DeclVar { value: Some(v), .. } if self.number(v) && !may_exit(a, v) => {}
                _ => return false,
            }
        }
        self.byte_source(a, init.unwrap_or(ret))
    }

    pub(in super::super) fn cursor_view(&self, a: &Arena, id: ExprId, root: VarId, sc: &SCtx) -> bool {
        if !self.byte_view(id) { return false; }
        // A propagating call binds a view on its success path only.
        let id = match a.get_expr(id).0 {
            Expr::Try(inner) => *inner,
            Expr::Catch { inner, arms, .. } if arms.iter().all(|arm| self.block_exits(a, &arm.body, false)) => *inner,
            _ => id,
        };
        if sc.self_vid == Some(root) { return self.byte_source(a, id); }
        let Some(&ExprRes::MethodCall { recv, func }) = self.expr_res.get(&id) else { return false };
        matches!(self.expr_res.get(&recv), Some(ExprRes::Local(n)) if sc.lookup(n) == Some(root))
            && self.is_ty(recv, |t| matches!(t, Ty::Struct(_))) && self.byte_return(a, func)
    }

    pub(in super::super) fn immutable_view(&self, ty: TyId) -> bool {
        ty != NO_TY && matches!(self.types.get(ty), Ty::Str | Ty::Slice { is_const: true, .. })
    }

    // Replacing a view, including one wrapped in a value, cannot write its backing data.
    pub(in super::super) fn shared_views(&self, sum: &SafetySummaries, ty: TyId) -> bool {
        self.immutable_view(ty) || ty != NO_TY
            && matches!(self.types.get(ty), Ty::Struct(_) | Ty::Enum(_) | Ty::Opt(_) | Ty::Array { .. })
            && !sum.is_owning_ty(&self.types, ty)
            && is_escape_ty(&self.types, ty, &mut Vec::new())
            && !contains_mut_ptr(&self.types, ty, &mut Vec::new())
    }

    // Both stores copy an immutable descriptor. Only *dst through a const source
    // can prove the stronger input-to-output escape exemption.
    pub(in super::super) fn view_setter(&self, arena: &Arena, f: FnId, dst: usize, src: usize, field: bool) -> bool {
        let Some(Stmt::Assign { target, op: AssignOp::Set, value }) = self.single_body(arena, f) else { return false };
        let sig = &self.fns[f.0 as usize];
        if sig.recv.is_some() || sig.recv_enum.is_some() || sig.params.len() > 63 || sig.has_trust
            || sig.has_arena_trust || sig.declared_effects.0 & Effects::MEM.0 != 0 { return false; }
        let to = match arena.get_expr(*target).0 {
            Expr::Deref(to) if !field => to,
            Expr::Field { base, .. } if field => base,
            _ => return false,
        };
        let Expr::Field { base, .. } = arena.get_expr(*value).0 else { return false };
        let Some(&ExprRes::FieldAccess(sid, slot)) = self.expr_res.get(value) else { return false };
        let ty = self.types.structs[sid.0 as usize].fields[slot].ty;
        let param = |e, i: usize| matches!(self.expr_res.get(e), Some(ExprRes::Local(n)) if sig.params.get(i).is_some_and(|p| &p.0 == n));
        param(to, dst) && param(base, src) && self.is_ty(*base, |t| matches!(t, Ty::Ptr { is_const, .. } if field || *is_const))
            && self.immutable_view(ty) && self.immutable_view(self.expr_ty[target.0 as usize])
    }

    fn clean_view(st: &State, v: VarId) -> bool {
        !st.alias.contains(&v) && !st.raii.contains(&v) && !st.deferred.contains(&v)
            && !st.retained.contains(&v) && !st.arena_borrows.contains_key(&v) && !st.glob_alias.contains_key(&v)
    }

    fn input_record(&self, sum: &SafetySummaries, st: &State, recv: ExprId, v: VarId) -> bool {
        st.param_alias.contains(&v) && Self::clean_view(st, v)
            && self.is_local_expr(recv) && self.is_ty(recv, |t| matches!(t, Ty::Struct(_)))
            && !sum.is_owning_expr(&self.types, &self.expr_ty, recv)
            && st.borrows.get(&v).is_none_or(|os| os.iter().all(|o| o & (SLICE_PARAM | ROW_TABLE) == SLICE_PARAM))
    }

    // A str parameter need not have an explicit slice owner. Require the
    // enclosing function to forward immutable input storage to this output.
    pub(in super::super) fn view_store(&self, a: &Arena, sum: &SafetySummaries, st: &State, sc: &SCtx, dst: ExprId, src: ExprId) -> bool {
        let Expr::AddrOf(base) = a.get_expr(src).0 else { return false };
        let Some(ExprRes::Local(n)) = self.expr_res.get(base) else { return false };
        let Some(v) = sc.lookup(n) else { return false };
        if !self.input_record(sum, st, *base, v) { return false; }
        let Some(root) = self.parameter_root(dst, sc, st) else { return false };
        let Some(f) = sc.auto.caller else { return false };
        let params = &self.fns[f.0 as usize].params;
        if params.len() > 63 { return false; }
        let Some(i) = (0..params.len()).find(|&j| sc.decl_vids.get(&(0, j as u32 + 1)) == Some(&root)) else { return false };
        let Some(&row) = sum.fn_stores_arg[f.0 as usize].get(i + 1) else { return false };
        row != 0 && row & 1 == 0 && params.iter().enumerate().all(|(j, p)| row & (2 << j) == 0 || self.immutable_view(p.1))
    }

    // A record of string descriptors has no inline bytes for a returned str to borrow.
    fn string_fields(&self, sum: &SafetySummaries, ty: TyId) -> Option<usize> {
        if ty == NO_TY { return None; }
        let Ty::Struct(s) = *self.types.get(ty) else { return None };
        let fields = &self.types.structs[s.0 as usize].fields;
        (!sum.has_ar[s.0 as usize] && !fields.is_empty() && fields.iter().all(|f| f.ty == self.types.str_)
            && !sum.is_owning_ty(&self.types, ty)).then_some(fields.len())
    }

    fn clean_record(st: &State, v: VarId, root: VarId) -> bool {
        if !Self::clean_view(st, v) || st.live.contains_key(&v) || st.invalidated.contains_key(&v) { return false; }
        if v == root { return !st.borrows.contains_key(&v); }
        st.borrows.get(&v).is_some_and(|os| os.len() == 1 && os.contains(&root))
    }

    // A returning arm cannot change a surviving sibling. Inside a loop an
    // earlier break or continue could still carry writes out of the arm.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_arm(&mut self, a: &Arena, body: &[StmtId], sum: &SafetySummaries,
                             sc: &mut SCtx, st: &mut State, dest: Dest, fe: &mut u64) -> bool {
        let saved = (!sc.auto.string_records.is_empty() && sc.loops.is_empty()
            && body.last().is_some_and(|&s| matches!(a.get_stmt(s).0, Stmt::Return(_) | Stmt::Fail(_))))
            .then(|| sc.auto.string_records.clone());
        let escaped = self.safety_block(a, body, sum, sc, st, dest, fe);
        if st.diverged && let Some(records) = saved { sc.auto.string_records = records; }
        escaped
    }

    fn returns_strings(&self, sum: &SafetySummaries, fid: FnId, slot: usize) -> bool {
        let i = fid.0 as usize;
        let sig = &self.fns[i];
        if sig.ret == NO_TY || sig.has_trust || sig.has_arena_trust
            || (sig.declared_effects.0 | sig.inferred_effects.0) & Effects::MEM.0 != 0
            || sum.fn_ret_borrows[i] != 1 << slot || sum.fn_ret_arena[i] != 0 || sum.mutates_slot(fid, slot)
            || sum.closes_slot(fid, slot) || sum.arena_mutates_slot(fid, slot) || sum.stores_to_global(fid, slot)
            || sum.fn_backing_mut[i] & (1 << slot) != 0 { return false; }
        let ty = self.types.unwrap_opts(sig.ret);
        ty == self.types.str_ || self.string_fields(sum, ty).is_some()
    }

    fn string_literal(&self, a: &Arena, id: ExprId) -> bool {
        matches!(a.get_expr(id).0, Expr::Str(_)) || matches!(self.expr_res.get(&id), Some(ExprRes::ConstStr(_)))
    }

    // A borrow mask combines alternatives. Require the constructor itself to
    // copy only its input and literals, optionally through one scanner call.
    fn factory_input(&self, a: &Arena, sum: &SafetySummaries, call: ExprId, scan: bool) -> Option<ExprId> {
        let Expr::Call { args, .. } = a.get_expr(call).0 else { return None };
        let [arg] = args.as_slice() else { return None };
        let &ExprRes::Fn(f) = self.expr_res.get(&call)? else { return None };
        let sig = &self.fns[f.0 as usize];
        if sig.recv.is_some() || sig.recv_enum.is_some() || sig.params.len() != 1 || sig.params[0].1 != self.types.str_
            || !self.returns_strings(sum, f, 1) { return None; }
        let formal = |e| matches!(self.expr_res.get(&e), Some(ExprRes::Local(n)) if *n == sig.params[0].0);
        if let Some(ret) = self.getter_result(a, f) {
            let Expr::StructLit { fields, .. } = a.get_expr(ret).0 else { return None };
            let count = self.string_fields(sum, self.types.unwrap_opts(sig.ret))?;
            return (fields.len() == count && fields.iter().all(|v| formal(v.value) || self.string_literal(a, v.value)))
                .then_some(arg.value);
        }
        if !scan { return None; }
        // The scanner must be built from the same input. Intervening scalar
        // bindings such as pos=0 cannot change it or return another value.
        let (fid, _, req, ens, body) = self.fn_bodies.get(f.0 as usize)?;
        if *fid != f || !req.is_empty() || !ens.is_empty() { return None; }
        let (&last, prefix) = body.split_last()?;
        let (Stmt::Expr(ret) | Stmt::Return(Some(ret))) = *a.get_stmt(last).0 else { return None };
        let &ExprRes::MethodCall { recv, func } = self.expr_res.get(&ret)? else { return None };
        let Expr::Call { args, .. } = a.get_expr(ret).0 else { return None };
        if !self.returns_strings(sum, func, 0) || args.iter().any(|v| may_exit(a, v.value)) { return None; }
        let (&first, rest) = prefix.split_first()?;
        let init = self.local_init(a, first, recv)?;
        if !formal(self.factory_input(a, sum, init, false)?) { return None; }
        for &s in rest {
            let value = match *a.get_stmt(s).0 {
                Stmt::DeclVar { value: Some(v), .. } => v,
                Stmt::Assign { target, op: AssignOp::Set, value } if self.is_local_expr(target) => value,
                _ => return None,
            };
            if !self.number(value) || may_exit(a, value) { return None; }
        }
        Some(arg.value)
    }

    pub(in super::super) fn string_record_init(&self, a: &Arena, sum: &SafetySummaries, sc: &SCtx, st: &State, id: ExprId) -> bool {
        if sc.in_trust || sc.fn_has_mem || sc.defer_base != 0 { return false; }
        let Some(count) = self.string_fields(sum, self.expr_ty[id.0 as usize]) else { return false };
        // In "x = factory(s) else return", only the synthetic success arm produces x.
        let id = if let Expr::IfExpr { cond_bind: Some(n), cond, then_body, elifs, else_body } = a.get_expr(id).0
            && n == "$v" && elifs.is_empty() && let [sid] = then_body.as_slice()
            && let Stmt::Expr(value) = *a.get_stmt(*sid).0
            && matches!(self.expr_res.get(&value), Some(ExprRes::Local(name)) if name == n)
            && self.stmts_diverge(a, else_body)
        { *cond } else { id };
        let source = |e: ExprId| self.expr_ty[e.0 as usize] == self.types.str_ &&
            (self.string_literal(a, e)
             || matches!(self.expr_res.get(&e), Some(ExprRes::Local(n))
                 if sc.lookup(n).is_some_and(|v| sc.params.get(&v) == Some(&true) && Self::clean_record(st, v, v))));
        match a.get_expr(id).0 {
            Expr::StructLit { fields, .. } => fields.len() == count && fields.iter().all(|f| source(f.value)),
            Expr::Call { .. } => self.factory_input(a, sum, id, true).is_some_and(source),
            _ => false,
        }
    }

    // An optional scanner result may name one child of the original record.
    // Its ordinary owner edge remains live for mutation and cleanup checks.
    pub(in super::super) fn bind_string_child(&self, sum: &SafetySummaries, sc: &mut SCtx, v: VarId, id: ExprId) {
        if sc.auto.string_records.is_empty() || sc.in_trust || sc.fn_has_mem || sc.defer_base != 0 { return; }
        sc.auto.string_records.remove(&v);
        if let Some(&ExprRes::MethodCall { recv, func }) = self.expr_res.get(&id)
            && let Some(ExprRes::Local(n)) = self.expr_res.get(&recv)
            && let Some(root) = sc.lookup(n) && sc.auto.string_records.get(&root) == Some(&root)
            && self.returns_strings(sum, func, 0)
            && self.types.unwrap_opts(self.fns[func.0 as usize].ret) != self.types.str_
        { sc.auto.string_records.insert(v, root); }
    }

    fn string_input(&self, sum: &SafetySummaries, sc: &mut SCtx, st: &State, recv: ExprId, fid: FnId, v: VarId) -> bool {
        let Some(&root) = sc.auto.string_records.get(&v) else { return false };
        if sc.in_trust || sc.fn_has_mem || sc.defer_base != 0 || !self.is_local_expr(recv)
            || !Self::clean_record(st, v, root)
            || v != root && (sc.auto.string_records.get(&root) != Some(&root) || !Self::clean_record(st, root, root))
            || !self.returns_strings(sum, fid, 0) { return false; }
        sc.auto.proof_uses += 1;
        true
    }

    // A local cursor may pass through one caller-owned slice. Keep its owner edges.
    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn input_view(&self, a: &Arena, sum: &SafetySummaries, sc: &mut SCtx, st: &State, recv: ExprId, fid: FnId, v: VarId) -> bool {
        let i = fid.0 as usize;
        if self.string_input(sum, sc, st, recv, fid, v) { return true; }
        if sum.fn_ret_borrows[i] != 1 || sum.fn_ret_arena[i] != 0 || !self.input_record(sum, st, recv, v)
            || st.borrows.get(&v).is_none_or(|os| os.is_empty()) { return false; }
        let Ty::Struct(sid) = *self.types.get(self.expr_ty[recv.0 as usize]) else { return false };
        let mut view = false;
        for f in &self.types.structs[sid.0 as usize].fields {
            if f.ty == NO_TY { return false; }
            match self.types.get(f.ty) {
                Ty::Bool | Ty::Int { .. } | Ty::Float { .. } => {}
                Ty::Slice { is_const: true, inner } if !view && *inner == self.types.u8_ => view = true,
                _ => return false,
            }
        }
        view && self.byte_return(a, fid)
    }

    // Only a direct receiver field or a field of a local record, never a pointer alias.
    pub(in super::super) fn scalar_write_slot(&self, a: &Arena, id: ExprId) -> Option<usize> {
        if !self.number(id) { return None; }
        if let Some(slot) = self.direct_self_slot(a, id) { return Some(slot); }
        let ExprRes::FieldAccess(_, slot) = *self.expr_res.get(&id)? else { return None };
        let Expr::Field { base, .. } = *a.get_expr(id).0 else { return None };
        (self.is_local_expr(base) && self.is_ty(base, |t| matches!(t, Ty::Struct(_)))).then_some(slot)
    }

    pub(in super::super) fn cursor_write(&self, a: &Arena, id: ExprId, key: u32, sum: &SafetySummaries) -> Option<usize> {
        let field = self.direct_self_slot(a, id);
        if field.is_some() && self.scalar_storage(id) { return field; }
        let call = ExprId(key ^ (1 << 30));
        if call == id { return self.scalar_write_slot(a, id).map(|_| ADVANCE); }
        (self.is_local_expr(id) && self.is_ty(id, |t| matches!(t, Ty::Struct(_)))
            && matches!(self.expr_res.get(&call), Some(ExprRes::MethodCall { recv, func }) if *recv == id && sum.scalar_receiver(*func)))
            .then_some(ADVANCE)
    }

    fn preserves_storage(sum: &SafetySummaries, i: usize) -> bool {
        sum.fn_stores_arg[i].is_empty()
            && sum.fn_closes_arg[i] | sum.fn_stores_global[i] | sum.fn_arena_mut[i] | sum.fn_backing_mut[i] == 0
    }

    pub(in super::super) fn classify_receivers(&self, arena: &Arena, sum: &mut SafetySummaries) {
        for (fid, _, reqs, ens, body) in &self.fn_bodies {
            let i = fid.0 as usize;
            if sum.fn_mutates_param[i] != 1 || body.is_empty() { continue; }
            let f = &self.fns[i];
            let Some(sid) = f.recv else { continue };
            if !reqs.is_empty() || !ens.is_empty() || f.declared_effects.0 & Effects::MEM.0 != 0 { continue; }
            if f.has_trust || f.has_arena_trust || !Self::preserves_storage(sum, i) { continue; }
            // A scalar in a raw descriptor can be part of its storage metadata.
            if self.types.structs[sid.0 as usize].fields.iter().any(|v| v.ty == NO_TY || matches!(self.types.get(v.ty), Ty::Error | Ty::Ptr { .. })) { continue; }
            if self.scalar_block(arena, sum, body) { sum.receiver_write[i] = ReceiverWrite::Scalar; }
        }
    }

    fn scalar_target(&self, a: &Arena, sum: &SafetySummaries, id: ExprId) -> bool {
        if !self.is_ty(id, |t| !matches!(t, Ty::Error)) || sum.is_owning_expr(&self.types, &self.expr_ty, id) { return false; }
        if matches!(self.expr_res.get(&id), Some(ExprRes::Local(n)) if n != "self") { return true; }
        self.number(id) && self.direct_self_slot(a, id).is_some()
    }

    // Calls need a separate proof. Check bounds and every decoder argument.
    fn scalar_read(&self, a: &Arena, sum: &SafetySummaries, mut id: ExprId) -> bool {
        if !self.is_ty(id, |t| !matches!(t, Ty::Error)) || sum.is_owning_expr(&self.types, &self.expr_ty, id) { return false; }
        if let Expr::Try(call) = *a.get_expr(id).0 { id = call; }
        if let Expr::Cast { inner, .. } = *a.get_expr(id).0 {
            if self.number(id) && self.number(inner) { return self.scalar_read(a, sum, inner); }
            if self.expr_ty[id.0 as usize] == self.types.str_ { id = inner; }
        }
        let Some(id) = Self::cursor_base(a, id) else { return false };
        let Expr::Call { args, .. } = a.get_expr(id).0 else { return !may_exit(a, id) };
        use RuntimeFn as R;
        if let Some(ExprRes::Builtin(Builtin::Rt(R::Crc32U8 | R::Crc32U32 | R::Crc32U64 | R::Popcnt
            | R::Clz | R::Ctz | R::Bswap32 | R::Bswap64 | R::Umulh))) = self.expr_res.get(&id) {
            return args.iter().all(|x| self.scalar_read(a, sum, x.value));
        }
        if let Some(&ExprRes::Fn(func)) = self.expr_res.get(&id) {
            let f = &self.fns[func.0 as usize];
            if f.params.len() != args.len() || f.has_trust || f.has_arena_trust
                || f.declared_effects.0 | f.inferred_effects.0 != 0 { return false; }
            if f.recv.is_some() {
                // A direct take(n)? can feed a scalar decoder without mutating the input.
                return sum.fn_mutates_param[func.0 as usize] == 1 && self.byte_return(a, func)
                    && args.iter().all(|x| !may_exit(a, x.value));
            }
            return f.recv_enum.is_none() && sum.fn_mutates_param[func.0 as usize] == 0
                && self.number(id) && f.params.iter().all(|&(_, ty, _)| ty != NO_TY && match *self.types.get(ty) {
                    Ty::Int { .. } | Ty::Float { .. } | Ty::Bool | Ty::Str => true,
                    Ty::Slice { is_const: true, inner } => inner == self.types.u8_,
                    _ => false,
                }) && args.iter().all(|x| self.scalar_read(a, sum, x.value));
        }
        self.storage_view(a, sum, id).is_some()
    }

    // A direct standard view has exactly one origin and leaves its owner intact.
    pub(in super::super) fn storage_view(&self, a: &Arena, sum: &SafetySummaries, id: ExprId) -> Option<ExprId> {
        let Expr::Call { args, .. } = a.get_expr(id).0 else { return None };
        let &ExprRes::MethodCall { recv, func } = self.expr_res.get(&id)? else { return None };
        let i = func.0 as usize;
        let f = &self.fns[i];
        (args.is_empty() && f.params.is_empty() && matches!(f.name.as_str(), "as_str" | "as_slice")
            && self.scalar_storage(recv) && self.types.structs[f.recv?.0 as usize].module == f.module
            && f.declared_effects.0 | f.inferred_effects.0 == 0 && !may_exit(a, recv)
            && sum.fn_ret_borrows[i] == 1 && sum.fn_ret_arena[i] == 0
            && !sum.mutates_slot(func, 0) && Self::preserves_storage(sum, i)).then_some(recv)
    }

    fn scalar_block(&self, a: &Arena, sum: &SafetySummaries, body: &[StmtId]) -> bool {
        let read = |e| self.scalar_read(a, sum, e);
        let block = |b: &[StmtId]| self.scalar_block(a, sum, b);
        body.iter().all(|&s| match a.get_stmt(s).0 {
            Stmt::Assign { target, value, .. } => self.scalar_target(a, sum, *target) && read(*value),
            Stmt::IncDec { target, .. } => self.scalar_target(a, sum, *target),
            Stmt::Expr(e) | Stmt::Return(Some(e)) | Stmt::DeclVar { value: Some(e), .. } => read(*e),
            Stmt::Guard { cond, action } => read(*cond) && !matches!(action, GuardAction::Return(Some(e)) if !read(*e)),
            Stmt::If { cond_bind: None, cond, then_body, elifs, else_body } => read(*cond) && block(then_body)
                && elifs.iter().all(|(n, c, b)| n.is_none() && read(*c) && block(b)) && block(else_body),
            Stmt::While { bind: None, cond, invs, body } => invs.is_empty() && read(*cond) && block(body),
            Stmt::ForRange { start, end, filter, invs, body, .. } =>
                invs.is_empty() && read(*start) && read(*end) && filter.is_none_or(read) && block(body),
            Stmt::Return(None) | Stmt::Break | Stmt::Continue | Stmt::Fail(_) => true,
            _ => false,
        })
    }
}
