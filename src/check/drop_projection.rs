//! Cleanup after reading or borrowing a freshly constructed owner.
mod addrof;
mod array;
mod forward;

use super::{collect::Checker, fx::NO_TY, implicit::Temp, safety_state::{Dest, SCtx, State}, safety_sum::SafetySummaries, *};

fn projection_source(arena: &Arena, mut id: ExprId) -> ExprId {
    while let Expr::Try(inner) | Expr::Cast { inner, .. } = arena.get_expr(id).0 {
        id = *inner;
    }
    id
}

impl Checker<'_> {
    // These forms produce a by-value receiver. Taking the result moves
    // selected locals, while ordinary projections keep borrowing named places.
    pub(super) fn computed_owner(&self, arena: &Arena, id: ExprId) -> bool {
        matches!(arena.get_expr(projection_source(arena, id)).0,
            Expr::Call { .. } | Expr::ArrayLit(_) | Expr::StructLit { .. } | Expr::FStr(_)
            | Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Trust { .. }
            | Expr::Catch { .. } | Expr::Coalesce { .. })
    }

    pub(super) fn temporary_owner(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries) -> Option<ExprId> {
        let mut owner = projection_source(arena, id);
        loop {
            if sum.is_owning_expr(&self.types, &self.expr_ty, owner) && self.computed_owner(arena, owner) {
                return Some(owner);
            }
            if !sum.is_owning_expr(&self.types, &self.expr_ty, owner) { return None; }
            owner = match arena.get_expr(owner).0 {
                Expr::Field { base, .. } if self.is_ty(*base, |t| matches!(t, Ty::Struct(_))) => projection_source(arena, *base),
                Expr::Index { base, .. } if self.is_ty(*base, |t| matches!(t, Ty::Array { .. })) => projection_source(arena, *base),
                _ => return None,
            };
        }
    }

    pub(super) fn check_opt_try_place(&mut self, arena: &Arena, mut id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, walk: bool) -> bool {
        loop {
            if let Expr::Try(inner) = *arena.get_expr(id).0 && matches!(self.expr_res.get(&id), Some(ExprRes::OptTry))
                && sum.is_move_expr(&self.types, &self.expr_ty, id) && !self.computed_owner(arena, inner) {
                self.emit_e123(sc, id, arena.get_expr(id).1, "cannot unwrap owning optional place without moving it (bind with 'if x = o' or 'x = o?')".into());
                return true;
            }
            if !walk { return false; }
            id = match *arena.get_expr(id).0 {
                Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::AddrOf(base) | Expr::Deref(base) | Expr::Cast { inner: base, .. } => base,
                _ => return false,
            };
        }
    }

    // Only stored views outlive the expression. Synchronous calls may borrow a pending owner.
    pub(super) fn check_temporary_view(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx) {
        self.check_projection_view(arena, id, sum, sc, super::view_coerce::TEMP_VIEW);
    }

    pub(super) fn check_projection_view(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, msg: &'static str) {
        if sc.in_trust || sc.fn_has_mem || !self.is_escape_expr_ty(id) { return; }
        let start = projection_source(arena, id);
        let mut view = start;
        while let Expr::Slice { base, .. } = arena.get_expr(view).0 {
            view = projection_source(arena, *base);
        }
        if view != start && self.temporary_owner(arena, view, sum).is_some() {
            self.emit_e122(sc, arena.get_expr(id).1, msg.into());
            return;
        }
        if let Some(cond) = self.guarded_input(arena, view) {
            self.check_projection_view(arena, cond, sum, sc, msg);
            return;
        }
        match arena.get_expr(view).0 {
            Expr::IfExpr { .. } | Expr::MatchExpr { .. } => {
                self.projection_values(arena, &Stmt::Expr(view), &mut |this, tail| {
                    this.check_projection_view(arena, tail, sum, sc, msg);
                });
            }
            Expr::Coalesce { lhs, rhs } => {
                self.check_projection_view(arena, *lhs, sum, sc, msg);
                self.check_projection_view(arena, *rhs, sum, sc, msg);
            }
            Expr::Catch { inner, arms, .. } => {
                self.check_projection_view(arena, *inner, sum, sc, msg);
                for a in arms {
                    if let Some((&last, prefix)) = a.body.split_last() && !self.stmts_diverge(arena, prefix) {
                        self.projection_values(arena, arena.get_stmt(last).0, &mut |this, tail| {
                            this.check_projection_view(arena, tail, sum, sc, msg);
                        });
                    }
                }
            }
            _ => if self.has_temp_view(arena, view, sum, sc.auto.cloop > 0, 0) {
                self.emit_e122(sc, arena.get_expr(id).1, msg.into());
            }
        }
    }

    pub(super) fn temp_array_root(&self, arena: &Arena, mut id: ExprId) -> bool {
        loop {
            match arena.get_expr(id).0 {
                Expr::Field { base, .. } if self.is_ty(*base, |t| matches!(t, Ty::Struct(_))) => id = *base,
                Expr::Index { base, .. } if self.is_ty(*base, |t| matches!(t, Ty::Array { .. })) => id = *base,
                Expr::Cast { inner, .. } | Expr::Try(inner) => id = *inner,
                Expr::Call { .. } | Expr::ArrayLit(_) | Expr::StructLit { .. } | Expr::IfExpr { .. }
                | Expr::MatchExpr { .. } | Expr::Coalesce { .. } | Expr::Catch { .. } | Expr::Trust { .. } => return true,
                _ => return false,
            }
        }
    }

    pub(super) fn temp_array_slice(&self, arena: &Arena, id: ExprId, sc: &SCtx) -> bool {
        self.is_ty(id, |t| matches!(t, Ty::Array { .. }))
            && (self.local_root_vid(arena, id, sc).is_some() || self.temp_array_root(arena, id) || self.with_copy_root(arena, id, sc))
    }

    // Inline array results live in the caller's frame. Only a view borrows this
    // storage. Arrays carrying references already have their own escape flow.
    pub(super) fn array_call_storage(&self, arena: &Arena, id: ExprId) -> bool {
        self.is_ty(id, |t| matches!(t, Ty::Array { .. })) && !self.is_escape_expr_ty(id) && self.temp_array_root(arena, id)
    }

    // A temporary lock guard needs a named parent until the guard is released.
    fn par_deref_owner(&self, recv: ExprId, getter: &FnSig, sid: StructId) -> bool {
        let Some((module, name, args)) = &self.types.structs[sid.0 as usize].generic_origin else { return false };
        if args.len() != 1 || *module != getter.module || !super::lambda::is_par_mod(self.mod_meta(), *module) { return false; }
        let ty = self.expr_ty[recv.0 as usize];
        if name == "Shared" && getter.name == "as_ref" {
            let Some(func) = self.free_call(recv) else { return false };
            let f = &self.fns[func.0 as usize];
            return f.module == *module && f.ret == ty && !f.fallible && f.name.split('$').next() == Some("shared");
        }
        let Some(&ExprRes::MethodCall { recv: parent, func }) = self.expr_res.get(&recv) else { return false };
        let f = &self.fns[func.0 as usize];
        let Some(lock) = f.recv else { return false };
        name == "LockGuard" && getter.name == "as_mut" && f.module == *module && f.ret == ty
            && f.name == "lock" && !f.fallible && f.params.is_empty() && self.is_local_expr(parent)
            && matches!(&self.types.structs[lock.0 as usize].generic_origin,
                Some((m, n, _)) if m == module && matches!(n.as_str(), "Locked" | "SharedLock"))
    }

    pub(super) fn plan_deref(&mut self, arena: &Arena, id: ExprId, sc: &SCtx, sum: &SafetySummaries) {
        if sc.auto.caller.is_none() || !self.is_ty(id, |t| matches!(t, Ty::Bool | Ty::Int { .. } | Ty::Float { .. })) { return; }
        // The final scalar load consumes the getter pointer, including an implicit dereference.
        let mut ptr = id;
        while let Expr::Field { base, .. } = *arena.get_expr(ptr).0 && matches!(self.expr_res.get(&ptr), Some(ExprRes::FieldAccess(..))) { ptr = base; }
        if let Expr::Deref(inner) = *arena.get_expr(ptr).0 { ptr = inner; }
        if !self.is_ty(ptr, |t| matches!(t, Ty::Ptr { .. })) { return; }
        let Some(&ExprRes::MethodCall { func, recv }) = self.expr_res.get(&ptr) else { return };
        let fi = func.0 as usize;
        let getter = &self.fns[fi];
        let Some(sid) = getter.recv else { return };
        if getter.fallible || !getter.params.is_empty() || !self.is_ty(recv, |t| matches!(t, Ty::Struct(s) if *s == sid))
            || !sum.is_owning_expr(&self.types, &self.expr_ty, recv)
            || (sum.fn_ret_borrows[fi] | sum.fn_ret_arena[fi]) & 1 == 0
            || sum.closes_slot(func, 0) || sum.stores_to_global(func, 0) || !self.receiver_stores_static(arena, sum, func, ptr) { return; }
        let candidate = match arena.get_expr(recv).0 {
            Expr::StructLit { .. } => true,
            Expr::Call { .. } => self.free_call(recv).is_some_and(|f| !self.fns[f.0 as usize].fallible),
            _ => return,
        };
        if self.par_deref_owner(recv, getter, sid) || candidate && self.fresh_base(arena, recv, false, sum) {
            self.drop_scoped_temp(arena, sc, recv, Temp::Deref, None);
        }
    }

    // A const pointer may borrow the fresh record or one scalar field through dispatch.
    pub(super) fn plan_arg_address(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, call: ExprId, pi: usize, place: ExprId) {
        if sc.auto.caller.is_none() { return; }
        let base = match *arena.get_expr(place).0 {
            Expr::Field { base, .. } if matches!(self.expr_res.get(&place), Some(ExprRes::FieldAccess(..)))
                && self.independent_scalar(self.expr_ty[place.0 as usize]) => base,
            Expr::StructLit { .. } | Expr::Call { .. } | Expr::Try(_) | Expr::FStr(_) if self.is_ty(place, |t| matches!(t, Ty::Struct(_))) => place,
            _ => return,
        };
        if !sum.is_owning_expr(&self.types, &self.expr_ty, base) || !self.fresh_base(arena, base, self.scalar_storage(base), sum) { return; }
        let f = match self.expr_res.get(&call) {
            Some(&ExprRes::MethodCall { func, .. }) => func,
            _ => if let Some(f) = self.free_call(call) { f } else { return },
        };
        let sig = &self.fns[f.0 as usize];
        if sig.params.len() >= 64 || self.fn_calls_extern.contains(&f) || !self.independent_result(sig)
            || !sig.params.get(pi).is_some_and(|p| p.1 != NO_TY && matches!(self.types.get(p.1), Ty::Ptr { is_const: true, .. }))
            || sig.params.iter().enumerate().any(|(i, p)| i != pi && !self.independent_scalar(p.1)
                && !(p.1 != NO_TY && matches!(self.types.get(p.1), Ty::Ptr { is_const: true, .. })))
            || sum.closes_slot(f, pi + 1) || self.may_keep_view(sum, f, pi + 1) { return; }
        self.drop_temp(arena, sc, base, sc.in_trust, Temp::Pending);
    }

    // A view may borrow a temporary until a synchronous consumer finishes.
    pub(super) fn plan_arg_view(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, call: ExprId, ai: usize, arg: ExprId) -> Option<ExprId> {
        if self.expr_ty[arg.0 as usize] != self.types.str_
            || !matches!(arena.get_expr(arg).0, Expr::Call { args, .. } if args.is_empty()) { return None; }
        let &ExprRes::MethodCall { func, recv } = self.expr_res.get(&arg)? else { return None };
        if sc.auto.caller.is_none() || self.fns[func.0 as usize].fallible
            || !sum.is_owning_expr(&self.types, &self.expr_ty, recv)
            || sum.closes_slot(func, 0) || sum.stores_to_global(func, 0) { return None; }
        let fresh = self.fresh_base(arena, recv, self.scalar_storage(recv), sum) || self.fresh_buf_method(sum, recv);
        if !fresh && (matches!(arena.get_expr(call).0, Expr::FStr(_)) || self.indexed_array_root(arena, recv).is_none()) { return None; }
        match self.expr_res.get(&call) {
            Some(&ExprRes::Fn(f) | &ExprRes::MethodCall { func: f, .. }) => {
                let slot = 1 + self.call_arg_order.get(&call).and_then(|ord| ord.get(ai)).copied().unwrap_or(ai);
                if !self.accepts_format_views(f) || self.may_keep_view(sum, f, slot) { return None; }
            }
            Some(ExprRes::Builtin(b)) if Self::is_str_builtin_arg(*b, ai) => {}
            None if matches!(arena.get_expr(call).0, Expr::Binary { op: BinOp::Eq | BinOp::Ne, .. } | Expr::InList { .. }) => {}
            Some(ExprRes::FStr { parts, .. }) => {
                let push = &self.fns[parts[ai].0 as usize];
                if push.name != "push" || !push.recv.is_some_and(|sid| self.is_str_buf(sid)) { return None; }
            }
            // try_push_fstr checks the standard Buf and records the formatters on the outer call.
            None if self.expr_ty[call.0 as usize] == self.types.void && matches!(arena.get_expr(call).0, Expr::FStr(_)) => {}
            _ => return None,
        }
        let cmp_left = match *arena.get_expr(call).0 { Expr::Binary { lhs, .. } => Some(lhs), _ => None };
        let saved_left = cmp_left.filter(|_| ai == 1);
        if !fresh { return self.plan_array_projection(arena, sc, sum, recv, cmp_left.is_some(), saved_left); }
        if cmp_left.is_some() { self.drop_scoped_temp(arena, sc, recv, Temp::Pending, saved_left); }
        else { self.drop_temp(arena, sc, recv, sc.in_trust, Temp::Pending); }
        matches!(self.drops.implicit.temps.get(&recv), Some((_, Temp::Pending))).then_some(recv)
    }

    // Return the live owner. Projected callbacks borrow their entire temporary
    // record or array until dispatch, including returns from later arguments.
    pub(super) fn plan_receiver(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, func: FnId, recv: ExprId, call: ExprId) -> Option<ExprId> {
        sc.auto.caller?;
        let mut owner = self.receiver_root(arena, sum, func, recv)?;
        let f = &self.fns[func.0 as usize];
        if !self.independent_result(f) || sum.closes_slot(func, 0) || sum.stores_to_global(func, 0)
            || !self.receiver_stores_static(arena, sum, func, call) {
            return None;
        }
        if self.is_owned_invoke(func) {
            while let Expr::Field { base, .. } | Expr::Index { base, .. } = *arena.get_expr(owner).0 {
                if !sum.is_owning_expr(&self.types, &self.expr_ty, base) { return None; }
                owner = base;
            }
        } else if let Some(owner) = self.plan_array_receiver(arena, sc, sum, func, recv) {
            return Some(owner);
        }
        let projected = owner != recv && !self.is_owned_invoke(func);
        if (projected || !self.computed_owner(arena, owner))
            && !self.fresh_base(arena, self.lifted_source(arena, owner), self.scalar_storage(owner), sum) { return None; }
        if let Some(ExprRes::FStr { mode, .. }) = self.expr_res.get_mut(&recv) {
            if *mode == FStrMode::ArgGuard { *mode = FStrMode::ViewHeap; return Some(owner); }
            if *mode != FStrMode::Owned { return Some(owner); }
        }
        self.drop_temp(arena, sc, owner, sc.in_trust, Temp::Pending);
        Some(owner)
    }

    // The base has been acquired before an index can return. Only walk its
    // address chain, leaving initializer cleanups at their original boundaries.
    fn pending_projection(&self, arena: &Arena, mut base: ExprId, sum: &SafetySummaries, sc: &mut SCtx) -> Option<(ExprId, usize)> {
        loop {
            if let Some(guard) = self.pending_receiver(sc, base, sum) { return Some(guard); }
            base = match *arena.get_expr(base).0 {
                Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Slice { base, .. } => base,
                Expr::Try(inner) => inner,
                Expr::Call { .. } => self.view_getter(base)?,
                Expr::Cast { inner, .. } if self.expr_ty[base.0 as usize] == self.expr_ty[inner.0 as usize] => inner,
                _ => return None,
            };
        }
    }

    pub(super) fn check_index_arg(&mut self, arena: &Arena, base: ExprId, idx: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) -> bool {
        let mark = sc.index_roots.len();
        if self.needs_index_reservation(arena, idx, sum) { self.reserve_address(arena, base, base, sum, sc, st); }
        let guard = self.pending_projection(arena, base, sum, sc);
        let escapes = self.safety_expr(arena, idx, sum, sc, st, Dest::Read);
        if let Some((_, depth)) = guard { sc.cleanups.last_mut().unwrap().truncate(depth); }
        sc.index_roots.truncate(mark);
        escapes
    }

    fn temp_place_root(&self, arena: &Arena, mut cur: ExprId, sum: &SafetySummaries, follow_vec: bool) -> Option<ExprId> {
        loop {
            // A try or identity cast owns the cleanup of its successful result.
            if self.temporary_owner(arena, cur, sum).is_some() { return Some(cur); }
            cur = projection_source(arena, cur);
            match *arena.get_expr(cur).0 {
                Expr::Field { base, .. } if self.is_ty(base, |t| matches!(t, Ty::Struct(_))) => cur = base,
                Expr::Index { base, .. } if self.is_ty(base, |t| matches!(t, Ty::Array { .. }))
                    || (follow_vec && self.expr_ty[base.0 as usize] != NO_TY && self.vec_buf_elem(self.expr_ty[base.0 as usize]).is_some()) => cur = base,
                _ => return None,
            }
        }
    }

    fn temp_planned(&self, owner: ExprId) -> bool {
        self.drops.implicit.temps.contains_key(&owner)
            || matches!(self.expr_res.get(&owner), Some(ExprRes::FStr { mode, .. }) if *mode != FStrMode::Owned)
    }

    fn fresh_close_value(&self, arena: &Arena, place: ExprId, sum: &SafetySummaries) -> bool {
        sum.is_owning_expr(&self.types, &self.expr_ty, place)
            && !matches!(arena.get_expr(projection_source(arena, place)).0,
                Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Catch { .. } | Expr::Coalesce { .. } | Expr::Trust { .. })
            && self.fresh_base(arena, place, self.scalar_storage(place), sum)
    }

    // Explicit cleanup skips ordinary call argument checking. Acquire a fresh
    // receiver first so its input moves and any early returns are recorded.
    pub(super) fn close_explicit(&mut self, arena: &Arena, cid: ExprId, target: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        let inner = match *arena.get_expr(target).0 { Expr::AddrOf(p) => p, _ => target };
        let span = arena.get_expr(cid).1;
        if self.fresh_close_value(arena, inner, sum) {
            self.safety_expr(arena, inner, sum, sc, st, Dest::Move);
            if !st.diverged { self.check_temp_cleanup(arena, sc, st, sum, inner); }
        } else if !sc.in_trust && self.temp_place_root(arena, inner, sum, true).is_some() {
            self.emit_e123(sc, cid, span, "cannot close a temporary owner (bind it first)".into());
        } else {
            self.close_target(arena, cid, target, span, sum, sc, st, "close");
        }
    }

    pub(super) fn check_receiver_temp(&mut self, arena: &Arena, sc: &mut SCtx, sum: &SafetySummaries, func: FnId, recv: ExprId, call: ExprId) {
        if sc.in_trust { return; }
        if !sum.mutates_receiver(func) && !sum.closes_slot(func, 0) && sum.fn_stores_arg[func.0 as usize].is_empty() { return; }
        if let Some(owner) = self.temp_place_root(arena, recv, sum, true) && !self.temp_planned(owner) {
            self.emit_e123(sc, call, arena.get_expr(call).1, "bind the temporary receiver before calling a mutating method".into());
        }
    }

    pub(super) fn check_with_temp(&mut self, arena: &Arena, target: ExprId, sum: &SafetySummaries, sc: &mut SCtx) {
        if sc.in_trust { return; }
        if self.temp_place_root(arena, target, sum, true).is_some() {
            self.emit_e123(sc, target, arena.get_expr(target).1, "cannot use 'with' on a temporary owner (bind it first)".into());
        } else if !self.is_ty(target, |t| matches!(t, Ty::Ptr { .. })) && sum.is_move_expr(&self.types, &self.expr_ty, target) {
            self.emit_e123(sc, target, arena.get_expr(target).1, "cannot use 'with' on an owning value (use 'with(&...)' to borrow it)".into());
        }
    }

    pub(super) fn allow_close_addr(&self, arena: &Arena, res: Option<&ExprRes>, pi: usize, arg: ExprId, later_exit: bool, sum: &SafetySummaries) -> Option<ExprId> {
        if later_exit { return None; }
        let Expr::AddrOf(place) = *arena.get_expr(arg).0 else { return None };
        let Some(&ExprRes::Fn(f) | &ExprRes::MethodCall { func: f, .. }) = res else { return None };
        (sum.must_close_slot(f, pi + 1) && self.fresh_close_value(arena, place, sum)).then_some(arg)
    }

    pub(super) fn plan_fstr_part(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, x: ExprId) {
        let base = match arena.get_expr(x).0 { Expr::AddrOf(b) => *b, _ => x };
        if sum.is_owning_expr(&self.types, &self.expr_ty, base)
            && !matches!(self.expr_res.get(&base), Some(ExprRes::FStr { mode, .. }) if *mode != FStrMode::Owned)
            && self.fresh_base(arena, base, self.scalar_storage(base), sum) {
            self.drop_temp(arena, sc, base, sc.in_trust, Temp::Pending);
        }
    }

    pub(super) fn check_push_fstr_recv(&mut self, arena: &Arena, sc: &mut SCtx, st: &mut State, sum: &SafetySummaries, (push_fn, r, id): (FnId, ExprId, ExprId)) {
        if self.plan_receiver(arena, sc, sum, push_fn, r, id).is_none() { self.check_receiver_temp(arena, sc, sum, push_fn, r, id); }
        self.safety_expr(arena, r, sum, sc, st, self.receiver_dest(r, sum));
    }

    pub(super) fn plan_receiver_checked(&mut self, arena: &Arena, sc: &mut SCtx, sum: &SafetySummaries, func: FnId, recv: ExprId, call: ExprId) -> Option<ExprId> {
        let p = self.plan_receiver(arena, sc, sum, func, recv, call);
        if p.is_none() { self.check_receiver_temp(arena, sc, sum, func, recv, call); }
        p
    }

    pub(super) fn receiver_dest(&self, base: ExprId, sum: &SafetySummaries) -> Dest {
        if matches!(self.drops.implicit.temps.get(&base), Some((_, Temp::Pending)))
            && sum.is_owning_expr(&self.types, &self.expr_ty, base) { Dest::Move } else { Dest::Read }
    }

    pub(super) fn finish_receiver(&mut self, arena: &Arena, guard: Option<(ExprId, usize)>,
                                  sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if let Some((owner, depth)) = guard {
            sc.cleanups.last_mut().unwrap().truncate(depth);
            self.invalidate_temp(arena, owner, sum, sc, st);
        }
    }

    // Keep a formatted argument alive only for a read-only, non-transferring call.
    pub(super) fn check_receiver_args(&mut self, arena: &Arena, sc: &mut SCtx, sum: &SafetySummaries, id: ExprId, args: &[CallArg]) {
        let Some(&ExprRes::MethodCall { func, .. }) = self.expr_res.get(&id) else { return };
        let mut borrowed = false;
        let mut reject = false;
        for (i, arg) in args.iter().enumerate() {
            if let Some(src) = super::implicit::borrowed_format(arena, arg.value) {
                borrowed = true;
                let slot = 1 + self.call_arg_order.get(&id).and_then(|o| o.get(i)).copied().unwrap_or(i);
                reject |= sum.closes_slot(func, slot) || sum.mutates_slot(func, slot) || sum.stores_to_global(func, slot);
                if let Some(ExprRes::FStr { mode, .. }) = self.expr_res.get_mut(&src) {
                    if *mode == FStrMode::ArgGuard { *mode = FStrMode::ViewHeap; }
                    else if *mode == FStrMode::Owned { self.drop_temp(arena, sc, src, sc.in_trust, Temp::Pending); }
                }
            } else { reject |= sum.is_owning_expr(&self.types, &self.expr_ty, arg.value); }
        }
        if borrowed && reject {
            self.emit_e123(sc, id, arena.get_expr(id).1, "bind the formatted buffer before borrowing it as an argument".into());
        }
    }

    // Only the receiver may retain anything, and only static string literals
    // may outlive evaluation of their argument at this call.
    pub(super) fn receiver_stores_static(&self, arena: &Arena, sum: &SafetySummaries, f: FnId, call: ExprId) -> bool {
        let rows = &sum.fn_stores_arg[f.0 as usize];
        if rows.is_empty() { return true; }
        let [mut mask] = **rows else { return false };
        // Indirect dispatch conservatively stores all inputs in each other.
        // Its environment is the only reference, so a self-store cannot escape.
        if mask == 1 && self.erased.generated.contains(&f) { return true; }
        let Expr::Call { args, .. } = arena.get_expr(call).0 else { return false };
        let order = self.call_arg_order.get(&call);
        for (i, arg) in args.iter().enumerate() {
            let pi = order.and_then(|o| o.get(i)).copied().unwrap_or(i);
            if pi < 63 && self.expr_ty[arg.value.0 as usize] == self.types.str_
                && matches!(arena.get_expr(arg.value).0, Expr::Str(_)) { mask &= !(1 << (pi + 1)); }
        }
        mask == 0
    }

    pub(super) fn warn_projection(&mut self, arena: &Arena, sc: &mut SCtx, sum: &SafetySummaries, id: ExprId) {
        if !self.warn_leaks || self.drops.implicit.temps.contains_key(&id) { return; }
        let source = projection_source(arena, id);
        if matches!(arena.get_expr(source).0, Expr::IfExpr { .. } | Expr::MatchExpr { .. }) {
            self.projection_values(arena, &Stmt::Expr(source), &mut |this, tail| this.warn_projection(arena, sc, sum, tail));
            return;
        }
        if let Some(id) = self.temporary_owner(arena, id, sum)
            && !self.drops.implicit.temps.contains_key(&id) && sc.seen_e131.insert(id) {
            self.diags.warn("E131", arena.get_expr(id).1, "projecting from a temporary owner may leak, bind it for automatic cleanup");
        }
    }

    // Follow only reachable result tails, never the condition or earlier statements.
    fn projection_values(&mut self, arena: &Arena, stmt: &Stmt, visit: &mut impl FnMut(&mut Self, ExprId)) {
        let expr = if let Stmt::Expr(v) = stmt { Some(arena.get_expr(*v).0) } else { None };
        let mut tail = |body: &[StmtId]| {
            if let Some((&last, prefix)) = body.split_last() && !self.stmts_diverge(arena, prefix) {
                self.projection_values(arena, arena.get_stmt(last).0, visit);
            }
        };
        match (stmt, expr) {
            (Stmt::If { then_body, elifs, else_body, .. }, _)
            | (_, Some(Expr::IfExpr { then_body, elifs, else_body, .. })) => {
                tail(then_body);
                for (_, _, b) in elifs { tail(b); }
                tail(else_body);
            }
            (Stmt::Match { arms, .. }, _) | (_, Some(Expr::MatchExpr { arms, .. })) =>
                for a in arms { tail(&a.body); },
            (Stmt::Expr(id), _) => visit(self, *id),
            _ => {}
        }
    }

    // A fixed length observes the selected producer, never taking a named owner.
    // Discarding the join could destroy a borrowed branch.
    fn length_source(&mut self, arena: &Arena, sc: &mut SCtx, sum: &SafetySummaries, root: ExprId) {
        self.projection_values(arena, &Stmt::Expr(root), &mut |this, id| {
            if !sum.is_owning_expr(&this.types, &this.expr_ty, id) { return; }
            if this.fresh_result(arena, id, false, true, sum) {
                this.drop_temp(arena, sc, id, sc.in_trust, Temp::Discard);
            } else {
                this.warn_projection(arena, sc, sum, id);
            }
        });
    }

    pub(super) fn plan_projection(&mut self, arena: &Arena, sc: &mut SCtx, sum: &SafetySummaries, read: ExprId, base: ExprId, dest: Dest) -> Option<ExprId> {
        let root = self.field_root(arena, base);
        if let Some(owner) = self.slice_read_root(arena, root) { return self.plan_slice_read(arena, sc, sum, read, owner, dest); }
        if let Some(owner) = self.plan_array_field(arena, sc, sum, (read, base, root), dest) { return Some(owner); }
        let chained = root != base;
        // A fixed length needs no storage after evaluating its by-value receiver.
        if dest != Dest::Place && sc.auto.caller.is_some() && matches!(self.expr_res.get(&read), Some(ExprRes::SliceLen))
            && self.is_ty(base, |t| matches!(t, Ty::Array { .. })) {
            if sum.is_owning_expr(&self.types, &self.expr_ty, root) { self.length_source(arena, sc, sum, root); }
            return None;
        }
        let index = matches!(arena.get_expr(read).0, Expr::Index { .. });
        if dest != Dest::Place && sc.auto.caller.is_some() && sum.is_owning_expr(&self.types, &self.expr_ty, root) {
            let storage = if index {
                self.scalar_storage(base)
            } else {
                let rt = self.expr_ty[root.0 as usize];
                rt != NO_TY && self.vec_buf_elem(rt).is_some()
            };
            let ty = self.expr_ty[read.0 as usize];
            let field = !index && matches!(self.expr_res.get(&read), Some(ExprRes::FieldAccess(..)));
            let record = field && self.copy_record(sum, read)
                && !matches!(self.drops.implicit.field_uses.get(&read), Some(super::implicit::FieldUse::Receiver));
            let independent = if index { storage } else { field && (record || self.independent_scalar(ty)) };
            if independent && self.fresh_base(arena, if index { root } else { self.lifted_source(arena, root) }, storage, sum) {
                if record { self.drops.implicit.field_uses.insert(read, super::implicit::FieldUse::Copy); }
                self.drop_temp(arena, sc, root, sc.in_trust, Temp::Pending);
                return Some(root);
            }
        }
        let warn_id = if chained && !index { root } else { base };
        if self.warn_leaks && !self.drops.implicit.temps.contains_key(&warn_id) { self.warn_projection(arena, sc, sum, warn_id); }
        None
    }
}
