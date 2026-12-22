//! Cleanup after reading or borrowing a freshly constructed owner.
mod forward;

use super::{collect::Checker, fx::NO_TY, implicit::Temp, safety_state::{Dest, SCtx, State}, safety_sum::SafetySummaries, *};

fn projection_source(arena: &Arena, mut id: ExprId) -> ExprId {
    while let Expr::Try(inner) | Expr::Cast { inner, .. } = arena.get_expr(id).0 {
        id = *inner;
    }
    id
}

impl Checker<'_> {
    pub(super) fn temporary_owner(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries) -> Option<ExprId> {
        let owner = projection_source(arena, id);
        (sum.is_owning_expr(&self.types, &self.expr_ty, owner) && self.produces_owner(arena, owner)).then_some(owner)
    }

    pub(super) fn check_temp_cleanup(&mut self, arena: &Arena, sc: &mut SCtx, st: &State, sum: &SafetySummaries, id: ExprId) {
        if self.closes_borrow(sum, self.expr_ty[id.0 as usize]) {
            let owners = self.expr_owners(arena, id, sum, sc, st).0;
            self.check_live_borrow(sc, st, id, arena.get_expr(id).1, owners.into_iter());
        }
    }

    // Only stored views outlive the expression. Synchronous calls may borrow a pending owner.
    pub(super) fn check_temporary_view(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx) {
        let ty = self.expr_ty[id.0 as usize];
        if sc.in_trust || sc.fn_has_mem || ty == NO_TY
            || !matches!(self.types.get(self.types.unwrap_opts(ty)), Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Str | Ty::Bytes)
        {
            return;
        }
        let mut view = projection_source(arena, id);
        while let Expr::Slice { base, .. } = arena.get_expr(view).0 {
            view = projection_source(arena, *base);
        }
        let base = match arena.get_expr(view).0 {
            Expr::IfExpr { .. } | Expr::MatchExpr { .. } => {
                self.projection_values(arena, &Stmt::Expr(view), &mut |this, tail| {
                    this.check_temporary_view(arena, tail, sum, sc);
                });
                return;
            }
            Expr::Coalesce { lhs, rhs } => {
                self.check_temporary_view(arena, *lhs, sum, sc);
                self.check_temporary_view(arena, *rhs, sum, sc);
                return;
            }
            Expr::Catch { inner, arms, .. } => {
                self.check_temporary_view(arena, *inner, sum, sc);
                for a in arms {
                    if let Some((&last, prefix)) = a.body.split_last() && !self.stmts_diverge(arena, prefix) {
                        self.projection_values(arena, arena.get_stmt(last).0, &mut |this, tail| {
                            this.check_temporary_view(arena, tail, sum, sc);
                        });
                    }
                }
                return;
            }
            Expr::Call { .. } => {
                let Some(&ExprRes::MethodCall { recv, func }) = self.expr_res.get(&view) else { return };
                let fi = func.0 as usize;
                if (sum.fn_ret_borrows[fi] | sum.fn_ret_arena[fi]) & 1 == 0 { return; }
                recv
            }
            Expr::AddrOf(place) => {
                let Expr::Index { base, .. } = *arena.get_expr(*place).0 else { return };
                let ty = self.expr_ty[base.0 as usize];
                if ty == NO_TY || self.vec_buf_elem(ty).is_none() { return; }
                base
            }
            _ => return,
        };
        if self.temporary_owner(arena, base, sum).is_some() {
            self.emit_e122(sc, arena.get_expr(id).1, "cannot keep a view of a temporary owner (bind the owner first)".into());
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
            && (self.local_root_vid(arena, id, sc).is_some() || self.temp_array_root(arena, id))
    }

    // Inline array results live in the caller's frame. Only a view borrows this
    // storage. Arrays carrying references already have their own escape flow.
    pub(super) fn array_call_storage(&self, arena: &Arena, id: ExprId) -> bool {
        self.is_ty(id, |t| matches!(t, Ty::Array { .. })) && !self.is_escape_expr_ty(id) && self.temp_array_root(arena, id)
    }

    fn independent_scalar(&self, ty: TyId) -> bool {
        ty != NO_TY && matches!(self.types.get(self.types.unwrap_opts(ty)), Ty::Bool | Ty::Int { .. } | Ty::Float { .. })
    }

    // A public standard builder returns its buffer by value, even across branches.
    fn buf_result(&self, fid: FnId, sid: StructId, receiver: Option<StructId>) -> bool {
        let f = &self.fns[fid.0 as usize];
        f.recv == receiver && f.recv_enum.is_none() && !f.is_private && self.modules[f.module].is_std
            && self.is_str_buf(sid) && f.params.iter().all(|&(_, t, _)| t == self.types.str_ || self.independent_scalar(t))
    }

    // A numeric handle can still own storage. Only accept a read-only formatter
    // on a copyable numeric record in its defining standard module.
    fn fresh_buf_method(&self, sum: &SafetySummaries, id: ExprId) -> bool {
        let Some(&ExprRes::MethodCall { func, recv }) = self.expr_res.get(&id) else { return false };
        let i = func.0 as usize;
        let f = &self.fns[i];
        let ty = self.expr_ty[recv.0 as usize];
        if ty == NO_TY || f.ret == NO_TY || f.ret != self.expr_ty[id.0 as usize] { return false; }
        let Ty::Struct(sid) = *self.types.get(ty) else { return false };
        let Some((buf, false, _)) = self.vec_buf_elem(f.ret) else { return false };
        let effects = f.declared_effects.0 | f.inferred_effects.0;
        f.params.is_empty() && !f.fallible && !f.has_trust && !f.has_arena_trust
            && effects & Effects::ENFORCED.0 == Effects::ALLOC.0
            && f.module == self.types.structs[sid.0 as usize].module && self.buf_result(func, buf, Some(sid))
            && self.numeric_element(ty, true) && !sum.is_move_ty(&self.types, ty) && !sum.has_ar[sid.0 as usize]
            && Self::slot_readonly(sum, func, 0) && (sum.fn_arena_mut[i] | sum.fn_backing_mut[i]) & 1 == 0
    }

    // A copied handle can contain no references at all, so an empty borrow
    // summary is not proof of ownership. Require an actual constructor.
    fn fresh_constructor(&self, arena: &Arena, id: ExprId, inputs: Option<(FnId, &SafetySummaries)>) -> bool {
        let mut value = self.expr_ty[id.0 as usize];
        if let Some((f, sum)) = inputs {
            // Only direct single-expression factories. No intervening binding can shadow a parameter.
            if let Some(ExprRes::Local(n)) = self.expr_res.get(&id)
                && sum.is_owning_expr(&self.types, &self.expr_ty, id)
                && self.fns[f.0 as usize].params.iter().any(|(p, t, _)| p == n && *t == value) { return true; }
            while value != NO_TY && let Ty::Array { inner, .. } = *self.types.get(value) { value = inner; }
        }
        match arena.get_expr(id).0 {
            Expr::ArrayLit(items) => self.is_ty(id, |t| matches!(t, Ty::Array { .. }))
                && items.iter().all(|&v| self.fresh_constructor(arena, v, inputs)),
            Expr::StructLit { fields, .. } => fields.iter().all(|f| self.fresh_constructor(arena, f.value, inputs)),
            Expr::Call { .. } => self.free_call(id).is_some_and(|f| {
                Self::simple_call(arena, id) && (self.independent_scalar(value)
                    || self.scalar_storage(id) && self.fresh_storage(arena, f))
            }),
            Expr::Str(_) => self.expr_ty[id.0 as usize] == self.types.str_,
            Expr::FStr(parts) => !parts.iter().any(|p| matches!(p, FPart::Expr(e, _) if super::fstr::may_exit(arena, *e))),
            _ => self.independent_scalar(value) && !super::fstr::may_exit(arena, id),
        }
    }

    // An implicit receiver also resolves as ExprRes::Fn.
    fn free_call(&self, id: ExprId) -> Option<FnId> {
        let &ExprRes::Fn(f) = self.expr_res.get(&id)? else { return None };
        let sig = &self.fns[f.0 as usize];
        (sig.recv.is_none() && sig.recv_enum.is_none()).then_some(f)
    }

    pub(super) fn simple_call(arena: &Arena, id: ExprId) -> bool {
        matches!(arena.get_expr(id).0, Expr::Call { callee, args, .. }
            if !super::fstr::may_exit(arena, *callee) && !args.iter().any(|a| super::fstr::may_exit(arena, a.value)))
    }

    // Require a standard constructor, returned directly or via a local with
    // only standard pushes. An early return in an argument can bypass it.
    fn fresh_storage(&self, arena: &Arena, f: FnId) -> bool {
        let fi = f.0 as usize;
        let Some((sid, false, _)) = self.vec_buf_elem(self.fns[fi].ret) else { return false };
        if self.buf_result(f, sid, None) || self.storage_constructor(sid, f) { return true; }
        let [prefix @ .., last] = self.fn_bodies[fi].4.as_slice() else { return false };
        let (Stmt::Expr(ret) | Stmt::Return(Some(ret))) = *arena.get_stmt(*last).0 else { return false };
        let init = match prefix {
            [] => self.getter_result(arena, f),
            [first, ..] => self.local_init(arena, *first, ret),
        };
        let Some(init) = init else { return false };
        let Some(ctor) = self.free_call(init) else { return false };
        if self.fns[ctor.0 as usize].ret != self.fns[fi].ret
            || !self.storage_constructor(sid, ctor) || !Self::simple_call(arena, init) {
            return false;
        }
        let module = self.types.structs[sid.0 as usize].module;
        prefix.iter().skip(1).all(|&stmt| {
            let Stmt::Expr(call) = *arena.get_stmt(stmt).0 else { return false };
            let Some(&ExprRes::MethodCall { func, recv }) = self.expr_res.get(&call) else { return false };
            let method = &self.fns[func.0 as usize];
            method.module == module && method.recv == Some(sid) && method.ret == self.types.void
                && matches!(method.name.split('$').next(), Some("push" | "push_byte" | "push_u64"))
                && matches!((self.expr_res.get(&recv), self.expr_res.get(&ret)),
                    (Some(ExprRes::Local(a)), Some(ExprRes::Local(b))) if a == b) && Self::simple_call(arena, call)
        })
    }

    // A straight-line factory may set scalar fields without replacing the local
    // or handing it to another function. Resolve the returned binding first.
    fn local_constructor(&self, arena: &Arena, f: FnId) -> Option<ExprId> {
        let (fid, _, req, ens, body) = self.fn_bodies.get(f.0 as usize)?;
        if *fid != f || !req.is_empty() || !ens.is_empty() { return None; }
        let [first, updates @ .., tail] = body.as_slice() else { return None };
        let (Stmt::Expr(ret) | Stmt::Return(Some(ret))) = *arena.get_stmt(*tail).0 else { return None };
        let init = self.local_init(arena, *first, ret)?;
        let ExprRes::Local(name) = self.expr_res.get(&ret)? else { return None };
        for &stmt in updates {
            let target = match *arena.get_stmt(stmt).0 {
                Stmt::IncDec { target, .. } => target,
                Stmt::Assign { target, value, .. } if self.scalar_leaf(arena, value, false) => target,
                _ => return None,
            };
            let Expr::Field { base, .. } = *arena.get_expr(target).0 else { return None };
            if !self.independent_scalar(self.expr_ty[target.0 as usize])
                || !matches!(self.expr_res.get(&base), Some(ExprRes::Local(n)) if n == name) { return None; }
        }
        Some(init)
    }

    // A safe Vec/Buf producer with no trust/mem/state/extern and no aliasing inputs
    // whose storage-returning callees all resolve to standard constructors returns a fresh owner.
    fn fresh_storage_fn(&self, f: FnId, sum: &SafetySummaries, seen: &mut Vec<FnId>) -> bool {
        let fi = f.0 as usize;
        let sig = &self.fns[fi];
        let Some((sid, false, _)) = self.vec_buf_elem(sig.ret) else { return false };
        if self.buf_result(f, sid, None) || self.storage_constructor(sid, f) { return true; }
        if seen.len() >= 16 || seen.contains(&f) { return false; }
        let effects = sig.declared_effects.0 | sig.inferred_effects.0;
        if sig.has_trust || sig.has_arena_trust || self.fn_calls_extern.contains(&f)
            || effects & (Effects::MEM.0 | Effects::STATE.0) != 0
        {
            return false;
        }
        let ret_flow = sum.fn_ret_borrows[fi] | sum.fn_ret_arena[fi];
        if (sig.recv.is_some() || sig.recv_enum.is_some()) && ret_flow & 1 != 0 { return false; }
        for (pi, &(_, pt, _)) in sig.params.iter().enumerate() {
            if pt == NO_TY || sum.is_owning_ty(&self.types, pt)
                || matches!(self.types.get(pt), Ty::FnPtr { .. } | Ty::Closure { .. } | Ty::Iface(_))
            {
                return false;
            }
            if super::safety_util::contains_mut_ptr(&self.types, pt, &mut Vec::new())
                && (pi >= 63 || ret_flow & (1u64 << (pi + 1)) != 0)
            {
                return false;
            }
        }
        seen.push(f);
        let mut found = false;
        for &(ci, _, kind) in &self.eff_callees[fi] {
            if matches!(kind, super::effects::EdgeKind::TypeDependent) { continue; }
            if self.fns[ci].ret == sig.ret {
                if !self.fresh_storage_fn(FnId(ci as u32), sum, seen) { seen.pop(); return false; }
                found = true;
            }
        }
        seen.pop();
        found
    }

    pub(super) fn fresh_base(&self, arena: &Arena, id: ExprId, storage: bool) -> bool {
        self.fresh_result(arena, id, storage, None, None)
    }

    pub(super) fn fresh_base_with(&self, arena: &Arena, id: ExprId, storage: bool, sum: &SafetySummaries) -> bool {
        self.fresh_result(arena, id, storage, None, Some(sum))
    }

    fn fresh_result(&self, arena: &Arena, mut id: ExprId, storage: bool, length: Option<&SafetySummaries>, sum: Option<&SafetySummaries>) -> bool {
        loop {
            match arena.get_expr(id).0 {
                Expr::Try(inner) => id = *inner,
                Expr::Cast { inner, .. } if self.expr_ty[id.0 as usize] == self.expr_ty[inner.0 as usize] => id = *inner,
                Expr::FStr(_) => return true,
                Expr::StructLit { .. } | Expr::ArrayLit(_) => return length.is_some() || self.fresh_constructor(arena, id, None),
                Expr::Call { .. } => break,
                _ => return false,
            }
        }
        if storage && let Some(sum) = sum {
            let callee = match self.expr_res.get(&id) {
                Some(&ExprRes::MethodCall { func, .. }) => Some(func),
                _ => self.free_call(id),
            };
            if let Some(f) = callee && self.fresh_storage_fn(f, sum, &mut Vec::new()) { return true; }
        }
        let Some(f) = self.free_call(id) else { return false };
        if storage && self.fresh_storage(arena, f) { return true; }
        let result = self.getter_result(arena, f).or_else(|| self.local_constructor(arena, f)).or_else(|| {
            let [guard, tail] = self.fn_bodies[f.0 as usize].4.as_slice() else { return None };
            let Stmt::Guard { cond, action: GuardAction::Fail(_) } = *arena.get_stmt(*guard).0 else { return None };
            let (Stmt::Expr(v) | Stmt::Return(Some(v))) = *arena.get_stmt(*tail).0 else { return None };
            (!super::fstr::may_exit(arena, cond)).then_some(v)
        });
        let inputs = length.filter(|_| self.fn_bodies[f.0 as usize].4.len() == 1).map(|sum| (f, sum));
        result.is_some_and(|v| self.fresh_constructor(arena, v, inputs))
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
        let Expr::Deref(ptr) = *arena.get_expr(id).0 else { return };
        if sc.auto.caller.is_none() || !self.is_ty(id, |t| matches!(t, Ty::Bool | Ty::Int { .. } | Ty::Float { .. })) { return; }
        let Some(&ExprRes::MethodCall { func, recv }) = self.expr_res.get(&ptr) else { return };
        let fi = func.0 as usize;
        let getter = &self.fns[fi];
        let Some(sid) = getter.recv else { return };
        if getter.fallible || !getter.params.is_empty() || !self.is_ty(recv, |t| matches!(t, Ty::Struct(s) if *s == sid))
            || !sum.is_owning_expr(&self.types, &self.expr_ty, recv)
            || (sum.fn_ret_borrows[fi] | sum.fn_ret_arena[fi]) & 1 == 0
            || sum.closes_slot(func, 0) || sum.stores_to_global(func, 0)
            || !self.receiver_stores_static(arena, sum, func, ptr) { return; }
        match arena.get_expr(recv).0 {
            Expr::StructLit { .. } => {}
            Expr::Call { .. } if self.par_deref_owner(recv, getter, sid) => {
                self.drop_temp(arena, sc, recv, sc.in_trust, Temp::Deref);
                return;
            }
            Expr::Call { .. } if self.free_call(recv).is_some_and(|f| !self.fns[f.0 as usize].fallible) => {}
            _ => return,
        }
        if self.fresh_base(arena, recv, false) { self.drop_temp(arena, sc, recv, sc.in_trust, Temp::Deref); }
    }

    // A const pointer may borrow the fresh record or one scalar field through dispatch.
    pub(super) fn plan_arg_address(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, call: ExprId, pi: usize, place: ExprId) {
        if sc.auto.caller.is_none() { return; }
        let base = match *arena.get_expr(place).0 {
            Expr::Field { base, .. } if matches!(self.expr_res.get(&place), Some(ExprRes::FieldAccess(..)))
                && self.independent_scalar(self.expr_ty[place.0 as usize]) => base,
            Expr::StructLit { .. } | Expr::Call { .. } | Expr::Try(_) if self.is_ty(place, |t| matches!(t, Ty::Struct(_))) => place,
            _ => return,
        };
        if !sum.is_owning_expr(&self.types, &self.expr_ty, base) || !self.fresh_base_with(arena, base, self.scalar_storage(base), sum) { return; }
        let f = match self.expr_res.get(&call) {
            Some(&ExprRes::MethodCall { func, .. }) => func,
            _ => if let Some(f) = self.free_call(call) { f } else { return },
        };
        let sig = &self.fns[f.0 as usize];
        if sig.params.len() >= 64 || self.fn_calls_extern.contains(&f) || !self.independent_result(sig)
            || !sig.params.get(pi).is_some_and(|p| p.1 != NO_TY && matches!(self.types.get(p.1), Ty::Ptr { is_const: true, .. }))
            || sig.params.iter().enumerate().any(|(i, p)| i != pi && !self.independent_scalar(p.1))
            || sum.closes_slot(f, pi + 1) || self.may_keep_view(sum, f, pi + 1) { return; }
        self.drop_temp(arena, sc, base, sc.in_trust, Temp::Pending);
    }

    // A view may borrow a temporary until a synchronous consumer finishes.
    pub(super) fn plan_arg_view(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, call: ExprId, ai: usize, arg: ExprId) {
        if self.expr_ty[arg.0 as usize] != self.types.str_
            || !matches!(arena.get_expr(arg).0, Expr::Call { args, .. } if args.is_empty()) { return; }
        let Some(&ExprRes::MethodCall { func, recv }) = self.expr_res.get(&arg) else { return };
        if sc.auto.caller.is_none() || self.fns[func.0 as usize].fallible
            || !sum.is_owning_expr(&self.types, &self.expr_ty, recv)
            || sum.closes_slot(func, 0) || sum.stores_to_global(func, 0) { return; }
        if !self.fresh_base_with(arena, recv, self.scalar_storage(recv), sum) && !self.fresh_buf_method(sum, recv) { return; }
        match self.expr_res.get(&call) {
            Some(&ExprRes::Fn(f) | &ExprRes::MethodCall { func: f, .. }) => {
                let slot = 1 + self.call_arg_order.get(&call).and_then(|ord| ord.get(ai)).copied().unwrap_or(ai);
                if !self.accepts_format_views(f) || self.may_keep_view(sum, f, slot) { return; }
            }
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::PrintStr | RuntimeFn::EprintStr))) => {}
            None if matches!(arena.get_expr(call).0, Expr::Binary { op: BinOp::Eq | BinOp::Ne, .. }) => {}
            Some(ExprRes::FStr { parts, .. }) => {
                let push = &self.fns[parts[ai].0 as usize];
                if push.name != "push" || !push.recv.is_some_and(|sid| self.is_str_buf(sid)) { return; }
            }
            // try_push_fstr checks the standard Buf and records the formatters on the outer call.
            None if self.expr_ty[call.0 as usize] == self.types.void && matches!(arena.get_expr(call).0, Expr::FStr(_)) => {}
            _ => return,
        }
        self.drop_temp(arena, sc, recv, sc.in_trust, Temp::Pending);
    }

    // Only the receiver may retain anything, and only static string literals
    // may outlive evaluation of their argument at this call.
    pub(super) fn receiver_stores_static(&self, arena: &Arena, sum: &SafetySummaries, f: FnId, call: ExprId) -> bool {
        let rows = &sum.fn_stores_arg[f.0 as usize];
        if rows.is_empty() { return true; }
        let [mut mask] = **rows else { return false };
        let Expr::Call { args, .. } = arena.get_expr(call).0 else { return false };
        let order = self.call_arg_order.get(&call);
        for (i, arg) in args.iter().enumerate() {
            let pi = order.and_then(|o| o.get(i)).copied().unwrap_or(i);
            if pi < 63 && self.expr_ty[arg.value.0 as usize] == self.types.str_
                && matches!(arena.get_expr(arg.value).0, Expr::Str(_)) { mask &= !(1 << (pi + 1)); }
        }
        mask == 0
    }

    fn warn_projection(&mut self, arena: &Arena, sc: &mut SCtx, sum: &SafetySummaries, id: ExprId) {
        if !self.warn_leaks { return; }
        if let Some(id) = self.temporary_owner(arena, id, sum)
            && sc.seen_e131.insert(id) {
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
            if this.fresh_result(arena, id, false, Some(sum), None) {
                this.drop_temp(arena, sc, id, sc.in_trust, Temp::Discard);
            } else {
                this.warn_projection(arena, sc, sum, id);
            }
        });
    }

    pub(super) fn plan_projection(&mut self, arena: &Arena, sc: &mut SCtx, sum: &SafetySummaries, read: ExprId, base: ExprId, dest: Dest) {
        // A fixed length needs no storage after evaluating its by-value receiver.
        if dest != Dest::Place && sc.auto.caller.is_some() && matches!(self.expr_res.get(&read), Some(ExprRes::SliceLen))
            && self.is_ty(base, |t| matches!(t, Ty::Array { .. })) {
            let mut root = base;
            while let Expr::Field { base: parent, .. } = *arena.get_expr(root).0
                && matches!(self.expr_res.get(&root), Some(ExprRes::FieldAccess(..)))
                && self.is_ty(parent, |t| matches!(t, Ty::Struct(_))) {
                root = parent;
            }
            if sum.is_owning_expr(&self.types, &self.expr_ty, root) {
                self.length_source(arena, sc, sum, root);
            }
            return;
        }
        let index = matches!(arena.get_expr(read).0, Expr::Index { .. });
        let independent = || if index { self.scalar_storage(base) } else {
            self.independent_scalar(self.expr_ty[read.0 as usize])
                && matches!(self.expr_res.get(&read), Some(ExprRes::FieldAccess(..)))
        };
        let storage = if index { self.scalar_storage(base) } else {
            let bt = self.expr_ty[base.0 as usize];
            bt != NO_TY && self.vec_buf_elem(bt).is_some()
        };
        if dest != Dest::Place && sc.auto.caller.is_some() && sum.is_owning_expr(&self.types, &self.expr_ty, base)
            && independent() && self.fresh_base_with(arena, base, storage, sum) {
            self.drop_temp(arena, sc, base, sc.in_trust, Temp::Pending);
        } else if self.warn_leaks && !self.drops.implicit.temps.contains_key(&base) {
            self.warn_projection(arena, sc, sum, base);
        }
    }
}
