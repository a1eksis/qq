//! Cleanup after reading or borrowing a freshly constructed owner.
use super::{collect::Checker, fx::NO_TY, implicit::Temp, safety_state::{Dest, SCtx}, safety_sum::SafetySummaries, *};

impl Checker<'_> {
    fn independent_scalar(&self, ty: TyId) -> bool {
        ty != NO_TY && matches!(self.types.get(self.types.unwrap_opts(ty)), Ty::Bool | Ty::Int { .. } | Ty::Float { .. })
    }

    // A public standard builder returns its buffer by value, even across branches.
    fn buf_result(&self, fid: FnId, sid: StructId) -> bool {
        let f = &self.fns[fid.0 as usize];
        f.recv.is_none() && f.recv_enum.is_none() && !f.is_private && self.mod_is_std[f.module]
            && self.is_str_buf(sid) && f.params.iter().all(|&(_, t, _)| t == self.types.str_
                || matches!(self.types.get(self.types.unwrap_opts(t)), Ty::Bool | Ty::Int { .. } | Ty::Float { .. }))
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
        if self.buf_result(f, sid) || self.storage_constructor(sid, f) { return true; }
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
                && matches!(method.name.split('$').next(), Some("push" | "push_byte"))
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

    pub(super) fn fresh_base(&self, arena: &Arena, id: ExprId, storage: bool) -> bool {
        self.fresh_result(arena, id, storage, None)
    }

    fn fresh_result(&self, arena: &Arena, mut id: ExprId, storage: bool, length: Option<&SafetySummaries>) -> bool {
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

    // A const pointer may borrow the fresh record or one scalar field through dispatch.
    pub(super) fn plan_arg_address(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, call: ExprId, pi: usize, place: ExprId) {
        if sc.auto.caller.is_none() { return; }
        let base = match *arena.get_expr(place).0 {
            Expr::Field { base, .. } if matches!(self.expr_res.get(&place), Some(ExprRes::FieldAccess(..)))
                && self.independent_scalar(self.expr_ty[place.0 as usize]) => base,
            Expr::StructLit { .. } | Expr::Call { .. } | Expr::Try(_) if self.is_ty(place, |t| matches!(t, Ty::Struct(_))) => place,
            _ => return,
        };
        if !sum.is_owning_expr(&self.types, &self.expr_ty, base) || !self.fresh_base(arena, base, false) { return; }
        let Some(f) = self.free_call(call) else { return };
        let sig = &self.fns[f.0 as usize];
        if sig.params.len() >= 64 || self.fn_calls_extern.contains(&f) || !self.independent_result(sig)
            || !sig.params.get(pi).is_some_and(|p| p.1 != NO_TY && matches!(self.types.get(p.1), Ty::Ptr { is_const: true, .. }))
            || sig.params.iter().enumerate().any(|(i, p)| i != pi && !self.independent_scalar(p.1))
            || self.may_keep_view(sum, f, pi + 1) { return; }
        self.drop_temp(arena, sc, base, sc.in_trust, Temp::Pending);
    }

    // A view may borrow a temporary until a synchronous outer call finishes.
    pub(super) fn plan_arg_view(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, call: ExprId, ai: usize, arg: ExprId) {
        let Some(&ExprRes::MethodCall { func, recv }) = self.expr_res.get(&arg) else { return };
        if sc.auto.caller.is_none() || self.fns[func.0 as usize].fallible
            || !matches!(arena.get_expr(arg).0, Expr::Call { args, .. } if args.is_empty())
            || !sum.is_owning_expr(&self.types, &self.expr_ty, recv)
            || !self.fresh_base(arena, recv, self.scalar_storage(recv))
            || sum.closes_slot(func, 0) || sum.stores_to_global(func, 0) { return; }
        match self.expr_res.get(&call) {
            Some(&ExprRes::Fn(f) | &ExprRes::MethodCall { func: f, .. }) => {
                let slot = 1 + self.call_arg_order.get(&call).and_then(|ord| ord.get(ai)).copied().unwrap_or(ai);
                if !self.accepts_format_views(f) || self.may_keep_view(sum, f, slot) { return; }
            }
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::PrintStr | RuntimeFn::EprintStr))) => {}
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

    // A fixed length observes the selected producer, never taking a named owner.
    // Discarding the join could destroy a borrowed branch.
    fn length_source(&mut self, arena: &Arena, sc: &mut SCtx, sum: &SafetySummaries, stmt: &Stmt) {
        let expr = if let Stmt::Expr(v) = stmt { Some(arena.get_expr(*v).0) } else { None };
        let mut tail = |body: &[StmtId]| {
            if let Some((&last, prefix)) = body.split_last() && !self.stmts_diverge(arena, prefix) {
                self.length_source(arena, sc, sum, arena.get_stmt(last).0);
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
            (Stmt::Expr(id), _) if sum.is_owning_expr(&self.types, &self.expr_ty, *id) => {
                if self.fresh_result(arena, *id, false, Some(sum)) {
                    self.drop_temp(arena, sc, *id, sc.in_trust, Temp::Discard);
                } else {
                    self.warn_projection(arena, sc, sum, *id);
                }
            }
            _ => {}
        }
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
                self.length_source(arena, sc, sum, &Stmt::Expr(root));
            }
            return;
        }
        let index = matches!(arena.get_expr(read).0, Expr::Index { .. });
        let independent = || if index { self.scalar_storage(base) } else {
            self.independent_scalar(self.expr_ty[read.0 as usize])
                && matches!(self.expr_res.get(&read), Some(ExprRes::FieldAccess(..)))
        };
        if dest != Dest::Place && sc.auto.caller.is_some() && sum.is_owning_expr(&self.types, &self.expr_ty, base)
            && independent() && self.fresh_base(arena, base, index || self.scalar_storage(base)) {
            self.drop_temp(arena, sc, base, sc.in_trust, Temp::Pending);
        } else if self.warn_leaks && !self.drops.implicit.temps.contains_key(&base) {
            self.warn_projection(arena, sc, sum, base);
        }
    }
}
