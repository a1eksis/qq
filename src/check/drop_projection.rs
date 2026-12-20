//! Cleanup after reading or borrowing a freshly constructed owner.
use super::{collect::Checker, fx::NO_TY, implicit::Temp, safety_state::{Dest, SCtx}, safety_sum::SafetySummaries, *};

impl Checker<'_> {
    fn independent_scalar(&self, id: ExprId) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        ty != NO_TY && matches!(self.types.get(self.types.unwrap_opts(ty)), Ty::Bool | Ty::Int { .. } | Ty::Float { .. })
    }

    // A copied handle can contain no references at all, so an empty borrow
    // summary is not proof of ownership. Require an actual constructor.
    fn fresh_constructor(&self, arena: &Arena, id: ExprId) -> bool {
        match arena.get_expr(id).0 {
            Expr::StructLit { fields, .. } => fields.iter().all(|f| self.fresh_constructor(arena, f.value)),
            Expr::Call { .. } => self.free_call(id).is_some_and(|f| {
                Self::simple_call(arena, id) && (self.independent_scalar(id)
                    || self.scalar_storage(id) && self.fresh_storage(arena, f))
            }),
            Expr::Str(_) => self.expr_ty[id.0 as usize] == self.types.str_,
            Expr::FStr(parts) => !parts.iter().any(|p| matches!(p, FPart::Expr(e, _) if super::fstr::may_exit(arena, *e))),
            _ => self.independent_scalar(id) && !super::fstr::may_exit(arena, id),
        }
    }

    // An implicit receiver also resolves as ExprRes::Fn.
    fn free_call(&self, id: ExprId) -> Option<FnId> {
        let &ExprRes::Fn(f) = self.expr_res.get(&id)? else { return None };
        let sig = &self.fns[f.0 as usize];
        (sig.recv.is_none() && sig.recv_enum.is_none()).then_some(f)
    }

    fn simple_call(arena: &Arena, id: ExprId) -> bool {
        matches!(arena.get_expr(id).0, Expr::Call { callee, args, .. }
            if !super::fstr::may_exit(arena, *callee) && !args.iter().any(|a| super::fstr::may_exit(arena, a.value)))
    }

    // Require a standard constructor, returned directly or via a local with
    // only standard pushes. An early return in an argument can bypass it.
    fn fresh_storage(&self, arena: &Arena, f: FnId) -> bool {
        let fi = f.0 as usize;
        let Some((sid, false, _)) = self.vec_buf_elem(self.fns[fi].ret) else { return false };
        if self.storage_constructor(sid, f) { return true; }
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
            if !self.independent_scalar(target)
                || !matches!(self.expr_res.get(&base), Some(ExprRes::Local(n)) if n == name) { return None; }
        }
        Some(init)
    }

    pub(super) fn fresh_base(&self, arena: &Arena, mut id: ExprId, storage: bool) -> bool {
        loop {
            match arena.get_expr(id).0 {
                Expr::Try(inner) => id = *inner,
                Expr::Cast { inner, .. } if self.expr_ty[id.0 as usize] == self.expr_ty[inner.0 as usize] => id = *inner,
                Expr::FStr(_) => return true,
                Expr::StructLit { .. } => return self.fresh_constructor(arena, id),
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
        result.is_some_and(|v| self.fresh_constructor(arena, v))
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

    pub(super) fn plan_projection(&mut self, arena: &Arena, sc: &mut SCtx, sum: &SafetySummaries, read: ExprId, base: ExprId, dest: Dest) {
        let index = matches!(arena.get_expr(read).0, Expr::Index { .. });
        let independent = || if index { self.scalar_storage(base) } else {
            self.independent_scalar(read)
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
