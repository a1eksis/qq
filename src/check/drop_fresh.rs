//! Prove that a temporary owns fresh inline or allocated storage.
use super::{collect::Checker, fx::NO_TY, safety_sum::SafetySummaries, *};

impl Checker<'_> {
    pub(super) fn independent_scalar(&self, ty: TyId) -> bool {
        ty != NO_TY && matches!(self.types.get(self.types.unwrap_opts(ty)), Ty::Bool | Ty::Int { .. } | Ty::Float { .. })
    }

    // A numeric record may itself own a handle. Only copy independent values.
    pub(super) fn copy_record(&self, sum: &SafetySummaries, id: ExprId) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        ty != NO_TY && self.flat_fields(self.types.unwrap_opts(ty), false, false).is_some()
            && !sum.is_move_ty(&self.types, ty) && !sum.is_owning_ty(&self.types, ty)
    }

    // An identity cast does not detach a method receiver from its owner.
    pub(super) fn receiver_root(&mut self, arena: &Arena, sum: &SafetySummaries, func: FnId, mut recv: ExprId) -> Option<ExprId> {
        if sum.is_owning_expr(&self.types, &self.expr_ty, recv) { return Some(recv); }
        while let Expr::Cast { inner, .. } = *arena.get_expr(recv).0
            && self.expr_ty[recv.0 as usize] == self.expr_ty[inner.0 as usize] { recv = inner; }
        if !matches!(self.expr_res.get(&recv), Some(ExprRes::FieldAccess(..))) || !self.copy_record(sum, recv) { return None; }
        let root = self.field_root(arena, recv);
        if !sum.is_owning_expr(&self.types, &self.expr_ty, root) { return None; }
        self.drops.implicit.field_uses.insert(recv, super::implicit::FieldUse::Receiver);
        (!sum.mutates_receiver(func)).then_some(root)
    }

    // A public standard builder returns its buffer by value, even across branches.
    fn buf_result(&self, fid: FnId, sid: StructId, receiver: Option<StructId>) -> bool {
        let f = &self.fns[fid.0 as usize];
        f.recv == receiver && f.recv_enum.is_none() && !f.is_private && self.modules[f.module].is_std
            && self.is_str_buf(sid) && f.params.iter().all(|&(_, t, _)| t == self.types.str_ || self.independent_scalar(t))
    }

    // A numeric handle can still own storage. Only accept a read-only formatter
    // on a copyable numeric record in its defining standard module.
    pub(super) fn fresh_buf_method(&self, sum: &SafetySummaries, id: ExprId) -> bool {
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

    // The caller takes the binding's cleanup along with the value. Only
    // direct returns can transfer the sole owning field of a parameter.
    fn returns_owner(&self, arena: &Arena, f: FnId, id: ExprId, sum: &SafetySummaries) -> bool {
        if !sum.is_owning_expr(&self.types, &self.expr_ty, id) { return false; }
        let source = self.return_field_base(arena, id, sum).unwrap_or(id);
        let Some(ExprRes::Local(n)) = self.expr_res.get(&source) else { return false };
        self.fns[f.0 as usize].params.iter().any(|(p, t, _)| p == n && *t == self.expr_ty[source.0 as usize])
    }

    // Building an aggregate consumes its owning locals. A pointer load
    // can copy a handle even when the borrow summary is empty.
    fn fresh_constructor(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, depth: u8) -> bool {
        if depth >= 8 { return false; }
        let mut value = self.expr_ty[id.0 as usize];
        if self.is_local_expr(id) && sum.is_owning_expr(&self.types, &self.expr_ty, id) { return true; }
        while value != NO_TY && let Ty::Array { inner, .. } = *self.types.get(value) { value = inner; }
        match arena.get_expr(id).0 {
            Expr::ArrayLit(items) => self.is_ty(id, |t| matches!(t, Ty::Array { .. }))
                && items.iter().all(|&v| self.fresh_constructor(arena, v, sum, depth + 1)),
            Expr::StructLit { fields, .. } => fields.iter().all(|f| self.fresh_constructor(arena, f.value, sum, depth + 1)),
            Expr::Call { .. } => self.free_call(id).is_some_and(|f| {
                (value != NO_TY && self.is_owned_closure(value))
                    || Self::simple_call(arena, id) && (self.independent_scalar(value) || self.copy_record(sum, id)
                        || self.scalar_storage(id) && self.fresh_storage(arena, f)
                        || self.getter_result(arena, f).is_some_and(|v| self.returns_owner(arena, f, v, sum)
                            || (sum.is_owning_ty(&self.types, value) && self.fresh_constructor(arena, v, sum, depth + 1))))
            }),
            Expr::None => true,
            Expr::Str(_) => self.expr_ty[id.0 as usize] == self.types.str_,
            Expr::FStr(parts) => !parts.iter().any(|p| matches!(p, FPart::Expr(e, _) if super::fstr::may_exit(arena, *e))),
            _ => (self.independent_scalar(value) || self.copy_record(sum, id)) && !super::fstr::may_exit(arena, id),
        }
    }

    // An implicit receiver also resolves as ExprRes::Fn.
    pub(super) fn free_call(&self, id: ExprId) -> Option<FnId> {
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

    // A safe owning-value producer with no trust/mem/state/extern and no aliasing inputs
    // whose same-type callees resolve to fresh constructors returns a fresh owner.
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

    // A scalar read through (value as ?T)? borrows the original T.
    // Check freshness there, keeping cleanup on the successful unwrap.
    pub(super) fn lifted_source(&self, arena: &Arena, mut base: ExprId) -> ExprId {
        let value = self.expr_ty[base.0 as usize];
        let mut id = base;
        loop {
            id = match *arena.get_expr(id).0 {
                Expr::Try(inner) => inner,
                Expr::Cast { inner, .. } if self.expr_ty[id.0 as usize] == self.expr_ty[inner.0 as usize] => inner,
                Expr::Cast { inner, .. } if self.expr_ty[inner.0 as usize] == value
                    && self.is_ty(id, |t| matches!(t, Ty::Opt(v) if *v == value)) => { base = inner; inner }
                _ => return base,
            };
        }
    }

    pub(super) fn fresh_base(&self, arena: &Arena, id: ExprId, storage: bool, sum: &SafetySummaries) -> bool {
        self.fresh_result(arena, id, storage, false, sum)
    }

    fn fresh_tail(&self, arena: &Arena, body: &[StmtId], storage: bool,
                  length: bool, sum: &SafetySummaries) -> bool {
        let Some((&last, prefix)) = body.split_last() else { return false };
        if self.stmts_diverge(arena, prefix) { return true; }
        match arena.get_stmt(last).0 {
            Stmt::Expr(id) | Stmt::Return(Some(id)) => self.fresh_result(arena, *id, storage, length, sum),
            Stmt::Return(None) | Stmt::Fail(_) | Stmt::Break | Stmt::Continue => true,
            Stmt::If { then_body, elifs, else_body, .. } => {
                self.fresh_tail(arena, then_body, storage, length, sum)
                    && elifs.iter().all(|(_, _, body)| self.fresh_tail(arena, body, storage, length, sum))
                    && self.fresh_tail(arena, else_body, storage, length, sum)
            }
            Stmt::Match { arms, .. } => arms.iter().all(|arm| self.fresh_tail(arena, &arm.body, storage, length, sum)),
            Stmt::Trust { body, .. } => self.fresh_tail(arena, body, storage, length, sum),
            _ => false,
        }
    }

    fn fresh_branches<'a>(&self, arena: &Arena, branches: impl IntoIterator<Item = &'a [StmtId]>,
                      storage: bool, length: bool, sum: &SafetySummaries) -> bool {
        branches.into_iter().all(|body| self.fresh_tail(arena, body, storage, length, sum))
    }

    // Standard ownership-transferring calls return a fresh owned value.
    fn fresh_std_owner(&self, id: ExprId) -> bool {
        let fid = match self.expr_res.get(&id) {
            Some(&ExprRes::MethodCall { func, .. }) => func,
            _ => match self.free_call(id) { Some(f) => f, None => return false },
        };
        self.std_owned_transfer(&self.fns[fid.0 as usize], false)
    }

    pub(super) fn fresh_result(&self, arena: &Arena, mut id: ExprId, storage: bool, length: bool, sum: &SafetySummaries) -> bool {
        let value = self.expr_ty[id.0 as usize];
        loop {
            match arena.get_expr(id).0 {
                Expr::Try(inner) => id = *inner,
                Expr::Cast { inner, .. } if self.expr_ty[id.0 as usize] == self.expr_ty[inner.0 as usize] => id = *inner,
                Expr::FStr(_) => return true,
                // A move literal takes its captures. Returning a callback by
                // value transfers that ownership even across factory branches.
                Expr::StructLit { .. } | Expr::Call { .. } | Expr::IfExpr { .. } | Expr::MatchExpr { .. }
                | Expr::Catch { .. } | Expr::Trust { .. } | Expr::Coalesce { .. }
                    if value != NO_TY && self.is_owned_closure(value) => return true,
                Expr::IfExpr { then_body, elifs, else_body, .. }
                    if value != NO_TY && sum.is_owning_ty(&self.types, value) => {
                    let branches = std::iter::once(then_body.as_slice())
                        .chain(elifs.iter().map(|(_, _, body)| body.as_slice()))
                        .chain(std::iter::once(else_body.as_slice()));
                    return self.fresh_branches(arena, branches, storage, length, sum);
                }
                Expr::MatchExpr { arms, .. }
                    if value != NO_TY && sum.is_owning_ty(&self.types, value) => {
                    return self.fresh_branches(arena, arms.iter().map(|arm| arm.body.as_slice()), storage, length, sum);
                }
                Expr::StructLit { .. } | Expr::ArrayLit(_) => return length || self.fresh_constructor(arena, id, sum, 0),
                Expr::Call { .. } => break,
                _ => return false,
            }
        }
        if self.fresh_std_owner(id) { return true; }
        if storage {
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
            let cond = match arena.get_stmt(*guard).0 {
                Stmt::Guard { cond, action: GuardAction::Fail(_) } => *cond,
                Stmt::If { cond_bind: None, cond, then_body, elifs, else_body }
                    if elifs.is_empty() && else_body.is_empty() && then_body.len() == 1
                        && matches!(arena.get_stmt(then_body[0]).0, Stmt::Fail(_)) => *cond,
                _ => return None,
            };
            let (Stmt::Expr(v) | Stmt::Return(Some(v))) = *arena.get_stmt(*tail).0 else { return None };
            (!super::fstr::may_exit(arena, cond)).then_some(v)
        });
        result.is_some_and(|v| self.fresh_constructor(arena, v, sum, 0) || self.returns_owner(arena, f, v, sum))
    }
}
