use super::*;

impl Checker<'_> {
    // A scanner can return a borrowed row and the next position together.
    fn scanner_result(&self, sum: &SafetySummaries, i: usize) -> bool {
        let f = &self.fns[i];
        if f.ret == NO_TY || f.params.len() >= 64 || !sum.fn_ret_borrows[i].is_power_of_two()
            || sum.fn_ret_arena[i] != 0 || !Self::preserves_storage(sum, i) { return false; }
        if !f.params.iter().enumerate().any(|(p, param)|
            sum.fn_ret_borrows[i] == 2u64 << p && self.immutable_view(param.1)) { return false; }
        let ty = self.types.unwrap_opt(f.ret).unwrap_or(f.ret);
        matches!(self.types.get(ty), Ty::Struct(s) if !sum.has_ar[s.0 as usize]) && self.shared_views(sum, ty)
    }

    // A validator or an advancing helper must have a checked body. A standard
    // library exception for an audited scalar reader does not cover a write.
    fn checked_scanner(&self, sum: &SafetySummaries, func: FnId) -> bool {
        let i = func.0 as usize;
        let f = &self.fns[i];
        let Some((fid, _, req, ens, body)) = self.fn_bodies.get(i) else { return false };
        *fid == func && !body.is_empty() && req.is_empty() && ens.is_empty()
            && !f.has_trust && !f.has_arena_trust && f.declared_effects.0 | f.inferred_effects.0 == 0
            && sum.fn_closes_ptr[i] == 0 && Self::preserves_storage(sum, i)
    }

    fn scanner_call(&self, a: &Arena, sum: &SafetySummaries, id: ExprId, func: FnId, args: &[CallArg]) -> bool {
        let i = func.0 as usize;
        let f = &self.fns[i];
        let writes = sum.fn_mutates_param[i];
        if f.ret == self.types.void {
            if writes != 0 || !self.checked_scanner(sum, func) { return false; }
        } else if writes != 0 {
            if !writes.is_power_of_two() || !self.scanner_result(sum, i)
                || !self.checked_scanner(sum, func) { return false; }
        } else if !self.scalar_val(id) && !self.scanner_result(sum, i) { return false; }

        // Summary bits refer to formals, even for reordered named arguments.
        // The only permitted pointer must be the one written counter.
        let order = self.call_arg_order.get(&id);
        let mut counter = 0;
        for (pi, &(_, ty, _)) in f.params.iter().enumerate() {
            let ai = match order {
                Some(slots) => slots.iter().position(|&slot| slot == pi),
                None => Some(pi),
            };
            let Some(value) = ai.and_then(|j| args.get(j)).map(|a| a.value).or_else(|| f.default_of(pi))
                else { return false };
            if ty == NO_TY { return false; }
            match *self.types.get(ty) {
                Ty::Ptr { is_const: false, inner } if writes != 0 => {
                    let Expr::AddrOf(place) = *a.get_expr(value).0 else { return false };
                    if inner != self.expr_ty[place.0 as usize] || !self.counter(a, place) { return false; }
                    counter |= 2u64 << pi;
                    continue;
                }
                Ty::Int { .. } | Ty::Float { .. } | Ty::Bool | Ty::Str => {}
                Ty::Slice { is_const: true, inner } if inner == self.types.u8_ => {}
                _ => return false,
            }
            if !self.scalar_read(a, sum, value) { return false; }
        }
        counter == writes
    }

    // Calls need a separate proof. Check bounds and every decoder argument.
    pub(super) fn scalar_read(&self, a: &Arena, sum: &SafetySummaries, mut id: ExprId) -> bool {
        if !self.is_ty(id, |t| !matches!(t, Ty::Error)) || sum.is_owning_expr(&self.types, &self.expr_ty, id) { return false; }
        if let Expr::Try(call) = *a.get_expr(id).0 { id = call; }
        if let Expr::Cast { inner, .. } = *a.get_expr(id).0 {
            if self.number(id) && self.number(inner) { return self.scalar_read(a, sum, inner); }
            if self.expr_ty[id.0 as usize] == self.types.str_ { id = inner; }
        }
        let Some(id) = Self::cursor_base(a, id) else { return false };
        match a.get_expr(id).0 {
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } | Expr::Index { base: lhs, idx: rhs, .. } =>
                return self.scalar_read(a, sum, *lhs) && self.scalar_read(a, sum, *rhs),
            Expr::Unary { inner, .. } => return self.scalar_read(a, sum, *inner),
            Expr::ChainedCmp { vals, .. } => return vals.iter().all(|&v| self.scalar_read(a, sum, v)),
            Expr::InList { val, items } => return self.scalar_read(a, sum, *val)
                && items.iter().all(|&e| self.scalar_read(a, sum, e)),
            Expr::StructLit { fields, .. } if self.cursor_row(self.expr_ty[id.0 as usize]) =>
                return fields.iter().all(|f| self.scalar_read(a, sum, f.value)),
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body }
                if cond_bind.is_none() && (self.scalar_val(id) || self.is_ty(id, |t|
                    matches!(t, Ty::Enum(e) if !self.types.enums[e.0 as usize].is_tagged)))
                    || self.guarded_input(a, id).is_some() =>
                return self.scalar_read(a, sum, *cond) && self.scalar_block(a, sum, then_body)
                    && elifs.iter().all(|(b, c, bd)| b.is_none() && self.scalar_read(a, sum, *c) && self.scalar_block(a, sum, bd))
                    && self.scalar_block(a, sum, else_body),
            _ => {}
        }
        let Expr::Call { args, .. } = a.get_expr(id).0 else { return !may_exit(a, id) };
        use RuntimeFn as R;
        if let Some(ExprRes::Builtin(Builtin::Cast(_))) = self.expr_res.get(&id)
            && let [arg] = args.as_slice() && self.number(id) && self.number(arg.value) {
            return self.scalar_read(a, sum, arg.value);
        }
        if let Some(ExprRes::Builtin(Builtin::Rt(R::Crc32U8 | R::Crc32U32 | R::Crc32U64 | R::Popcnt
            | R::Clz | R::Ctz | R::Bswap32 | R::Bswap64 | R::Umulh))) = self.expr_res.get(&id) {
            return args.iter().all(|x| self.scalar_read(a, sum, x.value));
        }
        if let Some(&ExprRes::Fn(func)) = self.expr_res.get(&id) {
            let f = &self.fns[func.0 as usize];
            let safe_std = self.std_view_safe(func.0 as usize)
                && (f.declared_effects.0 | f.inferred_effects.0) & Effects::ENFORCED.0 == 0;
            if f.params.len() < args.len() || (!safe_std && (f.has_trust || f.has_arena_trust
                || f.declared_effects.0 | f.inferred_effects.0 != 0)) { return false; }
            if f.recv.is_some() {
                // A direct take(n)? can feed a scalar decoder without mutating the input.
                return f.params.len() == args.len() && sum.fn_mutates_param[func.0 as usize] == 1 && self.byte_return(a, func)
                    && args.iter().all(|x| !may_exit(a, x.value));
            }
            return f.recv_enum.is_none() && self.scanner_call(a, sum, id, func, args);
        }
        self.storage_view(a, sum, id).is_some()
    }

    fn scalar_target(&self, a: &Arena, sum: &SafetySummaries, id: ExprId) -> bool {
        if !self.is_ty(id, |t| !matches!(t, Ty::Error)) || sum.is_owning_expr(&self.types, &self.expr_ty, id) { return false; }
        if matches!(self.expr_res.get(&id), Some(ExprRes::Local(n)) if n != "self") { return true; }
        self.number(id) && self.direct_self_slot(a, id).is_some()
    }

    pub(super) fn scalar_block(&self, a: &Arena, sum: &SafetySummaries, body: &[StmtId]) -> bool {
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
