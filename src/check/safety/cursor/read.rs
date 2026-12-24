use super::*;
use super::super::super::fstr::may_exit;

impl Checker<'_> {
    pub(super) fn pure_cursor_expr_d(&self, a: &Arena, id: ExprId, depth: u8) -> bool {
        match a.get_expr(id).0 {
            Expr::Call { args, .. } => match self.expr_res.get(&id) {
                Some(&ExprRes::Builtin(Builtin::Cast(_))) => matches!(args.as_slice(), [x]
                    if self.number(id) && self.number(x.value) && self.pure_cursor_expr_d(a, x.value, depth)),
                Some(&ExprRes::Fn(f)) if self.fns[f.0 as usize].recv.is_some() =>
                    depth < 4 && self.readonly_self_call(a, f, args, depth),
                Some(&ExprRes::MethodCall { recv, func })
                    if matches!(self.expr_res.get(&recv), Some(ExprRes::Local(n)) if n == "self") =>
                    depth < 4 && self.readonly_self_call(a, func, args, depth),
                Some(&ExprRes::Fn(f)) => self.std_view_safe(f.0 as usize) && self.fns[f.0 as usize].recv.is_none()
                    && !self.fns[f.0 as usize].fallible && self.scalar_val(id)
                    && args.iter().all(|x| self.pure_cursor_expr_d(a, x.value, depth)),
                _ => false,
            },
            Expr::Unary { inner, .. } | Expr::Cast { inner, .. } | Expr::Field { base: inner, .. } => self.pure_cursor_expr_d(a, *inner, depth),
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } | Expr::Index { base: lhs, idx: rhs, .. } =>
                self.pure_cursor_expr_d(a, *lhs, depth) && self.pure_cursor_expr_d(a, *rhs, depth),
            Expr::ChainedCmp { vals, .. } => vals.iter().all(|&v| self.pure_cursor_expr_d(a, v, depth)),
            Expr::Slice { base, start, end } => self.pure_cursor_expr_d(a, *base, depth)
                && start.is_none_or(|x| self.pure_cursor_expr_d(a, x, depth)) && end.is_none_or(|x| self.pure_cursor_expr_d(a, x, depth)),
            Expr::IfExpr { cond_bind: None, cond, then_body, elifs, else_body } => self.pure_cursor_expr_d(a, *cond, depth)
                && elifs.iter().all(|(b, c, bd)| b.is_none() && self.pure_cursor_expr_d(a, *c, depth) && self.pure_cursor_val_block(a, bd, depth))
                && self.pure_cursor_val_block(a, then_body, depth) && self.pure_cursor_val_block(a, else_body, depth),
            _ => !may_exit(a, id),
        }
    }

    fn pure_cursor_val_block(&self, a: &Arena, body: &[StmtId], depth: u8) -> bool {
        matches!(body, [s] if matches!(*a.get_stmt(*s).0, Stmt::Expr(e) if self.pure_cursor_expr_d(a, e, depth)))
    }

    fn readonly_self_call(&self, a: &Arena, func: FnId, args: &[CallArg], depth: u8) -> bool {
        let f = &self.fns[func.0 as usize];
        if f.recv.is_none() || f.fallible || f.has_trust || f.has_arena_trust || f.params.len() != args.len()
            || (f.declared_effects.0 | f.inferred_effects.0) != 0 || f.ret == NO_TY
            || !matches!(self.types.get(self.types.unwrap_opts(f.ret)), Ty::Int { .. } | Ty::Bool | Ty::Float { .. })
            || !args.iter().all(|x| self.pure_cursor_expr_d(a, x.value, depth)) { return false; }
        let Some((fid, _, req, ens, body)) = self.fn_bodies.get(func.0 as usize) else { return false };
        *fid == func && !body.is_empty() && req.is_empty() && ens.is_empty() && self.readonly_stmts(a, body, depth + 1)
    }

    fn readonly_stmts(&self, a: &Arena, stmts: &[StmtId], depth: u8) -> bool {
        stmts.iter().all(|&sid| match *a.get_stmt(sid).0 {
            Stmt::Expr(e) | Stmt::Return(Some(e)) => self.pure_cursor_expr_d(a, e, depth),
            Stmt::DeclVar { value: Some(v), .. } => self.number(v) && self.pure_cursor_expr_d(a, v, depth),
            Stmt::If { cond_bind: None, cond, ref then_body, ref elifs, ref else_body } =>
                self.pure_cursor_expr_d(a, cond, depth) && self.readonly_stmts(a, then_body, depth)
                    && elifs.iter().all(|(b, c, bd)| b.is_none() && self.pure_cursor_expr_d(a, *c, depth) && self.readonly_stmts(a, bd, depth))
                    && self.readonly_stmts(a, else_body, depth),
            Stmt::Return(None) => true,
            _ => false,
        })
    }

    pub(super) fn byte_source_slot(&self, a: &Arena, mut id: ExprId, depth: u8) -> Option<usize> {
        if !self.byte_view(id) { return None; }
        if let Expr::Cast { inner, .. } = *a.get_expr(id).0 { id = inner; }
        if let Expr::Try(inner) = *a.get_expr(id).0 { id = inner; }
        let id = Self::cursor_base(a, id)?;
        if self.byte_view(id) && let Some(slot) = self.direct_self_slot(a, id) { return Some(slot); }
        let Expr::Call { args, .. } = a.get_expr(id).0 else { return None };
        if depth < 4 && let Some(func) = match self.expr_res.get(&id) {
            Some(&ExprRes::Fn(f)) if self.fns[f.0 as usize].recv.is_some() => Some(f),
            Some(&ExprRes::MethodCall { recv, func })
                if matches!(self.expr_res.get(&recv), Some(ExprRes::Local(n)) if n == "self") => Some(func),
            _ => None,
        } {
            let f = &self.fns[func.0 as usize];
            return (f.params.len() == args.len()
                && args.iter().all(|x| self.pure_cursor_expr(a, x.value)))
                .then(|| self.return_field_depth(a, func, depth + 1))?;
        }
        (args.is_empty() && matches!(self.expr_res.get(&id), Some(ExprRes::MethodCall { recv, func })
            if self.scalar_storage(*recv)
                && self.vec_buf_elem(self.expr_ty[recv.0 as usize]).is_some_and(|v| v.2 == self.types.u8_)
                && matches!(self.fns[func.0 as usize].name.as_str(), "as_str" | "as_slice")))
            .then(|| match self.expr_res.get(&id) {
                Some(ExprRes::MethodCall { recv, .. }) => self.direct_self_slot(a, *recv),
                _ => None,
            })?
    }

    fn byte_return_stmts(&self, a: &Arena, stmts: &[StmtId], ret: Option<ExprId>, init: &mut Option<ExprId>) -> bool {
        for &sid in stmts {
            if let Some(r) = ret && let Some(value) = self.local_init(a, sid, r) {
                if init.replace(value).is_some() { return false; }
                continue;
            }
            match *a.get_stmt(sid).0 {
                Stmt::Guard { cond, action: GuardAction::Fail(_) } if self.pure_cursor_expr(a, cond) => {}
                Stmt::IncDec { target, .. } if self.counter(a, target) => {}
                Stmt::Assign { target, value, .. } if self.counter(a, target) && self.pure_cursor_expr(a, value) => {}
                Stmt::DeclVar { value: Some(v), .. } if self.number(v) && self.pure_cursor_expr(a, v) => {}
                Stmt::Return(Some(e)) if matches!(a.get_expr(e).0, Expr::None) => {}
                Stmt::Fail(_) => {}
                Stmt::If { cond_bind: None, cond, ref then_body, ref elifs, ref else_body }
                    if self.pure_cursor_expr(a, cond)
                        && self.byte_return_stmts(a, then_body, None, init)
                        && elifs.iter().all(|(b, c, bd)| b.is_none() && self.pure_cursor_expr(a, *c) && self.byte_return_stmts(a, bd, None, init))
                        && self.byte_return_stmts(a, else_body, None, init) => {}
                _ => return false,
            }
        }
        true
    }

    pub(super) fn return_field_depth(&self, a: &Arena, fid: FnId, depth: u8) -> Option<usize> {
        let (f, _, req, ens, body) = self.fn_bodies.get(fid.0 as usize)?;
        let sig = &self.fns[fid.0 as usize];
        if *f != fid || !req.is_empty() || !ens.is_empty() || sig.has_trust || sig.has_arena_trust
            || sig.declared_effects.0 & Effects::MEM.0 != 0 { return None; }
        let (&last, prefix) = body.split_last()?;
        let (Stmt::Expr(ret) | Stmt::Return(Some(ret))) = *a.get_stmt(last).0 else { return None };
        if let Expr::StructLit { fields, .. } = a.get_expr(ret).0 {
            return self.struct_return_field(a, prefix, ret, fields, depth);
        }
        let mut init = None;
        let ret_target = if self.byte_view(ret) {
            if let Expr::Cast { inner, .. } = *a.get_expr(ret).0 { inner } else { ret }
        } else { ret };
        if !self.byte_return_stmts(a, prefix, Some(ret_target), &mut init) { return None; }
        self.byte_source_slot(a, init.unwrap_or(ret), depth)
    }

    pub(super) fn struct_return_field(&self, a: &Arena, prefix: &[StmtId], ret: ExprId, fields: &[LitField], depth: u8) -> Option<usize> {
        if !self.cursor_row(self.expr_ty[ret.0 as usize]) { return None; }
        let mut locals: Vec<(String, usize)> = Vec::new();
        if !self.struct_ret_stmts(a, prefix, &mut locals, depth) { return None; }
        let mut slot = None;
        for f in fields {
            let e = f.value;
            if self.byte_view(e) {
                let s = self.byte_source_slot(a, e, depth).or_else(|| {
                    let target = if let Expr::Cast { inner, .. } = *a.get_expr(e).0 { inner } else { e };
                    let Expr::Ident(n) = a.get_expr(target).0 else { return None };
                    matches!(self.expr_res.get(&target), Some(ExprRes::Local(_)))
                        .then(|| locals.iter().rev().find(|(k, _)| k == n).map(|(_, s)| *s))?
                })?;
                if slot.is_some_and(|prev| prev != s) { return None; }
                slot = Some(s);
            } else if !self.pure_cursor_expr(a, e) || !(self.number(e)
                || self.is_ty(e, |t| matches!(t, Ty::Enum(en) if !self.types.enums[en.0 as usize].is_tagged))) { return None; }
        }
        slot
    }

    fn struct_ret_stmts(&self, a: &Arena, stmts: &[StmtId], locals: &mut Vec<(String, usize)>, depth: u8) -> bool {
        for &sid in stmts {
            match *a.get_stmt(sid).0 {
                Stmt::DeclVar { ref name, value: Some(v), .. } => {
                    if self.byte_view(v) {
                        let Some(s) = self.byte_source_slot(a, v, depth) else { return false };
                        locals.push((name.clone(), s));
                    } else if self.number(v) && self.pure_cursor_expr(a, v) {
                    } else { return false; }
                }
                Stmt::Assign { target, op: AssignOp::Set, value: v }
                    if matches!(self.expr_res.get(&target), Some(ExprRes::Local(_))) && self.byte_view(v) =>
                {
                    let Some(ExprRes::Local(name)) = self.expr_res.get(&target) else { return false };
                    let Some(s) = self.byte_source_slot(a, v, depth) else { return false };
                    locals.push((name.clone(), s));
                }
                Stmt::Guard { cond, action: GuardAction::Fail(_) } if self.pure_cursor_expr(a, cond) => {}
                Stmt::IncDec { target, .. } if self.counter(a, target) => {}
                Stmt::Assign { target, value, .. } if self.counter(a, target) && self.pure_cursor_expr(a, value) => {}
                Stmt::Return(Some(e)) if matches!(a.get_expr(e).0, Expr::None) => {}
                Stmt::Fail(_) => {}
                Stmt::If { cond_bind: None, cond, ref then_body, ref elifs, ref else_body }
                    if self.pure_cursor_expr(a, cond)
                        && self.byte_return_stmts(a, then_body, None, &mut None)
                        && elifs.iter().all(|(b, c, bd)| b.is_none() && self.pure_cursor_expr(a, *c) && self.byte_return_stmts(a, bd, None, &mut None))
                        && self.byte_return_stmts(a, else_body, None, &mut None) => {}
                _ => return false,
            }
        }
        true
    }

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
        if let Expr::Cast { inner, .. } = *a.get_expr(id).0 {
            if self.number(id) && self.number(inner) { return self.scalar_read(a, sum, inner); }
            if self.byte_view(id) && self.byte_view(inner) { id = inner; }
        }
        if let Expr::Try(call) = *a.get_expr(id).0 { id = call; }
        if let Expr::Cast { inner, .. } = *a.get_expr(id).0 {
            if self.number(id) && self.number(inner) { return self.scalar_read(a, sum, inner); }
            if self.byte_view(id) && self.byte_view(inner) { id = inner; }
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
        let self_method = match self.expr_res.get(&id) {
            Some(&ExprRes::Fn(func)) if self.fns[func.0 as usize].recv.is_some() => Some(func),
            Some(&ExprRes::MethodCall { recv, func })
                if matches!(self.expr_res.get(&recv), Some(ExprRes::Local(n)) if n == "self") => Some(func),
            _ => None,
        };
        if let Some(func) = self_method {
            let i = func.0 as usize;
            let f = &self.fns[i];
            let safe_std = self.std_view_safe(i)
                && (f.declared_effects.0 | f.inferred_effects.0) & Effects::ENFORCED.0 == 0;
            if f.params.len() != args.len() || (!safe_std && (f.has_trust || f.has_arena_trust
                || f.declared_effects.0 | f.inferred_effects.0 != 0)) { return false; }
            if !Self::preserves_storage(sum, i) { return false; }
            let ok_recv = sum.fn_mutates_param[i] == 0
                || sum.scalar_receiver(func)
                || (sum.fn_mutates_param[i] == 1 && self.byte_return(a, func));
            return ok_recv && args.iter().all(|x| self.scalar_read(a, sum, x.value));
        }
        if let Some(&ExprRes::Fn(func)) = self.expr_res.get(&id) {
            let f = &self.fns[func.0 as usize];
            let safe_std = self.std_view_safe(func.0 as usize)
                && (f.declared_effects.0 | f.inferred_effects.0) & Effects::ENFORCED.0 == 0;
            if f.params.len() < args.len() || (!safe_std && (f.has_trust || f.has_arena_trust
                || f.declared_effects.0 | f.inferred_effects.0 != 0)) { return false; }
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
