//! Expression traversal for standalone validation.
use super::{collect::Checker, fx::NO_TY, validate::{ValidationCtx, RETURN}, *};

impl Checker<'_> {
    // A type property never evaluates its base. An ordinary field may have the same name.
    pub(super) fn folded_field(&self, id: ExprId) -> bool {
        matches!(self.expr_res.get(&id),
            Some(ExprRes::TypeSize(_) | ExprRes::TypeAlign(_) | ExprRes::Const(_) | ExprRes::ConstStr(_) | ExprRes::FloatConst(_)))
    }

    // None reads a value. Some(NO_TY) checks a stored value without a target type.
    pub(super) fn validation_expr(&mut self, arena: &Arena, id: ExprId, vc: &mut ValidationCtx<'_>, target: Option<TyId>) -> bool {
        self.validation_expr_inner(arena, id, vc, target) && !vc.dead
    }

    fn validation_expr_inner(&mut self, arena: &Arena, id: ExprId, vc: &mut ValidationCtx<'_>, target: Option<TyId>) -> bool {
        let target = target.filter(|_| !vc.policy.skip_checks && !vc.policy.fn_has_mem);
        let (expr, span) = arena.get_expr(id);
        let control = matches!(expr, Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Catch { .. }
            | Expr::Coalesce { .. } | Expr::Try(_) | Expr::Cast { .. } | Expr::Trust { .. });
        let target = if control { target.filter(|&ty| {
            let result = self.expr_ty[id.0 as usize];
            (ty == NO_TY || super::safety_util::contains_mut_ptr(&self.types, ty, &mut Vec::new()))
                && result != NO_TY && super::safety_util::contains_mut_ptr(&self.types, result, &mut Vec::new())
        }) } else { target };
        if (vc.dead || !control) && let Some(ty) = target {
            self.const_check_value(arena, id, (ty != NO_TY).then_some(ty), &vc.facts.constants, &vc.policy);
        }
        match expr {
            Expr::Call { callee, args, .. } => self.validation_call(arena, id, *callee, args, vc),
            Expr::StructLit { fields, .. } => {
                if !vc.policy.skip_checks && !vc.policy.fn_has_mem { self.validation_struct(id, fields, span); }
                let mut live = true;
                for (i, field) in fields.iter().enumerate() {
                    live = self.validation_operand(arena, field.value, vc, Some(self.struct_field_type(id, i, field)), live);
                }
                live
            }
            Expr::Try(base) => {
                let live = self.validation_expr(arena, *base, vc, target);
                if live && self.try_can_exit(id, *base) { vc.exits |= RETURN; }
                live
            }
            Expr::Cast { inner, .. } => self.validation_expr(arena, *inner, vc, target.map(|_| self.expr_ty[id.0 as usize])),
            Expr::Field { .. } if self.folded_field(id) => true,
            Expr::Field { base, .. } | Expr::Unary { inner: base, .. } | Expr::AddrOf(base)
            | Expr::Deref(base) | Expr::GenericRef { base, .. } => self.validation_expr(arena, *base, vc, None),
            Expr::Binary { lhs, rhs, op } => {
                let live = self.validation_expr(arena, *lhs, vc, None);
                let rhs_live = self.validation_operand(arena, *rhs, vc, None, live);
                live && (matches!(op, BinOp::LogAnd | BinOp::LogOr) || rhs_live)
            }
            Expr::Coalesce { lhs, rhs } => {
                let live = self.validation_expr(arena, *lhs, vc, target);
                self.validation_operand(arena, *rhs, vc, target, live); live
            }
            Expr::Index { base, idx, .. } => {
                let live = self.validation_expr(arena, *base, vc, None);
                self.validation_operand(arena, *idx, vc, None, live)
            }
            Expr::Slice { base, start, end } => {
                let mut live = self.validation_expr(arena, *base, vc, None);
                if let Some(e) = start { live = self.validation_operand(arena, *e, vc, None, live); }
                if let Some(e) = end { live = self.validation_operand(arena, *e, vc, None, live); }
                live
            }
            Expr::ArrayLit(ids) => {
                let ty = self.array_element_type(id); let mut live = true;
                for &e in ids { live = self.validation_operand(arena, e, vc, Some(ty), live); } live
            }
            Expr::ChainedCmp { vals, .. } => {
                let (mut live, mut skipped) = (true, false);
                for (i, &e) in vals.iter().enumerate() {
                    if i >= 2 { skipped |= live; }
                    live = self.validation_operand(arena, e, vc, None, live);
                }
                live || skipped
            }
            Expr::InList { val, items } => {
                let mut live = self.validation_expr(arena, *val, vc, None); let mut skipped = false;
                for (i, &e) in items.iter().enumerate() {
                    if i >= 1 { skipped |= live; }
                    live = self.validation_operand(arena, e, vc, None, live);
                }
                live || skipped
            }
            Expr::FStr(parts) => {
                let mut live = true;
                for p in parts { if let FPart::Expr(e, _) = p { live = self.validation_operand(arena, *e, vc, None, live); } } live
            }
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => {
                self.validation_choices(arena, &super::stmt::IfParts { cond_bind, cond: *cond, then_body, elifs, else_body }, vc, target)
            }
            Expr::MatchExpr { scrut, arms } => self.validation_arms(arena, *scrut, arms, vc, target),
            Expr::Catch { inner, arms, propagate } => {
                let mut live = self.validation_expr(arena, *inner, vc, target);
                if live && *propagate && self.catch_has_unhandled(*inner, arms) { vc.exits |= RETURN; }
                let dead = vc.dead; vc.dead |= !live;
                for arm in arms {
                    let mark = vc.policy.locals.len();
                    if let Some(name) = &arm.bind { vc.policy.bind(name, false); }
                    live |= self.validation_block(arena, &arm.body, vc, target);
                    vc.policy.locals.truncate(mark);
                }
                vc.dead = dead;
                live
            }
            Expr::Trust { body, .. } => {
                let old = std::mem::replace(&mut vc.policy.skip_checks, true);
                let live = self.validation_block(arena, body, vc, target); vc.policy.skip_checks = old; live
            }
            // Concrete closure bodies have their own inferred effects and are checked once.
            Expr::Lambda { .. } | Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Str(_) | Expr::Char(_)
            | Expr::None | Expr::Ident(_) | Expr::DotIdent(_) => true,
        }
    }

    pub(super) fn validation_operand(&mut self, arena: &Arena, id: ExprId, vc: &mut ValidationCtx<'_>, target: Option<TyId>, live: bool) -> bool {
        let dead = vc.dead; vc.dead |= !live;
        let result = self.validation_expr(arena, id, vc, target);
        vc.dead = dead;
        result
    }

    fn validation_call(&mut self, arena: &Arena, id: ExprId, callee: ExprId, args: &[CallArg], vc: &mut ValidationCtx<'_>) -> bool {
        let res = self.expr_res.get(&id).cloned();
        if matches!(res, Some(ExprRes::TypeSize(_) | ExprRes::TypeAlign(_))) { return true; }
        let is_close = args.is_empty() && matches!(arena.get_expr(callee).0, Expr::Field { name, .. } if name == "close");
        let early = is_close || matches!(res, Some(ExprRes::PushFStr { .. }));
        if early { self.validation_receiver_policy(arena, id, res.as_ref(), vc, is_close); }
        let builtin = matches!(res, Some(ExprRes::Builtin(_) | ExprRes::PushFStr { .. }));
        let closure = !builtin && self.is_ty(callee, |t| matches!(t, Ty::Closure { .. }));
        let mut live = self.validation_expr(arena, callee, vc, closure.then_some(NO_TY));
        let ord = self.call_arg_order.get(&id).cloned();
        for (ai, arg) in args.iter().enumerate() {
            let pi = ord.as_ref().and_then(|order| order.get(ai).copied()).unwrap_or(ai);
            let target = if builtin || vc.policy.skip_checks || vc.policy.fn_has_mem { None }
                else { self.const_arg_target(callee, ai, pi, res.as_ref(), &vc.facts.constants) };
            live = self.validation_operand(arena, arg.value, vc, target, live);
        }
        if !early { self.validation_receiver_policy(arena, id, res.as_ref(), vc, false); }
        if !vc.policy.skip_checks && !vc.policy.fn_has_mem {
            let fid = match res { Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) => Some(f), _ => None };
            if let Some(ty) = fid.and_then(|f| self.map_entry_val(f)) && self.check_nonnull_ty(ty) {
                self.diags.error("E133", arena.get_expr(id).1, format!("cannot zero-initialize non-null type '{}' via Map.entry (use .set() or ?T)", self.types.display(ty)));
            }
        }
        live && !self.is_div_call(arena, id)
    }

    fn validation_receiver_policy(&mut self, arena: &Arena, id: ExprId, res: Option<&ExprRes>, vc: &ValidationCtx<'_>, is_close: bool) {
        match res {
            Some(ExprRes::MethodCall { recv, func }) => self.const_check_method_call(arena, id, *recv, *func, &vc.facts.constants, &vc.policy, is_close),
            Some(ExprRes::IfaceCall { recv, iface, method }) => {
                if is_close { self.const_check_std_iface_recv_mem(arena, *recv, *iface, *method, &vc.facts.constants, &vc.policy, true); }
                else { self.const_check_iface_call(arena, id, *recv, *iface, *method, &vc.facts.constants, &vc.policy); }
            }
            Some(ExprRes::PushFStr { recv: Some(recv), push_fn, .. }) => self.const_check_method_call(arena, id, *recv, *push_fn, &vc.facts.constants, &vc.policy, false),
            _ => {}
        }
    }

}
