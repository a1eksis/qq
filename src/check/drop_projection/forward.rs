use super::super::safety_state::OwnerPair;
use super::*;

impl Checker<'_> {
    // Slots beyond the mask normally may store globally. A single return of
    // the unchanged parameter can only forward its borrow to the result.
    pub(in crate::check) fn wide_forward(&mut self, arena: &Arena, call: ExprId, arg: ExprId, owners: &OwnerPair, sum: &SafetySummaries, sc: &mut SCtx) -> bool {
        if owners.0.is_empty() && owners.1.is_empty() || !self.forward_view(arg) { return false; }
        let Some(ExprRes::Fn(f)) = self.expr_res.get(&call) else { return false };
        if self.single_body(arena, *f).is_none() || self.forwarded_arg(arena, call, None) != Some(arg) { return false; }
        if !sc.in_trust && !sc.fn_has_mem && !self.stable_source(arena, arg, sum, 0) {
            self.emit_e122(sc, arena.get_expr(call).1, "cannot forward a view without a stable owner (bind the owner first)".into());
        }
        true
    }

    fn forward_view(&self, id: ExprId) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        ty != NO_TY && matches!(self.types.get(self.types.unwrap_opts(ty)), Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Str | Ty::Bytes)
    }

    // Owners at a join are a union. A tracked owner on one path does not
    // prove a view on another path survives the enclosing expression.
    fn stable_source(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, depth: u8) -> bool {
        if depth > 64 || self.temporary_owner(arena, id, sum).is_some() { return false; }
        let root = projection_source(arena, id);
        let next = depth + 1;
        match arena.get_expr(root).0 {
            Expr::Ident(_) | Expr::Str(_) | Expr::None => true,
            Expr::Slice { base, .. } | Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::AddrOf(base)
            | Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs: base, .. } => self.stable_source(arena, *base, sum, next),
            Expr::IfExpr { .. } | Expr::MatchExpr { .. } => self.stable_values(arena, &Stmt::Expr(root), sum, next),
            Expr::Coalesce { lhs, rhs } => self.stable_source(arena, *lhs, sum, next) && self.stable_source(arena, *rhs, sum, next),
            Expr::Catch { inner, arms, .. } => self.stable_source(arena, *inner, sum, next) && arms.iter().all(|a| {
                let Some((&last, prefix)) = a.body.split_last() else { return false };
                self.stmts_diverge(arena, prefix) || self.stable_values(arena, arena.get_stmt(last).0, sum, next)
            }),
            Expr::Call { args, .. } if self.forward_view(root) => {
                let (func, recv) = match self.expr_res.get(&root) {
                    Some(ExprRes::Fn(f)) => (*f, None),
                    Some(ExprRes::MethodCall { recv, func }) => (*func, Some(*recv)),
                    _ => return false,
                };
                let fi = func.0 as usize;
                let mask = sum.fn_ret_borrows[fi] | sum.fn_ret_arena[fi];
                if mask & 1 != 0 && !recv.is_some_and(|r| self.stable_source(arena, r, sum, next)) { return false; }
                args.iter().enumerate().all(|(ai, arg)| {
                    let pi = self.call_arg_order.get(&root).and_then(|o| o.get(ai)).copied().unwrap_or(ai);
                    pi < 63 && (mask & (1u64 << (pi + 1)) == 0 || self.stable_source(arena, arg.value, sum, next))
                })
            }
            _ => false,
        }
    }

    fn stable_values(&mut self, arena: &Arena, stmt: &Stmt, sum: &SafetySummaries, depth: u8) -> bool {
        let mut safe = true;
        self.projection_values(arena, stmt, &mut |this, tail| safe &= this.stable_source(arena, tail, sum, depth));
        safe
    }

    pub(in crate::check) fn has_temp_view(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, in_loop: bool, depth: u8) -> bool {
        if depth > 64 || !self.is_escape_expr_ty(id) { return false; }
        let next = depth + 1;
        let start = projection_source(arena, id);
        let mut view = start;
        while let Expr::Slice { base, .. } = arena.get_expr(view).0 {
            view = projection_source(arena, *base);
        }
        if view != start {
            return self.temporary_owner(arena, view, sum).is_some() || self.has_temp_view(arena, view, sum, in_loop, next);
        }
        if let Some(cond) = self.guarded_input(arena, view) {
            return self.has_temp_view(arena, cond, sum, in_loop, next);
        }
        let check_base = |this: &mut Self, b: ExprId| {
            this.temporary_owner(arena, b, sum).is_some() || this.has_temp_view(arena, b, sum, in_loop, next)
        };
        match arena.get_expr(view).0 {
            Expr::IfExpr { .. } | Expr::MatchExpr { .. } => {
                let mut found = false;
                self.projection_values(arena, &Stmt::Expr(view), &mut |this, tail| {
                    found |= this.has_temp_view(arena, tail, sum, in_loop, next);
                });
                found
            }
            Expr::Coalesce { lhs, rhs } => self.has_temp_view(arena, *lhs, sum, in_loop, next) || self.has_temp_view(arena, *rhs, sum, in_loop, next),
            Expr::Catch { inner, arms, .. } => {
                if self.has_temp_view(arena, *inner, sum, in_loop, next) { return true; }
                let mut found = false;
                for a in arms {
                    if let Some((&last, prefix)) = a.body.split_last() && !self.stmts_diverge(arena, prefix) {
                        self.projection_values(arena, arena.get_stmt(last).0, &mut |this, tail| {
                            found |= this.has_temp_view(arena, tail, sum, in_loop, next);
                        });
                    }
                }
                found
            }
            Expr::Field { base, .. } | Expr::Index { base, .. } => self.has_temp_view(arena, *base, sum, in_loop, next),
            Expr::StructLit { fields, .. } => fields.iter().enumerate().any(|(i, f)| {
                let ft = self.view_field_type(arena, view, i, f);
                (self.owner_view(f.value, ft) && self.temporary_owner(arena, f.value, sum).is_some())
                    || self.has_temp_view(arena, f.value, sum, in_loop, next)
            }),
            Expr::ArrayLit(es) => {
                let et = self.array_element_type(view);
                es.iter().any(|&x| (self.owner_view(x, et) && self.temporary_owner(arena, x, sum).is_some())
                    || self.has_temp_view(arena, x, sum, in_loop, next))
            }
            Expr::AddrOf(place) => {
                if let Expr::Index { base, .. } = *arena.get_expr(self.field_root(arena, *place)).0 {
                    let base = self.slice_source(arena, base);
                    let ty = self.expr_ty[base.0 as usize];
                    if ty != NO_TY && self.vec_buf_elem(ty).is_some() {
                        return check_base(self, base);
                    }
                }
                false
            }
            Expr::Call { callee, args, .. } => {
                let res = self.expr_res.get(&view).cloned();
                let ord = self.call_arg_order.get(&view).cloned();
                let check_arg = |this: &mut Self, ai: usize, av: ExprId| {
                    let pi = ord.as_ref().and_then(|o| o.get(ai).copied()).unwrap_or(ai);
                    let pt = this.call_param_type(*callee, res.as_ref(), pi).unwrap_or(NO_TY);
                    (this.owner_view(av, pt) && this.temporary_owner(arena, av, sum).is_some())
                        || this.has_temp_view(arena, av, sum, in_loop, next)
                };
                match res {
                    Some(ExprRes::MethodCall { recv, func }) => {
                        let mask = sum.fn_ret_borrows[func.0 as usize] | sum.fn_ret_arena[func.0 as usize];
                        let recv_bad = mask & 1 != 0 && (self.temporary_owner(arena, recv, sum).is_some()
                            || (in_loop && self.computed_owner(arena, recv) && !self.is_ty(recv, |t| matches!(t, Ty::Ptr { .. })))
                            || self.has_temp_view(arena, recv, sum, in_loop, next));
                        recv_bad || args.iter().enumerate().any(|(ai, a)| {
                            let pi = ord.as_ref().and_then(|o| o.get(ai).copied()).unwrap_or(ai);
                            (pi >= 63 || mask & (1u64 << (pi + 1)) != 0) && check_arg(self, ai, a.value)
                        })
                    }
                    Some(ExprRes::Fn(func)) => {
                        let mask = sum.fn_ret_borrows[func.0 as usize] | sum.fn_ret_arena[func.0 as usize];
                        args.iter().enumerate().any(|(ai, a)| {
                            let pi = ord.as_ref().and_then(|o| o.get(ai).copied()).unwrap_or(ai);
                            (pi >= 63 || mask & (1u64 << (pi + 1)) != 0) && check_arg(self, ai, a.value)
                        })
                    }
                    Some(ExprRes::IfaceCall { recv, .. }) => {
                        self.temporary_owner(arena, recv, sum).is_some()
                            || (in_loop && self.computed_owner(arena, recv) && !self.is_ty(recv, |t| matches!(t, Ty::Ptr { .. })))
                            || self.has_temp_view(arena, recv, sum, in_loop, next)
                            || args.iter().enumerate().any(|(ai, a)| check_arg(self, ai, a.value))
                    }
                    Some(ExprRes::EnumConstruct(..)) => args.iter().enumerate().any(|(ai, a)| check_arg(self, ai, a.value)),
                    None | Some(ExprRes::Local(_) | ExprRes::FieldAccess(..) | ExprRes::SelfField(..) | ExprRes::WithField(..) | ExprRes::Capture(..) | ExprRes::Global(_)) => {
                        let ct = self.expr_ty[callee.0 as usize];
                        if ct != NO_TY && matches!(self.types.get(ct), Ty::FnPtr { .. } | Ty::Closure { .. }) {
                            args.iter().enumerate().any(|(ai, a)| check_arg(self, ai, a.value))
                        } else { false }
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }
}
