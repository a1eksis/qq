//! Collect reads and writes during evaluation of one call, array or record operand.
use super::*;
use super::super::safety_util::peel_casts;

impl Operand {
    pub(super) fn collect_mutations(&mut self, ck: &Checker<'_>, (arena, sum, st): Inputs<'_>, sc: &SCtx, id: ExprId) {
        MutationWalk { ck, arena, sum, sc, st, out: self }.expr(id);
    }
}

struct MutationWalk<'a, 'ctx> {
    ck: &'a Checker<'ctx>,
    arena: &'a Arena,
    sum: &'a SafetySummaries,
    sc: &'a SCtx,
    st: &'a State,
    out: &'a mut Operand,
}

impl MutationWalk<'_, '_> {
    fn expr(&mut self, id: ExprId) {
        let Self { ck, arena, sum, sc, st, .. } = *self;
        match arena.get_expr(id).0 {
            Expr::Trust { body, .. } => self.block(body),
            Expr::Call { callee, args, .. } => {
                let res = ck.expr_res.get(&id);
                let is_close = args.is_empty() && matches!(arena.get_expr(*callee).0, Expr::Field { name, .. } if name == "close");
                match res {
                    Some(ExprRes::MethodCall { recv, func }) => {
                        let is_arena = !sum.closes_slot(*func, 0) && !sum.arena_mutates_slot(*func, 0) && !ck.in_ar_place(arena, &sum.is_ar, *recv) && (sum.fn_ret_arena[func.0 as usize] & 1 != 0);
                        if is_close || (sum.mutates_receiver(*func) && !is_arena) {
                            let scalar_cur = !is_close && sum.scalar_receiver(*func) && ck.expr_ty.get(recv.0 as usize).is_some_and(|&t| !matches!(ck.types.get(t), Ty::Ptr { .. }));
                            if scalar_cur { ck.push_keys(arena, *recv, true, sc, st, &mut self.out.mutations); }
                            else { ck.push_recv_borrows((arena, sum, st), *recv, true, sc, &mut self.out.mutations); }
                        }
                        self.expr(*recv);
                    }
                    Some(ExprRes::Fn(f) | ExprRes::PushFStr { recv: None, push_fn: f, .. }) if sum.mutates_receiver(*f) => {
                        if let Some((borrow, arena_slot)) = ck.implicit_borrow(res, sum, sc)
                            && (!arena_slot || sum.fn_ret_arena[f.0 as usize] & 1 == 0) { self.out.mutations.push(borrow); }
                    }
                    Some(ExprRes::PushFStr { recv: Some(recv), .. } | ExprRes::IfaceCall { recv, .. }) => {
                        ck.push_recv_borrows((arena, sum, st), *recv, true, sc, &mut self.out.mutations);
                        self.expr(*recv);
                    }
                    Some(ExprRes::Builtin(Builtin::DropVal(Some(_)) | Builtin::Rt(RuntimeFn::Free | RuntimeFn::Realloc))) => {
                        if let Some(a0) = args.first() { ck.push_arg_borrows(arena, peel_casts(arena, a0.value), true, sum, sc, st, &mut self.out.mutations); }
                    }
                    _ => {
                        if ck.is_ty(*callee, |t| matches!(t, Ty::Closure { .. })) {
                            let start = self.out.mutations.len();
                            ck.push_recv_borrows((arena, sum, st), *callee, true, sc, &mut self.out.mutations);
                            let mut k = start;
                            while k < self.out.mutations.len() {
                                if self.out.mutations[k].3 != Access::Shared { k += 1; } else { self.out.mutations.swap_remove(k); }
                            }
                        }
                        if !matches!(arena.get_expr(*callee).0, Expr::Ident(_)) { self.expr(*callee); }
                    }
                }
                let gm = ck.call_mut_globals(*callee, args, res, sum);
                if gm != 0 { ck.push_global_muts(gm, &mut self.out.mutations); }
                for (ai, a) in args.iter().enumerate() {
                    let pi = ck.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
                    let (arena_arg, fn_muts) = match res {
                        Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) =>
                            (!sum.closes_slot(*f, pi + 1) && !sum.arena_mutates_slot(*f, pi + 1) && !ck.in_ar_place(arena, &sum.is_ar, a.value)
                                && pi < 63 && sum.fn_ret_arena[f.0 as usize] & (1u64 << (pi + 1)) != 0, sum.mutates_slot(*f, pi + 1)),
                        _ => (false, true),
                    };
                    if fn_muts { ck.push_arg_mutations((arena, sum, st), sc, a.value, (*callee, res, pi), arena_arg, &mut self.out.mutations); }
                    self.expr(a.value);
                }
            }
            Expr::Index { base, idx, .. } => {
                ck.collect_place_keys(arena, id, sc, st, &mut self.out.reads);
                self.expr(*base); self.expr(*idx);
            }
            Expr::Slice { base, start, end } => {
                ck.collect_place_keys(arena, *base, sc, st, &mut self.out.reads);
                self.expr(*base);
                for x in [*start, *end].into_iter().flatten() { self.expr(x); }
            }
            Expr::Field { base: x, .. } | Expr::Unary { inner: x, .. } | Expr::Deref(x) | Expr::Cast { inner: x, .. } | Expr::Try(x) | Expr::AddrOf(x) =>
                self.expr(*x),
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } => { self.expr(*lhs); self.expr(*rhs); }
            Expr::FStr(ps) => for p in ps { if let FPart::Expr(e, _) = p { self.expr(*e); } },
            Expr::ArrayLit(es) | Expr::ChainedCmp { vals: es, .. } => for &e in es { self.expr(e); },
            Expr::StructLit { fields, .. } => for f in fields { self.expr(f.value); },
            Expr::InList { val, items } => { self.expr(*val); for &e in items { self.expr(e); } }
            Expr::IfExpr { cond, then_body, elifs, else_body, .. } => self.branches(*cond, then_body, elifs, else_body),
            Expr::MatchExpr { scrut, arms } => { self.expr(*scrut); for a in arms { self.block(&a.body); } }
            Expr::Catch { inner, arms, .. } => { self.expr(*inner); for a in arms { self.block(&a.body); } }
            _ => {}
        }
    }

    fn branches(&mut self, cond: ExprId, then_b: &[StmtId], elifs: &[(Option<String>, ExprId, Vec<StmtId>)], else_b: &[StmtId]) {
        self.expr(cond);
        self.block(then_b);
        for (_, c, b) in elifs { self.expr(*c); self.block(b); }
        self.block(else_b);
    }

    fn block(&mut self, stmts: &[StmtId]) {
        let Self { ck, arena, sc, st, .. } = *self;
        for &sid in stmts {
            match arena.get_stmt(sid).0 {
                Stmt::Assign { target, value, .. } => {
                    ck.push_keys(arena, *target, true, sc, st, &mut self.out.mutations);
                    self.expr(*target); self.expr(*value);
                }
                Stmt::IncDec { target, .. } => { ck.push_keys(arena, *target, true, sc, st, &mut self.out.mutations); self.expr(*target); }
                Stmt::Expr(e) | Stmt::UseBind { value: e, .. } | Stmt::Unpack { value: e, .. } | Stmt::With(e) | Stmt::DeclVar { value: Some(e), .. } | Stmt::Return(Some(e)) =>
                    self.expr(*e),
                Stmt::Guard { cond, action } => {
                    self.expr(*cond);
                    if let GuardAction::Return(Some(e)) = action { self.expr(*e); }
                }
                Stmt::If { cond, then_body, elifs, else_body, .. } => self.branches(*cond, then_body, elifs, else_body),
                Stmt::While { cond, body, .. } => { self.expr(*cond); self.block(body); }
                Stmt::ForRange { start, end, filter, body, .. } => {
                    self.expr(*start);
                    self.expr(*end);
                    if let Some(f) = filter { self.expr(*f); }
                    self.block(body);
                }
                Stmt::ForIter { iter, filter, body, .. } => { self.expr(*iter); if let Some(f) = filter { self.expr(*f); } self.block(body); }
                Stmt::Match { scrut, arms } => { self.expr(*scrut); for a in arms { self.block(&a.body); } }
                Stmt::Defer(b) | Stmt::Trust { body: b, .. } => self.block(b),
                _ => {}
            }
        }
    }
}
