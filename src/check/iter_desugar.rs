use super::{collect::*, fx::*, *};

// Wait for call resolution before moving any operand into the loop scope.
fn temporary_source(arena: &Arena, iter: ExprId) -> Option<(ExprId, ExprId)> {
    let Expr::Call { args, .. } = arena.get_expr(iter).0 else { return None };
    let Expr::Call { callee, args, type_args } = arena.get_expr(args.first()?.value).0 else { return None };
    let Expr::Field { base, name } = arena.get_expr(*callee).0 else { return None };
    if name != "as_str" || !args.is_empty() || !type_args.is_empty() { return None; }
    let producer = match *arena.get_expr(*base).0 { Expr::Try(e) => e, _ => *base };
    matches!(arena.get_expr(producer).0, Expr::Call { .. }).then_some((*callee, *base))
}

fn bind_local(arena: &mut Arena, body: &mut Vec<StmtId>, name: String, value: ExprId, span: Span) -> ExprId {
    let target = arena.expr(Expr::Ident(name.clone()), span);
    body.push(arena.stmt(Stmt::Assign { target, op: AssignOp::Set, value }, span));
    arena.expr(Expr::Ident(name), span)
}

impl Checker<'_> {
    pub(super) fn check_for_iter(&mut self, arena: &Arena, ctx: &mut FnCtx, sid: StmtId, span: Span) {
        let Stmt::ForIter { idx_var, var, iter, filter, invs, body } = arena.get_stmt(sid).0 else { return };
        let (idx_var, iter, filter) = (idx_var.as_deref(), *iter, *filter);
        let before = self.diags.items.len();
        let it = self.check_expr(arena, ctx, iter, None);
        let elem = self.vec_buf_elem(it).map(|x| x.2)
            .or_else(|| self.types.elem_ty(it).filter(|_| !matches!(self.types.get(it), Ty::Ptr { .. })));
        if let Some(et) = elem {
            ctx.push_scope();
            if let Some(iv) = idx_var { ctx.bind(iv, self.types.u64_, BindingKind::Loop { fits_int: false }); }
            ctx.bind(var, et, BindingKind::Loop { fits_int: false });
            if ctx.report { self.stmt_var_ty.insert(sid, et); }
            self.check_loop_body(arena, ctx, filter, invs, body);
            return;
        }
        if let Some(res) = self.probe_structural_iter(arena, ctx, it, idx_var.is_some(), span) {
            match res {
                IterProbe::Pending => {
                    ctx.push_scope();
                    if let Some(iv) = idx_var { ctx.bind(iv, self.types.void, BindingKind::Local); }
                    ctx.bind(var, self.types.void, BindingKind::Local);
                    self.check_loop_body(arena, ctx, filter, invs, body);
                }
                IterProbe::PairMismatch(ret_ty) => {
                    if ctx.report && self.diags.items.len() == before {
                        self.diags.error("E116", span, format!(
                            "for-in with two bindings requires iterator 'next()' to return a 2-tuple '?(A, B)', got '{}'",
                            self.types.display(ret_ty)
                        ));
                    }
                    ctx.push_scope();
                    if let Some(iv) = idx_var { ctx.bind(iv, self.types.error, BindingKind::Local); }
                    ctx.bind(var, self.types.error, BindingKind::Local);
                    self.check_loop_body(arena, ctx, filter, invs, body);
                }
                IterProbe::Ready(first_ty, elem_ty) => {
                    if !ctx.in_probe && (ctx.report || temporary_source(arena, iter).is_none())
                        && !self.pending_iter_desugar.iter().any(|&(s, _)| s == sid) {
                        self.pending_iter_desugar.push((sid, ctx.fn_id));
                    }
                    ctx.push_scope();
                    if let Some(iv) = idx_var { ctx.bind(iv, first_ty.unwrap_or(self.types.error), BindingKind::Local); }
                    ctx.bind(var, elem_ty, BindingKind::Local);
                    self.check_loop_body(arena, ctx, filter, invs, body);
                }
            }
            return;
        }
        if ctx.report && it != self.types.error && self.diags.items.len() == before {
            self.diags.error("E116", arena.get_expr(iter).1, format!("cannot iterate over value of type '{}'", self.types.display(it)));
        }
        let et = self.failed_projection(ctx, it);
        ctx.push_scope();
        if let Some(iv) = idx_var { ctx.bind(iv, self.types.u64_, BindingKind::Loop { fits_int: false }); }
        ctx.bind(var, et, BindingKind::Loop { fits_int: false });
        if ctx.report { self.stmt_var_ty.insert(sid, et); }
        self.check_loop_body(arena, ctx, filter, invs, body);
    }

    fn probe_structural_iter(&mut self, arena: &Arena, ctx: &FnCtx, it: TyId, want_pair: bool, span: Span) -> Option<IterProbe> {
        let sid = match *self.types.get(it) {
            Ty::Struct(s) => s,
            Ty::Ptr { is_const: false, inner } => match *self.types.get(inner) {
                Ty::Struct(s) => s,
                _ => return None,
            },
            _ => return None,
        };
        let fid = self.lookup_method(arena, sid, "next", &[], span, false)?;
        let f = &self.fns[fid.0 as usize];
        if !f.params.is_empty() || f.fallible || !f.errs.is_empty() { return None; }
        let (fmod, fname, ret, ret_inf) = (f.module, f.name.clone(), f.ret, f.ret_inferred);
        if fmod != ctx.module && self.modules[fmod].hides(&self.modules[ctx.module], &fname) { return None; }
        self.record_caller(ctx, fid);
        let Ty::Opt(elem_ty) = *self.types.get(ret) else {
            return (ret_inf && !ctx.report).then_some(IterProbe::Pending);
        };
        if !want_pair {
            return Some(IterProbe::Ready(None, elem_ty));
        }
        if let Ty::Struct(tsid) = *self.types.get(elem_ty) {
            let st = &self.types.structs[tsid.0 as usize];
            if st.name.starts_with("__tup$") && st.fields.len() == 2 {
                return Some(IterProbe::Ready(Some(st.fields[0].ty), st.fields[1].ty));
            }
        }
        Some(IterProbe::PairMismatch(ret))
    }

    pub(super) fn flush_iter_desugars(&mut self, arena: &mut Arena) -> Vec<Option<FnId>> {
        if self.pending_iter_desugar.is_empty() { return Vec::new(); }
        let items = std::mem::take(&mut self.pending_iter_desugar);
        let mut touched = Vec::with_capacity(items.len());
        for (sid, owner) in items {
            let (st, span) = (arena.get_stmt(sid).0.clone(), arena.get_stmt(sid).1);
            let Stmt::ForIter { idx_var, var, iter, filter, invs, body } = st else { continue };
            let mut scope = Vec::with_capacity(2);
            // A direct function has no receiver or function value to evaluate first.
            if let Some((field, value)) = temporary_source(arena, iter)
                && matches!(self.expr_res.get(&iter), Some(ExprRes::Fn(_)))
                && self.is_ty(value, |ty| matches!(ty, Ty::Struct(s) if self.is_str_buf(*s))) {
                let sp = arena.get_expr(value).1;
                let local = bind_local(arena, &mut scope, format!("__source${}", sid.0), value, sp);
                let Expr::Field { base, .. } = &mut arena.exprs[field.0 as usize].0 else { unreachable!() };
                *base = local;
            }
            let it_recv = bind_local(arena, &mut scope, format!("__iter${}", sid.0), iter, span);
            let callee = arena.expr(Expr::Field { base: it_recv, name: "next".into() }, span);
            let next_call = arena.expr(Expr::Call { callee, type_args: Vec::new(), args: Vec::new() }, span);
            let mut wbody = Vec::with_capacity(body.len() + 2);
            let bind = if let Some(first) = idx_var {
                let p_name = format!("__pair${}", sid.0);
                let p_ref = arena.expr(Expr::Ident(p_name.clone()), span);
                wbody.push(arena.stmt(Stmt::Unpack { names: vec![first, var], value: p_ref, shadow: true }, span));
                Some(p_name)
            } else if var == "_" {
                Some(format!("__elem${}", sid.0))
            } else {
                Some(var)
            };
            if let Some(flt) = filter {
                let fsp = arena.get_expr(flt).1;
                let cont = arena.stmt(Stmt::Continue, fsp);
                wbody.push(arena.stmt(Stmt::If {
                    cond_bind: None,
                    cond: flt,
                    then_body: Vec::new(),
                    elifs: Vec::new(),
                    else_body: vec![cont],
                }, fsp));
            }
            wbody.extend(body);
            scope.push(arena.stmt(Stmt::While { bind, cond: next_call, invs, body: wbody }, span));
            let zero = arena.expr(Expr::Int(0), span);
            arena.stmts[sid.0 as usize] = (
                Stmt::Match { scrut: zero, arms: vec![MatchArm { pat: Pattern::Wild, body: scope, span }] },
                span,
            );
            touched.push(owner);
        }
        self.expr_ty.resize(arena.exprs.len(), NO_TY);
        self.expr_has_err.resize(arena.exprs.len(), false);
        touched
    }
}

enum IterProbe {
    Pending,
    PairMismatch(TyId),
    Ready(Option<TyId>, TyId),
}
