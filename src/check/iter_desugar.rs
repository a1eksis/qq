use super::{collect::*, fx::*, *};

// Wait for call resolution before moving any operand into the loop scope.
enum TempSource {
    AsStr(ExprId, ExprId),
    DirectArg(ExprId),
}

fn temporary_source(arena: &Arena, iter: ExprId) -> Option<TempSource> {
    let Expr::Call { args, .. } = arena.get_expr(iter).0 else { return None };
    let first = args.first()?.value;
    if let Expr::Call { callee, args, type_args } = arena.get_expr(first).0
        && let Expr::Field { base, name } = arena.get_expr(*callee).0
        && name == "as_str" && args.is_empty() && type_args.is_empty()
    {
        let producer = match *arena.get_expr(*base).0 { Expr::Try(e) => e, _ => *base };
        if matches!(arena.get_expr(producer).0, Expr::Call { .. }) {
            return Some(TempSource::AsStr(*callee, *base));
        }
    }
    let producer = match *arena.get_expr(first).0 { Expr::Try(e) => e, _ => first };
    matches!(arena.get_expr(producer).0, Expr::Call { .. } | Expr::FStr(_)).then_some(TempSource::DirectArg(first))
}

fn is_temp_container(arena: &Arena, id: ExprId) -> bool {
    let mut cur = id;
    while let Expr::Try(e) | Expr::Cast { inner: e, .. } = arena.get_expr(cur).0 { cur = *e; }
    matches!(arena.get_expr(cur).0,
        Expr::Call { .. } | Expr::ArrayLit(_) | Expr::StructLit { .. } | Expr::FStr(_)
        | Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Trust { .. }
        | Expr::Catch { .. } | Expr::Coalesce { .. })
}

pub(super) enum IterRewrite {
    Structural(bool),
    Indexed(Vec<IterOwner>),
}

// A computed owner is acquired before its projection's indices and bounds.
// A branch acquires it only when selected. Named sources stay borrowed.
pub(super) struct IterOwner {
    value: ExprId,
    parent: Option<ExprId>,
    arm: Option<StmtId>,
    fallback: Option<ExprId>,
}

fn scope_loop(arena: &mut Arena, sid: StmtId, body: Vec<StmtId>, span: Span) {
    let scrut = arena.expr(Expr::Int(0), span);
    let arms = vec![MatchArm { pat: Pattern::Wild, body, span }];
    arena.stmts[sid.0 as usize].0 = Stmt::Match { scrut, arms };
}

fn named_iter_place(checker: &Checker<'_>, a: &Arena, id: ExprId) -> bool {
    match a.get_expr(id).0 {
        Expr::Ident(_) => true,
        Expr::Field { base, .. } if matches!(checker.expr_res.get(&id), Some(ExprRes::FieldAccess(..))) => named_iter_place(checker, a, *base),
        _ => false,
    }
}

// An inner break must never be retargeted to the synthetic loop.
fn named_fallback(checker: &Checker<'_>, a: &Arena, expr: &Expr) -> Option<ExprId> {
    let (call, fallback) = match expr {
        Expr::Catch { inner, arms, .. } => {
            let [CatchArm { bind: None, body, .. }] = arms.as_slice() else { return None };
            let [s] = body.as_slice() else { return None };
            let Stmt::Expr(rhs) = *a.get_stmt(*s).0 else { return None };
            (*inner, rhs)
        }
        Expr::Coalesce { lhs, rhs } if checker.types.is_opt(checker.expr_ty[lhs.0 as usize]) => (*lhs, *rhs),
        _ => return None,
    };
    let Expr::Call { callee, args, .. } = a.get_expr(call).0 else { return None };
    (named_iter_place(checker, a, fallback) && !fstr::may_exit(a, *callee)
        && !args.iter().any(|x| fstr::may_exit(a, x.value))).then_some(fallback)
}

// A failed acquisition breaks before the assignment. Only success arms the
// owner's cleanup, and the original named fallback is read only on failure.
fn bind_fallback(a: &mut Arena, id: ExprId, field: Option<ExprId>, fallback: ExprId, name: String, span: Span) {
    let exit = a.stmt(Stmt::Break, span);
    let init = match a.get_expr(id).0.clone() {
        Expr::Catch { inner, mut arms, propagate } => {
            arms[0].body = vec![exit];
            Expr::Catch { inner, arms, propagate }
        }
        Expr::Coalesce { lhs, .. } => {
            let v = a.expr(Expr::Ident("$v".into()), span);
            let then_body = vec![a.stmt(Stmt::Expr(v), span)];
            Expr::IfExpr { cond_bind: Some("$v".into()), cond: lhs, then_body, elifs: vec![], else_body: vec![exit] }
        }
        _ => unreachable!(),
    };
    let init = a.expr(init, span);
    let mut body = Vec::with_capacity(3);
    let owner = bind_local(a, &mut body, name, init, span);
    let mut setup = Vec::with_capacity(3);
    let flag = format!("__acquired${}", id.0);
    let no = a.expr(Expr::Bool(false), span);
    let ready = bind_local(a, &mut setup, flag.clone(), no, span);
    let yes = a.expr(Expr::Bool(true), span);
    bind_local(a, &mut body, flag, yes, span);
    // Both exits break so a by-value argument is consumed exactly once.
    body.push(a.stmt(Stmt::Break, span));
    let cond = a.expr(Expr::Bool(true), span);
    setup.push(a.stmt(Stmt::While { bind: None, cond, invs: vec![], body }, span));
    setup.push(a.stmt(Stmt::Expr(ready), span));
    let arms = vec![MatchArm { pat: Pattern::Wild, body: setup, span }];
    let scrut = a.expr(Expr::Int(0), span);
    let cond = a.expr(Expr::MatchExpr { scrut, arms }, span);
    let mut project = |base| {
        let value = if let Some(p) = field && let Expr::Field { name, .. } = a.get_expr(p).0 {
            a.expr(Expr::Field { base, name: name.clone() }, a.get_expr(p).1)
        } else { base };
        vec![a.stmt(Stmt::Expr(value), span)]
    };
    let then_body = project(owner);
    let else_body = project(fallback);
    a.exprs[field.unwrap_or(id).0 as usize].0 = Expr::IfExpr { cond_bind: None, cond, then_body, elifs: vec![], else_body };
}

fn bind_iter_owner(arena: &mut Arena, scope: &mut Vec<StmtId>, source: IterOwner, ty: TyId, iter: &mut ExprId) {
    let IterOwner { value, parent, arm, fallback } = source;
    let span = arena.get_expr(value).1;
    let name = format!("__source$iter{}", value.0);
    let mut body = Vec::new();
    let read = if arm.is_some() || fallback.is_some() {
        let ty = TypeExpr::Named(format!("__rf${}", ty.0));
        scope.push(arena.stmt(Stmt::DeclVar { name: name.clone(), ty: Some(ty), value: None }, span));
        if let Some(rhs) = fallback { return bind_fallback(arena, value, parent, rhs, name, span); }
        bind_local(arena, &mut body, name, value, span)
    } else {
        bind_local(arena, scope, name, value, span)
    };
    if let Some(id) = parent {
        match &mut arena.exprs[id.0 as usize].0 {
            Expr::Field { base, .. } | Expr::Slice { base, .. } | Expr::Index { base, .. }
            | Expr::Cast { inner: base, .. } => *base = read,
            _ => unreachable!(),
        }
    }
    if let Some(id) = arm {
        // Return the complete projection so its base stays a place.
        let Stmt::Expr(tail) = *arena.get_stmt(id).0 else { unreachable!() };
        body.push(arena.stmt(Stmt::Expr(if parent.is_some() { tail } else { read }), span));
        let scrut = arena.expr(Expr::Int(0), span);
        let arms = vec![MatchArm { pat: Pattern::Wild, body, span }];
        let result = arena.expr(Expr::MatchExpr { scrut, arms }, span);
        arena.stmts[id.0 as usize].0 = Stmt::Expr(result);
    } else if parent.is_none() {
        *iter = read;
    }
}

fn bind_local(arena: &mut Arena, body: &mut Vec<StmtId>, name: String, value: ExprId, span: Span) -> ExprId {
    let target = arena.expr(Expr::Ident(name.clone()), span);
    body.push(arena.stmt(Stmt::Assign { target, op: AssignOp::Set, value }, span));
    arena.expr(Expr::Ident(name), span)
}

impl Checker<'_> {
    pub(super) fn vec_lit_elem(&self, ty: TyId) -> Option<TyId> {
        let (sid, is_ptr, et) = self.vec_buf_elem(ty)?;
        if is_ptr { return None; }
        let si = &self.types.structs[sid.0 as usize];
        let is_vec = si.generic_origin.as_ref().is_some_and(|(_, n, _)| n == "Vec");
        (is_vec && self.mod_names.contains_key("std/vec")).then_some(et)
    }

    // Return true only for an unprojected owner. When all arms produce
    // owners, one unconditional binding can hold the whole result.
    fn iter_arm(&mut self, a: &Arena, body: &[StmtId], out: &mut Vec<IterOwner>) -> bool {
        let Some(&tail) = body.last() else { return false };
        match *a.get_stmt(tail).0 {
            Stmt::Expr(id) => self.iter_sources(a, id, Some(tail), out),
            Stmt::Return(_) | Stmt::Fail(_) | Stmt::Break | Stmt::Continue => true,
            _ => false,
        }
    }

    fn iter_sources(&mut self, a: &Arena, mut id: ExprId, arm: Option<StmtId>, out: &mut Vec<IterOwner>) -> bool {
        let mut parent = None;
        loop {
            let ty = self.expr_ty[id.0 as usize];
            if ty == NO_TY || ty == self.types.error || matches!(self.types.get(ty), Ty::Ptr { .. }) { return false; }
            let mark = out.len();
            let (site, base) = match a.get_expr(id).0 {
                Expr::Slice { base, .. } | Expr::Index { base, .. } | Expr::Field { base, .. } => (id, *base),
                Expr::Cast { inner, .. } => (id, *inner),
                Expr::Call { callee, args, .. } if self.types.is_slice_like(ty)
                    && matches!(self.expr_res.get(&id), Some(ExprRes::MethodCall { .. })) => {
                    let Expr::Field { base, name } = a.get_expr(*callee).0 else { return false };
                    let bt = self.expr_ty[base.0 as usize];
                    let custom_view = match self.expr_res.get(&id) {
                        Some(ExprRes::MethodCall { func, .. }) =>
                            iter_view::method_returns_self_view(self, a, *func, &mut Vec::new()),
                        _ => false,
                    };
                    if !custom_view && (!args.is_empty() || !matches!(name.as_str(), "as_str" | "as_slice") || bt == NO_TY || self.vec_buf_elem(bt).is_none()) { return false; }
                    if custom_view && (bt == NO_TY || !self.has_close(bt)) { return false; }
                    (*callee, *base)
                }
                Expr::Try(inner) if self.types.is_slice_like(ty) => {
                    let Expr::Call { callee, .. } = a.get_expr(*inner).0 else { return false };
                    let Some(ExprRes::MethodCall { func, .. }) = self.expr_res.get(inner) else { return false };
                    let func = *func;
                    let Expr::Field { base, .. } = a.get_expr(*callee).0 else { return false };
                    let bt = self.expr_ty[base.0 as usize];
                    if bt == NO_TY || !self.has_close(bt)
                        || !iter_view::method_returns_optional_self_view(self, a, func, &mut Vec::new()) { return false; }
                    (*callee, *base)
                }
                expr => {
                    if let Some(rhs) = named_fallback(self, a, expr) && self.has_close(ty) {
                        let field = parent.filter(|p| matches!(self.expr_res.get(p), Some(ExprRes::FieldAccess(..))));
                        out.push(IterOwner { value: id, parent: field, arm: None, fallback: Some(rhs) });
                        return false;
                    }
                    let fresh = match expr {
                        Expr::IfExpr { then_body, elifs, else_body, .. } => {
                            let mut all = self.iter_arm(a, then_body, out);
                            for (_, _, b) in elifs { all &= self.iter_arm(a, b, out); }
                            all & self.iter_arm(a, else_body, out)
                        }
                        Expr::MatchExpr { arms, .. } => {
                            let mut all = true;
                            for branch in arms { all &= self.iter_arm(a, &branch.body, out); }
                            all
                        }
                        Expr::Trust { body, .. } => self.iter_arm(a, body, out),
                        Expr::Catch { inner, arms, .. } if matches!(a.get_expr(*inner).0, Expr::Call { .. }) => {
                            let mut all = true;
                            for branch in arms { all &= self.iter_arm(a, &branch.body, out); }
                            all
                        }
                        Expr::Coalesce { lhs, rhs } => {
                            // Neither operand may be hoisted past the optional test.
                            let all = self.iter_sources(a, *lhs, None, out) && self.iter_sources(a, *rhs, None, out);
                            out.truncate(mark);
                            all
                        }
                        Expr::Try(inner) => matches!(a.get_expr(*inner).0, Expr::Call { .. }),
                        Expr::Call { .. } | Expr::ArrayLit(_) | Expr::StructLit { .. } | Expr::FStr(_) => true,
                        _ => false,
                    };
                    if !fresh || !self.has_close(ty) { return false; }
                    out.truncate(mark);
                    out.push(IterOwner { value: id, parent, arm, fallback: None });
                    return parent.is_none();
                }
            };
            parent = Some(site);
            id = base;
        }
    }

    pub(super) fn check_for_iter(&mut self, arena: &Arena, ctx: &mut FnCtx, sid: StmtId, span: Span) {
        let Stmt::ForIter { idx_var, var, iter, filter, invs, body } = arena.get_stmt(sid).0 else { return };
        let (idx_var, iter, filter) = (idx_var.as_deref(), *iter, *filter);
        let before = self.diags.items.len();
        let it = self.check_expr(arena, ctx, iter, None);
        let elem = self.vec_buf_elem(it).map(|x| x.2)
            .or_else(|| self.types.elem_ty(it).filter(|_| !matches!(self.types.get(it), Ty::Ptr { .. })));
        if let Some(et) = elem {
            if ctx.report && !ctx.in_probe && self.diags.items.len() == before {
                let mut sources = Vec::new();
                self.iter_sources(arena, iter, None, &mut sources);
                if !sources.is_empty() && !self.pending_iter_desugar.iter().any(|x| x.0 == sid) {
                    self.pending_iter_desugar.push((sid, ctx.fn_id, IterRewrite::Indexed(sources)));
                }
            }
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
                IterProbe::Ready(first_ty, elem_ty, via_iter) => {
                    if !ctx.in_probe && (ctx.report || (!via_iter && temporary_source(arena, iter).is_none()))
                        && !self.pending_iter_desugar.iter().any(|&(s, _, _)| s == sid) {
                        self.pending_iter_desugar.push((sid, ctx.fn_id, IterRewrite::Structural(via_iter)));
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

    fn probe_next_iter(&mut self, arena: &Arena, ctx: &FnCtx, it: TyId, want_pair: bool, via_iter: bool, span: Span) -> Option<IterProbe> {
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
            return Some(IterProbe::Ready(None, elem_ty, via_iter));
        }
        if let Ty::Struct(tsid) = *self.types.get(elem_ty) {
            let st = &self.types.structs[tsid.0 as usize];
            if st.name.starts_with("__tup$") && st.fields.len() == 2 {
                return Some(IterProbe::Ready(Some(st.fields[0].ty), st.fields[1].ty, via_iter));
            }
        }
        Some(IterProbe::PairMismatch(ret))
    }

    fn probe_structural_iter(&mut self, arena: &Arena, ctx: &FnCtx, it: TyId, want_pair: bool, span: Span) -> Option<IterProbe> {
        if let Some(p) = self.probe_next_iter(arena, ctx, it, want_pair, false, span) { return Some(p); }
        let (sid, _) = self.types.source_record(it)?;
        let fid = self.lookup_method(arena, sid, "iter", &[], span, false)?;
        let f = &self.fns[fid.0 as usize];
        if !f.params.is_empty() || f.fallible || !f.errs.is_empty() { return None; }
        let (fmod, fname, ret, ret_inf) = (f.module, f.name.clone(), f.ret, f.ret_inferred);
        if fmod != ctx.module && self.modules[fmod].hides(&self.modules[ctx.module], &fname) { return None; }
        self.record_caller(ctx, fid);
        if ret == self.types.void && ret_inf && !ctx.report { return Some(IterProbe::Pending); }
        self.probe_next_iter(arena, ctx, ret, want_pair, true, span)
    }

    pub(super) fn flush_iter_desugars(&mut self, arena: &mut Arena) -> Vec<Option<FnId>> {
        let mut touched = Vec::new();
        for (eid, et, owner) in std::mem::take(&mut self.pending_vec_lit) {
            let (e, span) = (arena.get_expr(eid).0.clone(), arena.get_expr(eid).1);
            let Expr::ArrayLit(elems) = e else { continue };
            let m = arena.expr(Expr::Ident("std/vec".into()), span);
            let ta = vec![TypeExpr::Named(format!("__rf${}", et.0))];
            if elems.is_empty() {
                let cal = arena.expr(Expr::Field { base: m, name: "new".into() }, span);
                arena.exprs[eid.0 as usize].0 = Expr::Call { callee: cal, type_args: ta, args: Vec::new() };
            } else {
                let cal = arena.expr(Expr::Field { base: m, name: "with_cap".into() }, span);
                let n = arena.expr(Expr::Int(elems.len() as u64), span);
                let init = arena.expr(Expr::Call { callee: cal, type_args: ta, args: vec![CallArg { name: None, value: n }] }, span);
                let mut scope = Vec::with_capacity(elems.len() + 2);
                let nm = format!("__vec${}", eid.0);
                let _ = bind_local(arena, &mut scope, nm.clone(), init, span);
                for el in elems {
                    let esp = arena.get_expr(el).1;
                    let recv = arena.expr(Expr::Ident(nm.clone()), esp);
                    let pf = arena.expr(Expr::Field { base: recv, name: "push".into() }, esp);
                    let pc = arena.expr(Expr::Call { callee: pf, type_args: Vec::new(), args: vec![CallArg { name: None, value: el }] }, esp);
                    scope.push(arena.stmt(Stmt::Expr(pc), esp));
                }
                let ret = arena.expr(Expr::Ident(nm), span);
                scope.push(arena.stmt(Stmt::Expr(ret), span));
                let zero = arena.expr(Expr::Int(0), span);
                arena.exprs[eid.0 as usize].0 = Expr::MatchExpr {
                    scrut: zero,
                    arms: vec![MatchArm { pat: Pattern::Wild, body: scope, span }],
                };
            }
            touched.push(owner);
        }
        for (sid, owner, rewrite) in std::mem::take(&mut self.pending_iter_desugar) {
            let (st, span) = (arena.get_stmt(sid).0.clone(), arena.get_stmt(sid).1);
            let Stmt::ForIter { idx_var, var, iter, filter, invs, body } = st else { continue };
            let mut scope = Vec::with_capacity(3);
            let via_iter = match rewrite {
                IterRewrite::Structural(via_iter) => via_iter,
                IterRewrite::Indexed(sources) => {
                    let mut iter = iter;
                    for source in sources {
                        let ty = self.expr_ty[source.value.0 as usize];
                        if source.fallback.is_some() { self.expr_res.remove(&source.parent.unwrap_or(source.value)); }
                        bind_iter_owner(arena, &mut scope, source, ty, &mut iter);
                    }
                    scope.push(arena.stmt(Stmt::ForIter { idx_var, var, iter, filter, invs, body }, span));
                    scope_loop(arena, sid, scope, span);
                    touched.push(owner);
                    continue;
                }
            };
            let iter_expr = if via_iter {
                let isp = arena.get_expr(iter).1;
                let base = if is_temp_container(arena, iter) && self.expr_ty.get(iter.0 as usize).copied().is_some_and(|t| t != NO_TY && self.has_close(t)) {
                    bind_local(arena, &mut scope, format!("__source${}", sid.0), iter, isp)
                } else { iter };
                let ic = arena.expr(Expr::Field { base, name: "iter".into() }, isp);
                arena.expr(Expr::Call { callee: ic, type_args: Vec::new(), args: Vec::new() }, isp)
            } else {
                // A direct function has no receiver or function value to evaluate first.
                if matches!(self.expr_res.get(&iter), Some(ExprRes::Fn(_))) {
                    match temporary_source(arena, iter) {
                        Some(TempSource::AsStr(field, value))
                            if self.is_ty(value, |ty| matches!(ty, Ty::Struct(s) if self.is_str_buf(*s))) =>
                        {
                            let sp = arena.get_expr(value).1;
                            let local = bind_local(arena, &mut scope, format!("__source${}", sid.0), value, sp);
                            let Expr::Field { base, .. } = &mut arena.exprs[field.0 as usize].0 else { unreachable!() };
                            *base = local;
                        }
                        Some(TempSource::DirectArg(value))
                            if self.is_ty(value, |ty| matches!(ty, Ty::Struct(s) if self.is_str_buf(*s))) =>
                        {
                            let sp = arena.get_expr(value).1;
                            let local = bind_local(arena, &mut scope, format!("__source${}", sid.0), value, sp);
                            let Expr::Call { args, .. } = &mut arena.exprs[iter.0 as usize].0 else { unreachable!() };
                            args[0].value = local;
                        }
                        _ => {}
                    }
                }
                iter
            };
            let it_recv = bind_local(arena, &mut scope, format!("__iter${}", sid.0), iter_expr, span);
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
            scope_loop(arena, sid, scope, span);
            touched.push(owner);
        }
        if !touched.is_empty() {
            self.expr_ty.resize(arena.exprs.len(), NO_TY);
            self.expr_has_err.resize(arena.exprs.len(), false);
        }
        touched
    }
}

enum IterProbe {
    Pending,
    PairMismatch(TyId),
    Ready(Option<TyId>, TyId, bool),
}
