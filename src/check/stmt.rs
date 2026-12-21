use super::{collect::*, fx::*, sigs::emit_insert, *};

pub(super) struct IfParts<'b> {
    pub cond_bind: &'b Option<String>,
    pub cond: ExprId,
    pub then_body: &'b [StmtId],
    pub elifs: &'b [(Option<String>, ExprId, Vec<StmtId>)],
    pub else_body: &'b [StmtId],
}

impl Checker<'_> {
    pub(super) fn check_bodies_report(&mut self, arena: &mut Arena, ctx: &mut FnCtx) {
        for gi in 0..self.globals.len() {
            self.check_global_init(arena, ctx, gi, true);
            self.flush_pending_mono(arena);
        }
        self.check_extern_contracts(arena, ctx, true);
        let mut i = 0;
        while i < self.fn_bodies.len() {
            self.check_fn(arena, ctx, i, true);
            self.flush_pending_mono(arena);
            i += 1;
        }
    }

    pub(super) fn check_fn(&mut self, arena: &Arena, ctx: &mut FnCtx, bi: usize, report: bool) -> bool {
        let (fid, mi) = (self.fn_bodies[bi].0, self.fn_bodies[bi].1);
        // Structural cleanup has resolved edges but no source body to re-check.
        if self.drops.helpers.contains_key(&fid) { return false; }
        let reqs = std::mem::take(&mut self.fn_bodies[bi].2);
        let ens = std::mem::take(&mut self.fn_bodies[bi].3);
        let body = std::mem::take(&mut self.fn_bodies[bi].4);
        let fi = fid.0 as usize;
        let (recv, recv_enum, old_ret, ret_inferred, has_exp_errs, decl_eff, sig_span) = {
            let s = &self.fns[fi];
            (s.recv, s.recv_enum, s.ret, s.ret_inferred, s.errs_explicit.is_some(), s.declared_effects, s.span)
        };
        let prev_mono = self.mono_depth;
        self.mono_depth = u32::from(self.fn_mono_depth.get(&fid).copied().unwrap_or(0));
        if !report { self.eff_callees[fi].clear(); }
        ctx.reset(Some(fid), mi, recv, report);
        ctx.recv_enum = recv_enum;
        ctx.declares_mem = decl_eff.0 & Effects::MEM.0 != 0;
        if !self.fns[fi].defaults.is_empty() { self.check_fn_defaults(arena, fi, report); }
        if let Some(sid) = recv { let t = self.types.intern(Ty::Struct(sid)); let pt = self.types.ptr(false, t); ctx.bind("self", pt, BindingKind::Receiver); }
        else if let Some(eid) = recv_enum { let t = self.types.intern(Ty::Enum(eid)); let pt = self.types.ptr(false, t); ctx.bind("self", pt, BindingKind::Receiver); }
        let nparams = self.fns[fi].params.len();
        for pi in 0..nparams {
            let (pt, uf) = (self.fns[fi].params[pi].1, self.fns[fi].params[pi].2);
            let kind = self.closure_bounds.inferred.get(&(fid, pi)).copied().map_or(BindingKind::Local, BindingKind::Closure);
            ctx.bind(&self.fns[fi].params[pi].0, pt, kind);
            if uf && let Some((s, _)) = self.types.source_record(pt) {
                ctx.withs.push((self.fns[fi].params[pi].0.clone(), s));
            }
        }
        if !self.fn_type_subst.is_empty() && let Some(s) = self.fn_type_subst.get(&fid) {
            ctx.type_subst.clone_from(s);
        }
        if !self.fn_captures.is_empty() && let Some(cs) = self.fn_captures.get(&fid) {
            ctx.captures.clone_from(cs);
        }
        for &r in &reqs { self.check_cond(arena, ctx, r, None, None); }

        let before = self.diags.items.len();
        ctx.in_inf_ret_tail = ret_inferred;
        let tail_ty = self.check_block(arena, ctx, &body, (!ret_inferred && old_ret != self.types.void).then_some(old_ret));
        ctx.in_inf_ret_tail = false;
        self.closure_return(arena, ctx, tail_ty, &body, None);
        if ret_inferred {
            if !report && !ctx.value_return && tail_ty == self.types.void { self.callbacks.observe_tail(fi, arena, &body); }
            if tail_ty != self.types.void && tail_ty != self.types.error {
                let sp = body.last().map_or(sig_span, |&s| arena.get_stmt(s).1);
                self.merge_inferred_ret(ctx, tail_ty, body.last().copied(), arena, sp);
            }
            if let Some(rt) = ctx.inferred_ret && rt != self.types.error { self.fns[fi].ret = rt; }
        } else if old_ret != self.types.void && tail_ty != self.types.void && let Some(&last) = body.last() {
            self.check_tail_compat(arena, ctx, &body, tail_ty, old_ret, arena.get_stmt(last).1);
        }
        let ret = self.fns[fi].ret;
        // Infer before diagnosing an empty return, even if it precedes the first value.
        if let Some(span) = ctx.empty_return && ret != self.types.void && ret != self.types.error && self.diags.items.len() == before {
            self.diags.error("E116", span, format!("missing return value of type '{}'", self.types.display(ret)));
        }
        // A partial match may default to zero only if that will not fabricate an owner.
        // A void tail must always transfer control instead of falling through.
        if report && ret != self.types.void && ret != self.types.error && self.diags.items.len() == before
            && !self.block_exits(arena, &body, tail_ty != self.types.void)
            && (tail_ty == self.types.void || self.check_nonnull_ty(ret) || self.zero_closes(ret, &mut Vec::new())) {
            let name = self.fns[fi].display_name(&self.types);
            self.diags.error("E116", sig_span, format!("function '{name}' must return a value on all paths"));
        }

        if !ens.is_empty() {
            let final_ret = self.fns[fi].ret;
            if final_ret != self.types.void { ctx.define("ret", final_ret); }
            for &e in &ens { self.check_cond(arena, ctx, e, None, None); }
        }

        (self.fn_bodies[bi].2, self.fn_bodies[bi].3, self.fn_bodies[bi].4) = (reqs, ens, body);
        self.mono_depth = prev_mono;
        self.set_fn_effects(fi, ctx.used_effects, ctx.drop_effects);
        (self.fns[fi].has_trust, self.fns[fi].has_arena_trust, self.fns[fi].trust_blocks) = (ctx.trust_blocks > 0, ctx.has_arena_trust, ctx.trust_blocks);
        self.fns[fi].sole_write = ctx.sole_write;
        let mut changed = self.fns[fi].ret != old_ret;
        if !has_exp_errs {
            if !ctx.raised_errs.is_empty() { self.fns[fi].fallible = true; }
            if self.fns[fi].errs != ctx.raised_errs {
                self.fns[fi].errs.clear();
                self.fns[fi].errs.append(&mut ctx.raised_errs);
                changed = true;
            }
        } else if report && let Some(allowed) = self.fns[fi].errs_explicit.as_ref() {
            let missing: Vec<_> = ctx.raised_errs.difference(allowed).map(String::as_str).collect();
            if !missing.is_empty() {
                let tags = missing.join("|");
                let msg = format!("function '{}' raises undeclared error(s): {tags}", self.fns[fi].display_name(&self.types));
                if self.excluded.get(&fid).is_some_and(|set| missing.iter().any(|t| set.contains(*t))) {
                    self.diags.error("E104", sig_span, msg);
                } else {
                    let at = self.header_ends.get(fi).map_or(0, |h| h.0);
                    emit_insert(self.sm, self.diags, "E104", sig_span, msg, at, &format!("|{tags}"));
                }
            }
        }

        changed
    }

    pub(super) fn check_block(&mut self, arena: &Arena, ctx: &mut FnCtx, stmts: &[StmtId], tail_exp: Option<TyId>) -> TyId {
        let (saved_withs, saved_inf, saved_mode) = (ctx.withs.len(), ctx.in_inf_ret_tail, ctx.tail_mode);
        let mut last = self.types.void;
        for (i, &sid) in stmts.iter().enumerate() {
            let is_t = i + 1 == stmts.len();
            ctx.in_inf_ret_tail = saved_inf && is_t;
            ctx.tail_mode = if !is_t { MODE_VAL } else if tail_exp.is_none() { saved_mode | super::expr::MODE_PEER } else { saved_mode };
            last = self.check_stmt(arena, ctx, sid, is_t.then_some(tail_exp).flatten());
            if is_t && (saved_inf || tail_exp.is_some() || ctx.discard_tail) && matches!(self.types.get(last), Ty::Closure { .. }) { self.closure_tail(arena, ctx, sid, last, tail_exp.is_none()); }
        }
        ctx.withs.truncate(saved_withs); (ctx.in_inf_ret_tail, ctx.tail_mode) = (saved_inf, saved_mode);
        last
    }

    fn check_fail(&mut self, ctx: &mut FnCtx, tag: &str, span: Span) {
        if ctx.in_defer && ctx.report { self.diags.error("E116", span, "'fail' cannot exit a 'defer' block"); }
        self.register_tag_checked(tag, span, ctx.report);
        if !ctx.raised_errs.contains(tag) { ctx.raised_errs.insert(tag.into()); }
    }

    pub(super) fn check_cond(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, bind: Option<&str>, exp: Option<TyId>) -> TyId {
        let hint = if bind == Some("$v") { exp.map(|t| self.types.opt(t)) } else { None };
        let t = self.check_expr(arena, ctx, id, hint);
        if !ctx.report || t == self.types.error { return t; }
        let msg = match bind {
            None if t != self.types.bool_ => format!("condition must have type 'bool', got '{}'", self.types.display(t)),
            Some("$v") if !self.types.is_opt(t) => "binding with 'else' requires an optional".into(),
            Some(_) if !self.types.is_opt(t) && (!self.types.is_scalar(t) || self.types.is_float(t) || t == self.types.void) =>
                "condition binding requires an optional or non-floating scalar".into(),
            _ => return t,
        };
        self.diags.error("E116", arena.get_expr(id).1, msg);
        t
    }

    // Check breaks during the normal walk, including guards and expressions.
    fn check_loop_body(&mut self, arena: &Arena, ctx: &mut FnCtx, filter: Option<ExprId>, invs: &[ExprId], body: &[StmtId]) -> bool {
        for &e in filter.iter().chain(invs) { self.check_cond(arena, ctx, e, None, None); }
        let outer = std::mem::take(&mut self.loop_break);
        ctx.loop_depth += 1;
        self.check_block(arena, ctx, body, None);
        ctx.loop_depth -= 1;
        ctx.pop_scope();
        std::mem::replace(&mut self.loop_break, outer)
    }

    fn check_stmt(&mut self, arena: &Arena, ctx: &mut FnCtx, sid: StmtId, tail_exp: Option<TyId>) -> TyId {
        let (st, span) = arena.get_stmt(sid);
        if ctx.tail_mode & MODE_CAUGHT != 0 && !matches!(st, Stmt::Expr(_) | Stmt::If { .. } | Stmt::Match { .. } | Stmt::Trust { .. }) { ctx.tail_mode &= !MODE_CAUGHT; }
        match st {
            Stmt::Expr(e) => {
                let discard = ctx.discard_tail || (tail_exp.is_none() && !ctx.in_inf_ret_tail);
                let m = if discard { MODE_STMT | (ctx.tail_mode & MODE_CAUGHT) } else { ctx.tail_mode };
                let t = self.check_expr_inner(arena, ctx, *e, tail_exp, m);
                let Some(exp) = tail_exp.filter(|_| t != self.types.void && t != self.types.error) else { return t };
                let inner = self.types.unwrap_opts(exp);
                if self.types.is_iface(inner) && t != exp && t != inner {
                    self.check_compat_expr(arena, ctx, *e, t, exp, span);
                    return inner;
                }
                if !self.types.can_widen(t, exp) && self.fits_result(arena, *e, t, inner) { return inner; }
                return t;
            }
            Stmt::DeclVar { name, ty, value } => {
                let vt = self.resolve_type_ctx(ctx, ty, span);
                if ctx.report && vt == self.types.void { self.diags.error("E116", span, "local cannot have type void"); }
                if let Some(v) = value {
                    self.check_initializer(arena, ctx, *v, Some(vt), span);
                } else if self.ty_has_no_empty(ctx.module, vt, &mut Vec::new()) {
                    ctx.used_effects = ctx.used_effects.union(Effects::MEM);
                }
                ctx.bind(name, vt, self.fn_value_kind(arena, ctx, *value, vt));
                if ctx.report { self.stmt_var_ty.insert(sid, vt); }
            }
            Stmt::Assign { target, op, value } => self.check_assign(arena, ctx, *target, *op, *value, span),
            Stmt::IncDec { target, .. } => {
                let before = self.diags.items.len();
                let tt = self.check_expr(arena, ctx, *target, None);
                self.check_std_field_write(arena, ctx, *target);
                if matches!(self.types.get(tt), Ty::Ptr { .. }) { ctx.used_effects = ctx.used_effects.union(Effects::MEM); }
                self.check_mutation(arena, ctx, *target, span);
                self.check_operands(ctx, &[tt], span, before, false);
            }
            Stmt::Return(val) => self.check_return_val(arena, ctx, *val, span),
            Stmt::Fail(tag) => self.check_fail(ctx, tag, span),
            Stmt::Guard { cond, action } => {
                self.check_cond(arena, ctx, *cond, None, None);
                match action {
                    GuardAction::Fail(tag) => self.check_fail(ctx, tag, span),
                    GuardAction::Return(v) => self.check_return_val(arena, ctx, *v, span),
                    GuardAction::Break | GuardAction::Continue if ctx.report && ctx.loop_depth == 0 => {
                        if ctx.in_defer { self.diags.error("E116", span, "'break'/'continue' cannot exit a 'defer' block"); }
                        else { self.diags.error("E119", span, "'break'/'continue' used outside of a loop"); }
                    }
                    GuardAction::Break => self.loop_break = true,
                    GuardAction::Continue => {}
                }
            }
            Stmt::Break | Stmt::Continue => {
                if matches!(st, Stmt::Break) { self.loop_break = true; }
                if ctx.report && ctx.loop_depth == 0 {
                    let kw = if matches!(st, Stmt::Break) { "break" } else { "continue" };
                    if ctx.in_defer { self.diags.error("E116", span, format!("'{kw}' cannot exit a 'defer' block")); }
                    else { self.diags.error("E119", span, format!("'{kw}' used outside of a loop")); }
                }
            }
            Stmt::If { cond_bind, cond, then_body, elifs, else_body } => {
                let parts = IfParts { cond_bind, cond: *cond, then_body, elifs, else_body };
                return self.check_if(arena, ctx, &parts, tail_exp, Some(sid));
            }
            Stmt::While { bind, cond, invs, body } => {
                let ct = self.check_cond(arena, ctx, *cond, bind.as_deref(), None);
                ctx.push_scope();
                if let Some(bn) = bind {
                    let bt = self.types.unwrap_opt(ct).unwrap_or(ct);
                    ctx.define(bn, bt);
                    if ctx.report { self.stmt_var_ty.insert(sid, bt); }
                }
                let breaks = self.check_loop_body(arena, ctx, None, invs, body);
                if !breaks && matches!(arena.get_expr(*cond).0, Expr::Bool(true)) { self.forever_loops.insert(sid); }
            }
            Stmt::ForRange { var, start, end, filter, invs, body, .. } => {
                self.bind_range(arena, ctx, var, *start, *end);
                if ctx.report { self.stmt_var_ty.insert(sid, self.types.u64_); }
                self.check_loop_body(arena, ctx, *filter, invs, body);
            }
            Stmt::ForIter { idx_var, var, iter, filter, invs, body } => {
                let before = self.diags.items.len();
                let it = self.check_expr(arena, ctx, *iter, None);
                let elem = self.vec_buf_elem(it).map(|x| x.2).or_else(|| self.types.elem_ty(it).filter(|_| !matches!(self.types.get(it), Ty::Ptr { .. })));
                if ctx.report && elem.is_none() && it != self.types.error && self.diags.items.len() == before {
                    self.diags.error("E116", arena.get_expr(*iter).1, format!("cannot iterate over value of type '{}'", self.types.display(it)));
                }
                let et = elem.unwrap_or_else(|| self.failed_projection(ctx, it));
                ctx.push_scope();
                if let Some(iv) = idx_var { ctx.bind(iv, self.types.u64_, BindingKind::Loop { fits_int: false }); }
                ctx.bind(var, et, BindingKind::Loop { fits_int: false });
                if ctx.report { self.stmt_var_ty.insert(sid, et); }
                self.check_loop_body(arena, ctx, *filter, invs, body);
            }
            Stmt::Match { scrut, arms } => return self.check_match(arena, ctx, *scrut, arms, tail_exp, false),
            Stmt::Trust { is_arena, body } => return self.check_trust_block(arena, ctx, *is_arena, body, tail_exp),
            Stmt::Defer(body) => {
                let (saved_l, saved_d) = (ctx.loop_depth, ctx.in_defer);
                (ctx.loop_depth, ctx.in_defer) = (0, true);
                ctx.push_scope();
                self.check_block(arena, ctx, body, None);
                ctx.pop_scope();
                (ctx.loop_depth, ctx.in_defer) = (saved_l, saved_d);
            }
            Stmt::With(e) => {
                let et = self.check_expr(arena, ctx, *e, None);
                if let Some((s, _)) = self.types.source_record(et) {
                    let key = format!("__with_{}_{}", s.0, sid.0);
                    ctx.define(&key, et);
                    if ctx.report { self.stmt_with_key.insert(sid, (key.clone(), s)); }
                    ctx.withs.push((key, s));
                } else if ctx.report && et != self.types.error {
                    self.diags.error("E110", span, format!("'with' expects a struct or pointer to struct, got '{}'", self.types.display(et)));
                }
            }
            Stmt::UseBind { name, value } => {
                let vt = self.check_expr(arena, ctx, *value, None);
                ctx.define(name, vt);
                if ctx.report { self.stmt_var_ty.insert(sid, vt); }
                let inn = match *self.types.get(vt) { Ty::Ptr { inner, .. } => inner, _ => vt };
                if let Some(cf) = self.lookup_close_fn(inn, span, ctx.report) {
                    if ctx.report {
                        if matches!(self.types.get(vt), Ty::Ptr { is_const: true, .. }) {
                            self.diags.error("E114", span, "'use' cannot close through a const pointer");
                        }
                        self.stmt_close.insert(sid, cf);
                    }
                    self.apply_close(ctx, cf, span, false);
                }
            }
            Stmt::Unpack { names, value } => self.check_unpack(arena, ctx, names, *value, span),
        }
        self.types.void
    }

    fn check_assign(&mut self, arena: &Arena, ctx: &mut FnCtx, target: ExprId, op: AssignOp, value: ExprId, span: Span) {
        if matches!(op, AssignOp::Div | AssignOp::Rem) { ctx.used_effects = ctx.used_effects.union(Effects::DIV); }
        let before = self.diags.items.len();
        let existing_ty = if let (Expr::Ident(name), _) = arena.get_expr(target) {
            if name == "_" {
                self.check_expr_inner(arena, ctx, value, None, MODE_DISCARD);
                return;
            }
            if let Some(t) = ctx.lookup(name) {
                if ctx.report { self.expr_res.insert(target, ExprRes::Local(name.clone())); }
                Some(t)
            } else if let Some((ci, t, is_s)) = ctx.lookup_capture(name) {
                if ctx.report { self.expr_res.insert(target, ExprRes::Capture(ci, is_s)); }
                Some(t)
            } else if let Some(im) = self.lookup_implicit_field(ctx, name) {
                let t = self.implicit_field_ty(im);
                self.check_implicit_std_ptr(ctx, im, t);
                if ctx.report { self.expr_res.insert(target, self.implicit_to_res(ctx, im)); }
                Some(t)
            } else if let Some(&gid) = self.global_map[ctx.module].get(name) {
                ctx.used_effects = ctx.used_effects.union(Effects::MEM);
                if ctx.report { self.expr_res.insert(target, ExprRes::Global(gid)); }
                Some(self.globals[gid.0 as usize].ty)
            } else if self.consts[ctx.module].contains_key(name) {
                if ctx.report { self.diags.error("E114", span, format!("cannot assign to constant '{name}'")); }
                self.check_expr(arena, ctx, value, None);
                return;
            } else if let Some(res) = self.check_assign_const_or_import(ctx, target, name, span) {
                match res { Ok(t) => Some(t), Err(()) => { self.check_expr(arena, ctx, value, None); return; } }
            } else {
                if op != AssignOp::Set {
                    if ctx.report { self.diags.error("E106", span, format!("cannot compound-assign undeclared '{name}'")); }
                    self.check_expr(arena, ctx, value, None);
                    return;
                }
                let vt = self.check_expr(arena, ctx, value, None);
                let vt = if vt == self.types.void { self.value_error(ctx, arena.get_expr(value).1) } else { vt };
                ctx.bind(name, vt, self.binding_kind(arena, ctx, value, vt));
                self.expr_ty[target.0 as usize] = vt;
                if ctx.report { self.expr_res.insert(target, ExprRes::Local(name.clone())); }
                return;
            }
        } else { Some(self.check_expr(arena, ctx, target, None)) };
        let Some(tt) = existing_ty else { return };
        self.expr_ty[target.0 as usize] = tt;
        self.check_std_field_write(arena, ctx, target);
        self.check_ptr_assign(ctx, tt, op, span);
        self.check_mutation(arena, ctx, target, span);
        let is_ptr_addsub = matches!(self.types.get(tt), Ty::Ptr { .. }) && matches!(op, AssignOp::Add | AssignOp::Sub);
        let rhs_exp = if is_ptr_addsub { self.types.u64_ } else if op == AssignOp::QQ { self.types.unwrap_opt(tt).unwrap_or(tt) } else { tt };
        let vt = self.check_expr(arena, ctx, value, Some(rhs_exp));
        if matches!(op, AssignOp::Shl | AssignOp::Shr) || is_ptr_addsub {
            if ctx.report && !self.types.is_float(tt) && vt != self.types.error && !self.types.is_int(vt) {
                let msg = if is_ptr_addsub { "pointer offset must be an integer, got '{}'" } else { "shift count must be an integer, got '{}'" };
                self.diags.error("E116", span, msg.replace("{}", &self.types.display(vt)));
            }
        } else {
            self.closure_assignment(arena, ctx, Some(target), value, vt, rhs_exp);
            self.check_compat_expr(arena, ctx, value, vt, rhs_exp, span);
        }
        if !matches!(op, AssignOp::Set | AssignOp::QQ) { self.check_operands(ctx, &[tt], span, before, false); }
    }

    fn check_return_val(&mut self, arena: &Arena, ctx: &mut FnCtx, val: Option<ExprId>, span: Span) {
        ctx.value_return |= val.is_some();
        if ctx.in_defer && ctx.report { self.diags.error("E116", span, "'return' is not allowed inside a 'defer' block"); }
        let Some(fid) = ctx.fn_id else { return };
        let (ret, ret_inferred) = (self.fns[fid.0 as usize].ret, self.fns[fid.0 as usize].ret_inferred);
        match val {
            Some(v) => {
                let vt = self.check_expr(arena, ctx, v, (!ret_inferred).then_some(ret));
                self.closure_return(arena, ctx, vt, &[], Some(v));
                if ret_inferred {
                    if ctx.report && vt == self.types.void && !self.expr_exits(arena, v, false) { ctx.empty_return.get_or_insert(span); }
                    if vt != self.types.error { self.merge_inferred_ret_expr(arena, ctx, vt, Some(v), span); }
                } else {
                    self.check_compat_expr(arena, ctx, v, vt, ret, span);
                }
            }
            None if ret_inferred && ctx.report => { ctx.empty_return.get_or_insert(span); }
            None if ret != self.types.void && ret != self.types.error && ctx.report => {
                self.diags.error("E116", span, format!("missing return value of type '{}'", self.types.display(ret)));
            }
            None => {}
        }
    }

    pub(super) fn check_value_block(&mut self, arena: &Arena, id: ExprId, ty: TyId) {
        if !self.expr_exits(arena, id, true) && self.zero_closes(ty, &mut Vec::new()) {
            self.diags.error("E116", arena.get_expr(id).1, "owning expression must yield a value on all paths");
        }
    }

    pub(super) fn check_if(&mut self, arena: &Arena, ctx: &mut FnCtx, p: &IfParts<'_>, tail_exp: Option<TyId>, stmt_id: Option<StmtId>) -> TyId {
        let ct = self.check_cond(arena, ctx, p.cond, p.cond_bind.as_deref(), tail_exp);
        ctx.push_scope();
        if let Some(bn) = p.cond_bind {
            let bt = self.types.unwrap_opt(ct).unwrap_or(ct);
            ctx.define(bn, bt);
            if ctx.report && let Some(sid) = stmt_id { self.stmt_var_ty.insert(sid, bt); }
        }
        let req_c = stmt_id.is_none() || tail_exp.is_some_and(|t| t != self.types.void) || ctx.in_inf_ret_tail;
        let strict_void = stmt_id.is_none() || tail_exp.is_some_and(|t| t != self.types.void);
        let mut res = self.check_block(arena, ctx, p.then_body, tail_exp);
        let mut res_ca = self.block_has_const_arr(arena, p.then_body);
        let mut res_div = res == self.types.void && self.stmts_diverge(arena, p.then_body);
        ctx.pop_scope();
        for (eb, ec, ebody) in p.elifs {
            let ect = self.check_cond(arena, ctx, *ec, eb.as_deref(), None);
            ctx.push_scope();
            if let Some(bn) = eb { ctx.define(bn, self.types.unwrap_opt(ect).unwrap_or(ect)); }
            let exp = tail_exp.or_else(|| (req_c && res != self.types.void).then_some(res));
            let et = self.check_block(arena, ctx, ebody, exp);
            ctx.pop_scope();
            (res, res_ca, res_div) = self.unify_arm(arena, ctx, (res, res_ca, res_div), et, ebody, req_c, strict_void, arena.get_expr(*ec).1);
        }
        if p.else_body.is_empty() {
            if ctx.report && stmt_id.is_none() && self.check_nonnull_ty(res) {
                self.diags.error("E116", arena.get_expr(p.cond).1, format!("'if' expression of non-null type '{}' requires an 'else' branch", self.types.display(res)));
            }
            self.types.void
        } else {
            ctx.push_scope();
            let exp = tail_exp.or_else(|| (req_c && res != self.types.void).then_some(res));
            let et = self.check_block(arena, ctx, p.else_body, exp);
            ctx.pop_scope();
            self.unify_arm(arena, ctx, (res, res_ca, res_div), et, p.else_body, req_c, strict_void, arena.get_expr(p.cond).1).0
        }
    }

    pub(super) fn check_extern_contracts(&mut self, arena: &mut Arena, ctx: &mut FnCtx, report: bool) {
        for ei in 0..self.externs.len() {
            if self.externs[ei].reqs.is_empty() && self.externs[ei].ens.is_empty() { continue; }
            let (reqs, ens) = (std::mem::take(&mut self.externs[ei].reqs), std::mem::take(&mut self.externs[ei].ens));
            let (mi, ret) = (self.externs[ei].module, self.externs[ei].ret);
            ctx.reset(None, mi, None, report);
            for (pn, pt) in &self.externs[ei].params { ctx.define(pn, *pt); }
            for &r in &reqs { self.check_cond(arena, ctx, r, None, None); }
            if !ens.is_empty() && ret != self.types.void { ctx.define("ret", ret); }
            for &e in &ens { self.check_cond(arena, ctx, e, None, None); }
            (self.externs[ei].reqs, self.externs[ei].ens) = (reqs, ens);
            self.flush_pending_mono(arena);
        }
    }

    pub(super) fn check_global_init(&mut self, arena: &Arena, ctx: &mut FnCtx, gi: usize, report: bool) -> bool {
        let Some(init) = self.globals[gi].init else { return false };
        let (mi, inferred, gty, sp) = (self.globals[gi].module, self.global_inferred[gi], self.globals[gi].ty, self.globals[gi].span);
        ctx.reset(None, mi, None, report);
        let vt = self.check_expr(arena, ctx, init, (!inferred).then_some(gty));
        if inferred {
            // Preserve pending forward results instead of exposing the initial
            // uint placeholder as a concrete generic argument.
            if !report && vt != gty { self.globals[gi].ty = vt; return true; }
            if report && self.contains_void(vt) { self.value_error(ctx, sp); }
        } else { self.check_compat_expr(arena, ctx, init, vt, gty, sp); }
        if report {
            let bad = Effects(ctx.used_effects.0 & Effects::ENFORCED.0);
            if !bad.is_empty() { self.diags.error("E105", sp, format!("global '{}' initializer performs disallowed effect(s): {}", self.globals[gi].name, bad.format())); }
            if self.freestanding && (ctx.called_extern || (ctx.used_effects.0 & super::safety_util::FS_FORBID.0) != 0) {
                self.diags.error("E135", sp, format!("global '{}' initializer is disallowed in --freestanding mode", self.globals[gi].name));
            }
        }
        false
    }

    pub(super) fn target_vb_len(&self, arena: &Arena, m: usize, t: ExprId) -> bool {
        match arena.get_expr(t).0 {
            Expr::Field { base, name } if name == "len" => { let bt = self.expr_ty[base.0 as usize]; bt != NO_TY && self.types.struct_id_of(bt).is_some_and(|(s, _)| self.is_foreign_vec_buf(m, s)) }
            Expr::Ident(n) if n == "len" => matches!(self.expr_res.get(&t), Some(ExprRes::WithField(_, s, _)) if self.is_foreign_vec_buf(m, *s)),
            _ => false,
        }
    }

    pub(super) fn stmts_mutate_vec_buf_len(&self, arena: &Arena, m: usize, stmts: &[StmtId]) -> bool {
        stmts.iter().any(|&sid| match arena.get_stmt(sid).0 {
            Stmt::Assign { target, value, .. } => self.target_vb_len(arena, m, *target) || self.expr_mut_vb_len(arena, m, *target) || self.expr_mut_vb_len(arena, m, *value),
            Stmt::IncDec { target, .. } => self.target_vb_len(arena, m, *target) || self.expr_mut_vb_len(arena, m, *target),
            Stmt::If { cond, then_body, elifs, else_body, .. } => self.expr_mut_vb_len(arena, m, *cond) || self.stmts_mutate_vec_buf_len(arena, m, then_body) || elifs.iter().any(|(_, c, b)| self.expr_mut_vb_len(arena, m, *c) || self.stmts_mutate_vec_buf_len(arena, m, b)) || self.stmts_mutate_vec_buf_len(arena, m, else_body),
            Stmt::Match { scrut, arms } => self.expr_mut_vb_len(arena, m, *scrut) || arms.iter().any(|a| self.stmts_mutate_vec_buf_len(arena, m, &a.body)),
            Stmt::While { cond, body, .. } | Stmt::ForIter { iter: cond, body, .. } => self.expr_mut_vb_len(arena, m, *cond) || self.stmts_mutate_vec_buf_len(arena, m, body),
            Stmt::ForRange { start, end, filter, body, .. } => [start, end].into_iter().chain(filter)
                .any(|&e| self.expr_mut_vb_len(arena, m, e)) || self.stmts_mutate_vec_buf_len(arena, m, body),
            Stmt::Defer(b) => self.stmts_mutate_vec_buf_len(arena, m, b),
            Stmt::Expr(e) | Stmt::With(e) | Stmt::UseBind { value: e, .. } | Stmt::Unpack { value: e, .. } | Stmt::DeclVar { value: Some(e), .. } | Stmt::Return(Some(e)) => self.expr_mut_vb_len(arena, m, *e),
            Stmt::Guard { cond, action } => self.expr_mut_vb_len(arena, m, *cond) || matches!(action, GuardAction::Return(Some(e)) if self.expr_mut_vb_len(arena, m, *e)),
            _ => false,
        })
    }
}
