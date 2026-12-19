use super::collect::*;
use super::consts::MODE_CMP;
use super::fx::*;
use super::stmt::IfParts;
use super::*;

impl Checker<'_> {
    #[inline]
    pub(super) fn check_expr(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, expected: Option<TyId>) -> TyId {
        self.check_expr_inner(arena, ctx, id, expected, MODE_VAL)
    }

    pub(super) fn check_expr_inner(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, expected: Option<TyId>, mode: u8) -> TyId {
        let (e, span) = arena.get_expr(id);
        let as_callee = mode & MODE_CALLEE != 0;
        if matches!(e, Expr::Call { .. } | Expr::Catch { .. }) { self.clear_expr_err(id); }
        let exp_in = self.unwrap_exp(expected);
        let saved_tail = (ctx.in_inf_ret_tail, ctx.discard_tail);
        let disc = mode & (MODE_DISCARD | MODE_STMT);
        let block = matches!(e, Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Trust { .. } | Expr::Catch { .. });
        if block { (ctx.in_inf_ret_tail, ctx.discard_tail) = (disc == 0, disc != 0); }
        let ty = match e {
            Expr::Int(v) => {
                let t = exp_in.filter(|&t| self.types.is_int(t)).unwrap_or(self.types.u64_);
                if ctx.report { self.check_int_lit_range(*v, false, t, span); }
                t
            }
            Expr::Float(_) => exp_in.filter(|&t| self.types.is_float(t)).unwrap_or(self.types.f64_),
            Expr::Bool(_) => self.types.bool_,
            Expr::Char(_) => self.types.u8_,
            Expr::Str(_) => if exp_in == Some(self.types.bytes) && (ctx.in_trust || ctx.declares_mem) { self.types.bytes } else { self.types.str_ },
            Expr::FStr(parts) => self.check_fstr(arena, ctx, id, parts, span),
            Expr::None => {
                if ctx.report { self.expr_res.insert(id, ExprRes::None); }
                expected.filter(|&t| self.types.is_opt(t)).unwrap_or_else(|| self.types.opt(self.types.u64_))
            }
            Expr::DotIdent(vname) => self.check_dot_ident(ctx, id, vname, exp_in, as_callee, span),
            Expr::Ident(name) => self.check_ident(ctx, id, name, exp_in, mode, span),
            Expr::ArrayLit(elems) => self.check_array_lit(arena, ctx, elems, exp_in),
            Expr::Unary { op, inner } if *op == UnOp::Neg && matches!(arena.get_expr(*inner).0, Expr::Int(_)) => {
                let Expr::Int(v) = *arena.get_expr(*inner).0 else { unreachable!() };
                let t = exp_in.filter(|&t| self.types.is_int(t)).unwrap_or(self.types.i64_);
                self.expr_ty[inner.0 as usize] = t;
                if ctx.report { self.check_int_lit_range(v, true, t, span); }
                t
            }
            Expr::Unary { op, inner } => {
                if *op == UnOp::Neg && let Some(t) = self.try_neg_untyped(arena, ctx, *inner, exp_in, mode, span) { t } else {
                    let it = self.check_expr(arena, ctx, *inner, if *op == UnOp::Not { Some(self.types.bool_) } else { exp_in.or(expected) });
                    if ctx.report && matches!(op, UnOp::Neg | UnOp::BitNot) && matches!(self.types.get(it), Ty::Ptr { .. }) {
                        self.diags.error("E116", span, "invalid unary operator on pointer type");
                    }
                    if *op == UnOp::Not { self.types.bool_ } else { it }
                }
            }
            Expr::Binary { op, lhs, rhs } => self.check_binary(arena, ctx, *op, *lhs, *rhs, exp_in, span),
            Expr::ChainedCmp { vals, .. } => self.check_chained_cmp(arena, ctx, vals),
            Expr::InList { val, items } => {
                let vt = self.check_expr(arena, ctx, *val, None);
                for &it in items { self.check_expr_inner(arena, ctx, it, Some(vt), MODE_CMP); }
                self.types.bool_
            }
            Expr::Field { base, name } => self.check_field(arena, ctx, id, *base, name, (exp_in, mode)),
            Expr::Call { .. } => self.check_call(arena, ctx, id, expected),
            Expr::Index { base, idx, checked } => {
                let bt = self.check_expr(arena, ctx, *base, None);
                self.check_expr(arena, ctx, *idx, Some(self.types.u64_));
                let vb = self.vec_buf_elem(bt);
                if vb.is_none() && matches!(self.types.get(bt), Ty::Ptr { .. }) {
                    ctx.used_effects = ctx.used_effects.union(Effects::MEM);
                }
                let et = vb.map(|x| x.2).or_else(|| self.types.elem_ty(bt)).unwrap_or_else(|| {
                    if ctx.report && bt != self.types.error {
                        self.diags.error("E116", span, format!("cannot index value of type '{}'", self.types.display(bt)));
                    }
                    self.failed_projection(ctx, bt)
                });
                if *checked && et != self.types.void { self.types.opt(et) } else { et }
            }
            Expr::Slice { base, start, end } => {
                let bt = self.check_expr(arena, ctx, *base, None);
                let vb = self.vec_buf_elem(bt);
                if vb.is_none() && matches!(self.types.get(bt), Ty::Ptr { .. }) { ctx.used_effects = ctx.used_effects.union(Effects::MEM); }
                if let Some(s) = start { self.check_expr(arena, ctx, *s, Some(self.types.u64_)); }
                if let Some(en) = end { self.check_expr(arena, ctx, *en, Some(self.types.u64_)); }
                if self.contains_void(bt) { self.value_error(ctx, span) }
                else if bt == self.types.str_ { self.types.str_ } else {
                    let et = vb.map(|x| x.2).or_else(|| self.types.elem_ty(bt)).unwrap_or(self.types.u8_);
                    if exp_in == Some(self.types.str_) && et == self.types.u8_ { self.types.str_ } else {
                        if ctx.report && !ctx.in_trust && !ctx.declares_mem && (self.const_arr_exprs.contains(base) || self.is_const_lvalue(arena, ctx, *base)) {
                            self.diags.error("E114", span, "cannot slice immutable 'const' array into mutable slice");
                        }
                        self.types.slice(et)
                    }
                }
            }
            Expr::Cast { ty, inner } => {
                let tt = self.resolve_type_ctx(ctx, ty, span);
                let is_if = self.types.is_iface(tt);
                let it = self.check_expr(arena, ctx, *inner, (is_if || tt == self.types.str_).then_some(tt));
                if is_if { self.check_compat_expr(ctx, *inner, it, tt, span); }
                else if self.cast_needs_mem(arena, ctx, *inner, it, tt) { ctx.used_effects = ctx.used_effects.union(Effects::MEM); }
                tt
            }
            Expr::StructLit { ty, fields } => self.check_struct_lit(arena, ctx, ty.as_ref(), fields, expected, span),
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => {
                let p = IfParts { cond_bind, cond: *cond, then_body, elifs, else_body };
                let r = self.check_if(arena, ctx, &p, expected, None);
                if self.block_has_const_arr(arena, then_body) || self.block_has_const_arr(arena, else_body)
                    || elifs.iter().any(|(_, _, b)| self.block_has_const_arr(arena, b))
                { self.const_arr_exprs.insert(id); }
                r
            }
            Expr::MatchExpr { scrut, arms } => {
                let r = self.check_match(arena, ctx, *scrut, arms, expected, true);
                if arms.iter().any(|a| self.block_has_const_arr(arena, &a.body)) { self.const_arr_exprs.insert(id); }
                r
            }
            Expr::Trust { is_arena, body } => {
                let r = self.check_trust_block(arena, ctx, *is_arena, body, expected);
                if self.block_has_const_arr(arena, body) { self.const_arr_exprs.insert(id); }
                r
            }
            Expr::Try(inner) => {
                let it = self.check_expr_inner(arena, ctx, *inner, expected, MODE_ALLOW_ERR | disc);
                if ctx.in_defer && ctx.report && (self.expr_has_err[inner.0 as usize] || self.types.is_opt(it)) {
                    self.diags.error("E116", span, "'?' cannot exit a 'defer' block");
                }
                if self.expr_has_err[inner.0 as usize] && let Some(errs) = self.expr_err.get(inner) {
                    for tag in errs { if !ctx.raised_errs.contains(tag) { ctx.raised_errs.insert(tag.clone()); } }
                    it
                } else if self.types.is_opt(it) { self.check_opt_try(ctx, id, it, span) }
                else { it }
            }
            Expr::Catch { inner, arms, propagate } => {
                let it = self.check_expr_inner(arena, ctx, *inner, expected, MODE_ALLOW_ERR | disc);
                let mut rem = self.expr_err.get(inner).cloned().unwrap_or_default();
                let mut has_ca = self.const_arr_exprs.contains(inner);
                for arm in arms {
                    match &arm.tag {
                        Some(t) => { self.register_tag_checked(t, span, ctx.report); rem.remove(t); }
                        None => rem.clear(),
                    }
                    ctx.push_scope();
                    let at = self.check_block(arena, ctx, &arm.body, (disc == 0 && it != self.types.void).then_some(it));
                    ctx.pop_scope();
                    has_ca |= self.block_has_const_arr(arena, &arm.body);
                    if ctx.report && disc == 0 && it != self.types.void && it != self.types.error && !self.stmts_diverge(arena, &arm.body) {
                        let aspan = arm.body.last().map_or(span, |s| arena.get_stmt(*s).1);
                        if at == self.types.void {
                            self.diags.error("E116", aspan, format!("catch arm must yield a value of type '{}' or diverge", self.types.display(it)));
                        } else {
                            self.check_tail_compat(arena, ctx, &arm.body, at, it, aspan);
                        }
                    }
                }
                if has_ca { self.const_arr_exprs.insert(id); }
                if *propagate && !rem.is_empty() && ctx.in_defer && ctx.report { self.diags.error("E116", span, "'?' cannot exit a 'defer' block"); }
                if *propagate { ctx.raised_errs.append(&mut rem); } else if !rem.is_empty() { self.set_expr_err(id, rem); }
                it
            }
            Expr::Coalesce { lhs, rhs } => {
                let r = if matches!(arena.get_expr(*lhs).0, Expr::None) && expected.is_none() {
                    let rt = self.check_expr(arena, ctx, *rhs, None);
                    let ot = self.types.opt(rt);
                    self.check_expr(arena, ctx, *lhs, Some(ot));
                    rt
                } else {
                    let lexp = expected.map(|t| if self.types.is_opt(t) { t } else { self.types.opt(t) });
                    let lt = self.check_expr(arena, ctx, *lhs, lexp);
                    let unwrapped = self.types.unwrap_opt(lt).unwrap_or(lt);
                    let rt = self.check_expr(arena, ctx, *rhs, Some(unwrapped));
                    self.check_compat_expr(ctx, *rhs, rt, unwrapped, arena.get_expr(*rhs).1);
                    unwrapped
                };
                if self.const_arr_exprs.contains(lhs) || self.const_arr_exprs.contains(rhs) { self.const_arr_exprs.insert(id); }
                r
            }
            Expr::AddrOf(inner) => {
                let it = self.check_expr(arena, ctx, *inner, None);
                let is_c = self.is_const_lvalue(arena, ctx, *inner);
                if !is_c { self.check_std_field_write(arena, ctx, *inner); }
                if self.is_packed_unaligned_field(arena, *inner) { ctx.used_effects = ctx.used_effects.union(Effects::MEM); }
                if self.contains_void(it) { self.value_error(ctx, span) } else { self.types.ptr(is_c, it) }
            }
            Expr::Deref(inner) => {
                let it = self.check_expr(arena, ctx, *inner, None);
                if let Ty::Ptr { inner: pt, .. } = *self.types.get(it) { pt } else {
                    if ctx.report && it != self.types.error {
                        self.diags.error("E116", span, format!("cannot dereference non-pointer type '{}'", self.types.display(it)));
                    }
                    self.failed_projection(ctx, it)
                }
            }
            Expr::GenericRef { base, type_args } => self.check_generic_ref(arena, ctx, id, *base, type_args, as_callee),
            Expr::Lambda { params, body } => self.check_lambda(arena, ctx, id, params, body, expected),
        };
        if block { (ctx.in_inf_ret_tail, ctx.discard_tail) = saved_tail; }
        self.expr_ty[id.0 as usize] = ty;
        if matches!(self.types.get(ty), Ty::Array { .. }) && self.is_const_lvalue(arena, ctx, id) { self.const_arr_exprs.insert(id); }
        if ctx.report && mode & (MODE_ALLOW_ERR | MODE_DISCARD) == 0 && self.expr_has_err[id.0 as usize]
            && let Some(errs) = self.expr_err.get(&id).cloned() && !errs.is_empty()
        { super::sigs::emit_e112(self.sm, self.diags, span, &errs); }
        ty
    }

    fn finish_enum_val(&mut self, ctx: &FnCtx, id: ExprId, eid: EnumId, idx: usize, as_callee: bool, span: Span) -> TyId {
        if ctx.report {
            let v = &self.types.enums[eid.0 as usize].variants[idx];
            if !as_callee && !v.fields.is_empty() {
                self.diags.error("E111", span, format!("variant '{}' expects {} argument(s)", v.name, v.fields.len()));
            }
            self.expr_res.insert(id, ExprRes::EnumVal(eid, idx as u32));
        }
        self.types.intern(Ty::Enum(eid))
    }

    fn check_dot_ident(&mut self, ctx: &FnCtx, id: ExprId, vname: &str, exp_in: Option<TyId>, as_callee: bool, span: Span) -> TyId {
        if let Some((eid, idx)) = self.resolve_dot_variant(ctx.module, vname, exp_in) {
            self.finish_enum_val(ctx, id, eid, idx, as_callee, span)
        } else {
            if ctx.report { self.suggest_dot(span, vname, exp_in); }
            self.types.error
        }
    }

    fn check_mod_value(&mut self, ctx: &mut FnCtx, id: ExprId, tmi: usize, name: &str, exp: (Option<TyId>, u8), span: Span) -> Option<TyId> {
        let as_callee = exp.1 & MODE_CALLEE != 0;
        if let Some(&gid) = self.global_map[tmi].get(name) {
            self.check_privacy(ctx.module, tmi, name, span, ctx.report);
            ctx.used_effects = ctx.used_effects.union(Effects::MEM);
            if ctx.report { self.expr_res.insert(id, ExprRes::Global(gid)); }
            return Some(self.global_ty(ctx, gid));
        }
        if let Some(&(ct, cv, _)) = self.consts[tmi].get(name) {
            return Some(self.check_const_ref(ctx, id, tmi, name, ct, cv, exp, span));
        }
        if let Some(&idx) = self.const_array_map[tmi].get(name) {
            self.check_privacy(ctx.module, tmi, name, span, ctx.report);
            if ctx.report { self.expr_res.insert(id, ExprRes::ConstArray(idx)); }
            return Some(self.const_arrays[idx as usize].ty);
        }
        if let Some(&fid) = self.fn_map[tmi].get(name) {
            self.check_privacy(ctx.module, tmi, name, span, ctx.report);
            if as_callee {
                self.record_caller(ctx, fid);
                if ctx.report { self.expr_res.insert(id, ExprRes::Fn(fid)); }
                return Some(self.fns[fid.0 as usize].ret);
            }
            self.record_call(ctx, fid);
            let feff = self.fns[fid.0 as usize].effective_effects();
            ctx.used_effects = ctx.used_effects.union(feff);
            if ctx.report {
                let sig = &self.fns[fid.0 as usize];
                if sig.fallible || !sig.errs.is_empty() {
                    self.diags.error("E116", span, format!("cannot convert fallible function '{}' to function pointer", sig.display_name(&self.types)));
                }
                self.expr_res.insert(id, ExprRes::FnVal(fid));
            }
            return Some(self.fn_ptr_ty(fid));
        }
        if let Some(&eid) = self.extern_map[tmi].get(name) {
            self.check_privacy(ctx.module, tmi, name, span, ctx.report);
            if !as_callee {
                if ctx.report { self.diags.error("E116", span, format!("extern function '{name}' must be called directly")); }
                return Some(self.types.error);
            }
            if ctx.report { self.expr_res.insert(id, ExprRes::ExternFn(eid)); }
            return Some(self.externs[eid.0 as usize].ret);
        }
        None
    }

    fn check_ident(&mut self, ctx: &mut FnCtx, id: ExprId, name: &str, exp_in: Option<TyId>, mode: u8, span: Span) -> TyId {
        let as_callee = mode & MODE_CALLEE != 0;
        if let Some(t) = ctx.lookup(name) { if ctx.report { self.expr_res.insert(id, ExprRes::Local(name.to_string())); } return t; }
        if let Some((ci, t, is_s)) = ctx.lookup_capture(name) { if ctx.report { self.expr_res.insert(id, ExprRes::Capture(ci, is_s)); } return t; }
        if let Some(im) = self.lookup_implicit_field(ctx, name) {
            let t = self.implicit_field_ty(im);
            self.check_implicit_std_ptr(ctx, im, t);
            if ctx.report { self.expr_res.insert(id, self.implicit_to_res(ctx, im)); }
            return t;
        }
        if as_callee && let Some(sid) = ctx.recv && let Some(fid) = self.lookup_method(sid, name, &[], span, ctx.report) {
            self.record_caller(ctx, fid);
            if ctx.report { self.expr_res.insert(id, ExprRes::Fn(fid)); }
            return self.fns[fid.0 as usize].ret;
        }
        if let Some(t) = self.check_mod_value(ctx, id, ctx.module, name, (exp_in, mode), span) { return t; }
        match self.resolve_imported_mod(ctx.module, name, span, ctx.report, Self::has_value) {
            Ok(Some(tmi)) => if let Some(t) = self.check_mod_value(ctx, id, tmi, name, (exp_in, mode), span) { return t; },
            Err(()) => return self.types.error,
            Ok(None) => {}
        }
        if let Some(exp) = exp_in && let Ty::Enum(eid) = *self.types.get(exp)
            && let Some(idx) = self.types.enums[eid.0 as usize].variant_index(name)
        {
            return self.finish_enum_val(ctx, id, eid, idx, as_callee, span);
        }
        if as_callee && let Some(b) = self.resolve_builtin(name) {
            if ctx.report { self.expr_res.insert(id, ExprRes::Builtin(b)); }
            return self.types.u64_;
        }
        if ctx.report { self.suggest_name(ctx, span, name, None, as_callee); }
        self.types.error
    }

    fn check_field(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, base: ExprId, name: &str, exp: (Option<TyId>, u8)) -> TyId {
        let (span, as_callee) = (arena.get_expr(id).1, exp.1 & MODE_CALLEE != 0);
        if (name == "size" || name == "align" || name == "has_close") && let Some(ty) = self.resolve_type_expr_node(arena, ctx, base) {
            if name == "has_close" { let h = u64::from(self.has_close(ty)); if ctx.report { self.expr_res.insert(id, ExprRes::Const(h)); } return self.types.bool_; }
            if ctx.report { let r = self.size_align_res(ty, name == "size"); self.expr_res.insert(id, r); }
            return self.types.u64_;
        }
        let prev_d = self.diags.items.len();
        if let Some((eid, idx)) = self.resolve_enum_field_base(arena, ctx, base, name, span) {
            return self.finish_enum_val(ctx, id, eid, idx, as_callee, span);
        }
        if self.diags.items.len() != prev_d { return self.types.error; }
        if let Some((tmi, _)) = self.as_mod_prefix(arena, ctx, base) {
            if let Some(t) = self.check_mod_value(ctx, id, tmi, name, exp, span) { return t; }
            if ctx.report { self.suggest_name(ctx, span, name, Some(tmi), as_callee); }
            return self.types.error;
        }
        let bt = self.check_expr(arena, ctx, base, None);
        if (name == "len" || name == "ptr") && (self.types.is_slice_like(bt) || matches!(self.types.get(bt), Ty::Array { .. })) {
            if name == "len" { if ctx.report { self.expr_res.insert(id, ExprRes::SliceLen); } return self.types.u64_; }
            ctx.used_effects = ctx.used_effects.union(Effects::MEM);
            if ctx.report { self.expr_res.insert(id, ExprRes::SlicePtr); }
            let is_c = matches!(self.types.get(bt), Ty::Str) || self.is_const_lvalue(arena, ctx, base);
            return self.types.ptr(is_c, self.types.elem_ty(bt).unwrap_or(self.types.u8_));
        }
        if let Some((s, _)) = self.types.struct_id_of(bt) {
            if let Some(idx) = self.types.structs[s.0 as usize].field_index(name) {
                let ft = self.types.structs[s.0 as usize].fields[idx].ty;
                self.check_std_ptr_field(ctx, s, ft);
                if ctx.report { self.expr_res.insert(id, ExprRes::FieldAccess(s, idx)); }
                return ft;
            }
            if let Some(fid) = self.lookup_method(s, name, &[], span, ctx.report) {
                let smod = self.types.structs[s.0 as usize].module;
                self.check_privacy(ctx.module, smod, name, span, ctx.report);
                if !as_callee {
                    if ctx.report { self.diags.error("E116", span, format!("method '{name}' must be called")); }
                    return self.types.error;
                }
                self.record_caller(ctx, fid);
                if ctx.report { self.expr_res.insert(id, ExprRes::MethodCall { recv: base, func: fid }); }
                return self.fns[fid.0 as usize].ret;
            }
        }
        if (name == "size" || name == "align" || name == "has_close") && bt != self.types.error {
            if name == "has_close" { let h = u64::from(self.has_close(bt)); if ctx.report { self.expr_res.insert(id, ExprRes::Const(h)); } return self.types.bool_; }
            if ctx.report { let r = self.size_align_res(bt, name == "size"); self.expr_res.insert(id, r); }
            return self.types.u64_;
        }
        if ctx.report && bt != self.types.error {
            self.suggest_member(ctx, span, bt, name, false);
        }
        self.failed_projection(ctx, bt)
    }

    pub(super) fn check_cmp_signs(&mut self, ctx: &FnCtx, lt: TyId, rt: TyId, span: Span) {
        if ctx.report && self.types.is_int(lt) && self.types.is_int(rt)
            && !self.types.can_widen(lt, rt) && !self.types.can_widen(rt, lt)
        {
            self.diags.error("E116", span, format!("cannot compare signed and unsigned integers '{}' and '{}'", self.types.display(lt), self.types.display(rt)));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_binary(&mut self, arena: &Arena, ctx: &mut FnCtx, op: BinOp, lhs: ExprId, rhs: ExprId, exp_in: Option<TyId>, span: Span) -> TyId {
        if matches!(op, BinOp::Div | BinOp::Rem) { ctx.used_effects = ctx.used_effects.union(Effects::DIV); }
        if matches!(op, BinOp::LogAnd | BinOp::LogOr) {
            self.check_expr(arena, ctx, lhs, Some(self.types.bool_));
            self.check_expr(arena, ctx, rhs, Some(self.types.bool_));
            return self.types.bool_;
        }
        let is_cmp = op.is_cmp();
        let arith_exp = (!is_cmp).then_some(exp_in).flatten().filter(|&t| self.types.is_int(t) || self.types.is_float(t));
        let (lt, rt) = if arith_exp.is_none() && self.is_flex_lit(arena, ctx, lhs) && !self.is_pos_flex(arena, ctx, rhs) {
            let rt = self.check_expr(arena, ctx, rhs, None);
            (self.check_expr_inner(arena, ctx, lhs, Some(rt), MODE_CMP), rt)
        } else {
            let lt = self.check_expr(arena, ctx, lhs, arith_exp);
            (lt, self.check_expr_inner(arena, ctx, rhs, Some(lt), MODE_CMP))
        };
        let (lp, rp) = (matches!(self.types.get(lt), Ty::Ptr { .. }), matches!(self.types.get(rt), Ty::Ptr { .. }));
        if lp || rp {
            if matches!(op, BinOp::Add | BinOp::Sub) {
                if ctx.report && op == BinOp::Add && lp && rp { self.diags.error("E116", span, "cannot add two pointers"); }
                ctx.used_effects = ctx.used_effects.union(Effects::MEM);
            } else if ctx.report && matches!(op, BinOp::Mul | BinOp::Div | BinOp::Rem | BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Shl | BinOp::Shr) {
                self.diags.error("E116", span, "invalid binary operator on pointer type");
            }
        }
        if op.is_cmp() { self.check_cmp_signs(ctx, lt, rt, span); }
        if is_cmp { self.types.bool_ }
        else if matches!(op, BinOp::Shl | BinOp::Shr) || !self.types.can_widen(lt, rt) { lt }
        else { rt }
    }

    fn check_struct_lit(&mut self, arena: &Arena, ctx: &mut FnCtx, ty: Option<&TypeExpr>, fields: &[LitField], expected: Option<TyId>, span: Span) -> TyId {
        if matches!(ty, Some(TypeExpr::Tuple(v)) if v.is_empty()) {
            return self.check_tuple_lit(arena, ctx, fields, expected, span);
        }
        let st = match ty {
            Some(te) => self.resolve_type_ctx(ctx, te, span),
            None => self.unwrap_exp(expected).unwrap_or(self.types.error),
        };
        let Ty::Struct(sid) = *self.types.get(st) else {
            for lf in fields { self.check_expr(arena, ctx, lf.value, None); }
            if ctx.report && st != self.types.error { self.diags.error("E110", span, "struct literal used where non-struct expected"); }
            return st;
        };
        let si = sid.0 as usize;
        if self.struct_lit_needs_mem(ctx.module, sid, fields) { ctx.used_effects = ctx.used_effects.union(Effects::MEM); }
        let mut used = if ctx.report { vec![false; self.types.structs[si].fields.len()] } else { Vec::new() };
        for (i, lf) in fields.iter().enumerate() {
            let fspan = arena.get_expr(lf.value).1;
            let info = &self.types.structs[si];
            let slot = match &lf.name { Some(n) => info.field_index(n), None => (i < info.fields.len()).then_some(i) };
            if ctx.report {
                if let Some(k) = slot {
                    if used[k] { self.diags.error("E108", fspan, format!("duplicate struct field '{}'", info.fields[k].name)); }
                    used[k] = true;
                } else if let Some(name) = &lf.name {
                    self.diags.error("E115", fspan, format!("struct '{}' has no field '{name}'", info.name));
                } else {
                    self.diags.error("E115", fspan, format!("too many fields in literal for struct '{}'", info.name));
                }
            }
            let ft = slot.map(|k| info.fields[k].ty);
            let vt = self.check_expr(arena, ctx, lf.value, ft);
            if let Some(exp) = ft { self.check_compat_expr(ctx, lf.value, vt, exp, fspan); }
        }
        st
    }

    fn check_array_lit(&mut self, arena: &Arena, ctx: &mut FnCtx, elems: &[ExprId], exp_in: Option<TyId>) -> TyId {
        let elem_exp = exp_in.and_then(|t| match *self.types.get(t) {
            Ty::Array { inner, .. } | Ty::Slice(inner) => Some(inner),
            Ty::Bytes | Ty::Str => Some(self.types.u8_),
            _ => None,
        });
        let Some(&first) = elems.first() else { return self.types.array(elem_exp.unwrap_or(self.types.u64_), 0); };
        let ft = self.check_expr(arena, ctx, first, elem_exp);
        let mut et = elem_exp.unwrap_or(ft);
        if let Some(exp) = elem_exp { self.check_compat_expr(ctx, first, ft, exp, arena.get_expr(first).1); }
        for &el in &elems[1..] {
            let t = self.check_expr(arena, ctx, el, Some(et));
            if elem_exp.is_none() && self.types.can_widen(et, t) { et = t; }
            else { self.check_compat_expr(ctx, el, t, et, arena.get_expr(el).1); }
        }
        if ctx.report && et == self.types.void { return self.value_error(ctx, arena.get_expr(first).1); }
        let et_in = self.types.unwrap_opts(et);
        if ctx.report && !ctx.in_trust && !ctx.declares_mem && matches!(self.types.get(et_in), Ty::Slice(_) | Ty::Bytes) {
            for &el in elems {
                if self.const_arr_exprs.contains(&el) {
                    self.diags.error("E114", arena.get_expr(el).1, "cannot coerce immutable 'const' array to mutable slice or 'bytes'");
                }
            }
        }
        self.types.array(et, elems.len() as u64)
    }

    pub(super) fn check_trust_block(&mut self, arena: &Arena, ctx: &mut FnCtx, is_arena: bool, body: &[StmtId], tail_exp: Option<TyId>) -> TyId {
        ctx.trust_blocks = ctx.trust_blocks.saturating_add(1);
        ctx.has_arena_trust |= is_arena;
        let (st, se) = (ctx.in_trust, ctx.used_effects);
        (ctx.in_trust, ctx.used_effects) = (true, Effects::EMPTY);
        ctx.push_scope();
        let ty = self.check_block(arena, ctx, body, tail_exp);
        ctx.pop_scope();
        ctx.used_effects = se.union(ctx.used_effects.diff(Effects::MEM));
        ctx.in_trust = st;
        ty
    }

    #[inline]
    pub(super) fn check_std_ptr_field(&self, ctx: &mut FnCtx, sid: StructId, fty: TyId) {
        let si = &self.types.structs[sid.0 as usize];
        if !si.name.starts_with("__tup$") && si.module != ctx.module && self.mod_is_std[si.module] && matches!(self.types.get(fty), Ty::Ptr { .. }) {
            ctx.used_effects = ctx.used_effects.union(Effects::MEM);
        }
    }

    pub(super) fn check_ptr_assign(&mut self, ctx: &mut FnCtx, tt: TyId, op: AssignOp, span: Span) {
        if !matches!(self.types.get(tt), Ty::Ptr { .. }) { return; }
        if matches!(op, AssignOp::Add | AssignOp::Sub) { ctx.used_effects = ctx.used_effects.union(Effects::MEM); }
        else if ctx.report && matches!(op, AssignOp::Mul | AssignOp::Div | AssignOp::Rem | AssignOp::And | AssignOp::Or | AssignOp::Xor | AssignOp::Shl | AssignOp::Shr) {
            self.diags.error("E116", span, "invalid compound assignment operator on pointer type");
        }
    }

    #[inline]
    pub(super) fn check_implicit_std_ptr(&self, ctx: &mut FnCtx, im: ImplicitField, fty: TyId) {
        if let ImplicitField::WithField(_, sid, _) = im { self.check_std_ptr_field(ctx, sid, fty); }
    }
}
