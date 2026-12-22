use super::collect::*;
use super::fx::*;
use super::stmt::IfParts;
use super::*;

// A peer guides arithmetic, but cannot force a generic call to narrow.
pub(super) const MODE_PEER: u8 = 32;

impl Checker<'_> {
    #[inline] pub(super) fn check_expr(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, expected: Option<TyId>) -> TyId {
        self.check_expr_inner(arena, ctx, id, expected, MODE_VAL)
    }

    pub(super) fn check_expr_inner(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, expected: Option<TyId>, mode: u8) -> TyId {
        let (e, span) = arena.get_expr(id);
        let as_callee = mode & MODE_CALLEE != 0;
        if matches!(e, Expr::Call { .. } | Expr::Catch { .. }) { self.clear_expr_err(id); }
        let exp_in = self.unwrap_exp(expected);
        let before = self.diags.items.len();
        let saved_tail = (ctx.in_inf_ret_tail, ctx.discard_tail, ctx.tail_mode);
        let disc = mode & (MODE_DISCARD | MODE_STMT);
        let peer = if mode & (super::consts::MODE_CMP | MODE_PEER) != 0 { MODE_PEER } else { MODE_VAL };
        let block = matches!(e, Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Trust { .. } | Expr::Catch { .. });
        if block {
            (ctx.in_inf_ret_tail, ctx.discard_tail) = (disc == 0, disc != 0);
            ctx.tail_mode = mode & MODE_CAUGHT;
            if !matches!(e, Expr::Catch { .. }) && (expected.is_none() || peer != 0) { ctx.tail_mode |= MODE_PEER; }
        }
        let ty = match e {
            Expr::Int(v) => self.check_literal(ctx, id, *v, false, exp_in, span),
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
            Expr::Ident(name) => self.check_ident(arena, ctx, id, name, (exp_in, mode), span),
            Expr::ArrayLit(elems) => self.check_array_lit(arena, ctx, elems, exp_in),
            Expr::Unary { op, inner } if *op == UnOp::Neg && matches!(arena.get_expr(*inner).0, Expr::Int(_)) => {
                let Expr::Int(v) = *arena.get_expr(*inner).0 else { unreachable!() };
                let t = self.check_literal(ctx, *inner, v, true, exp_in, span);
                self.expr_ty[inner.0 as usize] = t;
                t
            }
            Expr::Unary { op, inner } => {
                if *op == UnOp::Neg && let Some(t) = self.try_neg_untyped(arena, ctx, *inner, exp_in, mode, span) { t } else {
                    let it = self.check_expr_inner(arena, ctx, *inner, if *op == UnOp::Not { Some(self.types.bool_) } else { exp_in.or(expected) }, peer);
                    if ctx.report && matches!(op, UnOp::Neg | UnOp::BitNot) && matches!(self.types.get(it), Ty::Ptr { .. }) {
                        self.diags.error("E116", span, "invalid unary operator on pointer type");
                    }
                    if ctx.report && *op == UnOp::BitNot && self.types.is_float(it) {
                        self.diags.error("E116", span, "invalid bitwise operator on float");
                    }
                    let logical = *op == UnOp::Not;
                    let valid = self.check_operands(ctx, &[it], span, before, logical);
                    if logical { self.types.bool_ } else if valid { it } else { self.types.error }
                }
            }
            Expr::Binary { op, lhs, rhs } => self.check_binary(arena, ctx, *op, *lhs, *rhs, exp_in, span, peer),
            Expr::ChainedCmp { vals, .. } => self.check_comparisons(arena, ctx, vals.iter().copied(), false),
            Expr::InList { val, items } => self.check_comparisons(arena, ctx, std::iter::once(*val).chain(items.iter().copied()), true),
            Expr::Field { base, name } => self.check_field(arena, ctx, id, *base, name, (exp_in, mode)),
            Expr::Call { .. } => self.check_call(arena, ctx, id, expected, peer == MODE_VAL),
            Expr::Index { base, idx, checked } => {
                let bt = self.check_expr(arena, ctx, *base, None);
                self.check_bound(arena, ctx, *idx, "index");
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
                if let Some(s) = start { self.check_bound(arena, ctx, *s, "slice bound"); }
                if let Some(en) = end { self.check_bound(arena, ctx, *en, "slice bound"); }
                if self.contains_void(bt) { self.value_error(ctx, span) }
                else if bt == self.types.str_ { self.types.str_ } else {
                    let et = vb.map(|x| x.2).or_else(|| self.types.elem_ty(bt)).unwrap_or(self.types.u8_);
                    if exp_in == Some(self.types.str_) && et == self.types.u8_ { self.types.str_ } else {
                        // A read-only binding can still point to a mutable Vec or Buf.
                        let readonly = matches!(self.types.get(bt), Ty::Slice { is_const: true, .. } | Ty::Ptr { is_const: true, .. })
                            || exp_in.is_some_and(|t| matches!(self.types.get(t), Ty::Slice { is_const: true, .. }))
                            || exp_in.is_none() && self.const_arr_exprs.contains(base);
                        let mutable_view = vb.is_some() && matches!(self.types.get(bt), Ty::Ptr { is_const: false, .. });
                        if !readonly && !mutable_view && ctx.report && !ctx.in_trust && !ctx.declares_mem && (self.const_arr_exprs.contains(base) || self.is_const_lvalue(arena, ctx, *base)) {
                            self.emit_e114(id, span, "cannot slice immutable 'const' array into mutable slice".into());
                        }
                        self.types.slice(readonly, et)
                    }
                }
            }
            Expr::Cast { ty, inner } => {
                let tt = self.resolve_type_ctx(arena, ctx, ty, span);
                let is_if = self.types.is_iface(tt);
                let it = self.check_expr(arena, ctx, *inner, (is_if || tt == self.types.str_).then_some(tt));
                if is_if { self.check_compat_expr(arena, ctx, *inner, it, tt, span); }
                else if self.cast_needs_mem(arena, ctx, *inner, it, tt) { ctx.used_effects = ctx.used_effects.union(Effects::MEM); }
                tt
            }
            Expr::StructLit { ty, fields } => self.check_struct_lit(arena, ctx, ty.as_ref(), fields, expected, id),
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
                let it = self.check_expr_inner(arena, ctx, *inner, expected, MODE_ALLOW_ERR | disc | peer);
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
                let it = self.check_expr_inner(arena, ctx, *inner, expected, MODE_ALLOW_ERR | MODE_CAUGHT | disc | peer);
                let mut rem = self.expr_err.get(inner).cloned().unwrap_or_default();
                let mut unknown = self.expr_has_err[inner.0 as usize] && rem.is_empty();
                let mut has_ca = self.const_arr_exprs.contains(inner);
                for arm in arms {
                    if arm.tags.is_empty() { rem.clear(); unknown = false; }
                    for tag in &arm.tags {
                        self.register_tag_checked(tag, span, ctx.report);
                        rem.remove(tag);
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
                if *propagate && (unknown || !rem.is_empty()) && ctx.in_defer && ctx.report { self.diags.error("E116", span, "'?' cannot exit a 'defer' block"); }
                if *propagate { ctx.raised_errs.append(&mut rem); } else if unknown || !rem.is_empty() { self.set_expr_err(id, rem); }
                it
            }
            Expr::Coalesce { lhs, rhs } => {
                let r = if matches!(arena.get_expr(*lhs).0, Expr::None) && expected.is_none() {
                    let rt = self.check_expr_inner(arena, ctx, *rhs, None, mode & MODE_CAUGHT);
                    let ot = self.types.opt(rt);
                    self.check_expr(arena, ctx, *lhs, Some(ot));
                    rt
                } else {
                    let lexp = expected.map(|t| if self.types.is_opt(t) { t } else { self.types.opt(t) });
                    let lt = self.check_expr_inner(arena, ctx, *lhs, lexp, peer);
                    let unwrapped = self.types.unwrap_opt(lt).unwrap_or(lt);
                    let rt = self.check_expr_inner(arena, ctx, *rhs, Some(unwrapped), mode & MODE_CAUGHT);
                    self.check_compat_expr(arena, ctx, *rhs, rt, unwrapped, arena.get_expr(*rhs).1);
                    unwrapped
                };
                if self.const_arr_exprs.contains(lhs) || self.const_arr_exprs.contains(rhs) { self.const_arr_exprs.insert(id); }
                r
            }
            Expr::AddrOf(inner) => {
                let it = self.check_expr(arena, ctx, *inner, None);
                self.retire_local_fn(arena, ctx, *inner);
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
            Expr::GenericRef { base, type_args } => self.resolve_generic_ref(arena, ctx, id, *base, type_args)
                .map_or(self.types.error, |fid| self.fn_value(ctx, id, fid, span)),
            Expr::Lambda { params, body, move_captures: true } => self.check_owned_lambda(arena, ctx, id, params, body, exp_in),
            Expr::Lambda { params, body, .. } => self.check_lambda(arena, ctx, id, params, body, expected),
        };
        let ty = self.erase_value(arena, ctx, id, ty, exp_in, mode);
        if block && matches!(self.types.get(ty), Ty::Closure { .. }) { self.closure_value(arena, ctx, id); }
        if block { (ctx.in_inf_ret_tail, ctx.discard_tail, ctx.tail_mode) = saved_tail; }
        if block && ctx.report && disc == 0 && self.diags.items.len() == before { self.check_value_block(arena, id, ty); }
        self.expr_ty[id.0 as usize] = ty;
        if matches!(self.types.get(ty), Ty::Array { .. }) && self.is_const_lvalue(arena, ctx, id) { self.const_arr_exprs.insert(id); }
        if ctx.report && mode & (MODE_ALLOW_ERR | MODE_DISCARD) == 0 && self.expr_has_err[id.0 as usize] && let Some(errs) = self.expr_err.get(&id)
        { super::sigs::emit_e112(self.sm, self.diags, e, span, errs, mode & MODE_CAUGHT != 0); }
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
            ctx.used_effects = ctx.used_effects.union(Effects::STATE);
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
            return Some(self.fn_value(ctx, id, fid, span));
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

    fn check_ident(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, name: &str, (exp_in, mode): (Option<TyId>, u8), span: Span) -> TyId {
        let as_callee = mode & MODE_CALLEE != 0;
        if let Some(t) = ctx.lookup(name) { if ctx.report { self.expr_res.insert(id, ExprRes::Local(name.to_string())); } return t; }
        if let Some((ci, t, is_s)) = ctx.lookup_capture(name) { if ctx.report { self.expr_res.insert(id, ExprRes::Capture(ci, is_s)); } return t; }
        if let Some(im) = self.lookup_implicit_field(ctx, name) {
            let t = self.implicit_field_ty(im);
            self.check_implicit_std_ptr(ctx, im, t);
            if ctx.report { self.expr_res.insert(id, self.implicit_to_res(ctx, im)); }
            return t;
        }
        if as_callee && let Some(sid) = ctx.recv && let Some(fid) = self.lookup_method(arena, sid, name, &[], span, ctx.report) {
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
        if super::reflect::is_any_type_prop(name)
            && let Some(ty) = self.resolve_type_expr_node(arena, ctx, base)
            && let Some((rty, cv)) = self.eval_type_prop(ty, name, super::reflect::PropSite::of(arena, base, &ctx.type_subst))
        {
            if ctx.report {
                let res = match (name, cv) {
                    ("size", super::fx::ConstVal::Int(v)) => ExprRes::TypeSize(v as u64),
                    ("align", super::fx::ConstVal::Int(v)) => ExprRes::TypeAlign(v as u64),
                    (_, super::fx::ConstVal::Int(v)) => ExprRes::Const(v as u64),
                    (_, super::fx::ConstVal::Str(i)) => ExprRes::ConstStr(i),
                    (_, super::fx::ConstVal::Float(f)) => ExprRes::FloatConst(f),
                };
                self.expr_res.insert(id, res);
            }
            return rty;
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
            if name == "len" {
                if ctx.report {
                    let res = match self.expr_res.get(&base) {
                        Some(&ExprRes::ConstStr(i)) => ExprRes::Const(self.const_strs[i as usize].len() as u64),
                        _ => ExprRes::SliceLen,
                    };
                    self.expr_res.insert(id, res);
                }
                return self.types.u64_;
            }
            ctx.used_effects = ctx.used_effects.union(Effects::MEM);
            if ctx.report { self.expr_res.insert(id, ExprRes::SlicePtr); }
            let is_c = matches!(self.types.get(bt), Ty::Str | Ty::Slice { is_const: true, .. }) || self.is_const_lvalue(arena, ctx, base);
            return self.types.ptr(is_c, self.types.elem_ty(bt).unwrap_or(self.types.u8_));
        }
        if let Some((s, _)) = self.types.source_record(bt) {
            if let Some(idx) = self.types.structs[s.0 as usize].field_index(name) {
                let ft = self.types.structs[s.0 as usize].fields[idx].ty;
                self.check_std_ptr_field(ctx, s, ft);
                if ctx.report { self.expr_res.insert(id, ExprRes::FieldAccess(s, idx)); }
                return ft;
            }
            if let Some(fid) = self.lookup_method(arena, s, name, &[], span, ctx.report) {
                self.check_method_privacy(ctx.module, fid, name, span, ctx.report);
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

    fn check_struct_lit(&mut self, arena: &Arena, ctx: &mut FnCtx, ty: Option<&TypeExpr>, fields: &[LitField], expected: Option<TyId>, id: ExprId) -> TyId {
        let span = arena.get_expr(id).1;
        if matches!(ty, Some(TypeExpr::Tuple(v)) if v.is_empty()) {
            return self.check_tuple_lit(arena, ctx, fields, expected, span);
        }
        let st = match ty {
            Some(te) => self.resolve_type_ctx(arena, ctx, te, span),
            None => self.unwrap_exp(expected).unwrap_or(self.types.error),
        };
        let Some((sid, false)) = self.types.source_record(st) else {
            // Keep checking field values without reporting a missing context at every nested literal.
            let before = self.diags.items.len();
            for lf in fields { self.check_expr(arena, ctx, lf.value, Some(self.types.error)); }
            if ctx.report && (st != self.types.error || (ty.is_none() && expected.is_none())) {
                if ty.is_none() && expected.is_none() && before == self.diags.items.len() && self.if_block_error(arena, id, fields) {
                    return self.types.error;
                }
                self.diags.error("E116", span, "struct literal requires a struct type");
            }
            return self.types.error;
        };
        let si = sid.0 as usize;
        if self.struct_lit_needs_mem(ctx.module, sid, fields) { ctx.used_effects = ctx.used_effects.union(Effects::MEM); }
        let mut used = if ctx.report { vec![false; self.types.structs[si].fields.len()] } else { Vec::new() };
        for (i, lf) in fields.iter().enumerate() {
            let fspan = arena.get_expr(lf.value).1;
            let info = &self.types.structs[si];
            let slot = match &lf.name { Some(n) => info.field_index(n), None => (i < info.fields.len()).then_some(i) };
            let ft = slot.map_or(self.types.error, |k| info.fields[k].ty);
            if ctx.report {
                if let Some(k) = slot {
                    if used[k] { self.diags.error("E108", lf.key_span(span.file, fspan), format!("duplicate struct field '{}'", info.fields[k].name)); }
                    used[k] = true;
                } else {
                    self.suggest_literal_field(ctx, lf.key_span(span.file, fspan), st, fields, i, fspan);
                }
            }
            self.check_initializer(arena, ctx, lf.value, Some(ft), fspan);
        }
        st
    }

    fn check_array_lit(&mut self, arena: &Arena, ctx: &mut FnCtx, elems: &[ExprId], exp_in: Option<TyId>) -> TyId {
        let elem_exp = exp_in.and_then(|t| match *self.types.get(t) {
            Ty::Array { inner, .. } | Ty::Slice { inner, .. } => Some(inner),
            Ty::Bytes | Ty::Str => Some(self.types.u8_),
            _ => None,
        });
        let Some(&first) = elems.first() else { return self.types.array(elem_exp.unwrap_or(self.types.u64_), 0); };
        let best = if elem_exp.is_none() && elems.len() > 1 { self.best_array_elem(arena, ctx, elems) } else { 0 };
        let ft = self.check_expr(arena, ctx, elems[best], elem_exp);
        let mut et = elem_exp.unwrap_or(ft);
        if let Some(exp) = elem_exp { self.check_compat_expr(arena, ctx, elems[best], ft, exp, arena.get_expr(elems[best]).1); }
        for (i, &el) in elems.iter().enumerate() {
            if i == best { continue; }
            let (mode, exp) = if elem_exp.is_none() { (MODE_PEER, self.peer_exp(arena, ctx, el, et)) } else { (MODE_VAL, Some(et)) };
            let t = self.check_expr_inner(arena, ctx, el, exp, mode);
            if elem_exp.is_none() && self.types.can_widen(et, t) { et = t; }
            else { self.check_compat_expr(arena, ctx, el, t, et, arena.get_expr(el).1); }
        }
        if ctx.report && et == self.types.void { return self.value_error(ctx, arena.get_expr(first).1); }
        let et_in = self.types.unwrap_opts(et);
        if ctx.report && !ctx.in_trust && !ctx.declares_mem && matches!(self.types.get(et_in), Ty::Slice { is_const: false, .. } | Ty::Bytes) {
            for &el in elems {
                if self.const_arr_exprs.contains(&el) {
                    self.diags.error("E114", arena.get_expr(el).1, "cannot coerce immutable 'const' array to mutable slice or 'bytes'");
                }
            }
        }
        self.types.array(et, elems.len() as u64)
    }

    pub(super) fn check_trust_block(&mut self, arena: &Arena, ctx: &mut FnCtx, is_arena: bool, body: &[StmtId], tail_exp: Option<TyId>) -> TyId {
        ctx.has_arena_trust |= is_arena;
        let (st, se) = (ctx.in_trust, ctx.used_effects);
        (ctx.in_trust, ctx.used_effects) = (true, Effects::EMPTY);
        ctx.push_scope();
        let ty = self.check_block(arena, ctx, body, tail_exp);
        ctx.pop_scope();
        if !ctx.in_probe {
            ctx.trust_blocks = ctx.trust_blocks.saturating_add(1);
            ctx.sole_write = ctx.trust_blocks == 1 && self.sync_write(arena, body);
        }
        ctx.used_effects = se.union(ctx.used_effects.diff(Effects::MEM));
        ctx.in_trust = st;
        ty
    }

    #[inline] pub(super) fn check_std_ptr_field(&self, ctx: &mut FnCtx, sid: StructId, fty: TyId) {
        let si = &self.types.structs[sid.0 as usize];
        if !si.name.starts_with("__tup$") && si.module != ctx.module && self.modules[si.module].is_std
            && (matches!(self.types.get(fty), Ty::Ptr { .. }) || super::safety::thread::is_uninit_struct(&self.types, self.mod_meta(), sid)
                || super::safety::thread::is_interior_mut_struct(&self.types, self.mod_meta(), sid))
        {
            ctx.used_effects = ctx.used_effects.union(Effects::MEM);
        }
    }

    pub(super) fn check_ptr_assign(&mut self, ctx: &mut FnCtx, tt: TyId, op: AssignOp, span: Span) {
        if ctx.report && self.types.is_float(tt) && matches!(op, AssignOp::Rem | AssignOp::And | AssignOp::Or | AssignOp::Xor | AssignOp::Shl | AssignOp::Shr) {
            self.diags.error("E116", span, "invalid compound assignment operator on float");
        }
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
