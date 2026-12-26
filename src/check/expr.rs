mod member;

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

    // A private sync.Atomic global must never be turned into an ordinary
    // lvalue or pointer through a transparent expression wrapper.  Resolve
    // the small set of wrappers that preserve the place identity here so
    // AddrOf and assignment checks share the same root rule.
    pub(super) fn is_private_atomic_global_place(&self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> bool {
        match arena.get_expr(id).0 {
            Expr::Ident(_) => matches!(self.expr_res.get(&id), Some(ExprRes::Global(gid)) if self.is_std_atomic_global(ctx.module, *gid)),
            Expr::Cast { inner, .. } if self.expr_ty[id.0 as usize] == self.expr_ty[inner.0 as usize]
                || self.types.unwrap_opt(self.expr_ty[id.0 as usize]) == Some(self.expr_ty[inner.0 as usize]) => self.is_private_atomic_global_place(arena, ctx, *inner),
            Expr::Try(inner) | Expr::Field { base: inner, .. } | Expr::Index { base: inner, .. } => self.is_private_atomic_global_place(arena, ctx, *inner),
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                self.is_private_atomic_global_block(arena, ctx, then_body)
                    || elifs.iter().any(|(_, _, body)| self.is_private_atomic_global_block(arena, ctx, body))
                    || self.is_private_atomic_global_block(arena, ctx, else_body)
            }
            Expr::MatchExpr { arms, .. } => arms.iter().any(|arm| self.is_private_atomic_global_block(arena, ctx, &arm.body)),
            Expr::Trust { body, .. } => self.is_private_atomic_global_block(arena, ctx, body),
            Expr::Catch { inner, arms, .. } => self.is_private_atomic_global_place(arena, ctx, *inner)
                || arms.iter().any(|arm| self.is_private_atomic_global_block(arena, ctx, &arm.body)),
            Expr::Coalesce { lhs, rhs } => self.is_private_atomic_global_place(arena, ctx, *lhs)
                || self.is_private_atomic_global_place(arena, ctx, *rhs),
            _ => false,
        }
    }

    fn is_private_atomic_global_block(&self, arena: &Arena, ctx: &FnCtx, body: &[StmtId]) -> bool {
        let Some(&sid) = body.last() else { return false };
        match arena.get_stmt(sid).0 {
            Stmt::Expr(value) | Stmt::Return(Some(value)) => self.is_private_atomic_global_place(arena, ctx, *value),
            Stmt::Guard { action: GuardAction::Return(Some(value)), .. } => self.is_private_atomic_global_place(arena, ctx, *value),
            Stmt::If { then_body, elifs, else_body, .. } => {
                self.is_private_atomic_global_block(arena, ctx, then_body)
                    || elifs.iter().any(|(_, _, branch)| self.is_private_atomic_global_block(arena, ctx, branch))
                    || self.is_private_atomic_global_block(arena, ctx, else_body)
            }
            Stmt::Match { arms, .. } => arms.iter().any(|arm| self.is_private_atomic_global_block(arena, ctx, &arm.body)),
            Stmt::Trust { body, .. } | Stmt::Defer(body) => self.is_private_atomic_global_block(arena, ctx, body),
            _ => false,
        }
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
            Expr::ArrayLit(elems) => self.check_array_lit(arena, ctx, id, elems, exp_in),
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
                let vb = self.vec_buf_elem(bt);
                if vb.is_none() && matches!(self.types.get(bt), Ty::Ptr { .. }) {
                    ctx.used_effects = ctx.used_effects.union(Effects::MEM);
                    if *checked && ctx.report {
                        self.diags.error("E116", span, "checked indexing requires a length, but raw pointers have none");
                    }
                }
                let et_opt = vb.map(|x| x.2).or_else(|| self.types.elem_ty(bt));
                if et_opt.is_some() { self.check_bound(arena, ctx, *idx, "index"); } else { self.check_expr(arena, ctx, *idx, None); }
                let et = et_opt.unwrap_or_else(|| {
                    if ctx.report && bt != self.types.error {
                        let hint = self.index_hint(bt);
                        self.diags.error("E116", span, format!("cannot index value of type '{}'{}", self.types.display(bt), hint));
                    }
                    self.failed_projection(ctx, bt)
                });
                if !self.require_value_layout(et, span, ctx.report) { self.types.error }
                else if *checked && et != self.types.void { self.types.opt(et) } else { et }
            }
            Expr::Slice { base, start, end } => {
                let bt = self.check_expr(arena, ctx, *base, None);
                let vb = self.vec_buf_elem(bt);
                if vb.is_none() && matches!(self.types.get(bt), Ty::Ptr { .. }) { ctx.used_effects = ctx.used_effects.union(Effects::MEM); }
                for b in [start, end].into_iter().flatten() { self.check_bound(arena, ctx, *b, "slice bound"); }
                if self.contains_void(bt) { self.value_error(ctx, span) }
                else if bt == self.types.str_ { self.types.str_ }
                else if let Some(et) = vb.map(|x| x.2).or_else(|| self.types.elem_ty(bt)) {
                    if !self.require_value_layout(et, span, ctx.report) { self.types.error }
                    else if exp_in == Some(self.types.str_) && et == self.types.u8_ { self.types.str_ } else {
                        // A read-only binding can still point to a mutable Vec or Buf.
                        let readonly = matches!(self.types.get(bt), Ty::Slice { is_const: true, .. } | Ty::Ptr { is_const: true, .. })
                            || exp_in.is_some_and(|t| matches!(self.types.get(t), Ty::Slice { is_const: true, .. }));
                        let mutable_view = vb.is_some() && matches!(self.types.get(bt), Ty::Ptr { is_const: false, .. });
                        let (is_c, packed) = self.place_qualifiers(arena, ctx, *base);
                        if ctx.report && matches!(self.types.get(bt), Ty::Array { .. }) && (self.packed_arr_exprs.contains(base) || packed && self.types.layout(et).align > 1) {
                            self.diags.error("E116", span, "cannot slice unaligned packed struct field");
                        }
                        let frozen = !readonly && !mutable_view && (self.const_arr_exprs.contains(base) || is_c);
                        if frozen && exp_in.is_some() && ctx.report && !ctx.in_trust && !ctx.declares_mem {
                            self.emit_e114(id, span, "cannot slice immutable 'const' storage into mutable slice".into());
                        }
                        self.types.slice(readonly || frozen && exp_in.is_none(), et)
                    }
                } else {
                    if ctx.report && bt != self.types.error {
                        self.diags.error("E116", span, format!("cannot slice value of type '{}'", self.types.display(bt)));
                    }
                    self.types.error
                }
            }
            Expr::Cast { ty, inner } => {
                let tt = self.resolve_type_ctx(arena, ctx, ty, span);
                let is_if = self.types.is_iface(tt);
                let it = self.check_expr(arena, ctx, *inner, (is_if || tt == self.types.str_).then_some(tt));
                if is_if { self.check_compat_expr(arena, ctx, *inner, it, tt, span); }
                else {
                    if ctx.report && self.packed_arr_exprs.contains(inner) && self.types.is_slice_like(self.types.unwrap_opts(tt)) {
                        self.diags.error("E116", span, "cannot slice unaligned packed struct field");
                    }
                    if self.cast_needs_mem(arena, ctx, *inner, it, tt) { ctx.used_effects = ctx.used_effects.union(Effects::MEM); }
                }
                tt
            }
            Expr::StructLit { ty, fields } => self.check_struct_lit(arena, ctx, ty.as_ref(), fields, (expected, mode == MODE_STMT), id),
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => {
                let p = IfParts { cond_bind, cond: *cond, then_body, elifs, else_body };
                let r = self.check_if(arena, ctx, &p, expected, None);
                let fl = self.block_arr_flags(arena, then_body) | self.block_arr_flags(arena, else_body)
                    | elifs.iter().fold(0, |a, (_, _, b)| a | self.block_arr_flags(arena, b));
                if fl & 1 != 0 { self.const_arr_exprs.insert(id); }
                if fl & 2 != 0 { self.packed_arr_exprs.insert(id); }
                r
            }
            Expr::MatchExpr { scrut, arms } => {
                let r = self.check_match(arena, ctx, *scrut, arms, expected, true);
                let fl = arms.iter().fold(0, |a, arm| a | self.block_arr_flags(arena, &arm.body));
                if fl & 1 != 0 { self.const_arr_exprs.insert(id); }
                if fl & 2 != 0 { self.packed_arr_exprs.insert(id); }
                r
            }
            Expr::Trust { is_arena, body } => {
                let r = self.check_trust_block(arena, ctx, *is_arena, body, expected);
                let fl = self.block_arr_flags(arena, body);
                if fl & 1 != 0 { self.const_arr_exprs.insert(id); }
                if fl & 2 != 0 { self.packed_arr_exprs.insert(id); }
                r
            }
            Expr::Try(inner) => {
                let it = self.check_expr_inner(arena, ctx, *inner, expected, MODE_ALLOW_ERR | disc | peer);
                let fallible = self.expr_has_err[inner.0 as usize];
                if ctx.in_defer && ctx.report && (fallible || self.types.is_opt(it)) {
                    let msg = if fallible { "'?' cannot exit a 'defer' block" }
                        else { "optional '?' cannot return 'none' from a 'defer' block (use '??' for a local fallback)" };
                    self.diags.error("E116", span, msg);
                }
                if fallible && let Some(errs) = self.expr_err.get(inner).cloned() {
                    self.propagate_errors(ctx, &errs, span);
                    it
                } else if self.types.is_opt(it) { self.check_opt_try(ctx, id, it, span) }
                else { it }
            }
            Expr::Catch { inner, arms, propagate } => {
                let it = self.check_expr_inner(arena, ctx, *inner, expected, MODE_ALLOW_ERR | MODE_CAUGHT | disc | peer);
                let mut rem = self.expr_err.get(inner).cloned().unwrap_or_default();
                let mut unknown = self.expr_has_err[inner.0 as usize] && rem.is_empty();
                let it_slice = self.types.is_slice_like(self.types.unwrap_opts(it));
                let mut fl = u8::from(self.const_arr_exprs.contains(inner)) | (u8::from(self.packed_arr_exprs.contains(inner)) << 1);
                for arm in arms {
                    let bind_ty = self.catch_ty(arm, &rem, span, ctx.report);
                    if !arm.is_payload { self.discard_errors(arena, ctx, &rem, Some(arm), span); }
                    if arm.tags.is_empty() { rem.clear(); unknown = false; }
                    for tag in &arm.tags {
                        self.register_tag_checked(tag, span, ctx.report);
                        rem.remove(tag);
                    }
                    ctx.push_scope();
                    if let Some(b) = &arm.bind { ctx.define(b, bind_ty); }
                    let prev_tag = ctx.catch_tag.take();
                    if arm.tags.len() == 1 && arm.bind.is_none() { ctx.catch_tag = Some(arm.tags[0].clone()); }
                    let at = self.check_block(arena, ctx, &arm.body, (disc == 0 && it != self.types.void).then_some(it));
                    ctx.catch_tag = prev_tag;
                    ctx.pop_scope();
                    let af = self.block_arr_flags(arena, &arm.body);
                    fl |= if it_slice { af & !2 } else { af };
                    if ctx.report && disc == 0 && it != self.types.void && it != self.types.error && !self.stmts_diverge(arena, &arm.body) {
                        let aspan = arm.body.last().map_or(span, |s| arena.get_stmt(*s).1);
                        if at == self.types.void {
                            self.diags.error("E116", aspan, format!("catch arm must yield a value of type '{}' or diverge", self.types.display(it)));
                        } else {
                            self.check_catch_tail(arena, ctx, &arm.body, *inner, (at, it), aspan);
                        }
                    }
                }
                if fl & 1 != 0 { self.const_arr_exprs.insert(id); }
                if fl & 2 != 0 { self.packed_arr_exprs.insert(id); }
                if *propagate && (unknown || !rem.is_empty()) && ctx.in_defer && ctx.report { self.diags.error("E116", span, "'?' cannot exit a 'defer' block"); }
                if *propagate { self.propagate_errors(ctx, &rem, span); } else if unknown || !rem.is_empty() { self.set_expr_err(id, rem); }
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
                if self.packed_arr_exprs.contains(lhs) || self.packed_arr_exprs.contains(rhs) { self.packed_arr_exprs.insert(id); }
                r
            }
            Expr::AddrOf(inner) => {
                let it = self.check_expr(arena, ctx, *inner, None);
                self.retire_local_fn(arena, ctx, *inner);
                if ctx.report && self.is_private_atomic_global_place(arena, ctx, *inner) {
                    self.diags.error("E114", span, "cannot take address of a private sync.Atomic global, call atomic methods directly");
                }
                let (is_c, packed) = self.place_qualifiers(arena, ctx, *inner);
                if !is_c { self.check_std_field_write(arena, ctx, *inner); }
                if packed && it != NO_TY && self.types.layout(it).align > 1 { ctx.used_effects = ctx.used_effects.union(Effects::MEM); }
                if self.contains_void(it) { self.value_error(ctx, span) } else { self.types.ptr(is_c, it) }
            }
            Expr::Deref(inner) => {
                let it = self.check_expr(arena, ctx, *inner, None);
                if let Ty::Ptr { inner: pt, .. } = *self.types.get(it) { if self.require_value_layout(pt, span, ctx.report) { pt } else { self.types.error } } else {
                    if ctx.report && it != self.types.error {
                        self.diags.error("E116", span, format!("cannot dereference non-pointer type '{}'", self.types.display(it)));
                    }
                    self.failed_projection(ctx, it)
                }
            }
            Expr::GenericRef { base, type_args } => self.resolve_generic_ref(arena, ctx, id, *base, type_args)
                .map_or(self.types.error, |fid| self.fn_value(ctx, id, fid, exp_in, span)),
            Expr::Lambda { params, body, move_captures: true } => self.check_owned_lambda(arena, ctx, id, params, body, exp_in),
            Expr::Lambda { params, body, .. } => self.check_lambda(arena, ctx, id, params, body, expected),
        };
        let ty = self.erase_value(arena, ctx, id, ty, exp_in, mode);
        if block && matches!(self.types.get(ty), Ty::Closure { .. }) { self.closure_value(arena, ctx, id); }
        if block { (ctx.in_inf_ret_tail, ctx.discard_tail, ctx.tail_mode) = saved_tail; }
        if block && ctx.report && disc == 0 && self.diags.items.len() == before { self.check_value_block(arena, id, ty); }
        self.expr_ty[id.0 as usize] = ty;
        if let Ty::Array { inner, .. } = *self.types.get(ty) {
            let (is_c, packed) = self.place_qualifiers(arena, ctx, id);
            if is_c { self.const_arr_exprs.insert(id); }
            if packed && self.types.layout(inner).align > 1 { self.packed_arr_exprs.insert(id); }
        }
        if mode & (MODE_ALLOW_ERR | MODE_DISCARD) == MODE_DISCARD && self.expr_has_err[id.0 as usize]
            && let Some(errs) = self.expr_err.get(&id).cloned()
        {
            self.discard_errors(arena, ctx, &errs, None, span);
        }
        if ctx.report && mode & (MODE_ALLOW_ERR | MODE_DISCARD) == 0 && self.expr_has_err[id.0 as usize]
        { self.emit_e112(e, span, id, ctx, mode & MODE_CAUGHT != 0); }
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
            if ctx.report { self.suggest_dot(ctx.module, span, vname, exp_in); }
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
            ctx.read_only.insert(id);
            return Some(self.check_const_ref(ctx, id, tmi, name, ct, cv, exp, span));
        }
        if let Some(&idx) = self.const_array_map[tmi].get(name) {
            self.check_privacy(ctx.module, tmi, name, span, ctx.report);
            ctx.read_only.insert(id);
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
            return Some(self.fn_value(ctx, id, fid, exp.0, span));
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
        self.rejected_const_type(ctx, tmi, name, span)
    }

    // Binding immutability and packed layout follow inline storage. Deep const
    // still applies after crossing a pointer or a view into separate storage.
    pub(super) fn place_qualifiers(&self, arena: &Arena, ctx: &FnCtx, mut id: ExprId) -> (bool, bool) {
        let mut root = id;
        let (mut inline, mut packed) = (true, false);
        let read_only = loop {
            // A slice's .ptr is read-only. Its pointee follows the pointer type.
            if ctx.read_only.contains(&id) && (id == root || !self.is_ty(id, |t| matches!(t, Ty::Ptr { .. }))) { break true; }
            let base = match arena.get_expr(id).0 {
                Expr::Cast { inner, .. } if self.expr_ty[id.0 as usize] != NO_TY
                    && self.expr_ty[id.0 as usize] == self.expr_ty[inner.0 as usize] => {
                    if id == root { root = *inner; }
                    id = *inner;
                    continue;
                }
                Expr::Ident(n) => {
                    if let Some(b) = ctx.binding(n) { break inline && b.2.immutable(); }
                    match self.lookup_implicit_field(ctx, n) {
                        Some(ImplicitField::SelfField(s, i)) => {
                            packed |= inline && self.types.structs[s.0 as usize].packed;
                            break inline && self.immutable_capture(s, i);
                        }
                        Some(ImplicitField::WithField(w, s, _)) => {
                            packed |= inline && self.types.structs[s.0 as usize].packed;
                            break ctx.binding(&ctx.withs[w].0).is_some_and(|b| match self.types.get(b.1) {
                                Ty::Ptr { is_const, .. } => *is_const, _ => inline && b.2.immutable(),
                            });
                        }
                        None => break false,
                    }
                }
                Expr::Field { base, .. } => {
                    let bt = self.expr_ty[base.0 as usize];
                    if inline && bt != NO_TY && let Some((s, _)) = self.types.struct_id_of(bt) { packed |= self.types.structs[s.0 as usize].packed; }
                    inline &= self.is_ty(*base, |t| matches!(t, Ty::Struct(_)));
                    *base
                }
                Expr::Index { base, .. } => {
                    if self.is_ty(*base, |t| matches!(t, Ty::Slice { is_const: true, .. } | Ty::Str)) { break true; }
                    inline &= self.is_ty(*base, |t| matches!(t, Ty::Array { .. }));
                    *base
                }
                Expr::Deref(b) => { inline = false; *b }
                _ => break false,
            };
            if self.is_ty(base, |t| matches!(t, Ty::Ptr { is_const: true, .. })) { break true; }
            id = base;
        };
        (read_only, packed)
    }

    pub(super) fn is_assignable_place(&self, arena: &Arena, id: ExprId) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY || ty == self.types.error { return true; }
        match arena.get_expr(id).0 {
            Expr::Ident(_) => matches!(
                self.expr_res.get(&id),
                Some(ExprRes::Local(_) | ExprRes::Capture(..) | ExprRes::Global(_) | ExprRes::SelfField(..) | ExprRes::WithField(..))
            ),
            Expr::Deref(_) => true,
            Expr::Field { base, .. } => match self.expr_res.get(&id) {
                Some(ExprRes::Global(_)) => true,
                Some(ExprRes::FieldAccess(..)) => self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) || self.is_assignable_place(arena, *base),
                _ => false,
            },
            Expr::Index { base, checked: false, .. } => {
                let bt = self.expr_ty[base.0 as usize];
                bt == NO_TY || bt == self.types.error
                    || matches!(self.types.get(bt), Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Bytes | Ty::Str)
                    || self.is_assignable_place(arena, *base)
            }
            _ => false,
        }
    }

    pub(super) fn is_const_lvalue(&self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> bool {
        self.place_qualifiers(arena, ctx, id).0
    }

    pub(super) fn check_packed_recv(&mut self, arena: &Arena, ctx: &FnCtx, recv: ExprId, span: Span) {
        if !ctx.report { return; }
        let rt = self.expr_ty[recv.0 as usize];
        if rt == NO_TY || matches!(self.types.get(rt), Ty::Ptr { .. }) { return; }
        if self.place_qualifiers(arena, ctx, recv).1 && self.types.layout(rt).align > 1 {
            self.diags.error("E116", span, "cannot call method on unaligned packed struct field");
        }
    }

    fn check_ident(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, name: &str, (exp_in, mode): (Option<TyId>, u8), span: Span) -> TyId {
        let as_callee = mode & MODE_CALLEE != 0;
        if let Some(t) = ctx.lookup(name) { if ctx.report { self.expr_res.insert(id, ExprRes::Local(name.to_string())); } return t; }
        if let Some((ci, t, is_s)) = ctx.lookup_capture(name) { if ctx.report { self.expr_res.insert(id, ExprRes::Capture(ci, is_s)); } return t; }
        if let Some(im) = self.lookup_implicit_field(ctx, name) {
            let t = self.implicit_field_ty(im);
            self.check_implicit_field(ctx, im, t, span);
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
        if as_callee && let Some(b) = self.resolve_builtin(name) {
            if ctx.report { self.expr_res.insert(id, ExprRes::Builtin(b)); }
            return self.types.u64_;
        }
        if ctx.report {
            if self.report_fn_pointer_capture(ctx, id, span, name, as_callee) { return self.types.error; }
            if !as_callee && let Some(exp) = exp_in && let Ty::Enum(eid) = *self.types.get(exp)
                && self.types.enums[eid.0 as usize].variant_index(name).is_some()
            {
                let en = &self.types.enums[eid.0 as usize].name;
                self.diags.error("E108", span, format!("enum variant '{name}' requires a leading '.' or type prefix: write '.{name}' or '{en}.{name}'"));
                return self.types.error;
            }
            self.suggest_name(ctx, span, name, None, as_callee);
        } else { ctx.note_fn_pointer_miss(id); }
        self.types.error
    }
}
