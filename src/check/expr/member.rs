use super::MODE_PEER;
use crate::ast::{Arena, AssignOp, ExprId, LitField, StmtId, TypeExpr};
use crate::check::collect::Checker;
use crate::check::fx::{FnCtx, ImplicitField, MODE_CALLEE, MODE_VAL};
use crate::check::ExprRes;
use crate::span::Span;
use crate::types::{Effects, StructId, Ty, TyId};

impl Checker<'_> {
    pub(super) fn check_field(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, base: ExprId, name: &str, exp: (Option<TyId>, u8)) -> TyId {
        let (span, as_callee) = (arena.get_expr(id).1, exp.1 & MODE_CALLEE != 0);
        if crate::check::reflect::is_any_type_prop(name)
            && let Some(ty) = self.resolve_type_expr_node(arena, ctx, base)
            && let Some((rty, cv)) = match self.eval_type_prop(ty, name, crate::check::reflect::PropSite::of(arena, base, &ctx.type_subst), (span, ctx.report)) {
                Ok(prop) => prop,
                Err(()) => return self.types.error,
            }
        {
            ctx.read_only.insert(id);
            if ctx.report {
                let res = match (name, cv) {
                    ("size", crate::check::fx::ConstVal::Int(v)) => ExprRes::TypeSize(v as u64),
                    ("align", crate::check::fx::ConstVal::Int(v)) => ExprRes::TypeAlign(v as u64),
                    (_, crate::check::fx::ConstVal::Int(v)) => ExprRes::Const(v as u64),
                    (_, crate::check::fx::ConstVal::Str(i)) => ExprRes::ConstStr(i),
                    (_, crate::check::fx::ConstVal::Float(f)) => ExprRes::FloatConst(f),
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
        if let Some((tmi, _)) = self.as_mod_prefix(arena, ctx, base, name) {
            if let Some(t) = self.check_mod_value(ctx, id, tmi, name, exp, span) { return t; }
            if ctx.report { self.suggest_name(ctx, span, name, Some(tmi), as_callee); }
            return self.types.error;
        }
        let bt = self.check_expr(arena, ctx, base, None);
        if (name == "len" || name == "ptr") && (self.types.is_slice_like(bt) || matches!(self.types.get(bt), Ty::Array { .. })) {
            ctx.read_only.insert(id);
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
                self.check_field_access(ctx, s, idx, ft, span);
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
            ctx.read_only.insert(id);
            if name == "has_close" { let h = u64::from(self.has_close(bt)); if ctx.report { self.expr_res.insert(id, ExprRes::Const(h)); } return self.types.bool_; }
            if !self.require_value_layout(bt, span, ctx.report) { return self.types.error; }
            if ctx.report { let r = self.size_align_res(bt, name == "size"); self.expr_res.insert(id, r); }
            return self.types.u64_;
        }
        if ctx.report && bt != self.types.error {
            self.suggest_member(ctx, span, bt, name, false);
        }
        self.failed_projection(ctx, bt)
    }

    pub(super) fn check_struct_lit(&mut self, arena: &Arena, ctx: &mut FnCtx, ty: Option<&TypeExpr>, fields: &[LitField], (expected, stmt): (Option<TyId>, bool), id: ExprId) -> TyId {
        let span = arena.get_expr(id).1;
        if matches!(ty, Some(TypeExpr::Tuple(v)) if v.is_empty()) {
            return self.check_tuple_lit(arena, ctx, fields, expected, span);
        }
        let st = match ty {
            Some(te) => self.resolve_type_ctx(arena, ctx, te, span),
            None => self.unwrap_exp(expected).unwrap_or(self.types.error),
        };
        let Some((sid, false)) = self.types.source_record(st) else {
            let untyped = ty.is_none() && expected.is_none();
            // A binding parses as a field, so explain it before any unresolved uses.
            let scope = ctx.report && untyped && stmt && fields.iter().any(|f| f.name.is_some());
            if scope { self.scope_error(span); }
            // Keep checking field values without reporting a missing context at every nested literal.
            let before = self.diags.items.len();
            for lf in fields { self.check_expr(arena, ctx, lf.value, Some(self.types.error)); }
            if ctx.report && !scope && (st != self.types.error || untyped) {
                if untyped && before == self.diags.items.len() {
                    if self.if_block_error(arena, id, fields) { return self.types.error; }
                    if stmt && self.call_only_scope(arena, span, fields) {
                        self.scope_error(span);
                        return self.types.error;
                    }
                }
                if ty.is_none() && let Ty::Array { inner, .. } = *self.types.get(st) {
                    let array = self.types.display(st);
                    let msg = if fields.is_empty() && (self.types.is_int(inner) || self.types.is_float(inner)) {
                        format!("declare a zeroed local as 'buf {array}' or list the array elements in '[...]'")
                    } else {
                        format!("expected '{array}' (use '[...]' for array elements)")
                    };
                    self.diags.error("E116", span, msg);
                } else {
                    self.diags.error("E116", span, "struct literal requires a struct type");
                }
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
                    self.check_field_privacy(ctx, sid, k, lf.key_span(span.file, fspan));
                } else {
                    self.suggest_literal_field(ctx, lf.key_span(span.file, fspan), st, fields, i, fspan);
                }
            }
            self.check_initializer(arena, ctx, lf.value, Some(ft), fspan);
        }
        st
    }

    pub(super) fn check_array_lit(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, elems: &[ExprId], exp_in: Option<TyId>) -> TyId {
        if let Some(vt) = exp_in && let Some(et) = self.vec_lit_elem(vt) {
            if !elems.is_empty() { ctx.used_effects = ctx.used_effects.union(Effects::ALLOC); }
            for &el in elems {
                let t = self.check_expr(arena, ctx, el, Some(et));
                self.check_compat_expr(arena, ctx, el, t, et, arena.get_expr(el).1);
            }
            if !ctx.in_probe && !self.pending_vec_lit.iter().any(|&(e, _, _)| e == id) {
                self.pending_vec_lit.push((id, et, ctx.fn_id));
            }
            return vt;
        }
        let elem_exp = exp_in.and_then(|t| match *self.types.get(t) {
            Ty::Array { inner, .. } | Ty::Slice { inner, .. } => Some(inner),
            Ty::Bytes | Ty::Str => Some(self.types.u8_),
            _ => None,
        });
        if elems.is_empty() { return self.types.array(elem_exp.unwrap_or(self.types.u64_), 0); }
        let best = if elem_exp.is_none() && elems.len() > 1 { self.best_array_elem(arena, ctx, elems) } else { 0 };
        let ft = self.check_expr(arena, ctx, elems[best], elem_exp);
        let mut et = elem_exp.unwrap_or(ft);
        for (i, &el) in elems.iter().enumerate() {
            if i == best { continue; }
            let (mode, exp) = if elem_exp.is_none() { (MODE_PEER, self.peer_exp(arena, ctx, el, et)) } else { (MODE_VAL, Some(et)) };
            let t = self.check_expr_inner(arena, ctx, el, exp, mode);
            if elem_exp.is_none() && t != self.types.error && self.types.can_widen(et, t) { et = t; }
        }
        if ctx.report && et == self.types.void {
            let bad = elems.iter().copied().find(|e| self.expr_ty[e.0 as usize] == et).unwrap_or(elems[best]);
            return self.value_error(ctx, arena.get_expr(bad).1);
        }
        // Later elements can widen a mutable view to a read-only one. Check
        // every conversion once, against the final element type.
        let view = self.types.is_slice_like(self.types.unwrap_opts(et));
        for &el in elems {
            let ty = self.expr_ty[el.0 as usize];
            if ty != et || view { self.check_compat_expr(arena, ctx, el, ty, et, arena.get_expr(el).1); }
        }
        self.types.array(et, elems.len() as u64)
    }

    pub(in crate::check) fn check_trust_block(&mut self, arena: &Arena, ctx: &mut FnCtx, is_arena: bool, body: &[StmtId], tail_exp: Option<TyId>) -> TyId {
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

    pub(in crate::check) fn field_hidden(&self, from: usize, sid: StructId, idx: usize) -> bool {
        let si = &self.types.structs[sid.0 as usize];
        si.module != from && !si.name.starts_with("__tup$")
            && (si.fields[idx].name.starts_with('_')
                || self.pkg_fields.contains(&(sid, idx)) && self.modules[si.module].outside(&self.modules[from]))
    }

    // Resolve the slot before checking visibility. Positional literals have no field name.
    fn check_field_privacy(&mut self, ctx: &FnCtx, sid: StructId, idx: usize, span: Span) {
        let si = &self.types.structs[sid.0 as usize];
        if ctx.report && self.field_hidden(ctx.module, sid, idx) {
            self.privacy_error(si.module, &si.fields[idx].name.clone(), span);
            // A shorthand key and its implicit read share a token.
            if let [.., prev, last] = self.diags.items.as_slice()
                && prev.span == span && prev.code == last.code && prev.msg == last.msg {
                self.diags.items.pop();
            }
        }
    }

    pub(in crate::check) fn check_field_access(&mut self, ctx: &mut FnCtx, sid: StructId, idx: usize, fty: TyId, span: Span) {
        self.check_field_privacy(ctx, sid, idx, span);
        let si = &self.types.structs[sid.0 as usize];
        if !si.name.starts_with("__tup$") && si.module != ctx.module && self.modules[si.module].is_std
            && (matches!(self.types.get(fty), Ty::Ptr { .. }) || crate::check::safety::thread::is_uninit_struct(&self.types, self.mod_meta(), sid)
                || crate::check::safety::thread::is_interior_mut_struct(&self.types, self.mod_meta(), sid))
        {
            ctx.used_effects = ctx.used_effects.union(Effects::MEM);
        }
    }

    pub(in crate::check) fn check_ptr_assign(&mut self, ctx: &mut FnCtx, tt: TyId, op: AssignOp, span: Span) {
        if ctx.report && self.types.is_float(tt) && matches!(op, AssignOp::Rem | AssignOp::And | AssignOp::Or | AssignOp::Xor | AssignOp::Shl | AssignOp::Shr) {
            self.diags.error("E116", span, "invalid compound assignment operator on float");
        }
        if !matches!(self.types.get(tt), Ty::Ptr { .. }) { return; }
        if matches!(op, AssignOp::Add | AssignOp::Sub) { ctx.used_effects = ctx.used_effects.union(Effects::MEM); }
        else if ctx.report && matches!(op, AssignOp::Mul | AssignOp::Div | AssignOp::Rem | AssignOp::And | AssignOp::Or | AssignOp::Xor | AssignOp::Shl | AssignOp::Shr | AssignOp::Min | AssignOp::Max) {
            self.diags.error("E116", span, "invalid compound assignment operator on pointer type");
        }
    }

    #[inline]
    pub(in crate::check) fn check_implicit_field(&mut self, ctx: &mut FnCtx, im: ImplicitField, fty: TyId, span: Span) {
        if let ImplicitField::WithField(_, sid, i) = im { self.check_field_access(ctx, sid, i, fty, span); }
    }
}
