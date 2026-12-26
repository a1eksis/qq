use super::{CallSite, ClosureArg, ParamList};
use crate::ast::{Arena, Expr, ExprId, Stmt};
use crate::check::collect::Checker;
use crate::check::fx::{ConstVal, FnCtx};
use crate::check::{Builtin, ExprRes};
use crate::span::Span;
use crate::types::{Effects, FnId, Ty, TyId};

impl Checker<'_> {
    #[inline]
    pub(in crate::check) fn check_arity(&mut self, ctx: &FnCtx, label: &str, want: usize, got: usize, span: Span) {
        if ctx.report && want != got {
            self.diags.error("E111", span, format!("'{label}' expects {want} argument(s), got {got}"));
        }
    }

    #[inline]
    fn param_len(&self, pl: ParamList) -> usize {
        match pl {
            ParamList::Fn(f) => self.fns[f.0 as usize].params.len(),
            ParamList::Extern(e) => self.externs[e.0 as usize].params.len(),
            ParamList::Enum(e, v) => self.types.enums[e.0 as usize].variants[v].fields.len(),
            ParamList::Iface(i, m) => self.types.ifaces[i.0 as usize].methods[m].params.len(),
        }
    }

    #[inline]
    fn param_ty(&self, pl: ParamList, i: usize) -> TyId {
        match pl {
            ParamList::Fn(f) => self.fns[f.0 as usize].params[i].1,
            ParamList::Extern(e) => self.externs[e.0 as usize].params[i].1,
            ParamList::Enum(e, v) => self.types.enums[e.0 as usize].variants[v].fields[i].1,
            ParamList::Iface(id, m) => self.types.ifaces[id.0 as usize].methods[m].params[i].1,
        }
    }

    fn param_find(&self, pl: ParamList, name: &str) -> Option<usize> {
        match pl {
            ParamList::Fn(f) => self.fns[f.0 as usize].params.iter().position(|(n, _, _)| n == name),
            ParamList::Extern(e) => self.externs[e.0 as usize].params.iter().position(|(n, _)| n == name),
            ParamList::Enum(e, v) => self.types.enums[e.0 as usize].variants[v].fields.iter().position(|(n, _, _)| n == name),
            ParamList::Iface(i, m) => self.types.ifaces[i.0 as usize].methods[m].params.iter().position(|(n, _)| n == name),
        }
    }

    fn param_label(&self, pl: ParamList) -> String {
        match pl {
            ParamList::Fn(f) => self.fns[f.0 as usize].display_name(&self.types),
            ParamList::Extern(e) => self.externs[e.0 as usize].name.clone(),
            ParamList::Enum(e, v) => format!("{}.{}", self.types.enums[e.0 as usize].name, self.types.enums[e.0 as usize].variants[v].name),
            ParamList::Iface(i, m) => format!("{}.{}", self.types.ifaces[i.0 as usize].name, self.types.ifaces[i.0 as usize].methods[m].name),
        }
    }

    fn mutable_arg_error(&mut self, fid: FnId, index: usize, from: TyId, call: &CallSite<'_>, id: ExprId) -> bool {
        let f = &self.fns[fid.0 as usize];
        let (name, to, _) = &f.params[index];
        let hint = match (self.types.get(from), self.types.get(*to)) {
            (Ty::Ptr { is_const: true, inner: a }, Ty::Ptr { is_const: false, inner: b }) if a == b =>
                "pass a pointer to a mutable value",
            (Ty::Slice { is_const: true, inner: a }, Ty::Slice { is_const: false, inner: b }) if a == b =>
                "pass a mutable slice",
            (Ty::Slice { is_const: true, inner }, Ty::Bytes) if *inner == self.types.u8_ => "pass a mutable slice",
            _ => return false,
        };
        let label = if f.is_mono {
            let mut callee = call.arena.get_expr(call.callee).0;
            if let Expr::GenericRef { base, .. } = callee { callee = call.arena.get_expr(*base).0; }
            match callee {
                Expr::Ident(n) => n.clone(),
                Expr::Field { base, name } => match call.arena.get_expr(*base).0 {
                    Expr::Ident(prefix) => format!("{prefix}.{name}"),
                    _ => name.clone(),
                },
                _ => f.display_name(&self.types),
            }
        } else { f.display_name(&self.types) };
        self.diags.error("E116", call.arena.get_expr(id).1, format!("parameter '{name}' of '{label}' expects '{}', got '{}' ({hint})",
            self.diagnostic_type(*to), self.diagnostic_type(from)));
        true
    }

    // Propagate a direct return to its uses. Keep any aggregate bound local to this call.
    fn closure_slot(&self, fid: FnId, index: usize, pt: TyId, call: &CallSite<'_>) -> Option<ClosureArg> {
        let (slot, shared, result) = self.closure_bounds.slot(fid, index)?;
        let ret = self.fns[fid.0 as usize].ret;
        let bound = call.expected.filter(|&t| result && ret != pt && t != self.types.error && self.types.can_widen(ret, t))
            .map(|t| if self.types.unwrap_opts(ret) == pt { self.types.unwrap_opts(t) } else { pt });
        let returned = (ret == pt && result).then_some(call.id);
        Some(ClosureArg { slot, shared, bound, returned })
    }

    // Do not turn a closure's own provisional signature into an effect bound.
    fn own_hint(&self, arena: &Arena, id: ExprId, pt: TyId) -> bool {
        if self.expr_ty[id.0 as usize] != pt { return false; }
        let first = match arena.get_expr(id).0 {
            Expr::Lambda { params, .. } => return params.iter().all(|p| p.ty.is_some()),
            Expr::IfExpr { then_body, .. } | Expr::Trust { body: then_body, .. } => then_body.last(),
            Expr::MatchExpr { arms, .. } => arms.first().and_then(|a| a.body.last()),
            _ => None,
        };
        let Some(&s) = first else { return false };
        let Stmt::Expr(head) = arena.get_stmt(s).0 else { return false };
        self.expr_ty[head.0 as usize] == pt && matches!(arena.get_expr(*head).0, Expr::Ident(_) | Expr::Lambda { .. })
    }

    pub(super) fn check_named_args(&mut self, ctx: &mut FnCtx, pl: ParamList, call: &CallSite<'_>) {
        let want = self.param_len(pl);
        let mut views = None;
        let mut arg = |this: &mut Self, ctx: &mut FnCtx, id: ExprId, index: Option<usize>| {
            let exp = index.filter(|&i| i < want).map(|i| this.param_ty(pl, i));
            let param = match (pl, index, exp) {
                (ParamList::Fn(fid), Some(i), Some(pt)) if call.type_args.is_empty() && matches!(this.types.get(pt), Ty::Closure { .. }) =>
                    this.closure_slot(fid, i, pt, call),
                _ => None,
            };
            let hint = exp.filter(|&pt| !param.is_some_and(|p| !p.shared && this.own_hint(call.arena, id, pt)));
            let ty = this.check_expr(call.arena, ctx, id, hint);
            let Some(pt) = exp else { return };
            if this.is_format_view_ty(pt) && ty != pt && let ParamList::Fn(fid) = pl
                && matches!(call.arena.get_expr(id).0, Expr::FStr(_))
                && *views.get_or_insert_with(|| this.accepts_format_views(fid))
                && this.borrow_format(call.arena, ctx, id, ty, pt) { return; }
            if ctx.report && ty != pt && let (ParamList::Fn(fid), Some(i)) = (pl, index)
                && this.mutable_arg_error(fid, i, ty, call, id) { return; }
            this.check_argument(call.arena, ctx, id, ty, pt, param);
        };
        if !call.args.iter().any(|a| a.name.is_some()) {
            if ctx.report && want != call.args.len() {
                if let ParamList::Fn(fid) = pl { self.check_fn_pos_arity(fid, want, call.args.len(), call.span); }
                else { let l = self.param_label(pl); self.diags.error("E111", call.span, format!("'{l}' expects {want} argument(s), got {}", call.args.len())); }
            }
            for (i, a) in call.args.iter().enumerate() {
                arg(self, ctx, a.value, Some(i));
            }
            return;
        }
        if ctx.report && (call.args.len() > want || (!matches!(pl, ParamList::Fn(_)) && call.args.len() != want)) {
            let label = self.param_label(pl);
            self.diags.error("E111", call.span, format!("'{label}' expects {want} argument(s), got {}", call.args.len()));
        }
        let mut order = if ctx.report { Vec::with_capacity(call.args.len()) } else { Vec::new() };
        let mut used = if ctx.report { vec![false; want] } else { Vec::new() };
        for (i, a) in call.args.iter().enumerate() {
            let sp = call.arena.get_expr(a.value).1;
            let pidx = match &a.name {
                Some(an) => match self.param_find(pl, an) {
                    Some(idx) => {
                        if ctx.report {
                            if used[idx] { let l = self.param_label(pl); self.diags.error("E121", sp, format!("duplicate named argument '{an}' in call to '{l}'")); }
                            used[idx] = true;
                        }
                        Some(idx)
                    }
                    None => {
                        if ctx.report { let l = self.param_label(pl); self.diags.error("E121", sp, format!("unknown named argument '{an}' in call to '{l}'")); }
                        None
                    }
                },
                None => {
                    if ctx.report && i < want {
                        if used[i] { let l = self.param_label(pl); self.diags.error("E121", sp, format!("argument {} already provided in call to '{l}'", i + 1)); }
                        used[i] = true;
                    }
                    Some(i)
                }
            };
            if ctx.report { order.push(pidx.unwrap_or(i)); }
            arg(self, ctx, a.value, pidx);
        }
        if ctx.report {
            if let ParamList::Fn(fid) = pl && call.args.len() < want { self.check_missing_fn_args(fid, &used, call.span); }
            self.call_arg_order.insert(call.id, order);
        }
    }

    pub(in crate::check) fn check_args_untyped(&mut self, ctx: &mut FnCtx, call: &CallSite<'_>) -> TyId {
        for a in call.args { self.check_expr(call.arena, ctx, a.value, None); }
        self.types.error
    }

    pub(in crate::check) fn non_generic(&mut self, ctx: &FnCtx, call: &CallSite<'_>) {
        if ctx.report && !call.type_args.is_empty() {
            for t in call.type_args { self.resolve_type_ctx(call.arena, ctx, t, call.span); }
            self.diags.error("E111", call.span, "non-generic call takes no type arguments");
        }
    }

    pub(in crate::check) fn check_comptime_error(&mut self, ctx: &mut FnCtx, call: &CallSite<'_>) -> TyId {
        let prev_d = self.diags.items.len();
        self.check_arity(ctx, "comptime_error", 1, call.args.len(), call.span);
        if let Some(a0) = call.args.first() {
            let sp = call.arena.get_expr(a0.value).1;
            let at = self.check_expr(call.arena, ctx, a0.value, Some(self.types.str_));
            self.check_builtin_arg(ctx, call, "comptime_error", 0, at, self.types.str_);
            for a in call.args.iter().skip(1) { self.check_expr(call.arena, ctx, a.value, None); }
            if ctx.report && self.diags.items.len() == prev_d {
                let subst = (!ctx.type_subst.is_empty()).then_some(&ctx.type_subst);
                let msg = (!self.expr_uses_local_or_implicit(call.arena, ctx, a0.value))
                    .then(|| self.eval_const_as(call.arena, ctx.module, a0.value, false, Some(self.types.str_), subst))
                    .flatten()
                    .and_then(|(cv, _, _, _)| match cv {
                        ConstVal::Str(idx) => Some(String::from_utf8_lossy(&self.const_strs[idx as usize]).into_owned()),
                        _ => None,
                    });
                if let Some(m) = msg {
                    self.diags.error("E116", self.cur_inst_span.unwrap_or(call.span), m);
                } else {
                    self.diags.error("E124", sp, "comptime_error argument must be a compile-time constant 'str'");
                }
            }
        }
        self.types.void
    }

    pub(in crate::check) fn check_asm_u32_call(&mut self, ctx: &mut FnCtx, call: &CallSite<'_>) -> TyId {
        ctx.used_effects = ctx.used_effects.union(Effects::MMIO);
        self.check_arity(ctx, "asm_u32", 1, call.args.len(), call.span);
        let prev_d = self.diags.items.len();
        if let Some(a0) = call.args.first() {
            let sp = call.arena.get_expr(a0.value).1;
            let at = self.check_expr(call.arena, ctx, a0.value, None);
            for a in call.args.iter().skip(1) { self.check_expr(call.arena, ctx, a.value, None); }
            let mut word = 0u32;
            if ctx.report && self.diags.items.len() == prev_d {
                let subst = (!ctx.type_subst.is_empty()).then_some(&ctx.type_subst);
                let is_const = !self.expr_uses_local_or_implicit(call.arena, ctx, a0.value);
                let cv = if is_const {
                    if let Some(subst) = subst {
                        self.eval_const_as(call.arena, ctx.module, a0.value, false, Some(self.types.u32_), Some(subst))
                    } else {
                        self.eval_const(call.arena, ctx.module, a0.value, false)
                    }
                } else { None };
                match cv {
                    Some((ConstVal::Int(v), ty, exact, _)) if self.types.is_int(ty) => {
                        let fits = exact.map_or((0..=u32::MAX as i128).contains(&v), |e| e.fits(32, false));
                        if !fits {
                            self.diags.error("E116", sp, "asm_u32 instruction is outside 0..4294967295 for 'word'");
                        } else if exact.is_some() {
                            word = v as u32;
                        } else {
                            let before = self.diags.items.len();
                            self.check_builtin_arg(ctx, call, "asm_u32", 0, at, self.types.u32_);
                            if self.diags.items.len() == before { word = v as u32; }
                        }
                    }
                    Some(_) if at != self.types.error => self.check_builtin_arg(ctx, call, "asm_u32", 0, at, self.types.u32_),
                    None if self.types.is_int(at) => self.diags.error("E124", sp, "asm_u32 argument must be a compile-time constant 'word'"),
                    None if at != self.types.error => self.check_builtin_arg(ctx, call, "asm_u32", 0, at, self.types.u32_),
                    _ => {}
                }
            }
            if ctx.report { self.expr_res.insert(call.id, ExprRes::Builtin(Builtin::AsmU32(word))); }
        }
        self.types.void
    }

    fn expr_uses_local_or_implicit(&self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> bool {
        match arena.get_expr(id).0 {
            Expr::Ident(n) => ctx.lookup(n).is_some() || ctx.lookup_capture(n).is_some() || self.lookup_implicit_field(ctx, n).is_some(),
            Expr::Unary { inner, .. } | Expr::Cast { inner, .. } | Expr::Try(inner)
            | Expr::AddrOf(inner) | Expr::Deref(inner) => self.expr_uses_local_or_implicit(arena, ctx, *inner),
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } => {
                self.expr_uses_local_or_implicit(arena, ctx, *lhs) || self.expr_uses_local_or_implicit(arena, ctx, *rhs)
            }
            Expr::Field { base, .. } => self.expr_uses_local_or_implicit(arena, ctx, *base),
            Expr::Call { callee, args, .. } => {
                let foldable = if let Expr::Ident(name) = arena.get_expr(*callee).0
                    && !self.expr_res.contains_key(callee)
                {
                    matches!(self.resolve_builtin(name),
                        Some(Builtin::SizeOf | Builtin::AlignOf | Builtin::Rt(crate::mir::RuntimeFn::Umulh)))
                } else { false };
                !foldable || args.iter().any(|a| self.expr_uses_local_or_implicit(arena, ctx, a.value))
            }
            _ => false,
        }
    }
}
