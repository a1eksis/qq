use super::collect::Checker;
use super::fx::FnCtx;
use super::*;
use std::borrow::Cow;

pub(super) enum ArgSite<'a> {
    Named(&'a str, usize),
    Indirect(ExprId, usize),
}

pub(super) fn call_arg_name(arena: &Arena, id: ExprId) -> Option<Cow<'_, str>> {
    let mut callee = arena.get_expr(id).0;
    if let Expr::GenericRef { base, .. } = callee { callee = arena.get_expr(*base).0; }
    match callee {
        Expr::Ident(name) => Some(Cow::Borrowed(name)),
        Expr::Field { base, name } => Some(match arena.get_expr(*base).0 {
            Expr::Ident(prefix) => Cow::Owned(format!("{prefix}.{name}")),
            _ => Cow::Borrowed(name),
        }),
        _ => None,
    }
}

impl Checker<'_> {
    fn satisfies_iface(&mut self, arena: &Arena, sid: StructId, iid: IfaceId, receiver: TyId) -> Result<u32, String> {
        if let Some(&idx) = self.vtable_map.get(&(iid, sid)) { return Ok(idx); }
        self.ensure_iface_methods(arena, sid, iid, self.struct_spans[sid.0 as usize]);
        let sname = || self.diagnostic_type(receiver);
        let iname = &self.types.ifaces[iid.0 as usize].name;
        let methods = &self.types.ifaces[iid.0 as usize].methods;
        let mut fns = Vec::with_capacity(methods.len());
        for m in methods {
            let Some(&fid) = self.method_map[sid.0 as usize].get(&m.name) else {
                return Err(format!("type '{}' does not implement interface '{iname}': missing method '{}'", sname(), m.name));
            };
            let sig = &self.fns[fid.0 as usize];
            if sig.fallible || !sig.errs.is_empty() {
                return Err(format!("method '{}.{}' cannot be fallible to implement '{iname}'", sname(), m.name));
            }
            if sig.params.len() != m.params.len() {
                return Err(format!("method '{}.{}' has {} param(s), '{iname}' expects {}", sname(), m.name, sig.params.len(), m.params.len()));
            }
            for (pi, ((_, pt, _), (_, mt))) in sig.params.iter().zip(&m.params).enumerate() {
                if pt != mt {
                    return Err(format!("method '{}.{}' parameter {} has type '{}', '{iname}' expects '{}'", sname(), m.name, pi + 1, self.types.display(*pt), self.types.display(*mt)));
                }
            }
            if sig.ret != m.ret {
                return Err(format!("method '{}.{}' returns '{}', '{iname}' expects '{}'", sname(), m.name, self.types.display(sig.ret), self.types.display(m.ret)));
            }
            fns.push(fid);
        }
        let idx = self.vtables.len() as u32;
        self.vtables.push((iid, sid, fns));
        self.vtable_map.insert((iid, sid), idx);
        Ok(idx)
    }

    pub(super) fn check_compat_expr(&mut self, arena: &Arena, ctx: &FnCtx, eid: ExprId, from: TyId, to: TyId, span: Span) {
        self.check_compat_at(arena, ctx, eid, (from, to), span, None);
    }

    pub(super) fn check_builtin_arg(&mut self, ctx: &FnCtx, call: &super::call::CallSite<'_>, name: &str, index: usize, from: TyId, to: TyId) {
        let id = call.args[index].value;
        self.check_compat_at(call.arena, ctx, id, (from, to), call.arena.get_expr(id).1, Some(ArgSite::Named(name, index)));
    }

    pub(super) fn check_compat_at(&mut self, arena: &Arena, ctx: &FnCtx, eid: ExprId, (from, to): (TyId, TyId), span: Span, arg: Option<ArgSite<'_>>) {
        if ctx.report && from == self.types.u64_ && from != to && self.types.unwrap_opts(to) == self.types.i64_
            && self.fits_index(arena, ctx, eid) { return; }
        self.check_resolved_expr(arena, ctx, eid, (from, to), span, arg);
    }

    // Delayed checks on block tails must not resolve names in a different scope.
    pub(super) fn check_resolved_expr(&mut self, arena: &Arena, ctx: &FnCtx, eid: ExprId, (from, to): (TyId, TyId), span: Span, arg: Option<ArgSite<'_>>) {
        let to_in = self.types.unwrap_opts(to);
        if !ctx.report {
            if let Ty::Iface(iid) = *self.types.get(to_in) && let Ty::Ptr { is_const: false, inner } = *self.types.get(from) && let Ty::Struct(sid) = *self.types.get(inner) { self.ensure_iface_methods(arena, sid, iid, span); }
            return;
        }
        if self.packed_arr_exprs.contains(&eid) && self.types.is_slice_like(to_in) {
            self.diags.error("E116", span, "cannot slice unaligned packed struct field");
            return;
        }
        if !ctx.in_trust && !ctx.declares_mem && self.const_arr_exprs.contains(&eid) && matches!(self.types.get(to_in), Ty::Slice { is_const: false, .. } | Ty::Bytes) {
            self.diags.error("E114", span, "cannot coerce immutable 'const' array to mutable slice or 'bytes'");
            return;
        }
        if self.types.can_widen(from, to) || self.fits_result(arena, eid, from, to_in) || self.is_owner_view(from, to) { return; }
        if let Ty::Iface(iid) = *self.types.get(to_in) {
            if let Ty::Ptr { is_const, inner } = *self.types.get(from) && let Ty::Struct(sid) = *self.types.get(inner) {
                if is_const {
                    self.diags.error("E116", span, "cannot box const pointer into interface");
                } else {
                    match self.satisfies_iface(arena, sid, iid, inner) {
                        Ok(vt) => {
                            // The vtable is shared, but visibility depends on the site that boxes the pointer.
                            for &fid in &self.vtables[vt as usize].2 {
                                let f = &self.fns[fid.0 as usize];
                                if self.method_hidden(ctx.module, fid, &f.name) {
                                    self.diags.error("E113", span, format!("interface method '{}' is private", f.name));
                                    return;
                                }
                            }
                            self.expr_iface_box.insert(eid, vt);
                        }
                        Err(msg) => { self.diags.error("E116", span, msg); }
                    }
                }
                return;
            }
            if matches!(self.types.get(from), Ty::Struct(_)) {
                let d = self.diagnostic_type(from);
                let hint = match arena.exprs.get(eid.0 as usize) {
                    Some((Expr::Ident(name), _)) => format!("pass '&{name}' for a '*{d}'"),
                    _ => "pass a pointer, as in '&value'".into(),
                };
                self.diags.error("E116", span, format!("cannot coerce '{d}' to interface '{}' ({hint})", self.types.display(to_in)));
                return;
            }
        }
        if self.is_owned_closure(to) && self.is_owned_closure(from) && self.types.erased_signature(to).is_none() && self.types.erased_signature(from).is_none() {
            self.diags.error("E116", span, "type mismatch: each 'move' closure expression has a distinct type");
        } else {
            let msg = match arg {
                Some(ArgSite::Indirect(callee, index)) => {
                    let label = call_arg_name(arena, callee).unwrap_or_else(|| {
                        let ty = self.expr_ty[callee.0 as usize];
                        if matches!(self.types.get(ty), Ty::Closure { .. }) { "closure" } else { "function pointer" }.into()
                    });
                    let mut msg = self.type_mismatch(Some(eid), from, to, Some((&label, index)));
                    if let Some(hint) = self.mutable_arg_hint(from, to) {
                        msg.push_str(" ("); msg.push_str(hint); msg.push(')');
                    }
                    msg
                }
                Some(ArgSite::Named(name, index)) => self.type_mismatch(Some(eid), from, to, Some((name, index))),
                None => self.type_mismatch(Some(eid), from, to, None),
            };
            self.diags.error("E116", span, msg);
        }
    }

    pub(super) fn mutable_arg_hint(&self, from: TyId, to: TyId) -> Option<&'static str> {
        match (self.types.get(from), self.types.get(to)) {
            (Ty::Ptr { is_const: true, inner: a }, Ty::Ptr { is_const: false, inner: b }) if a == b =>
                Some("pass a pointer to a mutable value"),
            (Ty::Slice { is_const: true, inner: a }, Ty::Slice { is_const: false, inner: b }) if a == b =>
                Some("pass a mutable slice"),
            (Ty::Slice { is_const: true, inner }, Ty::Bytes) if *inner == self.types.u8_ => Some("pass a mutable slice"),
            _ => None,
        }
    }

    pub(super) fn type_mismatch(&self, eid: Option<ExprId>, from: TyId, to: TyId, arg: Option<(&str, usize)>) -> String {
        let (mut want, mut got) = (self.diagnostic_type(to), self.diagnostic_type(from));
        if from != to && want == got && want != "owned closure" {
            let module = |mi: usize| self.modules.get(mi).map(|m| m.name.as_str());
            let (a, b) = (self.types.display_qualified(to, &module), self.types.display_qualified(from, &module));
            if a != b { (want, got) = (a, b); }
        }
        let mut msg = match arg {
            Some((name, i)) => format!("argument {} of '{name}' expects '{want}', got '{got}'", i + 1),
            None => format!("type mismatch: expected '{want}', got '{got}'"),
        };
        if let Ty::Opt(inner) = *self.types.get(from)
            && !matches!(self.types.get(to), Ty::Opt(_)) && self.types.can_widen(inner, to)
        {
            msg.push_str(" (use '??' for a fallback or bind the value with 'if value = opt:')");
            return msg;
        }
        // Cast to the payload. A plain value can widen to its optional type.
        let to = self.types.unwrap_opts(to);
        // Only name a local. Repeating a call or field access may read a different value.
        let local = eid.filter(|id| self.expr_ty.get(id.0 as usize) == Some(&from)).and_then(|id| self.expr_res.get(&id));
        if from == self.types.f64_ && to == self.types.f32_ {
            let cast = if let Some(ExprRes::Local(x)) = local { format!("{x} as f32") } else { "as f32".into() };
            msg.push_str(&format!(" (check range and precision before '{cast}')"));
        } else if let (Some(src), Some(max)) = (self.integer_max(from), self.integer_max(to)) {
            let want = self.types.display(to);
            let lower = self.types.is_signed(from);
            let upper = src > max;
            let min = if self.types.is_signed(to) && lower { -1 - max as i64 } else { 0 };
            if let Some(ExprRes::Local(x)) = local {
                let guard = if !lower { format!("{x} <= {max}") }
                    else if !upper { format!("{x} >= 0") }
                    else { format!("{x} >= {min} && {x} <= {max}") };
                msg.push_str(&format!(" (check '{guard}' before '{x} as {want}')"));
            } else {
                let range = if !lower { format!("at most {max}") }
                    else if !upper { "nonnegative".into() }
                    else { format!("between {min} and {max}") };
                msg.push_str(&format!(" (check the result is {range} before 'as {want}')"));
            }
        }
        msg
    }

    pub(super) fn missing_result(&mut self, arena: &Arena, fi: usize, sig: Span, body: &[StmtId], value: bool) {
        let name = self.fns[fi].display_name(&self.types);
        let (site, gap) = self.result_block_gap(arena, sig, body, value);
        let hint = gap.hint(false);
        self.emit_result_error(site, sig, format!("function '{name}' must return a value on all paths ({hint})"), "result required by this function");
    }

    pub(super) fn missing_owner_result(&mut self, arena: &Arena, id: ExprId) {
        let at = arena.get_expr(id).1;
        let (site, gap) = self.result_expr_gap(arena, at, id, true);
        let hint = gap.hint(true);
        self.emit_result_error(site, at, format!("owning expression must yield a value on all paths ({hint})"), "owning expression starts here");
    }

    pub(super) fn catch_none_condition(&self, arena: &Arena, id: ExprId, ty: TyId, before: usize) -> bool {
        self.diags.items.len() > before && matches!(arena.get_expr(id).0, Expr::Catch { arms, .. }
            if arms.iter().any(|a| self.catch_none_tail(arena, &a.body, ty) && !self.stmts_diverge(arena, &a.body)))
    }

    fn catch_none_tail(&self, arena: &Arena, body: &[StmtId], ty: TyId) -> bool {
        ty != self.types.void && ty != self.types.error && !self.types.is_opt(ty) && body.last().is_some_and(|&s| {
            matches!(arena.get_stmt(s).0, Stmt::Expr(e) if matches!(arena.get_expr(*e).0, Expr::None))
        })
    }

    pub(super) fn check_catch_tail(&mut self, arena: &Arena, ctx: &FnCtx, body: &[StmtId], inner: ExprId, (from, to): (TyId, TyId), site: Span) {
        if !self.catch_none_tail(arena, body, to) {
            self.check_tail_compat(arena, ctx, body, from, to, site);
            return;
        }
        let (source, at) = arena.get_expr(inner);
        let reason = if matches!(source, Expr::Call { .. }) { "success type comes from this call" } else { "success type comes from this expression" };
        let msg = format!("catch arm must yield '{}' or exit (use 'return none' in a function returning an optional)", self.types.display(to));
        self.emit_result_error(site, at, msg, reason);
    }

    fn emit_result_error(&mut self, site: Span, at: Span, msg: String, reason: &str) {
        self.diags.error("E116", site, msg);
        if (site.file, site.start) != (at.file, at.start) {
            self.diags.items.last_mut().unwrap().origin = Some(crate::span::EffectOrigin {
                span: at, reason: reason.into(), chain: Vec::new(),
            });
        }
    }

    fn result_block_gap(&self, arena: &Arena, fallback: Span, body: &[StmtId], value: bool) -> (Span, ResultGap) {
        let Some(&last) = body.last() else { return (fallback, ResultGap::Value); };
        let (st, at) = arena.get_stmt(last);
        match st {
            Stmt::If { then_body, elifs, else_body, .. } => self.result_if_gap(arena, at, then_body, elifs, else_body, value),
            Stmt::Match { scrut, arms } => self.result_match_gap(arena, at, *scrut, arms, value),
            Stmt::Trust { body, .. } => self.result_block_gap(arena, at, body, value),
            Stmt::Expr(e) => self.result_expr_gap(arena, at, *e, value),
            _ => (at, ResultGap::Value),
        }
    }

    fn result_expr_gap(&self, arena: &Arena, at: Span, id: ExprId, value: bool) -> (Span, ResultGap) {
        match arena.get_expr(id).0 {
            Expr::IfExpr { then_body, elifs, else_body, .. } => self.result_if_gap(arena, at, then_body, elifs, else_body, value),
            Expr::MatchExpr { scrut, arms } => self.result_match_gap(arena, at, *scrut, arms, value),
            Expr::Trust { body, .. } => self.result_block_gap(arena, at, body, value),
            Expr::Catch { inner, arms, .. } => {
                if !self.expr_exits(arena, *inner, value) { return self.result_expr_gap(arena, arena.get_expr(*inner).1, *inner, value); }
                arms.iter().find(|a| !self.block_exits(arena, &a.body, value))
                    .map_or((at, ResultGap::Value), |a| self.result_block_gap(arena, at, &a.body, value))
            }
            _ => (at, ResultGap::Value),
        }
    }

    fn result_if_gap(&self, arena: &Arena, at: Span, then: &[StmtId], elifs: &[(Option<String>, ExprId, Vec<StmtId>)], other: &[StmtId], value: bool) -> (Span, ResultGap) {
        if other.is_empty() { return (at, ResultGap::Else); }
        let branches = std::iter::once(then).chain(elifs.iter().map(|(_, _, b)| b.as_slice())).chain(std::iter::once(other));
        branches.into_iter().find(|b| !self.block_exits(arena, b, value))
            .map_or((at, ResultGap::Value), |b| self.result_block_gap(arena, at, b, value))
    }

    fn result_match_gap(&self, arena: &Arena, at: Span, scrut: ExprId, arms: &[MatchArm], value: bool) -> (Span, ResultGap) {
        let ty = self.expr_ty[scrut.0 as usize];
        if ty == super::fx::NO_TY || !super::safety_util::match_is_exhaustive(&self.types, ty, arms) {
            return (at, ResultGap::Match);
        }
        arms.iter().find(|a| !self.block_exits(arena, &a.body, value))
            .map_or((at, ResultGap::Value), |a| self.result_block_gap(arena, at, &a.body, value))
    }
}

enum ResultGap { Value, Else, Match }

impl ResultGap {
    fn hint(self, owned: bool) -> &'static str {
        match self {
            Self::Value if owned => "end this branch with a value",
            Self::Value => "add a final value or return one explicitly",
            Self::Else if owned => "add an 'else' branch that produces a value",
            Self::Else => "add an 'else' result or return a value after the 'if'",
            Self::Match => "add a result for the remaining match cases",
        }
    }
}
