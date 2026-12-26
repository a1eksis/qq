//! Structural errors widen only when each escaping member has the same type.
use super::{collect::Checker, fx::*, sigs::emit_insert, *};

impl Checker<'_> {
    fn conflict(&mut self, tag: &str, prev: (Option<TyId>, Span), ty: Option<TyId>, span: Span) {
        let (mut actual, mut previous) = (ty.map(|t| self.types.display(t)), prev.0.map(|t| self.types.display(t)));
        if let (Some(a), Some(b)) = (ty, prev.0) && actual == previous {
            let module = |mi: usize| self.modules.get(mi).map(|m| m.name.as_str());
            let (a, b) = (self.types.display_qualified(a, &module), self.types.display_qualified(b, &module));
            if a != b { (actual, previous) = (Some(a), Some(b)); }
        }
        let label = |name: Option<String>| name.map_or_else(|| tag.to_owned(), |name| format!("{tag}({name})"));
        let loc = self.sm.get(prev.1.file);
        let line = loc.line_number(prev.1.start);
        self.diags.error("E116", span, format!("error '{}' conflicts with '{}' at {}:{line}. Use a different tag or remap the error in a handler",
            label(actual), label(previous), loc.name));
    }

    fn insert_member(&mut self, set: &mut ErrSet, tag: &str, ty: Option<TyId>, span: Span, report: bool) {
        if let Some(prev) = set.member(tag) {
            let unknown = Some(self.types.error);
            if prev.0 == unknown && ty != unknown { set.add(tag, ty, span); }
            else if prev.0 != ty && ty != unknown && report { self.conflict(tag, prev, ty, span); }
        } else { set.add(tag, ty, span); }
    }

    pub(super) fn resolve_err_set(&mut self, arena: &Arena, mi: usize, expr: &ErrSetExpr, span: Span, subst: Option<&FxMap<String, TyId>>, register: bool) -> ErrSet {
        let mut set = ErrSet::new();
        let mut reported_aliases: FxSet<&str> = FxSet::default();
        let mut payloads = expr.payloads.iter().peekable();
        for (i, tag) in expr.add.iter().enumerate() {
            if let Some((_, te, at)) = payloads.next_if(|(idx, _, _)| *idx == i) {
                let mut ty = self.resolve_type_impl(arena, mi, te, *at, subst, true);
                if ty == self.types.void { self.diags.error("E116", *at, "an error payload cannot be void, use the bare tag"); ty = self.types.error; }
                if register { self.register_tag_checked(tag, *at, true); }
                self.insert_member(&mut set, tag, Some(ty), *at, true);
                continue;
            }
            let report_alias = register && reported_aliases.insert(tag.as_str());
            match self.lookup_err_alias_any(mi, tag, span, report_alias) {
                Some(Some(alias)) => {
                    for t in &alias {
                        let (ty, origin) = alias.member(t).unwrap();
                        self.insert_member(&mut set, t, ty, origin, true);
                    }
                }
                Some(None) => {}
                None => {
                    if register { self.register_tag_checked(tag, span, true); }
                    self.insert_member(&mut set, tag, None, span, true);
                }
            }
        }
        for t in &expr.sub {
            let report_alias = register && reported_aliases.insert(t.as_str());
            match self.lookup_err_alias_any(mi, t, span, report_alias) {
                Some(Some(alias)) => for tag in &alias { set.remove(tag); },
                Some(None) => {}
                None => set.remove(t),
            }
        }
        set
    }

    fn raise(&mut self, ctx: &mut FnCtx, tag: &str, ty: Option<TyId>, span: Span) {
        if ctx.report && let Some(fid) = ctx.fn_id
            && let Some(allowed) = &self.fns[fid.0 as usize].errs_explicit
            && let Some(prev) = allowed.member(tag) && prev.0 != ty && ![ty, prev.0].contains(&Some(self.types.error))
        {
            if let (None, Some(required)) = (ty, prev.0) {
                let loc = self.sm.get(prev.1.file);
                let line = loc.line_number(prev.1.start);
                self.diags.error("E116", span, format!(
                    "error '{tag}' requires a payload of type '{}' (declared at {}:{line}). \
                     Use 'fail {tag}(value)' or catch and remap the error",
                    self.types.display(required), loc.name,
                ));
            } else {
                self.conflict(tag, prev, ty, span);
            }
            return;
        }
        self.insert_member(&mut ctx.raised_errs, tag, ty, span, ctx.report);
    }

    pub(super) fn propagate_errors(&mut self, ctx: &mut FnCtx, errs: &ErrSet, span: Span) {
        for tag in errs { self.raise(ctx, tag, errs.payload(tag), span); }
    }

    pub(super) fn check_fail(&mut self, arena: &Arena, ctx: &mut FnCtx, sid: StmtId, tag: &str, span: Span) {
        if ctx.in_defer && ctx.report { self.diags.error("E116", span, "'fail' cannot exit a 'defer' block"); }
        self.register_tag_checked(tag, span, ctx.report);
        let ty = arena.fail_payloads.get(&sid).map(|&e| {
            let declared = ctx.fn_id.and_then(|fid| self.fns[fid.0 as usize].errs_explicit.as_ref()?.member(tag));
            let expected = declared.and_then(|(ty, _)| ty);
            let ty = self.check_expr(arena, ctx, e, expected);
            if ty == self.types.void {
                if ctx.report {
                    let reason = "an error payload cannot be void";
                    let msg = match expected {
                        Some(want) if want != self.types.error && want != self.types.void => {
                            let label = self.types.display(want);
                            if label.contains("<err>") { reason.into() }
                            else { format!("{reason}. Supply a value of type '{label}'") }
                        }
                        Some(_) => reason.into(),
                        None if declared.is_some() => format!("{reason}. Use the bare tag"),
                        None => format!("{reason}. Supply a value or use a bare tag consistently"),
                    };
                    self.diags.error("E116", arena.get_expr(e).1, msg);
                }
                return self.types.error;
            }
            if ctx.report && ty != self.types.error {
                let (expr, site) = arena.get_expr(e);
                let literal = ty == self.types.str_ && (matches!(expr, Expr::Str(_)) || matches!(self.expr_res.get(&e), Some(ExprRes::ConstStr(_))));
                if !literal && !self.is_send_expr_ty(e) {
                    self.diags.error("E116", site, "error payloads must be self-contained values or static text. Copy the borrowed data into an owner");
                }
            }
            ty
        });
        self.raise(ctx, tag, ty, span);
    }

    pub(super) fn report_missing_errors(&mut self, ctx: &FnCtx, fid: FnId, sig_span: Span) {
        let fi = fid.0 as usize;
        let f = &self.fns[fi];
        let allowed = f.errs_explicit.as_ref().unwrap();
        let mut tags = String::new();
        let mut may_fix = true;
        for tag in ctx.raised_errs.difference(allowed) {
            if !tags.is_empty() { tags.push('|'); }
            tags.push_str(tag);
            if let Some(ty) = ctx.raised_errs.payload(tag) {
                let label = self.types.display(ty);
                if label.contains("<err>") { may_fix = false; }
                else {
                    tags.push('(');
                    tags.push_str(&label);
                    tags.push(')');
                }
            }
            if self.excluded.get(&fid).is_some_and(|set| set.contains(tag)) { may_fix = false; }
        }
        if tags.is_empty() { return; }
        let msg = format!("function '{}' raises undeclared error(s): {tags}", f.display_name(&self.types));
        if may_fix {
            let at = self.header_ends.get(fi).map_or(0, |h| h.0);
            emit_insert(self.sm, self.diags, "E104", sig_span, msg, at, &format!("|{tags}"));
        } else {
            self.diags.error("E104", sig_span, msg);
        }
    }

    pub(super) fn discard_errors(&mut self, arena: &Arena, ctx: &mut FnCtx, errs: &ErrSet, arm: Option<&CatchArm>, span: Span) {
        for tag in errs {
            if arm.is_some_and(|a| !a.tags.is_empty() && !a.tags.contains(tag)) { continue; }
            if let Some(ty) = errs.payload(tag) && ty != self.types.error
                && let Some(fid) = self.lookup_close_fn(arena, ty, span, ctx.report)
            {
                self.apply_close(ctx, fid, span, false);
            }
        }
    }

    pub(super) fn catch_ty(&mut self, arm: &CatchArm, rem: &ErrSet, span: Span, report: bool) -> TyId {
        if !arm.is_payload { return self.types.str_; }
        let first = arm.tags.first().and_then(|tag| rem.payload(tag));
        if let Some(ty) = first && arm.tags.iter().all(|t| rem.payload(t) == first) { return ty; }
        if report { self.diags.error("E116", span, "a payload binding requires every matched tag to carry the same payload type"); }
        self.types.error
    }
}

impl Checked {
    pub fn has_err_payloads(&self) -> bool {
        // Subtraction and uninstantiated templates can hide a declared payload from the checked sets.
        self.program.arena.has_payload_type || !self.program.arena.fail_payloads.is_empty()
            || self.fns.iter().any(|f| f.errs.has_payloads() || f.errs_explicit.as_ref().is_some_and(ErrSet::has_payloads))
            || self.err_aliases.values().any(ErrSet::has_payloads)
    }
}
