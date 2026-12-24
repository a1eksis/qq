//! Owned closures use an ordinary inline record and a private receiver method.
use super::call::CallSite;
use super::collect::Checker;
use super::fx::{BindingKind, FnCtx, FxMap, FxSet, NO_TY};
use super::*;

const INVOKE: &str = "__invoke$";

#[derive(Default)]
pub(super) struct Owned {
    immutable: FxSet<(StructId, usize)>,
    pub(super) invoked: FxMap<(usize, StructId), Effects>,
    literals: Vec<(ExprId, StructId)>,
    calls: Vec<(ExprId, ExprId, FnId)>,
}

impl Checked {
    // Keep internal type names distinct for reflection and generic lookups.
    pub(super) fn result_label(&self, ty: TyId) -> String {
        self.types.display_with(ty, &|sid| {
            let fid = self.types.owned_invoke(sid)?;
            let f = &self.fns[fid.0 as usize];
            let required = Effects(f.effective_effects().0 & Effects::ENFORCED.0);
            Some(format!("<{}>", self.fmt_fn_sig(f, None, required)))
        })
    }
}

impl Owned {
    fn note_invocation(&mut self, caller: usize, sid: StructId, effects: Effects) -> bool {
        if effects.is_empty() { return false; }
        let mask = self.invoked.entry((caller, sid)).or_insert(Effects::EMPTY);
        let old = *mask;
        *mask = mask.union(effects);
        *mask != old
    }
}

impl Checker<'_> {
    pub(super) fn is_owned_closure(&self, ty: TyId) -> bool {
        matches!(*self.types.get(ty), Ty::Struct(s) if self.types.owned_invoke(s).is_some() || self.types.erased_signature(ty).is_some())
    }

    pub(super) fn diagnostic_type(&self, ty: TyId) -> String {
        if self.is_owned_closure(ty) && self.types.erased_signature(ty).is_none() { "owned closure".into() } else { self.types.display(ty) }
    }

    pub(super) fn is_owned_invoke(&self, fid: FnId) -> bool {
        self.fns[fid.0 as usize].recv.and_then(|sid| self.types.owned_invoke(sid)) == Some(fid)
    }

    // An invocation can change which caller supplies an effect without adding a new bit.
    pub(super) fn note_invocations(&mut self, caller: usize, callee: usize, mask: Effects, direct: bool) -> bool {
        let fid = FnId(callee as u32);
        if direct {
            let Some(sid) = self.fns[callee].recv else { return false };
            return self.types.owned_invoke(sid) == Some(fid) && self.owned.note_invocation(caller, sid, mask);
        }
        if self.owned.invoked.is_empty() { return false; }
        let Some(args) = self.fn_type_subst.get(&fid) else { return false };
        let mut changed = false;
        for &ty in args.values() {
            if let Ty::Struct(s) = *self.types.get(ty)
                && let Some(bits) = self.owned.invoked.get(&(callee, s)).copied()
            {
                changed |= self.owned.note_invocation(caller, s, Effects(bits.0 & mask.0));
            }
        }
        changed
    }

    pub(super) fn immutable_capture(&self, sid: StructId, field: usize) -> bool {
        self.owned.immutable.contains(&(sid, field))
    }

    pub(super) fn check_owned_lambda(&mut self, arena: &Arena, ctx: &FnCtx, id: ExprId,
                                    params: &[LambdaParam], body: &[StmtId], expected: Option<TyId>) -> TyId {
        let span = arena.get_expr(id).1;
        let hint = expected.and_then(|t| self.types.erased_signature(t).or_else(|| ctx.in_probe.then_some(t)));
        let hints = match hint.map(|t| self.types.get(t)) {
            Some(Ty::Closure { params, .. }) => params.clone(),
            _ => Vec::new(),
        };
        let Some(ptys) = self.lambda_param_types(arena, ctx, params, &hints) else { return self.types.error };
        let mut names = FxSet::default();
        for (p, &ty) in params.iter().zip(&ptys) {
            if p.name == "self" {
                if ctx.report { self.diags.error("E116", p.span, "owned closure parameter cannot be named 'self'"); }
                return self.types.error;
            }
            if params.len() > 1 && p.name != "_" && !names.insert(&p.name) {
                if ctx.report { self.diags.error("E118", p.span, format!("duplicate parameter '{}'", p.name)); }
                return self.types.error;
            }
            if ty == self.types.error { return self.types.error; }
            if !self.numeric_element(ty, false) {
                if ctx.report { self.diags.error("E116", p.span, "owned closure parameters must be numeric or bool"); }
                return self.types.error;
            }
        }
        let caps = self.find_lambda_captures(arena, ctx, params, body, true);
        if caps.iter().any(|c| c.2.is_some() || c.3 == BindingKind::Receiver) {
            if ctx.report { self.diags.error("E116", span, "owned closure cannot capture 'self' or an outer capture"); }
            return self.types.error;
        }
        if caps.iter().any(|c| c.1 == self.types.error) { return self.types.error; }
        if caps.iter().any(|c| c.1 == NO_TY || self.contains_void(c.1)) { return self.value_error(ctx, span); }

        // Each monomorphization has its own expression IDs. Reuse the same shell
        // across inference passes, without exposing the method to name lookup.
        let name = format!("__owned${}", id.0);
        let sid = if let Some(&s) = self.struct_map[ctx.module].get(&name) {
            let fields = &self.types.structs[s.0 as usize].fields;
            if fields.len() != caps.len() || fields.iter().zip(&caps).any(|(f, c)| f.name != c.0.as_ref() || f.ty != c.1) {
                if ctx.report { self.diags.error("E116", span, "owned closure captures changed during inference"); }
                return self.types.error;
            }
            s
        } else {
            let s = self.push_struct_shell(ctx.module, name, false, None, span);
            self.types.structs[s.0 as usize].fields = caps.iter().map(|c| StructFieldInfo {
                name: c.0.to_string(), ty: c.1, offset: 0,
            }).collect();
            let signature = params.iter().zip(ptys).map(|(p, ty)| (p.name.clone(), ty, false)).collect();
            let fid = self.register_lambda(ctx, body, span, INVOKE.into(), signature, None);
            self.fns[fid.0 as usize].recv = Some(s);
            self.types.structs[s.0 as usize].owned_invoke = Some(fid);
            s
        };
        for (i, cap) in caps.iter().enumerate() {
            if cap.3.immutable() { self.owned.immutable.insert((sid, i)); }
            else { self.owned.immutable.remove(&(sid, i)); }
        }
        // Only invocation executes the body. Creation depends on inference
        // but does not inherit the callback's effects.
        self.record_caller(ctx, self.types.owned_invoke(sid).expect("owned closure method"));
        if ctx.report {
            for cap in caps { self.fn_values.retire(cap.3); }
            self.owned.literals.push((id, sid));
        }
        self.layout_inline_record(sid)
    }

    pub(super) fn callable_field(&self, ty: TyId) -> bool {
        matches!(*self.types.get(ty), Ty::FnPtr { .. } | Ty::Closure { .. }) || self.is_owned_closure(ty)
    }

    pub(super) fn owned_call(&mut self, ctx: &mut FnCtx, ty: TyId, site: &CallSite<'_>) -> Option<TyId> {
        let Ty::Struct(sid) = *self.types.get(ty) else { return None };
        self.prepare_erased();
        let fid = self.types.owned_invoke(sid)?;
        self.non_generic(ctx, site);
        self.check_packed_recv(site.arena, ctx, site.callee, site.span);
        if ctx.report { self.owned.calls.push((site.id, site.callee, fid)); }
        Some(self.finish_fn_call(ctx, fid, site))
    }

    // The checker reads an immutable arena. Append the typed children once
    // report mode finishes, before computing ownership summaries for this wave.
    pub(super) fn materialize_owned(&mut self, arena: &mut Arena) {
        for (id, sid) in std::mem::take(&mut self.owned.literals) {
            let span = arena.get_expr(id).1;
            let fid = self.types.owned_invoke(sid).expect("owned closure method");
            let f = &self.fns[fid.0 as usize];
            if !matches!(self.types.get(f.ret), Ty::Void | Ty::Int { .. } | Ty::Float { .. } | Ty::Bool | Ty::Error) {
                self.diags.error("E116", span, "owned closure must return a scalar or void");
            }
            let record = &self.types.structs[sid.0 as usize];
            let mut fields = Vec::with_capacity(record.fields.len());
            for cap in &record.fields {
                let value = arena.expr(Expr::Ident(cap.name.clone()), span);
                self.expr_ty.push(cap.ty);
                self.expr_has_err.push(false);
                self.expr_res.insert(value, ExprRes::Local(cap.name.clone()));
                fields.push(LitField { name: None, name_start: 0, value });
            }
            arena.exprs[id.0 as usize].0 = Expr::StructLit { ty: Some(TypeExpr::Named(record.name.clone())), fields };
            // A failed conversion leaves a concrete literal, even when inference recovered with OwnedFn.
            self.expr_ty[id.0 as usize] = self.types.intern(Ty::Struct(sid));
        }
        for (id, recv, func) in std::mem::take(&mut self.owned.calls) {
            // Preserve the callee's value resolution, including an inner call.
            let span = arena.get_expr(recv).1;
            let field = arena.expr(Expr::Field { base: recv, name: INVOKE.into() }, span);
            self.expr_ty.push(NO_TY);
            self.expr_has_err.push(false);
            let Expr::Call { callee, .. } = &mut arena.exprs[id.0 as usize].0 else { unreachable!() };
            *callee = field;
            let res = ExprRes::MethodCall { recv, func };
            self.expr_res.insert(field, res.clone());
            self.expr_res.insert(id, res);
        }
        self.materialize_erased(arena);
    }
}
