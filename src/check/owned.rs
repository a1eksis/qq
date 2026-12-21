//! Owned closures use an ordinary inline record and a private receiver method.
use super::call::CallSite;
use super::collect::Checker;
use super::fx::{BindingKind, FnCtx, FxSet, ImplicitField, NO_TY};
use super::*;

const INVOKE: &str = "__invoke$";

#[derive(Default)]
pub(super) struct Owned {
    immutable: FxSet<(StructId, usize)>,
    literals: Vec<(ExprId, StructId)>,
    calls: Vec<(ExprId, ExprId, FnId)>,
}

impl Checker<'_> {
    pub(super) fn is_owned_invoke(&self, fid: FnId) -> bool {
        self.fns[fid.0 as usize].recv.and_then(|sid| self.types.owned_invoke(sid)) == Some(fid)
    }

    pub(super) fn immutable_capture(&self, ctx: &FnCtx, name: &str) -> bool {
        !self.owned.immutable.is_empty()
            && matches!(self.lookup_implicit_field(ctx, name), Some(ImplicitField::SelfField(s, i))
                if self.owned.immutable.contains(&(s, i)))
    }

    pub(super) fn check_owned_lambda(&mut self, arena: &Arena, ctx: &FnCtx, id: ExprId,
                                    params: &[LambdaParam], body: &[StmtId]) -> TyId {
        let span = arena.get_expr(id).1;
        if !params.is_empty() {
            if ctx.report { self.diags.error("E116", span, "owned closure must have no parameters"); }
            return self.types.error;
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
            let fid = self.register_lambda(ctx, body, span, INVOKE.into(), Vec::new(), None);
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
        match *self.types.get(ty) {
            Ty::FnPtr { .. } | Ty::Closure { .. } => true,
            Ty::Struct(sid) => self.types.owned_invoke(sid).is_some(),
            _ => false,
        }
    }

    pub(super) fn owned_call(&mut self, ctx: &mut FnCtx, ty: TyId, site: &CallSite<'_>) -> Option<TyId> {
        let Ty::Struct(sid) = *self.types.get(ty) else { return None };
        let fid = self.types.owned_invoke(sid)?;
        self.non_generic(ctx, site);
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
            if f.fallible || !f.errs.is_empty()
                || !matches!(self.types.get(f.ret), Ty::Void | Ty::Int { .. } | Ty::Float { .. } | Ty::Bool | Ty::Error)
            {
                self.diags.error("E116", span, "owned closure must be infallible and return a scalar or void");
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
    }
}
