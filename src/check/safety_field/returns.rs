//! Field identities preserved through borrowed aggregate returns.
use super::*;

impl Checker<'_> {
    // A subslice, byte-view cast, or unchanged descriptor carries the same field.
    // A later argument could rebind the source before we look up its field.
    pub(super) fn view_base(&self, a: &Arena, mut id: ExprId) -> ExprId {
        loop {
            id = match a.get_expr(id).0 {
                Expr::Slice { base, .. } if self.is_ty(*base, |t| matches!(t, Ty::Str | Ty::Bytes | Ty::Slice { .. })) => *base,
                Expr::Cast { inner, .. } if self.is_ty(id, |t| matches!(t, Ty::Str | Ty::Bytes | Ty::Slice { .. }))
                    && self.is_ty(*inner, |t| matches!(t, Ty::Str | Ty::Bytes | Ty::Slice { .. })) => *inner,
                Expr::Call { args, .. } if args.len() == 1 && self.is_ty(id, |t| matches!(t, Ty::Str | Ty::Bytes | Ty::Slice { .. }))
                    && let Some(f) = self.free_call(id) && self.fns[f.0 as usize].params.len() == 1
                    && let Some(arg) = self.forwarded_arg(a, id, None) => arg,
                _ => return id,
            };
        }
    }

    // The summary includes pointers copied into fresh records. Such a
    // constructor can carry its other inputs without viewing the pointee.
    pub(in super::super) fn borrows_storage(&self, a: &Arena, sum: &SafetySummaries, call: ExprId, pi: usize) -> bool {
        let ty = self.expr_ty[call.0 as usize];
        if self.isolated_storage(ty, &mut 32) { return false; }
        if self.forwarded_arg(a, call, None).is_some() { return false; }
        let Some(f) = self.free_call(call) else { return true };
        let Some(ret) = self.getter_result(a, f) else { return true };
        let Some((param, _, _)) = self.fns[f.0 as usize].params.get(pi) else { return true };
        !matches!(a.get_expr(ret).0, Expr::StructLit { .. }) || !self.forwarded_fields(a, sum, ret, param, &mut 32)
    }

    fn forwarded_fields(&self, a: &Arena, sum: &SafetySummaries, id: ExprId, param: &str, budget: &mut u8) -> bool {
        if *budget == 0 { return false; }
        *budget -= 1;
        match a.get_expr(id).0 {
            Expr::StructLit { fields, .. } => fields.iter().enumerate().all(|(i, f)|
                !self.borrow_view(f.value, self.struct_field_type(id, i, f)) && self.forwarded_fields(a, sum, f.value, param, budget)),
            Expr::Call { .. } if let Some(place) = self.storage_view(a, sum, id) => {
                let (base, _) = self.pointer_path(a, place);
                matches!(self.expr_res.get(&base), Some(ExprRes::Local(n)) if n != param)
            }
            Expr::Call { args, .. } => self.free_call(id).is_some_and(|f| {
                let i = f.0 as usize;
                sum.fn_ret_borrows[i] == 0 && sum.fn_ret_arena[i] == 0 && sum.fn_mutates_param[i] == 0
                    && args.iter().all(|x| self.independent_scalar(self.expr_ty[x.value.0 as usize]) && self.pure_cursor_expr(a, x.value))
            }),
            Expr::Ident(_) | Expr::Str(_) | Expr::None => true,
            _ => self.number(id) && self.pure_cursor_expr(a, id),
        }
    }

    // A direct literal can wrap one view alongside independent storage. An
    // unknown leaf (including a pointer) keeps the borrow on the entire root.
    fn single_storage_view(&self, a: &Arena, sum: &SafetySummaries, id: ExprId, ty: TyId, budget: &mut u8, source: &mut Option<ExprId>) -> bool {
        if ty == NO_TY || *budget == 0 { return false; }
        *budget -= 1;
        let ty = self.types.unwrap_opts(ty);
        match a.get_expr(id).0 {
            Expr::Str(_) | Expr::None => true,
            _ if self.types.is_slice_like(ty) => {
                let Some(v) = Self::cursor_base(a, id) else { return false };
                let place = self.storage_view(a, sum, v).unwrap_or(v);
                (self.scalar_storage(place) || Self::simple_call(a, place)) && source.replace(place).is_none()
            }
            Expr::StructLit { fields, .. } => fields.iter().enumerate().all(|(i, f)|
                self.single_storage_view(a, sum, f.value, self.struct_field_type(id, i, f), budget, source)),
            Expr::ArrayLit(items) => items.iter().all(|&v|
                self.single_storage_view(a, sum, v, self.array_element_type(id), budget, source)),
            _ => self.isolated_storage(ty, budget)
                && (!super::super::fstr::may_exit(a, id) || self.free_call(id).is_some() && Self::simple_call(a, id)),
        }
    }

    pub(super) fn storage_source(&self, a: &Arena, sum: &SafetySummaries, id: ExprId, ty: TyId, budget: &mut u8) -> Option<ExprId> {
        let mut source = None;
        if !self.single_storage_view(a, sum, id, ty, budget, &mut source) { return None; }
        source
    }

    // Resolve each getter within its own scope. A nested call may only pass
    // a field number through an unchanged record address.
    fn view_argument(&self, a: &Arena, id: ExprId, sum: &SafetySummaries, budget: &mut u8) -> Option<(ExprId, usize)> {
        let res = self.expr_res.get(&id)?;
        let &(ExprRes::Fn(func) | ExprRes::MethodCall { func, .. }) = res else { return None };
        let i = func.0 as usize;
        let sig = &self.fns[i];
        let mask = sum.fn_ret_borrows[i];
        if !mask.is_power_of_two() || sig.params.len() >= 64 || sig.has_trust || sig.has_arena_trust
            || (sig.declared_effects.0 | sig.inferred_effects.0) & Effects::MEM.0 != 0
            || sum.fn_ret_arena[i] != 0 || sum.fn_mutates_param[i] != 0 || !Self::preserves_storage(sum, i) { return None; }
        let ret = self.getter_result(a, func)?;
        let place = self.storage_source(a, sum, ret, sig.ret, budget)?;
        let (mut base, mut field) = if matches!(a.get_expr(place).0, Expr::Call { .. }) {
            let (arg, k) = self.view_argument(a, place, sum, budget)?;
            (self.pointer_source(a, arg), Some(k))
        } else { (place, None) };
        if let Expr::AddrOf(v) = *a.get_expr(base).0 { base = v; }
        loop {
            if let Some(k) = self.direct_self_slot(a, base) {
                let ExprRes::MethodCall { recv, .. } = *res else { return None };
                return (mask == 1).then_some((recv, k));
            }
            let Expr::Field { base: parent, .. } = *a.get_expr(base).0 else { break };
            let ExprRes::FieldAccess(_, slot) = self.expr_res.get(&base)? else { return None };
            field = Some(*slot);
            base = parent;
            if !self.is_ty(base, |t| matches!(t, Ty::Struct(_))) { break; }
        }
        if let Expr::Deref(p) = *a.get_expr(base).0 { base = p; }
        let ExprRes::Local(name) = self.expr_res.get(&self.pointer_source(a, base))? else { return None };
        let pi = sig.params.iter().position(|p| p.0 == *name)?;
        if mask != 2 << pi { return None; }
        Some((self.actual(a, id, func, name)?, field?))
    }

    pub(super) fn returned_view_slot(&self, a: &Arena, id: ExprId, root: VarId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> Option<usize> {
        let (arg, field) = self.view_argument(a, id, sum, &mut 32)?;
        if st.borrows.contains_key(&root) || st.arena_borrows.contains_key(&root) || st.glob_alias.contains_key(&root) { return None; }
        let arg = self.pointer_source(a, arg);
        let arg = self.forwarded_arg(a, arg, None).unwrap_or(arg);
        let local = if let Expr::AddrOf(v) = *a.get_expr(arg).0 { v } else { arg };
        let ExprRes::Local(name) = self.expr_res.get(&local)? else { return None };
        let v = sc.lookup(name)?;
        let ty = self.expr_ty[local.0 as usize];
        if ty == NO_TY { return None; }
        let record = match *self.types.get(ty) {
            Ty::Ptr { inner, .. } => {
                if v == root { Self::direct_param(sc, st, v)?; }
                else {
                    // A subrecord at offset zero still has a different layout.
                    let mut found = false;
                    for (owner, whole) in st.pointer_targets(v) {
                        if owner != root { continue; }
                        if !whole { return None; }
                        found = true;
                    }
                    if !found { return None; }
                }
                inner
            }
            Ty::Struct(_) if v == root => ty,
            _ => return None,
        };
        self.isolated_storage(record, &mut 32).then_some(field)
    }
}
