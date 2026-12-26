use super::*;

impl Walker<'_> {
    pub(super) fn scalar(&self, id: ExprId) -> u8 {
        (!matches!(self.c.expr_res.get(&id), Some(ExprRes::Fn(_) | ExprRes::FnVal(_)
            | ExprRes::MethodCall { .. } | ExprRes::Builtin(_) | ExprRes::ExternFn(_)
            | ExprRes::IfaceCall { .. } | ExprRes::Closure { .. }))
            && matches!(self.c.types.get(self.c.ty_of(id)), Ty::Bool | Ty::Int { .. } | Ty::Float { .. } | Ty::Str | Ty::Bytes)) as u8
    }

    // Read inline scalar storage without loading sibling fields of a copied record.
    pub(super) fn scalar_field(&mut self, id: ExprId, mut base: ExprId) -> Option<u32> {
        if !matches!(self.c.expr_res.get(&id), Some(ExprRes::FieldAccess(..)))
            || !matches!(self.c.types.get(self.c.ty_of(id)), Ty::Bool | Ty::Int { .. } | Ty::Float { .. })
        { return None; }
        let mut depth = self.depth;
        loop {
            let ty = self.c.ty_of(base);
            if depth >= 512 || !matches!(self.c.types.get(ty), Ty::Struct(_)) { return None; }
            match (self.expr(base), self.c.expr_res.get(&base)) {
                (Expr::Field { base: parent, .. }, Some(ExprRes::FieldAccess(..))) => base = *parent,
                (Expr::Ident(_), Some(ExprRes::Local(_))) if !self.facts.moves(ty) => break,
                _ => return None,
            }
            depth += 1;
        }
        let p = self.place(id);
        if self.cfg.places.get(p as usize)?.root_kind != SC_ROOT_LOCAL { return None; }
        self.cfg.expr_seen |= 1 << expr_kind(self.expr(base));
        Some(p)
    }
}
