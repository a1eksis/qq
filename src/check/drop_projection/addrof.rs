use super::*;

impl Checker<'_> {
    pub(in crate::check) fn check_addrof_temp(&mut self, arena: &Arena, id: ExprId, inner: ExprId, sum: &SafetySummaries, sc: &mut SCtx) {
        if sc.in_trust || sc.auto.allowed_addr == Some(id) { return; }
        let mut cast = inner;
        loop {
            let source = match arena.get_expr(cast).0 {
                Expr::Cast { inner, .. } => *inner,
                Expr::Try(inner) => { cast = *inner; continue; }
                _ => break,
            };
            let target_ty = self.expr_ty[cast.0 as usize];
            let source_ty = self.expr_ty[source.0 as usize];
            if target_ty == NO_TY || source_ty == NO_TY { break; }
            if target_ty == source_ty { cast = source; continue; }
            let mut wrapped_ty = target_ty;
            while let Some(inner_ty) = self.types.unwrap_opt(wrapped_ty) {
                if inner_ty == source_ty && sum.is_owning_ty(&self.types, source_ty) {
                    self.emit_e123(sc, id, arena.get_expr(id).1, "cannot take address of a temporary owner (bind it first)".into());
                    return;
                }
                wrapped_ty = inner_ty;
            }
            break;
        }
        if let Some(owner) = self.temp_place_root(arena, inner, sum, false) && !self.temp_planned(owner) {
            self.emit_e123(sc, id, arena.get_expr(id).1, "cannot take address of a temporary owner (bind it first)".into());
        }
    }
}
