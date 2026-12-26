use super::*;

impl Checker<'_> {
    pub(super) fn emit_alias_conflict(&mut self, call: Option<Inputs<'_>>, groups: &[Operand], sc: &mut SCtx, id: ExprId, span: Span, msg: String) {
        let sites = call.and_then(|(arena, _, _)| self.operand_sites(arena, id, groups, span));
        let next = self.diags.items.len();
        self.emit_e132(sc, id.0, sites.map_or(span, |(_, second)| second), msg);
        if let Some((first, _)) = sites && let Some(diag) = self.diags.items.get_mut(next) {
            diag.origin = Some(crate::span::EffectOrigin { span: first, reason: "conflicting operand here".into(), chain: Vec::new() });
        }
    }

    fn operand_sites(&self, arena: &Arena, id: ExprId, groups: &[Operand], span: Span) -> Option<(Span, Span)> {
        // Implicit receivers or callee effects can supply a conflict without a source operand.
        if groups.last().is_some_and(|g| g.call_global) { return None; }
        let Expr::Call { callee, args, .. } = arena.get_expr(id).0 else { return None };
        let recv = match groups.len().checked_sub(args.len())? {
            0 => None,
            1 => Some(match self.expr_res.get(&id) {
                Some(ExprRes::MethodCall { recv, .. } | ExprRes::IfaceCall { recv, .. }) => *recv,
                None | Some(ExprRes::Local(_)) if self.is_ty(*callee, |ty| matches!(ty, Ty::Closure { .. })) => *callee,
                _ => return None,
            }),
            _ => return None,
        };
        // Keep the call as the diagnostic site when there are several possible pairs.
        let mut operands = recv.into_iter().chain(args.iter().map(|a| a.value)).filter(|&e| !literal(arena, e));
        let first = arena.get_expr(operands.next()?).1;
        let second = arena.get_expr(operands.next()?).1;
        (operands.next().is_none() && first.file == span.file && second.file == span.file
            && span.start <= first.start && first.start < second.start).then_some((first, second))
    }
}
