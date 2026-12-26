use super::*;

impl Checker<'_> {
    pub(super) fn emit_alias_conflict(&mut self, call: Option<(&Arena, Option<(usize, usize)>)>,
        groups: &[Operand], sc: &mut SCtx, id: ExprId, span: Span, msg: String) {
        let sites = call.and_then(|(arena, pair)| self.operand_sites(arena, id, groups, span, pair, sc));
        let next = self.diags.items.len();
        self.emit_e132(sc, id.0, sites.map_or(span, |(_, second)| second), msg);
        if let Some((first, _)) = sites && let Some(diag) = self.diags.items.get_mut(next) {
            diag.origin = Some(crate::span::EffectOrigin { span: first, reason: "conflicting operand here".into(), chain: Vec::new() });
        }
    }

    fn operand_sites(&self, arena: &Arena, id: ExprId, groups: &[Operand], span: Span,
        pair: Option<(usize, usize)>, sc: &SCtx) -> Option<(Span, Span)> {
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
        let mut operands = recv.into_iter().chain(args.iter().map(|a| a.value)).filter(|&e| !literal(arena, e));
        let (first, second) = (operands.next()?, operands.next()?);
        let (first, second) = if operands.next().is_none() { (first, second) } else {
            // Only ordinary calls with a unique repeated local address get extra sites.
            if recv.is_some() || !matches!(self.expr_res.get(&id), Some(ExprRes::Fn(_))) { return None; }
            self.unique_direct_args(arena, args, sc, pair?)?
        };
        let first = arena.get_expr(first).1;
        let second = arena.get_expr(second).1;
        (first.file == span.file && second.file == span.file && span.start <= first.start
            && first.start < second.start).then_some((first, second))
    }

    fn unique_direct_args(&self, arena: &Arena, args: &[CallArg], sc: &SCtx, (i, j): (usize, usize)) -> Option<(ExprId, ExprId)> {
        let local = |e| {
            let Expr::AddrOf(base) = *arena.get_expr(e).0 else { return None };
            if !self.number(base) || !matches!(arena.get_expr(base).0, Expr::Ident(_)) { return None; }
            let ExprRes::Local(name) = self.expr_res.get(&base)? else { return None };
            sc.lookup(name)
        };
        let (first, second) = (args.get(i)?.value, args.get(j)?.value);
        let owner = local(first)?;
        if local(second)? != owner { return None; }
        let mut seen = FxSet::default();
        for (k, arg) in args.iter().enumerate() {
            if k == i || k == j || literal(arena, arg.value) { continue; }
            let root = local(arg.value)?;
            if root == owner || !seen.insert(root) { return None; }
        }
        Some((first, second))
    }
}
