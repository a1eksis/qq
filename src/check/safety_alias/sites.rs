use super::*;

impl Checker<'_> {
    pub(super) fn emit_alias_conflict(&mut self, call: Option<(Inputs<'_>, Option<AliasPair>)>,
        groups: &[Operand], sc: &mut SCtx, id: ExprId, span: Span, owner: &str) {
        let direct = call.and_then(|(_, pair)| match pair { Some(AliasPair::Direct(i, j)) => Some((i, j)), _ => None });
        let sites = call.and_then(|((arena, _, _), pair)| {
            let indexed = match pair {
                Some(AliasPair::IndexedRead(i, j)) => self.indexed_read_sites(arena, id, groups, span, (i, j)),
                _ => None,
            };
            indexed.or_else(|| self.operand_sites(arena, id, groups, span, direct, sc))
        });
        let name = sites.and(call).and_then(|(ctx, _)| self.stored_pointer_owner(ctx, id, sc, groups, direct?)).unwrap_or(owner);
        let msg = format!("cannot borrow '{name}' as mutable while also borrowed in the same call");
        let next = self.diags.items.len();
        self.emit_e132(sc, id.0, sites.map_or(span, |(_, second)| second), msg);
        if let Some((first, _)) = sites && let Some(diag) = self.diags.items.get_mut(next) {
            diag.origin = Some(crate::span::EffectOrigin { span: first, reason: "conflicting operand here".into(), chain: Vec::new() });
        }
    }

    fn indexed_read_sites(&self, arena: &Arena, id: ExprId, groups: &[Operand], span: Span,
        (i, j): (usize, usize)) -> Option<(Span, Span)> {
        let Expr::Call { args, .. } = arena.get_expr(id).0 else { return None };
        let Some(ExprRes::Fn(f)) = self.expr_res.get(&id) else { return None };
        if i >= j || groups.len() != args.len() || args.len() != self.fns[f.0 as usize].params.len() { return None; }
        // A unique write and read pair makes the result independent of row order.
        let [(root, _, path, _)] = groups[j].mutations.as_slice() else { return None };
        let matches = |(r, _, p): &PlaceKey| super::super::safety::globals::root_matches(r, root) && alias_overlap(p, path);
        if groups.iter().enumerate().any(|(k, g)| !g.arenas.is_empty() || k != j && (!g.mutations.is_empty()
            || g.conflicts(root, path, Access::Exclusive) || k != i && g.reads.iter().any(matches))) { return None; }
        // Leave attribution at the call when a competing direct pair could come first.
        for (k, a) in groups.iter().take(i + 1).enumerate() {
            for (_, b) in groups.iter().enumerate().skip(k + 1).take_while(|&(l, _)| (k, l) <= (i, j)) {
                if a.borrows.iter().any(|(root, _, path, access)| b.conflicts(root, path, *access)) { return None; }
            }
        }
        Self::ordered_sites(arena, (args[i].value, args[j].value), span)
    }

    // The field slot can distinguish its target from other owners reachable by the wrapper.
    fn stored_pointer_owner<'a>(&self, (arena, sum, st): Inputs<'_>, call: ExprId, sc: &SCtx,
        groups: &'a [Operand], (i, j): (usize, usize)) -> Option<&'a str> {
        let Expr::Call { args, .. } = arena.get_expr(call).0 else { return None };
        if args.len() != groups.len() || !matches!(self.expr_res.get(&call), Some(ExprRes::Fn(_))) { return None; }
        let field = args.get(i)?.value;
        if !matches!(self.expr_res.get(&field), Some(ExprRes::FieldAccess(..))) || !self.isolated_ptr_field(field, sum) { return None; }
        let targets = self.pointer_values(arena, field, sum, sc, st, false);
        let &(root, _, _) = targets.first()?;
        if root as usize >= sc.vid_name.len() || sc.self_vid == Some(root)
            || targets.iter().any(|(v, off, via)| *v != root || *off != 0 || via.is_some()) { return None; }
        let key = super::super::safety::globals::owner_key(root);
        groups[i].borrows.iter().find_map(|(r, name, path, access)| {
            (r == &key && path.is_empty() && groups[j].borrows.iter().any(|(s, _, p, k)| s == r && p.is_empty() && k.conflicts(*access)))
                .then_some(name.as_str())
        })
    }

    fn operand_sites(&self, arena: &Arena, id: ExprId, groups: &[Operand], span: Span,
        pair: Option<(usize, usize)>, sc: &SCtx) -> Option<(Span, Span)> {
        // Implicit receivers or callee effects can supply a conflict without a source operand.
        if groups.last().is_some_and(|g| g.call_global) { return None; }
        let Expr::Call { callee, args, .. } = arena.get_expr(id).0 else { return None };
        let res = self.expr_res.get(&id);
        let recv = match groups.len().checked_sub(args.len())? {
            0 => None,
            1 => Some(match res {
                Some(ExprRes::MethodCall { recv, .. } | ExprRes::IfaceCall { recv, .. }) => *recv,
                None | Some(ExprRes::Local(_)) if self.is_ty(*callee, |ty| matches!(ty, Ty::Closure { .. })) => *callee,
                _ => return None,
            }),
            _ => return None,
        };
        let mut operands = recv.into_iter().chain(args.iter().map(|a| a.value)).filter(|&e| !literal(arena, e));
        let (first, second) = (operands.next()?, operands.next()?);
        // Operand zero is the written receiver.
        let (first, second) = if operands.next().is_none() {
            (first, second)
        } else if pair == Some((1, 2)) && let [a, b] = args.as_slice()
            && matches!(res, Some(ExprRes::MethodCall { .. }))
            && matches!(arena.get_expr(*callee).0, Expr::Field { base, .. } if recv == Some(*base))
            && [a, b].iter().all(|arg| matches!(arena.get_expr(arg.value).0, Expr::Slice { .. }))
            && groups.iter().all(|g| g.mutations.is_empty() && g.arenas.is_empty())
        {
            (a.value, b.value)
        } else {
            // Only ordinary calls with a unique repeated local address get extra sites.
            if recv.is_some() || !matches!(res, Some(ExprRes::Fn(_))) { return None; }
            self.unique_direct_args(arena, args, sc, pair?)?
        };
        Self::ordered_sites(arena, (first, second), span)
    }

    fn ordered_sites(arena: &Arena, (first, second): (ExprId, ExprId), span: Span) -> Option<(Span, Span)> {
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
