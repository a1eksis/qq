// Keep addresses valid across call arguments, index expressions and assignment values.
// A two-phase call borrow still has to be exclusive when the call starts.
use super::collect::Checker;
use super::fx::{FxSet, NO_TY};
use super::safety_state::{SCtx, State, VarId};
use super::safety_sum::SafetySummaries;
use super::*;

struct ReserveHead {
    root: VarId,
    func: FnId,
    slot: usize,
    nested: Option<ExprId>,
    field: Option<usize>,
}

impl Checker<'_> {
    pub(super) fn scalar_leaf(&self, arena: &Arena, mut e: ExprId, input: bool) -> bool {
        if !self.number(e) { return false; }
        while let Expr::Field { base, .. } = arena.get_expr(e).0 { e = *base; }
        // Only a copied scalar input to the nested call can read an index.
        if input && let Expr::Index { base, idx, .. } = *arena.get_expr(e).0 {
            if !self.is_local_expr(idx) && !matches!(arena.get_expr(idx).0, Expr::Int(_)) { return false; }
            e = base;
            while let Expr::Field { base, .. } = arena.get_expr(e).0 { e = *base; }
            return matches!(self.expr_res.get(&e), Some(ExprRes::Local(_) | ExprRes::SelfField(..)));
        }
        matches!(arena.get_expr(e).0, Expr::Ident(_) | Expr::Int(_) | Expr::Float(_) | Expr::Bool(_))
    }

    // A local address stays fixed through a scalar or disjoint-field update.
    // Exclude pointer copies, embedded views and by-value arguments, which can transfer owners.
    fn local_reservation(&self, arena: &Arena, head: ExprId, method: bool, rows: bool, sc: &SCtx, st: &State) -> Option<VarId> {
        let base = match arena.get_expr(head).0 {
            Expr::AddrOf(e) => *e,
            _ if method => head,
            _ => return None,
        };
        let ExprRes::Local(name) = self.expr_res.get(&base)? else { return None };
        let v = sc.lookup(name)?;
        if sc.params.contains_key(&v) || st.alias.contains(&v) || st.param_alias.contains(&v) || st.retained.contains(&v)
            || st.borrows.contains_key(&v) || st.arena_borrows.contains_key(&v) || st.glob_alias.contains_key(&v) { return None; }
        self.isolated(self.expr_ty[base.0 as usize], &mut 32, rows, false).then_some(v)
    }

    // Read-only inputs to a disjoint-field helper: scalars, literals, string views, or pure method calls on other locals.
    fn reserve_arg(&self, (arena, sum, st): (&Arena, &SafetySummaries, &State), sc: &SCtx, root: VarId, e: ExprId, depth: u8) -> bool {
        if depth > 8 { return false; }
        if self.scalar_leaf(arena, e, true) { return true; }
        let distinct_local = |id: ExprId| match self.expr_res.get(&id) {
            Some(ExprRes::Local(n)) => sc.lookup(n).is_some_and(|v| {
                v != root && !st.borrows.get(&v).is_some_and(|bs| bs.contains(&root))
                    && !st.arena_borrows.get(&v).is_some_and(|bs| bs.contains(&root))
            }),
            _ => false,
        };
        match arena.get_expr(e).0 {
            Expr::Str(_) | Expr::Char(_) | Expr::None => true,
            Expr::Ident(_) => self.is_ty(e, |t| matches!(t, Ty::Str)) && distinct_local(e),
            Expr::Field { base, .. } => self.is_ty(e, |t| matches!(t, Ty::Str))
                && self.reserve_arg((arena, sum, st), sc, root, *base, depth + 1),
            Expr::Slice { base, start, end } => self.is_ty(e, |t| matches!(t, Ty::Str))
                && self.reserve_arg((arena, sum, st), sc, root, *base, depth + 1)
                && start.is_none_or(|x| self.scalar_leaf(arena, x, true))
                && end.is_none_or(|x| self.scalar_leaf(arena, x, true)),
            Expr::Call { args, .. } => {
                let Some(&ExprRes::MethodCall { recv, func }) = self.expr_res.get(&e) else { return false };
                let f = &self.fns[func.0 as usize];
                if f.fallible || f.has_arena_trust || sum.mutates_receiver(func)
                    || sum.closes_slot(func, 0) || sum.arena_mutates_slot(func, 0)
                    || sum.globals.fn_mut_mask(func) != 0
                    || (f.declared_effects.0 | f.inferred_effects.0) & Effects::ENFORCED.0 != 0 { return false; }
                let mut base = recv;
                while let Expr::Field { base: b, .. } = arena.get_expr(base).0 { base = *b; }
                if let Expr::Index { base: arr, idx, .. } = *arena.get_expr(base).0 {
                    if !self.scalar_leaf(arena, idx, true) { return false; }
                    base = arr;
                    while let Expr::Field { base: b, .. } = arena.get_expr(base).0 { base = *b; }
                }
                distinct_local(base) && self.is_ty(e, |t| matches!(t, Ty::Str) || matches!(t, Ty::Int { .. } | Ty::Bool | Ty::Float { .. }))
                    && args.iter().all(|a| self.reserve_arg((arena, sum, st), sc, root, a.value, depth + 1))
            }
            _ => false,
        }
    }

    // A direct call with one pointer, evaluated first. Only the outer receiver
    // may descend through inline records. Indexes and pointer fields can move.
    fn reservation_head(
        &self, (arena, sum, st): (&Arena, &SafetySummaries, &State), id: ExprId, skip: usize, sc: &SCtx, rows: bool, root_hint: Option<VarId>,
    ) -> Option<ReserveHead> {
        let Expr::Call { args, .. } = arena.get_expr(id).0 else { return None };
        let (func, mut head, slot) = match *self.expr_res.get(&id)? {
            ExprRes::MethodCall { recv, func } => (func, Some(recv), 0),
            ExprRes::Fn(f) => {
                let sig = &self.fns[f.0 as usize];
                if sig.recv.is_some() || sig.recv_enum.is_some() {
                    (f, None, 0)
                } else {
                    let p = self.call_arg_order.get(&id).and_then(|o| o.first().copied()).unwrap_or(0);
                    let first = args.first()?.value;
                    if sig.params.get(p)?.1 != self.expr_ty[first.0 as usize] { return None; }
                    (f, Some(first), p + 1)
                }
            }
            _ => return None,
        };
        let mut nested = None;
        for (idx, a) in args.iter().enumerate() {
            let group = idx + usize::from(slot == 0);
            if group == 0 { continue; }
            if group == skip { nested = Some(a.value); }
            else if !(self.scalar_leaf(arena, a.value, skip == 0)
                || (rows && skip == 0 && root_hint.is_some_and(|r| self.reserve_arg((arena, sum, st), sc, r, a.value, 0)))) { return None; }
        }
        let mut field = None;
        if slot == 0 && skip != 0 {
            while let Some(e) = head {
                match self.expr_res.get(&e) {
                    Some(&ExprRes::SelfField(_, fi)) => { field = Some(fi); head = None; }
                    Some(&ExprRes::FieldAccess(_, fi)) => {
                        let Expr::Field { base, .. } = arena.get_expr(e).0 else { return None };
                        field = Some(fi);
                        head = Some(*base);
                    }
                    _ => break,
                }
                if !self.is_ty(e, |t| matches!(t, Ty::Struct(_))) { return None; }
            }
        }
        let root = match head {
            None => {
                let v = Self::direct_param(sc, st, sc.self_vid?)?;
                if rows {
                    let sid = sc.auto.caller.and_then(|cf| self.fns[cf.0 as usize].recv)?;
                    if !self.isolated_fields(sid, &mut 32, true, false) { return None; }
                }
                v
            }
            Some(e) => {
                let pr = self.parameter_root(e, sc, st).filter(|_| {
                    !rows || self.is_ty(e, |t| matches!(t, Ty::Ptr { inner, .. } if self.isolated(*inner, &mut 32, true, false)))
                });
                pr.or_else(|| self.local_reservation(arena, e, slot == 0, rows, sc, st))?
            }
        };
        Some(ReserveHead { root, func, slot, nested, field })
    }

    // A method can reserve an address within a record. Require the nested
    // operation to touch only scalar values, without replacing any containers.
    fn scalar_update(&self, arena: &Arena, f: FnId) -> bool {
        let Some((fid, _, req, ens, body)) = self.fn_bodies.get(f.0 as usize) else { return false };
        if *fid != f || body.is_empty() || !req.is_empty() || !ens.is_empty() { return false; }
        body.iter().all(|&s| match *arena.get_stmt(s).0 {
            Stmt::IncDec { target, .. } | Stmt::Expr(target) | Stmt::Return(Some(target)) => self.scalar_leaf(arena, target, false),
            Stmt::Assign { target, value, .. } => self.scalar_leaf(arena, target, false) && self.scalar_leaf(arena, value, false),
            _ => false,
        })
    }

    // Resolve top-level field index on `self` for direct inline field paths (`self.pool`, `pool`, `self.a.b`).
    fn direct_self_top_field(&self, arena: &Arena, mut e: ExprId) -> Option<usize> {
        let mut field = None;
        loop {
            match self.expr_res.get(&e) {
                Some(&ExprRes::SelfField(_, fi)) => return Some(fi),
                Some(&ExprRes::FieldAccess(_, fi)) => {
                    let Expr::Field { base, .. } = arena.get_expr(e).0 else { return None };
                    if field.is_some() && !self.is_ty(e, |t| matches!(t, Ty::Struct(_))) { return None; }
                    field = Some(fi);
                    e = *base;
                }
                Some(ExprRes::Local(n)) if n == "self" => return field,
                _ => return None,
            }
        }
    }

    // Verify a helper method expression only touches `self` through inline fields disjoint from `avoid`.
    fn disjoint_expr(&self, arena: &Arena, sum: &SafetySummaries, e: ExprId, avoid: usize, depth: u8) -> bool {
        if depth > 16 { return false; }
        match arena.get_expr(e).0 {
            Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Char(_) | Expr::Str(_) | Expr::None => true,
            Expr::Ident(_) => match self.expr_res.get(&e) {
                Some(&ExprRes::SelfField(_, fi)) => fi != avoid,
                Some(ExprRes::Local(n)) => n != "self",
                Some(ExprRes::Const(_) | ExprRes::FloatConst(_) | ExprRes::ConstStr(_) | ExprRes::ConstArray(_) | ExprRes::EnumVal(..)) => true,
                _ => false,
            },
            Expr::Field { base, .. } => {
                if let Some(fi) = self.direct_self_top_field(arena, e) { fi != avoid }
                else { self.disjoint_expr(arena, sum, *base, avoid, depth + 1) }
            }
            Expr::Unary { inner, .. } | Expr::Cast { inner, .. } => self.disjoint_expr(arena, sum, *inner, avoid, depth + 1),
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } | Expr::Index { base: lhs, idx: rhs, .. } =>
                self.disjoint_expr(arena, sum, *lhs, avoid, depth + 1) && self.disjoint_expr(arena, sum, *rhs, avoid, depth + 1),
            Expr::Slice { base, start, end } => self.disjoint_expr(arena, sum, *base, avoid, depth + 1)
                && start.is_none_or(|x| self.disjoint_expr(arena, sum, x, avoid, depth + 1))
                && end.is_none_or(|x| self.disjoint_expr(arena, sum, x, avoid, depth + 1)),
            Expr::StructLit { fields, .. } => fields.iter().all(|f| self.disjoint_expr(arena, sum, f.value, avoid, depth + 1)),
            Expr::ArrayLit(es) | Expr::ChainedCmp { vals: es, .. } => es.iter().all(|&x| self.disjoint_expr(arena, sum, x, avoid, depth + 1)),
            Expr::Call { args, .. } => match self.expr_res.get(&e) {
                Some(&ExprRes::MethodCall { recv, func }) => {
                    let sig = &self.fns[func.0 as usize];
                    let eff = sig.declared_effects.0 | sig.inferred_effects.0;
                    if sig.fallible || sig.has_arena_trust || eff & (Effects::MEM.0 | Effects::STATE.0) != 0
                        || (sig.has_trust && !self.modules[sig.module].is_std)
                        || sum.closes_slot(func, 0) || sum.arena_mutates_slot(func, 0)
                        || sum.stores_to_global(func, 0) || sum.globals.fn_mut_mask(func) != 0 { return false; }
                    let recv_ok = if let Some(fi) = self.direct_self_top_field(arena, recv) { fi != avoid }
                        else { self.disjoint_expr(arena, sum, recv, avoid, depth + 1) };
                    recv_ok && args.iter().all(|a| self.disjoint_expr(arena, sum, a.value, avoid, depth + 1))
                }
                Some(&ExprRes::Fn(func)) => {
                    let sig = &self.fns[func.0 as usize];
                    let eff = sig.declared_effects.0 | sig.inferred_effects.0;
                    if sig.recv.is_some() || sig.recv_enum.is_some() || sig.fallible || sig.has_trust || sig.has_arena_trust
                        || eff & (Effects::MEM.0 | Effects::STATE.0) != 0 || sum.globals.fn_mut_mask(func) != 0 { return false; }
                    args.iter().all(|a| self.disjoint_expr(arena, sum, a.value, avoid, depth + 1))
                }
                Some(ExprRes::EnumConstruct(..)) => args.iter().all(|a| self.disjoint_expr(arena, sum, a.value, avoid, depth + 1)),
                _ => false,
            },
            _ => false,
        }
    }

    fn disjoint_target(&self, arena: &Arena, e: ExprId, avoid: usize) -> bool {
        if let Some(fi) = self.direct_self_top_field(arena, e) { return fi != avoid; }
        matches!(self.expr_res.get(&e), Some(ExprRes::Local(n)) if n != "self")
    }

    fn disjoint_stmts(&self, arena: &Arena, sum: &SafetySummaries, stmts: &[StmtId], avoid: usize, depth: u8) -> bool {
        if depth > 8 { return false; }
        stmts.iter().all(|&sid| match arena.get_stmt(sid).0 {
            Stmt::DeclVar { value: Some(v), .. } | Stmt::Expr(v) | Stmt::Return(Some(v)) =>
                self.disjoint_expr(arena, sum, *v, avoid, depth + 1),
            Stmt::DeclVar { value: None, .. } | Stmt::Return(None) | Stmt::Break | Stmt::Continue => true,
            Stmt::Assign { target, value, .. } =>
                self.disjoint_target(arena, *target, avoid) && self.disjoint_expr(arena, sum, *value, avoid, depth + 1),
            Stmt::IncDec { target, .. } => self.disjoint_target(arena, *target, avoid),
            Stmt::If { cond_bind: None, cond, then_body, elifs, else_body } =>
                self.disjoint_expr(arena, sum, *cond, avoid, depth + 1)
                && self.disjoint_stmts(arena, sum, then_body, avoid, depth + 1)
                && elifs.iter().all(|(b, c, bd)| b.is_none() && self.disjoint_expr(arena, sum, *c, avoid, depth + 1) && self.disjoint_stmts(arena, sum, bd, avoid, depth + 1))
                && self.disjoint_stmts(arena, sum, else_body, avoid, depth + 1),
            Stmt::ForRange { start, end, filter, invs, body, .. } =>
                invs.is_empty() && self.disjoint_expr(arena, sum, *start, avoid, depth + 1)
                && self.disjoint_expr(arena, sum, *end, avoid, depth + 1)
                && filter.is_none_or(|x| self.disjoint_expr(arena, sum, x, avoid, depth + 1))
                && self.disjoint_stmts(arena, sum, body, avoid, depth + 1),
            Stmt::While { bind: None, cond, invs, body } =>
                invs.is_empty() && self.disjoint_expr(arena, sum, *cond, avoid, depth + 1)
                && self.disjoint_stmts(arena, sum, body, avoid, depth + 1),
            _ => false,
        })
    }

    // Method `f` only mutates direct inline fields of `self` disjoint from `avoid` and returns a flat value.
    fn disjoint_field_update(&self, arena: &Arena, sum: &SafetySummaries, f: FnId, avoid: usize) -> bool {
        let sig = &self.fns[f.0 as usize];
        if sig.recv.is_none() || sig.fallible || sig.has_trust || sig.has_arena_trust { return false; }
        let effects = sig.declared_effects.0 | sig.inferred_effects.0;
        if effects & !(Effects::ALLOC.0 | Effects::DIV.0 | Effects::PANIC.0) != 0 { return false; }
        if !self.numeric_element(sig.ret, true) { return false; }
        let Some((fid, _, req, ens, body)) = self.fn_bodies.get(f.0 as usize) else { return false };
        *fid == f && !body.is_empty() && req.is_empty() && ens.is_empty()
            && self.disjoint_stmts(arena, sum, body, avoid, 0)
    }

    pub(super) fn can_reserve(&self, ctx: (&Arena, &SafetySummaries, &State), sc: &SCtx, id: ExprId, i: usize, j: usize) -> bool {
        if i != 0 || j == 0 { return false; }
        let (arena, sum, _) = ctx;
        if let Some(outer) = self.reservation_head(ctx, id, j, sc, false, None)
            && let Some(inner_e) = outer.nested && self.number(inner_e)
            && let Some(inner) = self.reservation_head(ctx, inner_e, 0, sc, false, None)
        {
            let sig = &self.fns[inner.func.0 as usize];
            let effects = sig.declared_effects.0 | sig.inferred_effects.0;
            if outer.root == inner.root && inner.slot < 16 && !sig.fallible && !sig.has_trust && !sig.has_arena_trust
                && effects & !(Effects::MEM.0 | Effects::STATE.0 | Effects::DIV.0) == 0
                && (outer.slot != 0 || (effects & (Effects::MEM.0 | Effects::STATE.0) == 0 && self.scalar_update(arena, inner.func)))
                && !sum.closes_slot(inner.func, inner.slot) && !sum.arena_mutates_slot(inner.func, inner.slot)
                && !sum.stores_to_global(inner.func, inner.slot) && !sum.stores_into(inner.func, inner.slot, inner.slot)
            {
                return true;
            }
        }
        // Disjoint-field nested method call: e.g. `t.cells.push(t.add_str("hello"))` where `add_str`
        // only mutates inline fields of `t` disjoint from `cells` and returns a non-borrowing value.
        let Some(outer) = self.reservation_head(ctx, id, j, sc, true, None) else { return false };
        let (0, Some(inner_e), Some(avoid)) = (outer.slot, outer.nested, outer.field) else { return false };
        if !self.numeric_element(self.expr_ty[inner_e.0 as usize], true) { return false; }
        let Some(inner) = self.reservation_head(ctx, inner_e, 0, sc, true, Some(outer.root)) else { return false };
        inner.slot == 0 && outer.root == inner.root && !sum.closes_slot(inner.func, 0) && !sum.arena_mutates_slot(inner.func, 0)
            && !sum.stores_to_global(inner.func, 0) && !sum.stores_into(inner.func, 0, 0)
            && self.disjoint_field_update(arena, sum, inner.func, avoid)
    }

    pub(super) fn reserve_address(&self, arena: &Arena, id: ExprId, base: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &State) {
        let mut roots = FxSet::default();
        sc.reserving = true;
        self.collect_place_owners(arena, id, sum, sc, st, &mut roots);
        sc.reserving = false;
        if roots.len() == 1 && let Some((v, f)) = self.index_slot(arena, base, sc, st, false) && roots.contains(&v) {
            sc.index_roots.push((v, Some(f)));
        } else {
            sc.index_roots.extend(roots.into_iter().map(|v| (v, None)));
        }
    }

    // A computed address needs its roots through the store. A buffer view needs them until last use.
    pub(super) fn returned_pointer(
        &self, ctx: (&Arena, &SafetySummaries, &State), sc: &SCtx, id: ExprId, arg: ExprId, pi: usize, out: &mut FxSet<VarId>,
    ) {
        let (arena, sum, st) = ctx;
        let ty = self.expr_ty[arg.0 as usize];
        if ty == NO_TY { return; }
        let Ty::Ptr { inner, .. } = *self.types.get(ty) else { return };
        if !self.is_escape_expr_ty(id) { return; }
        if !sc.reserving && self.vec_buf_elem(ty).is_none() {
            // A view of a parameter's storage survives until its own last use.
            if !self.checked_caller(sc) { return; }
            if !sum.is_owning_ty(&self.types, inner) && !super::safety_arena::ty_has_mut_owning_ptr(&self.types, sum, inner, &mut Vec::new()) { return; }
            if !self.borrows_storage(arena, sum, id, pi) { return; }
        }
        let arg = self.pointer_source(arena, arg);
        if let Some(ExprRes::Local(n)) = self.expr_res.get(&arg) && let Some(v) = sc.lookup(n) {
            // Rebinding a local pointer does not change the address it already returned.
            if sc.params.contains_key(&v) { out.insert(v); }
            if st.param_alias.contains(&v) { out.extend(st.pointer_targets(v).map(|(root, _)| root)); }
        } else if matches!(arena.get_expr(arg).0, Expr::Ident(_) | Expr::Field { .. }) {
            self.collect_place_owners(arena, arg, sum, sc, st, out);
        } else if !matches!(arena.get_expr(arg).0, Expr::AddrOf(_)) {
            let mut inputs = Vec::new();
            self.pointer_inputs(arena, arg, sum, sc, st, None, super::safety_pointer::ADDRESS, &mut inputs);
            out.extend(inputs.into_iter().map(|(root, _, _)| root));
        }
    }
}
