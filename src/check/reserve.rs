// Keep addresses valid across call arguments, index expressions and assignment values.
// A two-phase call borrow still has to be exclusive when the call starts.
use super::collect::Checker;
use super::fx::{FxSet, NO_TY};
use super::safety_state::{SCtx, State, VarId};
use super::safety_sum::SafetySummaries;
use super::*;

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

    // A local address stays fixed through a scalar update. Exclude pointer
    // copies, embedded views and by-value arguments, which can transfer owners.
    fn local_reservation(&self, arena: &Arena, head: ExprId, method: bool, sc: &SCtx, st: &State) -> Option<VarId> {
        let base = match arena.get_expr(head).0 {
            Expr::AddrOf(e) => *e,
            _ if method => head,
            _ => return None,
        };
        let ExprRes::Local(name) = self.expr_res.get(&base)? else { return None };
        let v = sc.lookup(name)?;
        if sc.params.contains_key(&v) || st.alias.contains(&v) || st.param_alias.contains(&v) || st.retained.contains(&v)
            || st.borrows.contains_key(&v) || st.arena_borrows.contains_key(&v) || st.glob_alias.contains_key(&v) { return None; }
        self.isolated_storage(self.expr_ty[base.0 as usize], &mut 32).then_some(v)
    }

    // A direct call with one pointer, evaluated first. Only the outer receiver
    // may descend through inline records. Indexes and pointer fields can move.
    fn reservation_head(&self, arena: &Arena, id: ExprId, skip: usize, sc: &SCtx, st: &State) -> Option<(VarId, FnId, usize, Option<ExprId>)> {
        let Expr::Call { args, .. } = arena.get_expr(id).0 else { return None };
        let (f, mut head, slot) = match *self.expr_res.get(&id)? {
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
            else if !self.scalar_leaf(arena, a.value, skip == 0) { return None; }
        }
        if slot == 0 && skip != 0 {
            while let Some(e) = head {
                match self.expr_res.get(&e) {
                    Some(ExprRes::SelfField(..)) => head = None,
                    Some(ExprRes::FieldAccess(..)) => {
                        let Expr::Field { base, .. } = arena.get_expr(e).0 else { return None };
                        head = Some(*base);
                    }
                    _ => break,
                }
                if !self.is_ty(e, |t| matches!(t, Ty::Struct(_))) { return None; }
            }
        }
        let root = match head {
            None => Self::direct_param(sc, st, sc.self_vid?)?,
            Some(e) => self.parameter_root(e, sc, st).or_else(|| self.local_reservation(arena, e, slot == 0, sc, st))?,
        };
        Some((root, f, slot, nested))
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

    pub(super) fn can_reserve(&self, ctx: (&Arena, &SafetySummaries, &State), sc: &SCtx, id: ExprId, i: usize, j: usize) -> bool {
        if i != 0 || j == 0 { return false; }
        let (arena, sum, st) = ctx;
        let Some((root, _, head_slot, Some(inner))) = self.reservation_head(arena, id, j, sc, st) else { return false };
        if !self.number(inner) { return false; }
        let Some((other, f, slot, _)) = self.reservation_head(arena, inner, 0, sc, st) else { return false };
        let sig = &self.fns[f.0 as usize];
        let effects = sig.declared_effects.0 | sig.inferred_effects.0;
        root == other && slot < 16 && !sig.fallible && !sig.has_trust && !sig.has_arena_trust
            && effects & !(Effects::MEM.0 | Effects::STATE.0 | Effects::DIV.0) == 0
            && (head_slot != 0 || (effects & (Effects::MEM.0 | Effects::STATE.0) == 0 && self.scalar_update(arena, f)))
            && !sum.closes_slot(f, slot) && !sum.arena_mutates_slot(f, slot)
            && !sum.stores_to_global(f, slot) && !sum.stores_into(f, slot, slot)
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
