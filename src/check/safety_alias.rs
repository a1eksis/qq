//! E132 checks across independent operands of a call, record or array.
use super::collect::Checker;
use super::fx::NO_TY;
use super::safety_borrow::{PlaceBorrow, PlaceKey};
use super::safety_state::{SCtx, State, VarId, paths_overlap};
use super::safety_sum::SafetySummaries;
use super::safety_util::contains_mut_ptr;
use super::*;

type Inputs<'a> = (&'a Arena, &'a SafetySummaries, &'a State);

#[derive(Default)]
struct Operand {
    borrows: Vec<PlaceBorrow>,
    mutations: Vec<PlaceBorrow>,
    reads: Vec<PlaceKey>,
    arenas: Vec<PlaceKey>,
    arena_slot: bool,
}

impl Operand {
    fn conflicts(&self, root: &str, path: &str, mutable: bool) -> bool {
        self.borrows.iter().any(|(r, _, p, m)| (*m || mutable) && root == r && paths_overlap(path, p))
    }
}

fn literal(arena: &Arena, id: ExprId) -> bool {
    matches!(arena.get_expr(id).0, Expr::Int(_) | Expr::Bool(_) | Expr::Str(_) | Expr::Float(_) | Expr::Char(_) | Expr::None)
}

impl Checker<'_> {
    pub(super) fn array_view(&self, id: ExprId, dest: TyId) -> bool {
        self.is_ty(id, |t| matches!(t, Ty::Array { .. })) && dest != NO_TY && self.types.is_slice_like(self.types.unwrap_opts(dest))
    }

    fn call_array_view(&self, id: ExprId, callee: ExprId, res: Option<&ExprRes>, pi: usize) -> bool {
        self.is_ty(id, |t| matches!(t, Ty::Array { .. }))
            && self.call_param_type(callee, res, pi).is_some_and(|ty| self.array_view(id, ty))
    }

    pub(super) fn push_arg_mutations(&self, (arena, sum, st): Inputs<'_>, sc: &SCtx, id: ExprId, (callee, res, pi): (ExprId, Option<&ExprRes>, usize), arena_arg: bool, muts: &mut Vec<PlaceBorrow>) {
        if !arena_arg && self.call_arg_is_mut(callee, res, pi) {
            self.push_arg_borrows(arena, id, true, sum, sc, st, muts);
            if self.call_array_view(id, callee, res, pi) { self.push_keys(arena, id, true, sc, st, muts); }
        } else if self.is_escape_expr_ty(id) {
            let start = muts.len();
            self.push_arg_borrows(arena, id, false, sum, sc, st, muts);
            let mut k = start;
            while k < muts.len() { if muts[k].3 { k += 1; } else { muts.swap_remove(k); } }
        }
    }

    // Direct slices of one scalar array have a common origin. A slice descriptor
    // can be rebound, so only compare it across two side-effect-free arguments.
    fn slice_bounds(&self, arena: &Arena, sc: &SCtx, id: ExprId, pair: bool) -> Option<(VarId, u64, u64)> {
        let Expr::Slice { base, start, end } = *arena.get_expr(id).0 else { return None };
        let ExprRes::Local(name) = self.expr_res.get(&base)? else { return None };
        let ty = self.expr_ty[base.0 as usize];
        if ty == NO_TY { return None; }
        let (elem, len) = match *self.types.get(ty) {
            Ty::Array { inner, len } => (inner, len),
            Ty::Bytes if pair => (self.types.u8_, u64::MAX),
            Ty::Slice(inner) if pair => (inner, u64::MAX),
            _ => return None,
        };
        if !matches!(self.types.get(elem), Ty::Int { .. } | Ty::Float { .. } | Ty::Bool) { return None; }
        let bound = |id: ExprId| {
            if self.expr_ty[id.0 as usize] != self.types.u64_ { return None; }
            match (arena.get_expr(id).0, self.expr_res.get(&id)) {
                (Expr::Int(n), _) | (Expr::Ident(_), Some(ExprRes::Const(n))) => Some(*n),
                _ => None,
            }
        };
        let lo = start.map_or(Some(0), bound)?;
        let hi = end.map_or(Some(len), bound)?;
        if lo > hi || hi > len { return None; }
        Some((sc.lookup(name)?, lo, hi))
    }

    // Only relax the conflict between these operands, never the mutation checks.
    fn sibling_args(&self, (arena, sum, st): Inputs<'_>, sc: &SCtx, id: ExprId, i: usize, j: usize) -> bool {
        let Some(ExprRes::Fn(fid)) = self.expr_res.get(&id) else { return false };
        let sig = &self.fns[fid.0 as usize];
        if sig.recv.is_some() || sig.recv_enum.is_some() || sig.params.len() >= 64 || !sum.fn_stores_arg[fid.0 as usize].is_empty() { return false; }
        let Expr::Call { args, .. } = arena.get_expr(id).0 else { return false };
        let part = |arg: &CallArg| self.slice_bounds(arena, sc, arg.value, args.len() == 2);
        if let (Some((x, lo, hi)), Some((y, start, end))) = (args.get(i).and_then(part), args.get(j).and_then(part)) {
            let f = fid.0 as usize;
            return x == y && (hi <= start || end <= lo)
                && sum.fn_ret_borrows[f] | sum.fn_ret_arena[f] | sum.fn_stores_global[f] == 0;
        }
        let field = |idx| {
            let arg: &CallArg = args.get(idx)?;
            let ty = self.expr_ty[arg.value.0 as usize];
            if ty == NO_TY { return None; }
            let Ty::Ptr {inner, ..} = *self.types.get(ty) else { return None };
            // Distinct inline addresses need not imply distinct stored pointers.
            if super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), inner, &mut Vec::new()) { return None; }
            let ExprRes::Local(name) = self.expr_res.get(&arg.value)? else { return None };
            sc.lookup(name)
        };
        matches!((field(i), field(j)), (Some(a), Some(b)) if st.separate_storage(a, b, false))
    }

    // An unqualified method call is recorded as Fn with no receiver expression.
    // Keep its self borrow in the same group as an explicit method receiver.
    pub(super) fn implicit_borrow(&self, res: Option<&ExprRes>, sum: &SafetySummaries, sc: &SCtx) -> Option<(PlaceBorrow, bool)> {
        let Some(&ExprRes::Fn(f)) = res else { return None };
        let vid = sc.self_vid?;
        let sig = &self.fns[f.0 as usize];
        if sig.recv.is_none() && sig.recv_enum.is_none() { return None; }
        let arena_slot = !sum.closes_slot(f, 0) && !sum.arena_mutates_slot(f, 0);
        Some(((format!("#{vid}"), "self".into(), String::new(), sum.fn_mutates_self[f.0 as usize]), arena_slot))
    }

    fn alias_operand(&self, (arena, sum, st): Inputs<'_>, sc: &SCtx, id: ExprId, mutable: bool, receiver: bool, arena_slot: bool) -> Operand {
        let mut arg = Operand { arena_slot, ..Operand::default() };
        if receiver { self.push_recv_borrows(arena, id, mutable, sum, sc, st, &mut arg.borrows); }
        else { self.push_arg_borrows(arena, id, mutable, sum, sc, st, &mut arg.borrows); }
        self.collect_expr_muts(arena, id, sum, sc, st, &mut arg.mutations, &mut arg.reads);
        for o in self.expr_owners(arena, id, sum, sc, st).1 {
            arg.arenas.push((format!("#{o}"), sc.name_of(o).to_string(), String::new()));
        }
        arg
    }

    pub(super) fn check_elements(&mut self, ctx: Inputs<'_>, sc: &mut SCtx, id: ExprId, elems: impl ExactSizeIterator<Item=ExprId>, span: Span) {
        if sc.in_trust || elems.len() < 2 { return; }
        let mut groups = Vec::new();
        for e in elems {
            if literal(ctx.0, e) { continue; }
            let ty = self.expr_ty[e.0 as usize];
            let mutable = ty != NO_TY && contains_mut_ptr(&self.types, ty, &mut Vec::new());
            groups.push(self.alias_operand(ctx, sc, e, mutable, false, false));
        }
        self.report_aliasing(id, &groups, None, sc, span);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_call_aliasing(&mut self, arena: &Arena, id: ExprId, callee: ExprId, args: &[CallArg], res: Option<&ExprRes>, sum: &SafetySummaries, sc: &mut SCtx, st: &State, span: Span) {
        if sc.in_trust || args.is_empty() { return; }
        let ctx = (arena, sum, st);
        let recv = match res {
            Some(ExprRes::MethodCall { recv, func }) => Some((*recv, sum.fn_mutates_self[func.0 as usize], !sum.closes_slot(*func, 0) && !sum.arena_mutates_slot(*func, 0) && !self.in_ar_place(arena, &sum.is_ar, *recv))),
            Some(ExprRes::IfaceCall { recv, .. }) => Some((*recv, true, false)),
            _ => None,
        };
        let implicit = self.implicit_borrow(res, sum, sc);
        let n = args.len() + usize::from(recv.is_some() || implicit.is_some());
        if n < 2 || (n == 2 && args.iter().any(|a| literal(arena, a.value))) { return; }
        let mut groups = Vec::with_capacity(n);
        if let Some((r, rm, slot)) = recv {
            groups.push(self.alias_operand(ctx, sc, r, rm, true, slot));
        } else if let Some((place, arena_slot)) = implicit {
            groups.push(Operand { borrows: vec![place], arena_slot, ..Operand::default() });
        }
        let order = self.call_arg_order.get(&id);
        for (ai, a) in args.iter().enumerate() {
            // Preserve positions for named argument and receiver checks.
            if literal(arena, a.value) { groups.push(Operand::default()); continue; }
            let pi = order.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let aslot = matches!(res, Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) if !sum.closes_slot(*f, pi + 1) && !sum.arena_mutates_slot(*f, pi + 1) && !self.in_ar_place(arena, &sum.is_ar, a.value));
            // A callee may close a transferred owner while reading another argument.
            let exclusive = self.call_arg_is_mut(callee, res, pi) || sum.is_owning_expr(&self.types, &self.expr_ty, a.value);
            let mut group = self.alias_operand(ctx, sc, a.value, exclusive, false, aslot);
            if self.call_array_view(a.value, callee, res, pi) {
                self.push_keys(arena, a.value, exclusive, sc, st, &mut group.borrows);
            }
            groups.push(group);
        }
        self.report_aliasing(id, &groups, Some(ctx), sc, span);
    }

    fn report_aliasing(&mut self, id: ExprId, groups: &[Operand], call: Option<Inputs<'_>>, sc: &mut SCtx, span: Span) {
        if groups.len() < 2 || !groups.iter().any(|g| !g.mutations.is_empty() || g.borrows.iter().any(|b| b.3)) { return; }
        for (i, a) in groups.iter().enumerate() {
            if a.borrows.is_empty() && a.arenas.is_empty() && a.reads.is_empty() { continue; }
            for (j, b) in groups.iter().enumerate() {
                if i == j || (b.borrows.is_empty() && b.mutations.is_empty()) { continue; }
                let mut hit = None;
                if i < j {
                    hit = a.borrows.iter().find_map(|(r, name, p, m)| b.conflicts(r, p, *m).then_some(name));
                    if hit.is_some() && call.is_some_and(|ctx| self.sibling_args(ctx, sc, id, i, j)) { hit = None; }
                }
                if hit.is_none() && !b.arena_slot {
                    hit = a.arenas.iter().find_map(|(r, name, p)| b.conflicts(r, p, false).then_some(name));
                }
                if hit.is_none() {
                    hit = b.mutations.iter().find_map(|(r, name, p, _)| {
                        let borrowed = a.conflicts(r, p, true) && !call.is_some_and(|ctx| self.can_reserve(ctx, sc, id, i, j));
                        (borrowed || a.reads.iter().chain(&a.arenas).any(|(root, _, path)| root == r && paths_overlap(path, p))).then_some(name)
                    });
                }
                if let Some(dn) = hit {
                    self.emit_e132(sc, id.0, span, format!("cannot borrow '{dn}' as mutable while also borrowed in the same call"));
                    return;
                }
            }
        }
    }
}
