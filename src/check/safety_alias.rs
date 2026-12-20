//! E132 checks across independent operands of a call, record or array.
use super::collect::Checker;
use super::fx::{FxSet, NO_TY};
use super::safety_borrow::{PlaceBorrow, PlaceKey};
use super::safety_state::{OwnerPair, ROW_TABLE, SCtx, SLICE_PARAM, State, VarId, paths_overlap};
use super::safety_sum::SafetySummaries;
use super::safety_util::contains_mut_ptr;
use super::*;

type Inputs<'a> = (&'a Arena, &'a SafetySummaries, &'a State);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Bound {
    Constant(u64),
    Local(VarId),
}

impl Bound {
    fn strictly_before(self, other: Self) -> bool {
        matches!((self, other), (Self::Constant(a), Self::Constant(b)) if a < b)
    }
    fn at_most(self, other: Self) -> bool {
        self == other || self.strictly_before(other)
    }
}

#[derive(Default)]
struct Operand {
    borrows: Vec<PlaceBorrow>,
    mutations: Vec<PlaceBorrow>,
    reads: Vec<PlaceKey>,
    arenas: Vec<PlaceKey>,
    arena_slot: bool,
}

// Matching '#descriptor' keys already have exact index paths. Different
// descriptors can have different offsets into the very same backing array.
fn alias_overlap(a: &str, b: &str) -> bool {
    if a.starts_with('#') || b.starts_with('#') { a != b } else { paths_overlap(a, b) }
}

impl Operand {
    fn conflicts(&self, root: &str, path: &str, mutable: bool) -> bool {
        self.borrows.iter().any(|(r, _, p, m)| (*m || mutable) && root == r && alias_overlap(path, p))
    }
}

fn literal(arena: &Arena, id: ExprId) -> bool {
    matches!(arena.get_expr(id).0, Expr::Int(_) | Expr::Bool(_) | Expr::Str(_) | Expr::Float(_) | Expr::Char(_) | Expr::None)
}

impl Checker<'_> {
    pub(super) fn push_address(&self, (arena, sum, st): Inputs<'_>, sc: &SCtx, id: ExprId, mutable: bool, out: &mut Vec<PlaceBorrow>) {
        self.push_keys(arena, id, mutable, sc, st, out);
        let Expr::Index { base, .. } = *arena.get_expr(id).0 else { return };
        if !self.is_ty(base, |t| matches!(t, Ty::Bytes | Ty::Slice { .. })) { return; }
        let via = match self.expr_res.get(&base) {
            Some(ExprRes::Local(n)) => sc.lookup(n).map(|v| format!("#{v}")),
            _ => None,
        };
        for o in self.expr_owners(arena, base, sum, sc, st).0 {
            out.push((format!("#{o}"), sc.name_of(o).to_string(), via.clone().unwrap_or_default(), mutable));
        }
    }

    pub(super) fn store_base(arena: &Arena, mut id: ExprId) -> ExprId {
        while let Expr::Slice { base, .. } = *arena.get_expr(id).0 { id = base; }
        id
    }

    pub(super) fn store_owners(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State, own: &OwnerPair) -> Option<VarId> {
        if own.0.is_empty() && own.1.is_empty() { return self.local_root_vid(arena, id, sc); }
        let mut cur = id;
        let place = loop {
            match *arena.get_expr(cur).0 {
                Expr::Field { base, .. } if self.is_ty(base, |t| matches!(t, Ty::Struct(_))) => cur = base,
                Expr::Index { base, .. } if self.is_ty(base, |t| matches!(t, Ty::Array { .. })) => cur = base,
                Expr::Index { base, .. } if self.is_ty(base, |t| matches!(t, Ty::Slice { .. })) => break Self::store_base(arena, base),
                _ => break id,
            }
        };
        let dst = self.local_root_vid(arena, place, sc);
        if place != id { self.share_store((arena, sum), place, dst, sc, st, own); }
        if let Some(v) = dst { st.add_owners(v, own); }
        self.store_indirect_owners(arena, id, dst, sum, sc, st, own);
        dst
    }

    // An indexed store also reaches earlier copies of the same incoming slice.
    pub(super) fn share_store(&self, (arena, sum): (&Arena, &SafetySummaries), base: ExprId, dst: Option<VarId>, sc: &SCtx, st: &mut State, own: &OwnerPair) {
        if (own.0.is_empty() && own.1.is_empty()) || !self.is_ty(base, |t| matches!(t, Ty::Slice { .. })) { return; }
        let Some(fid) = sc.auto.caller else { return };
        let owners = self.expr_owners(arena, base, sum, sc, st).0;
        let mut aliases = Vec::new();
        for (i, (_, ty, _)) in self.fns[fid.0 as usize].params.iter().enumerate() {
            if *ty != self.expr_ty[base.0 as usize] { continue; }
            let Some(&v) = sc.decl_vids.get(&(0, i as u32 + 1)) else { continue };
            let tag = SLICE_PARAM | v;
            let Some(root) = [tag, tag | ROW_TABLE].into_iter().find(|r| owners.contains(r)) else { continue };
            aliases.extend(st.borrows.iter().filter_map(|(&w, bs)| (Some(w) != dst && bs.contains(&root)).then_some(w)));
        }
        for w in aliases { st.add_owners(w, own); }
    }

    // A scalar pointer chain cannot reach the table of pointers containing it.
    pub(super) fn copied_pointer(&self, mut t: TyId) -> bool {
        if t == NO_TY || !matches!(self.types.get(t), Ty::Ptr { .. }) { return false; }
        while let Ty::Ptr { inner, .. } = self.types.get(t) { t = *inner; }
        matches!(self.types.get(t), Ty::Int { .. } | Ty::Bool | Ty::Float { .. })
    }

    // An index pins its entire owner unless both operands directly select
    // independent scalar Vec/Buf fields. A pointer expression is not such a proof.
    pub(super) fn index_slot(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State) -> Option<(VarId, usize)> {
        if !self.scalar_storage(id) { return None; }
        match *self.expr_res.get(&id)? {
            ExprRes::SelfField(_, f) => Some((sc.self_vid?, f)),
            ExprRes::FieldAccess(_, f) => {
                let Expr::Field { base, .. } = *arena.get_expr(id).0 else { return None };
                if let Some(ExprRes::Local(n)) = self.expr_res.get(&base) && let Some(v) = sc.self_vid && sc.lookup(n) == Some(v) {
                    return Some((v, f));
                }
                self.local_root_vid(arena, id, sc)?;
                self.inline_field(arena, id, sc, st)
            }
            _ => None,
        }
    }

    pub(super) fn reserve_index(&self, arena: &Arena, id: ExprId, base: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &State) {
        let mut roots = FxSet::default();
        self.collect_place_owners(arena, id, sum, sc, st, &mut roots);
        if roots.len() == 1 && let Some((v, f)) = self.index_slot(arena, base, sc, st) && roots.contains(&v) {
            sc.index_roots.push((v, Some(f)));
        } else {
            sc.index_roots.extend(roots.into_iter().map(|v| (v, None)));
        }
    }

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
    // and a dynamic split point must stay fixed during argument evaluation.
    // Only read locals across two direct slices with side-effect-free bounds.
    fn slice_bounds(&self, arena: &Arena, sc: &SCtx, id: ExprId, pair: bool) -> Option<(VarId, Bound, Bound)> {
        let Expr::Slice { base, start, end } = *arena.get_expr(id).0 else { return None };
        let ExprRes::Local(name) = self.expr_res.get(&base)? else { return None };
        let ty = self.expr_ty[base.0 as usize];
        if ty == NO_TY { return None; }
        let (elem, len) = match *self.types.get(ty) {
            Ty::Array { inner, len } => (inner, len),
            Ty::Bytes if pair => (self.types.u8_, u64::MAX),
            Ty::Slice { inner, .. } if pair => (inner, u64::MAX),
            _ => return None,
        };
        if !matches!(self.types.get(elem), Ty::Int { .. } | Ty::Float { .. } | Ty::Bool) { return None; }
        let bound = |id: ExprId| {
            if self.expr_ty[id.0 as usize] != self.types.u64_ { return None; }
            match (arena.get_expr(id).0, self.expr_res.get(&id)) {
                (Expr::Int(n), _) | (Expr::Ident(_), Some(ExprRes::Const(n))) => Some(Bound::Constant(*n)),
                (Expr::Ident(_), Some(ExprRes::Local(n))) if pair => sc.lookup(n).map(Bound::Local),
                _ => None,
            }
        };
        let limit = Bound::Constant(len);
        let lo = start.map_or(Some(Bound::Constant(0)), bound)?;
        let hi = end.map_or(Some(limit), bound)?;
        if hi.strictly_before(lo) || limit.strictly_before(hi) || limit.strictly_before(lo) { return None; }
        Some((sc.lookup(name)?, lo, hi))
    }

    // Keep the field of an inline array through slicing and conversion to str.
    // A stored pointer or slice, even in a sibling field, can refer back to it.
    fn inline_arg(&self, arena: &Arena, sc: &SCtx, mut id: ExprId) -> Option<(VarId, usize, bool)> {
        if let Expr::Cast { inner, .. } = *arena.get_expr(id).0 && self.is_ty(id, |t| matches!(t, Ty::Str)) {
            id = inner;
        }
        let (field, view) = match *arena.get_expr(id).0 {
            Expr::Slice { base, .. } => (base, true),
            Expr::AddrOf(place) => (place, false),
            _ => (id, true), // Implicit array-to-slice conversion.
        };
        let ty = self.expr_ty[field.0 as usize];
        if ty == NO_TY || view && !matches!(self.types.get(ty), Ty::Array { .. }) { return None; }
        let elem = match self.vec_buf_elem(ty) {
            Some((_, false, elem)) => elem,
            _ => ty,
        };
        if elem == NO_TY || super::safety_util::is_escape_ty(&self.types, elem, &mut Vec::new()) { return None; }
        match *self.expr_res.get(&field)? {
            ExprRes::SelfField(_, slot) => Some((sc.self_vid?, slot, view)),
            ExprRes::FieldAccess(_, slot) => {
                let Expr::Field { base, .. } = *arena.get_expr(field).0 else { return None };
                let ExprRes::Local(name) = self.expr_res.get(&base)? else { return None };
                Some((sc.lookup(name)?, slot, view))
            }
            _ => None,
        }
    }

    // Only relax the conflict between these operands, never the mutation checks.
    fn sibling_args(&self, (arena, sum, st): Inputs<'_>, sc: &SCtx, id: ExprId, i: usize, j: usize) -> bool {
        let Some(ExprRes::Fn(fid)) = self.expr_res.get(&id) else { return false };
        let sig = &self.fns[fid.0 as usize];
        if sig.recv.is_some() || sig.recv_enum.is_some() || sig.params.len() >= 64 || !sum.fn_stores_arg[fid.0 as usize].is_empty() { return false; }
        let Expr::Call { args, .. } = arena.get_expr(id).0 else { return false };
        let f = fid.0 as usize;
        let no_escape = sum.fn_ret_borrows[f] | sum.fn_ret_arena[f] | sum.fn_stores_global[f] == 0;
        let inline = |arg: &CallArg| self.inline_arg(arena, sc, arg.value);
        if no_escape && let (Some((a, x, left_view)), Some((b, y, right_view))) = (args.get(i).and_then(inline), args.get(j).and_then(inline)) {
            return (left_view || right_view) && a == b && x != y;
        }
        let part = |arg: &CallArg| self.slice_bounds(arena, sc, arg.value, args.len() == 2);
        if let (Some((x, lo, hi)), Some((y, start, end))) = (args.get(i).and_then(part), args.get(j).and_then(part)) {
            return no_escape && x == y && (hi.at_most(start) || end.at_most(lo));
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
                        (borrowed || a.reads.iter().chain(&a.arenas).any(|(root, _, path)| root == r && alias_overlap(path, p))).then_some(name)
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
