//! E132 checks across independent operands of a call, record or array.
mod mutations;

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

#[derive(Clone, Copy)]
pub(super) struct Range {
    root: VarId,
    lo: Bound,
    hi: Bound,
}

impl Range {
    // On entry to the callee this slice has passed its own lo <= hi check.
    fn between(self, a: Self, b: Self) -> bool {
        (a.hi.at_most(self.lo) && self.hi.at_most(b.lo))
            || (b.hi.at_most(self.lo) && self.hi.at_most(a.lo))
    }

    fn separate(self, other: Self) -> bool {
        self.root == other.root && (self.lo == self.hi || other.lo == other.hi
            || self.hi.at_most(other.lo) || other.hi.at_most(self.lo))
    }

    fn touches(self, v: VarId) -> bool {
        self.root == v || self.lo == Bound::Local(v) || self.hi == Bound::Local(v)
    }
}

#[derive(Default)]
pub(super) struct Splits {
    named: Vec<(VarId, Range)>,
    addressed: Vec<VarId>,
}

impl Splits {
    fn get(&self, v: VarId) -> Option<Range> {
        self.named.iter().find(|(id, _)| *id == v).map(|&(_, r)| r)
    }

    // A write on any path retires the proof, including changes to the split point.
    pub fn forget(&mut self, v: VarId) {
        self.named.retain(|&(id, range)| id != v && !range.touches(v));
    }

    pub fn bind(&mut self, v: VarId, range: Range) {
        self.forget(v);
        if !self.addressed.iter().any(|&id| id == v || range.touches(id)) {
            self.named.push((v, range));
        }
    }
}

impl Checker<'_> {
    pub(super) fn separate_slices(&self, sc: &mut SCtx, a: VarId, b: VarId, key: u32, via: Option<Inputs<'_>>) -> bool {
        if sc.splits.named.len() < 2 { return false; }
        let (Some(x), Some(y)) = (sc.splits.get(a), sc.splits.get(b)) else { return false };
        sc.auto.proof_uses += 1;
        if x.separate(y) { return true; }
        // Only this call's live arguments can witness the middle range.
        let Some(ctx) = via else { return false };
        if sc.in_trust || x.root != y.root || sc.splits.named.len() < 3 { return false; }
        let call = ExprId(key ^ (1 << 30));
        let Some((Expr::Call { args, .. }, _)) = ctx.0.exprs.get(call.0 as usize) else { return false };
        if args.len() != 3 { return false; }
        let (mut i, mut j) = (3, 3);
        for (k, arg) in args.iter().enumerate() {
            let Some(ExprRes::Local(n)) = self.expr_res.get(&arg.value) else { return false };
            let Some(v) = sc.lookup(n) else { return false };
            if ctx.2.invalidated.contains_key(&v) { return false; }
            if v == a { i = k; }
            if v == b { j = k; }
        }
        i < 3 && j < 3 && self.sibling_args(ctx, sc, call, i, j)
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

    // A write at a scalar offset uses the same local pointer as a write at its base.
    pub(super) fn offset_local(&self, arena: &Arena, sc: &SCtx, id: ExprId, via: Option<TyId>) -> Option<VarId> {
        let Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } = *arena.get_expr(id).0 else { return None };
        let ty = via?;
        if ty == NO_TY || self.expr_ty[lhs.0 as usize] != ty || !self.is_ty(rhs, |t| matches!(t, Ty::Int { .. })) { return None; }
        let Ty::Ptr { inner, .. } = *self.types.get(ty) else { return None };
        if !matches!(self.types.get(inner), Ty::Int { .. } | Ty::Bool | Ty::Float { .. }) { return None; }
        let ExprRes::Local(name) = self.expr_res.get(&lhs)? else { return None };
        sc.lookup(name)
    }

    // A scalar pointer chain cannot reach the table of pointers containing it.
    pub(super) fn copied_pointer(&self, mut t: TyId) -> bool {
        if t == NO_TY || !matches!(self.types.get(t), Ty::Ptr { .. }) { return false; }
        while let Ty::Ptr { inner, .. } = self.types.get(t) { t = *inner; }
        matches!(self.types.get(t), Ty::Int { .. } | Ty::Bool | Ty::Float { .. })
    }

    // An index pins pointer roots. A loop may also use a direct parameter
    // when inline_field proves it points to isolated numeric storage.
    pub(super) fn index_slot(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State, iter: bool) -> Option<(VarId, usize)> {
        if !self.scalar_storage(id) { return None; }
        match *self.expr_res.get(&id)? {
            ExprRes::SelfField(_, f) => Some((sc.self_vid?, f)),
            ExprRes::FieldAccess(_, f) => {
                let Expr::Field { base, .. } = *arena.get_expr(id).0 else { return None };
                let root = self.expr_res.get(&base);
                if let Some(ExprRes::Local(n)) = root && let Some(v) = sc.self_vid && sc.lookup(n) == Some(v) {
                    return Some((v, f));
                }
                if !iter || !matches!(root, Some(ExprRes::Local(_))) { self.local_root_vid(arena, id, sc)?; }
                self.inline_field(arena, id, sc, st)
            }
            _ => None,
        }
    }

    pub(super) fn reserve_index(&self, arena: &Arena, id: ExprId, base: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &State) {
        let mut roots = FxSet::default();
        self.collect_place_owners(arena, id, sum, sc, st, &mut roots);
        if roots.len() == 1 && let Some((v, f)) = self.index_slot(arena, base, sc, st, false) && roots.contains(&v) {
            sc.index_roots.push((v, Some(f)));
        } else {
            sc.index_roots.extend(roots.into_iter().map(|v| (v, None)));
        }
    }

    pub(super) fn check_iter_write(&mut self, sc: &mut SCtx, (owner, index): (VarId, Option<usize>), via: Option<TyId>, key: u32, span: Span) {
        if sc.iter_owners.iter().any(|&((v, slot), copy)|
            v == owner && slot.zip(index).is_none_or(|(a, b)| a == b) && (via.is_none() || via != copy)
        ) {
            let msg = format!("cannot mutate '{}' while iterating over it", sc.name_of(owner));
            self.emit_e130(sc, key, span, msg, None);
        }
    }

    // q=p can copy a parameter address without creating a borrow edge.
    // Check the current destinations of q.field[i] after evaluating the RHS.
    pub(super) fn check_iter_alias(&mut self, arena: &Arena, base: ExprId, sc: &mut SCtx, st: &State, key: u32, span: Span) {
        let Some(&ExprRes::FieldAccess(_, f)) = self.expr_res.get(&base) else { return };
        let Expr::Field { base: ptr, .. } = *arena.get_expr(base).0 else { return };
        let Some(ExprRes::Local(n)) = self.expr_res.get(&ptr) else { return };
        let Some(v) = sc.lookup(n) else { return };
        if !st.param_alias.contains(&v) { return; }
        // An alias cannot prove a disjoint write slot. The direct check reports v if reserved.
        if sc.iter_owners.iter().any(|&((root, _), _)| root == v) { return; }
        for (root, whole) in st.pointer_targets(v) {
            let slot = (whole && self.scalar_storage(base)).then_some(f);
            self.check_iter_write(sc, (root, slot), None, key, span);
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

    // Compound assignment and increment change the local. Passing a slice by value does not.
    pub(super) fn retire_split(&self, sc: &mut SCtx, target: ExprId) {
        if !sc.splits.named.is_empty() && let Some(ExprRes::Local(n)) = self.expr_res.get(&target)
            && let Some(v) = sc.lookup(n) { sc.splits.forget(v); }
    }

    pub(super) fn take_local_address(&self, sc: &mut SCtx, v: VarId, ty: TyId) {
        sc.auto.pointees.remove(&v);
        sc.splits.forget(v);
        if ty != NO_TY && matches!(self.types.get(ty), Ty::Slice { .. } | Ty::Bytes | Ty::Int { bits: 64, signed: false })
            && !sc.splits.addressed.contains(&v) { sc.splits.addressed.push(v); }
    }

    // Direct slices of one scalar array have a common origin. A slice descriptor
    // and a dynamic split point must stay fixed during argument evaluation.
    // Only read local bounds when every intervening operand is side-effect-free.
    pub(super) fn slice_bounds(&self, arena: &Arena, sc: &SCtx, id: ExprId, dynamic: bool) -> Option<Range> {
        let Expr::Slice { base, start, end } = *arena.get_expr(id).0 else { return None };
        let ExprRes::Local(name) = self.expr_res.get(&base)? else { return None };
        let ty = self.expr_ty[base.0 as usize];
        if ty == NO_TY { return None; }
        let (elem, len) = match *self.types.get(ty) {
            Ty::Array { inner, len } => (inner, len),
            Ty::Bytes if dynamic => (self.types.u8_, u64::MAX),
            Ty::Slice { inner, .. } if dynamic => (inner, u64::MAX),
            _ => return None,
        };
        if !matches!(self.types.get(elem), Ty::Int { .. } | Ty::Float { .. } | Ty::Bool) { return None; }
        let bound = |id: ExprId| {
            if self.expr_ty[id.0 as usize] != self.types.u64_ { return None; }
            match (arena.get_expr(id).0, self.expr_res.get(&id)) {
                (Expr::Int(n), _) | (Expr::Ident(_), Some(ExprRes::Const(n))) => Some(Bound::Constant(*n)),
                (Expr::Ident(_), Some(ExprRes::Local(n))) if dynamic => sc.lookup(n).map(Bound::Local),
                (Expr::Field { base, .. }, Some(ExprRes::SliceLen))
                    if matches!(self.expr_res.get(base), Some(ExprRes::Local(n)) if n == name) => Some(Bound::Constant(len)),
                _ => None,
            }
        };
        let limit = Bound::Constant(len);
        let lo = start.map_or(Some(Bound::Constant(0)), bound)?;
        let hi = end.map_or(Some(limit), bound)?;
        if hi.strictly_before(lo) || limit.strictly_before(hi) || limit.strictly_before(lo) { return None; }
        Some(Range { root: sc.lookup(name)?, lo, hi })
    }

    fn slice_arg(&self, arena: &Arena, sc: &SCtx, id: ExprId, dynamic: bool) -> Option<Range> {
        if dynamic && let Some(ExprRes::Local(name)) = self.expr_res.get(&id) {
            return sc.splits.get(sc.lookup(name)?);
        }
        self.slice_bounds(arena, sc, id, dynamic)
    }

    // The checked middle slice proves the two outer slices disjoint in any argument order.
    fn three_slices(&self, arena: &Arena, sc: &mut SCtx, args: &[CallArg]) -> bool {
        let [a, b, c] = args else { return false };
        let span = |arg: &CallArg| self.slice_arg(arena, sc, arg.value, true);
        let (Some(x), Some(y), Some(z)) = (span(a), span(b), span(c)) else { return false };
        if x.root != y.root || x.root != z.root { return false; }
        if sc.splits.addressed.iter().any(|&v| x.touches(v) || y.touches(v) || z.touches(v)) { return false; }
        if !(x.between(y, z) || y.between(x, z) || z.between(x, y)) { return false; }
        sc.auto.proof_uses += 1;
        true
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
    fn sibling_args(&self, (arena, sum, st): Inputs<'_>, sc: &mut SCtx, id: ExprId, i: usize, j: usize) -> bool {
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
        if no_escape && sig.params.len() == 3 && self.three_slices(arena, sc, args) { return true; }
        let part = |arg: &CallArg| self.slice_arg(arena, sc, arg.value, args.len() == 2);
        if no_escape && let (Some(x), Some(y)) = (args.get(i).and_then(part), args.get(j).and_then(part)) {
            if !sc.splits.named.is_empty() { sc.auto.proof_uses += 1; }
            return x.separate(y);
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
        Some(((format!("#{vid}"), "self".into(), String::new(), sum.mutates_receiver(f)), arena_slot))
    }

    fn alias_operand(&self, (arena, sum, st): Inputs<'_>, sc: &SCtx, id: ExprId, mutable: bool, receiver: bool, arena_slot: bool) -> Operand {
        let mut arg = Operand { arena_slot, ..Operand::default() };
        if receiver { self.push_recv_borrows(arena, id, mutable, sum, sc, st, &mut arg.borrows); }
        else { self.push_arg_borrows(arena, id, mutable, sum, sc, st, &mut arg.borrows); }
        arg.collect_mutations(self, (arena, sum, st), sc, id);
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
            Some(ExprRes::MethodCall { recv, func }) => Some((*recv, sum.mutates_receiver(*func), !sum.closes_slot(*func, 0) && !sum.arena_mutates_slot(*func, 0) && !self.in_ar_place(arena, &sum.is_ar, *recv))),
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
