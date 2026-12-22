//! Disjoint field projections and slice arguments at a direct call.
use super::*;
use super::super::{safety::cursor, safety_arena, safety_util};

pub(in super::super) fn std_container_ext_mut_ptr(types: &TypeArena, m: super::super::safety_util::ModMeta<'_>, si: &StructInfo, seen: &mut Vec<TyId>) -> Option<bool> {
    let mn = safety_util::std_short_name(m, si.module)?;
    if mn == "map" {
        if matches!(si.name.as_str(), "StrMap" | "U64Map") { return Some(false); }
        if let Some((_, on, args)) = &si.generic_origin && on == "Map" {
            return Some(args.iter().any(|&a| safety_arena::has_ext_mut_ptr(types, m, a, seen)));
        }
    } else if mn == "vec" && let Some((_, on, args)) = &si.generic_origin && on == "VecIntoIter" {
        return Some(args.iter().any(|&a| safety_arena::has_ext_mut_ptr(types, m, a, seen)));
    } else if mn == "map_iter" && let Some((_, on, args)) = &si.generic_origin && on == "MapIntoIter" {
        return Some(args.iter().any(|&a| safety_arena::has_ext_mut_ptr(types, m, a, seen)));
    }
    None
}

impl From<bool> for Access {
    fn from(mutable: bool) -> Self { if mutable { Self::Exclusive } else { Self::Shared } }
}

impl Checker<'_> {
    // Follow only inline storage. A pointer or slice can lead back to a sibling.
    pub(in super::super) fn inline_local(&self, arena: &Arena, mut id: ExprId) -> bool {
        loop {
            match *arena.get_expr(id).0 {
                Expr::Field { base, .. } if self.is_ty(base, |t| matches!(t, Ty::Struct(_))) => id = base,
                Expr::Index { base, .. } if self.is_ty(base, |t| matches!(t, Ty::Array { .. })) => id = base,
                Expr::Ident(_) => return self.is_local_expr(id),
                _ => return false,
            }
        }
    }

    pub(super) fn array_field_dest(&self, arena: &Arena, id: ExprId, i: usize, f: &LitField) -> TyId {
        if self.is_ty(f.value, |t| matches!(t, Ty::Array { .. })) && self.is_local_expr(f.value) {
            self.array_field_type(arena, id, i, f)
        } else { NO_TY }
    }

    pub(super) fn element_mutable(&self, id: ExprId, dest: TyId) -> bool {
        let ty = if dest == NO_TY { self.expr_ty[id.0 as usize] } else { dest };
        ty != NO_TY && contains_mut_ptr(&self.types, ty, &mut Vec::new())
    }

    // A named array can move or lend a slice. Its stored borrows keep their own keys.
    pub(super) fn push_typed_borrows(&self, (arena, sum, st): Inputs<'_>, sc: &SCtx,
        (id, dest): (ExprId, TyId), mutable: bool, out: &mut Vec<PlaceBorrow>) {
        let view = self.array_view(id, dest);
        let transfer = dest != NO_TY && !view && self.is_local_expr(id) && sum.is_move_expr(&self.types, &self.expr_ty, id);
        let start = out.len();
        self.push_arg_borrows(arena, id, mutable || transfer, sum, sc, st, out);
        if view || transfer && out.len() == start { self.push_keys(arena, id, mutable || transfer, sc, st, out); }
        if transfer && let Some(root) = out.get_mut(start) { root.3 = Access::Transfer; }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_arg_borrows(&self, arena: &Arena, arg: ExprId, is_mut: bool, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut Vec<PlaceBorrow>) {
        let is_boxed_iface = self.expr_iface_box.contains_key(&arg) || self.is_ty(arg, |t| matches!(t, Ty::Iface(_) | Ty::Closure { .. }));
        let eff_mut = is_mut || is_boxed_iface;
        let push_elem = |e: ExprId, dst: TyId, mdst: TyId, out: &mut Vec<PlaceBorrow>| {
            let mutable = eff_mut || self.element_mutable(e, mdst);
            self.push_typed_borrows((arena, sum, st), sc, (e, dst), mutable, out);
        };
        match arena.get_expr(arg).0 {
            Expr::AddrOf(inner) => return self.push_address((arena, sum, st), sc, *inner, eff_mut, out),
            Expr::Slice { base, .. } if self.is_ty(*base, |t| matches!(t, Ty::Slice { .. } | Ty::Bytes)) =>
                return self.push_arg_borrows(arena, *base, eff_mut, sum, sc, st, out),
            Expr::Field { base, name } if name == "ptr" => {
                let bt = self.expr_ty[base.0 as usize];
                let array = self.is_ty(*base, |t| matches!(t, Ty::Array { .. }));
                let keyed = match self.expr_res.get(base) {
                    Some(ExprRes::SelfField(..) | ExprRes::Global(..)) => array || bt != NO_TY && self.vec_buf_elem(bt).is_some(),
                    Some(ExprRes::Local(_)) => false,
                    // Borrow the entire projected array, including every indexed element.
                    _ => array && matches!(self.expr_res.get(&arg), Some(ExprRes::SlicePtr))
                        && self.inline_local(arena, *base) && !self.is_escape_expr_ty(*base),
                };
                if keyed { return self.push_keys(arena, *base, eff_mut, sc, st, out); }
            }
            Expr::Cast { inner, .. } => { self.push_arg_borrows(arena, *inner, eff_mut, sum, sc, st, out); return; }
            Expr::StructLit { fields, .. } => {
                // Moving a record copies its strings. Their bytes still conflict with writers.
                let shared = eff_mut && !is_boxed_iface && sum.is_move_expr(&self.types, &self.expr_ty, arg)
                    && self.stored_record(sum, self.expr_ty[arg.0 as usize]);
                for (i, f) in fields.iter().enumerate() {
                    if shared && self.expr_ty[f.value.0 as usize] == self.types.str_ && self.is_local_expr(f.value) {
                        self.push_arg_borrows(arena, f.value, false, sum, sc, st, out);
                    } else {
                        push_elem(f.value, self.array_field_dest(arena, arg, i, f), self.struct_field_type(arg, i, f), out);
                    }
                }
                return;
            }
            Expr::ArrayLit(es) => { for &e in es { push_elem(e, NO_TY, NO_TY, out); } return; }
            Expr::Call { args, .. } if matches!(self.expr_res.get(&arg), Some(ExprRes::EnumConstruct(..))) => { for a in args { push_elem(a.value, NO_TY, NO_TY, out); } return; }
            _ => {}
        }
        let t = self.expr_ty[arg.0 as usize];
        if t == NO_TY || !safety_util::is_escape_ty(&self.types, t, &mut Vec::new()) { return; }
        let mut_t = eff_mut || matches!(self.types.get(t), Ty::Iface(_) | Ty::Closure { .. });
        if let Expr::Ident(n) = arena.get_expr(arg).0 && self.is_local_expr(arg) && let Some(vid) = sc.lookup(n) {
            out.push((format!("#{vid}"), n.clone(), String::new(), mut_t.into()));
            if let Some(bs) = st.borrows.get(&vid) {
                for &o in bs { out.push((super::super::safety::globals::owner_key(o), sc.name_of(o).to_string(), String::new(), mut_t.into())); }
            }
            if let Some(gs) = st.glob_alias.get(&vid) {
                for &g in gs { let (k, nm) = self.glob_alias_entry(g); out.push((k, nm, String::new(), mut_t.into())); }
            }
            return;
        }
        for o in self.expr_owners(arena, arg, sum, sc, st).0 {
            out.push((super::super::safety::globals::owner_key(o), sc.name_of(o).to_string(), String::new(), mut_t.into()));
        }
        let mut gs = FxSet::default();
        self.expr_globals(arena, arg, sc, st, &mut gs);
        for g in gs { let (k, nm) = self.glob_alias_entry(g); out.push((k, nm, String::new(), mut_t.into())); }
    }

    // The receiver stays exclusive. Its stored views can only read their backing data.
    // Check the whole local because the borrow list includes its sibling fields.
    pub(super) fn shared_backing(&self, a: &Arena, sum: &SafetySummaries, mut id: ExprId) -> bool {
        while let Expr::Field { base, .. } = *a.get_expr(id).0 { id = base; }
        // shortcut: match the 32-node isolation limit until larger records need a cached type summary.
        self.is_local_expr(id) && self.is_ty(id, |t| matches!(t, Ty::Struct(_)))
            && !safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), self.expr_ty[id.0 as usize], &mut Vec::new())
            && self.view_storage(sum, self.expr_ty[id.0 as usize], &mut 32, false)
    }

    // A returned address can select owned storage. A borrowed slice can itself contain pointers,
    // so only follow owned fields and immutable strings when narrowing a write.
    fn view_storage(&self, sum: &SafetySummaries, ty: TyId, budget: &mut u8, write: bool) -> bool {
        if ty == NO_TY || *budget == 0 { return false; }
        *budget -= 1;
        match *self.types.get(ty) {
            Ty::Int { .. } | Ty::Float { .. } | Ty::Bool | Ty::Str => true,
            Ty::Struct(sid) => {
                if let Some((_, _, elem)) = self.vec_buf_elem(ty) {
                    return (!write && self.shared_views(sum, elem)) || self.view_storage(sum, elem, budget, write);
                }
                let si = &self.types.structs[sid.0 as usize];
                if let Some(mn) = safety_util::std_short_name(self.mod_meta(), si.module) {
                    if mn == "map" {
                        if matches!(si.name.as_str(), "StrMap" | "U64Map") { return true; }
                        if let Some((_, on, args)) = &si.generic_origin && on == "Map" {
                            return args.iter().all(|&a| self.view_storage(sum, a, budget, write));
                        }
                    } else if mn == "vec" && let Some((_, on, args)) = &si.generic_origin && on == "VecIntoIter" {
                        return args.iter().all(|&a| self.view_storage(sum, a, budget, write));
                    } else if mn == "map_iter" {
                        if si.name == "StrMapIter" { return true; }
                        if let Some((_, on, args)) = &si.generic_origin && matches!(on.as_str(), "MapIter" | "MapRefIter" | "MapIntoIter") {
                            return args.iter().all(|&a| self.view_storage(sum, a, budget, write));
                        }
                    }
                }
                si.fields.iter().all(|f| self.view_storage(sum, f.ty, budget, write))
            }
            _ => !write && self.immutable_view(ty),
        }
    }

    fn stored_record(&self, sum: &SafetySummaries, ty: TyId) -> bool {
        ty != NO_TY && matches!(self.types.get(ty), Ty::Struct(sid) if !sum.has_ar[sid.0 as usize])
            && self.view_storage(sum, ty, &mut 32, true)
    }

    pub(in super::super) fn row_storage(&self, sum: &SafetySummaries, id: ExprId) -> bool {
        self.is_ty(id, |ty| matches!(ty, Ty::Ptr { inner, is_const: false }
            if matches!(self.types.get(*inner), Ty::Int { .. } | Ty::Float { .. } | Ty::Bool) || self.stored_record(sum, *inner)))
    }

    pub(in super::super) fn writes_view_storage(&self, sum: &SafetySummaries, st: &State, arg: ExprId) -> bool {
        !st.inherited.is_empty() && self.is_local_expr(arg) && self.row_storage(sum, arg)
    }

    pub(in super::super) fn returned_storage(&self, a: &Arena, sum: &SafetySummaries, id: ExprId, sc: &SCtx) -> Option<VarId> {
        let &ExprRes::MethodCall { recv, func } = self.expr_res.get(&id)? else { return None };
        let i = func.0 as usize;
        if sum.fn_ret_borrows[i] != 1 || sum.fn_ret_arena[i] != 0
            || !self.is_ty(id, |t| matches!(t, Ty::Ptr { is_const: false, .. } | Ty::Slice { is_const: false, .. })) {
            return None;
        }
        let root = self.place_root(a, recv, sc, true)?;
        self.stored_record(sum, self.expr_ty[recv.0 as usize]).then_some(root)
    }

    // Only direct arrays and owned buffers keep their field through indexing or slicing.
    // A stored pointer or slice, even in a sibling field, can refer back to it.
    fn inline_arg(&self, (arena, sum, st): Inputs<'_>, sc: &SCtx, mut id: ExprId, receiver: bool) -> Option<(VarId, usize, bool)> {
        if !receiver && let Some(ExprRes::Local(name)) = self.expr_res.get(&id)
            && self.immutable_view(self.expr_ty[id.0 as usize]) {
            let v = sc.lookup(name)?;
            let root = st.sole_owner(v)?;
            let slot = *st.fields.get(&(v, root))?;
            if slot >= cursor::ADVANCE || st.inherited.contains(&(v, root)) || st.invalidated.contains_key(&v) { return None; }
            return Some((root, slot, true));
        }
        if let Expr::Cast { inner, .. } = *arena.get_expr(id).0 && self.is_ty(id, |t| matches!(t, Ty::Str)) {
            id = inner;
        }
        if receiver && let Expr::AddrOf(place) = *arena.get_expr(id).0 { id = place; }
        let (field, view) = match *arena.get_expr(id).0 {
            Expr::Index { base, .. } if receiver => (base, true),
            _ if receiver => self.scalar_storage(id).then_some((id, true))?,
            Expr::Slice { base, .. } => (base, true),
            Expr::AddrOf(place) => (place, false),
            Expr::Call { .. } => (self.storage_view(arena, sum, id)?, true),
            _ => (id, true), // Implicit array-to-slice conversion.
        };
        let ty = self.expr_ty[field.0 as usize];
        if ty == NO_TY { return None; }
        let elem = match self.vec_buf_elem(ty) {
            Some((_, false, elem)) if receiver || id != field => elem,
            _ if view && !matches!(self.types.get(ty), Ty::Array { .. }) => return None,
            _ => ty,
        };
        if elem == NO_TY { return None; }
        if safety_util::is_escape_ty(&self.types, elem, &mut Vec::new())
            && (view || !self.isolated(elem, &mut 32, true, true)) { return None; }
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
    pub(super) fn sibling_args(&self, (arena, sum, st): Inputs<'_>, sc: &mut SCtx, id: ExprId, i: usize, j: usize, chain: &mut Option<u64>) -> bool {
        let Expr::Call { args, .. } = arena.get_expr(id).0 else { return false };
        let (fid, recv) = match self.expr_res.get(&id) {
            Some(ExprRes::Fn(f)) => (*f, None),
            Some(ExprRes::MethodCall { func, recv }) => (*func, Some(*recv)),
            _ => return false,
        };
        let sig = &self.fns[fid.0 as usize];
        if sig.params.len() >= 64 || !sum.fn_stores_arg[fid.0 as usize].is_empty() { return false; }
        let f = fid.0 as usize;
        let no_escape = sum.fn_ret_borrows[f] | sum.fn_ret_arena[f] | sum.fn_stores_global[f] == 0;
        // Evaluating other arguments cannot change the split point or either descriptor.
        let pair = |i: usize, j: usize| {
            i < args.len() && j < args.len() && i != j && args.iter().enumerate().all(|(k, arg)|
                k == i || k == j || literal(arena, arg.value) || self.scalar_leaf(arena, arg.value, false))
        };
        let mut ordered = |sc: &mut SCtx, i: usize, j: usize| {
            if args.len() < 3 || args.len() != sig.params.len() { return false; }
            let mask = *chain.get_or_insert_with(|| self.slice_chain(arena, sc, args));
            mask & (1 << i) != 0 && mask & (1 << j) != 0
        };
        let inline = |k: usize| self.inline_arg((arena, sum, st), sc, args.get(k)?.value, false);
        if let Some(base) = recv {
            if !no_escape { return false; }
            if i == 0 && j == 1 && args.len() == 1 {
                if self.is_local_expr(args[0].value) && !matches!(self.expr_res.get(&base),
                    Some(ExprRes::FieldAccess(..) | ExprRes::SelfField(..))) { return false; }
                return matches!((self.inline_arg((arena, sum, st), sc, base, true), inline(0)),
                    (Some((a, x, _)), Some((b, y, true))) if a == b && x != y);
            }
            // Group zero is the receiver. Explicit operands stay in source order.
            if i == 0 || j == 0 { return false; }
            if !self.is_local_expr(base) || !self.isolated_storage(self.expr_ty[base.0 as usize], &mut 32)
                || sum.is_owning_expr(&self.types, &self.expr_ty, base) || sig.has_trust || sig.has_arena_trust
                || (sig.declared_effects.0 | sig.inferred_effects.0) & Effects::MEM.0 != 0 { return false; }
            if !pair(i - 1, j - 1) { return ordered(sc, i - 1, j - 1); }
            let Some(x) = self.slice_arg(arena, sc, args[i - 1].value, true) else { return false };
            let Some(y) = self.slice_arg(arena, sc, args[j - 1].value, true) else { return false };
            if sc.splits.addressed.iter().any(|&v| x.touches(v) || y.touches(v)) { return false; }
            sc.auto.proof_uses += 1;
            return x.separate(y);
        }
        if sig.recv.is_some() || sig.recv_enum.is_some() { return false; }
        let local = |k: usize| args.get(k).is_some_and(|p| self.is_local_expr(p.value));
        let direct = |k: usize| args.get(k).is_some_and(|p| matches!(arena.get_expr(p.value).0, Expr::AddrOf(_) | Expr::Call { .. }));
        if no_escape && (!(local(i) || local(j)) || (direct(i) || direct(j)) && pair(i, j))
            && let (Some((a, x, left_view)), Some((b, y, right_view))) = (inline(i), inline(j)) {
            return (left_view || right_view) && a == b && x != y;
        }
        if no_escape && ordered(sc, i, j) { return true; }
        let dynamic = pair(i, j);
        let part = |arg: &CallArg| self.slice_arg(arena, sc, arg.value, dynamic);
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
            if safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), inner, &mut Vec::new()) { return None; }
            let ExprRes::Local(name) = self.expr_res.get(&arg.value)? else { return None };
            sc.lookup(name)
        };
        matches!((field(i), field(j)), (Some(a), Some(b)) if st.separate_storage(a, b, false))
    }
}
