//! Disjoint field projections and slice arguments at a direct call.
use super::*;
use super::super::{safety_arena, safety_util};

impl Checker<'_> {
    // Only direct arrays and owned buffers keep their field through indexing or slicing.
    // A stored pointer or slice, even in a sibling field, can refer back to it.
    fn inline_arg(&self, arena: &Arena, sc: &SCtx, mut id: ExprId, receiver: bool) -> Option<(VarId, usize, bool)> {
        if let Expr::Cast { inner, .. } = *arena.get_expr(id).0 && self.is_ty(id, |t| matches!(t, Ty::Str)) {
            id = inner;
        }
        if receiver && let Expr::AddrOf(place) = *arena.get_expr(id).0 { id = place; }
        let (field, view) = match *arena.get_expr(id).0 {
            Expr::Index { base, .. } if receiver => (base, true),
            _ if receiver => return None,
            Expr::Slice { base, .. } => (base, true),
            Expr::AddrOf(place) => (place, false),
            _ => (id, true), // Implicit array-to-slice conversion.
        };
        let ty = self.expr_ty[field.0 as usize];
        if ty == NO_TY { return None; }
        let elem = match self.vec_buf_elem(ty) {
            Some((_, false, elem)) if !view || receiver || matches!(arena.get_expr(id).0, Expr::Slice { .. }) => elem,
            _ if view && !matches!(self.types.get(ty), Ty::Array { .. }) => return None,
            _ => ty,
        };
        if elem == NO_TY || safety_util::is_escape_ty(&self.types, elem, &mut Vec::new()) { return None; }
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
    pub(super) fn sibling_args(&self, (arena, sum, st): Inputs<'_>, sc: &mut SCtx, id: ExprId, i: usize, j: usize, chain: &mut Option<bool>) -> bool {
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
                k == i || k == j || self.scalar_leaf(arena, arg.value, false))
        };
        let mut ordered = |sc: &mut SCtx| args.len() >= 3 && args.len() == sig.params.len()
            && *chain.get_or_insert_with(|| self.slice_chain(arena, sc, args));
        let inline = |arg: &CallArg| self.inline_arg(arena, sc, arg.value, false);
        if let Some(base) = recv {
            if !no_escape { return false; }
            if i == 0 && j == 1 && args.len() == 1 {
                return matches!((self.inline_arg(arena, sc, base, true), inline(&args[0])),
                    (Some((a, x, _)), Some((b, y, true))) if a == b && x != y);
            }
            // Group zero is the receiver. Explicit operands stay in source order.
            if i == 0 || j == 0 { return false; }
            if !self.is_local_expr(base) || !self.isolated_storage(self.expr_ty[base.0 as usize], &mut 32)
                || sum.is_owning_expr(&self.types, &self.expr_ty, base) || sig.has_trust || sig.has_arena_trust
                || (sig.declared_effects.0 | sig.inferred_effects.0) & Effects::MEM.0 != 0 { return false; }
            if !pair(i - 1, j - 1) { return ordered(sc); }
            let Some(x) = self.slice_arg(arena, sc, args[i - 1].value, true) else { return false };
            let Some(y) = self.slice_arg(arena, sc, args[j - 1].value, true) else { return false };
            if sc.splits.addressed.iter().any(|&v| x.touches(v) || y.touches(v)) { return false; }
            sc.auto.proof_uses += 1;
            return x.separate(y);
        }
        if sig.recv.is_some() || sig.recv_enum.is_some() { return false; }
        if no_escape && let (Some((a, x, left_view)), Some((b, y, right_view))) = (args.get(i).and_then(inline), args.get(j).and_then(inline)) {
            return (left_view || right_view) && a == b && x != y;
        }
        if no_escape && ordered(sc) { return true; }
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
