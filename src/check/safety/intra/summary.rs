//! Ordered intra-aggregate effects carried across calls.
use super::*;

impl Checker<'_> {
    pub(in super::super::super) fn compute_intra_summaries(&self, arena: &Arena, sum: &SafetySummaries) -> IntraSummaries {
        let mut out = IntraSummaries::default();
        let mut cands: Vec<(FnId, usize, Option<&str>)> = Vec::new();
        for (fid, _, _, _, body) in &self.fn_bodies {
            if body.is_empty() { continue; }
            let sig = &self.fns[fid.0 as usize];
            if let Some(rsid) = sig.recv && !sum.is_ar[rsid.0 as usize]
                && (sum.stores_into(*fid, 0, 0) || sum.mutates_receiver(*fid) || sum.arena_mutates_slot(*fid, 0)) {
                cands.push((*fid, 0, None));
            }
            for (pi, (pn, pt, _)) in sig.params.iter().enumerate() {
                if pi < 63 && self.types.struct_id_of(*pt).is_some_and(|(sid, ptr)| ptr && !sum.is_ar[sid.0 as usize])
                    && (sum.stores_into(*fid, pi + 1, pi + 1) || sum.mutates_slot(*fid, pi + 1) || sum.arena_mutates_slot(*fid, pi + 1)) {
                    cands.push((*fid, pi + 1, Some(pn.as_str())));
                }
            }
        }
        if cands.is_empty() { return out; }
        for _ in 0..8 {
            let mut ch = false;
            for &(fid, slot, param) in &cands {
                let before = out.fn_slot.get(&(fid, slot)).cloned().unwrap_or_default();
                let mut cur = IntraSummary::default();
                self.scan_intra_stmts(arena, &self.fn_bodies[fid.0 as usize].4, slot, param, sum, &out.fn_slot, &mut cur);
                if cur != before { out.fn_slot.insert((fid, slot), cur); ch = true; }
            }
            if !ch { break; }
        }
        for (iid, _, fns) in &self.vtables {
            for (mi, &fid) in fns.iter().enumerate() {
                for slot in 0..=self.fns[fid.0 as usize].params.len().min(63) {
                    if let Some(s) = out.fn_slot.get(&(fid, slot)) && !s.is_empty() {
                        let dst = out.iface_slot.entry((*iid, mi, slot)).or_default();
                        for &(d, src, sz, a) in &s.edges { dst.push_edge(d, src, sz, a); }
                        for &(o, sz, a) in &s.muts {
                            if let Some(m) = dst.muts.iter_mut().find(|m| m.0 == o) { m.1 = m.1.max(sz); m.2 |= a; }
                            else { dst.muts.push((o, sz, a)); }
                        }
                        for &d in &s.invalid { if !dst.invalid.contains(&d) { dst.invalid.push(d); } }
                        dst.mut_all |= s.mut_all; dst.mut_all_arena |= s.mut_all_arena;
                    }
                }
            }
        }
        out
    }

    fn slot_inline_field(&self, arena: &Arena, mut id: ExprId, slot: usize, param: Option<&str>) -> Option<(usize, usize)> {
        let (mut off, mut has, mut leaf_ty) = (0usize, false, self.expr_ty[id.0 as usize]);
        loop {
            match self.expr_res.get(&id) {
                Some(&ExprRes::SelfField(sid, idx)) if slot == 0 => { let f = &self.types.structs[sid.0 as usize].fields[idx]; return Some((f.offset as usize + off, self.ty_size(if !has { f.ty } else { leaf_ty }))); }
                Some(ExprRes::Local(n)) if (slot == 0 && n == "self") || param.is_some_and(|p| p == n) => return has.then_some((off, self.ty_size(leaf_ty))),
                _ => {}
            }
            match *arena.get_expr(id).0 {
                Expr::Field { base, .. } => {
                    let Some(&ExprRes::FieldAccess(sid, idx)) = self.expr_res.get(&id) else { return None };
                    let f = &self.types.structs[sid.0 as usize].fields[idx];
                    if !has { leaf_ty = f.ty; }
                    off += f.offset as usize; has = true;
                    if self.is_ty(base, |t| matches!(t, Ty::Ptr { .. })) {
                        return matches!(self.expr_res.get(&base), Some(ExprRes::Local(n)) if (slot == 0 && n == "self") || param.is_some_and(|p| p == n)).then_some((off, self.ty_size(leaf_ty)));
                    }
                    id = base;
                }
                Expr::Cast { inner, .. } | Expr::AddrOf(inner) | Expr::Try(inner) => id = inner,
                Expr::Deref(inner) if has => id = inner,
                _ => return None,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_slot_srcs(&self, arena: &Arena, id: ExprId, slot: usize, param: Option<&str>, sum: &SafetySummaries, out: &mut Vec<(usize, usize, bool)>, d: u32) {
        if d > 16 { return; }
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY || !is_escape_ty(&self.types, ty, &mut Vec::new()) { return; }
        match arena.get_expr(id).0 {
            Expr::AddrOf(i) => {
                if let Some((o, sz)) = self.slot_inline_field(arena, *i, slot, param) { push_src(out, o, sz, false); }
                else { self.collect_slot_srcs(arena, *i, slot, param, sum, out, d + 1); }
            }
            Expr::Slice { base: i, .. } => {
                if let Some((o, sz)) = self.slot_inline_field(arena, *i, slot, param) && self.intra_src_owns(self.expr_ty[i.0 as usize], sum) { push_src(out, o, sz, false); }
                else { self.collect_slot_srcs(arena, *i, slot, param, sum, out, d + 1); }
            }
            Expr::Field { base, name } => {
                if name == "ptr" && let Some((o, sz)) = self.slot_inline_field(arena, *base, slot, param) { push_src(out, o, sz, false); }
                self.collect_slot_srcs(arena, *base, slot, param, sum, out, d + 1);
            }
            Expr::Cast { inner, .. } | Expr::Try(inner) | Expr::Deref(inner) | Expr::Index { base: inner, .. } => self.collect_slot_srcs(arena, *inner, slot, param, sum, out, d + 1),
            Expr::Coalesce { lhs, rhs } | Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } => {
                self.collect_slot_srcs(arena, *lhs, slot, param, sum, out, d + 1);
                self.collect_slot_srcs(arena, *rhs, slot, param, sum, out, d + 1);
            }
            Expr::Call { args, .. } => match self.expr_res.get(&id) {
                Some(&ExprRes::MethodCall { recv, func }) => {
                    let (rb, ra) = (sum.fn_ret_borrows[func.0 as usize], sum.fn_ret_arena[func.0 as usize]);
                    if (rb | ra) & 1 != 0 && let Some((o, sz)) = self.slot_inline_field(arena, recv, slot, param)
                        && self.intra_src_owns(self.expr_ty[recv.0 as usize], sum) { push_src(out, o, sz, rb & 1 == 0); }
                    self.collect_slot_call_args(arena, id, args, rb, ra, slot, param, sum, out, d);
                }
                Some(&ExprRes::Fn(func)) => self.collect_slot_call_args(arena, id, args, sum.fn_ret_borrows[func.0 as usize], sum.fn_ret_arena[func.0 as usize], slot, param, sum, out, d),
                _ => {}
            },
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_slot_call_args(&self, arena: &Arena, id: ExprId, args: &[CallArg], rb: u64, ra: u64, slot: usize, param: Option<&str>, sum: &SafetySummaries, out: &mut Vec<(usize, usize, bool)>, d: u32) {
        for (ai, a) in args.iter().enumerate() {
            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let bit = 1u64 << (pi + 1).min(63);
            if pi >= 63 || (rb | ra) & bit != 0 {
                let ao = pi < 63 && rb & bit == 0;
                if let Expr::AddrOf(inner) = arena.get_expr(a.value).0
                    && let Some((o, sz)) = self.slot_inline_field(arena, *inner, slot, param)
                    && self.intra_src_owns(self.expr_ty[inner.0 as usize], sum) { push_src(out, o, sz, ao); continue; }
                let mut sub = Vec::new();
                self.collect_slot_srcs(arena, a.value, slot, param, sum, &mut sub, d + 1);
                for (o, sz, a2) in sub { push_src(out, o, sz, a2 || ao); }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_intra_stmts(&self, arena: &Arena, stmts: &[StmtId], slot: usize, param: Option<&str>, sum: &SafetySummaries, known: &FxMap<(FnId, usize), IntraSummary>, out: &mut IntraSummary) {
        for &sid in stmts {
            match arena.get_stmt(sid).0 {
                Stmt::Assign { target, op: AssignOp::Set, value } => {
                    self.scan_intra_expr(arena, *target, slot, param, sum, known, out);
                    self.scan_intra_expr(arena, *value, slot, param, sum, known, out);
                    if let Some((dst_off, dst_sz)) = self.slot_inline_field(arena, *target, slot, param) {
                        out.push_mut(dst_off, dst_sz, self.in_ar_place(arena, &sum.is_ar, *target) || self.ty_has_ar_expr(&sum.has_ar, *target));
                        let mut srcs = Vec::new();
                        self.collect_slot_srcs(arena, *value, slot, param, sum, &mut srcs, 0);
                        for (s, sz, a) in srcs { out.push_edge(dst_off, s, sz, a); }
                    }
                }
                Stmt::Assign { target, value, .. } => {
                    self.scan_intra_expr(arena, *target, slot, param, sum, known, out);
                    self.scan_intra_expr(arena, *value, slot, param, sum, known, out);
                    if let Some((o, sz)) = self.slot_inline_field(arena, *target, slot, param) { out.push_mut(o, sz, false); }
                }
                Stmt::DeclVar { value: Some(e), .. } | Stmt::UseBind { value: e, .. } | Stmt::Expr(e)
                | Stmt::Unpack { value: e, .. } | Stmt::Return(Some(e)) | Stmt::IncDec { target: e, .. } => self.scan_intra_expr(arena, *e, slot, param, sum, known, out),
                Stmt::If { cond, then_body, elifs, else_body, .. } => {
                    self.scan_intra_expr(arena, *cond, slot, param, sum, known, out);
                    self.scan_intra_stmts(arena, then_body, slot, param, sum, known, out);
                    for (_, c, b) in elifs { self.scan_intra_expr(arena, *c, slot, param, sum, known, out); self.scan_intra_stmts(arena, b, slot, param, sum, known, out); }
                    self.scan_intra_stmts(arena, else_body, slot, param, sum, known, out);
                }
                Stmt::Match { scrut, arms } => { self.scan_intra_expr(arena, *scrut, slot, param, sum, known, out); for a in arms { self.scan_intra_stmts(arena, &a.body, slot, param, sum, known, out); } }
                Stmt::While { cond, body, .. } => { self.scan_intra_expr(arena, *cond, slot, param, sum, known, out); self.scan_intra_stmts(arena, body, slot, param, sum, known, out); }
                Stmt::ForRange { start, end, filter, body, .. } => { for e in [*start, *end].into_iter().chain(*filter) { self.scan_intra_expr(arena, e, slot, param, sum, known, out); } self.scan_intra_stmts(arena, body, slot, param, sum, known, out); }
                Stmt::ForIter { iter, filter, body, .. } => { for e in std::iter::once(*iter).chain(*filter) { self.scan_intra_expr(arena, e, slot, param, sum, known, out); } self.scan_intra_stmts(arena, body, slot, param, sum, known, out); }
                Stmt::Defer(b) => self.scan_intra_stmts(arena, b, slot, param, sum, known, out),
                Stmt::Trust { is_arena, body: b } if !is_arena => self.scan_intra_stmts(arena, b, slot, param, sum, known, out),
                _ => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_intra_expr(&self, arena: &Arena, id: ExprId, slot: usize, param: Option<&str>, sum: &SafetySummaries, known: &FxMap<(FnId, usize), IntraSummary>, out: &mut IntraSummary) {
        match arena.get_expr(id).0 {
            Expr::Call { callee, args, .. } => {
                self.scan_intra_expr(arena, *callee, slot, param, sum, known, out);
                for a in args { self.scan_intra_expr(arena, a.value, slot, param, sum, known, out); }
                let (func, recv) = match self.expr_res.get(&id) { Some(&ExprRes::Fn(f)) => (f, None), Some(&ExprRes::MethodCall { recv, func }) => (func, Some(recv)), _ => return };
                if recv.is_none() && slot == 0 && self.fns[func.0 as usize].recv.is_some() && let Some(s) = known.get(&(func, 0)) { out.merge_from(s); }
                if let Some(rv) = recv {
                    let b = if let Expr::AddrOf(p) = *arena.get_expr(peel_casts(arena, rv)).0 { p } else { rv };
                    if matches!(self.expr_res.get(&b), Some(ExprRes::Local(n)) if (slot == 0 && n == "self") || param.is_some_and(|p| p == n)) {
                        if let Some(s) = known.get(&(func, 0)) { out.merge_from(s); }
                    } else if let Some((o, sz)) = self.slot_inline_field(arena, rv, slot, param) {
                        if sum.mutates_receiver(func) || sum.closes_slot(func, 0) {
                            let ar_field = self.in_ar_place(arena, &sum.is_ar, rv) || self.ty_has_ar_expr(&sum.has_ar, rv);
                            let ar = sum.arena_mutates_slot(func, 0) || self.in_ar_place(arena, &sum.is_ar, rv);
                            if !ar_field || ar { out.push_mut(o, sz, ar); }
                        }
                        if self.is_cell_method(func, "set") || self.is_cell_method(func, "replace") {
                            for (ai, a) in args.iter().enumerate() {
                                let pi = self.call_arg_order.get(&id).and_then(|od| od.get(ai).copied()).unwrap_or(ai);
                                if sum.stores_into(func, 0, pi + 1) {
                                    let mut srcs = Vec::new();
                                    self.collect_slot_srcs(arena, a.value, slot, param, sum, &mut srcs, 0);
                                    for (s, s_sz, a2) in srcs { out.push_edge(o, s, s_sz, a2); }
                                }
                            }
                        }
                    }
                }
                for (ai, a) in args.iter().enumerate() {
                    let pi = self.call_arg_order.get(&id).and_then(|od| od.get(ai).copied()).unwrap_or(ai);
                    let b = if let Expr::AddrOf(p) = *arena.get_expr(peel_casts(arena, a.value)).0 { p } else { a.value };
                    if matches!(self.expr_res.get(&b), Some(ExprRes::Local(n)) if (slot == 0 && n == "self") || param.is_some_and(|p| p == n)) {
                        if let Some(s) = known.get(&(func, pi + 1)) { out.merge_from(s); }
                    } else if (sum.mutates_slot(func, pi + 1) || sum.closes_slot(func, pi + 1)) && let Some((o, sz)) = self.slot_inline_field(arena, b, slot, param) {
                        let ar_field = self.in_ar_place(arena, &sum.is_ar, b) || self.ty_has_ar_expr(&sum.has_ar, b);
                        let ar = sum.arena_mutates_slot(func, pi + 1) || self.in_ar_place(arena, &sum.is_ar, b);
                        if !ar_field || ar { out.push_mut(o, sz, ar); }
                    }
                }
            }
            Expr::IfExpr { cond, then_body, elifs, else_body, .. } => {
                self.scan_intra_expr(arena, *cond, slot, param, sum, known, out);
                self.scan_intra_stmts(arena, then_body, slot, param, sum, known, out);
                for (_, c, b) in elifs { self.scan_intra_expr(arena, *c, slot, param, sum, known, out); self.scan_intra_stmts(arena, b, slot, param, sum, known, out); }
                self.scan_intra_stmts(arena, else_body, slot, param, sum, known, out);
            }
            Expr::MatchExpr { scrut, arms } => { self.scan_intra_expr(arena, *scrut, slot, param, sum, known, out); for a in arms { self.scan_intra_stmts(arena, &a.body, slot, param, sum, known, out); } }
            Expr::Field { base, .. } | Expr::Deref(base) | Expr::AddrOf(base) | Expr::Try(base)
            | Expr::Cast { inner: base, .. } | Expr::Unary { inner: base, .. } => self.scan_intra_expr(arena, *base, slot, param, sum, known, out),
            Expr::Index { base, idx, .. } => { self.scan_intra_expr(arena, *base, slot, param, sum, known, out); self.scan_intra_expr(arena, *idx, slot, param, sum, known, out); }
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } => { self.scan_intra_expr(arena, *lhs, slot, param, sum, known, out); self.scan_intra_expr(arena, *rhs, slot, param, sum, known, out); }
            _ => {}
        }
    }

}
