//! Inter-procedural intra-aggregate field summary computation and call-site checking/application.
use super::*;
use super::intra::*;

struct SlotScan<'a> {
    mask: u64,
    ci_of: [usize; 64],
    de: Vec<(usize, IntraSumEdge)>,
    dm: Vec<(usize, IntraSumMut)>,
    dr: Vec<(usize, IntraSumRead)>,
    ds: Vec<(usize, IntraSumSwap)>,
    dflags: Vec<(usize, u8)>, // 1=mut_all, 2=mut_all_ar, 4=read_all
    fwd: Vec<(usize, usize)>,
    cands: &'a [(FnId, usize)],
    cs: &'a [usize],
    cn: &'a [usize],
}

impl SlotScan<'_> {
    fn add_fwd(&mut self, sl: usize, callee: FnId, cslot: usize) {
        let f = callee.0 as usize;
        if f >= self.cn.len() || self.cn[f] == 0 { return; }
        let s0 = self.cs[f];
        for i in 0..self.cn[f] {
            if self.cands[s0 + i].1 == cslot {
                let (d, s) = (self.ci_of[sl], s0 + i);
                if d != s && !self.fwd.contains(&(d, s)) { self.fwd.push((d, s)); }
                return;
            }
        }
    }
    fn has_cand(&self, callee: FnId, cslot: usize) -> bool {
        let f = callee.0 as usize;
        f < self.cn.len() && (0..self.cn[f]).any(|i| self.cands[self.cs[f] + i].1 == cslot)
    }
    fn set_flag(&mut self, sl: usize, bit: u8) {
        let ci = self.ci_of[sl];
        if let Some(x) = self.dflags.iter_mut().find(|x| x.0 == ci) { x.1 |= bit; } else { self.dflags.push((ci, bit)); }
    }
}

impl Checker<'_> {
    pub(in super::super) fn compute_intra_summaries(&self, arena: &Arena, sum: &SafetySummaries) -> IntraSummaries {
        let mut out = IntraSummaries::default();
        let nf = self.fns.len();
        let (mut cands, mut cs, mut cn) = (Vec::new(), vec![0usize; nf], vec![0usize; nf]);
        let mut seen = Vec::new();
        for (fid, _, _, _, body) in &self.fn_bodies {
            let fi = fid.0 as usize;
            if body.is_empty() { continue; }
            cs[fi] = cands.len();
            let sig = &self.fns[fi];
            if let Some(rsid) = sig.recv && !sum.is_ar[rsid.0 as usize]
                && self.types.structs[rsid.0 as usize].fields.iter().any(|f| { seen.clear(); is_escape_ty(&self.types, f.ty, &mut seen) }) { cands.push((*fid, 0)); }
            for (pi, (_, pt, _)) in sig.params.iter().enumerate() {
                if pi < 63 && self.types.struct_id_of(*pt).is_some_and(|(sid, _)| {
                    !sum.is_ar[sid.0 as usize] && self.types.structs[sid.0 as usize].fields.iter().any(|f| { seen.clear(); is_escape_ty(&self.types, f.ty, &mut seen) })
                }) { cands.push((*fid, pi + 1)); }
            }
            cn[fi] = cands.len() - cs[fi];
        }
        if cands.is_empty() { return out; }
        let nc = cands.len();
        let mut sums: Vec<IntraSummary> = vec![IntraSummary::default(); nc];
        let mut fwds: Vec<Vec<usize>> = vec![Vec::new(); nc];
        let mut sc = SlotScan { mask: 0, ci_of: [0; 64], de: Vec::new(), dm: Vec::new(), dr: Vec::new(), ds: Vec::new(), dflags: Vec::new(), fwd: Vec::new(), cands: &cands, cs: &cs, cn: &cn };
        for (fid, _, _, _, body) in &self.fn_bodies {
            let fi = fid.0 as usize;
            if cn[fi] == 0 { continue; }
            sc.mask = 0; sc.de.clear(); sc.dm.clear(); sc.dr.clear(); sc.ds.clear(); sc.dflags.clear(); sc.fwd.clear();
            for k in 0..cn[fi] { let sl = cands[cs[fi] + k].1; sc.mask |= 1u64 << sl; sc.ci_of[sl] = cs[fi] + k; }
            let pnames: Vec<&str> = self.fns[fi].params.iter().map(|(n, _, _)| n.as_str()).collect();
            self.scan_intra_stmts_m(arena, body, &pnames, sum, &mut sc);
            for (ci, e) in &sc.de { sums[*ci].push_edge(*e); }
            for (ci, m) in &sc.dm { sums[*ci].push_mut(m.off, m.sz, m.arena); }
            for (ci, r) in &sc.dr { sums[*ci].push_read(r.off, r.sz); }
            for (ci, s) in &sc.ds { sums[*ci].push_swap(s.a, s.a_sz, s.b, s.b_sz); }
            for &(ci, fl) in &sc.dflags {
                if fl & 1 != 0 { sums[ci].mut_all = true; }
                if fl & 2 != 0 { sums[ci].mut_all_arena = true; }
                if fl & 4 != 0 { sums[ci].read_all = true; }
            }
            for &(d, s) in &sc.fwd { fwds[d].push(s); }
        }
        for _ in 0..8 {
            let mut ch = false;
            for ci in 0..nc {
                if fwds[ci].is_empty() { continue; }
                let before = sums[ci].clone();
                let mut cur = before.clone();
                for &sci in &fwds[ci] { cur.merge_from(&sums[sci]); }
                if cur != before { sums[ci] = cur; ch = true; }
            }
            if !ch { break; }
        }
        for (ci, &(fid, sl)) in cands.iter().enumerate() {
            if !sums[ci].is_empty() { out.fn_slot.insert((fid, sl), std::mem::take(&mut sums[ci])); }
        }
        for (iid, _, fns) in &self.vtables {
            for (mi, &fid) in fns.iter().enumerate() {
                for slot in 0..=self.fns[fid.0 as usize].params.len().min(63) {
                    if let Some(s) = out.fn_slot.get(&(fid, slot)) && !s.is_empty() {
                        out.iface_slot.entry((*iid, mi, slot)).or_default().merge_from(s);
                    }
                }
            }
        }
        out
    }

    fn root_slot(&self, id: ExprId, pnames: &[&str], mask: u64) -> Option<usize> {
        match self.expr_res.get(&id) {
            Some(ExprRes::Local(n)) => {
                if mask & 1 != 0 && n == "self" { return Some(0); }
                for (pi, &pn) in pnames.iter().enumerate() {
                    if pi < 63 && mask & (1u64 << (pi + 1)) != 0 && n == pn { return Some(pi + 1); }
                }
                None
            }
            _ => None,
        }
    }

    fn slot_inline_field_m(&self, arena: &Arena, mut id: ExprId, pnames: &[&str], mask: u64) -> Option<(usize, usize, usize)> {
        let (mut off, mut has, mut leaf_ty) = (0usize, false, self.expr_ty[id.0 as usize]);
        loop {
            match self.expr_res.get(&id) {
                Some(&ExprRes::SelfField(sid, idx)) if mask & 1 != 0 => {
                    let f = &self.types.structs[sid.0 as usize].fields[idx];
                    return Some((0, f.offset as usize + off, self.intra_ty_size(if !has { f.ty } else { leaf_ty })));
                }
                Some(ExprRes::Local(_)) => {
                    return if has { self.root_slot(id, pnames, mask).map(|sl| (sl, off, self.intra_ty_size(leaf_ty))) } else { None };
                }
                _ => {}
            }
            match *arena.get_expr(id).0 {
                Expr::Field { base, .. } => {
                    let Some(&ExprRes::FieldAccess(sid, idx)) = self.expr_res.get(&id) else { return None };
                    let f = &self.types.structs[sid.0 as usize].fields[idx];
                    if !has { leaf_ty = f.ty; }
                    off += f.offset as usize; has = true;
                    if self.is_ty(base, |t| matches!(t, Ty::Ptr { .. })) {
                        return self.root_slot(base, pnames, mask).map(|sl| (sl, off, self.intra_ty_size(leaf_ty)));
                    }
                    id = base;
                }
                Expr::Cast { inner, .. } | Expr::AddrOf(inner) | Expr::Try(inner) => id = inner,
                Expr::Deref(inner) if has => id = inner,
                _ => return None,
            }
        }
    }

    fn slot_inline_field(&self, arena: &Arena, id: ExprId, slot: usize, pnames: &[&str]) -> Option<(usize, usize)> {
        self.slot_inline_field_m(arena, id, pnames, 1u64 << slot).map(|(_, o, sz)| (o, sz))
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_slot_srcs(&self, arena: &Arena, id: ExprId, slot: usize, pnames: &[&str], sum: &SafetySummaries, out: &mut Vec<(usize, usize, bool)>, d: u32) {
        if d > 16 { return; }
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY || !is_escape_ty(&self.types, ty, &mut Vec::new()) { return; }
        match arena.get_expr(id).0 {
            Expr::AddrOf(i) => {
                if let Some((o, sz)) = self.slot_inline_field(arena, *i, slot, pnames) { push_src(out, o, sz, false); }
                else { self.collect_slot_srcs(arena, *i, slot, pnames, sum, out, d + 1); }
            }
            Expr::Slice { base: i, .. } => {
                if let Some((o, sz)) = self.slot_inline_field(arena, *i, slot, pnames) && self.intra_src_owns(self.expr_ty[i.0 as usize], sum) { push_src(out, o, sz, false); }
                else { self.collect_slot_srcs(arena, *i, slot, pnames, sum, out, d + 1); }
            }
            Expr::Field { base, name } => {
                if name == "ptr" && let Some((o, sz)) = self.slot_inline_field(arena, *base, slot, pnames) { push_src(out, o, sz, false); }
                self.collect_slot_srcs(arena, *base, slot, pnames, sum, out, d + 1);
            }
            Expr::Cast { inner, .. } | Expr::Try(inner) | Expr::Deref(inner) | Expr::Index { base: inner, .. } => self.collect_slot_srcs(arena, *inner, slot, pnames, sum, out, d + 1),
            Expr::Coalesce { lhs, rhs } | Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } => {
                self.collect_slot_srcs(arena, *lhs, slot, pnames, sum, out, d + 1);
                self.collect_slot_srcs(arena, *rhs, slot, pnames, sum, out, d + 1);
            }
            Expr::Call { args, .. } => match self.expr_res.get(&id) {
                Some(&ExprRes::MethodCall { recv, func }) => {
                    let (rb, ra) = (sum.fn_ret_borrows[func.0 as usize], sum.fn_ret_arena[func.0 as usize]);
                    if (rb | ra) & 1 != 0 && let Some((o, sz)) = self.slot_inline_field(arena, recv, slot, pnames)
                        && self.intra_src_owns(self.expr_ty[recv.0 as usize], sum) { push_src(out, o, sz, rb & 1 == 0); }
                    self.collect_slot_call_args(arena, id, args, rb, ra, slot, pnames, sum, out, d);
                }
                Some(&ExprRes::Fn(func)) => self.collect_slot_call_args(arena, id, args, sum.fn_ret_borrows[func.0 as usize], sum.fn_ret_arena[func.0 as usize], slot, pnames, sum, out, d),
                _ => {}
            },
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_slot_call_args(&self, arena: &Arena, id: ExprId, args: &[CallArg], rb: u64, ra: u64, slot: usize, pnames: &[&str], sum: &SafetySummaries, out: &mut Vec<(usize, usize, bool)>, d: u32) {
        for (ai, a) in args.iter().enumerate() {
            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let bit = 1u64 << (pi + 1).min(63);
            if pi >= 63 || (rb | ra) & bit != 0 {
                let ao = pi < 63 && rb & bit == 0;
                if let Expr::AddrOf(inner) = arena.get_expr(a.value).0
                    && let Some((o, sz)) = self.slot_inline_field(arena, *inner, slot, pnames)
                    && self.intra_src_owns(self.expr_ty[inner.0 as usize], sum) { push_src(out, o, sz, ao); continue; }
                let mut sub = Vec::new();
                self.collect_slot_srcs(arena, a.value, slot, pnames, sum, &mut sub, d + 1);
                for (o, sz, a2) in sub { push_src(out, o, sz, a2 || ao); }
            }
        }
    }

    fn scan_write_place(&self, arena: &Arena, id: ExprId, pnames: &[&str], sum: &SafetySummaries, sc: &mut SlotScan<'_>) {
        match arena.get_expr(id).0 {
            Expr::Field { base, .. } => {
                if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) {
                    if self.root_slot(*base, pnames, sc.mask).is_none() { self.scan_intra_expr_m(arena, *base, pnames, sum, sc); }
                } else { self.scan_write_place(arena, *base, pnames, sum, sc); }
            }
            Expr::Index { base, idx, .. } => { self.scan_write_place(arena, *base, pnames, sum, sc); self.scan_intra_expr_m(arena, *idx, pnames, sum, sc); }
            Expr::Deref(b) | Expr::Cast { inner: b, .. } => self.scan_intra_expr_m(arena, *b, pnames, sum, sc),
            _ => {}
        }
    }

    fn scan_intra_stmts_m(&self, arena: &Arena, stmts: &[StmtId], pnames: &[&str], sum: &SafetySummaries, sc: &mut SlotScan<'_>) {
        for &sid in stmts {
            match arena.get_stmt(sid).0 {
                Stmt::Assign { target, op: AssignOp::Set, value } => {
                    if let Some((sl, dst_off, dst_sz)) = self.slot_inline_field_m(arena, *target, pnames, sc.mask) {
                        self.scan_write_place(arena, *target, pnames, sum, sc);
                        self.scan_intra_expr_m(arena, *value, pnames, sum, sc);
                        let ar = self.in_ar_place(arena, &sum.is_ar, *target) || self.ty_has_ar_expr(&sum.has_ar, *target);
                        sc.dm.push((sc.ci_of[sl], IntraSumMut { off: dst_off, sz: dst_sz, arena: ar }));
                        let mut srcs = Vec::new();
                        self.collect_slot_srcs(arena, *value, sl, pnames, sum, &mut srcs, 0);
                        for (s, sz, a) in srcs { sc.de.push((sc.ci_of[sl], IntraSumEdge { dst: dst_off, dst_sz, src: s, src_sz: sz, arena: a })); }
                    } else {
                        self.scan_intra_expr_m(arena, *target, pnames, sum, sc);
                        self.scan_intra_expr_m(arena, *value, pnames, sum, sc);
                    }
                }
                Stmt::Assign { target, value, .. } => {
                    self.scan_intra_expr_m(arena, *target, pnames, sum, sc);
                    self.scan_intra_expr_m(arena, *value, pnames, sum, sc);
                    if let Some((sl, o, sz)) = self.slot_inline_field_m(arena, *target, pnames, sc.mask) { sc.dm.push((sc.ci_of[sl], IntraSumMut { off: o, sz, arena: false })); }
                }
                Stmt::DeclVar { value: Some(e), .. } | Stmt::UseBind { value: e, .. } | Stmt::Expr(e)
                | Stmt::Unpack { value: e, .. } | Stmt::Return(Some(e)) | Stmt::IncDec { target: e, .. } => self.scan_intra_expr_m(arena, *e, pnames, sum, sc),
                Stmt::Guard { cond, action } => {
                    self.scan_intra_expr_m(arena, *cond, pnames, sum, sc);
                    if let GuardAction::Return(Some(e)) = action { self.scan_intra_expr_m(arena, *e, pnames, sum, sc); }
                }
                Stmt::If { cond, then_body, elifs, else_body, .. } => {
                    self.scan_intra_expr_m(arena, *cond, pnames, sum, sc);
                    self.scan_intra_stmts_m(arena, then_body, pnames, sum, sc);
                    for (_, c, b) in elifs { self.scan_intra_expr_m(arena, *c, pnames, sum, sc); self.scan_intra_stmts_m(arena, b, pnames, sum, sc); }
                    self.scan_intra_stmts_m(arena, else_body, pnames, sum, sc);
                }
                Stmt::Match { scrut, arms } => { self.scan_intra_expr_m(arena, *scrut, pnames, sum, sc); for a in arms { self.scan_intra_stmts_m(arena, &a.body, pnames, sum, sc); } }
                Stmt::While { cond, body, .. } => { self.scan_intra_expr_m(arena, *cond, pnames, sum, sc); self.scan_intra_stmts_m(arena, body, pnames, sum, sc); }
                Stmt::ForRange { start, end, filter, body, .. } => { for e in [*start, *end].into_iter().chain(*filter) { self.scan_intra_expr_m(arena, e, pnames, sum, sc); } self.scan_intra_stmts_m(arena, body, pnames, sum, sc); }
                Stmt::ForIter { iter, filter, body, .. } => { for e in std::iter::once(*iter).chain(*filter) { self.scan_intra_expr_m(arena, e, pnames, sum, sc); } self.scan_intra_stmts_m(arena, body, pnames, sum, sc); }
                Stmt::With(e) => {
                    let b = if let Expr::AddrOf(p) = *arena.get_expr(peel_casts(arena, *e)).0 { p } else { peel_casts(arena, *e) };
                    if let Some(sl) = self.root_slot(b, pnames, sc.mask) { sc.set_flag(sl, 5); }
                    else { self.scan_intra_expr_m(arena, *e, pnames, sum, sc); }
                }
                Stmt::Defer(b) => self.scan_intra_stmts_m(arena, b, pnames, sum, sc),
                Stmt::Trust { is_arena, body: b } if !is_arena => self.scan_intra_stmts_m(arena, b, pnames, sum, sc),
                _ => {}
            }
        }
    }

    fn scan_intra_expr_m(&self, arena: &Arena, id: ExprId, pnames: &[&str], sum: &SafetySummaries, sc: &mut SlotScan<'_>) {
        if let Some((sl, o, sz)) = self.slot_inline_field_m(arena, id, pnames, sc.mask) {
            sc.dr.push((sc.ci_of[sl], IntraSumRead { off: o, sz }));
            return;
        }
        if let Some(sl) = self.root_slot(id, pnames, sc.mask) {
            sc.set_flag(sl, 4);
            return;
        }
        match arena.get_expr(id).0 {
            Expr::AddrOf(inner) => {
                let b = peel_casts(arena, *inner);
                if let Some(sl) = self.root_slot(b, pnames, sc.mask) {
                    let fl = if self.is_ty(id, |t| matches!(t, Ty::Ptr { is_const: true, .. })) { 4 } else { 5 };
                    sc.set_flag(sl, fl);
                } else { self.scan_intra_expr_m(arena, *inner, pnames, sum, sc); }
            }
            Expr::Call { callee, args, .. } => {
                let res = self.expr_res.get(&id).cloned();
                let (func_opt, recv_opt) = match res { Some(ExprRes::Fn(f)) => (Some(f), None), Some(ExprRes::MethodCall { recv, func }) => (Some(func), Some(recv)), _ => (None, None) };
                if let Some(rv) = recv_opt {
                    let is_cell_set = func_opt.is_some_and(|f| self.is_cell_method(f, "set"));
                    let b = if let Expr::AddrOf(p) = *arena.get_expr(peel_casts(arena, rv)).0 { p } else { peel_casts(arena, rv) };
                    if let Some(sl) = self.root_slot(b, pnames, sc.mask) {
                        if let Some(func) = func_opt && sc.has_cand(func, 0) { sc.add_fwd(sl, func, 0); }
                        else { sc.set_flag(sl, 4); }
                    } else if let Some((sl, o, sz)) = self.slot_inline_field_m(arena, rv, pnames, sc.mask) {
                        if !is_cell_set { sc.dr.push((sc.ci_of[sl], IntraSumRead { off: o, sz })); }
                        if let Some(func) = func_opt {
                            if sum.mutates_receiver(func) || sum.closes_slot(func, 0) {
                                let af = self.in_ar_place(arena, &sum.is_ar, rv) || self.ty_has_ar_expr(&sum.has_ar, rv);
                                let ar = sum.arena_mutates_slot(func, 0) || self.in_ar_place(arena, &sum.is_ar, rv);
                                if !af || ar { sc.dm.push((sc.ci_of[sl], IntraSumMut { off: o, sz, arena: ar })); }
                            }
                            if self.is_cell_method(func, "set") || self.is_cell_method(func, "replace") {
                                for (ai, a) in args.iter().enumerate() {
                                    let pi = self.call_arg_order.get(&id).and_then(|od| od.get(ai).copied()).unwrap_or(ai);
                                    if sum.stores_into(func, 0, pi + 1) {
                                        let mut srcs = Vec::new();
                                        self.collect_slot_srcs(arena, a.value, sl, pnames, sum, &mut srcs, 0);
                                        for (s, s_sz, a2) in srcs { sc.de.push((sc.ci_of[sl], IntraSumEdge { dst: o, dst_sz: sz, src: s, src_sz: s_sz, arena: a2 })); }
                                    }
                                }
                            }
                            if self.is_cell_method(func, "swap") && let Some(a0) = args.first() {
                                let ob = if let Expr::AddrOf(p) = *arena.get_expr(peel_casts(arena, a0.value)).0 { p } else { peel_casts(arena, a0.value) };
                                if let Some((sl2, o2, sz2)) = self.slot_inline_field_m(arena, ob, pnames, sc.mask) && sl2 == sl {
                                    sc.ds.push((sc.ci_of[sl], IntraSumSwap { a: o, a_sz: sz, b: o2, b_sz: sz2 }));
                                }
                            }
                        }
                    } else { self.scan_intra_expr_m(arena, rv, pnames, sum, sc); }
                } else {
                    if let Some(func) = func_opt && sc.mask & 1 != 0 && self.fns[func.0 as usize].recv.is_some() { sc.add_fwd(0, func, 0); }
                    if func_opt.is_none() { self.scan_intra_expr_m(arena, *callee, pnames, sum, sc); }
                }
                for (ai, a) in args.iter().enumerate() {
                    let pi = self.call_arg_order.get(&id).and_then(|od| od.get(ai).copied()).unwrap_or(ai);
                    let b = if let Expr::AddrOf(p) = *arena.get_expr(peel_casts(arena, a.value)).0 { p } else { peel_casts(arena, a.value) };
                    if let Some(sl) = self.root_slot(b, pnames, sc.mask) {
                        if let Some(func) = func_opt && sc.has_cand(func, pi + 1) { sc.add_fwd(sl, func, pi + 1); }
                        else {
                            let is_mut = matches!(arena.get_expr(peel_casts(arena, a.value)).0, Expr::AddrOf(_)) && !self.is_ty(a.value, |t| matches!(t, Ty::Ptr { is_const: true, .. }));
                            sc.set_flag(sl, if is_mut { 5 } else { 4 });
                        }
                    } else {
                        if let Some(func) = func_opt && (sum.mutates_slot(func, pi + 1) || sum.closes_slot(func, pi + 1))
                            && let Some((sl, o, sz)) = self.slot_inline_field_m(arena, b, pnames, sc.mask) {
                            let af = self.in_ar_place(arena, &sum.is_ar, b) || self.ty_has_ar_expr(&sum.has_ar, b);
                            let ar = sum.arena_mutates_slot(func, pi + 1) || self.in_ar_place(arena, &sum.is_ar, b);
                            if !af || ar { sc.dm.push((sc.ci_of[sl], IntraSumMut { off: o, sz, arena: ar })); }
                        }
                        self.scan_intra_expr_m(arena, a.value, pnames, sum, sc);
                    }
                }
            }
            Expr::IfExpr { cond, then_body, elifs, else_body, .. } => {
                self.scan_intra_expr_m(arena, *cond, pnames, sum, sc);
                self.scan_intra_stmts_m(arena, then_body, pnames, sum, sc);
                for (_, c, b) in elifs { self.scan_intra_expr_m(arena, *c, pnames, sum, sc); self.scan_intra_stmts_m(arena, b, pnames, sum, sc); }
                self.scan_intra_stmts_m(arena, else_body, pnames, sum, sc);
            }
            Expr::MatchExpr { scrut, arms } => { self.scan_intra_expr_m(arena, *scrut, pnames, sum, sc); for a in arms { self.scan_intra_stmts_m(arena, &a.body, pnames, sum, sc); } }
            Expr::Catch { inner, arms, .. } => { self.scan_intra_expr_m(arena, *inner, pnames, sum, sc); for a in arms { self.scan_intra_stmts_m(arena, &a.body, pnames, sum, sc); } }
            Expr::Trust { body, .. } => self.scan_intra_stmts_m(arena, body, pnames, sum, sc),
            Expr::StructLit { fields, .. } => for f in fields { self.scan_intra_expr_m(arena, f.value, pnames, sum, sc); },
            Expr::ArrayLit(es) => for &e in es { self.scan_intra_expr_m(arena, e, pnames, sum, sc); },
            Expr::FStr(ps) => for p in ps { if let FPart::Expr(e, _) = p { self.scan_intra_expr_m(arena, *e, pnames, sum, sc); } },
            Expr::Field { base, .. } | Expr::Deref(base) | Expr::Try(base) | Expr::Cast { inner: base, .. } | Expr::Unary { inner: base, .. } => self.scan_intra_expr_m(arena, *base, pnames, sum, sc),
            Expr::Index { base, idx, .. } => { self.scan_intra_expr_m(arena, *base, pnames, sum, sc); self.scan_intra_expr_m(arena, *idx, pnames, sum, sc); }
            Expr::Slice { base, start, end } => { self.scan_intra_expr_m(arena, *base, pnames, sum, sc); for x in [*start, *end].into_iter().flatten() { self.scan_intra_expr_m(arena, x, pnames, sum, sc); } }
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } => { self.scan_intra_expr_m(arena, *lhs, pnames, sum, sc); self.scan_intra_expr_m(arena, *rhs, pnames, sum, sc); }
            Expr::ChainedCmp { vals, .. } => for &v in vals { self.scan_intra_expr_m(arena, v, pnames, sum, sc); },
            Expr::InList { val, items } => { self.scan_intra_expr_m(arena, *val, pnames, sum, sc); for &x in items { self.scan_intra_expr_m(arena, x, pnames, sum, sc); } }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_intra_summary(&mut self, arena: &Arena, id: ExprId, target: ExprId, s: &IntraSummary, span: Span, sc: &mut SCtx, st: &mut State) {
        if s.is_empty() { return; }
        let base_e = peel_casts(arena, target);
        let place = if let Expr::AddrOf(p) = *arena.get_expr(base_e).0 { p } else { base_e };
        let (root, prefix, psize, elem) = if let Some(pl) = self.intra_elem_place(arena, place, sc) { (pl.vid, pl.off, pl.sz, pl.elem) }
            else if let Some(v) = self.local_root_vid(arena, place, sc) { (v, 0, self.intra_ty_size(self.expr_ty[place.0 as usize]), 0) }
            else { return };
        for b in self.intra_bases(root, st) {
            if let Some(ib) = st.intra.get(&b) && !ib.invalid.is_empty() {
                let mut hit: Option<Option<Span>> = None;
                if s.read_all { hit = ib.find_inv_overlap(prefix, psize, elem); }
                else {
                    for r in &s.reads { if let Some(sp) = ib.find_inv_overlap(prefix + r.off, r.sz, elem) { hit = Some(sp); break; } }
                }
                if let Some(mutation) = hit {
                    let nm = sc.name_of(b).to_string();
                    let msg = Self::invalidation_msg(&nm, Some(format_args!("use of field in '{nm}'")));
                    self.emit_e130(sc, id.0, span, msg, mutation, None);
                }
            }
            for sw in &s.swaps { self.intra_swap_fields(st, b, prefix + sw.a, sw.a_sz, prefix + sw.b, sw.b_sz, elem); }
            let mut newly = Vec::new();
            if s.mut_all { newly.extend(self.intra_invalidate_off(st, b, if elem == 0 && prefix == 0 { ANY_OFF } else { prefix }, psize, elem, s.mut_all_arena, Some(span))); }
            for m in &s.muts { newly.extend(self.intra_invalidate_off(st, b, prefix + m.off, m.sz, elem, m.arena, Some(span))); }
            if !newly.is_empty() && (s.read_all || !s.reads.is_empty()) {
                let conflict = newly.iter().any(|&(d, dsz)| s.read_all || s.reads.iter().any(|r| ranges_overlap(d, dsz, prefix + r.off, r.sz)));
                if conflict {
                    let nm = sc.name_of(b).to_string();
                    let msg = Self::invalidation_msg(&nm, Some(format_args!("use of field in '{nm}'")));
                    self.emit_e130(sc, id.0, span, msg, Some(span), None);
                }
            }
            if !s.edges.is_empty() {
                let ib = st.intra.entry(b).or_default();
                for e in &s.edges {
                    let d = prefix + e.dst;
                    if elem == 0 { ib.invalid.retain(|iv| !(iv.elem == 0 && ranges_overlap(iv.dst, iv.dst_sz, d, e.dst_sz))); }
                    ib.add_edge(IntraEdge { dst: d, dst_sz: e.dst_sz, src: prefix + e.src, src_sz: e.src_sz, arena: e.arena, elem });
                }
            }
        }
    }

    fn check_intra_global_escape(&mut self, arena: &Arena, target: ExprId, span: Span, sc: &mut SCtx, st: &State) {
        if st.intra.is_empty() { return; }
        let base_e = peel_casts(arena, target);
        let place = if let Expr::AddrOf(p) = *arena.get_expr(base_e).0 { p } else { base_e };
        if self.intra_expr_escapes(arena, place, sc, st) {
            self.emit_e122(sc, span, "cannot pass reference to local stack variable into function storing it in a global".into());
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn apply_call_intra(&mut self, arena: &Arena, id: ExprId, func: FnId, recv: Option<ExprId>, args: &[CallArg], ord: Option<&[usize]>, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if let Some(rv) = recv {
            if self.is_cell_method(func, "swap") && let Some(a0) = args.first() { self.intra_record_swap(arena, rv, a0.value, sum, sc, st); }
            if sum.stores_to_global(func, 0) && !self.erased.generated.contains(&func) { self.check_intra_global_escape(arena, rv, span, sc, st); }
            if let Some(s) = sum.intra.fn_slot.get(&(func, 0)) { self.apply_intra_summary(arena, id, rv, s, span, sc, st); }
        }
        for (ai, a) in args.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            if sum.stores_to_global(func, pi + 1) && !self.erased.generated.contains(&func) { self.check_intra_global_escape(arena, a.value, span, sc, st); }
            if let Some(s) = sum.intra.fn_slot.get(&(func, pi + 1)) { self.apply_intra_summary(arena, id, a.value, s, span, sc, st); }
            if let Some(rv) = recv && sum.stores_into(func, 0, pi + 1) && !self.is_cell_method(func, "set") && !self.is_cell_method(func, "replace")
                && !st.intra.is_empty() && let Some(v) = self.local_root_vid(arena, rv, sc) {
                let mut xfer = IntraBorrow::default();
                self.collect_transferred_intra(arena, a.value, 0, Some(1), sum, sc, st, &mut xfer, 0);
                if !xfer.edges.is_empty() || !xfer.invalid.is_empty() {
                    for b in self.intra_bases(v, st) {
                        let ib = st.intra.entry(b).or_default();
                        for &ed in &xfer.edges { ib.add_edge(ed); }
                        for &iv in &xfer.invalid { ib.add_inv(iv); }
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn apply_iface_intra(&mut self, arena: &Arena, id: ExprId, iface: IfaceId, method: usize, recv: ExprId, args: &[CallArg], ord: Option<&[usize]>, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if let Some(s) = sum.intra.iface_slot.get(&(iface, method, 0)) { self.apply_intra_summary(arena, id, recv, s, span, sc, st); }
        for (ai, a) in args.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            if let Some(s) = sum.intra.iface_slot.get(&(iface, method, pi + 1)) { self.apply_intra_summary(arena, id, a.value, s, span, sc, st); }
        }
    }

    pub(in super::super) fn apply_fnptr_intra(&mut self, arena: &Arena, id: ExprId, args: &[CallArg], span: Span, sc: &mut SCtx, st: &mut State) {
        if st.intra.is_empty() { return; }
        for a in args {
            let base_e = peel_casts(arena, a.value);
            let is_const = self.is_ty(a.value, |t| matches!(t, Ty::Ptr { is_const: true, .. }));
            let place = if let Expr::AddrOf(p) = *arena.get_expr(base_e).0 { p } else { base_e };
            let (root, prefix, psize, elem) = if let Some(pl) = self.intra_elem_place(arena, place, sc) { (pl.vid, pl.off, pl.sz, pl.elem) }
                else if let Some(v) = self.local_root_vid(arena, place, sc) { (v, 0, self.intra_ty_size(self.expr_ty[place.0 as usize]), 0) }
                else { continue };
            for b in self.intra_bases(root, st) {
                let hit = st.intra.get(&b).and_then(|ib| {
                    ib.find_inv_overlap(prefix, psize, elem)
                        .or_else(|| (!is_const && ib.has_live_edge(prefix, psize, elem)).then_some(Some(span)))
                });
                if let Some(mutation) = hit {
                    let nm = sc.name_of(b).to_string();
                    let msg = Self::invalidation_msg(&nm, Some(format_args!("use of field in '{nm}'")));
                    self.emit_e130(sc, id.0, span, msg, mutation, None);
                }
            }
        }
    }
}
