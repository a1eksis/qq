//! Inter-procedural intra-aggregate field summary computation and call-site checking/application.
use super::*;
use super::intra::*;

mod apply;
pub(in super::super) use apply::IntraSummaries;
use apply::*;

type Branch<'a> = (Option<(&'a str, ExprId)>, &'a [StmtId]);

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
                if pi < 63 && (matches!(self.types.get(*pt), Ty::Iface(_)) || self.types.struct_id_of(*pt).is_some_and(|(sid, _)| {
                    !sum.is_ar[sid.0 as usize] && self.types.structs[sid.0 as usize].fields.iter().any(|f| { seen.clear(); is_escape_ty(&self.types, f.ty, &mut seen) })
                })) { cands.push((*fid, pi + 1)); }
            }
            cn[fi] = cands.len() - cs[fi];
        }
        if cands.is_empty() { return out; }
        let nc = cands.len();
        let mut sums: Vec<IntraSummary> = vec![IntraSummary::default(); nc];
        let mut ifaces: FxMap<(IfaceId, usize, usize), IntraSummary> = FxMap::default();
        let mut callers: Vec<Vec<usize>> = vec![Vec::new(); nf];
        for fi in 0..nf { if cn[fi] > 0 { for &(c, _, _) in &self.eff_callees[fi] { if c < nf && cn[c] > 0 { callers[c].push(fi); } } } }
        let (mut todo, mut nxt, mut has_fwd, mut fifc) = (vec![false; nf], vec![false; nf], vec![false; nf], vec![false; nf]);
        for fi in 0..nf { if cn[fi] > 0 { todo[fi] = true; } }
        let mut has_edges = false;
        for it in 0..8 {
            let (mut ch, mut vch) = (false, false);
            let (snap, iface_snap) = (sums.clone(), ifaces.clone());
            for (fid, _, _, _, body) in &self.fn_bodies {
                let fi = fid.0 as usize;
                let n = cn[fi];
                if n == 0 || !todo[fi] { continue; }
                let s0 = cs[fi];
                let mut sc = SlotScan {
                    mask: 0, ci_of: [0; 64], cur: vec![IntraSummary::default(); n], ret_acc: vec![IntraSummary::default(); n], branch: 0,
                    aliases: Vec::new(), loc_srcs: Vec::new(), defers: Vec::new(), has_fwd: false, has_ifc: false,
                    cands: &cands, cs: &cs, cn: &cn, known: &snap, known_iface: &iface_snap,
                };
                for k in 0..n { let sl = cands[s0 + k].1; sc.mask |= 1u64 << sl; sc.ci_of[sl] = k; }
                let pnames: Vec<&str> = self.fns[fi].params.iter().map(|(n, _, _)| n.as_str()).collect();
                self.scan_intra_stmts_m(arena, body, &pnames, sum, &mut sc);
                for d in std::mem::take(&mut sc.defers).into_iter().rev() { self.scan_intra_stmts_m(arena, &d, &pnames, sum, &mut sc); }
                for k in 0..n { sc.cur[k].merge_from(&sc.ret_acc[k], false, true); }
                if it == 0 { has_fwd[fi] = sc.has_fwd; fifc[fi] = sc.has_ifc; }
                let mut changed_fi = false;
                for k in 0..n {
                    has_edges |= !sc.cur[k].edges.is_empty();
                    if sc.cur[k] != sums[s0 + k] { sums[s0 + k] = std::mem::take(&mut sc.cur[k]); changed_fi = true; }
                }
                if changed_fi { ch = true; vch = true; for &c in &callers[fi] { nxt[c] = true; } }
            }
            let ich = vch && {
                ifaces.clear();
                for (iid, _, fns) in &self.vtables {
                    for (mi, &fid) in fns.iter().enumerate() {
                        let fi = fid.0 as usize;
                        for k in 0..cn[fi] { let ci = cs[fi] + k; if !sums[ci].is_empty() { ifaces.entry((*iid, mi, cands[ci].1)).or_default().merge_from(&sums[ci], false, true); } }
                    }
                }
                ifaces != iface_snap
            };
            if ich { ch = true; for fi in 0..nf { if fifc[fi] { nxt[fi] = true; } } }
            if !ch || (!has_edges && !ich && it >= 1) { break; }
            for fi in 0..nf { todo[fi] = has_fwd[fi] && nxt[fi]; nxt[fi] = false; }
        }
        for (ci, &(fid, sl)) in cands.iter().enumerate() {
            if !sums[ci].is_empty() { out.fn_slot.insert((fid, sl), std::mem::take(&mut sums[ci])); }
        }
        out.iface_slot = ifaces;
        out
    }

    fn root_slot_off(&self, id: ExprId, pnames: &[&str], sc: &SlotScan<'_>) -> Option<(usize, usize)> {
        match self.expr_res.get(&id) {
            Some(ExprRes::Local(n)) => {
                if sc.mask & 1 != 0 && n == "self" { return Some((0, 0)); }
                for (pi, &pn) in pnames.iter().enumerate() {
                    if pi < 63 && sc.mask & (1u64 << (pi + 1)) != 0 && n == pn { return Some((pi + 1, 0)); }
                }
                sc.aliases.iter().find(|a| a.0 == *n).map(|a| (a.1, a.2))
            }
            _ => None,
        }
    }

    fn root_slot(&self, id: ExprId, pnames: &[&str], sc: &SlotScan<'_>) -> Option<usize> {
        self.root_slot_off(id, pnames, sc).and_then(|(sl, o)| (o == 0).then_some(sl))
    }

    fn slot_inline_field_m(&self, arena: &Arena, mut id: ExprId, pnames: &[&str], mask: u64, sc: &SlotScan<'_>) -> Option<(usize, usize, usize)> {
        let (mut off, mut has, mut leaf_ty) = (0usize, false, self.expr_ty[id.0 as usize]);
        loop {
            match self.expr_res.get(&id) {
                Some(&ExprRes::SelfField(sid, idx)) if mask & 1 != 0 => {
                    let f = &self.types.structs[sid.0 as usize].fields[idx];
                    return Some((0, f.offset as usize + off, self.intra_ty_size(if !has { f.ty } else { leaf_ty })));
                }
                Some(ExprRes::Local(_)) => {
                    return self.root_slot_off(id, pnames, sc).filter(|&(sl, bo)| mask & (1u64 << sl) != 0 && bo != ANY_OFF && (has || bo > 0))
                        .map(|(sl, bo)| (sl, bo + off, self.intra_ty_size(if !has { self.peel_ptr_ty(self.expr_ty[id.0 as usize]) } else { leaf_ty })));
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
                        return self.root_slot_off(base, pnames, sc).filter(|&(sl, bo)| mask & (1u64 << sl) != 0 && bo != ANY_OFF)
                            .map(|(sl, bo)| (sl, bo + off, self.intra_ty_size(leaf_ty)));
                    }
                    id = base;
                }
                Expr::Cast { inner, .. } | Expr::AddrOf(inner) | Expr::Try(inner) => id = inner,
                Expr::Deref(inner) if has => id = inner,
                _ => return None,
            }
        }
    }

    fn slot_inline_field(&self, arena: &Arena, id: ExprId, slot: usize, pnames: &[&str], sc: &SlotScan<'_>) -> Option<(usize, usize)> {
        self.slot_inline_field_m(arena, id, pnames, 1u64 << slot, sc).map(|(_, o, sz)| (o, sz))
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_slot_srcs(&self, arena: &Arena, id: ExprId, slot: usize, pnames: &[&str], sum: &SafetySummaries, sc: &SlotScan<'_>, out: &mut Vec<(usize, usize, bool)>, d: u32) {
        if d > 16 { return; }
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY || !is_escape_ty(&self.types, ty, &mut Vec::new()) { return; }
        match arena.get_expr(id).0 {
            Expr::AddrOf(i) => {
                if let Some((o, sz)) = self.slot_inline_field(arena, *i, slot, pnames, sc) { push_src(out, o, sz, false); }
                else { self.collect_slot_srcs(arena, *i, slot, pnames, sum, sc, out, d + 1); }
            }
            Expr::Slice { base: i, .. } | Expr::Index { base: i, .. } => {
                if let Some((o, sz)) = self.slot_inline_field(arena, *i, slot, pnames, sc) && self.intra_src_owns(self.expr_ty[i.0 as usize], sum) { push_src(out, o, sz, false); }
                self.collect_slot_srcs(arena, *i, slot, pnames, sum, sc, out, d + 1);
            }
            Expr::Field { base, name } => {
                if name == "ptr" && let Some((o, sz)) = self.slot_inline_field(arena, *base, slot, pnames, sc) { push_src(out, o, sz, false); }
                if let Some((o, sz)) = self.slot_inline_field(arena, id, slot, pnames, sc) {
                    for e in &sc.cur[sc.ci_of[slot]].edges {
                        if ranges_overlap(e.dst, e.dst_sz, o, sz) { push_src(out, e.src, e.src_sz, e.arena); }
                    }
                }
                self.collect_slot_srcs(arena, *base, slot, pnames, sum, sc, out, d + 1);
            }
            Expr::Ident(n) if self.is_local_expr(id) => {
                if let Some((_, _, ss)) = sc.loc_srcs.iter().find(|l| l.0 == *n && l.1 == slot) {
                    for &(o, sz, ar) in ss { push_src(out, o, sz, ar); }
                }
            }
            Expr::Ident(_) if matches!(self.expr_res.get(&id), Some(ExprRes::SelfField(..))) && slot == 0 => {
                if let Some((o, sz)) = self.slot_inline_field(arena, id, 0, pnames, sc) {
                    for e in &sc.cur[sc.ci_of[0]].edges {
                        if ranges_overlap(e.dst, e.dst_sz, o, sz) { push_src(out, e.src, e.src_sz, e.arena); }
                    }
                }
            }
            Expr::Cast { inner, .. } | Expr::Try(inner) | Expr::Deref(inner) => self.collect_slot_srcs(arena, *inner, slot, pnames, sum, sc, out, d + 1),
            Expr::Coalesce { lhs, rhs } | Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } => {
                self.collect_slot_srcs(arena, *lhs, slot, pnames, sum, sc, out, d + 1);
                self.collect_slot_srcs(arena, *rhs, slot, pnames, sum, sc, out, d + 1);
            }
            Expr::Call { args, .. } => match self.expr_res.get(&id) {
                Some(&ExprRes::MethodCall { recv, func }) => {
                    let (rb, ra) = (sum.fn_ret_borrows[func.0 as usize], sum.fn_ret_arena[func.0 as usize]);
                    if (rb | ra) & 1 != 0 && let Some((o, sz)) = self.slot_inline_field(arena, recv, slot, pnames, sc)
                        && self.intra_src_owns(self.expr_ty[recv.0 as usize], sum) { push_src(out, o, sz, rb & 1 == 0); }
                    self.collect_slot_call_args(arena, id, args, rb, ra, slot, pnames, sum, sc, out, d);
                }
                Some(&ExprRes::Fn(func)) => self.collect_slot_call_args(arena, id, args, sum.fn_ret_borrows[func.0 as usize], sum.fn_ret_arena[func.0 as usize], slot, pnames, sum, sc, out, d),
                _ => {}
            },
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_slot_call_args(&self, arena: &Arena, id: ExprId, args: &[CallArg], rb: u64, ra: u64, slot: usize, pnames: &[&str], sum: &SafetySummaries, sc: &SlotScan<'_>, out: &mut Vec<(usize, usize, bool)>, d: u32) {
        for (ai, a) in args.iter().enumerate() {
            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let bit = 1u64 << (pi + 1).min(63);
            if pi >= 63 || (rb | ra) & bit != 0 {
                let ao = pi < 63 && rb & bit == 0;
                if let Expr::AddrOf(inner) = arena.get_expr(a.value).0
                    && let Some((o, sz)) = self.slot_inline_field(arena, *inner, slot, pnames, sc)
                    && self.intra_src_owns(self.expr_ty[inner.0 as usize], sum) { push_src(out, o, sz, ao); continue; }
                let mut sub = Vec::new();
                self.collect_slot_srcs(arena, a.value, slot, pnames, sum, sc, &mut sub, d + 1);
                for (o, sz, a2) in sub { push_src(out, o, sz, a2 || ao); }
            }
        }
    }

    fn expr_returns_slot(&self, arena: &Arena, id: ExprId, pnames: &[&str], sum: &SafetySummaries, sc: &SlotScan<'_>) -> Option<(usize, usize)> {
        let e = peel_casts(arena, id);
        let b = if let Expr::AddrOf(p) = *arena.get_expr(e).0 { p } else { e };
        if let Some((sl, o)) = self.root_slot_off(b, pnames, sc) { return Some((sl, o)); }
        if let Some((sl, o, _)) = self.slot_inline_field_m(arena, b, pnames, sc.mask, sc) {
            return matches!(arena.get_expr(e).0, Expr::AddrOf(_)).then_some((sl, o));
        }
        match arena.get_expr(e).0 {
            Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base) | Expr::Try(base) => {
                if matches!(arena.get_expr(e).0, Expr::Field { .. } | Expr::Index { .. })
                    && self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. }))
                    && !matches!(arena.get_expr(id).0, Expr::AddrOf(_))
                    && !sum.is_owning_ty(&self.types, self.peel_ptr_ty(self.expr_ty[e.0 as usize])) { return None; }
                self.expr_returns_slot(arena, *base, pnames, sum, sc).map(|(sl, _)| (sl, ANY_OFF))
            }
            Expr::Call { args, .. } => {
                let (func, recv) = match self.expr_res.get(&e) { Some(&ExprRes::Fn(f)) => (f, None), Some(&ExprRes::MethodCall { recv, func }) => (func, Some(recv)), _ => return None };
                let fm = sum.fn_ret_borrows[func.0 as usize] | sum.fn_ret_arena[func.0 as usize];
                if let Some(rv) = recv && fm & 1 != 0 && let Some((sl, _)) = self.expr_returns_slot(arena, rv, pnames, sum, sc) { return Some((sl, ANY_OFF)); }
                for (ai, a) in args.iter().enumerate() {
                    let pi = self.call_arg_order.get(&e).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
                    if (pi >= 63 || fm & (1u64 << (pi + 1)) != 0) && let Some((sl, _)) = self.expr_returns_slot(arena, a.value, pnames, sum, sc) { return Some((sl, ANY_OFF)); }
                }
                None
            }
            _ => None,
        }
    }

    fn peel_ptr_ty(&self, mut ty: TyId) -> TyId {
        while ty != NO_TY { if let Ty::Ptr { inner, .. } = *self.types.get(ty) { ty = inner; } else { break; } }
        ty
    }

    fn scan_write_place(&self, arena: &Arena, id: ExprId, pnames: &[&str], sum: &SafetySummaries, sc: &mut SlotScan<'_>) {
        match arena.get_expr(id).0 {
            Expr::Field { base, .. } => {
                if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) {
                    if self.root_slot(*base, pnames, sc).is_none() { self.scan_intra_expr_m(arena, *base, pnames, sum, sc); }
                } else { self.scan_write_place(arena, *base, pnames, sum, sc); }
            }
            Expr::Index { base, idx, .. } => { self.scan_write_place(arena, *base, pnames, sum, sc); self.scan_intra_expr_m(arena, *idx, pnames, sum, sc); }
            Expr::Deref(b) | Expr::Cast { inner: b, .. } => self.scan_intra_expr_m(arena, *b, pnames, sum, sc),
            _ => {}
        }
    }

    fn scan_bind_local(&self, arena: &Arena, name: &str, value: ExprId, pnames: &[&str], sum: &SafetySummaries, sc: &mut SlotScan<'_>) {
        sc.clear_local(name);
        if let Some((sl, off)) = self.expr_returns_slot(arena, value, pnames, sum, sc) { sc.bind_alias(name, sl, off); }
        else if self.is_escape_expr_ty(value) {
            let mut m = sc.mask;
            while m != 0 {
                let sl = m.trailing_zeros() as usize; m &= m - 1;
                let mut srcs = Vec::new();
                self.collect_slot_srcs(arena, value, sl, pnames, sum, sc, &mut srcs, 0);
                if !srcs.is_empty() { sc.set_loc_srcs(name, sl, srcs); }
            }
        }
    }

    fn scan_branch_stmts(&self, arena: &Arena, branches: &[Branch<'_>], pnames: &[&str], sum: &SafetySummaries, sc: &mut SlotScan<'_>) {
        let has_es = sc.cur.iter().any(|s| !s.edges.is_empty());
        if sc.branch > 0 || !has_es {
            let (base_al, base_ls) = (sc.aliases.clone(), sc.loc_srcs.clone());
            sc.branch += 1;
            for &(bind, b) in branches {
                sc.aliases = base_al.clone(); sc.loc_srcs = base_ls.clone();
                if let Some((nm, e)) = bind { self.scan_bind_local(arena, nm, e, pnames, sum, sc); }
                self.scan_intra_stmts_m(arena, b, pnames, sum, sc);
            }
            sc.branch -= 1; sc.aliases = base_al; sc.loc_srcs = base_ls;
            return;
        }
        let base_es: Vec<Vec<IntraSumEdge>> = sc.cur.iter().map(|s| s.edges.clone()).collect();
        let (base_al, base_ls) = (sc.aliases.clone(), sc.loc_srcs.clone());
        let mut acc_es: Vec<Vec<IntraSumEdge>> = if branches.len() > 1 { vec![Vec::new(); base_es.len()] } else { base_es.clone() };
        sc.branch += 1;
        for &(bind, b) in branches {
            for (s, be) in sc.cur.iter_mut().zip(&base_es) { s.edges.clone_from(be); }
            sc.aliases = base_al.clone(); sc.loc_srcs = base_ls.clone();
            if let Some((nm, e)) = bind { self.scan_bind_local(arena, nm, e, pnames, sum, sc); }
            self.scan_intra_stmts_m(arena, b, pnames, sum, sc);
            for (dst, src) in acc_es.iter_mut().zip(&sc.cur) { for &e in &src.edges { push_edge_vec(dst, e); } }
        }
        sc.branch -= 1;
        for (s, ae) in sc.cur.iter_mut().zip(acc_es) { s.edges = ae; }
        sc.aliases = base_al; sc.loc_srcs = base_ls;
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_if_like(&self, arena: &Arena, cb: Option<&str>, cond: ExprId, then_body: &[StmtId], elifs: &[(Option<String>, ExprId, Vec<StmtId>)], else_body: &[StmtId], pnames: &[&str], sum: &SafetySummaries, sc: &mut SlotScan<'_>) {
        self.scan_intra_expr_m(arena, cond, pnames, sum, sc);
        let mut bs: Vec<Branch<'_>> = vec![(cb.map(|n| (n, cond)), then_body)];
        for (eb, c, b) in elifs { self.scan_intra_expr_m(arena, *c, pnames, sum, sc); bs.push((eb.as_deref().map(|n| (n, *c)), b.as_slice())); }
        if !else_body.is_empty() { bs.push((None, else_body)); }
        self.scan_branch_stmts(arena, &bs, pnames, sum, sc);
    }

    fn scan_intra_stmts_m(&self, arena: &Arena, stmts: &[StmtId], pnames: &[&str], sum: &SafetySummaries, sc: &mut SlotScan<'_>) {
        for &sid in stmts {
            match arena.get_stmt(sid).0 {
                Stmt::Assign { target, op: AssignOp::Set, value } => {
                    if let Some((sl, dst_off, dst_sz)) = self.slot_inline_field_m(arena, *target, pnames, sc.mask, sc) {
                        self.scan_write_place(arena, *target, pnames, sum, sc);
                        self.scan_intra_expr_m(arena, *value, pnames, sum, sc);
                        let mut srcs = Vec::new();
                        self.collect_slot_srcs(arena, *value, sl, pnames, sum, sc, &mut srcs, 0);
                        let ar = self.in_ar_place(arena, &sum.is_ar, *target) || self.ty_has_ar_expr(&sum.has_ar, *target);
                        let br = sc.branch > 0;
                        let s = sc.sum_mut(sl);
                        s.push_mut(dst_off, dst_sz, ar, true);
                        if !br { s.clear_dst(dst_off, dst_sz); }
                        for (src, src_sz, arena) in srcs { s.push_edge(IntraSumEdge { dst: dst_off, dst_sz, src, src_sz, arena, invalid: false }); }
                    } else if let Expr::Ident(n) = arena.get_expr(*target).0 && self.is_local_expr(*target) {
                        self.scan_intra_expr_m(arena, *value, pnames, sum, sc);
                        self.scan_bind_local(arena, n, *value, pnames, sum, sc);
                    } else {
                        self.scan_intra_expr_m(arena, *target, pnames, sum, sc);
                        self.scan_intra_expr_m(arena, *value, pnames, sum, sc);
                        if let Expr::Deref(inner) = arena.get_expr(peel_casts(arena, *target)).0
                            && let Some((sl, _)) = self.expr_returns_slot(arena, *inner, pnames, sum, sc) {
                            let ty = self.expr_ty[target.0 as usize];
                            if ty != NO_TY && sum.is_owning_ty(&self.types, ty) { sc.set_flag(sl, 1); }
                        }
                    }
                }
                Stmt::Assign { target, value, .. } => {
                    self.scan_intra_expr_m(arena, *target, pnames, sum, sc);
                    self.scan_intra_expr_m(arena, *value, pnames, sum, sc);
                    if let Some((sl, o, sz)) = self.slot_inline_field_m(arena, *target, pnames, sc.mask, sc) { sc.sum_mut(sl).push_mut(o, sz, false, true); }
                }
                Stmt::DeclVar { name, value: Some(e), .. } | Stmt::UseBind { name, value: e, .. } => {
                    self.scan_intra_expr_m(arena, *e, pnames, sum, sc);
                    self.scan_bind_local(arena, name, *e, pnames, sum, sc);
                }
                Stmt::Return(opt) => {
                    if let Some(e) = opt { self.scan_intra_expr_m(arena, *e, pnames, sum, sc); }
                    for (r, c) in sc.ret_acc.iter_mut().zip(&sc.cur) { for &e in &c.edges { r.push_edge(e); } }
                }
                Stmt::Expr(e) | Stmt::Unpack { value: e, .. } | Stmt::IncDec { target: e, .. } => self.scan_intra_expr_m(arena, *e, pnames, sum, sc),
                Stmt::Guard { cond, action } => {
                    self.scan_intra_expr_m(arena, *cond, pnames, sum, sc);
                    if let GuardAction::Return(e) = action {
                        if let Some(e) = e { self.scan_intra_expr_m(arena, *e, pnames, sum, sc); }
                        for (r, c) in sc.ret_acc.iter_mut().zip(&sc.cur) { for &e in &c.edges { r.push_edge(e); } }
                    }
                }
                Stmt::If { cond_bind, cond, then_body, elifs, else_body } => self.scan_if_like(arena, cond_bind.as_deref(), *cond, then_body, elifs, else_body, pnames, sum, sc),
                Stmt::Match { scrut, arms } => {
                    self.scan_intra_expr_m(arena, *scrut, pnames, sum, sc);
                    let bs: Vec<Branch<'_>> = arms.iter().map(|a| (None, a.body.as_slice())).collect();
                    self.scan_branch_stmts(arena, &bs, pnames, sum, sc);
                }
                Stmt::While { cond, body, .. } => { self.scan_intra_expr_m(arena, *cond, pnames, sum, sc); sc.branch += 1; self.scan_intra_stmts_m(arena, body, pnames, sum, sc); if sc.branch == 1 && sc.cur.iter().any(|s| !s.edges.is_empty()) { self.scan_intra_stmts_m(arena, body, pnames, sum, sc); } sc.branch -= 1; }
                Stmt::ForRange { start, end, filter, body, .. } => { for e in [*start, *end].into_iter().chain(*filter) { self.scan_intra_expr_m(arena, e, pnames, sum, sc); } sc.branch += 1; self.scan_intra_stmts_m(arena, body, pnames, sum, sc); if sc.branch == 1 && sc.cur.iter().any(|s| !s.edges.is_empty()) { self.scan_intra_stmts_m(arena, body, pnames, sum, sc); } sc.branch -= 1; }
                Stmt::ForIter { iter, filter, body, .. } => { for e in std::iter::once(*iter).chain(*filter) { self.scan_intra_expr_m(arena, e, pnames, sum, sc); } sc.branch += 1; self.scan_intra_stmts_m(arena, body, pnames, sum, sc); if sc.branch == 1 && sc.cur.iter().any(|s| !s.edges.is_empty()) { self.scan_intra_stmts_m(arena, body, pnames, sum, sc); } sc.branch -= 1; }
                Stmt::With(e) => {
                    let b = if let Expr::AddrOf(p) = *arena.get_expr(peel_casts(arena, *e)).0 { p } else { peel_casts(arena, *e) };
                    if let Some(sl) = self.root_slot(b, pnames, sc) { sc.set_flag(sl, 5); } else { self.scan_intra_expr_m(arena, *e, pnames, sum, sc); }
                }
                Stmt::Defer(b) => sc.defers.push(b.clone()),
                Stmt::Trust { is_arena, body: b } if !is_arena => self.scan_intra_stmts_m(arena, b, pnames, sum, sc),
                _ => {}
            }
        }
    }

    fn scan_intra_expr_m(&self, arena: &Arena, id: ExprId, pnames: &[&str], sum: &SafetySummaries, sc: &mut SlotScan<'_>) {
        if let Some((sl, o, sz)) = self.slot_inline_field_m(arena, id, pnames, sc.mask, sc) { sc.sum_mut(sl).push_read(o, sz); return; }
        if let Some(sl) = self.root_slot(id, pnames, sc) { sc.set_flag(sl, 4); return; }
        match arena.get_expr(id).0 {
            Expr::AddrOf(inner) => {
                let b = peel_casts(arena, *inner);
                if let Some(sl) = self.root_slot(b, pnames, sc) { sc.set_flag(sl, if self.is_ty(id, |t| matches!(t, Ty::Ptr { is_const: true, .. })) { 4 } else { 5 }); }
                else { self.scan_intra_expr_m(arena, *inner, pnames, sum, sc); }
            }
            Expr::Call { callee, args, .. } => {
                let res = self.expr_res.get(&id).cloned();
                let (func_opt, recv_opt, iface_opt) = match res {
                    Some(ExprRes::Fn(f)) => (Some(f), None, None),
                    Some(ExprRes::MethodCall { recv, func }) => (Some(func), Some(recv), None),
                    Some(ExprRes::IfaceCall { recv, iface, method }) => (None, Some(recv), Some((iface, method))),
                    _ => (None, None, None),
                };
                if let Some(rv) = recv_opt {
                    let is_cset = func_opt.is_some_and(|f| self.is_cell_method(f, "set"));
                    let b = if let Expr::AddrOf(p) = *arena.get_expr(peel_casts(arena, rv)).0 { p } else { peel_casts(arena, rv) };
                    if let Some(sl) = self.root_slot(b, pnames, sc) {
                        if let Some((iid, mi)) = iface_opt { if !sc.apply_iface(sl, iid, mi, 0) { sc.set_flag(sl, 5); } }
                        else if !func_opt.is_some_and(|f| sc.apply_callee(sl, f, 0)) { sc.set_flag(sl, 4); }
                    } else if let Some((sl, o, sz)) = self.slot_inline_field_m(arena, rv, pnames, sc.mask, sc) {
                        if !is_cset { sc.sum_mut(sl).push_read(o, sz); }
                        if let Some(func) = func_opt {
                            if sum.mutates_receiver(func) || sum.closes_slot(func, 0) {
                                let af = self.in_ar_place(arena, &sum.is_ar, rv) || self.ty_has_ar_expr(&sum.has_ar, rv);
                                let ar = sum.arena_mutates_slot(func, 0) || self.in_ar_place(arena, &sum.is_ar, rv);
                                if !af || ar { sc.sum_mut(sl).push_mut(o, sz, ar, true); }
                            }
                            if self.is_cell_method(func, "set") || self.is_cell_method(func, "replace") {
                                for (ai, a) in args.iter().enumerate() {
                                    let pi = self.call_arg_order.get(&id).and_then(|od| od.get(ai).copied()).unwrap_or(ai);
                                    if sum.stores_into(func, 0, pi + 1) {
                                        let mut srcs = Vec::new();
                                        self.collect_slot_srcs(arena, a.value, sl, pnames, sum, sc, &mut srcs, 0);
                                        let br = sc.branch > 0;
                                        let s = sc.sum_mut(sl);
                                        if !br { s.clear_dst(o, sz); }
                                        for (src, src_sz, arena) in srcs { s.push_edge(IntraSumEdge { dst: o, dst_sz: sz, src, src_sz, arena, invalid: false }); }
                                    }
                                }
                            }
                            if self.is_cell_method(func, "swap") && let Some(a0) = args.first() {
                                let ob = if let Expr::AddrOf(p) = *arena.get_expr(peel_casts(arena, a0.value)).0 { p } else { peel_casts(arena, a0.value) };
                                if let Some((sl2, o2, sz2)) = self.slot_inline_field_m(arena, ob, pnames, sc.mask, sc) && sl2 == sl {
                                    let br = sc.branch > 0; sc.sum_mut(sl).push_swap(o, sz, o2, sz2, !br);
                                }
                            }
                        }
                    } else {
                        self.scan_intra_expr_m(arena, rv, pnames, sum, sc);
                        if let Some(func) = func_opt && (sum.mutates_receiver(func) || sum.closes_slot(func, 0))
                            && let Some((sl, _)) = self.expr_returns_slot(arena, rv, pnames, sum, sc) {
                            let ty = self.peel_ptr_ty(self.expr_ty[rv.0 as usize]);
                            let af = self.in_ar_place(arena, &sum.is_ar, rv) || self.ty_has_ar_expr(&sum.has_ar, rv);
                            let ar = sum.arena_mutates_slot(func, 0) || self.in_ar_place(arena, &sum.is_ar, rv);
                            if ty != NO_TY && sum.is_owning_ty(&self.types, ty) && (!af || ar) { sc.set_flag(sl, if ar { 3 } else { 1 }); }
                        }
                    }
                } else {
                    if let Some(func) = func_opt && sc.mask & 1 != 0 && self.fns[func.0 as usize].recv.is_some() { sc.apply_callee(0, func, 0); }
                    if func_opt.is_none() { self.scan_intra_expr_m(arena, *callee, pnames, sum, sc); }
                }
                for (ai, a) in args.iter().enumerate() {
                    let pi = self.call_arg_order.get(&id).and_then(|od| od.get(ai).copied()).unwrap_or(ai);
                    let b = if let Expr::AddrOf(p) = *arena.get_expr(peel_casts(arena, a.value)).0 { p } else { peel_casts(arena, a.value) };
                    if let Some(sl) = self.root_slot(b, pnames, sc) {
                        if let Some((iid, mi)) = iface_opt { if !sc.apply_iface(sl, iid, mi, pi + 1) { sc.set_flag(sl, 5); } }
                        else if !func_opt.is_some_and(|f| sc.apply_callee(sl, f, pi + 1)) {
                            let is_m = matches!(arena.get_expr(peel_casts(arena, a.value)).0, Expr::AddrOf(_)) && !self.is_ty(a.value, |t| matches!(t, Ty::Ptr { is_const: true, .. }));
                            sc.set_flag(sl, if is_m { 5 } else { 4 });
                        }
                    } else {
                        if let Some(func) = func_opt && (sum.mutates_slot(func, pi + 1) || sum.closes_slot(func, pi + 1)) {
                            if let Some((sl, o, sz)) = self.slot_inline_field_m(arena, b, pnames, sc.mask, sc) {
                                let af = self.in_ar_place(arena, &sum.is_ar, b) || self.ty_has_ar_expr(&sum.has_ar, b);
                                let ar = sum.arena_mutates_slot(func, pi + 1) || self.in_ar_place(arena, &sum.is_ar, b);
                                if !af || ar { sc.sum_mut(sl).push_mut(o, sz, ar, true); }
                            } else if let Some((sl, _)) = self.expr_returns_slot(arena, b, pnames, sum, sc) {
                                let ty = self.peel_ptr_ty(self.expr_ty[b.0 as usize]);
                                let af = self.in_ar_place(arena, &sum.is_ar, b) || self.ty_has_ar_expr(&sum.has_ar, b);
                                let ar = sum.arena_mutates_slot(func, pi + 1) || self.in_ar_place(arena, &sum.is_ar, b);
                                if ty != NO_TY && sum.is_owning_ty(&self.types, ty) && (!af || ar) { sc.set_flag(sl, if ar { 3 } else { 1 }); }
                            }
                        }
                        self.scan_intra_expr_m(arena, a.value, pnames, sum, sc);
                    }
                }
            }
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => self.scan_if_like(arena, cond_bind.as_deref(), *cond, then_body, elifs, else_body, pnames, sum, sc),
            Expr::MatchExpr { scrut, arms } => {
                self.scan_intra_expr_m(arena, *scrut, pnames, sum, sc);
                let bs: Vec<Branch<'_>> = arms.iter().map(|a| (None, a.body.as_slice())).collect();
                self.scan_branch_stmts(arena, &bs, pnames, sum, sc);
            }
            Expr::Catch { inner, arms, .. } => {
                self.scan_intra_expr_m(arena, *inner, pnames, sum, sc);
                let bs: Vec<Branch<'_>> = arms.iter().map(|a| (None, a.body.as_slice())).collect();
                if !bs.is_empty() { self.scan_branch_stmts(arena, &bs, pnames, sum, sc); }
            }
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
}
