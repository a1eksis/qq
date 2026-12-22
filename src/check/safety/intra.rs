//! Intra-aggregate field self-borrow tracking (`s.view = s.b.as_str()`, `s.bind()`, `s.b.reserve(...)`).
use super::*;
use super::super::safety_pointer::ADDRESS;

const ANY_OFF: usize = usize::MAX;

#[derive(Clone, PartialEq, Eq, Default)]
pub(in super::super) struct IntraBorrow {
    pub edges: Vec<(usize, usize, usize, bool)>,      // (dst_off, src_off, src_sz, arena)
    pub invalid: FxMap<usize, Option<Span>>,          // invalidated dst_off -> mutation span
}

impl IntraBorrow {
    pub(in super::super) fn union_from(&mut self, other: &Self) {
        for &(d, s, sz, a) in &other.edges { self.add_edge(d, s, sz, a); }
        for (&k, &sp) in &other.invalid { self.invalid.entry(k).or_insert(sp); }
    }
    pub(in super::super) fn add_edge(&mut self, dst: usize, src: usize, src_sz: usize, arena: bool) {
        if dst == src { return; }
        if let Some(e) = self.edges.iter_mut().find(|e| e.0 == dst && e.1 == src && e.3 == arena) { e.2 = e.2.max(src_sz); }
        else { self.edges.push((dst, src, src_sz, arena)); }
    }
    pub(in super::super) fn clear_dst(&mut self, dst: usize) { self.edges.retain(|&(d, _, _, _)| d != dst); self.invalid.remove(&dst); }
}

#[derive(Clone, PartialEq, Eq, Default)]
pub(in super::super) struct IntraSummary { pub edges: Vec<(usize, usize, usize, bool)>, pub muts: Vec<(usize, usize, bool)>, pub mut_all: bool, pub mut_all_arena: bool }

impl IntraSummary {
    pub(in super::super) fn is_empty(&self) -> bool { self.edges.is_empty() && self.muts.is_empty() && !self.mut_all }
    fn push_edge(&mut self, dst: usize, src: usize, src_sz: usize, arena: bool) {
        if dst == src { return; }
        if let Some(e) = self.edges.iter_mut().find(|e| e.0 == dst && e.1 == src && e.3 == arena) { e.2 = e.2.max(src_sz); }
        else { self.edges.push((dst, src, src_sz, arena)); }
    }
    fn push_mut(&mut self, off: usize, sz: usize, arena: bool) {
        if let Some(m) = self.muts.iter_mut().find(|m| m.0 == off) { m.2 |= arena; m.1 = m.1.max(sz); }
        else { self.muts.push((off, sz, arena)); }
    }
    pub(in super::super) fn merge_from(&mut self, other: &Self) {
        for &(d, s, sz, a) in &other.edges { self.push_edge(d, s, sz, a); }
        for &(o, sz, a) in &other.muts { self.push_mut(o, sz, a); }
        self.mut_all |= other.mut_all; self.mut_all_arena |= other.mut_all_arena;
    }
}

#[derive(Default)]
pub(in super::super) struct IntraSummaries { pub fn_slot: FxMap<(FnId, usize), IntraSummary>, pub iface_slot: FxMap<(IfaceId, usize, usize), IntraSummary> }

fn push_src(out: &mut Vec<(usize, usize, bool)>, o: usize, sz: usize, ar: bool) {
    if let Some(e) = out.iter_mut().find(|e| e.0 == o && e.2 == ar) { e.1 = e.1.max(sz); } else { out.push((o, sz, ar)); }
}

impl Checker<'_> {
    fn ty_size(&self, ty: TyId) -> usize { if ty == NO_TY { 1 } else { (self.types.layout(ty).size as usize).max(1) } }

    fn intra_field_place(&self, arena: &Arena, mut id: ExprId, sc: &SCtx) -> Option<(VarId, usize, usize)> {
        let (mut off, mut has, mut leaf_ty) = (0usize, false, self.expr_ty[id.0 as usize]);
        loop {
            match self.expr_res.get(&id) {
                Some(&ExprRes::SelfField(sid, idx)) => { let f = &self.types.structs[sid.0 as usize].fields[idx]; return Some((sc.self_vid?, f.offset as usize + off, self.ty_size(leaf_ty))); }
                Some(&ExprRes::WithField(ref wn, sid, idx)) => { let v = sc.with_roots.get(wn)?.vid.or_else(|| sc.lookup(wn))?; let f = &self.types.structs[sid.0 as usize].fields[idx]; return Some((v, f.offset as usize + off, self.ty_size(leaf_ty))); }
                Some(ExprRes::Local(n)) => return has.then(|| sc.lookup(n).map(|v| (v, off, self.ty_size(leaf_ty)))).flatten(),
                _ => {}
            }
            match *arena.get_expr(id).0 {
                Expr::Field { base, .. } => {
                    let Some(&ExprRes::FieldAccess(sid, idx)) = self.expr_res.get(&id) else { return None };
                    let f = &self.types.structs[sid.0 as usize].fields[idx];
                    if !has { leaf_ty = f.ty; }
                    off += f.offset as usize; has = true;
                    if self.is_ty(base, |t| matches!(t, Ty::Ptr { .. })) {
                        return if let Some(ExprRes::Local(n)) = self.expr_res.get(&base) { sc.lookup(n).map(|v| (v, off, self.ty_size(leaf_ty))) } else { None };
                    }
                    id = base;
                }
                Expr::Index { base, .. } => { if !has || !self.is_ty(base, |t| matches!(t, Ty::Array { .. })) { return None; } id = base; }
                Expr::Deref(b) if has => id = b,
                Expr::Cast { inner, .. } | Expr::AddrOf(inner) | Expr::Try(inner) => id = inner,
                _ => return None,
            }
        }
    }

    fn intra_src_owns(&self, ty: TyId, sum: &SafetySummaries) -> bool {
        ty != NO_TY && (sum.is_owning_ty(&self.types, ty) || matches!(self.types.get(ty), Ty::Array { .. })
            || self.types.struct_id_of(ty).is_some_and(|(s, _)| sum.is_ar[s.0 as usize] || sum.has_ar[s.0 as usize]))
    }

    #[allow(clippy::too_many_arguments)]
    fn intra_collect_srcs(&self, arena: &Arena, id: ExprId, target_root: VarId, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut Vec<(usize, usize, bool)>, d: u32) {
        if d > 16 { return; }
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY || !is_escape_ty(&self.types, ty, &mut Vec::new()) { return; }
        match arena.get_expr(id).0 {
            Expr::AddrOf(inner) => {
                if let Some((v, off, sz)) = self.intra_field_place(arena, *inner, sc) && v == target_root { push_src(out, off, sz, false); }
                else { self.intra_collect_srcs(arena, *inner, target_root, sum, sc, st, out, d + 1); }
            }
            Expr::Slice { base, .. } | Expr::Index { base, .. } => {
                if let Some((v, off, sz)) = self.intra_field_place(arena, *base, sc) && v == target_root
                    && self.intra_src_owns(self.expr_ty[base.0 as usize], sum) { push_src(out, off, sz, false); }
                self.intra_collect_srcs(arena, *base, target_root, sum, sc, st, out, d + 1);
            }
            Expr::Field { base, name } => {
                if name == "ptr" && let Some((v, off, sz)) = self.intra_field_place(arena, *base, sc) && v == target_root { push_src(out, off, sz, false); }
                if let Some((v, off, _)) = self.intra_field_place(arena, id, sc) && v == target_root && let Some(ib) = st.intra.get(&v) {
                    for &(dst, src, src_sz, ar) in &ib.edges { if dst == off { push_src(out, src, src_sz, ar); } }
                }
                self.intra_collect_srcs(arena, *base, target_root, sum, sc, st, out, d + 1);
            }
            Expr::Cast { inner, .. } | Expr::Try(inner) | Expr::Deref(inner) => self.intra_collect_srcs(arena, *inner, target_root, sum, sc, st, out, d + 1),
            Expr::StructLit { fields, .. } => for f in fields { self.intra_collect_srcs(arena, f.value, target_root, sum, sc, st, out, d + 1); },
            Expr::ArrayLit(es) => for &e in es { self.intra_collect_srcs(arena, e, target_root, sum, sc, st, out, d + 1); },
            Expr::Coalesce { lhs, rhs } | Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } => {
                self.intra_collect_srcs(arena, *lhs, target_root, sum, sc, st, out, d + 1);
                self.intra_collect_srcs(arena, *rhs, target_root, sum, sc, st, out, d + 1);
            }
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                for b in [then_body.as_slice(), else_body.as_slice()].into_iter().chain(elifs.iter().map(|(_, _, b)| b.as_slice())) {
                    if let Some(&s) = b.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { self.intra_collect_srcs(arena, *e, target_root, sum, sc, st, out, d + 1); }
                }
            }
            Expr::MatchExpr { arms, .. } => for a in arms { if let Some(&s) = a.body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { self.intra_collect_srcs(arena, *e, target_root, sum, sc, st, out, d + 1); } },
            Expr::Catch { inner, arms, .. } => {
                self.intra_collect_srcs(arena, *inner, target_root, sum, sc, st, out, d + 1);
                for a in arms { if let Some(&s) = a.body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { self.intra_collect_srcs(arena, *e, target_root, sum, sc, st, out, d + 1); } }
            }
            Expr::Trust { body, .. } => if let Some(&s) = body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { self.intra_collect_srcs(arena, *e, target_root, sum, sc, st, out, d + 1); },
            Expr::Call { args, .. } => match self.expr_res.get(&id) {
                Some(&ExprRes::MethodCall { recv, func }) => {
                    let (rb, ra) = (sum.fn_ret_borrows[func.0 as usize], sum.fn_ret_arena[func.0 as usize]);
                    if (rb | ra) & 1 != 0 {
                        let ao = rb & 1 == 0;
                        if let Some((v, off, sz)) = self.intra_field_place(arena, recv, sc) && v == target_root {
                            if self.intra_src_owns(self.expr_ty[recv.0 as usize], sum) { push_src(out, off, sz, ao); }
                            else if let Some(ib) = st.intra.get(&v) {
                                for &(dst, src, src_sz, a2) in &ib.edges { if dst == off { push_src(out, src, src_sz, a2 || ao); } }
                            }
                        } else {
                            let mut sub = Vec::new();
                            self.intra_collect_srcs(arena, recv, target_root, sum, sc, st, &mut sub, d + 1);
                            for (o, sz, a2) in sub { push_src(out, o, sz, a2 || ao); }
                        }
                    }
                    self.intra_collect_call_args(arena, id, args, rb, ra, target_root, sum, sc, st, out, d);
                }
                Some(&ExprRes::Fn(func)) => self.intra_collect_call_args(arena, id, args, sum.fn_ret_borrows[func.0 as usize], sum.fn_ret_arena[func.0 as usize], target_root, sum, sc, st, out, d),
                Some(ExprRes::EnumConstruct(..)) => for a in args { self.intra_collect_srcs(arena, a.value, target_root, sum, sc, st, out, d + 1); },
                _ => {}
            },
            Expr::Ident(n) if self.is_local_expr(id) => {
                if let Some(v) = sc.lookup(n) && v != target_root && st.borrows.get(&v).is_some_and(|bs| bs.contains(&target_root))
                    && let Some(&slot) = st.fields.get(&(v, target_root)) && slot < 4096 {
                    let tty = sc.var_ty(target_root);
                    if let Some((sid, _)) = (tty != NO_TY).then(|| self.types.struct_id_of(tty)).flatten()
                        && let Some(fd) = self.types.structs[sid.0 as usize].fields.get(slot) { push_src(out, fd.offset as usize, self.ty_size(fd.ty), false); }
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn intra_collect_call_args(&self, arena: &Arena, id: ExprId, args: &[CallArg], rb: u64, ra: u64, target_root: VarId, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut Vec<(usize, usize, bool)>, d: u32) {
        let fm = rb | ra;
        for (ai, a) in args.iter().enumerate() {
            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let bit = 1u64 << (pi + 1).min(63);
            if pi < 63 && fm & bit == 0 { continue; }
            let ao = pi < 63 && rb & bit == 0;
            if let Expr::AddrOf(inner) = arena.get_expr(a.value).0
                && let Some((v, off, sz)) = self.intra_field_place(arena, *inner, sc) && v == target_root
                && self.intra_src_owns(self.expr_ty[inner.0 as usize], sum) { push_src(out, off, sz, ao); continue; }
            let mut sub = Vec::new();
            self.intra_collect_srcs(arena, a.value, target_root, sum, sc, st, &mut sub, d + 1);
            for (o, sz, a2) in sub { push_src(out, o, sz, a2 || ao); }
        }
    }

    fn intra_bases(&self, _id: ExprId, root: VarId, st: &State) -> Vec<VarId> {
        let mut out = Vec::new();
        for &(src, k, own, _) in &st.pointers {
            if src == root && k == ADDRESS && own != root && !out.contains(&own) { out.push(own); }
        }
        if !out.contains(&root) { out.push(root); }
        out
    }

    pub(in super::super) fn intra_record_assign(&self, arena: &Arena, target: ExprId, value: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        let Some((v, dst_off, _)) = self.intra_field_place(arena, target, sc) else { return };
        let bases = self.intra_bases(target, v, st);
        for &b in &bases { if let Some(ib) = st.intra.get_mut(&b) { ib.clear_dst(dst_off); } }
        let mut srcs = Vec::new();
        self.intra_collect_srcs(arena, value, v, sum, sc, st, &mut srcs, 0);
        if srcs.is_empty() { return; }
        for &b in &bases {
            let ib = st.intra.entry(b).or_default();
            for &(src_off, src_sz, ar) in &srcs { ib.add_edge(dst_off, src_off, src_sz, ar); }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn intra_record_store(&self, arena: &Arena, dst_place: ExprId, src_val: ExprId, arena_only: bool, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        let Some((v, dst_off, _)) = self.intra_field_place(arena, dst_place, sc) else { return };
        let mut srcs = Vec::new();
        self.intra_collect_srcs(arena, src_val, v, sum, sc, st, &mut srcs, 0);
        if srcs.is_empty() { return; }
        for b in self.intra_bases(dst_place, v, st) {
            let ib = st.intra.entry(b).or_default();
            for &(src_off, src_sz, ar) in &srcs { ib.add_edge(dst_off, src_off, src_sz, ar || arena_only); }
        }
    }

    fn intra_invalidate_off(&self, st: &mut State, v: VarId, off: usize, size: usize, arena_mut: bool, span: Option<Span>) {
        let Some(ib) = st.intra.get_mut(&v) else { return };
        let end = off.saturating_add(size);
        let mut newly = Vec::new();
        for &(dst, src, src_sz, is_ar) in &ib.edges {
            if is_ar && !arena_mut { continue; }
            if off == ANY_OFF || (src < end && off < src.saturating_add(src_sz)) { newly.push(dst); }
        }
        for d in newly { ib.invalid.entry(d).or_insert(span); }
    }

    pub(in super::super) fn intra_invalidate_target(&self, arena: &Arena, target: ExprId, arena_mut: bool, sc: &SCtx, st: &mut State, span: Span) {
        if st.intra.is_empty() { return; }
        if let Some((v, off, size)) = self.intra_field_place(arena, target, sc) {
            for b in self.intra_bases(target, v, st) { self.intra_invalidate_off(st, b, off, size, arena_mut, Some(span)); }
            return;
        }
        if arena_mut && let Some(v) = self.local_root_vid(arena, target, sc) {
            for b in self.intra_bases(target, v, st) { self.intra_invalidate_off(st, b, ANY_OFF, 0, true, Some(span)); }
        }
    }

    pub(in super::super) fn intra_check_read(&mut self, arena: &Arena, id: ExprId, sc: &mut SCtx, st: &State) {
        if st.intra.is_empty() { return; }
        let Some((v, off, _)) = self.intra_field_place(arena, id, sc) else { return };
        let span = arena.get_expr(id).1;
        for b in self.intra_bases(id, v, st) {
            if let Some(ib) = st.intra.get(&b) && let Some(&mutation) = ib.invalid.get(&off) {
                let nm = sc.name_of(b).to_string();
                let msg = Self::invalidation_msg(&nm, Some(format_args!("use of field in '{nm}'")));
                self.emit_e130(sc, id.0, span, msg, mutation, None);
                return;
            }
        }
    }

    pub(in super::super) fn compute_intra_summaries(&self, arena: &Arena, sum: &SafetySummaries) -> IntraSummaries {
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
                let mut cur = out.fn_slot.get(&(fid, slot)).cloned().unwrap_or_default();
                let before = cur.clone();
                self.scan_intra_stmts(arena, &self.fn_bodies[fid.0 as usize].4, slot, param, sum, &out.fn_slot, &mut cur);
                if cur != before { out.fn_slot.insert((fid, slot), cur); ch = true; }
            }
            if !ch { break; }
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

    pub(in super::super) fn apply_intra_summary(&self, arena: &Arena, target: ExprId, s: &IntraSummary, span: Span, sc: &SCtx, st: &mut State) {
        if s.is_empty() { return; }
        let base_e = peel_casts(arena, target);
        let place = if let Expr::AddrOf(p) = *arena.get_expr(base_e).0 { p } else { base_e };
        let (root, prefix) = if let Some((v, off, _)) = self.intra_field_place(arena, place, sc) { (v, off) }
            else if let Some(v) = self.local_root_vid(arena, place, sc) { (v, 0) } else { return };
        for b in self.intra_bases(place, root, st) {
            if s.mut_all { self.intra_invalidate_off(st, b, ANY_OFF, 0, s.mut_all_arena, Some(span)); }
            for &(mo, msz, ar) in &s.muts { self.intra_invalidate_off(st, b, prefix + mo, msz, ar, Some(span)); }
            if !s.edges.is_empty() {
                let ib = st.intra.entry(b).or_default();
                for &(dst, src, src_sz, ar) in &s.edges { ib.invalid.remove(&(prefix + dst)); ib.add_edge(prefix + dst, prefix + src, src_sz, ar); }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn apply_call_intra(&self, arena: &Arena, func: FnId, recv: Option<ExprId>, args: &[CallArg], ord: Option<&[usize]>, span: Span, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        if let Some(rv) = recv && let Some(s) = sum.intra.fn_slot.get(&(func, 0)) { self.apply_intra_summary(arena, rv, s, span, sc, st); }
        for (ai, a) in args.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            if let Some(s) = sum.intra.fn_slot.get(&(func, pi + 1)) { self.apply_intra_summary(arena, a.value, s, span, sc, st); }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn apply_iface_intra(&self, arena: &Arena, iface: IfaceId, method: usize, recv: ExprId, args: &[CallArg], ord: Option<&[usize]>, span: Span, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        if let Some(s) = sum.intra.iface_slot.get(&(iface, method, 0)) { self.apply_intra_summary(arena, recv, s, span, sc, st); }
        for (ai, a) in args.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            if let Some(s) = sum.intra.iface_slot.get(&(iface, method, pi + 1)) { self.apply_intra_summary(arena, a.value, s, span, sc, st); }
        }
    }
}
