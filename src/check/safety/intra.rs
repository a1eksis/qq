//! Intra-aggregate field self-borrow tracking (`s.view = s.b.as_str()`, `s.bind()`, `s.b.reserve(...)`).
use super::*;
use super::super::safety_pointer::ADDRESS;

pub(super) const ANY_OFF: usize = usize::MAX;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) struct IntraPlace { pub vid: VarId, pub off: usize, pub sz: usize, pub elem: usize }
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) struct IntraEdge { pub dst: usize, pub dst_sz: usize, pub src: usize, pub src_sz: usize, pub arena: bool, pub elem: usize }
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) struct IntraInv { pub dst: usize, pub dst_sz: usize, pub elem: usize, pub span: Option<Span> }
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) struct IntraLocal { pub own: VarId, pub src: usize, pub src_sz: usize, pub arena: bool, pub elem: usize }

#[derive(Clone, PartialEq, Eq, Default)]
pub(in super::super) struct IntraBorrow { pub edges: Vec<IntraEdge>, pub invalid: Vec<IntraInv>, pub locals: Vec<IntraLocal> }

pub(super) fn ranges_overlap(a: usize, a_sz: usize, b: usize, b_sz: usize) -> bool {
    a == ANY_OFF || b == ANY_OFF || (a < b.saturating_add(b_sz) && b < a.saturating_add(a_sz))
}

impl IntraBorrow {
    pub(in super::super) fn is_empty(&self) -> bool { self.edges.is_empty() && self.invalid.is_empty() && self.locals.is_empty() }
    pub(in super::super) fn union_from(&mut self, other: &Self) {
        for &e in &other.edges { self.add_edge(e); }
        for &iv in &other.invalid { self.add_inv(iv); }
        for &l in &other.locals { self.add_local(l); }
    }
    pub(in super::super) fn add_edge(&mut self, e: IntraEdge) {
        if e.dst == e.src && e.elem == 0 { return; }
        if let Some(x) = self.edges.iter_mut().find(|x| x.dst == e.dst && x.src == e.src && x.arena == e.arena && x.elem == e.elem) {
            x.dst_sz = x.dst_sz.max(e.dst_sz); x.src_sz = x.src_sz.max(e.src_sz);
        } else { self.edges.push(e); }
    }
    pub(in super::super) fn add_inv(&mut self, iv: IntraInv) {
        if let Some(x) = self.invalid.iter_mut().find(|x| x.dst == iv.dst && x.elem == iv.elem) {
            x.dst_sz = x.dst_sz.max(iv.dst_sz); if x.span.is_none() { x.span = iv.span; }
        } else { self.invalid.push(iv); }
    }
    pub(in super::super) fn add_local(&mut self, l: IntraLocal) {
        if let Some(x) = self.locals.iter_mut().find(|x| x.own == l.own && x.src == l.src && x.arena == l.arena && x.elem == l.elem) {
            x.src_sz = x.src_sz.max(l.src_sz);
        } else { self.locals.push(l); }
    }
    pub(in super::super) fn clear_dst_range(&mut self, off: usize, sz: usize, elem: usize) {
        if elem != 0 { return; }
        let end = off.saturating_add(sz);
        self.edges.retain(|e| !(e.elem == 0 && e.dst >= off && e.dst.saturating_add(e.dst_sz) <= end));
        self.invalid.retain(|iv| !(iv.elem == 0 && iv.dst >= off && iv.dst.saturating_add(iv.dst_sz) <= end));
    }
    pub(in super::super) fn find_inv_overlap(&self, off: usize, sz: usize, elem: usize) -> Option<Option<Span>> {
        self.invalid.iter().find(|iv| iv.elem == elem && ranges_overlap(iv.dst, iv.dst_sz, off, sz)).map(|iv| iv.span)
    }
    pub(in super::super) fn has_live_edge(&self, off: usize, sz: usize, elem: usize) -> bool {
        self.edges.iter().any(|e| e.elem == elem && (off == ANY_OFF || ranges_overlap(e.dst, e.dst_sz, off, sz)))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) struct IntraSumEdge { pub dst: usize, pub dst_sz: usize, pub src: usize, pub src_sz: usize, pub arena: bool }
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) struct IntraSumMut { pub off: usize, pub sz: usize, pub arena: bool }
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) struct IntraSumRead { pub off: usize, pub sz: usize }
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) struct IntraSumSwap { pub a: usize, pub a_sz: usize, pub b: usize, pub b_sz: usize }

#[derive(Clone, PartialEq, Eq, Default)]
pub(in super::super) struct IntraSummary {
    pub edges: Vec<IntraSumEdge>, pub muts: Vec<IntraSumMut>, pub reads: Vec<IntraSumRead>, pub swaps: Vec<IntraSumSwap>,
    pub mut_all: bool, pub mut_all_arena: bool, pub read_all: bool,
}

impl IntraSummary {
    pub(in super::super) fn is_empty(&self) -> bool {
        self.edges.is_empty() && self.muts.is_empty() && self.reads.is_empty() && self.swaps.is_empty() && !self.mut_all && !self.read_all
    }
    pub(super) fn push_edge(&mut self, e: IntraSumEdge) {
        if e.dst == e.src { return; }
        if let Some(x) = self.edges.iter_mut().find(|x| x.dst == e.dst && x.src == e.src && x.arena == e.arena) {
            x.dst_sz = x.dst_sz.max(e.dst_sz); x.src_sz = x.src_sz.max(e.src_sz);
        } else { self.edges.push(e); }
    }
    pub(super) fn push_mut(&mut self, off: usize, sz: usize, arena: bool) {
        if let Some(m) = self.muts.iter_mut().find(|m| m.off == off) { m.arena |= arena; m.sz = m.sz.max(sz); }
        else { self.muts.push(IntraSumMut { off, sz, arena }); }
    }
    pub(super) fn push_read(&mut self, off: usize, sz: usize) {
        if let Some(r) = self.reads.iter_mut().find(|r| r.off == off) { r.sz = r.sz.max(sz); }
        else { self.reads.push(IntraSumRead { off, sz }); }
    }
    pub(super) fn push_swap(&mut self, a: usize, a_sz: usize, b: usize, b_sz: usize) {
        if a == b { return; }
        let s = if a < b { IntraSumSwap { a, a_sz, b, b_sz } } else { IntraSumSwap { a: b, a_sz: b_sz, b: a, b_sz: a_sz } };
        if !self.swaps.contains(&s) { self.swaps.push(s); }
    }
    pub(in super::super) fn merge_from(&mut self, other: &Self) {
        for &e in &other.edges { self.push_edge(e); }
        for &m in &other.muts { self.push_mut(m.off, m.sz, m.arena); }
        for &r in &other.reads { self.push_read(r.off, r.sz); }
        for &s in &other.swaps { self.push_swap(s.a, s.a_sz, s.b, s.b_sz); }
        self.mut_all |= other.mut_all; self.mut_all_arena |= other.mut_all_arena; self.read_all |= other.read_all;
    }
}

#[derive(Default)]
pub(in super::super) struct IntraSummaries {
    pub fn_slot: FxMap<(FnId, usize), IntraSummary>,
    pub iface_slot: FxMap<(IfaceId, usize, usize), IntraSummary>,
}

pub(super) fn push_src(out: &mut Vec<(usize, usize, bool)>, o: usize, sz: usize, ar: bool) {
    if let Some(e) = out.iter_mut().find(|e| e.0 == o && e.2 == ar) { e.1 = e.1.max(sz); } else { out.push((o, sz, ar)); }
}

fn push_loc_src(out: &mut Vec<IntraLocal>, l: IntraLocal) {
    if let Some(x) = out.iter_mut().find(|x| x.own == l.own && x.src == l.src && x.arena == l.arena && x.elem == l.elem) {
        x.src_sz = x.src_sz.max(l.src_sz);
    } else { out.push(l); }
}

impl Checker<'_> {
    pub(super) fn intra_ty_size(&self, ty: TyId) -> usize { if ty == NO_TY { 1 } else { (self.types.layout(ty).size as usize).max(1) } }

    fn is_indexable_container(&self, ty: TyId) -> bool {
        ty != NO_TY && (matches!(self.types.get(ty), Ty::Array { .. } | Ty::Slice { .. }) || self.vec_buf_elem(ty).is_some())
    }

    pub(super) fn intra_field_place(&self, arena: &Arena, mut id: ExprId, sc: &SCtx) -> Option<IntraPlace> {
        let (mut off, mut has, mut leaf_ty, mut outer_off, mut crossed_idx) = (0usize, false, self.expr_ty[id.0 as usize], 0usize, false);
        loop {
            match self.expr_res.get(&id) {
                Some(&ExprRes::SelfField(sid, idx)) => {
                    let f = &self.types.structs[sid.0 as usize].fields[idx];
                    let v = sc.self_vid?;
                    return Some(if crossed_idx { IntraPlace { vid: v, off, sz: self.intra_ty_size(leaf_ty), elem: 1 + f.offset as usize + outer_off } }
                        else { IntraPlace { vid: v, off: f.offset as usize + off, sz: self.intra_ty_size(leaf_ty), elem: 0 } });
                }
                Some(&ExprRes::WithField(ref wn, sid, idx)) => {
                    let v = sc.with_roots.get(wn)?.vid.or_else(|| sc.lookup(wn))?;
                    let f = &self.types.structs[sid.0 as usize].fields[idx];
                    return Some(if crossed_idx { IntraPlace { vid: v, off, sz: self.intra_ty_size(leaf_ty), elem: 1 + f.offset as usize + outer_off } }
                        else { IntraPlace { vid: v, off: f.offset as usize + off, sz: self.intra_ty_size(leaf_ty), elem: 0 } });
                }
                Some(ExprRes::Local(n)) => return has.then(|| sc.lookup(n).map(|v| IntraPlace { vid: v, off, sz: self.intra_ty_size(leaf_ty), elem: if crossed_idx { 1 + outer_off } else { 0 } })).flatten(),
                _ => {}
            }
            match *arena.get_expr(id).0 {
                Expr::Field { base, .. } => {
                    let Some(&ExprRes::FieldAccess(sid, idx)) = self.expr_res.get(&id) else { return None };
                    let f = &self.types.structs[sid.0 as usize].fields[idx];
                    if !has { leaf_ty = f.ty; }
                    if crossed_idx { outer_off += f.offset as usize; } else { off += f.offset as usize; }
                    has = true;
                    if self.is_ty(base, |t| matches!(t, Ty::Ptr { .. })) {
                        return if let Some(ExprRes::Local(n)) = self.expr_res.get(&base) {
                            sc.lookup(n).map(|v| IntraPlace { vid: v, off, sz: self.intra_ty_size(leaf_ty), elem: if crossed_idx { 1 + outer_off } else { 0 } })
                        } else { None };
                    }
                    id = base;
                }
                Expr::Index { base, .. } => {
                    if !has || crossed_idx || !self.is_indexable_container(self.expr_ty[base.0 as usize]) { return None; }
                    crossed_idx = true;
                    if self.is_ty(base, |t| matches!(t, Ty::Ptr { .. })) {
                        return if let Some(ExprRes::Local(n)) = self.expr_res.get(&base) { sc.lookup(n).map(|v| IntraPlace { vid: v, off, sz: self.intra_ty_size(leaf_ty), elem: 1 }) } else { None };
                    }
                    id = base;
                }
                Expr::Deref(b) if has => id = b,
                Expr::Cast { inner, .. } | Expr::AddrOf(inner) | Expr::Try(inner) => id = inner,
                _ => return None,
            }
        }
    }

    pub(super) fn intra_src_owns(&self, ty: TyId, sum: &SafetySummaries) -> bool {
        ty != NO_TY && (sum.is_owning_ty(&self.types, ty) || matches!(self.types.get(ty), Ty::Array { .. })
            || self.types.struct_id_of(ty).is_some_and(|(s, _)| sum.is_ar[s.0 as usize] || sum.has_ar[s.0 as usize]))
    }

    pub(super) fn intra_bases(&self, root: VarId, st: &State) -> Vec<VarId> {
        let mut out = Vec::new();
        for &(src, k, own, _) in &st.pointers { if src == root && k == ADDRESS && own != root && !out.contains(&own) { out.push(own); } }
        if !out.contains(&root) { out.push(root); }
        out
    }

    fn push_place_edges(&self, pl: IntraPlace, ao: bool, st: &State, out: &mut Vec<IntraLocal>) {
        for b in self.intra_bases(pl.vid, st) {
            if let Some(ib) = st.intra.get(&b) {
                for e in &ib.edges { if e.elem == pl.elem && ranges_overlap(e.dst, e.dst_sz, pl.off, pl.sz) { push_loc_src(out, IntraLocal { own: b, src: e.src, src_sz: e.src_sz, arena: e.arena || ao, elem: e.elem }); } }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn intra_collect_any_srcs(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut Vec<IntraLocal>, d: u32) {
        if d > 16 { return; }
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY || !is_escape_ty(&self.types, ty, &mut Vec::new()) { return; }
        let push_pl = |out: &mut Vec<IntraLocal>, pl: IntraPlace, ar: bool| { for b in self.intra_bases(pl.vid, st) { push_loc_src(out, IntraLocal { own: b, src: pl.off, src_sz: pl.sz, arena: ar, elem: pl.elem }); } };
        match arena.get_expr(id).0 {
            Expr::AddrOf(inner) => if let Some(pl) = self.intra_field_place(arena, *inner, sc) { push_pl(out, pl, false); } else { self.intra_collect_any_srcs(arena, *inner, sum, sc, st, out, d + 1); },
            Expr::Slice { base, .. } | Expr::Index { base, .. } => {
                if let Some(pl) = self.intra_field_place(arena, *base, sc) && self.intra_src_owns(self.expr_ty[base.0 as usize], sum) { push_pl(out, pl, false); }
                self.intra_collect_any_srcs(arena, *base, sum, sc, st, out, d + 1);
            }
            Expr::Field { base, name } => {
                if name == "ptr" && let Some(pl) = self.intra_field_place(arena, *base, sc) { push_pl(out, pl, false); }
                if let Some(pl) = self.intra_field_place(arena, id, sc) { self.push_place_edges(pl, false, st, out); }
                self.intra_collect_any_srcs(arena, *base, sum, sc, st, out, d + 1);
            }
            Expr::Cast { inner, .. } | Expr::Try(inner) | Expr::Deref(inner) => self.intra_collect_any_srcs(arena, *inner, sum, sc, st, out, d + 1),
            Expr::StructLit { fields, .. } => for f in fields { self.intra_collect_any_srcs(arena, f.value, sum, sc, st, out, d + 1); },
            Expr::ArrayLit(es) => for &e in es { self.intra_collect_any_srcs(arena, e, sum, sc, st, out, d + 1); },
            Expr::Coalesce { lhs, rhs } | Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } => { self.intra_collect_any_srcs(arena, *lhs, sum, sc, st, out, d + 1); self.intra_collect_any_srcs(arena, *rhs, sum, sc, st, out, d + 1); }
            Expr::IfExpr { then_body, elifs, else_body, .. } => for b in [then_body.as_slice(), else_body.as_slice()].into_iter().chain(elifs.iter().map(|(_, _, b)| b.as_slice())) {
                if let Some(&s) = b.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { self.intra_collect_any_srcs(arena, *e, sum, sc, st, out, d + 1); }
            },
            Expr::MatchExpr { arms, .. } => for a in arms { if let Some(&s) = a.body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { self.intra_collect_any_srcs(arena, *e, sum, sc, st, out, d + 1); } },
            Expr::Catch { inner, arms, .. } => {
                self.intra_collect_any_srcs(arena, *inner, sum, sc, st, out, d + 1);
                for a in arms { if let Some(&s) = a.body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { self.intra_collect_any_srcs(arena, *e, sum, sc, st, out, d + 1); } }
            }
            Expr::Trust { body, .. } => if let Some(&s) = body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { self.intra_collect_any_srcs(arena, *e, sum, sc, st, out, d + 1); },
            Expr::Call { args, .. } => match self.expr_res.get(&id) {
                Some(&ExprRes::MethodCall { recv, func }) => {
                    let (rb, ra) = (sum.fn_ret_borrows[func.0 as usize], sum.fn_ret_arena[func.0 as usize]);
                    if (rb | ra) & 1 != 0 {
                        let ao = rb & 1 == 0;
                        if let Some(pl) = self.intra_field_place(arena, recv, sc) {
                            if self.intra_src_owns(self.expr_ty[recv.0 as usize], sum) { push_pl(out, pl, ao); } else { self.push_place_edges(pl, ao, st, out); }
                        } else {
                            let mut sub = Vec::new(); self.intra_collect_any_srcs(arena, recv, sum, sc, st, &mut sub, d + 1);
                            for mut l in sub { l.arena |= ao; push_loc_src(out, l); }
                        }
                    }
                    self.intra_collect_any_args(arena, id, args, rb, ra, sum, sc, st, out, d);
                }
                Some(&ExprRes::Fn(func)) => self.intra_collect_any_args(arena, id, args, sum.fn_ret_borrows[func.0 as usize], sum.fn_ret_arena[func.0 as usize], sum, sc, st, out, d),
                Some(ExprRes::EnumConstruct(..)) => for a in args { self.intra_collect_any_srcs(arena, a.value, sum, sc, st, out, d + 1); },
                _ => {}
            },
            Expr::Ident(n) if self.is_local_expr(id) => if let Some(v) = sc.lookup(n) {
                if let Some(ib) = st.intra.get(&v) { for &l in &ib.locals { push_loc_src(out, l); } }
                if let Some(bs) = st.borrows.get(&v) {
                    for &own in bs {
                        if own != v && let Some(&slot) = st.fields.get(&(v, own)) && slot < 4096
                            && let Some((sid, _)) = (sc.var_ty(own) != NO_TY).then(|| self.types.struct_id_of(sc.var_ty(own))).flatten()
                            && let Some(fd) = self.types.structs[sid.0 as usize].fields.get(slot) {
                            push_loc_src(out, IntraLocal { own, src: fd.offset as usize, src_sz: self.intra_ty_size(fd.ty), arena: false, elem: 0 });
                        }
                    }
                }
            },
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn intra_collect_any_args(&self, arena: &Arena, id: ExprId, args: &[CallArg], rb: u64, ra: u64, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut Vec<IntraLocal>, d: u32) {
        let fm = rb | ra;
        for (ai, a) in args.iter().enumerate() {
            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let bit = 1u64 << (pi + 1).min(63);
            if pi < 63 && fm & bit == 0 { continue; }
            let ao = pi < 63 && rb & bit == 0;
            if let Expr::AddrOf(inner) = arena.get_expr(a.value).0 && let Some(pl) = self.intra_field_place(arena, *inner, sc) && self.intra_src_owns(self.expr_ty[inner.0 as usize], sum) {
                for b in self.intra_bases(pl.vid, st) { push_loc_src(out, IntraLocal { own: b, src: pl.off, src_sz: pl.sz, arena: ao, elem: pl.elem }); }
                continue;
            }
            let mut sub = Vec::new(); self.intra_collect_any_srcs(arena, a.value, sum, sc, st, &mut sub, d + 1);
            for mut l in sub { l.arena |= ao; push_loc_src(out, l); }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn intra_collect_for(&self, arena: &Arena, id: ExprId, bases: &[VarId], elem: usize, sum: &SafetySummaries, sc: &SCtx, st: &State) -> Vec<(usize, usize, bool)> {
        let (mut all, mut out) = (Vec::new(), Vec::new());
        self.intra_collect_any_srcs(arena, id, sum, sc, st, &mut all, 0);
        for l in all { if l.elem == elem && bases.contains(&l.own) { push_src(&mut out, l.src, l.src_sz, l.arena); } }
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn collect_transferred_intra(&self, arena: &Arena, id: ExprId, shift: usize, elem_ov: Option<usize>, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut IntraBorrow, d: u32) {
        if d > 16 || st.intra.is_empty() { return; }
        if let Some(pl) = self.intra_field_place(arena, id, sc) {
            let end = pl.off.saturating_add(pl.sz);
            for b in self.intra_bases(pl.vid, st) {
                let Some(ib) = st.intra.get(&b) else { continue };
                for ed in &ib.edges {
                    if ed.elem == pl.elem && ed.dst >= pl.off && ed.dst.saturating_add(ed.dst_sz) <= end && ed.src >= pl.off && ed.src.saturating_add(ed.src_sz) <= end {
                        out.add_edge(IntraEdge { dst: shift + (ed.dst - pl.off), dst_sz: ed.dst_sz, src: shift + (ed.src - pl.off), src_sz: ed.src_sz, arena: ed.arena, elem: elem_ov.unwrap_or(0) });
                    }
                }
                for iv in &ib.invalid {
                    if iv.elem == pl.elem && iv.dst >= pl.off && iv.dst.saturating_add(iv.dst_sz) <= end {
                        out.add_inv(IntraInv { dst: shift + (iv.dst - pl.off), dst_sz: iv.dst_sz, elem: elem_ov.unwrap_or(0), span: iv.span });
                    }
                }
            }
            return;
        }
        match arena.get_expr(id).0 {
            Expr::Ident(n) if self.is_local_expr(id) => if let Some(v) = sc.lookup(n) && let Some(ib) = st.intra.get(&v) {
                for ed in &ib.edges {
                    let em = match elem_ov { Some(ov) if ed.elem == 0 => ov, _ => if shift > 0 && ed.elem > 0 { ed.elem + shift } else { ed.elem } };
                    let (d0, s0) = if ed.elem == 0 { (shift + ed.dst, shift + ed.src) } else { (ed.dst, ed.src) };
                    out.add_edge(IntraEdge { dst: d0, dst_sz: ed.dst_sz, src: s0, src_sz: ed.src_sz, arena: ed.arena, elem: em });
                }
                for iv in &ib.invalid {
                    let em = match elem_ov { Some(ov) if iv.elem == 0 => ov, _ => if shift > 0 && iv.elem > 0 { iv.elem + shift } else { iv.elem } };
                    out.add_inv(IntraInv { dst: if iv.elem == 0 { shift + iv.dst } else { iv.dst }, dst_sz: iv.dst_sz, elem: em, span: iv.span });
                }
            },
            Expr::Cast { inner, .. } | Expr::Try(inner) | Expr::Deref(inner) => self.collect_transferred_intra(arena, *inner, shift, elem_ov, sum, sc, st, out, d + 1),
            Expr::StructLit { fields, .. } => {
                let ty = self.expr_ty[id.0 as usize];
                let Some((sid, _)) = (ty != NO_TY).then(|| self.types.struct_id_of(ty)).flatten() else { return };
                let st_def = &self.types.structs[sid.0 as usize];
                for (i, f) in fields.iter().enumerate() {
                    let idx = f.name.as_deref().and_then(|n| st_def.fields.iter().position(|x| x.name == n)).unwrap_or(i);
                    if let Some(fd) = st_def.fields.get(idx) { self.collect_transferred_intra(arena, f.value, shift + fd.offset as usize, elem_ov, sum, sc, st, out, d + 1); }
                }
            }
            Expr::ArrayLit(es) => for &x in es { self.collect_transferred_intra(arena, x, 0, Some(1 + shift), sum, sc, st, out, d + 1); },
            Expr::Coalesce { lhs, rhs } => { self.collect_transferred_intra(arena, *lhs, shift, elem_ov, sum, sc, st, out, d + 1); self.collect_transferred_intra(arena, *rhs, shift, elem_ov, sum, sc, st, out, d + 1); }
            Expr::IfExpr { then_body, elifs, else_body, .. } => for b in [then_body.as_slice(), else_body.as_slice()].into_iter().chain(elifs.iter().map(|(_, _, b)| b.as_slice())) {
                if let Some(&s) = b.last() && let Stmt::Expr(ex) = arena.get_stmt(s).0 { self.collect_transferred_intra(arena, *ex, shift, elem_ov, sum, sc, st, out, d + 1); }
            },
            Expr::MatchExpr { arms, .. } => for a in arms { if let Some(&s) = a.body.last() && let Stmt::Expr(ex) = arena.get_stmt(s).0 { self.collect_transferred_intra(arena, *ex, shift, elem_ov, sum, sc, st, out, d + 1); } },
            Expr::Catch { inner, arms, .. } => {
                self.collect_transferred_intra(arena, *inner, shift, elem_ov, sum, sc, st, out, d + 1);
                for a in arms { if let Some(&s) = a.body.last() && let Stmt::Expr(ex) = arena.get_stmt(s).0 { self.collect_transferred_intra(arena, *ex, shift, elem_ov, sum, sc, st, out, d + 1); } }
            }
            Expr::Trust { body, .. } => if let Some(&s) = body.last() && let Stmt::Expr(ex) = arena.get_stmt(s).0 { self.collect_transferred_intra(arena, *ex, shift, elem_ov, sum, sc, st, out, d + 1); },
            Expr::Call { args, .. } => if let Some(&ExprRes::Fn(func)) = self.expr_res.get(&id) {
                let fm = sum.fn_ret_borrows[func.0 as usize] | sum.fn_ret_arena[func.0 as usize];
                for (ai, a) in args.iter().enumerate() {
                    let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
                    if (pi >= 63 || fm & (1u64 << (pi + 1)) != 0) && self.expr_ty[a.value.0 as usize] == self.expr_ty[id.0 as usize] {
                        self.collect_transferred_intra(arena, a.value, shift, elem_ov, sum, sc, st, out, d + 1);
                    }
                }
            },
            _ => {}
        }
    }

    pub(in super::super) fn intra_record_local(&self, arena: &Arena, vid: VarId, value: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        let ty = self.expr_ty[value.0 as usize];
        if ty == NO_TY || !is_escape_ty(&self.types, ty, &mut Vec::new()) { return; }
        let (mut xfer, mut locs) = (IntraBorrow::default(), Vec::new());
        self.collect_transferred_intra(arena, value, 0, None, sum, sc, st, &mut xfer, 0);
        self.intra_collect_any_srcs(arena, value, sum, sc, st, &mut locs, 0);
        for l in locs { if l.own != vid { xfer.add_local(l); } }
        if !xfer.is_empty() { st.intra.entry(vid).or_default().union_from(&xfer); }
    }

    fn apply_intra_write(&self, bases: &[VarId], pl: IntraPlace, srcs: &[(usize, usize, bool)], xfer: &IntraBorrow, arena_only: bool, st: &mut State) {
        if srcs.is_empty() && xfer.edges.is_empty() && xfer.invalid.is_empty() { return; }
        for &b in bases {
            let ib = st.intra.entry(b).or_default();
            for &ed in &xfer.edges { ib.add_edge(ed); }
            for &iv in &xfer.invalid { ib.add_inv(iv); }
            for &(src_off, src_sz, ar) in srcs { ib.add_edge(IntraEdge { dst: pl.off, dst_sz: pl.sz, src: src_off, src_sz, arena: ar || arena_only, elem: pl.elem }); }
        }
    }

    pub(in super::super) fn intra_record_assign(&self, arena: &Arena, target: ExprId, value: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        let Some(pl) = self.intra_field_place(arena, target, sc) else { return };
        let bases = self.intra_bases(pl.vid, st);
        for &b in &bases { if let Some(ib) = st.intra.get_mut(&b) { ib.clear_dst_range(pl.off, pl.sz, pl.elem); } }
        let mut xfer = IntraBorrow::default();
        self.collect_transferred_intra(arena, value, if pl.elem == 0 { pl.off } else { 0 }, (pl.elem > 0).then_some(pl.elem), sum, sc, st, &mut xfer, 0);
        let srcs = self.intra_collect_for(arena, value, &bases, pl.elem, sum, sc, st);
        self.apply_intra_write(&bases, pl, &srcs, &xfer, false, st);
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn intra_record_store(&self, arena: &Arena, dst_place: ExprId, src_val: ExprId, arena_only: bool, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        if let Some(pl) = self.intra_field_place(arena, dst_place, sc) {
            let bases = self.intra_bases(pl.vid, st);
            let srcs = self.intra_collect_for(arena, src_val, &bases, pl.elem, sum, sc, st);
            let mut xfer = IntraBorrow::default();
            self.collect_transferred_intra(arena, src_val, if pl.elem == 0 { pl.off } else { 0 }, (pl.elem > 0).then_some(pl.elem), sum, sc, st, &mut xfer, 0);
            self.apply_intra_write(&bases, pl, &srcs, &xfer, arena_only, st);
        }
    }

    pub(super) fn intra_record_swap(&self, arena: &Arena, recv: ExprId, arg: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        let a_peel = peel_casts(arena, arg);
        let other = if let Expr::AddrOf(p) = *arena.get_expr(a_peel).0 { p } else { a_peel };
        let (p1, p2) = (self.intra_field_place(arena, recv, sc), self.intra_field_place(arena, other, sc));
        if let (Some(a), Some(b)) = (p1, p2) && a.elem == b.elem {
            let (ba, bb) = (self.intra_bases(a.vid, st), self.intra_bases(b.vid, st));
            if ba.iter().any(|x| bb.contains(x)) {
                for &root in &ba { if bb.contains(&root) { self.intra_swap_fields(st, root, a.off, a.sz, b.off, b.sz, a.elem); } }
                return;
            }
        }
        if p1.is_some() { self.intra_record_store(arena, recv, other, false, sum, sc, st); }
        if p2.is_some() { self.intra_record_store(arena, other, recv, false, sum, sc, st); }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn intra_swap_fields(&self, st: &mut State, v: VarId, a: usize, a_sz: usize, b: usize, b_sz: usize, elem: usize) {
        if a == b { return; }
        let Some(ib) = st.intra.get_mut(&v) else { return };
        let from_a: Vec<IntraEdge> = ib.edges.iter().copied().filter(|e| e.elem == elem && ranges_overlap(e.dst, e.dst_sz, a, a_sz)).collect();
        let from_b: Vec<IntraEdge> = ib.edges.iter().copied().filter(|e| e.elem == elem && ranges_overlap(e.dst, e.dst_sz, b, b_sz)).collect();
        let (inv_a, inv_b) = (ib.find_inv_overlap(a, a_sz, elem), ib.find_inv_overlap(b, b_sz, elem));
        if elem == 0 { ib.clear_dst_range(a, a_sz, 0); ib.clear_dst_range(b, b_sz, 0); }
        for e in from_a { ib.add_edge(IntraEdge { dst: b, dst_sz: b_sz, ..e }); }
        for e in from_b { ib.add_edge(IntraEdge { dst: a, dst_sz: a_sz, ..e }); }
        if let Some(sp) = inv_a { ib.add_inv(IntraInv { dst: b, dst_sz: b_sz, elem, span: sp }); }
        if let Some(sp) = inv_b { ib.add_inv(IntraInv { dst: a, dst_sz: a_sz, elem, span: sp }); }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn intra_invalidate_off(&self, st: &mut State, v: VarId, off: usize, size: usize, elem: usize, arena_mut: bool, span: Option<Span>) -> Vec<(usize, usize)> {
        let Some(ib) = st.intra.get_mut(&v) else { return Vec::new() };
        let newly: Vec<(usize, usize)> = ib.edges.iter().filter(|e| e.elem == elem && (!e.arena || arena_mut) && ranges_overlap(e.src, e.src_sz, off, size)).map(|e| (e.dst, e.dst_sz)).collect();
        for &(d, dsz) in &newly { ib.add_inv(IntraInv { dst: d, dst_sz: dsz, elem, span }); }
        newly
    }

    pub(in super::super) fn intra_invalidate_target(&self, arena: &Arena, target: ExprId, arena_mut: bool, sc: &SCtx, st: &mut State, span: Span) {
        if st.intra.is_empty() { return; }
        if let Some(pl) = self.intra_field_place(arena, target, sc) {
            for b in self.intra_bases(pl.vid, st) { self.intra_invalidate_off(st, b, pl.off, pl.sz, pl.elem, arena_mut, Some(span)); }
            return;
        }
        if arena_mut && let Some(v) = self.local_root_vid(arena, target, sc) {
            for b in self.intra_bases(v, st) { self.intra_invalidate_off(st, b, ANY_OFF, 0, 0, true, Some(span)); }
        }
    }

    pub(super) fn intra_elem_place(&self, arena: &Arena, id: ExprId, sc: &SCtx) -> Option<IntraPlace> {
        if let Some(pl) = self.intra_field_place(arena, id, sc) { return Some(pl); }
        let base_e = peel_casts(arena, id);
        let place = if let Expr::AddrOf(p) = *arena.get_expr(base_e).0 { p } else { base_e };
        let Expr::Index { base, .. } = *arena.get_expr(place).0 else { return None };
        if !self.is_indexable_container(self.expr_ty[base.0 as usize]) { return None; }
        let sz = self.intra_ty_size(self.expr_ty[place.0 as usize]);
        if let Some(pl) = self.intra_field_place(arena, base, sc) { return Some(IntraPlace { vid: pl.vid, off: 0, sz, elem: 1 + pl.off }); }
        self.local_root_vid(arena, base, sc).map(|v| IntraPlace { vid: v, off: 0, sz, elem: 1 })
    }

    pub(in super::super) fn intra_check_read(&mut self, arena: &Arena, id: ExprId, sc: &mut SCtx, st: &State) {
        if st.intra.is_empty() { return; }
        let Some(pl) = self.intra_field_place(arena, id, sc) else { return };
        let span = arena.get_expr(id).1;
        for b in self.intra_bases(pl.vid, st) {
            if let Some(ib) = st.intra.get(&b) && let Some(mutation) = ib.find_inv_overlap(pl.off, pl.sz, pl.elem) {
                let nm = sc.name_of(b).to_string();
                self.emit_e130(sc, id.0, span, Self::invalidation_msg(&nm, Some(format_args!("use of field in '{nm}'"))), mutation, None);
                return;
            }
        }
    }

    pub(in super::super) fn intra_expr_escapes(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State) -> bool { self.intra_escapes_rec(arena, id, sc, st, 0) }

    fn intra_escapes_rec(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State, d: u32) -> bool {
        if d > 16 || st.intra.is_empty() { return false; }
        if let Some(pl) = self.intra_field_place(arena, id, sc) {
            return self.intra_bases(pl.vid, st).into_iter().any(|b| st.intra.get(&b).is_some_and(|ib| ib.has_live_edge(pl.off, pl.sz, pl.elem)));
        }
        match arena.get_expr(id).0 {
            Expr::Ident(n) if self.is_local_expr(id) => sc.lookup(n).is_some_and(|v| self.intra_bases(v, st).into_iter().any(|b| st.intra.get(&b).is_some_and(|ib| !ib.edges.is_empty()))),
            Expr::Cast { inner, .. } | Expr::Try(inner) | Expr::Deref(inner) | Expr::AddrOf(inner) => self.intra_escapes_rec(arena, *inner, sc, st, d + 1),
            Expr::StructLit { fields, .. } => fields.iter().any(|f| self.intra_escapes_rec(arena, f.value, sc, st, d + 1)),
            Expr::ArrayLit(es) => es.iter().any(|&x| self.intra_escapes_rec(arena, x, sc, st, d + 1)),
            Expr::Coalesce { lhs, rhs } => self.intra_escapes_rec(arena, *lhs, sc, st, d + 1) || self.intra_escapes_rec(arena, *rhs, sc, st, d + 1),
            Expr::IfExpr { then_body, elifs, else_body, .. } => [then_body.as_slice(), else_body.as_slice()].into_iter().chain(elifs.iter().map(|(_, _, b)| b.as_slice()))
                .any(|b| b.last().is_some_and(|&s| matches!(arena.get_stmt(s).0, Stmt::Expr(e) if self.intra_escapes_rec(arena, *e, sc, st, d + 1)))),
            Expr::MatchExpr { arms, .. } => arms.iter().any(|a| a.body.last().is_some_and(|&s| matches!(arena.get_stmt(s).0, Stmt::Expr(e) if self.intra_escapes_rec(arena, *e, sc, st, d + 1)))),
            Expr::Catch { inner, arms, .. } => self.intra_escapes_rec(arena, *inner, sc, st, d + 1)
                || arms.iter().any(|a| a.body.last().is_some_and(|&s| matches!(arena.get_stmt(s).0, Stmt::Expr(e) if self.intra_escapes_rec(arena, *e, sc, st, d + 1)))),
            Expr::Trust { body, .. } => body.last().is_some_and(|&s| matches!(arena.get_stmt(s).0, Stmt::Expr(e) if self.intra_escapes_rec(arena, *e, sc, st, d + 1))),
            Expr::Call { args, .. } if matches!(self.expr_res.get(&id), Some(ExprRes::EnumConstruct(..))) => args.iter().any(|a| self.intra_escapes_rec(arena, a.value, sc, st, d + 1)),
            _ => false,
        }
    }
}
