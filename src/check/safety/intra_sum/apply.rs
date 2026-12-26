//! Call-site intra-aggregate summary application, interface/fnptr dispatch, and global-escape checks.
use super::*;
use super::super::intra::{ANY_OFF, IntraBorrow, IntraEdge, IntraInv, ranges_overlap};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super::super) struct IntraSumEdge { pub dst: usize, pub dst_sz: usize, pub src: usize, pub src_sz: usize, pub arena: bool, pub invalid: bool }
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super::super) struct IntraSumMut { pub off: usize, pub sz: usize, pub arena: bool }
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super::super) struct IntraSumRead { pub off: usize, pub sz: usize }
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super::super) struct IntraSumSwap { pub a: usize, pub a_sz: usize, pub b: usize, pub b_sz: usize }

#[derive(Clone, PartialEq, Eq, Default)]
pub(in super::super::super) struct IntraSummary {
    pub edges: Vec<IntraSumEdge>, pub muts: Vec<IntraSumMut>, pub reads: Vec<IntraSumRead>, pub swaps: Vec<IntraSumSwap>, pub clears: Vec<IntraSumRead>,
    pub mut_all: bool, pub mut_all_arena: bool, pub read_all: bool,
}

pub(super) fn push_edge_vec(edges: &mut Vec<IntraSumEdge>, e: IntraSumEdge) {
    if e.dst == e.src { return; }
    if let Some(x) = edges.iter_mut().find(|x| x.dst == e.dst && x.src == e.src && x.arena == e.arena) {
        x.dst_sz = x.dst_sz.max(e.dst_sz); x.src_sz = x.src_sz.max(e.src_sz); x.invalid |= e.invalid;
    } else { edges.push(e); }
}

impl IntraSummary {
    pub(super) fn is_empty(&self) -> bool { self.edges.is_empty() && self.muts.is_empty() && self.reads.is_empty() && self.swaps.is_empty() && self.clears.is_empty() && !self.mut_all && !self.read_all }
    pub(super) fn push_edge(&mut self, e: IntraSumEdge) { push_edge_vec(&mut self.edges, e); }
    pub(super) fn inv_edges(&mut self, off: usize, sz: usize, arena: bool) {
        for e in &mut self.edges { if (!e.arena || arena) && ranges_overlap(e.src, e.src_sz, off, sz) { e.invalid = true; } }
    }
    pub(super) fn clear_dst(&mut self, off: usize, sz: usize) {
        let end = off.saturating_add(sz);
        self.edges.retain(|e| !(e.dst >= off && e.dst.saturating_add(e.dst_sz) <= end));
    }
    pub(super) fn push_clear(&mut self, off: usize, sz: usize) {
        self.clear_dst(off, sz);
        if !self.clears.iter().any(|c| c.off == off && c.sz >= sz) { self.clears.push(IntraSumRead { off, sz }); }
    }
    pub(super) fn push_mut(&mut self, off: usize, sz: usize, arena: bool, inv: bool) {
        if inv && !self.edges.is_empty() { self.inv_edges(off, sz, arena); }
        if self.mut_all && (!arena || self.mut_all_arena) { return; }
        if let Some(m) = self.muts.iter_mut().find(|m| m.off == off) { m.arena |= arena; m.sz = m.sz.max(sz); }
        else { self.muts.push(IntraSumMut { off, sz, arena }); }
    }
    pub(super) fn push_read(&mut self, off: usize, sz: usize) {
        if self.read_all { return; }
        if let Some(r) = self.reads.iter_mut().find(|r| r.off == off) { r.sz = r.sz.max(sz); }
        else { self.reads.push(IntraSumRead { off, sz }); }
    }
    pub(super) fn push_swap(&mut self, a: usize, a_sz: usize, b: usize, b_sz: usize, seq: bool) {
        if a == b { return; }
        if seq {
            let fa: Vec<_> = self.edges.iter().copied().filter(|e| ranges_overlap(e.dst, e.dst_sz, a, a_sz)).collect();
            let fb: Vec<_> = self.edges.iter().copied().filter(|e| ranges_overlap(e.dst, e.dst_sz, b, b_sz)).collect();
            self.clear_dst(a, a_sz); self.clear_dst(b, b_sz);
            for e in fa { self.push_edge(IntraSumEdge { dst: b, dst_sz: b_sz, ..e }); }
            for e in fb { self.push_edge(IntraSumEdge { dst: a, dst_sz: a_sz, ..e }); }
        }
        let s = if a < b { IntraSumSwap { a, a_sz, b, b_sz } } else { IntraSumSwap { a: b, a_sz: b_sz, b: a, b_sz: a_sz } };
        if !self.swaps.contains(&s) { self.swaps.push(s); }
    }
    pub(super) fn merge_from(&mut self, other: &Self, seq: bool, branch: bool) {
        if seq && !branch { for &c in &other.clears { self.push_clear(c.off, c.sz); } }
        if seq && other.mut_all && !self.edges.is_empty() { self.inv_edges(ANY_OFF, 0, other.mut_all_arena); }
        if !(self.mut_all && self.mut_all_arena) || (seq && !self.edges.is_empty()) {
            for &m in &other.muts { self.push_mut(m.off, m.sz, m.arena, seq); }
        }
        for &s in &other.swaps { self.push_swap(s.a, s.a_sz, s.b, s.b_sz, seq && !branch); }
        if seq && !branch && !self.edges.is_empty() { for &e in &other.edges { if !e.invalid { self.clear_dst(e.dst, e.dst_sz); } } }
        for &e in &other.edges { self.push_edge(e); }
        if !self.read_all && !other.read_all { for &r in &other.reads { self.push_read(r.off, r.sz); } }
        self.mut_all |= other.mut_all; self.mut_all_arena |= other.mut_all_arena; self.read_all |= other.read_all;
        if self.read_all { self.reads.clear(); }
        if self.mut_all && self.mut_all_arena { self.muts.clear(); }
    }
}

#[derive(Default)]
pub(in super::super::super) struct IntraSummaries {
    pub fn_slot: FxMap<(FnId, usize), IntraSummary>,
    pub iface_slot: FxMap<(IfaceId, usize, usize), IntraSummary>,
}

pub(super) type LocSrcEntry = (String, usize, Vec<(usize, usize, bool)>);

pub(super) struct SlotScan<'a> {
    pub mask: u64,
    pub ci_of: [usize; 64],
    pub cur: Vec<IntraSummary>,
    pub ret_acc: Vec<IntraSummary>,
    pub branch: u32,
    pub aliases: Vec<(String, usize, usize)>,
    pub loc_srcs: Vec<LocSrcEntry>,
    pub defers: Vec<Vec<StmtId>>,
    pub has_fwd: bool,
    pub has_ifc: bool,
    pub cands: &'a [(FnId, usize)],
    pub cs: &'a [usize],
    pub cn: &'a [usize],
    pub known: &'a [IntraSummary],
    pub known_iface: &'a FxMap<(IfaceId, usize, usize), IntraSummary>,
}

impl SlotScan<'_> {
    pub(super) fn sum_mut(&mut self, sl: usize) -> &mut IntraSummary { &mut self.cur[self.ci_of[sl]] }
    pub(super) fn set_flag(&mut self, sl: usize, bit: u8) {
        let s = self.sum_mut(sl);
        if bit & 1 != 0 { s.mut_all = true; if !s.edges.is_empty() { s.inv_edges(ANY_OFF, 0, bit & 2 != 0); } }
        if bit & 2 != 0 { s.mut_all_arena = true; }
        if bit & 4 != 0 { s.read_all = true; s.reads.clear(); }
        if s.mut_all && s.mut_all_arena { s.muts.clear(); }
    }
    pub(super) fn apply_callee(&mut self, sl: usize, callee: FnId, cslot: usize) -> bool {
        let f = callee.0 as usize;
        if f >= self.cn.len() || self.cn[f] == 0 { return false; }
        let s0 = self.cs[f];
        for i in 0..self.cn[f] {
            if self.cands[s0 + i].1 == cslot {
                self.has_fwd = true;
                let ci = s0 + i;
                if !self.known[ci].is_empty() { let br = self.branch > 0; self.cur[self.ci_of[sl]].merge_from(&self.known[ci], true, br); }
                return true;
            }
        }
        false
    }
    pub(super) fn apply_iface(&mut self, sl: usize, iid: IfaceId, method: usize, cslot: usize) -> bool {
        self.has_fwd = true;
        self.has_ifc = true;
        if let Some(s) = self.known_iface.get(&(iid, method, cslot)) && !s.is_empty() {
            let br = self.branch > 0; self.cur[self.ci_of[sl]].merge_from(s, true, br);
            return true;
        }
        false
    }
    pub(super) fn bind_alias(&mut self, name: &str, sl: usize, off: usize) {
        if let Some(a) = self.aliases.iter_mut().find(|a| a.0 == name) { a.1 = sl; a.2 = off; }
        else { self.aliases.push((name.to_string(), sl, off)); }
    }
    pub(super) fn clear_local(&mut self, name: &str) { self.aliases.retain(|a| a.0 != name); self.loc_srcs.retain(|l| l.0 != name); }
    pub(super) fn set_loc_srcs(&mut self, name: &str, sl: usize, srcs: Vec<(usize, usize, bool)>) {
        self.loc_srcs.retain(|l| !(l.0 == name && l.1 == sl));
        if !srcs.is_empty() { self.loc_srcs.push((name.to_string(), sl, srcs)); }
    }
}

impl Checker<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn merge_iface_intra(&self, iid: IfaceId, fns: &[FnId], cands: &[(FnId, usize)], cs: &[usize], cn: &[usize], sums: &[IntraSummary], ifaces: &mut FxMap<(IfaceId, usize, usize), IntraSummary>) {
        for (mi, &fid) in fns.iter().enumerate() {
            let fi = fid.0 as usize;
            for k in 0..cn[fi] {
                let ci = cs[fi] + k;
                if !sums[ci].is_empty() { ifaces.entry((iid, mi, cands[ci].1)).or_default().merge_from(&sums[ci], false, true); }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn scan_intra_field_call(&self, arena: &Arena, id: ExprId, rv: ExprId, func: FnId, args: &[CallArg], sl: usize, o: usize, sz: usize, pnames: &[&str], sum: &SafetySummaries, sc: &mut SlotScan<'_>) {
        if sum.mutates_receiver(func) || sum.closes_slot(func, 0) {
            let af = self.in_ar_place(arena, &sum.is_ar, rv) || self.ty_has_ar_expr(&sum.has_ar, rv);
            let ar = sum.arena_mutates_slot(func, 0) || self.in_ar_place(arena, &sum.is_ar, rv);
            if !af || ar { sc.sum_mut(sl).push_mut(o, sz, ar, true); }
        }
        let is_cell = self.is_cell_method(func, "set") || self.is_cell_method(func, "replace");
        if self.is_std_clear_method(func) && sc.branch == 0 { sc.sum_mut(sl).push_clear(o, sz); }
        if is_cell || !sum.fn_stores_arg[func.0 as usize].is_empty() {
            for (ai, a) in args.iter().enumerate() {
                let pi = self.call_arg_order.get(&id).and_then(|od| od.get(ai).copied()).unwrap_or(ai);
                if sum.stores_into(func, 0, pi + 1) {
                    let mut srcs = Vec::new();
                    self.collect_slot_srcs(arena, a.value, sl, pnames, sum, sc, &mut srcs, 0);
                    let br = sc.branch > 0;
                    let ao = !is_cell && sum.fn_stores_arena[func.0 as usize].first().is_some_and(|r| r & (1u64 << (pi + 1).min(63)) != 0);
                    let s = sc.sum_mut(sl);
                    if is_cell && !br { s.clear_dst(o, sz); }
                    for (src, src_sz, arena) in srcs {
                        if !is_cell && !arena { continue; }
                        s.push_edge(IntraSumEdge { dst: o, dst_sz: sz, src, src_sz, arena: arena || ao, invalid: false });
                    }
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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_intra_summary(&mut self, arena: &Arena, id: ExprId, target: ExprId, s: &IntraSummary, span: Span, sc: &mut SCtx, st: &mut State) {
        if s.is_empty() { return; }
        let base_e = peel_casts(arena, target);
        let place = if let Expr::AddrOf(p) = *arena.get_expr(base_e).0 { p } else { base_e };
        let (root, prefix, psize, elem) = if let Some(pl) = self.intra_elem_place(arena, place, sc) { (pl.vid, pl.off, pl.sz, pl.elem) }
            else if let Some(v) = self.local_root_vid(arena, place, sc) { (v, 0, self.intra_ty_size(self.peel_ptr_ty(self.expr_ty[place.0 as usize])), 0) }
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
                    self.emit_e130(sc, id.0, span, Self::invalidation_msg(&nm, Some(format_args!("use of field in '{nm}'"))), mutation, None);
                }
            }
            for sw in &s.swaps { self.intra_swap_fields(st, b, prefix + sw.a, sw.a_sz, prefix + sw.b, sw.b_sz, elem); }
            for c in &s.clears { if let Some(ib) = st.intra.get_mut(&b) { ib.clear_dst_range(prefix + c.off, c.sz, elem); } }
            let mut newly = Vec::new();
            if s.mut_all { newly.extend(self.intra_invalidate_off(st, b, if elem == 0 && prefix == 0 { ANY_OFF } else { prefix }, psize, elem, s.mut_all_arena, Some(span))); }
            for m in &s.muts { newly.extend(self.intra_invalidate_off(st, b, prefix + m.off, m.sz, elem, m.arena, Some(span))); }
            if !newly.is_empty() && (s.read_all || !s.reads.is_empty())
                && newly.iter().any(|&(d, dsz)| s.read_all || s.reads.iter().any(|r| ranges_overlap(d, dsz, prefix + r.off, r.sz)))
            {
                let nm = sc.name_of(b).to_string();
                self.emit_e130(sc, id.0, span, Self::invalidation_msg(&nm, Some(format_args!("use of field in '{nm}'"))), Some(span), None);
            }
            if !s.edges.is_empty() {
                let ib = st.intra.entry(b).or_default();
                for e in &s.edges {
                    let d = prefix + e.dst;
                    if elem == 0 && !e.invalid { ib.invalid.retain(|iv| !(iv.elem == 0 && ranges_overlap(iv.dst, iv.dst_sz, d, e.dst_sz))); }
                    ib.add_edge(IntraEdge { dst: d, dst_sz: e.dst_sz, src: prefix + e.src, src_sz: e.src_sz, arena: e.arena, elem });
                    if e.invalid { ib.add_inv(IntraInv { dst: d, dst_sz: e.dst_sz, elem, span: Some(span) }); }
                }
            }
        }
    }

    fn check_intra_global_escape(&mut self, arena: &Arena, (func, target): (FnId, ExprId), span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &State) {
        if st.intra.is_empty() { return; }
        let base_e = peel_casts(arena, target);
        let place = if let Expr::AddrOf(p) = *arena.get_expr(base_e).0 { p } else { base_e };
        if self.intra_expr_escapes(arena, place, sc, st) {
            let one_slot = self.fns[func.0 as usize].params.len() < 64 && sum.fn_stores_global[func.0 as usize].is_power_of_two();
            let origin = one_slot.then(|| crate::span::EffectOrigin {
                span: arena.get_expr(target).1, reason: "reference to local data comes from here".into(), chain: Vec::new(),
            });
            self.emit_e122_origin(sc, span, "call may store a reference to local data in a global (copy the referenced data or borrow global data)".into(), origin);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super::super) fn apply_call_intra(&mut self, arena: &Arena, id: ExprId, func: FnId, recv: Option<ExprId>, args: &[CallArg], ord: Option<&[usize]>, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if let Some(rv) = recv {
            if self.is_cell_method(func, "swap") && let Some(a0) = args.first() { self.intra_record_swap(arena, rv, a0.value, sum, sc, st); }
            if self.is_std_clear_method(func) && !st.intra.is_empty() && let Some(pl) = self.intra_field_place(arena, rv, sc) {
                for b in self.intra_bases(pl.vid, st) { if let Some(ib) = st.intra.get_mut(&b) { ib.clear_dst_range(pl.off, pl.sz, pl.elem); } }
            }
            if sum.stores_to_global(func, 0) && !self.erased.generated.contains(&func) { self.check_intra_global_escape(arena, (func, rv), span, sum, sc, st); }
            if let Some(s) = sum.intra.fn_slot.get(&(func, 0)) { self.apply_intra_summary(arena, id, rv, s, span, sc, st); }
        }
        for (ai, a) in args.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            if sum.stores_to_global(func, pi + 1) && !self.erased.generated.contains(&func) { self.check_intra_global_escape(arena, (func, a.value), span, sum, sc, st); }
            if let Some(s) = sum.intra.fn_slot.get(&(func, pi + 1)) { self.apply_intra_summary(arena, id, a.value, s, span, sc, st); }
            if !st.intra.is_empty() && self.has_closure_ty(self.expr_ty[a.value.0 as usize]) {
                let c_own = self.expr_owners(arena, a.value, sum, sc, st);
                for o in c_own.0.into_iter().chain(c_own.1) { self.intra_invalidate_off(st, o, ANY_OFF, 0, ANY_OFF, true, Some(span)); }
            }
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

    fn has_closure_ty(&self, ty: TyId) -> bool {
        fn rec(types: &TypeArena, ty: TyId, seen: &mut Vec<TyId>) -> bool {
            if ty == NO_TY || seen.contains(&ty) { return false; }
            seen.push(ty);
            match *types.get(ty) {
                Ty::Closure { .. } => true,
                Ty::Ptr { inner: i, .. } | Ty::Slice { inner: i, .. } | Ty::Opt(i) | Ty::Array { inner: i, .. } => rec(types, i, seen),
                Ty::Struct(s) => types.structs[s.0 as usize].fields.iter().any(|f| rec(types, f.ty, seen)),
                Ty::Enum(e) => types.enums[e.0 as usize].variants.iter().any(|v| v.fields.iter().any(|(_, ft, _)| rec(types, *ft, seen))),
                _ => false,
            }
        }
        rec(&self.types, ty, &mut Vec::new())
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super::super) fn apply_iface_intra(&mut self, arena: &Arena, id: ExprId, iface: IfaceId, method: usize, recv: ExprId, args: &[CallArg], ord: Option<&[usize]>, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        let mut any_slot = false;
        if let Some(s) = sum.intra.iface_slot.get(&(iface, method, 0)) { any_slot = true; self.apply_intra_summary(arena, id, recv, s, span, sc, st); }
        for (ai, a) in args.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            if let Some(s) = sum.intra.iface_slot.get(&(iface, method, pi + 1)) { any_slot = true; self.apply_intra_summary(arena, id, a.value, s, span, sc, st); }
        }
        if !any_slot && !st.intra.is_empty() && sum.iface_summary.get(&(iface, method)).is_none_or(|e| e.closes == u64::MAX) {
            self.apply_fnptr_intra(arena, id, args, span, sc, st);
            if let Some(pl) = self.intra_field_place(arena, recv, sc) {
                for b in self.intra_bases(pl.vid, st) {
                    self.intra_invalidate_off(st, b, ANY_OFF, 0, pl.elem, true, Some(span));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super::super) fn apply_fnptr_intra(&mut self, arena: &Arena, id: ExprId, args: &[CallArg], span: Span, sc: &mut SCtx, st: &mut State) {
        if st.intra.is_empty() { return; }
        for a in args {
            let base_e = peel_casts(arena, a.value);
            let is_const = self.is_ty(a.value, |t| matches!(t, Ty::Ptr { is_const: true, .. }));
            let place = if let Expr::AddrOf(p) = *arena.get_expr(base_e).0 { p } else { base_e };
            let (root, prefix, psize, elem) = if let Some(pl) = self.intra_elem_place(arena, place, sc) { (pl.vid, pl.off, pl.sz, pl.elem) }
                else if let Some(v) = self.local_root_vid(arena, place, sc) { (v, 0, self.intra_ty_size(self.peel_ptr_ty(self.expr_ty[place.0 as usize])), 0) }
                else { continue };
            for b in self.intra_bases(root, st) {
                let hit = st.intra.get(&b).and_then(|ib| {
                    ib.find_inv_overlap(prefix, psize, elem)
                        .or_else(|| (!is_const && ib.has_live_edge(prefix, psize, elem)).then_some(Some(span)))
                });
                if let Some(mutation) = hit {
                    let nm = sc.name_of(b).to_string();
                    self.emit_e130(sc, id.0, span, Self::invalidation_msg(&nm, Some(format_args!("use of field in '{nm}'"))), mutation, None);
                }
            }
        }
    }
}
