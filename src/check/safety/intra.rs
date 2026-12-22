//! Intra-aggregate field self-borrow tracking (`s.view = s.b.as_str()`, `s.bind()`, `s.b.reserve(...)`).
use super::*;
use super::super::safety_pointer::ADDRESS;

mod summary;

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
pub(in super::super) struct IntraSummary { pub edges: Vec<(usize, usize, usize, bool)>, pub muts: Vec<(usize, usize, bool)>, pub mut_all: bool, pub mut_all_arena: bool, pub invalid: Vec<usize> }

impl IntraSummary {
    pub(in super::super) fn is_empty(&self) -> bool { self.edges.is_empty() && self.muts.is_empty() && !self.mut_all }
    fn push_edge(&mut self, dst: usize, src: usize, src_sz: usize, arena: bool) {
        if dst == src { return; }
        if let Some(e) = self.edges.iter_mut().find(|e| e.0 == dst && e.1 == src && e.3 == arena) { e.2 = e.2.max(src_sz); }
        else { self.edges.push((dst, src, src_sz, arena)); }
    }
    fn invalidate_edges(&mut self, off: usize, sz: usize, arena: bool) {
        for &(dst, src, src_sz, ar) in &self.edges {
            if (!ar || arena) && (off == ANY_OFF || (src < off.saturating_add(sz) && off < src.saturating_add(src_sz)))
                && !self.invalid.contains(&dst) { self.invalid.push(dst); }
        }
    }
    fn push_mut(&mut self, off: usize, sz: usize, arena: bool) {
        self.invalidate_edges(off, sz, arena);
        if let Some(m) = self.muts.iter_mut().find(|m| m.0 == off) { m.2 |= arena; m.1 = m.1.max(sz); }
        else { self.muts.push((off, sz, arena)); }
    }
    pub(in super::super) fn merge_from(&mut self, other: &Self) {
        // Apply a callee's mutations before its final stores, then retain stores already invalidated inside it.
        if other.mut_all { self.invalidate_edges(ANY_OFF, 0, other.mut_all_arena); }
        for &(o, sz, a) in &other.muts { self.push_mut(o, sz, a); }
        for &(d, s, sz, a) in &other.edges { self.push_edge(d, s, sz, a); }
        for &dst in &other.invalid { if !self.invalid.contains(&dst) { self.invalid.push(dst); } }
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
                if let Some((v, off, sz)) = self.intra_field_place(arena, *inner, sc) && self.intra_bases(id, v, st).contains(&target_root) { push_src(out, off, sz, false); }
                else { self.intra_collect_srcs(arena, *inner, target_root, sum, sc, st, out, d + 1); }
            }
            Expr::Slice { base, .. } | Expr::Index { base, .. } => {
                if let Some((v, off, sz)) = self.intra_field_place(arena, *base, sc) && self.intra_bases(id, v, st).contains(&target_root)
                    && self.intra_src_owns(self.expr_ty[base.0 as usize], sum) { push_src(out, off, sz, false); }
                self.intra_collect_srcs(arena, *base, target_root, sum, sc, st, out, d + 1);
            }
            Expr::Field { base, name } => {
                if name == "ptr" && let Some((v, off, sz)) = self.intra_field_place(arena, *base, sc) && self.intra_bases(id, v, st).contains(&target_root) { push_src(out, off, sz, false); }
                if let Some((v, off, _)) = self.intra_field_place(arena, id, sc) && self.intra_bases(id, v, st).contains(&target_root) && let Some(ib) = st.intra.get(&target_root) {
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
                        if let Some((v, off, sz)) = self.intra_field_place(arena, recv, sc) && self.intra_bases(id, v, st).contains(&target_root) {
                            if self.intra_src_owns(self.expr_ty[recv.0 as usize], sum) { push_src(out, off, sz, ao); }
                            else if let Some(ib) = st.intra.get(&target_root) {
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
                && let Some((v, off, sz)) = self.intra_field_place(arena, *inner, sc) && self.intra_bases(id, v, st).contains(&target_root)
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
        let mut srcs = Vec::new();
        for &b in &bases { self.intra_collect_srcs(arena, value, b, sum, sc, st, &mut srcs, 0); }
        for &b in &bases { if let Some(ib) = st.intra.get_mut(&b) { ib.clear_dst(dst_off); } }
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
        for b in self.intra_bases(dst_place, v, st) { self.intra_collect_srcs(arena, src_val, b, sum, sc, st, &mut srcs, 0); }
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

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn intra_invalidate_target(&self, arena: &Arena, target: ExprId, arena_mut: bool, sum: &SafetySummaries, sc: &SCtx, st: &mut State, span: Span) {
        if st.intra.is_empty() { return; }
        if let Some((v, off, size)) = self.intra_field_place(arena, target, sc) {
            for b in self.intra_bases(target, v, st) { self.intra_invalidate_off(st, b, off, size, arena_mut, Some(span)); }
            return;
        }
        // A returned owning pointer may lose its projection, but still carries owner provenance.
        if self.local_root_vid(arena, target, sc).is_none() {
            let mut ty = self.expr_ty[target.0 as usize];
            while ty != NO_TY { if let Ty::Ptr { inner, .. } = *self.types.get(ty) { ty = inner; } else { break; } }
            if ty != NO_TY && sum.is_owning_ty(&self.types, ty) {
                for v in self.expr_owners(arena, target, sum, sc, st).0 { self.intra_invalidate_off(st, v, ANY_OFF, 0, arena_mut, Some(span)); }
            }
        }
        if arena_mut && let Some(v) = self.local_root_vid(arena, target, sc) {
            for b in self.intra_bases(target, v, st) { self.intra_invalidate_off(st, b, ANY_OFF, 0, true, Some(span)); }
        }
    }

    pub(in super::super) fn intra_check_move(&mut self, arena: &Arena, id: ExprId, v: VarId, sc: &mut SCtx, st: &State) {
        // Moving the owner must not discard its self-view edges. Require clearing those views first.
        if !sc.in_trust && st.intra.get(&v).is_some_and(|ib| !ib.edges.is_empty()) {
            self.emit_e130(sc, id.0, arena.get_expr(id).1,
                "cannot move an aggregate containing a view of its own storage".into(), None, Some((arena, v)));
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
                for &dst in &s.invalid { ib.invalid.insert(prefix + dst, Some(span)); }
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
