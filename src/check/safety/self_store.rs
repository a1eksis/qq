//! Field-precise self-slot indirect store summaries (`sm.ctx.text = sm.buf.as_str()`, `sm.save()`, `save(&sm)`).
use super::*;
use super::super::safety_pointer::ADDRESS;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in super::super) enum SelfSrc { SelfStorage, SelfArena, Field(usize), FieldArena(usize), Any }

#[derive(Clone, PartialEq, Eq, Default)]
pub(in super::super) struct SelfStoreSummary { pub pairs: Vec<(usize, SelfSrc)> }

impl SelfStoreSummary {
    pub(in super::super) fn is_empty(&self) -> bool { self.pairs.is_empty() }
    fn push(&mut self, dst: usize, src: SelfSrc) { if !self.pairs.contains(&(dst, src)) { self.pairs.push((dst, src)); } }
    pub(in super::super) fn merge_from(&mut self, other: &Self) -> bool {
        let mut ch = false;
        for &p in &other.pairs { if !self.pairs.contains(&p) { self.pairs.push(p); ch = true; } }
        ch
    }
}

#[derive(Default)]
pub(in super::super) struct SelfStoreSummaries {
    pub fn_slot: FxMap<(FnId, usize), SelfStoreSummary>,
    pub iface_slot: FxMap<(IfaceId, usize, usize), SelfStoreSummary>,
    pub fnptr_slot: FxMap<(TyId, usize), SelfStoreSummary>,
}

#[derive(Default)]
struct LocalFlow {
    ptr_fields: FxMap<String, Vec<usize>>,
    val_srcs: FxMap<String, Vec<SelfSrc>>,
    field_srcs: FxMap<usize, Vec<SelfSrc>>,
    with_ptrs: FxMap<String, Vec<usize>>,
}

fn push_src(v: &mut Vec<SelfSrc>, s: SelfSrc) { if !v.contains(&s) { v.push(s); } }
fn to_arena(s: SelfSrc, ao: bool) -> SelfSrc {
    if !ao { return s; }
    match s { SelfSrc::SelfStorage => SelfSrc::SelfArena, SelfSrc::Field(o) => SelfSrc::FieldArena(o), x => x }
}

impl LocalFlow {
    fn push_ptr(map: &mut FxMap<String, Vec<usize>>, k: &str, off: usize) {
        let v = map.entry(k.to_string()).or_default();
        if !v.contains(&off) { v.push(off); }
    }
    fn add_val(&mut self, k: &str, srcs: &[SelfSrc]) {
        if !srcs.is_empty() { let v = self.val_srcs.entry(k.to_string()).or_default(); for &s in srcs { push_src(v, s); } }
    }
    fn add_field(&mut self, off: usize, srcs: &[SelfSrc]) {
        if !srcs.is_empty() { let v = self.field_srcs.entry(off).or_default(); for &s in srcs { if s != SelfSrc::Field(off) { push_src(v, s); } } }
    }
}

impl Checker<'_> {
    fn is_slot_root(&self, id: ExprId, slot: usize, param: Option<&str>) -> bool { matches!(self.expr_res.get(&id), Some(ExprRes::Local(n)) if (slot == 0 && n == "self") || param.is_some_and(|p| p == n)) }
    fn is_ptr_or_slice(&self, ty: TyId) -> bool { ty != NO_TY && matches!(self.types.get(ty), Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Bytes) }

    fn slot_field_access(&self, arena: &Arena, mut id: ExprId, slot: usize, param: Option<&str>, lf: &LocalFlow) -> Option<(usize, bool)> {
        let (mut ptr_off, mut derefed, mut off, mut has_field) = (None, false, 0usize, false);
        loop {
            match self.expr_res.get(&id) {
                Some(&ExprRes::SelfField(sid, idx)) if slot == 0 => {
                    let f = &self.types.structs[sid.0 as usize].fields[idx];
                    let fo = f.offset as usize;
                    return if derefed { self.is_ptr_or_slice(f.ty).then_some((fo, true)).or(ptr_off.map(|o| (o, true))) } else { Some((fo + off, false)) };
                }
                Some(ExprRes::WithField(wn, ..)) => return lf.with_ptrs.get(wn).and_then(|v| v.first().copied()).map(|po| (po, true)),
                Some(ExprRes::Local(n)) => {
                    if (slot == 0 && n == "self") || param.is_some_and(|p| p == n) {
                        return ptr_off.map(|o| (o, true)).or_else(|| has_field.then_some((off, false)));
                    }
                    return lf.ptr_fields.get(n).and_then(|v| v.first().copied()).map(|po| (po, true));
                }
                _ => {}
            }
            match *arena.get_expr(id).0 {
                Expr::Deref(b) => { (derefed, ptr_off, off, has_field) = (true, None, 0, false); id = b; }
                Expr::Field { base, .. } => {
                    let b_ptr = self.is_ty(base, |t| matches!(t, Ty::Ptr { .. }));
                    if let Some(&ExprRes::FieldAccess(sid, idx)) = self.expr_res.get(&id) {
                        let f = &self.types.structs[sid.0 as usize].fields[idx];
                        let fo = f.offset as usize;
                        if b_ptr {
                            if self.is_slot_root(base, slot, param) {
                                return if derefed { self.is_ptr_or_slice(f.ty).then_some((fo, true)).or(ptr_off.map(|o| (o, true))) } else { Some((fo + off, false)) };
                            }
                            (derefed, ptr_off, off, has_field) = (true, None, 0, false);
                        } else if derefed {
                            if ptr_off.is_none() && self.is_ptr_or_slice(f.ty) { ptr_off = Some(fo); }
                            else if let Some(po) = ptr_off { ptr_off = Some(fo + po); }
                            (off, has_field) = (0, false);
                        } else { off += fo; has_field = true; }
                    } else if b_ptr { (derefed, ptr_off, off, has_field) = (true, None, 0, false); }
                    id = base;
                }
                Expr::Index { base, .. } => {
                    if self.is_ty(base, |t| matches!(t, Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Bytes)) { (derefed, ptr_off, off, has_field) = (true, None, 0, false); }
                    id = base;
                }
                Expr::Slice { base, .. } | Expr::AddrOf(base) | Expr::Try(base) | Expr::Cast { inner: base, .. } => id = base,
                _ => return None,
            }
        }
    }

    fn push_field_or_aliased(lf: &LocalFlow, fo: usize, ao: bool, out: &mut Vec<SelfSrc>) {
        push_src(out, to_arena(SelfSrc::Field(fo), ao));
        if let Some(extra) = lf.field_srcs.get(&fo) { for &e in extra { push_src(out, to_arena(e, ao)); } }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_self_srcs(&self, arena: &Arena, id: ExprId, slot: usize, param: Option<&str>, sum: &SafetySummaries, lf: &LocalFlow, out: &mut Vec<SelfSrc>, d: u32) {
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY || !is_escape_ty(&self.types, ty, &mut Vec::new()) { return; }
        if d > 16 { push_src(out, SelfSrc::Any); return; }
        let mut go = |e: ExprId| self.collect_self_srcs(arena, e, slot, param, sum, lf, out, d + 1);
        match arena.get_expr(id).0 {
            Expr::AddrOf(inner) => match self.slot_field_access(arena, *inner, slot, param, lf) {
                Some((fo, true)) => Self::push_field_or_aliased(lf, fo, false, out),
                Some((_, false)) => push_src(out, SelfSrc::SelfStorage),
                None if self.is_slot_root(*inner, slot, param) => push_src(out, SelfSrc::SelfStorage),
                None => go(*inner),
            },
            Expr::Slice { base, .. } => match self.slot_field_access(arena, *base, slot, param, lf) {
                Some((fo, derefed)) => {
                    let bt = self.expr_ty[base.0 as usize];
                    let own = !derefed && bt != NO_TY && (matches!(self.types.get(bt), Ty::Array { .. }) || sum.is_owning_ty(&self.types, bt));
                    if own { push_src(out, SelfSrc::SelfStorage); } else { Self::push_field_or_aliased(lf, fo, false, out); }
                }
                None => go(*base),
            },
            Expr::Ident(n) => {
                if let Some(ExprRes::Local(_)) = self.expr_res.get(&id) {
                    if self.is_slot_root(id, slot, param) { return; }
                    if let Some(vs) = lf.val_srcs.get(n) { for &s in vs { push_src(out, s); } }
                    if let Some(ps) = lf.ptr_fields.get(n) { for &po in ps { Self::push_field_or_aliased(lf, po, false, out); } }
                } else if let Some((fo, _)) = self.slot_field_access(arena, id, slot, param, lf) { Self::push_field_or_aliased(lf, fo, false, out); }
            }
            Expr::Field { .. } | Expr::Index { .. } | Expr::Deref(_) => {
                if let Some((fo, derefed)) = self.slot_field_access(arena, id, slot, param, lf) {
                    if !derefed && matches!(arena.get_expr(id).0, Expr::Field { name, .. } if name == "ptr") { push_src(out, SelfSrc::SelfStorage); }
                    else { Self::push_field_or_aliased(lf, fo, false, out); }
                } else if self.is_slot_root(id, slot, param) { push_src(out, SelfSrc::Any); }
                else if let Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base) = arena.get_expr(id).0 { go(*base); }
            }
            Expr::Cast { inner, .. } | Expr::Try(inner) => go(*inner),
            Expr::StructLit { fields, .. } => for f in fields { go(f.value); },
            Expr::ArrayLit(es) => for &e in es { go(e); },
            Expr::Coalesce { lhs, rhs } | Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } => { go(*lhs); go(*rhs); }
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                for b in [then_body.as_slice(), else_body.as_slice()].into_iter().chain(elifs.iter().map(|(_, _, b)| b.as_slice())) {
                    if let Some(&s) = b.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { go(*e); }
                }
            }
            Expr::MatchExpr { arms, .. } => for a in arms { if let Some(&s) = a.body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { go(*e); } },
            Expr::Catch { inner, arms, .. } => { go(*inner); for a in arms { if let Some(&s) = a.body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { go(*e); } } }
            Expr::Trust { body, .. } => if let Some(&s) = body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { go(*e); },
            Expr::Call { args, .. } => match self.expr_res.get(&id) {
                Some(&ExprRes::MethodCall { recv, func }) => {
                    let (rb, ra) = (sum.fn_ret_borrows[func.0 as usize], sum.fn_ret_arena[func.0 as usize]);
                    if (rb | ra) & 1 != 0 {
                        let ao = rb & 1 == 0;
                        if let Some((fo, derefed)) = self.slot_field_access(arena, recv, slot, param, lf) {
                            let rt = self.expr_ty[recv.0 as usize];
                            if !derefed && rt != NO_TY && sum.is_owning_ty(&self.types, rt) { push_src(out, to_arena(SelfSrc::SelfStorage, ao)); }
                            else { Self::push_field_or_aliased(lf, fo, ao, out); }
                        } else {
                            let mut sub = Vec::new();
                            self.collect_self_srcs(arena, recv, slot, param, sum, lf, &mut sub, d + 1);
                            for s in sub { push_src(out, to_arena(s, ao)); }
                        }
                    }
                    self.collect_call_arg_srcs(arena, id, args, rb, ra, slot, param, sum, lf, out, d);
                }
                Some(&ExprRes::Fn(func)) => self.collect_call_arg_srcs(arena, id, args, sum.fn_ret_borrows[func.0 as usize], sum.fn_ret_arena[func.0 as usize], slot, param, sum, lf, out, d),
                Some(ExprRes::EnumConstruct(..)) => for a in args { go(a.value); },
                _ => {}
            },
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_call_arg_srcs(&self, arena: &Arena, id: ExprId, args: &[CallArg], rb: u64, ra: u64, slot: usize, param: Option<&str>, sum: &SafetySummaries, lf: &LocalFlow, out: &mut Vec<SelfSrc>, d: u32) {
        let fm = rb | ra;
        for (ai, a) in args.iter().enumerate() {
            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let bit = 1u64 << (pi + 1).min(63);
            if pi >= 63 || fm & bit != 0 {
                let ao = pi < 63 && rb & bit == 0;
                let mut sub = Vec::new();
                self.collect_self_srcs(arena, a.value, slot, param, sum, lf, &mut sub, d + 1);
                for s in sub { push_src(out, to_arena(s, ao)); }
            }
        }
    }

    pub(in super::super) fn compute_self_store_summaries(&self, arena: &Arena, sum: &SafetySummaries) -> SelfStoreSummaries {
        let mut out = SelfStoreSummaries::default();
        let mut cands: Vec<(FnId, usize, Option<&str>)> = Vec::new();
        for (fid, _, _, _, _) in &self.fn_bodies {
            let sig = &self.fns[fid.0 as usize];
            if (sig.recv.is_some() || sig.recv_enum.is_some()) && sum.stores_into(*fid, 0, 0) { cands.push((*fid, 0, None)); }
            for (pi, (pn, _, _)) in sig.params.iter().enumerate() {
                if pi < 63 && sum.stores_into(*fid, pi + 1, pi + 1) { cands.push((*fid, pi + 1, Some(pn.as_str()))); }
            }
        }
        if cands.is_empty() { return out; }
        for _ in 0..16 {
            let mut ch = false;
            for &(fid, slot, param) in &cands {
                let mut cur = out.fn_slot.get(&(fid, slot)).cloned().unwrap_or_default();
                let before = cur.clone();
                let mut lf = LocalFlow::default();
                self.scan_self_store_stmts(arena, &self.fn_bodies[fid.0 as usize].4, slot, param, sum, &out.fn_slot, &mut lf, &mut cur);
                if cur != before { out.fn_slot.insert((fid, slot), cur); ch = true; }
            }
            if !ch { break; }
        }
        let mut add_iface = |iid: IfaceId, fns: &[FnId]| {
            for (mi, &fid) in fns.iter().enumerate() {
                for slot in 0..=self.fns[fid.0 as usize].params.len().min(63) {
                    if let Some(ss) = out.fn_slot.get(&(fid, slot)) && !ss.is_empty() { out.iface_slot.entry((iid, mi, slot)).or_default().merge_from(ss); }
                }
            }
        };
        for (iid, _, fns) in &self.vtables { add_iface(*iid, fns); }
        for i in 0..self.types.ifaces.len() {
            let iid = IfaceId(i as u32);
            for s in 0..self.types.structs.len() {
                if !self.vtable_map.contains_key(&(iid, StructId(s as u32))) && let Some(fns) = self.struct_impls_iface(StructId(s as u32), iid) { add_iface(iid, &fns); }
            }
        }
        drop(add_iface);
        let _ = self.compute_fnptr_glob(&sum.fn_stores_global, |ty, fid, shift| {
            for pi in shift..self.fns[fid.0 as usize].params.len().min(63) {
                if let Some(ss) = out.fn_slot.get(&(fid, pi + 1)) && !ss.is_empty() { out.fnptr_slot.entry((ty, pi + 1 - shift)).or_default().merge_from(ss); }
            }
        });
        out
    }

    fn record_local_bind(&self, arena: &Arena, name: &str, value: ExprId, sp: (usize, Option<&str>), sum: &SafetySummaries, lf: &mut LocalFlow) {
        if self.is_ptr_or_slice(self.expr_ty[value.0 as usize]) && let Some((fo, _)) = self.slot_field_access(arena, value, sp.0, sp.1, lf) { LocalFlow::push_ptr(&mut lf.ptr_fields, name, fo); }
        let mut srcs = Vec::new();
        self.collect_self_srcs(arena, value, sp.0, sp.1, sum, lf, &mut srcs, 0);
        lf.add_val(name, &srcs);
    }

    fn record_self_store(dst_off: usize, ao: bool, srcs: &[SelfSrc], out: &mut SelfStoreSummary) {
        for &s in srcs {
            let m = to_arena(s, ao);
            if m != SelfSrc::Field(dst_off) && m != SelfSrc::FieldArena(dst_off) { out.push(dst_off, m); }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_self_store_stmts(&self, arena: &Arena, stmts: &[StmtId], slot: usize, param: Option<&str>, sum: &SafetySummaries, known: &FxMap<(FnId, usize), SelfStoreSummary>, lf: &mut LocalFlow, out: &mut SelfStoreSummary) {
        for &sid in stmts {
            match arena.get_stmt(sid).0 {
                Stmt::DeclVar { name, value: Some(e), .. } | Stmt::UseBind { name, value: e, .. } => {
                    self.scan_self_store_expr(arena, *e, slot, param, sum, known, lf, out);
                    self.record_local_bind(arena, name, *e, (slot, param), sum, lf);
                }
                Stmt::With(e) => {
                    self.scan_self_store_expr(arena, *e, slot, param, sum, known, lf, out);
                    if let Some((fo, _)) = self.slot_field_access(arena, *e, slot, param, lf) && self.is_ptr_or_slice(self.expr_ty[e.0 as usize]) {
                        if let Some(ExprRes::Local(n)) = self.expr_res.get(e) { LocalFlow::push_ptr(&mut lf.with_ptrs, n, fo); }
                        else if let Expr::Field { name, .. } | Expr::Ident(name) = arena.get_expr(*e).0 { LocalFlow::push_ptr(&mut lf.with_ptrs, name, fo); }
                    }
                }
                Stmt::Assign { target, op: AssignOp::Set, value } => {
                    self.scan_self_store_expr(arena, *target, slot, param, sum, known, lf, out);
                    self.scan_self_store_expr(arena, *value, slot, param, sum, known, lf, out);
                    if let Some(ExprRes::Local(n)) = self.expr_res.get(target) { self.record_local_bind(arena, n, *value, (slot, param), sum, lf); }
                    else if let Some((dst_off, via_ptr)) = self.slot_field_access(arena, *target, slot, param, lf) {
                        let mut srcs = Vec::new();
                        self.collect_self_srcs(arena, *value, slot, param, sum, lf, &mut srcs, 0);
                        if via_ptr { Self::record_self_store(dst_off, false, &srcs, out); } else { lf.add_field(dst_off, &srcs); }
                    }
                }
                Stmt::Assign { target, value, .. } => { self.scan_self_store_expr(arena, *target, slot, param, sum, known, lf, out); self.scan_self_store_expr(arena, *value, slot, param, sum, known, lf, out); }
                Stmt::Expr(e) | Stmt::Unpack { value: e, .. } | Stmt::Return(Some(e)) | Stmt::IncDec { target: e, .. } => self.scan_self_store_expr(arena, *e, slot, param, sum, known, lf, out),
                Stmt::Guard { cond, action } => { self.scan_self_store_expr(arena, *cond, slot, param, sum, known, lf, out); if let GuardAction::Return(Some(e)) = action { self.scan_self_store_expr(arena, *e, slot, param, sum, known, lf, out); } }
                Stmt::If { cond, then_body, elifs, else_body, .. } => {
                    self.scan_self_store_expr(arena, *cond, slot, param, sum, known, lf, out);
                    self.scan_self_store_stmts(arena, then_body, slot, param, sum, known, lf, out);
                    for (_, c, b) in elifs { self.scan_self_store_expr(arena, *c, slot, param, sum, known, lf, out); self.scan_self_store_stmts(arena, b, slot, param, sum, known, lf, out); }
                    self.scan_self_store_stmts(arena, else_body, slot, param, sum, known, lf, out);
                }
                Stmt::Match { scrut, arms } => { self.scan_self_store_expr(arena, *scrut, slot, param, sum, known, lf, out); for a in arms { self.scan_self_store_stmts(arena, &a.body, slot, param, sum, known, lf, out); } }
                Stmt::While { cond, body, .. } => { self.scan_self_store_expr(arena, *cond, slot, param, sum, known, lf, out); self.scan_self_store_stmts(arena, body, slot, param, sum, known, lf, out); }
                Stmt::ForRange { start, end, filter, body, .. } => { for e in [*start, *end].into_iter().chain(*filter) { self.scan_self_store_expr(arena, e, slot, param, sum, known, lf, out); } self.scan_self_store_stmts(arena, body, slot, param, sum, known, lf, out); }
                Stmt::ForIter { iter, filter, body, .. } => { for e in std::iter::once(*iter).chain(*filter) { self.scan_self_store_expr(arena, e, slot, param, sum, known, lf, out); } self.scan_self_store_stmts(arena, body, slot, param, sum, known, lf, out); }
                Stmt::Defer(b) | Stmt::Trust { body: b, .. } => self.scan_self_store_stmts(arena, b, slot, param, sum, known, lf, out),
                _ => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_self_store_expr(&self, arena: &Arena, id: ExprId, slot: usize, param: Option<&str>, sum: &SafetySummaries, known: &FxMap<(FnId, usize), SelfStoreSummary>, lf: &mut LocalFlow, out: &mut SelfStoreSummary) {
        match arena.get_expr(id).0 {
            Expr::Call { callee, args, .. } => {
                self.scan_self_store_expr(arena, *callee, slot, param, sum, known, lf, out);
                for a in args { self.scan_self_store_expr(arena, a.value, slot, param, sum, known, lf, out); }
                let (func, recv) = match self.expr_res.get(&id) { Some(&ExprRes::Fn(f)) => (f, None), Some(&ExprRes::MethodCall { recv, func }) => (func, Some(recv)), _ => return };
                if recv.is_none() && slot == 0 && (self.fns[func.0 as usize].recv.is_some() || self.fns[func.0 as usize].recv_enum.is_some())
                    && let Some(ss) = known.get(&(func, 0)) { out.merge_from(ss); }
                let mut fwd = |e: ExprId, s: usize| {
                    let b = if let Expr::AddrOf(p) = *arena.get_expr(peel_casts(arena, e)).0 { p } else { e };
                    if self.is_slot_root(b, slot, param) && let Some(ss) = known.get(&(func, s)) { out.merge_from(ss); }
                };
                if let Some(rv) = recv { fwd(rv, 0); }
                for (ai, a) in args.iter().enumerate() { fwd(a.value, self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai) + 1); }
                let mut edge = |dst_e: ExprId, d_slot: usize, src_e: ExprId, s_slot: usize| {
                    if d_slot == s_slot || !sum.stores_into(func, d_slot, s_slot) { return; }
                    let Some((dst_off, dst_deref)) = self.slot_field_access(arena, dst_e, slot, param, lf) else { return };
                    let ao = s_slot < 64 && sum.fn_stores_arena[func.0 as usize].get(d_slot).is_some_and(|r| r & (1u64 << s_slot) != 0);
                    let mut srcs = Vec::new();
                    self.collect_self_srcs(arena, src_e, slot, param, sum, lf, &mut srcs, 0);
                    let dst_is_ptr = dst_deref || (!matches!(arena.get_expr(peel_casts(arena, dst_e)).0, Expr::AddrOf(_)) && self.is_ty(dst_e, |t| matches!(t, Ty::Ptr { .. })));
                    if dst_is_ptr { Self::record_self_store(dst_off, ao, &srcs, out); } else { lf.add_field(dst_off, &srcs); }
                };
                if let Some(rv) = recv { for (ai, a) in args.iter().enumerate() { let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai); edge(rv, 0, a.value, pi + 1); edge(a.value, pi + 1, rv, 0); } }
                for (di, da) in args.iter().enumerate() {
                    let pd = self.call_arg_order.get(&id).and_then(|o| o.get(di).copied()).unwrap_or(di);
                    for (si, sa) in args.iter().enumerate() { edge(da.value, pd + 1, sa.value, self.call_arg_order.get(&id).and_then(|o| o.get(si).copied()).unwrap_or(si) + 1); }
                }
            }
            Expr::IfExpr { cond, then_body, elifs, else_body, .. } => {
                self.scan_self_store_expr(arena, *cond, slot, param, sum, known, lf, out);
                self.scan_self_store_stmts(arena, then_body, slot, param, sum, known, lf, out);
                for (_, c, b) in elifs { self.scan_self_store_expr(arena, *c, slot, param, sum, known, lf, out); self.scan_self_store_stmts(arena, b, slot, param, sum, known, lf, out); }
                self.scan_self_store_stmts(arena, else_body, slot, param, sum, known, lf, out);
            }
            Expr::MatchExpr { scrut, arms } => { self.scan_self_store_expr(arena, *scrut, slot, param, sum, known, lf, out); for a in arms { self.scan_self_store_stmts(arena, &a.body, slot, param, sum, known, lf, out); } }
            Expr::Catch { inner, arms, .. } => { self.scan_self_store_expr(arena, *inner, slot, param, sum, known, lf, out); for a in arms { self.scan_self_store_stmts(arena, &a.body, slot, param, sum, known, lf, out); } }
            Expr::Trust { body, .. } => self.scan_self_store_stmts(arena, body, slot, param, sum, known, lf, out),
            Expr::Field { base, .. } | Expr::Deref(base) | Expr::AddrOf(base) | Expr::Try(base)
            | Expr::Cast { inner: base, .. } | Expr::Unary { inner: base, .. } => self.scan_self_store_expr(arena, *base, slot, param, sum, known, lf, out),
            Expr::Index { base, idx, .. } => { self.scan_self_store_expr(arena, *base, slot, param, sum, known, lf, out); self.scan_self_store_expr(arena, *idx, slot, param, sum, known, lf, out); }
            Expr::Slice { base, start, end } => for e in std::iter::once(*base).chain(*start).chain(*end) { self.scan_self_store_expr(arena, e, slot, param, sum, known, lf, out); },
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } => { self.scan_self_store_expr(arena, *lhs, slot, param, sum, known, lf, out); self.scan_self_store_expr(arena, *rhs, slot, param, sum, known, lf, out); }
            Expr::StructLit { fields, .. } => for f in fields { self.scan_self_store_expr(arena, f.value, slot, param, sum, known, lf, out); },
            Expr::ArrayLit(es) | Expr::ChainedCmp { vals: es, .. } => for &e in es { self.scan_self_store_expr(arena, e, slot, param, sum, known, lf, out); },
            Expr::InList { val, items } => { self.scan_self_store_expr(arena, *val, slot, param, sum, known, lf, out); for &e in items { self.scan_self_store_expr(arena, e, slot, param, sum, known, lf, out); } }
            Expr::FStr(ps) => for p in ps { if let FPart::Expr(e, _) = p { self.scan_self_store_expr(arena, *e, slot, param, sum, known, lf, out); } },
            _ => {}
        }
    }

    fn struct_field_pointees(&self, st: &State, bases: &[VarId], off: usize, out: &mut Vec<VarId>) {
        for &b in bases {
            for &(src, k, owner, _) in &st.pointers {
                if src == b && k == off && owner != b && !st.inherited.contains(&(b, owner))
                    && owner & (SLICE_PARAM | ROW_TABLE) == 0 && !super::globals::is_global_owner(owner) && !out.contains(&owner)
                { out.push(owner); }
            }
        }
    }

    fn add_field_src_owners(st: &State, sc: &SCtx, bases: &[VarId], src_ptrs: &[VarId], dsts: &[VarId], ao: bool, add: &mut OwnerPair) -> bool {
        let mut is_local = false;
        if !src_ptrs.is_empty() {
            for &sp in src_ptrs {
                if let Some(bs) = st.borrows.get(&sp) { if ao { add.1.extend(bs.iter().copied()); } else { add.0.extend(bs.iter().copied()); } }
                if let Some(ab) = st.arena_borrows.get(&sp) { add.1.extend(ab.iter().copied()); }
                if st.alias.contains(&sp) { is_local = true; }
            }
            return is_local;
        }
        for &b in bases {
            if let Some(bs) = st.borrows.get(&b) {
                for &o in bs {
                    if o != b && !dsts.contains(&o) && st.inherited.contains(&(b, o)) {
                        if ao { add.1.insert(o); } else { add.0.insert(o); }
                        if o & (SLICE_PARAM | ROW_TABLE) == 0 && !super::globals::is_global_owner(o) && (!sc.params.contains_key(&o) || st.alias.contains(&o)) { is_local = true; }
                    }
                }
            }
            if let Some(ab) = st.arena_borrows.get(&b) { add.1.extend(ab.iter().copied()); }
        }
        is_local
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn apply_self_store(&mut self, arena: &Arena, target: ExprId, ss: &SelfStoreSummary, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if ss.is_empty() { return; }
        let base_e = peel_casts(arena, target);
        let place = if let Expr::AddrOf(p) = *arena.get_expr(base_e).0 { p } else { base_e };
        if let Expr::StructLit { .. } = arena.get_expr(place).0 { self.apply_self_store_lit(arena, place, ss, span, sum, sc, st); return; }
        let Some(r) = self.local_root_vid(arena, place, sc) else { return };
        let mut bases = Vec::new();
        if self.is_ty(place, |t| matches!(t, Ty::Ptr { .. } | Ty::Iface(_))) {
            for &(src, k, owner, _) in &st.pointers { if src == r && k == ADDRESS && owner != r && !bases.contains(&owner) { bases.push(owner); } }
        }
        if bases.is_empty() { bases.push(r); }
        for &(dst_off, src_kind) in &ss.pairs {
            let mut dsts = Vec::new();
            self.struct_field_pointees(st, &bases, dst_off, &mut dsts);
            let (mut add, mut is_local_src) = (OwnerPair::default(), false);
            match src_kind {
                SelfSrc::SelfStorage | SelfSrc::SelfArena | SelfSrc::Any => {
                    let ao = matches!(src_kind, SelfSrc::SelfArena);
                    for &b in &bases {
                        if ao { add.1.insert(b); } else { add.0.insert(b); }
                        if !sc.params.contains_key(&b) || st.alias.contains(&b) { is_local_src = true; }
                    }
                }
                SelfSrc::Field(src_off) | SelfSrc::FieldArena(src_off) => {
                    let mut src_ptrs = Vec::new();
                    self.struct_field_pointees(st, &bases, src_off, &mut src_ptrs);
                    is_local_src = Self::add_field_src_owners(st, sc, &bases, &src_ptrs, &dsts, matches!(src_kind, SelfSrc::FieldArena(_)), &mut add);
                }
            }
            if dsts.is_empty() {
                if is_local_src && bases.iter().any(|b| st.param_alias.contains(b) || sc.params.get(b) == Some(&true) || st.glob_alias.contains_key(b)) {
                    let kind = if bases.iter().any(|b| st.glob_alias.contains_key(b)) { "global variable" } else { "dereferenced parameter" };
                    self.emit_e122(sc, span, format!("cannot store reference to local stack variable into {kind} (dangling pointer)"));
                }
                continue;
            }
            for &dv in &dsts {
                Self::add_owners_other(st, dv, &add, None);
                if is_local_src {
                    if sc.params.get(&dv) == Some(&true) || st.param_alias.contains(&dv) { self.emit_e122(sc, span, "cannot store reference to local stack variable into dereferenced parameter (dangling pointer)".into()); }
                    else if st.glob_alias.contains_key(&dv) { self.emit_e122(sc, span, "cannot store reference to local stack variable into global variable (dangling pointer)".into()); }
                    else { st.alias.insert(dv); }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_self_store_lit(&mut self, arena: &Arena, lit: ExprId, ss: &SelfStoreSummary, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        let Expr::StructLit { fields, .. } = arena.get_expr(lit).0 else { return };
        let ty = self.expr_ty[lit.0 as usize];
        if ty == NO_TY { return; }
        let Ty::Struct(sid) = *self.types.get(ty) else { return };
        let field_offs: Vec<(usize, ExprId)> = {
            let si = &self.types.structs[sid.0 as usize];
            fields.iter().enumerate().filter_map(|(i, f)| {
                let k = f.name.as_ref().and_then(|n| si.field_index(n)).unwrap_or(i);
                si.fields.get(k).map(|fd| (fd.offset as usize, f.value))
            }).collect()
        };
        let field_expr = |off: usize| field_offs.iter().find(|&&(o, _)| o == off).map(|&(_, e)| e);
        for &(dst_off, src_kind) in &ss.pairs {
            let Some(de) = field_expr(dst_off) else { continue };
            let (mut add, mut is_local_src) = (OwnerPair::default(), false);
            match src_kind {
                SelfSrc::SelfStorage | SelfSrc::SelfArena | SelfSrc::Any => is_local_src = true,
                SelfSrc::Field(src_off) | SelfSrc::FieldArena(src_off) => {
                    let ao = matches!(src_kind, SelfSrc::FieldArena(_));
                    if let Some(se) = field_expr(src_off) {
                        let sp = if let Expr::AddrOf(p) = *arena.get_expr(peel_casts(arena, se)).0 { p } else { se };
                        if self.is_ty(se, |t| matches!(t, Ty::Ptr { .. })) && let Some(sv) = self.local_root_vid(arena, sp, sc) {
                            if let Some(bs) = st.borrows.get(&sv) { if ao { add.1.extend(bs.iter().copied()); } else { add.0.extend(bs.iter().copied()); } }
                            if let Some(ab) = st.arena_borrows.get(&sv) { add.1.extend(ab.iter().copied()); }
                            if st.alias.contains(&sv) { is_local_src = true; }
                        } else {
                            let so = self.expr_owners(arena, se, sum, sc, st);
                            if ao { add.1.extend(so.0.iter().copied()); add.1.extend(so.1.iter().copied()); } else { add = so; }
                        }
                    }
                }
            }
            let dp = if let Expr::AddrOf(p) = *arena.get_expr(peel_casts(arena, de)).0 { p } else { de };
            if let Some(dv) = self.local_root_vid(arena, dp, sc) { Self::add_owners_other(st, dv, &add, None); }
            if is_local_src { self.taint_escape_arg(arena, de, span, sum, sc, st); }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn apply_call_self_stores(&mut self, arena: &Arena, func: FnId, recv: Option<ExprId>, args: &[CallArg], ord: Option<&[usize]>, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if let Some(rv) = recv && let Some(ss) = sum.self_stores.fn_slot.get(&(func, 0)) { self.apply_self_store(arena, rv, ss, span, sum, sc, st); }
        for (ai, a) in args.iter().enumerate() {
            if let Some(ss) = sum.self_stores.fn_slot.get(&(func, ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai) + 1)) { self.apply_self_store(arena, a.value, ss, span, sum, sc, st); }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn apply_iface_self_stores(&mut self, arena: &Arena, iface: IfaceId, method: usize, recv: ExprId, args: &[CallArg], ord: Option<&[usize]>, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if let Some(ss) = sum.self_stores.iface_slot.get(&(iface, method, 0)) { self.apply_self_store(arena, recv, ss, span, sum, sc, st); }
        for (ai, a) in args.iter().enumerate() {
            if let Some(ss) = sum.self_stores.iface_slot.get(&(iface, method, ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai) + 1)) { self.apply_self_store(arena, a.value, ss, span, sum, sc, st); }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn apply_fnptr_self_stores(&mut self, arena: &Arena, ct: TyId, args: &[CallArg], span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        for (ai, a) in args.iter().enumerate() { if let Some(ss) = sum.self_stores.fnptr_slot.get(&(ct, ai + 1)) { self.apply_self_store(arena, a.value, ss, span, sum, sc, st); } }
    }
}
