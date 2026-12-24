//! Arena struct/place helpers and `SafetySummaries` definition.

use super::collect::Checker;
use super::fx::{FxMap, NO_TY};
use super::layout::value_node;
use super::safety_sum::FlowCtx;
use super::safety_state::{OwnerPair, SCtx, State};
use super::safety_util::{ModMeta, chan_elem_ty, contains_mut_ptr, peel_casts};
use super::*;

pub(super) type StoreMat = [u64; 64];

// Slot 0 is the receiver. A closure thunk has one extra parameter for its environment.
pub(super) fn merge_stores(rows: &mut Vec<u64>, source: &[u64], shift: usize) {
    let n = source.len().saturating_sub(shift);
    if n > rows.len() { rows.resize(n, 0); }
    for (dst, &src) in rows.iter_mut().zip(source.iter().skip(shift)) { *dst |= src >> shift; }
}

#[derive(Default)]
pub(super) struct IfaceSummary {
    pub closes: u64,
    pub global: u64,
    pub stores: Vec<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReceiverWrite { None, Scalar, Other }

pub(super) struct SafetySummaries {
    pub owning: Vec<bool>, pub non_copy: Vec<bool>, pub is_ar: Vec<bool>, pub has_ar: Vec<bool>,
    pub receiver_write: Vec<ReceiverWrite>, pub fn_self_export: Vec<bool>,
    pub fn_ret_borrows: Vec<u64>, pub fn_ret_arena: Vec<u64>, pub fn_stores_arg: Vec<Box<[u64]>>, pub fn_stores_arena: Vec<Box<[u64]>>, pub fn_stores_global: Vec<u64>,
    pub fn_closes_arg: Vec<u64>, pub fn_closes_ptr: Vec<u64>, pub indirect_close: bool, pub fn_must_close_arg: Vec<u64>,
    pub fn_mutates_param: Vec<u64>, pub fn_arena_mut: Vec<u64>, pub fn_backing_mut: Vec<u64>,
    pub iface_summary: FxMap<(IfaceId, usize), IfaceSummary>, pub fnptr_stores: FxMap<TyId, Vec<u64>>, pub fnptr_glob: FxMap<TyId, u64>,
    pub closure_cap_flows: FxMap<FnId, super::safety::closure_flow::ClosureCapFlow>,
    pub globals: super::safety::globals::GlobalSummaries, pub self_stores: super::safety::self_store::SelfStoreSummaries, pub intra: super::safety::intra::IntraSummaries,
}

impl SafetySummaries {
    pub(super) fn mutates_receiver(&self, fid: FnId) -> bool { self.receiver_write[fid.0 as usize] != ReceiverWrite::None }
    pub(super) fn scalar_receiver(&self, fid: FnId) -> bool { self.receiver_write[fid.0 as usize] == ReceiverWrite::Scalar }
    #[inline] pub(super) fn must_close_slot(&self, fid: FnId, slot: usize) -> bool { slot < 64 && self.fn_must_close_arg[fid.0 as usize] & (1u64 << slot) != 0 }
    #[inline] pub(super) fn stores_into(&self, fid: FnId, dst: usize, src: usize) -> bool { dst >= 64 || src >= 64 || self.fn_stores_arg[fid.0 as usize].get(dst).is_some_and(|row| row & (1u64 << src) != 0) }
    pub(super) fn stored_owners<'a>(&self, fid: FnId, dst: usize, src: usize, own: &'a OwnerPair) -> std::borrow::Cow<'a, OwnerPair> {
        if src >= 64 || !self.fn_stores_arena[fid.0 as usize].get(dst).is_some_and(|r| r & (1u64 << src) != 0) { return std::borrow::Cow::Borrowed(own); }
        let mut a = own.1.clone(); a.extend(own.0.iter().copied()); std::borrow::Cow::Owned((Default::default(), a))
    }
    #[inline] pub(super) fn stores_to_global(&self, fid: FnId, slot: usize) -> bool { slot >= 64 || (self.fn_stores_global[fid.0 as usize] & (1u64 << slot)) != 0 }
    #[inline] pub(super) fn closes_slot(&self, fid: FnId, slot: usize) -> bool { slot >= 64 || (self.fn_closes_arg[fid.0 as usize] & (1u64 << slot)) != 0 }
    #[inline] pub(super) fn mutates_slot(&self, fid: FnId, slot: usize) -> bool { slot >= 64 || (self.fn_mutates_param[fid.0 as usize] & (1u64 << slot)) != 0 }
    #[inline] pub(super) fn arena_mutates_slot(&self, fid: FnId, slot: usize) -> bool { slot >= 64 || (self.fn_arena_mut[fid.0 as usize] & (1u64 << slot)) != 0 }

    pub(super) fn is_owning_ty(&self, types: &TypeArena, ty: TyId) -> bool {
        value_node(types, ty, false).is_some_and(|i| self.owning[i])
    }

    #[inline] pub(super) fn is_owning_expr(&self, types: &TypeArena, expr_ty: &[TyId], id: ExprId) -> bool { expr_ty[id.0 as usize] != NO_TY && self.is_owning_ty(types, expr_ty[id.0 as usize]) }
}

fn ty_has_ar(types: &TypeArena, has_ar: &[bool], ty: TyId) -> bool {
    value_node(types, ty, false).is_some_and(|i| has_ar[i])
}

impl Checker<'_> {
    pub(super) fn propagate_type_flags(&self, owning: &mut [bool]) -> (Vec<bool>, Vec<bool>, Vec<bool>) {
        let mut non_copy = owning.to_vec();
        for (i, nc) in non_copy.iter_mut().enumerate().take(self.types.structs.len()) {
            if super::safety::thread::is_interior_mut_struct(&self.types, self.mod_meta(), StructId(i as u32)) { *nc = true; }
        }
        let mut is_ar = vec![false; self.types.structs.len()];
        let mut has_ar = vec![false; owning.len()];
        for f in &self.fns {
            if let Some(sid) = f.recv && f.has_arena_trust && (sid.0 as usize) < is_ar.len() {
                is_ar[sid.0 as usize] = true;
                has_ar[sid.0 as usize] = true;
            }
        }
        // Seed direct facts once. A node can gain each property at most once.
        let mut todo: Vec<_> = (0..owning.len()).filter(|&i| owning[i] || non_copy[i] || has_ar[i]).collect();
        if !todo.is_empty() {
            let uses = self.value_edges(true);
            while let Some(i) = todo.pop() {
                for &j in &uses[i] {
                    let keep_own = owning[i] && !owning[j] && !super::safety::thread::is_uninit_struct(&self.types, self.mod_meta(), StructId(j as u32));
                    if keep_own || (non_copy[i] && !non_copy[j]) || (has_ar[i] && !has_ar[j]) {
                        owning[j] |= keep_own; non_copy[j] |= non_copy[i]; has_ar[j] |= has_ar[i];
                        todo.push(j);
                    }
                }
            }
        }
        (non_copy, is_ar, has_ar)
    }

    pub(super) fn in_ar_place(&self, arena: &Arena, is_ar: &[bool], mut id: ExprId) -> bool {
        for _ in 0..32 {
            if let Some(ExprRes::SelfField(sid, _) | ExprRes::WithField(_, sid, _)) = self.expr_res.get(&id) {
                return is_ar.get(sid.0 as usize).copied().unwrap_or(false);
            }
            match arena.get_expr(id).0 {
                Expr::Field { base, .. } | Expr::Index { base, .. } => {
                    let bt = self.expr_ty[base.0 as usize];
                    if bt != NO_TY && let Some((sid, _)) = self.types.struct_id_of(bt) && is_ar.get(sid.0 as usize).copied().unwrap_or(false) {
                        return true;
                    }
                    id = *base;
                }
                Expr::AddrOf(b) | Expr::Deref(b) | Expr::Try(b) | Expr::Cast { inner: b, .. } => id = *b,
                _ => return false,
            }
        }
        false
    }

    #[inline]
    pub(super) fn ty_has_ar_expr(&self, has_ar: &[bool], id: ExprId) -> bool {
        let t = self.expr_ty[id.0 as usize];
        t != NO_TY && ty_has_ar(&self.types, has_ar, t)
    }

    pub(super) fn is_ar_bi(&self, arena: &Arena, is_ar: &[bool], has_ar: &[bool], id: ExprId) -> bool {
        if self.in_ar_place(arena, is_ar, id) { return true; }
        let t = self.expr_ty[peel_casts(arena, id).0 as usize];
        if t == NO_TY { return false; }
        ty_has_ar(&self.types, has_ar, t) || matches!(*self.types.get(t), Ty::Ptr { inner, .. } if ty_has_ar(&self.types, has_ar, inner))
    }

    /// Filter a store/mutation target mask: a by-value local with no external mutable pointers cannot write into a caller param.
    pub(super) fn dst_slot_mask(&self, arena: &Arena, mut id: ExprId, full: u64) -> u64 {
        if full == 0 { return 0; }
        let (mut seen, mut leaf_ty, mut projected) = (Vec::new(), NO_TY, false);
        loop {
            match arena.get_expr(id).0 {
                Expr::AddrOf(i) | Expr::Try(i) => id = *i,
                Expr::Cast { inner, .. } => {
                    let t = self.expr_ty[id.0 as usize];
                    seen.clear();
                    if t != NO_TY && has_ext_mut_ptr(&self.types, self.mod_meta(), t, &mut seen) { return full; }
                    if !projected { leaf_ty = NO_TY; }
                    id = *inner;
                }
                Expr::Field { base, .. } | Expr::Index { base, .. } if self.is_ty(*base, |t| matches!(t, Ty::Struct(_) | Ty::Array { .. })) => {
                    if !projected { leaf_ty = self.expr_ty[id.0 as usize]; projected = true; }
                    id = *base;
                }
                Expr::Ident(_) if self.is_local_expr(id) => {
                    let t = if projected { leaf_ty } else { self.expr_ty[id.0 as usize] };
                    seen.clear();
                    return if t != NO_TY && !has_ext_mut_ptr(&self.types, self.mod_meta(), t, &mut seen) { 0 } else { full };
                }
                _ => return full,
            }
        }
    }

    /// Revive a closed (not freed/moved/raii/deferred/invalidated) pointer target overwritten via `*e = val`.
    pub(super) fn revive_closed_deref(&self, arena: &Arena, inner: ExprId, sc: &SCtx, st: &mut State) -> bool {
        let Expr::Ident(n) = arena.get_expr(inner).0 else { return false };
        if !self.is_local_expr(inner) { return false; }
        let Some(v) = sc.lookup(n) else { return false };
        if st.freed.contains(&v) || st.raii.contains(&v) || st.deferred.contains(&v) || st.moved.contains(&v) || st.invalidated.contains_key(&v) { return false; }
        let solo = st.borrows.get(&v).filter(|bs| bs.len() == 1).map(|bs| *bs.iter().next().unwrap());
        if solo.is_some_and(|o| st.freed.contains(&o) || st.moved.contains(&o)) { return false; }
        if !st.is_path_closed(v, "") && !solo.is_some_and(|o| st.is_path_closed(o, "")) { return false; }
        st.revive_path(v, "");
        if let Some(o) = solo && !st.raii.contains(&o) && !st.deferred.contains(&o) { st.revive_path(o, ""); }
        true
    }

    /// Revive a closed (not freed/moved/raii/deferred) pointer destination overwritten by `trust { memcpy(dst, ...) }`.
    pub(super) fn revive_trust_dst(&self, arena: &Arena, arg: ExprId, sc: &SCtx, st: &mut State) {
        let _ = self.revive_closed_deref(arena, peel_casts(arena, arg), sc, st);
    }

    pub(super) fn direct_mask_ext(&self, arena: &Arena, id: ExprId, fl: &FlowCtx<'_>, wrap: bool, d: u32) -> u64 {
        if d > 64 { return 0; }
        match arena.get_expr(id).0 {
            Expr::Cast { inner: x, .. } | Expr::AddrOf(x) | Expr::Try(x) => self.direct_mask_ext(arena, *x, fl, wrap, d + 1),
            Expr::Field { base, .. } if wrap && self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) => self.direct_mask_ext(arena, *base, fl, true, d + 1),
            Expr::Index { base: x, .. } if wrap || self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) => self.direct_mask_ext(arena, *x, fl, true, d + 1),
            Expr::Ident(_) => match self.expr_res.get(&id) {
                Some(ExprRes::SelfField(..)) if wrap && self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) => 1,
                Some(ExprRes::Local(n) | ExprRes::WithField(n, ..)) => {
                    let dm = fl.direct.get(n).copied().unwrap_or(0);
                    if wrap { dm | fl.env.get(n).map_or(0, |v| v.0) } else { dm }
                }
                Some(ExprRes::Capture(ci, _)) => if fl.in_lambda {
                    let dm = fl.cap_dir.get(*ci).copied().unwrap_or(0);
                    if wrap { dm | fl.cap_env.get(*ci).map_or(0, |v| v.0) } else { dm }
                } else { 2 },
                _ => 0,
            },
            Expr::Coalesce { lhs, rhs } => self.direct_mask_ext(arena, *lhs, fl, wrap, d + 1) | self.direct_mask_ext(arena, *rhs, fl, wrap, d + 1),
            Expr::StructLit { fields, .. } if wrap => fields.iter().fold(0, |a, f| a | self.direct_mask_ext(arena, f.value, fl, true, d + 1)),
            Expr::ArrayLit(es) if wrap => es.iter().fold(0, |a, &e| a | self.direct_mask_ext(arena, e, fl, true, d + 1)),
            Expr::Trust { body, .. } => self.tail_direct_mask(arena, body, fl, wrap, d + 1),
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                let mut m = self.tail_direct_mask(arena, then_body, fl, wrap, d + 1) | self.tail_direct_mask(arena, else_body, fl, wrap, d + 1);
                for (_, _, b) in elifs { m |= self.tail_direct_mask(arena, b, fl, wrap, d + 1); }
                m
            }
            Expr::MatchExpr { arms, .. } => arms.iter().fold(0, |a, ar| a | self.tail_direct_mask(arena, &ar.body, fl, wrap, d + 1)),
            Expr::Catch { inner, arms, .. } => arms.iter().fold(self.direct_mask_ext(arena, *inner, fl, wrap, d + 1), |a, ar| a | self.tail_direct_mask(arena, &ar.body, fl, wrap, d + 1)),
            Expr::Call { callee, args, .. } => match self.expr_res.get(&id) {
                Some(ExprRes::EnumConstruct(..)) if wrap => args.iter().fold(0, |a, x| a | self.direct_mask_ext(arena, x.value, fl, true, d + 1)),
                Some(ExprRes::Builtin(Builtin::Cast(_) | Builtin::Load)) => args.first().map_or(0, |a| self.direct_mask_ext(arena, a.value, fl, wrap, d + 1)),
                Some(ExprRes::Fn(func)) if wrap || self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) => self.call_direct_mask(arena, id, None, *func, args, fl, wrap, d + 1),
                Some(ExprRes::MethodCall { recv, func }) if wrap || self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) => self.call_direct_mask(arena, id, Some(*recv), *func, args, fl, wrap, d + 1),
                _ if wrap || self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) => self.known_fn(*callee, args.len())
                    .map_or(0, |f| self.call_direct_mask(arena, id, None, f, args, fl, wrap, d + 1)),
                _ => 0,
            },
            _ => 0,
        }
    }

    fn tail_direct_mask(&self, arena: &Arena, body: &[StmtId], fl: &FlowCtx<'_>, wrap: bool, d: u32) -> u64 {
        body.last().and_then(|s| if let Stmt::Expr(e) = arena.get_stmt(*s).0 { Some(self.direct_mask_ext(arena, *e, fl, wrap, d)) } else { None }).unwrap_or(0)
    }

    #[allow(clippy::too_many_arguments)]
    fn call_direct_mask(&self, arena: &Arena, id: ExprId, recv: Option<ExprId>, func: FnId, args: &[CallArg], fl: &FlowCtx<'_>, wrap: bool, d: u32) -> u64 {
        let fm = fl.rb.return_mask(func.0 as usize);
        let mut m = if fm & 1 != 0 { recv.map_or(0, |r| self.direct_mask_ext(arena, r, fl, wrap, d)) } else { 0 };
        for (ai, a) in args.iter().enumerate() {
            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            if pi < 63 && fm & (1u64 << (pi + 1)) != 0 { m |= self.direct_mask_ext(arena, a.value, fl, wrap, d); }
        }
        m
    }

    pub(super) fn struct_impls_iface(&self, sid: StructId, iid: IfaceId) -> Option<Vec<FnId>> {
        let methods = &self.types.ifaces[iid.0 as usize].methods;
        let mut fns = Vec::with_capacity(methods.len());
        for m in methods {
            let &fid = self.method_map[sid.0 as usize].get(&m.name)?;
            let sig = &self.fns[fid.0 as usize];
            if sig.fallible || !sig.errs.is_empty() || sig.params.len() != m.params.len() || sig.ret != m.ret
                || sig.params.iter().zip(&m.params).any(|((_, pt, _), (_, mt))| pt != mt)
                || !Effects(sig.effective_effects().0 & Effects::ENFORCED.0).diff(m.effects).is_empty()
            { return None; }
            fns.push(fid);
        }
        Some(fns)
    }

    /// Closed-world union of closes and stores across all concrete implementations.
    pub(super) fn compute_iface_summaries(&self, cl: &[u64], sg: &[u64], stores: &[Box<[u64]>]) -> FxMap<(IfaceId, usize), IfaceSummary> {
        let mut out = FxMap::<_, IfaceSummary>::default();
        let mut count = FxMap::<IfaceId, usize>::default();
        let mut add = |iid: IfaceId, fns: &[FnId]| {
            *count.entry(iid).or_default() += 1;
            for (mi, &fid) in fns.iter().enumerate() {
                let e = out.entry((iid, mi)).or_default();
                e.closes |= cl[fid.0 as usize];
                e.global |= sg[fid.0 as usize];
                merge_stores(&mut e.stores, &stores[fid.0 as usize], 0);
            }
        };
        for (iid, _, fns) in &self.vtables { add(*iid, fns); }
        for i in 0..self.types.ifaces.len() {
            let iid = IfaceId(i as u32);
            for s in 0..self.types.structs.len() {
                let sid = StructId(s as u32);
                if self.vtable_map.contains_key(&(iid, sid)) { continue; }
                if let Some(fns) = self.struct_impls_iface(sid, iid) { add(iid, &fns); }
            }
        }
        drop(add);
        for (i, ii) in self.types.ifaces.iter().enumerate() {
            let iid = IfaceId(i as u32);
            if count.get(&iid).copied().unwrap_or(0) == 0 {
                for (mi, m) in ii.methods.iter().enumerate() {
                    let gm = if m.effects.0 & (Effects::MEM.0 | Effects::STATE.0) != 0 { u64::MAX } else { 0 };
                    out.insert((iid, mi), IfaceSummary { closes: u64::MAX, global: gm, stores: vec![u64::MAX; (m.params.len() + 1).min(64)] });
                }
            }
        }
        out
    }

    pub(super) fn close_receiver(&self, arena: &Arena, call: ExprId, mut r: ExprId, fl: &mut FlowCtx<'_>, mut wrap: bool) {
        // Dropping an element through a computed address leaves its container live.
        if !wrap && matches!(self.expr_res.get(&call), Some(ExprRes::Builtin(Builtin::DropVal(_)))) {
            let field = matches!(arena.get_expr(r).0, Expr::Ident(_) | Expr::Field { .. }) && self.field_pointer(arena, r, fl);
            if !field && !self.is_inline_drop_target(arena, r, &fl.direct) { return; }
        }
        let is_ptr = |id| self.is_ty(id, |t| matches!(t, Ty::Ptr { .. }));
        if let Expr::Deref(p) = *arena.get_expr(r).0 && !is_ptr(r) { r = p; }
        // A pointer argument can name the owner itself. A pointer field selects another owner.
        wrap |= self.field_pointer(arena, r, fl);
        let mut root = r;
        while let Expr::Field { base, .. } = arena.get_expr(root).0 {
            wrap |= is_ptr(root);
            root = *base;
        }
        let via_root = wrap || is_ptr(root) || matches!(self.expr_res.get(&root), Some(ExprRes::WithField(..)));
        let dm = self.direct_mask_ext(arena, if via_root { root } else { r }, fl, wrap, 0);
        fl.close |= dm;
        if wrap { fl.close_p |= dm; }
    }

    /// True iff `drop_val(id)` targets a direct param or inline field of `self`/param (not heap element pointer arithmetic).
    pub(super) fn is_inline_drop_target(&self, arena: &Arena, id: ExprId, direct: &FxMap<String, u64>) -> bool {
        let id = peel_casts(arena, id);
        match arena.get_expr(id).0 {
            Expr::Ident(n) if matches!(self.expr_res.get(&id), Some(ExprRes::Local(_))) => direct.contains_key(n),
            Expr::AddrOf(inner) => {
                let mut cur = *inner;
                loop {
                    if matches!(self.expr_res.get(&cur), Some(ExprRes::SelfField(..))) {
                        return cur == *inner || !self.is_ty(cur, |t| matches!(t, Ty::Ptr { .. }));
                    }
                    match arena.get_expr(cur).0 {
                        Expr::Ident(n) if matches!(self.expr_res.get(&cur), Some(ExprRes::Local(_))) => return direct.contains_key(n),
                        Expr::Field { base, .. } => {
                            if cur != *inner && self.is_ty(cur, |t| matches!(t, Ty::Ptr { .. })) { return false; }
                            cur = *base;
                        }
                        _ => return false,
                    }
                }
            }
            _ => false,
        }
    }

    /// Closed-world union of `stores_global_mask` across all address-taken functions and closures matching each `FnPtr` / `Closure` signature.
    pub(super) fn compute_fnptr_glob(&self, sg: &[u64], mut matched: impl FnMut(TyId, FnId, usize)) -> FxMap<TyId, u64> {
        let (mut taken, mut closures) = (Vec::<FnId>::new(), Vec::<FnId>::new());
        for r in self.expr_res.values() {
            match *r {
                ExprRes::FnVal(f) => taken.push(f),
                ExprRes::Closure { thunk, .. } => closures.push(thunk),
                _ => {}
            }
        }
        taken.sort_by_key(|f| f.0); taken.dedup();
        closures.sort_by_key(|f| f.0); closures.dedup();
        let mut out = FxMap::default();
        for (ti, t) in self.types.tys.iter().enumerate() {
            let (Ty::FnPtr { params, ret } | Ty::Closure { params, ret, .. }) = t else { continue };
            let ty = TyId(ti as u32);
            let mut mask = None;
            for (shift, fns) in [(0, &taken), (1, &closures)] {
                if shift == 1 && !matches!(t, Ty::Closure { .. }) { continue; }
                for &fid in fns {
                    let s = &self.fns[fid.0 as usize];
                    if s.fallible || !s.errs.is_empty() || s.recv.is_some() || s.ret != *ret || s.params.len() != params.len() + shift { continue; }
                    if !s.params[shift..].iter().zip(params).all(|((_, pt, _), p)| match t {
                        Ty::FnPtr { .. } => self.types.fn_param_accepts(*pt, *p),
                        _ => pt == p,
                    }) { continue; }
                    let m = sg[fid.0 as usize];
                    *mask.get_or_insert(0) |= if m == u64::MAX { m } else { m >> shift };
                    matched(ty, fid, shift);
                }
            }
            out.insert(ty, mask.unwrap_or_else(|| if self.erased.private_targets.contains_key(&ty) { 0 } else { u64::MAX }));
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_const_method_call(&mut self, arena: &Arena, id: ExprId, recv: ExprId, func: FnId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, is_close: bool) {
        self.check_std_recv_mem(arena, recv, func, sum, sc, is_close);
        if sc.in_trust || sc.fn_has_mem || !self.is_const_rooted(arena, recv, sum, sc) { return; }
        if is_close || self.writes_receiver(sum, func) {
            let nm = if self.is_owned_invoke(func) { "closure" } else { &self.fns[func.0 as usize].name };
            self.emit_e114(id, span, format!("cannot call mutating method '{nm}' on 'const' receiver"));
        }
    }
    pub(super) fn writes_receiver(&self, sum: &SafetySummaries, func: FnId) -> bool {
        let safe_swap = self.cell_method_elem(func, "Cell", "swap")
            .is_some_and(|et| !contains_mut_ptr(&self.types, et, &mut Vec::new()));
        sum.mutates_slot(func, 0) || sum.closes_slot(func, 0) || sum.stores_to_global(func, 0)
            || (!safe_swap && sum.fn_stores_arg[func.0 as usize].iter().skip(1).any(|row| row & 1 != 0))
    }

    // Resolve this rare const dispatch over the same implementations as compute_iface_summaries.
    pub(super) fn iface_receiver(&self, sum: &SafetySummaries, iface: IfaceId, method: usize, returns: bool) -> bool {
        let mut known = false;
        let mut affects = |f: FnId| {
            known = true;
            let i = f.0 as usize;
            if returns { (sum.fn_ret_borrows[i] | sum.fn_ret_arena[i]) & 1 != 0 }
            else { self.writes_receiver(sum, f) }
        };
        for (iid, _, fns) in &self.vtables {
            if *iid == iface && affects(fns[method]) { return true; }
        }
        for i in 0..self.types.structs.len() {
            if let Some(fns) = self.struct_impls_iface(StructId(i as u32), iface) && affects(fns[method]) { return true; }
        }
        !known
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_iface_call(&mut self, arena: &Arena, id: ExprId, recv: ExprId, iface: IfaceId, method: usize, args: &[CallArg], ord: Option<&[usize]>, arg_escs: &[bool], arg_owns: &[OwnerPair], any_esc: bool, recv_esc: bool, key: u32, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) -> bool {
        self.check_std_iface_recv_mem(arena, recv, iface, method, sum, sc, false);
        if !sc.in_trust && !sc.fn_has_mem && self.is_const_rooted(arena, recv, sum, sc) && self.iface_receiver(sum, iface, method, false) { self.emit_e114(id, span, format!("cannot call mutating method '{}' on 'const' receiver", self.types.ifaces[iface.0 as usize].methods[method].name)); }
        let (cm, gm, stores) = sum.iface_summary.get(&(iface, method))
            .map_or((u64::MAX, u64::MAX, &[u64::MAX; 64][..]), |e| (e.closes, e.global, e.stores.as_slice()));
        let r_esc = self.local_root_vid(arena, recv, sc).is_some_and(|v| st.alias.contains(&v));
        if (recv_esc || r_esc) && gm & 1 != 0 {
            self.emit_e122(sc, span, "cannot call interface method storing receiver reference to local stack variable in a global".into());
        }
        if cm & 1 != 0 { self.close_target(arena, id, recv, span, sum, sc, st, "close"); }
        else { self.invalidate_target(arena, sum, sc, st, recv, key, span); self.invalidate_target_arena(arena, sum, sc, st, recv, span); }
        if any_esc { self.taint_escape_target(arena, recv, span, sum, sc, st); }
        for (ai, a) in args.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let av = if let Expr::AddrOf(p) = arena.get_expr(a.value).0 { *p } else { a.value };
            let at = self.expr_ty[a.value.0 as usize];
            if at != NO_TY && !sum.is_owning_ty(&self.types, at) && (pi >= 63 || cm & (1u64 << (pi + 1)) != 0) && contains_mut_ptr(&self.types, at, &mut Vec::new()) {
                self.close_target(arena, id, a.value, span, sum, sc, st, "close");
            } else if at != NO_TY && contains_mut_ptr(&self.types, at, &mut Vec::new()) {
                self.invalidate_target(arena, sum, sc, st, av, key, span);
                self.invalidate_target_arena(arena, sum, sc, st, av, span);
            }
            self.check_indirect_temp_owner_view(arena, id, a.value, pi, 64, gm, stores, sum, sc);
            if (any_esc || (recv_esc || r_esc) && (pi >= 63 || stores.get(pi + 1).is_some_and(|r| r & 1 != 0)))
                && at != NO_TY && self.can_receive_escape(at) { self.taint_escape_arg(arena, a.value, span, sum, sc, st); }
            if arg_escs[ai] && (pi >= 63 || gm & (1u64 << (pi + 1)) != 0) {
                self.emit_e122(sc, span, "cannot pass reference to local stack variable into interface method storing it in a global".into());
            }
        }
        self.invalidate_globals(sc, st, sum.globals.iface_mut_mask(iface, method), None, key, span);
        self.indirect_stores(arena, id, Some(recv), args, ord, arg_owns, stores, sum, sc, st);
        self.apply_iface_self_stores(arena, iface, method, recv, args, ord, span, sum, sc, st); self.apply_iface_intra(arena, id, iface, method, recv, args, ord, span, sum, sc, st); (any_esc || recv_esc || r_esc) && !self.is_send_expr_ty(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_fnptr_call(&mut self, arena: &Arena, id: ExprId, callee: ExprId, ct: TyId, args: &[CallArg], arg_escs: &[bool], arg_owns: &[OwnerPair], any_esc: bool, recv_esc: bool, key: u32, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) -> bool {
        let is_clos = matches!(self.types.get(ct), Ty::Closure { .. });
        if is_clos { self.invalidate_closure_call(arena, callee, sum, sc, st, key, span); }
        let (gm, stores) = (sum.fnptr_glob.get(&ct).copied().unwrap_or(u64::MAX), sum.fnptr_stores.get(&ct).map_or(&[u64::MAX; 64][..], Vec::as_slice));
        let env_row = if is_clos { stores.first().copied().unwrap_or(0) } else { 0 };
        for (ai, a) in args.iter().enumerate() {
            let at = self.expr_ty[a.value.0 as usize];
            self.check_indirect_temp_owner_view(arena, id, a.value, ai, if is_clos { 63 } else { 64 }, gm, stores, sum, sc);
            if at != NO_TY && !sum.is_owning_ty(&self.types, at) && ty_has_mut_owning_ptr(&self.types, sum, at, &mut Vec::new()) {
                self.close_target(arena, id, a.value, span, sum, sc, st, "close");
            } else if at != NO_TY && contains_mut_ptr(&self.types, at, &mut Vec::new()) {
                let av = if let Expr::AddrOf(p) = arena.get_expr(a.value).0 { *p } else { a.value };
                self.invalidate_target(arena, sum, sc, st, av, key, span);
                self.invalidate_target_arena(arena, sum, sc, st, av, span);
            }
            if any_esc && at != NO_TY && self.can_receive_escape(at) { self.taint_escape_arg(arena, a.value, span, sum, sc, st); }
            let esc_arg = arg_escs[ai] && (self.is_escape_expr_ty(a.value) || self.named_array_arg(a.value, callee, None, ai));
            if esc_arg && (ai >= 63 || gm & (1u64 << (ai + 1)) != 0) {
                self.emit_e122(sc, span, "cannot pass reference to local stack variable into function pointer call (may store in a global)".into());
            }
            if is_clos && (ai >= 63 || env_row & (1u64 << (ai + 1)) != 0) {
                if esc_arg { self.taint_escape_arg(arena, callee, span, sum, sc, st); }
                self.check_temporary_view(arena, a.value, sum, sc);
                if let Some(own) = arg_owns.get(ai) { self.retain_wrapper(arena, callee, own, sum, sc, st); }
            }
        }
        self.invalidate_globals(sc, st, sum.globals.fnptr_mut_mask(ct), None, key, span);
        self.indirect_stores(arena, id, None, args, None, arg_owns, stores, sum, sc, st);
        self.apply_fnptr_self_stores(arena, ct, args, span, sum, sc, st); self.apply_fnptr_intra(arena, id, args, span, sc, st); (any_esc || recv_esc) && self.is_escape_expr_ty(id) && !self.is_send_expr_ty(id)
    }
}

pub(super) fn ty_has_mut_owning_ptr(types: &TypeArena, sum: &SafetySummaries, ty: TyId, seen: &mut Vec<TyId>) -> bool {
    if ty == NO_TY || seen.contains(&ty) { return false; }
    seen.push(ty);
    match *types.get(ty) {
        Ty::Ptr { is_const: false, inner } => sum.is_owning_ty(types, inner) || ty_has_mut_owning_ptr(types, sum, inner, seen),
        Ty::Slice { inner: i, .. } | Ty::Opt(i) | Ty::Array { inner: i, .. } => ty_has_mut_owning_ptr(types, sum, i, seen),
        Ty::Struct(s) => types.structs[s.0 as usize].fields.iter().any(|f| ty_has_mut_owning_ptr(types, sum, f.ty, seen)),
        Ty::Enum(e) => types.enums[e.0 as usize].variants.iter().any(|v| v.fields.iter().any(|(_, ft, _)| ty_has_mut_owning_ptr(types, sum, *ft, seen))),
        _ => false,
    }
}

/// True iff `ty` contains an external mutable handle (`*mut T`, `iface`, `[]T`, `bytes`), ignoring `std` owning containers' own backing buffers.
pub(super) fn has_ext_mut_ptr(types: &TypeArena, m: ModMeta<'_>, ty: TyId, seen: &mut Vec<TyId>) -> bool {
    if ty == NO_TY || seen.contains(&ty) { return false; }
    seen.push(ty);
    match *types.get(ty) {
        Ty::Ptr { is_const: false, .. } | Ty::Iface(_) | Ty::Slice { is_const: false, .. } | Ty::Bytes | Ty::Closure { .. } => true,
        Ty::Ptr { is_const: true, inner } | Ty::Slice { is_const: true, inner } => super::safety::thread::has_interior_mut(types, m, inner, &mut Vec::new()),
        Ty::Opt(i) | Ty::Array { inner: i, .. } => has_ext_mut_ptr(types, m, i, seen),
        Ty::Struct(s) => {
            if let Some((_, _, et)) = vec_buf_elem_with(types, ty, |i| &m[i].name, |i| m[i].is_std) { return has_ext_mut_ptr(types, m, et, seen); }
            if let Some(et) = chan_elem_ty(types, m, ty) { return has_ext_mut_ptr(types, m, et, seen); }
            let si = &types.structs[s.0 as usize];
            super::safety_alias::std_container_ext_mut_ptr(types, m, si, seen)
                .unwrap_or_else(|| si.fields.iter().any(|f| has_ext_mut_ptr(types, m, f.ty, seen)))
        }
        Ty::Enum(e) => types.enums[e.0 as usize].variants.iter().any(|v| v.fields.iter().any(|(_, ft, _)| has_ext_mut_ptr(types, m, *ft, seen))),
        _ => false,
    }
}
