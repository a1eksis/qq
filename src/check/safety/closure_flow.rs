//! Per-closure capture-to-capture borrow, arena, and stack-escape analysis ([C-3], [C-4]).
use super::*;
use super::super::safety_cache::FlowCache;

impl super::globals::GlobalSummaries {
    // Select the thunk's global writes without changing hidden environment slots.
    pub(in super::super) fn fnptr_mut_mask(&self, ck: &Checker<'_>, callee: ExprId, ty: TyId) -> u64 {
        if matches!(ck.types.get(ty), Ty::Closure { .. }) && let Some(f) = ck.closure_target(callee) {
            return self.fn_mut_mask(f);
        }
        self.fnptr_mut.get(&ty).copied().unwrap_or(0)
    }
}

#[derive(Clone, Default)]
pub(in super::super) struct ClosureCapFlow {
    pub cap_write_b: Vec<u64>,
    pub cap_write_a: Vec<u64>,
    pub indirect_b: Vec<u64>,
    pub indirect_a: Vec<u64>,
    pub addr_caps: u64,
    pub mut_caps: u64,
    pub rebind_caps: u64,
    pub arena_caps: u64,
    pub glob_src: u64,
    pub param_src: u64,
    pub param_to_cap: bool,
}

use super::capture::{remember_capture_edges, remember_capture_intra, restore_capture_edges, restore_capture_intra};

#[inline]
pub(in super::super) fn cap_bit(ci: usize) -> u64 { 1u64 << ci.min(62) }

impl Checker<'_> {
    pub(in super::super) fn flow_closure_env_store(&self, arena: &Arena, callee: ExprId, cm_u: u64, env_in: u64, g: &mut u64, fl: &mut FlowCtx<'_>) {
        if env_in == 0 { return; }
        let mut d = cm_u;
        while d != 0 { let i = d.trailing_zeros() as usize; d &= d - 1; fl.store[i] |= env_in; }
        if fl.in_lambda { self.propagate_call_store_flow(arena, callee, (env_in, 0), fl); }
        if self.is_global_flow(arena, callee, fl) { *g |= env_in; }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn compute_closure_cap_flows(
        &self, arena: &Arena, owning: &[bool], ret_b: &[u64], ret_a: &[u64], st_m: &[Box<[u64]>], st_ma: &[Box<[u64]>],
        st_g: &[u64], cl_a: &[u64], cl_p: &[u64], mp_a: &[u64], am_a: &[u64], backing: &[u64],
        is_ar: &[bool], has_ar: &[bool], fg_map: &FxMap<TyId, u64>, fe_map: &FxMap<TyId, u64>,
    ) -> FxMap<FnId, ClosureCapFlow> {
        let mut out = FxMap::default();
        if self.fn_captures.is_empty() { return out; }
        let mut cache = FlowCache::new(1);
        for (fid, _, _, _, body) in &self.fn_bodies {
            let Some(caps) = self.fn_captures.get(fid) else { continue };
            if caps.is_empty() { continue; }
            let cn = caps.len();
            let rb = cache.begin(0, ret_b, owning, true).unwrap();
            let mut env = FxMap::default();
            let mut direct = FxMap::default();
            let pm = if cn < 63 { !(1u64 << 63) } else { u64::MAX };
            if cn < 63 {
                for (pn, _, _) in self.fns[fid.0 as usize].params.iter().skip(1) {
                    env.insert(pn.clone(), (1u64 << 63, 0));
                    direct.insert(pn.clone(), 1u64 << 63);
                }
            }
            let cap_env: Vec<_> = (0..cn).map(|i| (cap_bit(i), 0)).collect();
            let cap_dir: Vec<_> = (0..cn).map(cap_bit).collect();
            let mut fl = FlowCtx {
                rb, ra: ret_a, sm: st_m, sm_a: st_ma, sg: st_g, cl: cl_a, clp: cl_p, mp: mp_a, am: am_a, bm: backing,
                is_ar, has_ar, fg: fg_map, fe: fe_map, env, direct, pts: FxMap::default(), glob_locals: FxSet::default(), field_ptrs: FxSet::default(), interior_ptrs: FxSet::default(), non_interior_ptrs: FxSet::default(),
                cap_env, cap_dir, cap_glob: vec![false; cn], cap_write_b: vec![0; cn], cap_write_a: vec![0; cn],
                record: None, ret_ty: self.fns[fid.0 as usize].ret, addr_caps: 0, cap_mut: 0, in_lambda: true,
                all_params: if cn >= 63 { u64::MAX } else { (1u64 << cn) - 1 },
                mut_slots: u64::MAX, record_vec: 0, has_alloc: false, in_trust: false, in_arena_trust: false,
                ret: 0, ret_a: 0, store: [0; 64], store_a: [0; 64], glob: 0, close: 0, close_p: 0, ret_close: 0, mut_p: 0, ar_m: 0, backing_m: 0,
            };
            self.stmts_flow(arena, body, &mut fl, true);
            let pbit = 1u64 << 63;
            let param_to_cap = cn >= 63 || fl.glob & pbit != 0
                || fl.cap_write_b.iter().any(|&m| m & pbit != 0)
                || fl.cap_write_a.iter().any(|&m| m & pbit != 0)
                || (0..cn).any(|i| (fl.store[i.min(62)] | fl.store_a[i.min(62)]) & pbit != 0);
            out.insert(*fid, ClosureCapFlow {
                cap_write_b: fl.cap_write_b.iter().map(|&m| m & pm).collect(),
                cap_write_a: fl.cap_write_a.iter().map(|&m| m & pm).collect(),
                indirect_b: (0..cn).map(|i| fl.store[i.min(62)] & pm).collect(),
                indirect_a: (0..cn).map(|i| fl.store_a[i.min(62)] & pm).collect(),
                addr_caps: fl.addr_caps & pm,
                mut_caps: (fl.mut_p | fl.close | fl.ret_close) & pm,
                rebind_caps: fl.cap_mut & pm,
                arena_caps: (fl.ar_m | fl.close | fl.ret_close) & pm,
                glob_src: fl.glob & pm,
                param_src: if cn < 63 { (fl.store[63] | fl.store_a[63]) & pm } else { 0 },
                param_to_cap,
            });
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn safety_lambda(&mut self, arena: &Arena, id: ExprId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) -> bool {
        let Some(ExprRes::Closure { thunk, captures }) = self.expr_res.get(&id).cloned() else { return false };
        // Capture the current view provenance in capture-index space. The
        // thunk is checked separately and has no access to the outer State.
        let mut cap_vids = Vec::with_capacity(captures.len());
        for (cn, oci, is_s) in &captures {
            cap_vids.push(if *is_s { sc.self_vid } else if let Some(oc) = *oci { sc.cap_vids.get(oc).copied() } else { sc.lookup(cn) });
        }
        let mut pointer_sources = FxSet::default();
        for &(src, _, _, _) in &st.pointers { pointer_sources.insert(src); }
        for &src in st.borrows.keys() {
            let ty = sc.var_ty(src);
            if ty != NO_TY && matches!(self.types.get(ty), Ty::Ptr { .. }) { pointer_sources.insert(src); }
        }
        remember_capture_edges(&mut self.closure_capture_arena, thunk, &cap_vids, &st.arena_borrows, &st.pointers, &st.borrows, &pointer_sources);
        remember_capture_edges(&mut self.closure_capture_borrows, thunk, &cap_vids, &st.borrows, &st.pointers, &st.borrows, &pointer_sources);
        remember_capture_intra(&mut self.closure_capture_intra, thunk, &cap_vids, &st.intra, &st.pointers, &st.borrows, &pointer_sources);
        for (ci, (cn, outer, is_s)) in captures.iter().enumerate() {
            if !is_s && outer.is_none() && let Some(v) = sc.lookup(cn) {
                // Captures share the local's address, including callbacks created before a split.
                let ty = self.fn_captures.get(&thunk).and_then(|c| c.get(ci)).map_or(NO_TY, |x| x.1);
                self.take_local_address(sc, st, v, ty);
                if st.closed.contains(&v) { self.emit_e123(sc, id, span, format!("closure captures closed/freed variable '{cn}'")); }
                else if st.moved.contains(&v) { self.emit_e123(sc, id, span, format!("closure captures moved owning value '{cn}'")); }
                else if let Some(&Invalidation { reported, mutation, .. }) = st.invalidated.get(&v) {
                    let msg = self.stale_use_msg(sc, reported, cn);
                    self.emit_e130(sc, id.0, span, msg, mutation, Some((arena, v)));
                }
            }
        }
        if let Some(cf) = sum.closure_cap_flows.get(&thunk) && let Some(fcaps) = self.fn_captures.get(&thunk) {
            let cn = captures.len();
            let mut vids: Vec<Option<VarId>> = Vec::with_capacity(cn);
            let mut esc_dst: Vec<bool> = Vec::with_capacity(cn);
            let mut loc_src: Vec<bool> = Vec::with_capacity(cn);
            for (ci, (name, oci, is_s)) in captures.iter().enumerate() {
                let cty = fcaps.get(ci).map_or(NO_TY, |x| x.1);
                let is_ptr = cty != NO_TY && matches!(self.types.get(cty), Ty::Ptr { .. });
                let can_recv = cty != NO_TY && self.can_receive_escape(cty);
                let vid = if *is_s { sc.self_vid }
                    else if let Some(oc) = *oci { sc.cap_vids.get(oc).copied() }
                    else { sc.lookup(name) };
                let is_ed = *is_s || oci.is_some() || (can_recv && vid.is_some_and(|v| {
                    sc.is_esc_param(v) || st.param_alias.contains(&v) || st.glob_alias.contains_key(&v)
                }));
                let is_ls = !*is_s && ((cf.addr_caps & cap_bit(ci) != 0 && !is_ptr) || vid.is_some_and(|v| st.alias.contains(&v)));
                vids.push(vid); esc_dst.push(is_ed); loc_src.push(is_ls);
            }
            let any_local = |mask: u64| (0..cn).any(|si| mask & cap_bit(si) != 0 && loc_src[si]);
            if any_local(cf.glob_src) {
                self.emit_e122(sc, span, "cannot store reference to local stack variable into global variable inside closure (dangling pointer)".into());
            }
            if any_local(cf.param_src) {
                self.emit_e122(sc, span, "cannot store reference to local stack variable into dereferenced parameter inside closure (dangling pointer)".into());
            }
            let gather = |mb: u64, ma: u64, st: &State| -> (OwnerPair, bool) {
                let (mut ob, mut oa, mut ls) = (FxSet::default(), FxSet::default(), false);
                for si in 0..cn {
                    let b = cap_bit(si);
                    if mb & b != 0 {
                        if let Some(sv) = vids[si] {
                            if cf.addr_caps & b != 0 { ob.insert(sv); }
                            if let Some(bs) = st.borrows.get(&sv) { ob.extend(bs.iter().copied()); }
                            if let Some(ab) = st.arena_borrows.get(&sv) { oa.extend(ab.iter().copied()); }
                        }
                        ls |= loc_src[si];
                    }
                    if ma & b != 0 {
                        if let Some(sv) = vids[si] {
                            oa.insert(sv);
                            if let Some(bs) = st.borrows.get(&sv) { oa.extend(bs.iter().copied()); }
                            if let Some(ab) = st.arena_borrows.get(&sv) { oa.extend(ab.iter().copied()); }
                        }
                        ls |= loc_src[si];
                    }
                }
                ((ob, oa), ls)
            };
            for di in 0..cn {
                let (ib, ia) = (cf.indirect_b[di], cf.indirect_a[di]);
                if ib != 0 || ia != 0 {
                    let (own, ls) = gather(ib, ia, st);
                    if ls && esc_dst[di] {
                        self.emit_e122(sc, span, "cannot store reference to local stack variable into dereferenced parameter inside closure (dangling pointer)".into());
                    }
                    if let Some(dv) = vids[di] {
                        let mut tgts = vec![dv];
                        if let Some(bs) = st.borrows.get(&dv) {
                            tgts.extend(bs.iter().copied().filter(|&v| v & SLICE_PARAM == 0 && !super::globals::is_global_owner(v) && !st.inherited.contains(&(dv, v))));
                        }
                        for tv in tgts {
                            let mut o = own.clone(); o.0.remove(&tv); o.1.remove(&tv);
                            st.add_owners(tv, &o);
                            if ls {
                                if tv != dv && (sc.is_esc_param(tv) || st.param_alias.contains(&tv) || st.glob_alias.contains_key(&tv)) {
                                    self.emit_e122(sc, span, "cannot store reference to local stack variable into dereferenced parameter inside closure (dangling pointer)".into());
                                }
                                st.alias.insert(tv);
                            }
                        }
                    }
                }
                let (wb, wa) = (cf.cap_write_b[di], cf.cap_write_a[di]);
                if wb != 0 || wa != 0 {
                    let (mut own, ls) = gather(wb, wa, st);
                    if captures[di].1.is_some() && (0..cn).any(|si| (wb | wa) & cap_bit(si) != 0 && loc_src[si] && captures[si].1.is_none()) {
                        self.emit_e122(sc, span, "cannot store reference to local stack variable into captured outer variable (dangling pointer)".into());
                    }
                    if let Some(dv) = vids[di] {
                        own.0.remove(&dv); own.1.remove(&dv);
                        st.add_owners(dv, &own);
                        if ls { st.alias.insert(dv); }
                    }
                }
            }
        }
        !captures.is_empty()
    }

    pub(super) fn restore_capture_edges(&self, fid: FnId, sc: &SCtx, st: &mut State) {
        restore_capture_edges(self.closure_capture_borrows.get(&fid), &sc.cap_vids, &mut st.borrows);
        restore_capture_edges(self.closure_capture_arena.get(&fid), &sc.cap_vids, &mut st.arena_borrows);
        restore_capture_intra(self.closure_capture_intra.get(&fid), &sc.cap_vids, &mut st.intra);
    }

    fn collect_mut_targets(&self, v: VarId, sc: &SCtx, st: &State, out: &mut FxSet<VarId>) {
        let mut work = vec![v];
        let mut seen = Vec::new();
        let mut i = 0;
        while i < work.len() {
            let cur = work[i];
            i += 1;
            if cur != v { out.insert(cur); }
            let vty = sc.var_ty(cur);
            seen.clear();
            if cur != v && vty != NO_TY && !super::super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), vty, &mut seen) {
                continue;
            }
            if let Some(bs) = st.borrows.get(&cur) {
                for &o in bs {
                    if o != cur && !st.inherited.contains(&(cur, o)) && !work.contains(&o) { work.push(o); }
                }
            }
            for &(src, _, owner, _) in &st.pointers {
                if src == cur && owner != cur && !work.contains(&owner) { work.push(owner); }
            }
        }
    }

    pub(in super::super) fn closure_mut_owners(&self, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> (FxSet<VarId>, FxSet<VarId>) {
        let mut out = (FxSet::default(), FxSet::default());
        let Some(ExprRes::Closure { thunk, captures }) = self.expr_res.get(&id) else { return out };
        let (mc, rc, ac) = sum.closure_cap_flows.get(thunk).map_or((u64::MAX, u64::MAX, u64::MAX), |c| (c.mut_caps, c.rebind_caps, c.arena_caps));
        let fcaps = self.fn_captures.get(thunk);
        let mut seen = Vec::new();
        for (ci, (cn, oci, is_s)) in captures.iter().enumerate() {
            let b = cap_bit(ci);
            let (ind, reb, ar) = (mc & b != 0, rc & b != 0, ac & b != 0);
            if !ind && !reb && !ar { continue; }
            let Some(v) = (if *is_s { sc.self_vid } else if let Some(oc) = *oci { sc.cap_vids.get(oc).copied() } else { sc.lookup(cn) }) else { continue };
            let cty = fcaps.and_then(|c| c.get(ci)).map_or(NO_TY, |x| x.1);
            seen.clear();
            let ext = cty != NO_TY && super::super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), cty, &mut seen);
            if ind || reb {
                out.0.insert(v);
                if ind && ext { self.collect_mut_targets(v, sc, st, &mut out.0); }
            }
            if ar {
                out.1.insert(v);
                if ind && ext { self.collect_mut_targets(v, sc, st, &mut out.1); }
                if let Some(ab) = st.arena_borrows.get(&v) { out.1.extend(ab.iter().copied()); }
            }
        }
        out
    }

    pub(in super::super) fn closure_mutates_owner(&self, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, root: VarId) -> bool {
        let Some(ExprRes::Closure { thunk, captures }) = self.expr_res.get(&id) else { return true };
        let (mc, rc) = sum.closure_cap_flows.get(thunk).map_or((u64::MAX, u64::MAX), |c| (c.mut_caps, c.rebind_caps));
        let fcaps = self.fn_captures.get(thunk);
        let mut seen = Vec::new();
        for (ci, (cn, oci, is_s)) in captures.iter().enumerate() {
            let b = cap_bit(ci);
            let (ind, reb) = (mc & b != 0, rc & b != 0);
            if !ind && !reb { continue; }
            let Some(v) = (if *is_s { sc.self_vid } else if let Some(oc) = *oci { sc.cap_vids.get(oc).copied() } else { sc.lookup(cn) }) else { continue };
            if v == root { return true; }
            if ind {
                let cty = fcaps.and_then(|c| c.get(ci)).map_or(NO_TY, |x| x.1);
                seen.clear();
                if cty != NO_TY && super::super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), cty, &mut seen) {
                    let mut tgts = FxSet::default();
                    self.collect_mut_targets(v, sc, st, &mut tgts);
                    if tgts.contains(&root) { return true; }
                }
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn invalidate_closure_call(
        &mut self, arena: &Arena, callee: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, key: u32, span: Span,
    ) {
        if matches!(arena.get_expr(callee).0, Expr::Lambda { .. }) {
            let (mut_b, mut_a) = self.closure_mut_owners(callee, sum, sc, st);
            for o in mut_b { self.invalidate_owner(sc, st, o, None, key, span); }
            for o in mut_a { self.invalidate_arena_owner(st, o, None, Some(span)); }
            return;
        }
        let callee_vid = self.local_root_vid(arena, callee, sc);
        if let Some(v) = callee_vid {
            if let Some(bs) = st.borrows.get(&v).cloned() {
                for o in bs {
                    if !st.inherited.contains(&(v, o)) {
                        self.invalidate_owner(sc, st, o, callee_vid, key, span);
                        self.invalidate_arena_owner(st, o, callee_vid, Some(span));
                    }
                }
            }
            return;
        }
        let c_own = self.expr_owners(arena, callee, sum, sc, st);
        for own in c_own.0 {
            self.invalidate_owner(sc, st, own, callee_vid, key, span);
            self.invalidate_arena_owner(st, own, callee_vid, Some(span));
        }
        for aown in c_own.1 { self.invalidate_arena_owner(st, aown, callee_vid, Some(span)); }
    }

    pub(in super::super) fn invalidate_lambda_target(&mut self, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, key: u32, span: Span) {
        let (mut_b, _) = self.closure_mut_owners(id, sum, sc, st);
        if !mut_b.is_empty() { st.invalidate_param_views(None, Some(span)); }
        for o in mut_b { self.invalidate_field(sc, st, (o, None), None, key, span, None, false, None); }
    }

    pub(in super::super) fn invalidate_closure_arena(
        &self, arena: &Arena, target: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State, span: Span,
    ) -> bool {
        if matches!(arena.get_expr(target).0, Expr::Lambda { .. }) {
            let (_, mut_a) = self.closure_mut_owners(target, sum, sc, st);
            for o in mut_a { self.invalidate_arena_owner(st, o, None, Some(span)); }
            return true;
        }
        if self.is_ty(target, |t| matches!(t, Ty::Closure { .. })) && let Some(v) = self.local_root_vid(arena, target, sc) {
            if !st.intra.is_empty() { self.intra_invalidate_target(arena, target, true, sum, sc, st, span); }
            if let Some(bs) = st.borrows.get(&v).cloned() {
                for o in bs {
                    if !st.inherited.contains(&(v, o)) { self.invalidate_arena_owner(st, o, Some(v), Some(span)); }
                }
            }
            return true;
        }
        false
    }

    /// Taint or reject a local reference stored into a closure's mutable captures.
    pub(in super::super) fn taint_closure_escape(&mut self, arena: &Arena, target: ExprId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) -> bool {
        if let Some(ExprRes::Closure { thunk, captures }) = self.expr_res.get(&target).cloned() {
            let (mc, rc) = sum.closure_cap_flows.get(&thunk).map_or((u64::MAX, u64::MAX), |c| (c.mut_caps, c.rebind_caps));
            for (ci, (cn, oci, is_s)) in captures.iter().enumerate() {
                let (ind, reb) = (mc & cap_bit(ci) != 0, rc & cap_bit(ci) != 0);
                if !ind && !reb { continue; }
                if *is_s { self.emit_e122(sc, span, "cannot store reference to local stack variable into receiver field (dangling pointer)".into()); }
                else if oci.is_some() { self.emit_e122(sc, span, "cannot store reference to local stack variable into captured outer variable (dangling pointer)".into()); }
                else if let Some(v) = sc.lookup(cn) {
                    if ind { self.taint_closure_vid(v, span, sc, st, true); }
                    if reb { st.alias.insert(v); }
                }
            }
            return true;
        }
        if !self.is_ty(target, |t| matches!(t, Ty::Closure { .. })) { return false; }
        if let Some(kind) = self.escape_store_target(arena, target, sum, sc, st, true) {
            self.emit_e122(sc, span, format!("cannot store reference to local stack variable into {kind} (dangling pointer)"));
        } else if let Some(r) = self.local_root_vid(arena, target, sc) {
            st.alias.insert(r);
            let direct: Vec<VarId> = st.borrows.get(&r).into_iter().flat_map(|bs| bs.iter().copied())
                .filter(|&o| o != r && o & SLICE_PARAM == 0 && !super::globals::is_global_owner(o) && !st.inherited.contains(&(r, o)))
                .collect();
            for o in direct { self.taint_closure_vid(o, span, sc, st, false); }
        } else if let Some(kind) = self.taint_local_targets(arena, target, sum, sc, st) {
            self.emit_e122(sc, span, format!("cannot store reference to local stack variable into {kind} (dangling pointer)"));
        }
        true
    }

    fn taint_closure_vid(&mut self, v: VarId, span: Span, sc: &mut SCtx, st: &mut State, follow: bool) {
        let mut work = vec![v];
        let mut i = 0;
        while i < work.len() {
            let cur = work[i];
            if sc.is_esc_param(cur) || st.param_alias.contains(&cur) {
                self.emit_e122(sc, span, "cannot store reference to local stack variable into dereferenced parameter (dangling pointer)".into());
            } else if st.glob_alias.contains_key(&cur) {
                self.emit_e122(sc, span, "cannot store reference to local stack variable into global variable (dangling pointer)".into());
            } else {
                st.alias.insert(cur);
                let vty = sc.var_ty(cur);
                let writable = vty == NO_TY || self.is_writable_field(vty);
                if (follow && i == 0) || writable {
                    let mut had_ptr = false;
                    for &(src, _, owner, _) in &st.pointers {
                        if src == cur && owner != cur && !st.inherited.contains(&(cur, owner)) { had_ptr = true; if !work.contains(&owner) { work.push(owner); } }
                    }
                    if !had_ptr && ((follow && i == 0) || (vty != NO_TY && matches!(self.types.get(vty), Ty::Ptr { inner, is_const: false } if matches!(self.types.get(*inner), Ty::Ptr { .. }))))
                        && let Some(bs) = st.borrows.get(&cur)
                    {
                        for &o in bs {
                            if o != cur && o & SLICE_PARAM == 0 && !super::globals::is_global_owner(o) && !st.inherited.contains(&(cur, o)) && !work.contains(&o) {
                                work.push(o);
                            }
                        }
                    }
                }
            }
            i += 1;
        }
    }

    pub(in super::super) fn collect_lambda_wrapper(&self, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, through: &mut Vec<VarId>) -> bool {
        if !matches!(self.expr_res.get(&id), Some(ExprRes::Closure { .. })) { return false; }
        let (mut_b, _) = self.closure_mut_owners(id, sum, sc, st);
        for v in mut_b {
            if v & (SLICE_PARAM | ROW_TABLE) == 0 && !super::globals::is_global_owner(v) && !through.contains(&v) { through.push(v); }
        }
        true
    }

    pub(in super::super) fn check_shared_lock_callback(&mut self, arena: &Arena, id: ExprId, func: FnId, args: &[CallArg], sum: &SafetySummaries, sc: &mut SCtx) {
        if sc.in_trust || args.is_empty() { return; }
        let sig = &self.fns[func.0 as usize];
        let Some(sid) = sig.recv else { return };
        let base = sig.name.split('$').next().unwrap_or(&sig.name);
        if !matches!(base, "with" | "with_mut" | "mutate" | "wait_while") { return; }
        let Some((om, on, _)) = &self.types.structs[sid.0 as usize].generic_origin else { return };
        if !is_par_mod(self.mod_meta(), *om) || on != "SharedLock" { return; }
        let cb = args[0].value;
        let thunk_escapes = |fid: FnId, is_fn: bool| {
            let mask = if is_fn { !1 } else { !3 };
            sum.fn_stores_global.get(fid.0 as usize).is_some_and(|&g| g & mask != 0)
                || (!is_fn && sum.closure_cap_flows.get(&fid).is_some_and(|cf| cf.param_to_cap))
        };
        let escapes = match self.expr_res.get(&cb) {
            Some(&ExprRes::Closure { thunk, .. }) => thunk_escapes(thunk, false),
            Some(&ExprRes::FnVal(fid)) => thunk_escapes(fid, true),
            _ => if let Ty::Closure { params, ret, .. } = self.types.get(self.expr_ty[cb.0 as usize]) {
                self.expr_res.values().any(|r| match *r {
                    ExprRes::Closure { thunk, .. } => {
                        let s = &self.fns[thunk.0 as usize];
                        !s.fallible && s.errs.is_empty() && s.recv.is_none() && s.ret == *ret
                            && s.params.len() == params.len() + 1
                            && s.params[1..].iter().zip(params).all(|((_, pt, _), p)| pt == p)
                            && thunk_escapes(thunk, false)
                    }
                    ExprRes::FnVal(fid) => {
                        let s = &self.fns[fid.0 as usize];
                        !s.fallible && s.errs.is_empty() && s.recv.is_none() && s.ret == *ret
                            && s.params.len() == params.len()
                            && s.params.iter().zip(params).all(|((_, pt, _), p)| pt == p)
                            && thunk_escapes(fid, true)
                    }
                    _ => false,
                })
            } else { false },
        };
        if escapes && sc.seen_e130.insert(id.0) {
            self.diags.error("E130", arena.get_expr(id).1, "cannot escape reference borrowed from SharedLock callback");
            self.diags.items.last_mut().unwrap().origin = Some(crate::span::EffectOrigin {
                span: arena.get_expr(cb).1,
                reason: "Read the value or make an owned copy inside this callback.".into(),
                chain: Vec::new(),
            });
        }
    }
}
