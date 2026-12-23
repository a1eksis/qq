//! Per-closure capture-to-capture borrow, arena, and stack-escape analysis ([C-3], [C-4]).
use super::*;
use super::super::safety_cache::FlowCache;

#[derive(Clone, Default)]
pub(in super::super) struct ClosureCapFlow {
    pub cap_write_b: Vec<u64>,
    pub cap_write_a: Vec<u64>,
    pub indirect_b: Vec<u64>,
    pub indirect_a: Vec<u64>,
    pub addr_caps: u64,
    pub glob_src: u64,
    pub param_src: u64,
}

#[inline]
pub(in super::super) fn cap_bit(ci: usize) -> u64 { 1u64 << ci.min(62) }

impl Checker<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn compute_closure_cap_flows(
        &self, arena: &Arena, owning: &[bool], ret_b: &[u64], ret_a: &[u64], st_m: &[Box<[u64]>], st_ma: &[Box<[u64]>],
        st_g: &[u64], cl_a: &[u64], cl_p: &[u64], mp_a: &[u64], am_a: &[u64], backing: &[u64],
        is_ar: &[bool], has_ar: &[bool], fg_map: &FxMap<TyId, u64>,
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
                is_ar, has_ar, fg: fg_map, env, direct, pts: FxMap::default(), glob_locals: FxSet::default(), field_ptrs: FxSet::default(), interior_ptrs: FxSet::default(), non_interior_ptrs: FxSet::default(),
                cap_env, cap_dir, cap_glob: vec![false; cn], cap_write_b: vec![0; cn], cap_write_a: vec![0; cn],
                record: None, ret_ty: self.fns[fid.0 as usize].ret, addr_caps: 0, in_lambda: true, all_params: if cn >= 63 { u64::MAX } else { (1u64 << cn) - 1 },
                mut_slots: u64::MAX, record_vec: 0, has_alloc: false, in_trust: false, in_arena_trust: false,
                ret: 0, ret_a: 0, store: [0; 64], store_a: [0; 64], glob: 0, close: 0, close_p: 0, ret_close: 0, mut_p: 0, ar_m: 0, backing_m: 0,
            };
            self.stmts_flow(arena, body, &mut fl, true);
            out.insert(*fid, ClosureCapFlow {
                cap_write_b: fl.cap_write_b.iter().map(|&m| m & pm).collect(),
                cap_write_a: fl.cap_write_a.iter().map(|&m| m & pm).collect(),
                indirect_b: (0..cn).map(|i| fl.store[i.min(62)] & pm).collect(),
                indirect_a: (0..cn).map(|i| fl.store_a[i.min(62)] & pm).collect(),
                addr_caps: fl.addr_caps & pm,
                glob_src: fl.glob & pm,
                param_src: if cn < 63 { (fl.store[63] | fl.store_a[63]) & pm } else { 0 },
            });
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn safety_lambda(&mut self, arena: &Arena, id: ExprId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) -> bool {
        let Some(ExprRes::Closure { thunk, captures }) = self.expr_res.get(&id).cloned() else { return false };
        for (ci, (cn, outer, is_s)) in captures.iter().enumerate() {
            if !is_s && outer.is_none() && let Some(v) = sc.lookup(cn) {
                // Captures share the local's address, including callbacks created before a split.
                let ty = self.fn_captures.get(&thunk).and_then(|c| c.get(ci)).map_or(NO_TY, |x| x.1);
                self.take_local_address(sc, st, v, ty);
                if st.closed.contains(&v) { self.emit_e123(sc, id, span, format!("closure captures closed/freed variable '{cn}'")); }
                else if st.moved.contains(&v) { self.emit_e123(sc, id, span, format!("closure captures moved owning value '{cn}'")); }
                else if let Some(&(own, mutation)) = st.invalidated.get(&v) {
                    let msg = Self::invalidation_msg(sc.name_of(own), Some(format_args!("use of '{cn}'")));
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
                    sc.params.get(&v) == Some(&true) || st.param_alias.contains(&v) || st.glob_alias.contains_key(&v)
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
                                if tv != dv && (sc.params.get(&tv) == Some(&true) || st.param_alias.contains(&tv) || st.glob_alias.contains_key(&tv)) {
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
}
