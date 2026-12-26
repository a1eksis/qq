//! Track which callee summaries were read by the last analysis of each body.
use super::collect::Checker;
use super::fx::*;
use super::safety_sum::*;
use super::safety_util::*;
use super::*;
use std::cell::RefCell;

pub(super) struct FlowCache {
    clock: u64,
    changed: Vec<u64>,
    checked: Vec<u64>,
    reads: Vec<RefCell<Vec<u32>>>,
    callbacks: Vec<Box<[u64]>>,
    pending: RefCell<Vec<u64>>,
}

#[derive(Clone, Copy)]
pub(super) struct FlowInputs<'a> {
    borrows: &'a [u64],
    pub owning: &'a [bool],
    reads: &'a RefCell<Vec<u32>>,
    callbacks: &'a [Box<[u64]>],
    pending: &'a RefCell<Vec<u64>>,
}

impl FlowCache {
    pub(super) fn new(n: usize) -> Self {
        Self { clock: 0, changed: vec![0; n + 1], checked: vec![0; n], reads: vec![RefCell::default(); n],
            callbacks: Vec::new(), pending: RefCell::default() }
    }

    pub(super) fn begin<'a>(&'a mut self, i: usize, borrows: &'a [u64], owning: &'a [bool], first: bool) -> Option<FlowInputs<'a>> {
        let reads = &mut self.reads[i];
        if !first && reads.get_mut().iter().all(|&f| self.changed[f as usize] <= self.checked[i]) { return None; }
        // Snapshot before evaluating a recursive call so a change to itself invalidates the body.
        self.checked[i] = self.clock;
        reads.get_mut().clear();
        Some(FlowInputs { borrows, owning, reads, callbacks: &self.callbacks, pending: &self.pending })
    }

    fn finish_callbacks(&mut self, fi: usize) -> bool {
        let Some(row) = self.callbacks.get_mut(fi) else { return false };
        let pending = self.pending.get_mut();
        let changed = **row != **pending;
        if changed { *row = Box::from(pending.as_slice()); }
        pending.clear();
        changed
    }

    pub(super) fn changed(&mut self, i: usize) {
        self.clock += 1;
        self.changed[i] = self.clock;
    }

    // Only flows consulting an indirect call's global-store mask observe this extra slot.
    pub(super) fn update_globals(&mut self, masks: &mut FxMap<TyId, u64>, next: FxMap<TyId, u64>) {
        if *masks != next {
            self.changed(self.reads.len());
            *masks = next;
        }
    }
}

impl FlowInputs<'_> {
    // Rows map a callback parameter to the views it receives. Only the
    // concrete OwnedFn conversion needs to allow for unseen callers here.
    pub(super) fn invoke(self, mut callbacks: u64, args: u64) {
        if callbacks == 0 || args == 0 || self.callbacks.is_empty() { return; }
        let mut row = self.pending.borrow_mut();
        while callbacks != 0 {
            let i = callbacks.trailing_zeros() as usize;
            callbacks &= callbacks - 1;
            if row.len() <= i { row.resize(i + 1, 0); }
            row[i] |= args;
        }
    }

    pub(super) fn forward(self, fi: usize, slots: &[u64; 64]) {
        let Some(row) = self.callbacks.get(fi) else { return };
        for (i, mut args) in row.iter().copied().enumerate() {
            let mut sources = 0;
            while args != 0 {
                sources |= slots[args.trailing_zeros() as usize];
                args &= args - 1;
            }
            self.invoke(slots[i], sources);
        }
    }

    pub(super) fn observe(self, i: usize) {
        let mut reads = self.reads.borrow_mut();
        if reads.last() != Some(&(i as u32)) { reads.push(i as u32); }
    }

    pub(super) fn global_mask(self, masks: &FxMap<TyId, u64>, ty: TyId) -> u64 {
        self.observe(self.borrows.len());
        masks.get(&ty).copied().unwrap_or(u64::MAX)
    }

    pub(super) fn return_mask(self, i: usize) -> u64 {
        self.observe(i);
        self.borrows[i]
    }
}

impl Checker<'_> {
    // Standard ownership-transferring calls return a fresh owned value. When
    // `require_send` is true, Send excludes borrowed payloads so the result
    // carries no borrows from the receiver.
    pub(super) fn std_owned_transfer(&self, s: &FnSig, require_send: bool) -> bool {
        if s.ret == NO_TY || s.ret == self.types.error { return false; }
        let m = self.mod_meta();
        let send_ok = |ty: TyId| !require_send || is_send_ty(&self.types, m, ty, &mut Vec::new());
        if s.recv.is_none() {
            if s.name.split('$').next() == Some("new") && s.params.len() == 1 && std_short_name(m, s.module) == Some("box") {
                return super::safety::thread::box_elem(&self.types, m, s.ret) == Some(s.params[0].1) && send_ok(s.params[0].1);
            }
            if !matches!(s.name.split('$').next(), Some("into_inner" | "sync_into_inner"))
                || s.params.len() != 1 || std_short_name(m, s.module) != Some("cell") { return false; }
            let Ty::Struct(sid) = *self.types.get(s.params[0].1) else { return false };
            let want = if s.name.starts_with("sync_") { "SyncCell" } else { "Cell" };
            return super::safety::thread::cell_generic_elem(&self.types, m, sid, want) == Some(s.ret) && send_ok(s.ret);
        }
        let Some(sid) = s.recv else { return false };
        if !matches!(s.name.as_str(), "pop" | "swap_remove" | "clone" | "take" | "take_live" | "get" | "replace" | "into_iter" | "next") { return false; }
        if s.name == "take" && s.params.is_empty() && self.is_str_buf(sid) && self.types.structs[sid.0 as usize].module == s.module {
            return self.types.get(s.ret) == &Ty::Struct(sid);
        }
        let Some((module, name, args)) = &self.types.structs[sid.0 as usize].generic_origin else { return false };
        if *module != s.module { return false; }
        let sm = std_short_name(m, *module);
        if sm == Some("map") && name == "Map" && s.name == "into_iter" && s.params.is_empty() {
            if let [k, v] = args.as_slice() && let Ty::Struct(rsid) = *self.types.get(s.ret)
                && let Some((rm, rn, rargs)) = &self.types.structs[rsid.0 as usize].generic_origin
                && rn == "MapIntoIter" && std_short_name(m, *rm) == Some("map_iter") && rargs.as_slice() == [*k, *v]
            {
                return send_ok(*k) && send_ok(*v);
            }
            return false;
        }
        if sm == Some("map_iter") && name == "MapIntoIter" && s.name == "next" && s.params.is_empty() {
            if let [k, v] = args.as_slice() && let Ty::Opt(inner) = *self.types.get(s.ret)
                && let Ty::Struct(tsid) = *self.types.get(inner)
            {
                let ts = &self.types.structs[tsid.0 as usize];
                if ts.name.starts_with("__tup$") && ts.fields.len() == 2
                    && ts.fields[0].ty == *k && ts.fields[1].ty == *v
                {
                    return send_ok(*k) && send_ok(*v);
                }
            }
            return false;
        }
        let [elem] = args.as_slice() else { return false };
        if *elem == NO_TY || *elem == self.types.error { return false; }
        let ok = match s.name.as_str() {
            "get" => require_send && name == "Cell" && sm == Some("cell") && s.params.is_empty() && s.ret == *elem,
            "replace" => matches!((sm, name.as_str()), (Some("cell"), "Cell") | (Some("box"), "Box")) && s.params.len() == 1 && s.ret == *elem,
            "take" | "take_live" if name == "Uninit" => sm == Some("mem") && s.params.is_empty() && s.ret == *elem,
            "take" if name == "Box" => sm == Some("box") && s.params.is_empty() && s.ret == *elem,
            "take" => name == "Vec" && sm == Some("vec") && s.params.is_empty() && self.types.get(s.ret) == &Ty::Struct(sid),
            "clone" => matches!(name.as_str(), "Shared" | "SharedLock" | "OneShot") && sm == Some("par")
                && s.params.is_empty() && !s.fallible && s.errs.is_empty() && self.types.get(s.ret) == &Ty::Struct(sid),
            "next" => name == "VecIntoIter" && sm == Some("vec") && s.params.is_empty() && self.types.get(s.ret) == &Ty::Opt(*elem),
            "into_iter" => name == "Vec" && sm == Some("vec") && s.params.is_empty()
                && matches!(self.types.get(s.ret), Ty::Struct(rsid) if self.types.structs[rsid.0 as usize].generic_origin.as_ref().is_some_and(|(rm, rn, ra)|
                    *rm == *module && rn == "VecIntoIter" && ra.as_slice() == [*elem])),
            "pop" => name == "Vec" && sm == Some("vec") && s.params.is_empty() && self.types.get(s.ret) == &Ty::Opt(*elem),
            "swap_remove" => name == "Vec" && sm == Some("vec") && s.params.len() == 1 && s.ret == *elem,
            _ => false,
        };
        ok && send_ok(*elem)
    }

    pub(super) fn compute_summaries(&self, arena: &Arena) -> SafetySummaries {
        let mut owning = self.direct_owners();
        let (non_copy, is_ar, has_ar) = self.propagate_type_flags(&mut owning);
        let nf = self.fns.len();
        let mut backing = vec![0; nf];
        let mut seen = Vec::new();
        let esc_ret: Vec<bool> = self.fns.iter().map(|s| {
            seen.clear();
            is_escape_ty(&self.types, s.ret, &mut seen) && !self.std_owned_transfer(s, true)
        }).collect();
        let (mut ret_b, mut ret_a, mut st_m, mut st_ma) = (vec![0u64; nf], vec![0u64; nf], vec![Box::<[u64]>::default(); nf], vec![Box::<[u64]>::default(); nf]);
        let (mut st_g, mut cl_a, mut cl_p, mut mp_a, mut am_a) = (vec![0u64; nf], vec![0u64; nf], vec![0u64; nf], vec![0u64; nf], vec![0u64; nf]);
        let (mut conv_f, mut fg_dirty, mut fg_map, mut fe_map) = (false, true, FxMap::default(), FxMap::default());
        let mut cache = FlowCache::new(nf);
        if !self.erased.bounds.is_empty() { cache.callbacks.resize(nf, Box::default()); }
        for pass in 0..64 {
            if std::mem::take(&mut fg_dirty) {
                let mut next_fe = FxMap::default();
                let next_fg = self.compute_fnptr_glob(&st_g, |ty, f, shift| {
                    if matches!(self.types.get(ty), Ty::Closure { .. }) {
                        let e = next_fe.entry(ty).or_insert(0);
                        if shift == 1 {
                            let row = st_m[f.0 as usize].get(1).copied().unwrap_or(0) | st_ma[f.0 as usize].get(1).copied().unwrap_or(0);
                            *e |= if row == u64::MAX { u64::MAX } else { row >> 1 };
                        }
                    }
                });
                for (&ty, &g) in &next_fg {
                    if matches!(self.types.get(ty), Ty::Closure { .. }) { next_fe.entry(ty).or_insert(if g == 0 { 0 } else { u64::MAX }); }
                }
                cache.update_globals(&mut fg_map, next_fg);
                cache.update_globals(&mut fe_map, next_fe);
            }
            let mut ch = false;
            for (fid, _, _, _, body) in &self.fn_bodies {
                let fi = fid.0 as usize;
                let Some(rb) = cache.begin(fi, &ret_b, &owning, pass == 0) else { continue };
                let (m, ma, mut sm, mut sma, mut sg, cl, cp, mp, am, bm) = self.compute_fn_flow(arena, fi, body, rb, &ret_a, &st_m, &st_ma, &st_g, &cl_a, &cl_p, &mp_a, &am_a, &backing, &is_ar, &has_ar, &fg_map, &fe_map, &mut seen);
                let (mut rm, mut ra) = if esc_ret[fi] { (m, ma) } else { (0, 0) };
                let mut mp = mp;
                if self.fns[fi].recv.is_some_and(|s| self.types.structs[s.0 as usize].erased_signature.is_some()) {
                    // Every pack site rules out references to the environment escaping.
                    // Dispatch still borrows it exclusively, even without a local target.
                    mp |= 1;
                    sg &= !1;
                    rm &= !1;
                    ra &= !1;
                    for row in sm[1..].iter_mut().chain(&mut sma[1..]) { *row &= !1; }
                }
                // The scratch matrix always has 64 rows. Most final summaries need none.
                let n = sm.iter().rposition(|r| *r != 0).map_or(0, |i| i + 1);
                let na = sma.iter().rposition(|r| *r != 0).map_or(0, |i| i + 1);
                let (stored, stored_a) = (sm[..n] != *st_m[fi], sma[..na] != *st_ma[fi]);
                if cache.finish_callbacks(fi) || rm != ret_b[fi] || ra != ret_a[fi] || stored || stored_a || sg != st_g[fi] || cl != cl_a[fi] || cp != cl_p[fi] || mp != mp_a[fi] || am != am_a[fi] || bm != backing[fi] {
                    cache.changed(fi);
                    backing[fi] = bm;
                    fg_dirty |= sg != st_g[fi] || stored || stored_a;
                    if stored { st_m[fi] = Box::from(&sm[..n]); }
                    if stored_a { st_ma[fi] = Box::from(&sma[..na]); }
                    (ret_b[fi], ret_a[fi], st_g[fi], cl_a[fi], cl_p[fi], mp_a[fi], am_a[fi], ch) = (rm, ra, sg, cl, cp, mp, am, true);
                }
            }
            if !ch { conv_f = true; break; }
        }
        let closure_cap_flows = if conv_f {
            self.compute_closure_cap_flows(arena, &owning, &ret_b, &ret_a, &st_m, &st_ma, &st_g, &cl_a, &cl_p, &mp_a, &am_a, &backing, &is_ar, &has_ar, &fg_map, &fe_map)
        } else { FxMap::default() };
        let mut st_ao = vec![Box::<[u64]>::default(); nf];
        if !conv_f {
            for v in [&mut backing, &mut ret_b, &mut st_g, &mut cl_a, &mut cl_p, &mut mp_a, &mut am_a] { v.fill(u64::MAX); }
            ret_a.fill(0);
            st_m.fill(Box::new([u64::MAX; 64]));
        } else {
            for (fi, (rm, ra)) in st_m.iter().zip(&st_ma).enumerate() {
                if ra.is_empty() { continue; }
                let mut rows: Vec<u64> = ra.iter().enumerate().map(|(d, &a)| a & !rm.get(d).copied().unwrap_or(0)).collect();
                while rows.last() == Some(&0) { rows.pop(); }
                if !rows.is_empty() { st_ao[fi] = rows.into_boxed_slice(); }
            }
            super::safety::lambda_flow::merge_store_mats(&mut st_m, &st_ma);
        }
        let iface_summary = self.compute_iface_summaries(&cl_a, &st_g, &st_m);
        let mut fnptr_stores = FxMap::default();
        fg_map = self.compute_fnptr_glob(&st_g, |ty, f, shift| {
            super::safety_arena::merge_stores(fnptr_stores.entry(ty).or_default(), &st_m[f.0 as usize], shift);
        });
        let receiver_write = self.fns.iter().zip(&mp_a).map(|(s, &m)| {
            if (s.recv.is_some() || s.recv_enum.is_some()) && m & 1 != 0 { ReceiverWrite::Other } else { ReceiverWrite::None }
        }).collect();
        let indirect_close = cl_p.iter().zip(&self.fns).any(|(&bits, f)| bits & 1 != 0 && f.name == "close");
        let mut sum = SafetySummaries {
            indirect_close,
            owning, non_copy, is_ar, has_ar, fn_must_close_arg: vec![0; nf], receiver_write, fn_self_export: vec![!conv_f; nf], fn_ret_borrows: ret_b, fn_ret_arena: ret_a,
            fn_callback_args: cache.callbacks,
            fn_stores_arg: st_m, fn_stores_arena: st_ao, fn_stores_global: st_g, fn_closes_arg: cl_a, fn_closes_ptr: cl_p, fn_mutates_param: mp_a,
            fn_arena_mut: am_a, fn_backing_mut: backing, iface_summary, fnptr_stores, fnptr_glob: fg_map, closure_cap_flows,
            globals: Default::default(), self_stores: Default::default(), intra: Default::default(),
        };
        if conv_f {
            self.compute_must_close_args(arena, &mut sum);
            self.classify_receivers(arena, &mut sum);
            self.compute_self_exports(arena, &mut sum);
        }
        sum.globals = self.compute_global_summaries(arena, &sum, &esc_ret);
        sum.self_stores = self.compute_self_store_summaries(arena, &sum);
        sum.intra = self.compute_intra_summaries(arena, &sum);
        sum
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn compute_fn_flow(&self, arena: &Arena, fi: usize, body: &[StmtId], rb: FlowInputs<'_>, ra: &[u64], sm: &[Box<[u64]>], sm_a: &[Box<[u64]>], sg: &[u64], cl: &[u64], clp: &[u64], mp: &[u64], am: &[u64], bm: &[u64], is_ar: &[bool], has_ar: &[bool], fg: &FxMap<TyId, u64>, fe: &FxMap<TyId, u64>, seen: &mut Vec<TyId>) -> (u64, u64, StoreMat, StoreMat, u64, u64, u64, u64, u64, u64) {
        let (mut env, mut direct, mut all_params, mut record_vec) = (FxMap::default(), FxMap::default(), 0u64, 0u64);
        let sig = &self.fns[fi];
        if self.drops.helpers.contains_key(&sig.id) {
            // drop_val supplies its target in receiver slot 0, including for arrays and optionals.
            for &(i, _, _) in &self.eff_callees[fi] { rb.observe(i); }
            let inherited = |m: &[u64]| u64::from(self.eff_callees[fi].iter().any(|&(i, _, _)| m[i] & 1 != 0));
            return (0, 0, [0; 64], [0; 64], inherited(sg), 1, inherited(clp), 1, inherited(am), inherited(bm));
        }
        let has_r = sig.recv.is_some() || sig.recv_enum.is_some();
        let mut mut_slots = u64::from(has_r);
        if has_r { env.insert("self".into(), (1, 0)); direct.insert("self".into(), 1); all_params |= 1; }
        for (i, (pn, pt, _)) in sig.params.iter().enumerate() {
            // Slot 0 is self. Very wide calls share the last slot conservatively.
            let bit = 1u64 << (i + 1).min(63);
            seen.clear();
            if is_escape_ty(&self.types, *pt, seen) { env.insert(pn.clone(), (bit, 0)); all_params |= bit; }
            seen.clear();
            let has_mut = contains_mut_ptr(&self.types, *pt, seen);
            if has_mut || super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), *pt, &mut Vec::new()) { mut_slots |= bit; }
            if has_mut || matches!(self.types.get(*pt), Ty::Ptr { .. }) {
                direct.insert(pn.clone(), bit); all_params |= bit;
                if self.record_vector(*pt) { record_vec |= bit; }
            }
        }
        let has_alloc = has_r && ((sig.declared_effects.0 | sig.inferred_effects.0) & Effects::ALLOC.0 != 0);
        let ic = u64::from(has_r && sig.name == "close" && sig.params.is_empty());
        let uninit_drop = self.is_uninit_method(sig.id, "drop_in_place") || self.is_uninit_method(sig.id, "drop_live");
        let uninit_mut = u64::from(uninit_drop || self.is_uninit_method(sig.id, "take") || self.is_uninit_method(sig.id, "take_live") || self.is_uninit_method(sig.id, "as_ptr"));
        let init_am = u64::from(ic != 0 && sig.recv.is_some_and(|s| has_ar.get(s.0 as usize).copied().unwrap_or(false)));
        let mut fl = FlowCtx {
            rb, ra, sm, sm_a, sg, cl, clp, mp, am, bm, is_ar, has_ar, fg, fe, env, direct,
            pts: FxMap::default(), glob_locals: FxSet::default(), field_ptrs: FxSet::default(),
            interior_ptrs: FxSet::default(), non_interior_ptrs: FxSet::default(),
            cap_env: Vec::new(), cap_dir: Vec::new(), cap_glob: Vec::new(), cap_write_b: Vec::new(), cap_write_a: Vec::new(),
            record: None, ret_ty: sig.ret, addr_caps: 0, cap_mut: 0, in_lambda: false,
            all_params, mut_slots, record_vec, has_alloc, in_trust: false, in_arena_trust: false,
            ret: 0, ret_a: 0, store: [0; 64], store_a: [0; 64], glob: 0, close: ic, close_p: 0, ret_close: 0,
            mut_p: ic | uninit_mut, ar_m: init_am, backing_m: 0,
        };
        if !self.drops.implicit.by_site.is_empty() {
            for (pi, (name, _, _)) in sig.params.iter().enumerate() {
                if let Some(&(mask, _)) = fl.env.get(name) {
                    self.flow_drop(&mut fl, super::implicit::Binding::Param(sig.id, pi), mask);
                }
            }
        }
        self.stmts_flow(arena, body, &mut fl, true);
        if uninit_drop { fl.close &= !1; fl.ret_close &= !1; }
        // Box owns its pointee. Only the element's cleanup can close a borrow.
        if ic != 0 && fl.close_p & 1 != 0 && let Some(sid) = sig.recv
            && let Some((module, name, args)) = &self.types.structs[sid.0 as usize].generic_origin
            && name == "Box" && *module == sig.module && std_short_name(self.mod_meta(), *module) == Some("box")
            && let [elem] = args.as_slice() && let Some(child) = self.known_close_fn(*elem)
        {
            rb.observe(child.0 as usize);
            fl.close_p &= !1 | clp[child.0 as usize];
        }
        let cell_swap = self.cell_method_elem(sig.id, "Cell", "swap");
        let cell_elem = cell_swap.or_else(|| self.cell_method_elem(sig.id, "Cell", "set")).or_else(|| self.cell_method_elem(sig.id, "Cell", "replace"));
        if let Some(et) = cell_elem {
            let m = if cell_swap.is_some() { 3u64 } else { 1u64 };
            fl.mut_p &= !(m & !fl.close_p); fl.ar_m &= !m; fl.backing_m &= !m;
            if is_send_ty(&self.types, self.mod_meta(), et, &mut Vec::new()) { fl.store = [0; 64]; fl.store_a = [0; 64]; }
        }
        for d in 0..64 { if fl.mut_slots & (1u64 << d) == 0 { fl.store[d] = 0; fl.store_a[d] = 0; } }
        (fl.ret, fl.ret_a, fl.store, fl.store_a, fl.glob, fl.close | fl.ret_close, fl.close_p, fl.mut_p, fl.ar_m, fl.backing_m)
    }
}
