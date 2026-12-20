use super::collect::Checker;
use super::fx::*;
use super::safety_cache::{FlowCache, FlowInputs};
pub(super) use super::safety_arena::{ReceiverWrite, SafetySummaries, StoreMat};
use super::safety_util::*;
use super::*;

pub(super) struct FlowCtx<'a> {
    pub rb: FlowInputs<'a>, pub ra: &'a [u64], pub sm: &'a [Box<[u64]>], pub sm_a: &'a [Box<[u64]>], pub sg: &'a [u64], pub cl: &'a [u64], pub clp: &'a [u64], pub mp: &'a [u64], pub am: &'a [u64], pub bm: &'a [u64],
    pub is_ar: &'a [bool], pub has_ar: &'a [bool], pub fg: &'a FxMap<TyId, u64>,
    pub env: FxMap<String, (u64, u64)>, pub direct: FxMap<String, u64>, pub pts: FxMap<String, FxSet<String>>, pub glob_locals: FxSet<String>,
    pub cap_env: Vec<(u64, u64)>, pub cap_dir: Vec<u64>, pub cap_glob: Vec<bool>, pub cap_write_b: Vec<u64>, pub cap_write_a: Vec<u64>, pub addr_caps: u64, pub in_lambda: bool,
    pub all_params: u64, pub mut_slots: u64, pub record_vec: u64, pub has_alloc: bool, pub in_trust: bool, pub in_arena_trust: bool,
    pub ret: u64, pub ret_a: u64, pub store: StoreMat, pub store_a: StoreMat, pub glob: u64, pub close: u64, pub close_p: u64, pub ret_close: u64, pub mut_p: u64, pub ar_m: u64, pub backing_m: u64,
}

#[inline] fn or_pair(a: (u64, u64), b: (u64, u64)) -> (u64, u64) { (a.0 | b.0, a.1 | b.1) }
#[inline] fn add_env(env: &mut FxMap<String, (u64, u64)>, name: &str, v: (u64, u64)) {
    if v != (0, 0) { let e = env.entry(name.to_string()).or_default(); (e.0, e.1) = (e.0 | v.0, e.1 | v.1); }
}
#[inline] fn promote_arena(fl: &FlowCtx<'_>, v: (u64, u64)) -> (u64, u64) { if fl.in_arena_trust && fl.has_alloc && v.0 & 1 != 0 { (v.0 & !1, v.1 | 1) } else { v } }
fn expand_store(store: &mut StoreMat, mut d: u64, vm: u64) {
    while d != 0 { let i = d.trailing_zeros() as usize; d &= d - 1; store[i] |= vm; }
}

impl Checker<'_> {
    pub(super) fn compute_summaries(&self, arena: &Arena) -> SafetySummaries {
        let mut owning = self.direct_owners();
        let (is_ar, has_ar) = self.propagate_type_flags(&mut owning);
        let nf = self.fns.len();
        let mut backing = vec![0; nf];
        let mut seen = Vec::new();
        let esc_ret: Vec<bool> = self.fns.iter().map(|s| { seen.clear(); is_escape_ty(&self.types, s.ret, &mut seen) }).collect();
        let (mut ret_b, mut ret_a, mut st_m, mut st_ma) = (vec![0u64; nf], vec![0u64; nf], vec![Box::<[u64]>::default(); nf], vec![Box::<[u64]>::default(); nf]);
        let (mut st_g, mut cl_a, mut cl_p, mut mp_a, mut am_a) = (vec![0u64; nf], vec![0u64; nf], vec![0u64; nf], vec![0u64; nf], vec![0u64; nf]);
        let (mut conv_f, mut fg_dirty, mut fg_map) = (false, true, FxMap::default());
        let mut cache = FlowCache::new(nf);
        for pass in 0..64 {
            if std::mem::take(&mut fg_dirty) {
                cache.update_globals(&mut fg_map, self.compute_fnptr_glob(&st_g, |_, _, _| {}));
            }
            let mut ch = false;
            for (fid, _, _, _, body) in &self.fn_bodies {
                let fi = fid.0 as usize;
                let Some(rb) = cache.begin(fi, &ret_b, pass == 0) else { continue };
                let (m, ma, sm, sma, sg, cl, cp, mp, am, bm) = self.compute_fn_flow(arena, fi, body, rb, &ret_a, &st_m, &st_ma, &st_g, &cl_a, &cl_p, &mp_a, &am_a, &backing, &is_ar, &has_ar, &fg_map, &mut seen);
                let (rm, ra) = if esc_ret[fi] { (m, ma) } else { (0, 0) };
                // The scratch matrix always has 64 rows. Most final summaries need none.
                let n = sm.iter().rposition(|r| *r != 0).map_or(0, |i| i + 1);
                let na = sma.iter().rposition(|r| *r != 0).map_or(0, |i| i + 1);
                let (stored, stored_a) = (sm[..n] != *st_m[fi], sma[..na] != *st_ma[fi]);
                if rm != ret_b[fi] || ra != ret_a[fi] || stored || stored_a || sg != st_g[fi] || cl != cl_a[fi] || cp != cl_p[fi] || mp != mp_a[fi] || am != am_a[fi] || bm != backing[fi] {
                    cache.changed(fi);
                    backing[fi] = bm;
                    fg_dirty |= sg != st_g[fi];
                    if stored { st_m[fi] = Box::from(&sm[..n]); }
                    if stored_a { st_ma[fi] = Box::from(&sma[..na]); }
                    (ret_b[fi], ret_a[fi], st_g[fi], cl_a[fi], cl_p[fi], mp_a[fi], am_a[fi], ch) = (rm, ra, sg, cl, cp, mp, am, true);
                }
            }
            if !ch { conv_f = true; break; }
        }
        let closure_cap_flows = if conv_f {
            self.compute_closure_cap_flows(arena, &ret_b, &ret_a, &st_m, &st_ma, &st_g, &cl_a, &cl_p, &mp_a, &am_a, &backing, &is_ar, &has_ar, &fg_map)
        } else { FxMap::default() };
        if !conv_f {
            for v in [&mut backing, &mut ret_b, &mut st_g, &mut cl_a, &mut mp_a, &mut am_a] { v.fill(u64::MAX); }
            ret_a.fill(0);
            st_m.fill(Box::new([u64::MAX; 64]));
        } else {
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
        let mut sum = SafetySummaries {
            owning, is_ar, has_ar, fn_must_close_arg: vec![0; nf], receiver_write, fn_ret_borrows: ret_b, fn_ret_arena: ret_a,
            fn_stores_arg: st_m, fn_stores_global: st_g, fn_closes_arg: cl_a, fn_mutates_param: mp_a,
            fn_arena_mut: am_a, fn_backing_mut: backing, iface_summary, fnptr_stores, fnptr_glob: fg_map, closure_cap_flows,
        };
        if conv_f {
            self.compute_must_close_args(arena, &mut sum);
            self.classify_receivers(arena, &mut sum);
        }
        sum
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn compute_fn_flow(&self, arena: &Arena, fi: usize, body: &[StmtId], rb: FlowInputs<'_>, ra: &[u64], sm: &[Box<[u64]>], sm_a: &[Box<[u64]>], sg: &[u64], cl: &[u64], clp: &[u64], mp: &[u64], am: &[u64], bm: &[u64], is_ar: &[bool], has_ar: &[bool], fg: &FxMap<TyId, u64>, seen: &mut Vec<TyId>) -> (u64, u64, StoreMat, StoreMat, u64, u64, u64, u64, u64, u64) {
        let (mut env, mut direct, mut all_params, mut record_vec) = (FxMap::default(), FxMap::default(), 0u64, 0u64);
        let sig = &self.fns[fi];
        if self.drops.helpers.contains_key(&sig.id) {
            // drop_val supplies its target in receiver slot 0, including for arrays and optionals.
            for &(i, _, _) in &self.eff_callees[fi] { rb.observe(i); }
            let inherited = |m: &[u64]| u64::from(self.eff_callees[fi].iter().any(|&(i, _, _)| m[i] & 1 != 0));
            return (0, 0, [0; 64], [0; 64], inherited(sg), 1, 0, 1, inherited(am), inherited(bm));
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
            if has_mut { mut_slots |= bit; }
            if has_mut || matches!(self.types.get(*pt), Ty::Ptr { .. }) {
                direct.insert(pn.clone(), bit); all_params |= bit;
                if self.record_vector(*pt) { record_vec |= bit; }
            }
        }
        let has_alloc = has_r && ((sig.declared_effects.0 | sig.inferred_effects.0) & Effects::ALLOC.0 != 0);
        let ic = u64::from(has_r && sig.name == "close" && sig.params.is_empty());
        let init_am = u64::from(ic != 0 && sig.recv.is_some_and(|s| has_ar.get(s.0 as usize).copied().unwrap_or(false)));
        let mut fl = FlowCtx { rb, ra, sm, sm_a, sg, cl, clp, mp, am, bm, is_ar, has_ar, fg, env, direct, pts: FxMap::default(), glob_locals: FxSet::default(), cap_env: Vec::new(), cap_dir: Vec::new(), cap_glob: Vec::new(), cap_write_b: Vec::new(), cap_write_a: Vec::new(), addr_caps: 0, in_lambda: false, all_params, mut_slots, record_vec, has_alloc, in_trust: false, in_arena_trust: false, ret: 0, ret_a: 0, store: [0; 64], store_a: [0; 64], glob: 0, close: ic, close_p: 0, ret_close: 0, mut_p: ic, ar_m: init_am, backing_m: 0 };
        self.stmts_flow(arena, body, &mut fl, true);
        for d in 0..64 { if fl.mut_slots & (1u64 << d) == 0 { fl.store[d] = 0; fl.store_a[d] = 0; } }
        (fl.ret, fl.ret_a, fl.store, fl.store_a, fl.glob, fl.close | fl.ret_close, fl.close_p, fl.mut_p, fl.ar_m, fl.backing_m)
    }

    #[inline] pub(super) fn direct_mask(&self, arena: &Arena, id: ExprId, fl: &FlowCtx<'_>) -> u64 { self.direct_mask_ext(arena, id, fl, false, 0) }

    // Only an indirect write can mutate storage behind a by-value local.
    fn write_mask(&self, arena: &Arena, target: ExprId, fl: &FlowCtx<'_>) -> u64 {
        let full = self.place_mask(arena, target, fl);
        if full == 0 { return 0; }
        let mut id = target;
        loop {
            match *arena.get_expr(id).0 {
                Expr::Field { base, .. } if self.is_ty(base, |t| matches!(t, Ty::Struct(_))) => id = base,
                Expr::Index { base, .. } if self.is_ty(base, |t| matches!(t, Ty::Array { .. })) => id = base,
                Expr::Ident(_) if self.is_local_expr(id) => return 0,
                _ => return self.dst_slot_mask(arena, target, full),
            }
        }
    }

    pub(super) fn stmts_flow(&self, arena: &Arena, stmts: &[StmtId], fl: &mut FlowCtx<'_>, tail: bool) -> (u64, u64) {
        let mut last = (0, 0);
        for (i, &sid) in stmts.iter().enumerate() {
            let is_t = tail && i + 1 == stmts.len();
            last = match arena.get_stmt(sid).0 {
                Stmt::Expr(e) => {
                    let v = self.expr_flow(arena, *e, fl);
                    if is_t { let pv = promote_arena(fl, v); fl.ret |= pv.0; fl.ret_a |= pv.1; }
                    v
                }
                Stmt::DeclVar { name, value: Some(v), .. } => {
                    let m = self.expr_flow(arena, *v, fl); add_env(&mut fl.env, name, m); self.track_flow_bind(arena, name, *v, fl);
                    let dm = self.direct_mask(arena, *v, fl); if dm != 0 { *fl.direct.entry(name.clone()).or_default() |= dm; }
                    (0, 0)
                }
                Stmt::UseBind { name, value: v } => {
                    let m = self.expr_flow(arena, *v, fl); add_env(&mut fl.env, name, m); self.track_flow_bind(arena, name, *v, fl);
                    let dm = self.direct_mask(arena, *v, fl); if dm != 0 { *fl.direct.entry(name.clone()).or_default() |= dm; }
                    if self.stmt_close.contains_key(&sid) && self.is_ty(*v, |t| matches!(t, Ty::Ptr { .. })) {
                        fl.close |= dm; fl.mut_p |= m.0 | m.1;
                        if !fl.in_arena_trust && self.is_ar_bi(arena, fl.is_ar, fl.has_ar, *v) { fl.ar_m |= m.0; }
                    }
                    (0, 0)
                }
                Stmt::Unpack { names, value: v } => {
                    let m = self.expr_flow(arena, *v, fl);
                    let dm = self.direct_mask(arena, *v, fl);
                    for nm in names {
                        if nm == "_" { continue; }
                        add_env(&mut fl.env, nm, m); self.track_flow_bind(arena, nm, *v, fl);
                        if dm != 0 { *fl.direct.entry(nm.clone()).or_default() |= dm; }
                    }
                    (0, 0)
                }
                Stmt::With(e) => {
                    let m = self.addr_flow(arena, *e, fl, false);
                    if let Some((key, _)) = self.stmt_with_key.get(&sid) {
                        add_env(&mut fl.env, key, m); self.track_flow_bind(arena, key, *e, fl);
                        let dm = self.with_direct_mask(arena, *e, fl); if dm != 0 { *fl.direct.entry(key.clone()).or_default() |= dm; }
                    }
                    (0, 0)
                }
                Stmt::Assign { target, op, value } => {
                    let v = self.expr_flow(arena, *value, fl);
                    if let Some(ExprRes::Local(n)) = self.expr_res.get(target) {
                        self.track_flow_bind(arena, n, *value, fl);
                        if v != (0, 0) {
                            add_env(&mut fl.env, n, v);
                            let dm = self.direct_mask(arena, *value, fl); if dm != 0 { *fl.direct.entry(n.clone()).or_default() |= dm; }
                        }
                    } else if fl.in_lambda && let Some(ExprRes::Capture(ci, _)) = self.expr_res.get(target) {
                        let (ci, ev) = (*ci, if self.is_escape_expr_ty(*value) { v } else { (0, 0) });
                        self.assign_cap_flow(arena, ci, *value, ev, fl);
                    } else {
                        let _ = self.expr_flow(arena, *target, fl);
                        let dpm = self.write_mask(arena, *target, fl);
                        fl.mut_p |= dpm;
                        if !fl.in_arena_trust && (self.in_ar_place(arena, fl.is_ar, *target) || self.ty_has_ar_expr(fl.has_ar, *target)) { fl.ar_m |= dpm; }
                        if *op == AssignOp::Set && let Expr::Deref(inner) = arena.get_expr(*target).0 {
                            let dm = self.direct_mask(arena, *inner, fl);
                            if dm.is_power_of_two() { fl.close &= !dm; }
                        }
                        let ev = if self.is_escape_expr_ty(*value) { v } else { (0, 0) };
                        self.propagate_indirect_flow(arena, *target, *value, ev, fl);
                        if ev != (0, 0) {
                            if self.is_global_flow(arena, *target, fl) { fl.glob |= ev.0 | ev.1; }
                            expand_store(&mut fl.store, dpm, ev.0); expand_store(&mut fl.store_a, dpm, ev.1);
                        }
                    }
                    (0, 0)
                }
                Stmt::IncDec { target, .. } => {
                    if !matches!(self.expr_res.get(target), Some(ExprRes::Local(_))) {
                        let _ = self.expr_flow(arena, *target, fl);
                        let dpm = self.write_mask(arena, *target, fl);
                        fl.mut_p |= dpm;
                        if !fl.in_arena_trust && self.in_ar_place(arena, fl.is_ar, *target) { fl.ar_m |= dpm; }
                    }
                    (0, 0)
                }
                Stmt::Return(val) => {
                    if let Some(v) = val { let m = self.expr_flow(arena, *v, fl); let pm = promote_arena(fl, m); fl.ret |= pm.0; fl.ret_a |= pm.1; }
                    fl.ret_close |= fl.close; fl.close = 0; (0, 0)
                }
                Stmt::Fail(_) | Stmt::Break | Stmt::Continue => { fl.ret_close |= fl.close; fl.close = 0; (0, 0) }
                Stmt::Guard { cond, action } => {
                    let _ = self.expr_flow(arena, *cond, fl);
                    let cg = fl.close;
                    if let GuardAction::Return(Some(v)) = action { let m = self.expr_flow(arena, *v, fl); let pm = promote_arena(fl, m); fl.ret |= pm.0; fl.ret_a |= pm.1; }
                    fl.ret_close |= fl.close; fl.close = cg; (0, 0)
                }
                Stmt::If { cond_bind, cond, then_body, elifs, else_body } => self.if_flow(arena, cond_bind.as_deref(), *cond, then_body, elifs, else_body, fl, is_t),
                Stmt::Match { scrut, arms } => self.match_flow(arena, *scrut, arms, fl, is_t),
                Stmt::While { bind, cond, invs, body } => {
                    self.loop_flow(fl, |f| {
                        let cm = self.expr_flow(arena, *cond, f);
                        if let Some(b) = bind { add_env(&mut f.env, b, cm); }
                        for &iv in invs { let _ = self.expr_flow(arena, iv, f); }
                        let _ = self.stmts_flow(arena, body, f, false);
                    });
                    (0, 0)
                }
                Stmt::ForRange { start, end, invs, body, .. } => {
                    let _ = self.expr_flow(arena, *start, fl); let _ = self.expr_flow(arena, *end, fl);
                    self.loop_flow(fl, |f| { for &iv in invs { let _ = self.expr_flow(arena, iv, f); } let _ = self.stmts_flow(arena, body, f, false); });
                    (0, 0)
                }
                Stmt::ForIter { var, iter, filter, invs, body, .. } => {
                    let im = self.expr_flow(arena, *iter, fl);
                    let borrows = self.stmt_var_ty.get(&sid).is_none_or(|&t| t == NO_TY || is_escape_ty(&self.types, t, &mut Vec::new()));
                    self.loop_flow(fl, |f| {
                        if borrows { add_env(&mut f.env, var, im); self.track_flow_bind(arena, var, *iter, f); }
                        if let Some(fe) = filter { let _ = self.expr_flow(arena, *fe, f); }
                        for &iv in invs { let _ = self.expr_flow(arena, iv, f); }
                        let _ = self.stmts_flow(arena, body, f, false);
                    });
                    (0, 0)
                }
                Stmt::Defer(body) => { let _ = self.stmts_flow(arena, body, fl, false); (0, 0) }
                Stmt::Trust { is_arena, body } => {
                    let (pt, pa) = (fl.in_trust, fl.in_arena_trust);
                    (fl.in_trust, fl.in_arena_trust) = (true, pa || *is_arena);
                    let r = self.stmts_flow(arena, body, fl, is_t);
                    let v = promote_arena(fl, r);
                    (fl.in_trust, fl.in_arena_trust) = (pt, pa); v
                }
                _ => (0, 0),
            };
        }
        last
    }

    pub(super) fn expr_flow(&self, arena: &Arena, id: ExprId, fl: &mut FlowCtx<'_>) -> (u64, u64) {
        use RuntimeFn as R;
        match arena.get_expr(id).0 {
            Expr::Ident(n) => match self.expr_res.get(&id) {
                Some(ExprRes::Local(_)) => fl.env.get(n).copied().unwrap_or((0, 0)),
                Some(ExprRes::SelfField(..)) => (1, 0),
                Some(ExprRes::WithField(wn, ..)) => fl.env.get(wn).copied().unwrap_or((0, 0)),
                Some(ExprRes::Capture(ci, _)) if fl.in_lambda => fl.cap_env.get(*ci).copied().unwrap_or((0, 0)),
                _ => (0, 0),
            },
            Expr::Lambda { body, .. } => self.lambda_flow(arena, id, body, fl),
            Expr::Field { base, name } if name == "ptr" && self.is_ty(*base, |t| matches!(t, Ty::Array { .. })) => self.addr_flow(arena, *base, fl, true),
            Expr::Slice { base, start, end } => { for x in [*start, *end].into_iter().flatten() { let _ = self.expr_flow(arena, x, fl); } self.addr_flow(arena, *base, fl, true) }
            Expr::Index { base, idx, .. } => { let _ = self.expr_flow(arena, *idx, fl); let m = self.expr_flow(arena, *base, fl); if self.is_escape_expr_ty(id) { m } else { (0, 0) } }
            Expr::ChainedCmp { vals, .. } => { for &x in vals { let _ = self.expr_flow(arena, x, fl); } (0, 0) }
            Expr::InList { val, items } => { let _ = self.expr_flow(arena, *val, fl); for &x in items { let _ = self.expr_flow(arena, x, fl); } (0, 0) }
            Expr::AddrOf(i) => {
                if !fl.in_arena_trust && !self.is_ty(id, |t| matches!(t, Ty::Ptr { is_const: true, .. })) && self.in_ar_place(arena, fl.is_ar, *i) {
                    fl.ar_m |= self.place_mask(arena, *i, fl);
                }
                self.addr_flow(arena, *i, fl, true)
            }
            Expr::Try(i) => { let r = self.expr_flow(arena, *i, fl); fl.ret_close |= fl.close; r }
            Expr::Cast { inner: i, .. } => {
                let m = self.expr_flow(arena, *i, fl);
                if m != (0, 0) && self.expr_ty[id.0 as usize] != NO_TY && contains_mut_ptr(&self.types, self.expr_ty[id.0 as usize], &mut Vec::new()) { fl.mut_slots |= m.0 | m.1; }
                m
            }
            Expr::Deref(i) | Expr::Field { base: i, .. } => { let m = self.expr_flow(arena, *i, fl); if self.is_escape_expr_ty(id) { m } else { (0, 0) } }
            Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } | Expr::Coalesce { lhs, rhs } => {
                let (a, b) = (self.expr_flow(arena, *lhs, fl), self.expr_flow(arena, *rhs, fl)); or_pair(a, b)
            }
            Expr::Binary { lhs, rhs, .. } => { let _ = self.expr_flow(arena, *lhs, fl); let _ = self.expr_flow(arena, *rhs, fl); (0, 0) }
            Expr::Unary { inner, .. } => { let _ = self.expr_flow(arena, *inner, fl); (0, 0) }
            Expr::FStr(ps) => { for p in ps { if let FPart::Expr(e, _) = p { let _ = self.expr_flow(arena, *e, fl); } } (0, 0) }
            Expr::ArrayLit(es) => es.iter().fold((0, 0), |a, &e| or_pair(a, self.expr_flow(arena, e, fl))),
            Expr::StructLit { fields, .. } => fields.iter().fold((0, 0), |a, f| {
                let value = self.expr_flow(arena, f.value, fl);
                if self.is_escape_expr_ty(f.value) || self.expr_iface_box.contains_key(&f.value) { or_pair(a, value) } else { a }
            }),
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => self.if_flow(arena, cond_bind.as_deref(), *cond, then_body, elifs, else_body, fl, false),
            Expr::MatchExpr { scrut, arms } => self.match_flow(arena, *scrut, arms, fl, false),
            Expr::Catch { inner, arms, propagate } => {
                let im = self.expr_flow(arena, *inner, fl);
                let (c0, mut c_acc, mut acc) = (fl.close, fl.close, im);
                if *propagate && !arms.iter().any(|a| a.tag.is_none()) { fl.ret_close |= c0; }
                for a in arms { fl.close = c0; acc = or_pair(acc, self.stmts_flow(arena, &a.body, fl, false)); c_acc |= fl.close; }
                fl.close = c_acc; acc
            }
            Expr::Trust { is_arena, body } => {
                let (pt, pa) = (fl.in_trust, fl.in_arena_trust);
                (fl.in_trust, fl.in_arena_trust) = (true, pa || *is_arena);
                let r = self.stmts_flow(arena, body, fl, false);
                let v = promote_arena(fl, r);
                (fl.in_trust, fl.in_arena_trust) = (pt, pa); v
            }
            Expr::Call { callee, args, .. } => match self.expr_res.get(&id) {
                Some(ExprRes::Builtin(Builtin::Store)) if args.len() == 2 => {
                    let (dm, vm) = (self.expr_flow(arena, args[0].value, fl), self.expr_flow(arena, args[1].value, fl));
                    if self.is_global_flow(arena, args[0].value, fl) { fl.glob |= vm.0 | vm.1; }
                    if self.is_escape_expr_ty(args[1].value) { self.propagate_call_store_flow(arena, args[0].value, vm, fl); }
                    fl.mut_slots |= dm.0 | dm.1; fl.mut_p |= dm.0 | dm.1;
                    if !fl.in_arena_trust && self.is_ar_bi(arena, fl.is_ar, fl.has_ar, args[0].value) { fl.ar_m |= dm.0; }
                    expand_store(&mut fl.store, dm.0 | dm.1, vm.0); expand_store(&mut fl.store_a, dm.0 | dm.1, vm.1); (0, 0)
                }
                Some(ExprRes::Builtin(Builtin::Rt(R::Free))) if args.len() == 1 => {
                    let m = self.expr_flow(arena, args[0].value, fl);
                    fl.mut_p |= m.0 | m.1;
                    if !fl.in_arena_trust && self.is_ar_bi(arena, fl.is_ar, fl.has_ar, args[0].value) { fl.ar_m |= m.0; }
                    fl.close |= self.direct_mask(arena, args[0].value, fl); (0, 0)
                }
                Some(ExprRes::Builtin(Builtin::DropVal(cf))) if args.len() == 1 => if let Some(f) = *cf {
                    let (pcl, pclp) = (fl.close, fl.close_p); let r = self.call_flow(arena, id, Some(args[0].value), f, &[], fl);
                    if !self.is_inline_drop_target(arena, args[0].value, &fl.direct) { (fl.close, fl.close_p) = (pcl, pclp); } r
                } else { let _ = self.expr_flow(arena, args[0].value, fl); (0, 0) },
                Some(ExprRes::Builtin(Builtin::Rt(R::Alloc | R::Realloc) | Builtin::Arg | Builtin::Getenv | Builtin::ReadDir | Builtin::RealPath)) => {
                    let is_r = matches!(self.expr_res.get(&id), Some(ExprRes::Builtin(Builtin::Rt(R::Realloc))));
                    for (ai, a) in args.iter().enumerate() {
                        let m = self.expr_flow(arena, a.value, fl);
                        if is_r && ai == 0 { fl.mut_p |= m.0 | m.1; if !fl.in_arena_trust && self.is_ar_bi(arena, fl.is_ar, fl.has_ar, a.value) { fl.ar_m |= m.0; } }
                    }
                    (0, 0)
                }
                Some(ExprRes::Builtin(Builtin::Load | Builtin::Cast(_))) => {
                    let m = args.first().map_or((0, 0), |a| self.expr_flow(arena, a.value, fl));
                    if m != (0, 0) && self.expr_ty[id.0 as usize] != NO_TY && contains_mut_ptr(&self.types, self.expr_ty[id.0 as usize], &mut Vec::new()) { fl.mut_slots |= m.0 | m.1; }
                    m
                }
                Some(ExprRes::EnumConstruct(..)) => args.iter().fold((0, 0), |a, x| or_pair(a, self.expr_flow(arena, x.value, fl))),
                Some(ExprRes::MethodCall { recv, func }) => self.call_flow(arena, id, Some(*recv), *func, args, fl),
                Some(ExprRes::PushFStr { recv, push_fn, .. }) => self.call_flow(arena, id, *recv, *push_fn, args, fl),
                Some(ExprRes::Fn(func)) => self.call_flow(arena, id, None, *func, args, fl),
                Some(ExprRes::IfaceCall { recv, iface, method }) => {
                    let rm = self.addr_flow(arena, *recv, fl, self.is_escape_expr_ty(id));
                    let cg = (self.types.ifaces[iface.0 as usize].methods[*method].effects.0 & Effects::MEM.0) != 0;
                    let (mut all, mut g) = (rm.0 | rm.1, if cg { rm.0 | rm.1 } else { 0 });
                    for a in args { let am = self.expr_flow(arena, a.value, fl); let au = am.0 | am.1; all |= au; if cg && self.is_escape_expr_ty(a.value) { g |= au; } }
                    fl.mut_p |= all; if !fl.in_arena_trust { fl.ar_m |= all; } fl.glob |= g; expand_store(&mut fl.store, all, all); (all, 0)
                }
                Some(ExprRes::Builtin(b)) => {
                    let mi = match b { Builtin::MemZero | Builtin::MemCopy | Builtin::Rt(R::SysRandom | R::Sha256Block | R::AtomicStore | R::AtomicAdd | R::AtomicSub | R::AtomicXchg | R::AtomicCas) => Some(0), Builtin::Rt(R::ReadFd) => Some(1), Builtin::Rt(R::PollFds) => Some(2), _ => None };
                    for (ai, a) in args.iter().enumerate() {
                        let m = self.expr_flow(arena, a.value, fl);
                        if mi == Some(ai) {
                            fl.mut_p |= m.0 | m.1;
                            if !fl.in_arena_trust && self.is_ar_bi(arena, fl.is_ar, fl.has_ar, a.value) { fl.ar_m |= m.0; }
                        }
                    }
                    if matches!(b, Builtin::MemCopy) && fl.in_trust && args.len() == 3 {
                        let dp = peel_casts(arena, args[0].value);
                        let dm = self.direct_mask(arena, dp, fl);
                        if dm.is_power_of_two() && self.is_ty(dp, |t| matches!(t, Ty::Ptr { .. })) { fl.close &= !dm; }
                    }
                    (0, 0)
                }
                _ => {
                    let cm = self.expr_flow(arena, *callee, fl);
                    let ct = self.expr_ty[callee.0 as usize];
                    let cm_u = if ct != NO_TY && matches!(self.types.get(ct), Ty::Closure { .. }) { cm.0 | cm.1 } else { 0 };
                    let gm = if matches!(self.expr_res.get(&id), Some(ExprRes::ExternFn(_))) { Some(u64::MAX) }
                        else if ct != NO_TY && matches!(self.types.get(ct), Ty::FnPtr { .. } | Ty::Closure { .. }) { Some(fl.rb.global_mask(fl.fg, ct)) } else { None };
                    let (mut all, mut g) = (0u64, 0u64);
                    for (ai, a) in args.iter().enumerate() { let am = self.expr_flow(arena, a.value, fl); let au = am.0 | am.1; if self.is_escape_expr_ty(a.value) { all |= au; if let Some(m) = gm && (ai >= 63 || m & (1u64 << (ai + 1)) != 0) { g |= au; } } }
                    if gm.is_some() { fl.mut_p |= all | cm_u; if !fl.in_arena_trust { fl.ar_m |= all | cm_u; } fl.glob |= g; expand_store(&mut fl.store, all, all); (if self.is_escape_expr_ty(id) { all | cm_u } else { all }, 0) } else { (0, 0) }
                }
            },
            _ => (0, 0),
        }
    }

    fn addr_flow(&self, arena: &Arena, mut id: ExprId, fl: &mut FlowCtx<'_>, record_addr: bool) -> (u64, u64) {
        let mut derefed = false;
        loop { match arena.get_expr(id).0 {
            Expr::Deref(base) => { derefed = true; id = *base; }
            Expr::Field { base, .. } => { if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) { derefed = true; } id = *base; }
            Expr::Index { base, idx, .. } => {
                let _ = self.expr_flow(arena, *idx, fl);
                if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Bytes)) { derefed = true; }
                id = *base;
            }
            _ => {
                if record_addr && !derefed && fl.in_lambda && let Some(ExprRes::Capture(ci, _)) = self.expr_res.get(&id) {
                    fl.addr_caps |= super::safety::closure_flow::cap_bit(*ci);
                }
                return self.expr_flow(arena, id, fl);
            }
        } }
    }

    fn call_flow(&self, arena: &Arena, id: ExprId, recv: Option<ExprId>, func: FnId, args: &[CallArg], fl: &mut FlowCtx<'_>) -> (u64, u64) {
        let has_r = self.fns[func.0 as usize].recv.is_some() || self.fns[func.0 as usize].recv_enum.is_some();
        let fi = func.0 as usize;
        let (fm, fa, fg, fc, fcp, fmp, fam) = (fl.rb.return_mask(fi), fl.ra[fi], fl.sg[fi], fl.cl[fi], fl.clp[fi], fl.mp[fi], fl.am[fi]);
        let rm = recv.map_or_else(|| (u64::from(has_r), 0), |r| self.addr_flow(arena, r, fl, (fm | fa) & 1 != 0));
        let (mut slots, mut dst_slots, mut spairs, mut sexprs, mut glob_dst) = ([0u64; 64], [0u64; 64], [(0u64, 0u64); 64], [None; 64], u64::from(recv.is_some_and(|r| self.is_global_flow(arena, r, fl))));
        let rd = recv.map_or(rm.0 | rm.1, |r| self.dst_slot_mask(arena, r, rm.0 | rm.1));
        (slots[0], dst_slots[0], spairs[0], sexprs[0]) = (rm.0 | rm.1, rd, rm, recv);
        let (mut out, mut out_a, mut hi_all) = (0u64, 0u64, 0u64);
        if fm & 1 != 0 { out |= rm.0; out_a |= rm.1; }
        if fa & 1 != 0 { out_a |= rm.0 | rm.1; }
        if fg & 1 != 0 { fl.glob |= rm.0 | rm.1; }
        if fmp & 1 != 0 {
            fl.mut_p |= rd;
            if fl.bm[fi] & 1 != 0 || recv.is_some_and(|r| self.mutates_storage(arena,r)) { fl.backing_m |= rd; }
            else if rd & fl.record_vec != 0 && recv.is_some_and(|r| !self.record_vector(self.expr_ty[r.0 as usize])) { fl.backing_m |= rd & fl.record_vec; }
        }
        if !fl.in_arena_trust && (fam & 1 != 0 || (fmp & 1 != 0 && recv.is_some_and(|r| self.in_ar_place(arena, fl.is_ar, r)))) { fl.ar_m |= rm.0 & rd; }
        if fc & 1 != 0 {
            let (m, mp_) = recv.map_or_else(|| { let b = u64::from(has_r); (b, if fcp & 1 != 0 { b } else { 0 }) }, |r| {
                let (mut root, mut via_pf) = (r, self.is_ty(r, |t| matches!(t, Ty::Ptr { .. })));
                while let Expr::Field { base, .. } = arena.get_expr(root).0 {
                    if root != r && self.is_ty(root, |t| matches!(t, Ty::Ptr { .. })) { via_pf = true; }
                    root = *base;
                }
                let wrap = via_pf || (fcp & 1 != 0);
                let use_r = wrap || self.is_ty(root, |t| matches!(t, Ty::Ptr { .. })) || matches!(self.expr_res.get(&root), Some(ExprRes::WithField(..)));
                let dm = self.direct_mask_ext(arena, if use_r { root } else { r }, fl, wrap, 0);
                (dm, if wrap { dm } else { 0 })
            });
            fl.close |= m; fl.close_p |= mp_;
        }
        for (ai, a) in args.iter().enumerate() {
            let am = self.expr_flow(arena, a.value, fl);
            let au = am.0 | am.1;
            let ad = self.dst_slot_mask(arena, a.value, au);
            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let slot = pi.min(62) + 1;
            let bit = 1u64 << slot;
            if pi >= 63 { hi_all |= au; }
            slots[slot] |= au; dst_slots[slot] |= ad; spairs[slot] = or_pair(spairs[slot], am); sexprs[slot] = Some(a.value);
            if self.is_global_flow(arena, a.value, fl) { glob_dst |= bit; }
            if fm & bit != 0 { out |= am.0; out_a |= am.1; }
            if fa & bit != 0 { out_a |= au; }
            if fg & bit != 0 { fl.glob |= au; }
            if fmp & bit != 0 {
                fl.mut_p |= ad;
                if fl.bm[fi] & bit != 0 && self.transfers_storage(arena, a.value) { fl.backing_m |= ad; }
                else if ad & fl.record_vec != 0 && !self.record_vector(self.expr_ty[a.value.0 as usize]) { fl.backing_m |= ad & fl.record_vec; }
            }
            if !fl.in_arena_trust && (fam & bit != 0 || (fmp & bit != 0 && self.in_ar_place(arena, fl.is_ar, a.value))) { fl.ar_m |= am.0 & ad; }
            if fc & bit != 0 { let wrap = fcp & bit != 0; let dm = self.direct_mask_ext(arena, a.value, fl, wrap, 0); fl.close |= dm; if wrap { fl.close_p |= dm; } }
        }
        for d in 0..fl.sm[fi].len().max(fl.sm_a[fi].len()) {
            let (mut r0, mut ra) = (fl.sm[fi].get(d).copied().unwrap_or(0), fl.sm_a[fi].get(d).copied().unwrap_or(0));
            let (is_gd, mut sv) = (glob_dst & (1u64 << d) != 0, (0u64, 0u64));
            while r0 != 0 { let s = r0.trailing_zeros() as usize; r0 &= r0 - 1; expand_store(&mut fl.store, dst_slots[d], spairs[s].0); expand_store(&mut fl.store_a, dst_slots[d], spairs[s].1); if is_gd { fl.glob |= slots[s]; } sv = or_pair(sv, spairs[s]); }
            while ra != 0 { let s = ra.trailing_zeros() as usize; ra &= ra - 1; expand_store(&mut fl.store_a, dst_slots[d], slots[s]); if is_gd { fl.glob |= slots[s]; } sv.1 |= slots[s]; }
            if sv != (0, 0) && let Some(de) = sexprs[d] { self.propagate_call_store_flow(arena, de, sv, fl); }
        }
        if hi_all != 0 {
            let any_slot = slots.iter().fold(0u64, |x, &y| x | y) | hi_all;
            expand_store(&mut fl.store, any_slot, any_slot); fl.glob |= hi_all; fl.mut_p |= hi_all;
            fl.backing_m |= hi_all; if !fl.in_arena_trust { fl.ar_m |= hi_all; }
        }
        (out, out_a)
    }
}
