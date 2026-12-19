use super::collect::Checker;
use super::fx::*;
pub(super) use super::safety_arena::{SafetySummaries, StoreMat};
use super::safety_util::*;
use super::*;

struct FlowCtx<'a> {
    rb: &'a [u64], ra: &'a [u64], sm: &'a [StoreMat], sg: &'a [u64], cl: &'a [u64], clp: &'a [u64], mp: &'a [u64], am: &'a [u64], bm: &'a [u64],
    is_ar: &'a [bool], has_ar: &'a [bool], fg: &'a FxMap<TyId, u64>,
    env: FxMap<String, (u64, u64)>, direct: FxMap<String, u64>, all_params: u64,
    has_alloc: bool, in_trust: bool, in_arena_trust: bool,
    ret: u64, ret_a: u64, store: StoreMat, glob: u64, close: u64, close_p: u64, ret_close: u64, mut_p: u64, ar_m: u64, backing_m: u64,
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
        let ns = self.types.structs.len();
        let mut owning = vec![false; ns + self.types.enums.len()];
        for (i, si) in self.types.structs.iter().enumerate() {
            let direct = self.method_map[i].get("close").is_some_and(|f| self.fns[f.0 as usize].params.is_empty());
            let gen_close = si.generic_origin.as_ref().is_some_and(|(tm, tn, _)| {
                self.generic_methods.get(&(*tm, tn.clone(), "close".into()))
                    .is_some_and(|fd| fd.params.is_empty() && fd.type_params.is_empty())
            });
            owning[i] = direct || gen_close;
        }
        let (is_ar, has_ar) = self.propagate_type_flags(&mut owning);
        let nf = self.fns.len();
        let mut tmp = SafetySummaries {
            owning, is_ar, has_ar, fn_mutates_self: vec![false; nf],
            fn_ret_borrows: vec![0; nf], fn_ret_arena: vec![0; nf],
            fn_stores_arg: vec![[0; 64]; nf], fn_stores_global: vec![0; nf],
            fn_closes_arg: vec![0; nf], fn_mutates_param: vec![0; nf], fn_arena_mut: vec![0; nf], fn_backing_mut: vec![0; nf], iface_summary: FxMap::default(), fnptr_glob: FxMap::default(),
        };
        let mut seen = Vec::new();
        let esc_ret: Vec<bool> = self.fns.iter().map(|s| { seen.clear(); is_escape_ty(&self.types, s.ret, &mut seen) }).collect();
        let (mut ret_b, mut ret_a, mut st_m) = (vec![0u64; nf], vec![0u64; nf], vec![[0u64; 64]; nf]);
        let (mut st_g, mut cl_a, mut cl_p, mut mp_a, mut am_a) = (vec![0u64; nf], vec![0u64; nf], vec![0u64; nf], vec![0u64; nf], vec![0u64; nf]);
        let (mut conv_f, mut fg_dirty, mut fg_map) = (false, true, FxMap::default());
        for _ in 0..64 {
            if fg_dirty { fg_map = self.compute_fnptr_glob(&st_g); fg_dirty = false; }
            let mut ch = false;
            for (fid, _, _, _, body) in &self.fn_bodies {
                let fi = fid.0 as usize;
                let (m, ma, sm, sg, cl, cp, mp, am, bm) = self.compute_fn_flow(arena, fi, body, &ret_b, &ret_a, &st_m, &st_g, &cl_a, &cl_p, &mp_a, &am_a, &tmp.fn_backing_mut, &tmp.is_ar, &tmp.has_ar, &fg_map, &mut seen);
                let (rm, ra) = if esc_ret[fi] { (m, ma) } else { (0, 0) };
                if rm != ret_b[fi] || ra != ret_a[fi] || sm != st_m[fi] || sg != st_g[fi] || cl != cl_a[fi] || cp != cl_p[fi] || mp != mp_a[fi] || am != am_a[fi] || bm != tmp.fn_backing_mut[fi] {
                    tmp.fn_backing_mut[fi] = bm;
                    fg_dirty |= sg != st_g[fi];
                    (ret_b[fi], ret_a[fi], st_m[fi], st_g[fi], cl_a[fi], cl_p[fi], mp_a[fi], am_a[fi], ch) = (rm, ra, sm, sg, cl, cp, mp, am, true);
                }
            }
            if !ch { conv_f = true; break; }
        }
        if !conv_f { tmp.fn_backing_mut.fill(u64::MAX); for fi in 0..nf { (ret_b[fi], ret_a[fi], st_m[fi], st_g[fi], cl_a[fi], cl_p[fi], mp_a[fi], am_a[fi]) = (u64::MAX, 0, [u64::MAX; 64], u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX); } fg_map = self.compute_fnptr_glob(&st_g); }
        tmp.iface_summary = self.compute_iface_summaries(&cl_a, &st_g);
        tmp.fnptr_glob = fg_map;
        let mut_self: Vec<bool> = (0..nf).map(|fi| (self.fns[fi].recv.is_some() || self.fns[fi].recv_enum.is_some()) && (mp_a[fi] & 1 != 0)).collect();
        (tmp.fn_mutates_self, tmp.fn_ret_borrows, tmp.fn_ret_arena, tmp.fn_stores_arg, tmp.fn_stores_global, tmp.fn_closes_arg, tmp.fn_mutates_param, tmp.fn_arena_mut) = (mut_self, ret_b, ret_a, st_m, st_g, cl_a, mp_a, am_a);
        tmp
    }

    fn loop_flow(&self, fl: &mut FlowCtx<'_>, mut step: impl FnMut(&mut FlowCtx<'_>)) {
        for _ in 0..8 {
            let prev = (fl.env.clone(), fl.direct.clone(), fl.ret, fl.ret_a, fl.store, fl.glob, fl.close, fl.close_p, fl.ret_close, fl.mut_p, fl.ar_m, fl.backing_m);
            step(fl);
            if prev == (fl.env.clone(), fl.direct.clone(), fl.ret, fl.ret_a, fl.store, fl.glob, fl.close, fl.close_p, fl.ret_close, fl.mut_p, fl.ar_m, fl.backing_m) { return; }
        }
        for v in fl.env.values_mut() { *v = (fl.all_params, 0); }
        fl.ret |= fl.all_params; fl.ret_a = 0;
        (fl.store, fl.glob, fl.close, fl.close_p, fl.ret_close, fl.mut_p, fl.ar_m, fl.backing_m) = ([u64::MAX; 64], u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX);
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn compute_fn_flow(&self, arena: &Arena, fi: usize, body: &[StmtId], rb: &[u64], ra: &[u64], sm: &[StoreMat], sg: &[u64], cl: &[u64], clp: &[u64], mp: &[u64], am: &[u64], bm: &[u64], is_ar: &[bool], has_ar: &[bool], fg: &FxMap<TyId, u64>, seen: &mut Vec<TyId>) -> (u64, u64, StoreMat, u64, u64, u64, u64, u64, u64) {
        let (mut env, mut direct, mut all_params) = (FxMap::default(), FxMap::default(), 0u64);
        let sig = &self.fns[fi];
        let has_r = sig.recv.is_some() || sig.recv_enum.is_some();
        if has_r { env.insert("self".into(), (1, 0)); direct.insert("self".into(), 1); all_params |= 1; }
        for (i, (pn, pt, _)) in sig.params.iter().enumerate() {
            if i >= 63 { all_params = u64::MAX; break; }
            let bit = 1u64 << (i + 1);
            seen.clear();
            if is_escape_ty(&self.types, *pt, seen) { env.insert(pn.clone(), (bit, 0)); all_params |= bit; }
            if matches!(self.types.get(*pt), Ty::Ptr { .. }) || { seen.clear(); contains_mut_ptr(&self.types, *pt, seen) } {
                direct.insert(pn.clone(), bit); all_params |= bit;
            }
        }
        let has_alloc = has_r && ((sig.declared_effects.0 | sig.inferred_effects.0) & Effects::ALLOC.0 != 0);
        let ic = u64::from(has_r && sig.name == "close" && sig.params.is_empty());
        let init_am = u64::from(ic != 0 && sig.recv.is_some_and(|s| has_ar.get(s.0 as usize).copied().unwrap_or(false)));
        let mut fl = FlowCtx { rb, ra, sm, sg, cl, clp, mp, am, bm, is_ar, has_ar, fg, env, direct, all_params, has_alloc, in_trust: false, in_arena_trust: false, ret: 0, ret_a: 0, store: [0; 64], glob: 0, close: ic, close_p: 0, ret_close: 0, mut_p: ic, ar_m: init_am, backing_m: 0 };
        self.stmts_flow(arena, body, &mut fl, true);
        (fl.ret, fl.ret_a, fl.store, fl.glob, fl.close | fl.ret_close, fl.close_p, fl.mut_p, fl.ar_m, fl.backing_m)
    }

    fn is_global_place(&self, arena: &Arena, mut id: ExprId) -> bool {
        loop {
            if matches!(self.expr_res.get(&id), Some(ExprRes::Global(_) | ExprRes::Capture(..))) { return true; }
            match arena.get_expr(id).0 {
                Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base) | Expr::AddrOf(base) | Expr::Cast { inner: base, .. } => id = *base,
                Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } => return self.is_global_place(arena, *lhs) || self.is_global_place(arena, *rhs),
                _ => return false,
            }
        }
    }

    #[inline] fn direct_mask(&self, arena: &Arena, id: ExprId, fl: &FlowCtx<'_>) -> u64 { self.direct_mask_ext(arena, id, &fl.direct, &fl.env, fl.rb, false, 0) }

    fn place_mask(&self, arena: &Arena, id: ExprId, env: &FxMap<String, (u64, u64)>) -> u64 {
        match self.expr_res.get(&id) {
            Some(ExprRes::SelfField(..)) => return 1,
            Some(ExprRes::WithField(wn, ..) | ExprRes::Local(wn)) => return env.get(wn).map_or(0, |v| v.0 | v.1),
            _ => {}
        }
        match arena.get_expr(id).0 {
            Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base) | Expr::Cast { inner: base, .. } | Expr::AddrOf(base) => self.place_mask(arena, *base, env),
            Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } => self.place_mask(arena, *lhs, env) | self.place_mask(arena, *rhs, env),
            _ => 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn if_flow(&self, arena: &Arena, bind: Option<&str>, cond: ExprId, tb: &[StmtId], elifs: &[(Option<String>, ExprId, Vec<StmtId>)], eb: &[StmtId], fl: &mut FlowCtx<'_>, tail: bool) -> (u64, u64) {
        let cm = self.expr_flow(arena, cond, fl);
        if let Some(b) = bind { add_env(&mut fl.env, b, cm); }
        let mut c0 = fl.close;
        let mut c_acc = 0u64;
        let mut m = self.stmts_flow(arena, tb, fl, tail);
        c_acc |= fl.close;
        for (ebn, ec, b) in elifs {
            fl.close = c0;
            let ecm = self.expr_flow(arena, *ec, fl);
            c0 = fl.close;
            if let Some(bn) = ebn { add_env(&mut fl.env, bn, ecm); }
            m = or_pair(m, self.stmts_flow(arena, b, fl, tail));
            c_acc |= fl.close;
        }
        fl.close = c0;
        if eb.is_empty() { c_acc |= c0; }
        else { m = or_pair(m, self.stmts_flow(arena, eb, fl, tail)); c_acc |= fl.close; }
        fl.close = c_acc;
        m
    }

    fn match_flow(&self, arena: &Arena, scrut: ExprId, arms: &[MatchArm], fl: &mut FlowCtx<'_>, tail: bool) -> (u64, u64) {
        let sm = self.expr_flow(arena, scrut, fl);
        let st = self.expr_ty[scrut.0 as usize];
        let (c0, mut c_acc, mut acc) = (fl.close, 0u64, (0, 0));
        for arm in arms {
            fl.close = c0;
            if sm != (0, 0) && st != NO_TY && let Some((eid, _)) = self.types.enum_id_of(st) {
                super::patterns::bindings(&arm.pat, &self.types.enums[eid.0 as usize], &mut |_, b, ty| {
                    add_env(&mut fl.env, b, sm);
                    if matches!(self.types.get(ty), Ty::Ptr { .. }) { *fl.direct.entry(b.into()).or_default() |= sm.0; }
                });
            }
            acc = or_pair(acc, self.stmts_flow(arena, &arm.body, fl, tail));
            c_acc |= fl.close;
        }
        if st == NO_TY || !match_is_exhaustive(&self.types, st, arms) { c_acc |= c0; }
        fl.close = c_acc;
        acc
    }

    fn stmts_flow(&self, arena: &Arena, stmts: &[StmtId], fl: &mut FlowCtx<'_>, tail: bool) -> (u64, u64) {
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
                    let m = self.expr_flow(arena, *v, fl); add_env(&mut fl.env, name, m);
                    let dm = self.direct_mask(arena, *v, fl); if dm != 0 { *fl.direct.entry(name.clone()).or_default() |= dm; }
                    (0, 0)
                }
                Stmt::UseBind { name, value: v } => {
                    let m = self.expr_flow(arena, *v, fl); add_env(&mut fl.env, name, m);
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
                        add_env(&mut fl.env, nm, m);
                        if dm != 0 { *fl.direct.entry(nm.clone()).or_default() |= dm; }
                    }
                    (0, 0)
                }
                Stmt::With(e) => {
                    let m = self.addr_flow(arena, *e, fl);
                    if let Some((key, _)) = self.stmt_with_key.get(&sid) { add_env(&mut fl.env, key, m); }
                    (0, 0)
                }
                Stmt::Assign { target, op, value } => {
                    let v = self.expr_flow(arena, *value, fl);
                    if let Some(ExprRes::Local(n)) = self.expr_res.get(target) {
                        if v != (0, 0) {
                            add_env(&mut fl.env, n, v);
                            let dm = self.direct_mask(arena, *value, fl); if dm != 0 { *fl.direct.entry(n.clone()).or_default() |= dm; }
                        }
                    } else {
                        let _ = self.expr_flow(arena, *target, fl);
                        let pm = self.place_mask(arena, *target, &fl.env);
                        let dpm = self.dst_slot_mask(arena, *target, pm);
                        fl.mut_p |= dpm;
                        if !fl.in_arena_trust && (self.in_ar_place(arena, fl.is_ar, *target) || self.ty_has_ar_expr(fl.has_ar, *target)) { fl.ar_m |= dpm; }
                        if *op == AssignOp::Set && let Expr::Deref(inner) = arena.get_expr(*target).0 {
                            let dm = self.direct_mask(arena, *inner, fl);
                            if dm.is_power_of_two() { fl.close &= !dm; }
                        }
                        if v != (0, 0) && self.is_escape_expr_ty(*value) {
                            let mut cur = *target;
                            while let Expr::Field { base, .. } | Expr::Index { base, .. } = arena.get_expr(cur).0 {
                                if !self.is_ty(*base, |t| matches!(t, Ty::Struct(_) | Ty::Array { .. })) { break; }
                                cur = *base;
                            }
                            if let Expr::Ident(n) = arena.get_expr(cur).0 && self.is_local_expr(cur) { add_env(&mut fl.env, n, v); }
                            if self.is_global_place(arena, *target) { fl.glob |= v.0 | v.1; }
                            expand_store(&mut fl.store, dpm, v.0 | v.1);
                        }
                    }
                    (0, 0)
                }
                Stmt::IncDec { target, .. } => {
                    if !matches!(self.expr_res.get(target), Some(ExprRes::Local(_))) {
                        let _ = self.expr_flow(arena, *target, fl);
                        let dpm = self.dst_slot_mask(arena, *target, self.place_mask(arena, *target, &fl.env));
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
                        if borrows { add_env(&mut f.env, var, im); }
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

    fn expr_flow(&self, arena: &Arena, id: ExprId, fl: &mut FlowCtx<'_>) -> (u64, u64) {
        use RuntimeFn as R;
        match arena.get_expr(id).0 {
            Expr::Ident(n) => match self.expr_res.get(&id) {
                Some(ExprRes::Local(_)) => fl.env.get(n).copied().unwrap_or((0, 0)),
                Some(ExprRes::SelfField(..)) => (1, 0),
                Some(ExprRes::WithField(wn, ..)) => fl.env.get(wn).copied().unwrap_or((0, 0)),
                _ => (0, 0),
            },
            Expr::Field { base, name } if name == "ptr" && self.is_ty(*base, |t| matches!(t, Ty::Array { .. })) => self.addr_flow(arena, *base, fl),
            Expr::Slice { base, start, end } => { for x in [*start, *end].into_iter().flatten() { let _ = self.expr_flow(arena, x, fl); } self.addr_flow(arena, *base, fl) }
            Expr::Index { base, idx, .. } => { let _ = self.expr_flow(arena, *idx, fl); let m = self.expr_flow(arena, *base, fl); if self.is_escape_expr_ty(id) { m } else { (0, 0) } }
            Expr::ChainedCmp { vals, .. } => { for &x in vals { let _ = self.expr_flow(arena, x, fl); } (0, 0) }
            Expr::InList { val, items } => { let _ = self.expr_flow(arena, *val, fl); for &x in items { let _ = self.expr_flow(arena, x, fl); } (0, 0) }
            Expr::AddrOf(i) => {
                if !fl.in_arena_trust && !self.is_ty(id, |t| matches!(t, Ty::Ptr { is_const: true, .. })) && self.in_ar_place(arena, fl.is_ar, *i) {
                    fl.ar_m |= self.place_mask(arena, *i, &fl.env);
                }
                self.addr_flow(arena, *i, fl)
            }
            Expr::Try(i) => { let r = self.expr_flow(arena, *i, fl); fl.ret_close |= fl.close; r }
            Expr::Cast { inner: i, .. } => self.expr_flow(arena, *i, fl),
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
            Expr::Catch { inner, arms, .. } => {
                let im = self.expr_flow(arena, *inner, fl);
                let (c0, mut c_acc, mut acc) = (fl.close, fl.close, im);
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
                    if self.is_global_place(arena, args[0].value) { fl.glob |= vm.0 | vm.1; }
                    fl.mut_p |= dm.0 | dm.1;
                    if !fl.in_arena_trust && self.is_ar_bi(arena, fl.is_ar, fl.has_ar, args[0].value) { fl.ar_m |= dm.0; }
                    expand_store(&mut fl.store, dm.0 | dm.1, vm.0 | vm.1); (0, 0)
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
                Some(ExprRes::Builtin(Builtin::Load | Builtin::Cast(_))) => args.first().map_or((0, 0), |a| self.expr_flow(arena, a.value, fl)),
                Some(ExprRes::EnumConstruct(..)) => args.iter().fold((0, 0), |a, x| or_pair(a, self.expr_flow(arena, x.value, fl))),
                Some(ExprRes::MethodCall { recv, func }) => self.call_flow(arena, id, Some(*recv), *func, args, fl),
                Some(ExprRes::PushFStr { recv, push_fn, .. }) => self.call_flow(arena, id, *recv, *push_fn, args, fl),
                Some(ExprRes::Fn(func)) => self.call_flow(arena, id, None, *func, args, fl),
                Some(ExprRes::IfaceCall { recv, iface, method }) => {
                    let rm = self.addr_flow(arena, *recv, fl);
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
                        else if ct != NO_TY && matches!(self.types.get(ct), Ty::FnPtr { .. } | Ty::Closure { .. }) { Some(fl.fg.get(&ct).copied().unwrap_or(u64::MAX)) } else { None };
                    let (mut all, mut g) = (0u64, 0u64);
                    for (ai, a) in args.iter().enumerate() { let am = self.expr_flow(arena, a.value, fl); let au = am.0 | am.1; all |= au; if let Some(m) = gm && self.is_escape_expr_ty(a.value) && (ai >= 63 || m & (1u64 << (ai + 1)) != 0) { g |= au; } }
                    if gm.is_some() { fl.mut_p |= all | cm_u; if !fl.in_arena_trust { fl.ar_m |= all | cm_u; } fl.glob |= g; expand_store(&mut fl.store, all, all); (if self.is_escape_expr_ty(id) { all | cm_u } else { all }, 0) } else { (0, 0) }
                }
            },
            _ => (0, 0),
        }
    }

    fn addr_flow(&self, arena: &Arena, mut id: ExprId, fl: &mut FlowCtx<'_>) -> (u64, u64) {
        loop { match arena.get_expr(id).0 {
            Expr::Field { base, .. } | Expr::Deref(base) => id = *base,
            Expr::Index { base, idx, .. } => { let _ = self.expr_flow(arena, *idx, fl); id = *base; }
            _ => return self.expr_flow(arena, id, fl),
        } }
    }

    fn call_flow(&self, arena: &Arena, id: ExprId, recv: Option<ExprId>, func: FnId, args: &[CallArg], fl: &mut FlowCtx<'_>) -> (u64, u64) {
        let has_r = self.fns[func.0 as usize].recv.is_some() || self.fns[func.0 as usize].recv_enum.is_some();
        let rm = recv.map_or_else(|| (u64::from(has_r), 0), |r| self.addr_flow(arena, r, fl));
        let (mut slots, mut dst_slots, mut glob_dst) = ([0u64; 64], [0u64; 64], u64::from(recv.is_some_and(|r| self.is_global_place(arena, r))));
        let rd = recv.map_or(rm.0 | rm.1, |r| self.dst_slot_mask(arena, r, rm.0 | rm.1));
        (slots[0], dst_slots[0]) = (rm.0 | rm.1, rd);
        let fi = func.0 as usize;
        let (fm, fa, fg, fc, fcp, fmp, fam) = (fl.rb[fi], fl.ra[fi], fl.sg[fi], fl.cl[fi], fl.clp[fi], fl.mp[fi], fl.am[fi]);
        let (mut out, mut out_a, mut hi_all) = (0u64, 0u64, 0u64);
        if fm & 1 != 0 { out |= rm.0; out_a |= rm.1; }
        if fa & 1 != 0 { out_a |= rm.0 | rm.1; }
        if fg & 1 != 0 { fl.glob |= rm.0 | rm.1; }
        if fmp & 1 != 0 {
            fl.mut_p |= rd;
            if fl.bm[fi] & 1 != 0 || recv.is_some_and(|r| self.mutates_storage(arena,r)) { fl.backing_m |= rd; }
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
                let dm = self.direct_mask_ext(arena, if wrap || self.is_ty(root, |t| matches!(t, Ty::Ptr { .. })) { root } else { r }, &fl.direct, &fl.env, fl.rb, wrap, 0);
                (dm, if wrap { dm } else { 0 })
            });
            fl.close |= m; fl.close_p |= mp_;
        }
        for (ai, a) in args.iter().enumerate() {
            let am = self.expr_flow(arena, a.value, fl);
            let au = am.0 | am.1;
            let ad = self.dst_slot_mask(arena, a.value, au);
            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            if pi < 63 { slots[pi + 1] |= au; dst_slots[pi + 1] |= ad; if self.is_global_place(arena, a.value) { glob_dst |= 1u64 << (pi + 1); } } else { hi_all |= au; }
            if pi < 63 {
                let bit = 1u64 << (pi + 1);
                if fm & bit != 0 { out |= am.0; out_a |= am.1; }
                if fa & bit != 0 { out_a |= au; }
                if fg & bit != 0 { fl.glob |= au; }
                if fmp & bit != 0 {
                    fl.mut_p |= ad;
                    if fl.bm[fi] & bit != 0 && self.transfers_storage(arena, a.value) { fl.backing_m |= ad; }
                }
                if !fl.in_arena_trust && (fam & bit != 0 || (fmp & bit != 0 && self.in_ar_place(arena, fl.is_ar, a.value))) { fl.ar_m |= am.0 & ad; }
                if fc & bit != 0 { let wrap = fcp & bit != 0; let dm = self.direct_mask_ext(arena, a.value, &fl.direct, &fl.env, fl.rb, wrap, 0); fl.close |= dm; if wrap { fl.close_p |= dm; } }
            }
        }
        for (d, &row0) in fl.sm[fi].iter().enumerate() {
            let mut row = row0;
            let is_gd = d < 64 && glob_dst & (1u64 << d) != 0;
            while row != 0 { let s = row.trailing_zeros() as usize; row &= row - 1; expand_store(&mut fl.store, dst_slots[d], slots[s]); if is_gd { fl.glob |= slots[s]; } }
        }
        if hi_all != 0 {
            let any_slot = slots.iter().fold(0u64, |x, &y| x | y) | hi_all;
            expand_store(&mut fl.store, any_slot, any_slot); fl.glob |= hi_all; fl.mut_p |= hi_all;
            fl.backing_m |= hi_all; if !fl.in_arena_trust { fl.ar_m |= hi_all; }
        }
        (out, out_a)
    }
}
