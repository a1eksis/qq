//! Interprocedural flow helpers for local points-to tracking, global/capture aliases, and closures.
use super::*;
use super::super::implicit::Binding;

#[derive(Clone, Copy)]
enum FlowStep { Deref, Slice }

pub(in super::super) fn merge_store_mats(st_m: &mut [Box<[u64]>], st_ma: &[Box<[u64]>]) {
    for (m, ma) in st_m.iter_mut().zip(st_ma) {
        if ma.is_empty() { continue; }
        let mut merged = vec![0u64; m.len().max(ma.len())];
        for (i, &v) in m.iter().enumerate() { merged[i] |= v; }
        for (i, &v) in ma.iter().enumerate() { merged[i] |= v; }
        *m = merged.into_boxed_slice();
    }
}

impl Checker<'_> {
    pub(in super::super) fn place_mask(&self, arena: &Arena, id: ExprId, fl: &FlowCtx<'_>) -> u64 {
        match self.expr_res.get(&id) {
            Some(ExprRes::SelfField(..)) => return 1,
            Some(ExprRes::WithField(wn, ..) | ExprRes::Local(wn)) => return fl.env.get(wn).map_or(0, |v| v.0 | v.1),
            Some(ExprRes::Capture(ci, _)) => return if fl.in_lambda { fl.cap_env.get(*ci).map_or(0, |v| v.0 | v.1) } else { 2 },
            _ => {}
        }
        if let Some(p) = self.projected_pointer(arena, id, fl) { return self.place_mask(arena, p, fl); }
        match arena.get_expr(id).0 {
            Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base) | Expr::Cast { inner: base, .. } | Expr::AddrOf(base) => self.place_mask(arena, *base, fl),
            Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } => self.place_mask(arena, *lhs, fl) | self.place_mask(arena, *rhs, fl),
            _ => 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn if_flow(&self, arena: &Arena, bind: Option<&str>, cond: ExprId, tb: &[StmtId], elifs: &[(Option<String>, ExprId, Vec<StmtId>)], eb: &[StmtId], fl: &mut FlowCtx<'_>, tail: bool) -> (u64, u64) {
        let cm = self.expr_flow(arena, cond, fl);
        if let Some(b) = bind {
            self.flow_drop(fl, Binding::Cond(cond), cm.0);
            self.bind_projection(arena, b, cond, cm, fl, None);
        }
        let (mut c0, mut c_acc) = (fl.close, 0u64);
        let mut m = self.stmts_flow(arena, tb, fl, tail);
        c_acc |= fl.close;
        for (ebn, ec, b) in elifs {
            fl.close = c0;
            let ecm = self.expr_flow(arena, *ec, fl);
            c0 = fl.close;
            if let Some(bn) = ebn {
                self.flow_drop(fl, Binding::Cond(*ec), ecm.0);
                self.bind_projection(arena, bn, *ec, ecm, fl, None);
            }
            let bm = self.stmts_flow(arena, b, fl, tail);
            m = (m.0 | bm.0, m.1 | bm.1);
            c_acc |= fl.close;
        }
        fl.close = c0;
        if eb.is_empty() { c_acc |= c0; }
        else { let bm = self.stmts_flow(arena, eb, fl, tail); m = (m.0 | bm.0, m.1 | bm.1); c_acc |= fl.close; }
        fl.close = c_acc;
        m
    }

    pub(in super::super) fn match_flow(&self, arena: &Arena, scrut: ExprId, arms: &[MatchArm], fl: &mut FlowCtx<'_>, tail: bool) -> (u64, u64) {
        let sm = self.expr_flow(arena, scrut, fl);
        let st = self.expr_ty[scrut.0 as usize];
        let (c0, mut c_acc, mut acc) = (fl.close, 0u64, (0, 0));
        for (ai, arm) in arms.iter().enumerate() {
            let key = (scrut, ai);
            self.flow_drop(fl, Binding::Scrutinee(key), sm.0);
            fl.close = c0;
            if st != NO_TY && let Some((eid, _)) = self.types.enum_id_of(st) {
                let en = &self.types.enums[eid.0 as usize];
                if sm.0 != 0 && !self.drops.implicit.by_site.is_empty() {
                    super::super::patterns::ignored(&arm.pat, en, |j, i, _| {
                        self.flow_drop(fl, Binding::Ignored(key, j, i), sm.0);
                    });
                }
                super::super::patterns::bindings(&arm.pat, en, &mut |i, b, ty| {
                    self.flow_drop(fl, Binding::Payload(key, i), sm.0);
                    if super::super::safety_util::is_escape_ty(&self.types, ty, &mut Vec::new()) {
                        self.bind_projection(arena, b, scrut, sm, fl, None);
                        if sm.0 != 0 && matches!(self.types.get(ty), Ty::Ptr { .. }) { *fl.direct.entry(b.into()).or_default() |= sm.0; }
                    }
                });
            }
            let am = self.stmts_flow(arena, &arm.body, fl, tail);
            acc = (acc.0 | am.0, acc.1 | am.1);
            c_acc |= fl.close;
        }
        if st == NO_TY || !match_is_exhaustive(&self.types, st, arms) { c_acc |= c0; }
        fl.close = c_acc;
        acc
    }

    pub(in super::super) fn loop_flow(&self, fl: &mut FlowCtx<'_>, mut step: impl FnMut(&mut FlowCtx<'_>)) {
        let entry = fl.close;
        for _ in 0..8 {
            let fields = (fl.field_ptrs.len(), fl.interior_ptrs.len(), fl.non_interior_ptrs.len());
            let (env, direct, pts, gl) = (fl.env.clone(), fl.direct.clone(), fl.pts.clone(), fl.glob_locals.clone());
            let caps = (fl.cap_env.clone(), fl.cap_dir.clone(), fl.cap_glob.clone(), fl.cap_write_b.clone(), fl.cap_write_a.clone(), fl.addr_caps, fl.cap_mut);
            let values = |f: &FlowCtx<'_>| (f.ret, f.ret_a, f.store, f.store_a, f.mut_slots, f.glob, f.close, f.close_p, f.ret_close, f.mut_p, f.ar_m, f.backing_m);
            let before = values(fl);
            step(fl);
            fl.close |= entry; // A loop may skip the restoring write.
            if before == values(fl) && env == fl.env && direct == fl.direct && pts == fl.pts && gl == fl.glob_locals
                && fields == (fl.field_ptrs.len(), fl.interior_ptrs.len(), fl.non_interior_ptrs.len())
                && caps == (fl.cap_env.clone(), fl.cap_dir.clone(), fl.cap_glob.clone(),
                    fl.cap_write_b.clone(), fl.cap_write_a.clone(), fl.addr_caps, fl.cap_mut) { return; }
        }
        for v in fl.env.values_mut() { *v = (fl.all_params, 0); }
        fl.ret |= fl.all_params; fl.ret_a = 0; fl.mut_slots = u64::MAX; fl.store_a = [0; 64]; fl.cap_mut = u64::MAX;
        (fl.store, fl.glob, fl.close, fl.close_p, fl.ret_close, fl.mut_p, fl.ar_m, fl.backing_m) = ([u64::MAX; 64], u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX);
    }

    pub(in super::super) fn with_direct_mask(&self, arena: &Arena, mut id: ExprId, fl: &FlowCtx<'_>) -> u64 {
        while let Expr::Field { base, .. } = *arena.get_expr(id).0 {
            if self.is_ty(base, |t| matches!(t, Ty::Ptr { .. })) { id = base; break; }
            id = base;
        }
        self.direct_mask(arena, id, fl)
    }

    pub(in super::super) fn is_global_flow(&self, arena: &Arena, mut id: ExprId, fl: &FlowCtx<'_>) -> bool {
        for _ in 0..32 {
            match self.expr_res.get(&id) {
                Some(ExprRes::Global(_)) => return true,
                Some(ExprRes::Capture(ci, _)) => {
                    return fl.in_lambda && fl.cap_glob.get(*ci).copied().unwrap_or(false);
                }
                Some(ExprRes::Local(n) | ExprRes::WithField(n, ..)) => return fl.glob_locals.contains(n),
                _ => {}
            }
            match arena.get_expr(id).0 {
                Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Slice { base, .. }
                | Expr::Deref(base) | Expr::AddrOf(base) | Expr::Try(base) | Expr::Cast { inner: base, .. } => id = *base,
                Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } | Expr::Coalesce { lhs, rhs } => {
                    return self.is_global_flow(arena, *lhs, fl) || self.is_global_flow(arena, *rhs, fl);
                }
                Expr::StructLit { fields, .. } => return fields.iter().any(|f| self.is_global_flow(arena, f.value, fl)),
                Expr::ArrayLit(es) => return es.iter().any(|&e| self.is_global_flow(arena, e, fl)),
                Expr::IfExpr { then_body, elifs, else_body, .. } => {
                    return [then_body.as_slice(), else_body.as_slice()].into_iter()
                        .chain(elifs.iter().map(|(_, _, b)| b.as_slice()))
                        .any(|b| b.last().is_some_and(|s| matches!(arena.get_stmt(*s).0, Stmt::Expr(e) if self.is_global_flow(arena, *e, fl))));
                }
                Expr::MatchExpr { arms, .. } => return arms.iter().any(|a| a.body.last().is_some_and(|s| matches!(arena.get_stmt(*s).0, Stmt::Expr(e) if self.is_global_flow(arena, *e, fl)))),
                Expr::Trust { body, .. } => return body.last().is_some_and(|s| matches!(arena.get_stmt(*s).0, Stmt::Expr(e) if self.is_global_flow(arena, *e, fl))),
                Expr::Catch { inner, arms, .. } => return self.is_global_flow(arena, *inner, fl)
                    || arms.iter().any(|a| a.body.last().is_some_and(|s| matches!(arena.get_stmt(*s).0, Stmt::Expr(e) if self.is_global_flow(arena, *e, fl)))),
                Expr::Call { args, .. } => match self.expr_res.get(&id) {
                    Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) => {
                        let fm = fl.rb.return_mask(f.0 as usize) | fl.ra[f.0 as usize];
                        if let Some(ExprRes::MethodCall { recv, .. }) = self.expr_res.get(&id)
                            && fm & 1 != 0 && self.is_global_flow(arena, *recv, fl) { return true; }
                        return args.iter().enumerate().any(|(ai, a)| {
                            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
                            pi < 63 && fm & (1u64 << (pi + 1)) != 0 && self.is_global_flow(arena, a.value, fl)
                        });
                    }
                    Some(ExprRes::EnumConstruct(..)) => return args.iter().any(|a| self.is_global_flow(arena, a.value, fl)),
                    _ => return false,
                },
                _ => return false,
            }
        }
        false
    }

    fn flow_place_locals(&self, arena: &Arena, mut id: ExprId, fl: &FlowCtx<'_>, out: &mut Vec<String>) {
        for _ in 0..32 {
            match self.expr_res.get(&id) {
                Some(ExprRes::Local(n) | ExprRes::WithField(n, ..)) => {
                    if !out.iter().any(|x| x == n) { out.push(n.clone()); }
                    return;
                }
                Some(ExprRes::Capture(ci, _)) if fl.in_lambda => {
                    let k = format!("__cap_{ci}");
                    if !out.iter().any(|x| x == &k) { out.push(k); }
                    return;
                }
                _ => {}
            }
            match arena.get_expr(id).0 {
                Expr::Field { base, .. } if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) => {
                    self.collect_flow_refs(arena, *base, fl, out, 0);
                    return;
                }
                Expr::Deref(b) => { self.collect_flow_refs(arena, *b, fl, out, 0); return; }
                Expr::Field { base: b, .. } | Expr::Index { base: b, .. } | Expr::Slice { base: b, .. }
                | Expr::Cast { inner: b, .. } | Expr::AddrOf(b) | Expr::Try(b) => id = *b,
                _ => { self.collect_flow_refs(arena, id, fl, out, 0); return; }
            }
        }
    }

    pub(in super::super) fn collect_flow_refs(&self, arena: &Arena, id: ExprId, fl: &FlowCtx<'_>, out: &mut Vec<String>, d: u32) {
        if d > 16 { return; }
        let push = |out: &mut Vec<String>, n: &str| { if !out.iter().any(|x| x == n) { out.push(n.to_string()); } };
        match arena.get_expr(id).0 {
            Expr::AddrOf(inner) => self.flow_place_locals(arena, *inner, fl, out),
            Expr::Ident(n) if matches!(self.expr_res.get(&id), Some(ExprRes::Local(_) | ExprRes::WithField(..))) => {
                let key = match self.expr_res.get(&id) { Some(ExprRes::WithField(wn, ..)) => wn.as_str(), _ => n.as_str() };
                if let Some(ps) = fl.pts.get(key) { for p in ps { push(out, p); } }
                if self.is_ty(id, |t| matches!(t, Ty::Array { .. })) { push(out, key); }
            }
            Expr::Ident(_) if fl.in_lambda && let Some(ExprRes::Capture(ci, _)) = self.expr_res.get(&id) => {
                let key = format!("__cap_{ci}");
                if let Some(ps) = fl.pts.get(&key) { for p in ps { push(out, p); } }
                if self.is_ty(id, |t| matches!(t, Ty::Array { .. })) { push(out, &key); }
            }
            Expr::Slice { base, .. } => {
                if self.is_ty(*base, |t| matches!(t, Ty::Array { .. }))
                    || (self.expr_ty[base.0 as usize] != NO_TY && self.vec_buf_elem(self.expr_ty[base.0 as usize]).is_some())
                {
                    self.flow_place_locals(arena, *base, fl, out);
                }
                self.collect_flow_refs(arena, *base, fl, out, d + 1);
            }
            Expr::Field { base, name } => {
                if name == "ptr" { self.flow_place_locals(arena, *base, fl, out); }
                else { self.collect_flow_refs(arena, *base, fl, out, d + 1); }
            }
            Expr::Index { base, .. } | Expr::Cast { inner: base, .. } | Expr::Try(base) => self.collect_flow_refs(arena, *base, fl, out, d + 1),
            Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } | Expr::Coalesce { lhs, rhs } => {
                self.collect_flow_refs(arena, *lhs, fl, out, d + 1);
                self.collect_flow_refs(arena, *rhs, fl, out, d + 1);
            }
            Expr::StructLit { fields, .. } => for f in fields { self.collect_flow_refs(arena, f.value, fl, out, d + 1); },
            Expr::ArrayLit(es) => for &e in es { self.collect_flow_refs(arena, e, fl, out, d + 1); },
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                for b in [then_body.as_slice(), else_body.as_slice()].into_iter().chain(elifs.iter().map(|(_, _, b)| b.as_slice())) {
                    if let Some(&s) = b.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { self.collect_flow_refs(arena, *e, fl, out, d + 1); }
                }
            }
            Expr::MatchExpr { arms, .. } => for a in arms {
                if let Some(&s) = a.body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { self.collect_flow_refs(arena, *e, fl, out, d + 1); }
            },
            Expr::Catch { inner, arms, .. } => {
                self.collect_flow_refs(arena, *inner, fl, out, d + 1);
                for a in arms {
                    if let Some(&s) = a.body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { self.collect_flow_refs(arena, *e, fl, out, d + 1); }
                }
            }
            Expr::Trust { body, .. } => if let Some(&s) = body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 {
                self.collect_flow_refs(arena, *e, fl, out, d + 1);
            },
            Expr::Call { args, .. } => match self.expr_res.get(&id) {
                Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) => {
                    let fm = fl.rb.return_mask(f.0 as usize) | fl.ra[f.0 as usize];
                    if let Some(ExprRes::MethodCall { recv, .. }) = self.expr_res.get(&id) && fm & 1 != 0 {
                        self.flow_place_locals(arena, *recv, fl, out);
                    }
                    for (ai, a) in args.iter().enumerate() {
                        let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
                        if pi < 63 && fm & (1u64 << (pi + 1)) != 0 { self.collect_flow_refs(arena, a.value, fl, out, d + 1); }
                    }
                }
                Some(ExprRes::EnumConstruct(..)) => for a in args { self.collect_flow_refs(arena, a.value, fl, out, d + 1); },
                _ => {}
            },
            Expr::Lambda { .. } => if let Some(ExprRes::Closure { captures, .. }) = self.expr_res.get(&id) {
                for (cn, oci, is_s) in captures {
                    if let Some(oc) = *oci && fl.in_lambda { push(out, &format!("__cap_{oc}")); }
                    else if *is_s { push(out, "self"); }
                    else { push(out, cn); }
                }
            },
            _ => {}
        }
    }

    pub(in super::super) fn flow_owner_ptr(&self, id: ExprId, fl: &FlowCtx<'_>) -> bool {
        self.is_ty(id, |t| matches!(t, Ty::Ptr { inner, is_const: false }
            if super::super::layout::value_node(&self.types, *inner, false).is_some_and(|i| fl.rb.owning[i])))
    }

    pub(in super::super) fn flow_close_arg(&self, arena: &Arena, call: ExprId, arg: ExprId, fl: &mut FlowCtx<'_>, wrap: bool) {
        // Closing &state.buf affects the same receiver as state.buf.close().
        if let Expr::AddrOf(field) = *arena.get_expr(arg).0
            && matches!(arena.get_expr(field).0, Expr::Field { .. }) && self.flow_owner_ptr(arg, fl)
        {
            self.close_receiver(arena, call, field, fl, wrap);
            return;
        }
        let wrap = wrap || self.field_pointer(arena, arg, fl);
        let dm = self.direct_mask_ext(arena, arg, fl, wrap, 0);
        fl.close |= dm;
        if wrap { fl.close_p |= dm; }
    }

    // A local slot can be rebound along just one branch, so a field source survives joins.
    pub(in super::super) fn field_pointer(&self, arena: &Arena, id: ExprId, fl: &FlowCtx<'_>) -> bool {
        if !self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) { return false; }
        let tail = |body: &[StmtId]| match body.last().map(|s| arena.get_stmt(*s).0) {
            Some(Stmt::Expr(e)) => self.field_pointer(arena, *e, fl),
            _ => true,
        };
        match arena.get_expr(id).0 {
            Expr::Ident(_) => match self.expr_res.get(&id) {
                Some(ExprRes::Local(n)) => fl.field_ptrs.contains(n),
                Some(ExprRes::SelfField(..) | ExprRes::WithField(..) | ExprRes::Capture(..)) => true,
                _ => false,
            },
            Expr::AddrOf(_) => false,
            Expr::IfExpr { then_body, elifs, else_body, .. } =>
                tail(then_body) || tail(else_body) || elifs.iter().any(|(_, _, b)| tail(b)),
            Expr::MatchExpr { arms, .. } => arms.iter().any(|arm| tail(&arm.body)),
            Expr::Call { .. } => self.forwarded_arg(arena, id, None).is_none_or(|arg| self.field_pointer(arena, arg, fl)),
            _ => true,
        }
    }

    pub(in super::super) fn track_flow_bind(&self, arena: &Arena, name: &str, val: ExprId, fl: &mut FlowCtx<'_>) {
        if self.field_pointer(arena, val, fl) { fl.field_ptrs.insert(name.to_string()); }
        if self.is_interior_ptr(arena, val, fl) { fl.interior_ptrs.insert(name.to_string()); }
        else { fl.non_interior_ptrs.insert(name.to_string()); }
        if self.is_global_flow(arena, val, fl) { fl.glob_locals.insert(name.to_string()); }
        let mut refs = Vec::new();
        self.collect_flow_refs(arena, val, fl, &mut refs, 0);
        if !refs.is_empty() {
            let entry = fl.pts.entry(name.to_string()).or_default();
            for r in refs { if r != name { entry.insert(r); } }
        }
    }

    pub(in super::super) fn flow_store_targets(&self, arena: &Arena, target: ExprId, fl: &FlowCtx<'_>) -> Vec<String> {
        let mut steps = Vec::new();
        let mut cur = target;
        loop {
            match *arena.get_expr(cur).0 {
                Expr::Deref(b) => { steps.push(FlowStep::Deref); cur = b; }
                Expr::Field { base, .. } => {
                    if self.is_ty(base, |t| matches!(t, Ty::Ptr { .. })) { steps.push(FlowStep::Deref); }
                    cur = base;
                }
                Expr::Index { base, .. } => {
                    if self.is_ty(base, |t| matches!(t, Ty::Ptr { .. })) { steps.push(FlowStep::Deref); cur = base; }
                    else if self.is_ty(base, |t| matches!(t, Ty::Slice { .. } | Ty::Bytes)) { steps.push(FlowStep::Slice); cur = Self::store_base(arena, base); }
                    else { cur = base; }
                }
                Expr::Slice { base, .. } => { steps.push(FlowStep::Slice); cur = base; }
                Expr::Cast { inner, .. } | Expr::AddrOf(inner) | Expr::Try(inner) => cur = inner,
                _ => break,
            }
        }
        let mut cur_names = Vec::new();
        let root_key = |r: Option<&ExprRes>| match r {
            Some(ExprRes::Local(n) | ExprRes::WithField(n, ..)) => Some(n.clone()),
            Some(ExprRes::Capture(ci, _)) if fl.in_lambda => Some(format!("__cap_{ci}")),
            _ => None,
        };
        if steps.is_empty() {
            if let Some(k) = root_key(self.expr_res.get(&cur)) { cur_names.push(k); }
            return cur_names;
        }
        steps.reverse();
        if let Some(k) = root_key(self.expr_res.get(&cur)) {
            cur_names.push(k);
        } else {
            self.collect_flow_refs(arena, cur, fl, &mut cur_names, 0);
            steps.remove(0);
        }
        for _ in steps {
            let mut next = Vec::new();
            for n in &cur_names {
                if let Some(ps) = fl.pts.get(n) {
                    for p in ps { if !next.iter().any(|x| x == p) { next.push(p.clone()); } }
                }
            }
            cur_names = next;
        }
        cur_names
    }

    pub(in super::super) fn assign_cap_flow(&self, arena: &Arena, ci: usize, value: ExprId, ev: (u64, u64), fl: &mut FlowCtx<'_>) {
        fl.cap_mut |= super::closure_flow::cap_bit(ci);
        if ci < fl.cap_env.len() && ev != (0, 0) {
            let e = &mut fl.cap_env[ci]; *e = (e.0 | ev.0, e.1 | ev.1);
            if ci < fl.cap_write_b.len() { fl.cap_write_b[ci] |= ev.0; fl.cap_write_a[ci] |= ev.1; }
            let dm = self.direct_mask(arena, value, fl); if dm != 0 && ci < fl.cap_dir.len() { fl.cap_dir[ci] |= dm; }
            if ci < fl.cap_glob.len() && fl.cap_glob[ci] { fl.glob |= ev.0 | ev.1; }
        }
        if ci < fl.cap_glob.len() && self.is_global_flow(arena, value, fl) { fl.cap_glob[ci] = true; }
        let ck = format!("__cap_{ci}");
        self.track_flow_bind(arena, &ck, value, fl);
    }

    fn update_flow_target(fl: &mut FlowCtx<'_>, t: &str, v: (u64, u64), is_g: bool, refs: &[String]) {
        if fl.in_lambda && let Some(s) = t.strip_prefix("__cap_") && let Ok(ci) = s.parse::<usize>() {
            fl.cap_mut |= super::closure_flow::cap_bit(ci);
            if v != (0, 0) && ci < fl.cap_env.len() {
                let e = &mut fl.cap_env[ci]; *e = (e.0 | v.0, e.1 | v.1);
                if ci < fl.cap_write_b.len() { fl.cap_write_b[ci] |= v.0; fl.cap_write_a[ci] |= v.1; }
                if ci < fl.cap_glob.len() && fl.cap_glob[ci] { fl.glob |= v.0 | v.1; }
            }
            if is_g && ci < fl.cap_glob.len() { fl.cap_glob[ci] = true; }
        } else {
            if v != (0, 0) {
                let e = fl.env.entry(t.to_string()).or_default();
                (e.0, e.1) = (e.0 | v.0, e.1 | v.1);
                fl.field_ptrs.insert(t.to_string());
                if fl.glob_locals.contains(t) { fl.glob |= v.0 | v.1; }
            }
            if is_g { fl.glob_locals.insert(t.to_string()); }
        }
        if !refs.is_empty() {
            let ps = fl.pts.entry(t.to_string()).or_default();
            for r in refs { if r != t { ps.insert(r.clone()); } }
        }
    }

    pub(in super::super) fn propagate_indirect_flow(&self, arena: &Arena, target: ExprId, value: ExprId, v: (u64, u64), fl: &mut FlowCtx<'_>) {
        let targets = self.flow_store_targets(arena, target, fl);
        let mut refs = Vec::new();
        self.collect_flow_refs(arena, value, fl, &mut refs, 0);
        let is_g = self.is_global_flow(arena, value, fl);
        for t in targets { Self::update_flow_target(fl, &t, v, is_g, &refs); }
    }

    pub(in super::super) fn propagate_call_store_flow(&self, arena: &Arena, dst_expr: ExprId, val: (u64, u64), fl: &mut FlowCtx<'_>) {
        if val == (0, 0) { return; }
        let mut targets = Vec::new();
        let is_clos = self.is_ty(dst_expr, |t| matches!(t, Ty::Closure { .. }));
        if is_clos || self.is_ty(dst_expr, |t| matches!(t, Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Bytes)) {
            self.collect_flow_refs(arena, dst_expr, fl, &mut targets, 0);
        } else {
            self.flow_place_locals(arena, dst_expr, fl, &mut targets);
        }
        for t in targets {
            if is_clos && let Some(&(tb, ta)) = fl.env.get(&t) {
                let mut d = tb | ta;
                while d != 0 { let i = d.trailing_zeros() as usize; d &= d - 1; fl.store[i] |= val.0; fl.store_a[i] |= val.1; }
            }
            Self::update_flow_target(fl, &t, val, false, &[]);
        }
    }

    pub(in super::super) fn lambda_flow(&self, arena: &Arena, id: ExprId, body: &[StmtId], fl: &mut FlowCtx<'_>) -> (u64, u64) {
        let Some(ExprRes::Closure { thunk, captures }) = self.expr_res.get(&id) else { return (0, 0) };
        fl.rb.observe(thunk.0 as usize);
        let cn = captures.len();
        let (mut cap_env, mut cap_dir, mut cap_glob) = (Vec::with_capacity(cn), Vec::with_capacity(cn), Vec::with_capacity(cn));
        let mut cap_out = 0u64;
        for (cn_, oci, is_s) in captures {
            let (ev, dm, gl) = if let Some(ci) = *oci {
                (fl.cap_env.get(ci).copied().unwrap_or((0, 0)), fl.cap_dir.get(ci).copied().unwrap_or(0), fl.cap_glob.get(ci).copied().unwrap_or(false))
            } else if *is_s { ((1, 0), 1, false) }
            else { (fl.env.get(cn_).copied().unwrap_or((0, 0)), fl.direct.get(cn_).copied().unwrap_or(0), fl.glob_locals.contains(cn_)) };
            if fl.in_lambda { cap_out |= ev.0; }
            cap_env.push(ev); cap_dir.push(dm); cap_glob.push(gl);
        }
        let mut sub = FlowCtx {
            rb: fl.rb, ra: fl.ra, sm: fl.sm, sm_a: fl.sm_a, sg: fl.sg, cl: fl.cl, clp: fl.clp, mp: fl.mp, am: fl.am, bm: fl.bm,
            is_ar: fl.is_ar, has_ar: fl.has_ar, fg: fl.fg, fe: fl.fe,
            env: FxMap::default(), direct: FxMap::default(), pts: FxMap::default(), glob_locals: FxSet::default(), field_ptrs: FxSet::default(), interior_ptrs: FxSet::default(), non_interior_ptrs: FxSet::default(),
            cap_env, cap_dir, cap_glob, cap_write_b: vec![0; cn], cap_write_a: vec![0; cn],
            record: None, ret_ty: self.fns[thunk.0 as usize].ret, addr_caps: 0, cap_mut: 0, in_lambda: true,
            all_params: fl.all_params, mut_slots: fl.mut_slots, record_vec: fl.record_vec,
            has_alloc: fl.has_alloc, in_trust: fl.in_trust, in_arena_trust: fl.in_arena_trust,
            ret: 0, ret_a: 0, store: [0; 64], store_a: [0; 64], glob: 0, close: 0, close_p: 0, ret_close: 0, mut_p: 0, ar_m: 0, backing_m: 0,
        };
        self.stmts_flow(arena, body, &mut sub, true);
        fl.mut_slots |= sub.mut_slots; fl.mut_p |= sub.mut_p; fl.ar_m |= sub.ar_m; fl.backing_m |= sub.backing_m;
        fl.close |= sub.close | sub.ret_close; fl.close_p |= sub.close_p; fl.glob |= sub.glob;
        for i in 0..64 { fl.store[i] |= sub.store[i]; fl.store_a[i] |= sub.store_a[i]; }
        for (ci, (cn_, oci, is_s)) in captures.iter().enumerate() {
            let (wb, wa, dm, gl) = (sub.cap_write_b[ci], sub.cap_write_a[ci], sub.cap_dir[ci], sub.cap_glob[ci]);
            if let Some(oc) = *oci {
                if oc < fl.cap_env.len() && (wb != 0 || wa != 0) {
                    let e = &mut fl.cap_env[oc]; *e = (e.0 | wb, e.1 | wa);
                    if oc < fl.cap_write_b.len() { fl.cap_write_b[oc] |= wb; fl.cap_write_a[oc] |= wa; }
                    if oc < fl.cap_dir.len() { fl.cap_dir[oc] |= dm; }
                    if oc < fl.cap_glob.len() && fl.cap_glob[oc] { fl.glob |= wb | wa; }
                }
                if gl && oc < fl.cap_glob.len() { fl.cap_glob[oc] = true; }
                if sub.addr_caps & super::closure_flow::cap_bit(ci) != 0 { fl.addr_caps |= super::closure_flow::cap_bit(oc); }
                if sub.cap_mut & super::closure_flow::cap_bit(ci) != 0 { fl.cap_mut |= super::closure_flow::cap_bit(oc); }
            } else if !*is_s {
                if wb != 0 || wa != 0 {
                    let e = fl.env.entry(cn_.clone()).or_default(); *e = (e.0 | wb, e.1 | wa);
                    if dm != 0 { *fl.direct.entry(cn_.clone()).or_default() |= dm; }
                    fl.field_ptrs.insert(cn_.clone());
                    if fl.glob_locals.contains(cn_) { fl.glob |= wb | wa; }
                }
                if gl { fl.glob_locals.insert(cn_.clone()); }
            }
            if let Some(ps) = sub.pts.get(&format!("__cap_{ci}")) {
                let dst_k = oci.map(|oc| format!("__cap_{oc}")).unwrap_or_else(|| cn_.clone());
                for r in ps {
                    if let Some(rs) = r.strip_prefix("__cap_") && let Ok(cj) = rs.parse::<usize>() && let Some((rn, roci, false)) = captures.get(cj) {
                        let rk = roci.map(|oc| format!("__cap_{oc}")).unwrap_or_else(|| rn.clone());
                        if rk != dst_k { fl.pts.entry(dst_k.clone()).or_default().insert(rk); }
                    }
                }
            }
        }
        (sub.ret | cap_out, sub.ret_a)
    }
}
