use super::collect::Checker;
use super::implicit::Binding;
use super::fx::*;
use super::safety_cache::FlowInputs;
pub(super) use super::safety_arena::{ReceiverWrite, SafetySummaries, StoreMat};
use super::safety_util::*;
use super::*;

pub(super) struct FlowCtx<'a> {
    pub rb: FlowInputs<'a>, pub ra: &'a [u64], pub sm: &'a [Box<[u64]>], pub sm_a: &'a [Box<[u64]>], pub sg: &'a [u64], pub cl: &'a [u64], pub clp: &'a [u64], pub mp: &'a [u64], pub am: &'a [u64], pub bm: &'a [u64],
    pub is_ar: &'a [bool], pub has_ar: &'a [bool], pub fg: &'a FxMap<TyId, u64>, pub fe: &'a FxMap<TyId, u64>,
    pub record: Option<StmtId>, pub ret_ty: TyId,
    pub env: FxMap<String, (u64, u64)>, pub direct: FxMap<String, u64>, pub pts: FxMap<String, FxSet<String>>, pub glob_locals: FxSet<String>, pub field_ptrs: FxSet<String>, pub interior_ptrs: FxSet<String>, pub non_interior_ptrs: FxSet<String>,
    pub cap_env: Vec<(u64, u64)>, pub cap_dir: Vec<u64>, pub cap_glob: Vec<bool>, pub cap_write_b: Vec<u64>, pub cap_write_a: Vec<u64>,
    pub addr_caps: u64, pub cap_mut: u64, pub in_lambda: bool,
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

impl FlowCtx<'_> {
    fn cleanup_input(&mut self, method: FnId, mask: u64) {
        if mask == 0 { return; }
        let i = method.0 as usize; self.rb.observe(i);
        if self.clp[i] & 1 != 0 { self.ret_close |= mask; self.close_p |= mask; self.mut_p |= mask; }
    }
}

impl Checker<'_> {
    pub(super) fn flow_drop(&self, fl: &mut FlowCtx<'_>, site: Binding, mask: u64) {
        let plan = &self.drops.implicit;
        if mask == 0 || plan.by_site.is_empty() { return; }
        let idx = plan.by_site.get(&site).copied().or_else(|| plan.writes.get(&site).map(|w| w.0));
        if let Some(f) = idx.and_then(|i| plan.owners[i].method) { fl.cleanup_input(f, mask); }
    }

    #[inline] pub(super) fn direct_mask(&self, arena: &Arena, id: ExprId, fl: &FlowCtx<'_>) -> u64 { self.direct_mask_ext(arena, id, fl, false, 0) }

    // Evaluate the address once, including calls and branches that select a destination.
    fn write_mask(&self, arena: &Arena, target: ExprId, fl: &mut FlowCtx<'_>) -> u64 {
        let (b, a) = self.addr_flow(arena, target, fl, false);
        let full = b | a;
        if full == 0 || self.inline_local(arena, target) { return 0; }
        self.dst_slot_mask(arena, target, full)
    }

    // A pointer bound from a tuple, optional, enum or collection may select a borrowed field.
    pub(super) fn bind_projection(&self, arena: &Arena, name: &str, val: ExprId, m: (u64, u64), fl: &mut FlowCtx<'_>, slot: Option<usize>) {
        add_env(&mut fl.env, name, m);
        if m.0 != 0 && slot.and_then(|i| self.forwarded_arg(arena, val, Some(i)))
            .is_none_or(|a| self.field_pointer(arena, a, fl) || self.direct_mask(arena, a, fl) != 0)
        { fl.field_ptrs.insert(name.to_owned()); }
        self.track_flow_bind(arena, name, val, fl);
    }

    // An implicit array view borrows the same place as value[..]. A fixed-array
    // destination still copies the elements. Evaluate the source exactly once.
    fn binding_flow(&self, arena: &Arena, id: ExprId, ty: TyId, local: bool, fl: &mut FlowCtx<'_>) -> (u64, u64) {
        if self.borrow_view(id, ty) { return self.addr_flow(arena, id, fl, true); }
        let v = self.expr_flow(arena, id, fl);
        // A copied implicit scalar, like a named field read, does not borrow its receiver.
        if local && self.numeric_element(self.expr_ty[id.0 as usize], false)
            && matches!(self.expr_res.get(&id), Some(ExprRes::WithField(..) | ExprRes::SelfField(..))) { return (0, 0); }
        if local || self.is_escape_expr_ty(id) { v } else { (0, 0) }
    }

    pub(super) fn stmts_flow(&self, arena: &Arena, stmts: &[StmtId], fl: &mut FlowCtx<'_>, tail: bool) -> (u64, u64) {
        let mut last = (0, 0);
        let mut record = None;
        for (i, &sid) in stmts.iter().enumerate() {
            fl.record = record.filter(|_| self.immediate_record_use(arena, sid));
            // Plain scalar bindings and discards cannot rebind pointers or run cleanup.
            record = fl.record.filter(|_| {
                let ty = match arena.get_stmt(sid).0 {
                    Stmt::DeclVar { .. } => self.stmt_var_ty.get(&sid).copied().unwrap_or(NO_TY),
                    Stmt::Assign { target, op: AssignOp::Set, .. } if self.is_local_expr(*target) =>
                        self.expr_ty[target.0 as usize],
                    Stmt::Assign { target, op: AssignOp::Set, value }
                        if matches!(arena.get_expr(*target).0, Expr::Ident(n) if n == "_") => self.expr_ty[value.0 as usize],
                    _ => NO_TY,
                };
                self.numeric_element(ty, false)
            });
            let is_t = tail && i + 1 == stmts.len();
            last = match arena.get_stmt(sid).0 {
                Stmt::Expr(e) => {
                    let v = if is_t && fl.ret_ty != NO_TY && self.borrow_view(*e, fl.ret_ty) { self.addr_flow(arena, *e, fl, true) } else { self.expr_flow(arena, *e, fl) };
                    if is_t { let pv = promote_arena(fl, v); fl.ret |= pv.0; fl.ret_a |= pv.1; }
                    v
                }
                Stmt::DeclVar { name, value: Some(v), .. } => {
                    if matches!(arena.get_expr(*v).0, Expr::StructLit { .. }) { record = Some(sid); }
                    let ty = self.stmt_var_ty.get(&sid).copied().unwrap_or(NO_TY);
                    let m = self.binding_flow(arena, *v, ty, true, fl);
                    self.flow_drop(fl, Binding::Local(sid, 0), m.0);
                    add_env(&mut fl.env, name, m); self.track_flow_bind(arena, name, *v, fl);
                    let dm = self.direct_mask(arena, *v, fl); if dm != 0 { *fl.direct.entry(name.clone()).or_default() |= dm; }
                    (0, 0)
                }
                Stmt::UseBind { name, value: v } => {
                    let m = self.expr_flow(arena, *v, fl); add_env(&mut fl.env, name, m); self.track_flow_bind(arena, name, *v, fl);
                    let dm = self.direct_mask(arena, *v, fl); if dm != 0 { *fl.direct.entry(name.clone()).or_default() |= dm; }
                    if let Some(&method) = self.stmt_close.get(&sid) { fl.cleanup_input(method, m.0); }
                    if self.stmt_close.contains_key(&sid) && self.is_ty(*v, |t| matches!(t, Ty::Ptr { .. })) {
                        fl.close |= dm; fl.mut_p |= m.0 | m.1;
                        if !fl.in_arena_trust && self.is_ar_bi(arena, fl.is_ar, fl.has_ar, *v) { fl.ar_m |= m.0; }
                    }
                    (0, 0)
                }
                Stmt::Unpack { names, value: v, .. } => {
                    let m = self.expr_flow(arena, *v, fl);
                    let dm = self.direct_mask(arena, *v, fl);
                    for (j, nm) in names.iter().enumerate() {
                        self.flow_drop(fl, Binding::Local(sid, j), m.0);
                        if nm == "_" { continue; }
                        self.bind_projection(arena, nm, *v, m, fl, Some(j));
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
                    let dest = self.expr_res.get(target);
                    let first = target_first(arena, indirect_target(arena, *target));
                    let early = first.then(|| self.write_mask(arena, *target, fl));
                    let v = self.binding_flow(arena, *value, self.expr_ty[target.0 as usize], matches!(dest, Some(ExprRes::Local(_))), fl);
                    self.flow_drop(fl, Binding::Local(sid, 0), v.0);
                    if let Some(ExprRes::Local(n)) = dest {
                        if *op == AssignOp::Set && matches!(arena.get_expr(*value).0, Expr::StructLit { .. }) { record = Some(sid); }
                        self.track_flow_bind(arena, n, *value, fl);
                        if v != (0, 0) {
                            add_env(&mut fl.env, n, v);
                            let dm = self.direct_mask(arena, *value, fl); if dm != 0 { *fl.direct.entry(n.clone()).or_default() |= dm; }
                        }
                    } else if fl.in_lambda && let Some(ExprRes::Capture(ci, _)) = dest {
                        self.assign_cap_flow(arena, *ci, *value, v, fl);
                    } else {
                        let dpm = early.unwrap_or_else(|| self.write_mask(arena, *target, fl));
                        if !self.is_interior_target(arena, *target, fl) { fl.mut_p |= dpm; }
                        if !fl.in_arena_trust && (self.in_ar_place(arena, fl.is_ar, *target) || self.ty_has_ar_expr(fl.has_ar, *target)) { fl.ar_m |= dpm; }
                        if *op == AssignOp::Set && let Expr::Deref(inner) = arena.get_expr(*target).0 {
                            let dm = self.direct_mask(arena, *inner, fl);
                            if dm.is_power_of_two() { fl.close &= !dm; }
                        }
                        self.propagate_indirect_flow(arena, *target, *value, v, fl);
                        if v != (0, 0) {
                            if self.is_global_flow(arena, *target, fl) { fl.glob |= v.0 | v.1; }
                            expand_store(&mut fl.store, dpm, v.0); expand_store(&mut fl.store_a, dpm, v.1);
                        }
                    }
                    (0, 0)
                }
                Stmt::IncDec { target, .. } => {
                    if !matches!(self.expr_res.get(target), Some(ExprRes::Local(_))) {
                        let dpm = self.write_mask(arena, *target, fl);
                        if !self.is_interior_target(arena, *target, fl) { fl.mut_p |= dpm; }
                        if !fl.in_arena_trust && self.in_ar_place(arena, fl.is_ar, *target) { fl.ar_m |= dpm; }
                    }
                    (0, 0)
                }
                Stmt::Return(val) => {
                    if let Some(v) = val { let m = if fl.ret_ty != NO_TY && self.borrow_view(*v, fl.ret_ty) { self.addr_flow(arena, *v, fl, true) } else { self.expr_flow(arena, *v, fl) }; let pm = promote_arena(fl, m); fl.ret |= pm.0; fl.ret_a |= pm.1; }
                    fl.ret_close |= fl.close; fl.close = 0; (0, 0)
                }
                Stmt::Fail(_) | Stmt::Break | Stmt::Continue => { fl.ret_close |= fl.close; fl.close = 0; (0, 0) }
                Stmt::Guard { cond, action } => {
                    let _ = self.expr_flow(arena, *cond, fl);
                    let cg = fl.close;
                    if let GuardAction::Return(Some(v)) = action { let m = if fl.ret_ty != NO_TY && self.borrow_view(*v, fl.ret_ty) { self.addr_flow(arena, *v, fl, true) } else { self.expr_flow(arena, *v, fl) }; let pm = promote_arena(fl, m); fl.ret |= pm.0; fl.ret_a |= pm.1; }
                    fl.ret_close |= fl.close; fl.close = cg; (0, 0)
                }
                Stmt::If { cond_bind, cond, then_body, elifs, else_body } => self.if_flow(arena, cond_bind.as_deref(), *cond, then_body, elifs, else_body, fl, is_t),
                Stmt::Match { scrut, arms } => self.match_flow(arena, *scrut, arms, fl, is_t),
                Stmt::While { bind, cond, invs, body } => {
                    self.loop_flow(fl, |f| {
                        let cm = self.expr_flow(arena, *cond, f);
                        if let Some(b) = bind {
                            self.flow_drop(f, Binding::Cond(*cond), cm.0);
                            self.bind_projection(arena, b, *cond, cm, f, None);
                        }
                        for &iv in invs { let _ = self.expr_flow(arena, iv, f); }
                        let _ = self.stmts_flow(arena, body, f, false);
                    });
                    (0, 0)
                }
                Stmt::ForRange { start, end, filter, invs, body, .. } => {
                    let _ = self.expr_flow(arena, *start, fl); let _ = self.expr_flow(arena, *end, fl);
                    self.loop_flow(fl, |f| {
                        for &e in filter.iter().chain(invs) { let _ = self.expr_flow(arena, e, f); }
                        let _ = self.stmts_flow(arena, body, f, false);
                    });
                    (0, 0)
                }
                Stmt::ForIter { var, iter, filter, invs, body, .. } => {
                    let im = self.expr_flow(arena, *iter, fl);
                    let borrows = self.stmt_var_ty.get(&sid).is_none_or(|&t| t == NO_TY || is_escape_ty(&self.types, t, &mut Vec::new()));
                    self.loop_flow(fl, |f| {
                        if borrows { self.bind_projection(arena, var, *iter, im, f, None); }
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
        fl.record = None;
        last
    }

    pub(super) fn expr_flow(&self, arena: &Arena, id: ExprId, fl: &mut FlowCtx<'_>) -> (u64, u64) {
        let v = self.value_flow(arena, id, fl);
        if v.0 != 0 && let Some(&(method, _)) = self.drops.implicit.temps.get(&id) {
            fl.cleanup_input(method, v.0);
        }
        v
    }

    fn value_flow(&self, arena: &Arena, id: ExprId, fl: &mut FlowCtx<'_>) -> (u64, u64) {
        use RuntimeFn as R;
        match arena.get_expr(id).0 {
            Expr::Ident(n) => match self.expr_res.get(&id) {
                Some(ExprRes::Local(_)) => fl.env.get(n).copied().unwrap_or((0, 0)),
                Some(ExprRes::SelfField(..)) => (1, 0),
                Some(ExprRes::WithField(wn, ..)) => fl.env.get(wn).copied().unwrap_or((0, 0)),
                Some(ExprRes::Capture(ci, _)) => if fl.in_lambda { fl.cap_env.get(*ci).copied().unwrap_or((0, 0)) } else { (2, 0) },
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
            Expr::Try(i) => {
                let r = self.expr_flow(arena, *i, fl);
                if self.try_can_exit(id, *i) { fl.ret_close |= fl.close; }
                r
            }
            Expr::Cast { inner: i, .. } => {
                let ty = self.expr_ty[id.0 as usize];
                let m = if self.borrow_view(*i, ty) { self.addr_flow(arena, *i, fl, true) } else { self.expr_flow(arena, *i, fl) };
                if m != (0, 0) && ty != NO_TY && contains_mut_ptr(&self.types, ty, &mut Vec::new()) { fl.mut_slots |= m.0 | m.1; }
                m
            }
            Expr::Deref(i) | Expr::Field { base: i, .. } => {
                let base = if fl.record.is_some() || (matches!(arena.get_expr(*i).0, Expr::StructLit { .. }) && !self.drops.implicit.temps.contains_key(i)) {
                    self.projected_pointer(arena, id, fl).unwrap_or(*i)
                } else { *i };
                let m = self.expr_flow(arena, base, fl);
                if self.is_escape_expr_ty(id) { m } else { (0, 0) }
            }
            Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } | Expr::Coalesce { lhs, rhs } => {
                let (a, b) = (self.expr_flow(arena, *lhs, fl), self.expr_flow(arena, *rhs, fl)); or_pair(a, b)
            }
            Expr::Binary { lhs, rhs, .. } => { let _ = self.expr_flow(arena, *lhs, fl); let _ = self.expr_flow(arena, *rhs, fl); (0, 0) }
            Expr::Unary { inner, .. } => { let _ = self.expr_flow(arena, *inner, fl); (0, 0) }
            Expr::FStr(ps) => { for p in ps { if let FPart::Expr(e, _) = p { let _ = self.expr_flow(arena, *e, fl); } } (0, 0) }
            Expr::ArrayLit(es) => {
                let ty = self.array_element_type(id);
                es.iter().fold((0, 0), |a, &e| or_pair(a, self.binding_flow(arena, e, ty, true, fl)))
            }
            Expr::StructLit { fields, .. } => fields.iter().enumerate().fold((0, 0), |a, (i, f)| {
                let dst = self.view_field_type(arena, id, i, f);
                or_pair(a, self.binding_flow(arena, f.value, dst, self.expr_iface_box.contains_key(&f.value), fl))
            }),
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => self.if_flow(arena, cond_bind.as_deref(), *cond, then_body, elifs, else_body, fl, false),
            Expr::MatchExpr { scrut, arms } => self.match_flow(arena, *scrut, arms, fl, false),
            Expr::Catch { inner, arms, propagate } => {
                let im = self.expr_flow(arena, *inner, fl);
                let (c0, mut c_acc, mut acc) = (fl.close, fl.close, im);
                if *propagate && self.catch_has_unhandled(*inner, arms) { fl.ret_close |= c0; }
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
                    fl.mut_slots |= dm.0 | dm.1;
                    if !self.is_interior_ptr(arena, args[0].value, fl) { fl.mut_p |= dm.0 | dm.1; }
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
                    self.call_flow(arena, id, Some(args[0].value), f, &[], fl)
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
                    let cg = (self.types.ifaces[iface.0 as usize].methods[*method].effects.0 & (Effects::MEM.0 | Effects::STATE.0)) != 0;
                    let (mut all, mut g) = (rm.0 | rm.1, if cg { rm.0 | rm.1 } else { 0 });
                    for a in args { let am = self.expr_flow(arena, a.value, fl); let au = am.0 | am.1; all |= au; if cg && self.is_escape_expr_ty(a.value) { g |= au; } }
                    fl.mut_p |= all; if !fl.in_arena_trust { fl.ar_m |= all; } fl.glob |= g; expand_store(&mut fl.store, all, all); (if self.is_send_expr_ty(id) { 0 } else { all }, 0)
                }
                Some(ExprRes::Builtin(b)) => {
                    let mi = match b { Builtin::MemZero | Builtin::MemCopy | Builtin::Rt(R::SysRandom | R::Sha256Block | R::AtomicStore | R::AtomicAdd | R::AtomicSub | R::AtomicXchg | R::AtomicCas) => Some(0), Builtin::Rt(R::ReadFd | R::PreadFd | R::Stat) => Some(1), Builtin::Rt(R::PollFds | R::Reactor) => Some(2), _ => None };
                    for (ai, a) in args.iter().enumerate() {
                        let m = self.expr_flow(arena, a.value, fl);
                        if mi == Some(ai) {
                            if !self.is_interior_ptr(arena, a.value, fl) { fl.mut_p |= m.0 | m.1; }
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
                resolved => {
                    if let Some(f) = self.known_fn(*callee, args.len()) {
                        return self.call_flow(arena, id, None, f, args, fl);
                    }
                    let cm = self.expr_flow(arena, *callee, fl);
                    let ct = self.expr_ty[callee.0 as usize];
                    let cm_u = if ct != NO_TY && matches!(self.types.get(ct), Ty::Closure { .. }) { cm.0 | cm.1 } else { 0 };
                    let external = matches!(resolved, Some(ExprRes::ExternFn(_)));
                    let gm = if external { Some(u64::MAX) }
                        else if ct != NO_TY && matches!(self.types.get(ct), Ty::FnPtr { .. } | Ty::Closure { .. }) { Some(fl.rb.global_mask(fl.fg, ct)) } else { None };
                    let em = if cm_u != 0 { fl.rb.global_mask(fl.fe, ct) } else { 0 };
                    let (mut all, mut g, mut env_in) = (0u64, 0u64, 0u64);
                    let indirect = gm.is_some() && !external;
                    for (ai, a) in args.iter().enumerate() {
                        let pt = self.view_param_type(a.value, *callee, resolved, ai);
                        let am = self.binding_flow(arena, a.value, pt, false, fl);
                        let au = am.0 | am.1;
                        all |= au;
                        if let Some(m) = gm && (ai >= 63 || m & (1u64 << (ai + 1)) != 0) { g |= au; }
                        if cm_u != 0 && (ai >= 63 || em & (1u64 << (ai + 1)) != 0) { env_in |= au; }
                        // An unknown callback can close a forwarded pointer to an owner.
                        if indirect && au != 0 && self.flow_owner_ptr(a.value, fl) && self.call_arg_is_mut(*callee, resolved, ai) {
                            self.flow_close_arg(arena, id, a.value, fl, false);
                        }
                    }
                    fl.rb.invoke(cm_u, all);
                    self.flow_closure_env_store(arena, *callee, cm_u, env_in, &mut g, fl);
                    if gm.is_some() { fl.mut_p |= all | cm_u; if !fl.in_arena_trust { fl.ar_m |= all | cm_u; } fl.glob |= g; expand_store(&mut fl.store, all, all); (if self.is_send_expr_ty(id) { 0 } else if self.is_escape_expr_ty(id) { all | cm_u } else { all }, 0) } else { (0, 0) }
                }
            },
            _ => (0, 0),
        }
    }

    fn addr_flow(&self, arena: &Arena, mut id: ExprId, fl: &mut FlowCtx<'_>, record_addr: bool) -> (u64, u64) {
        let mut derefed = false;
        loop { match arena.get_expr(id).0 {
            Expr::Deref(base) => { derefed = true; id = *base; }
            Expr::Field { base, .. } => {
                derefed |= self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. }));
                id = if !record_addr || derefed { self.projected_pointer(arena, id, fl).unwrap_or(*base) } else { *base };
            }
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
        let mut rd = recv.map_or(rm.0 | rm.1, |r| self.dst_slot_mask(arena, r, rm.0 | rm.1));
        (slots[0], dst_slots[0], spairs[0], sexprs[0]) = (rm.0 | rm.1, rd, rm, recv);
        let mut record = None;
        if let Some(r) = recv && (!fl.sm[fi].is_empty() || !fl.sm_a[fi].is_empty())
            && (fl.record.is_some() || matches!(arena.get_expr(r).0, Expr::StructLit { .. }))
            && let Some((dst, src)) = self.setter_args(arena, r, func, args.len(), fl)
        {
            rd = self.place_mask(arena, dst, fl);
            dst_slots[0] = rd;
            // A named record retains the write, and its pointer can refer to a local.
            if self.is_local_expr(r) { record = Some(r); }
            sexprs[0] = Some(dst);
            if let Some(s) = src { spairs[0] = self.expr_flow(arena, s, fl); }
        }
        let (mut out, mut out_a, mut hi_all) = (0u64, 0u64, 0u64);
        if fm & 1 != 0 { out |= rm.0; out_a |= rm.1; }
        if fa & 1 != 0 { out_a |= rm.0 | rm.1; }
        if fg & 1 != 0 { fl.glob |= rm.0 | rm.1; }
        if fmp & 1 != 0 && (fc & 1 != 0 || !recv.is_some_and(|r| self.is_interior_target(arena, r, fl))) {
            fl.mut_p |= rd;
            if fl.bm[fi] & 1 != 0 || recv.is_some_and(|r| self.mutates_storage(arena,r)) { fl.backing_m |= rd; }
            else if rd & fl.record_vec != 0 && recv.is_some_and(|r| !self.record_vector(self.expr_ty[r.0 as usize])) { fl.backing_m |= rd & fl.record_vec; }
        }
        if !fl.in_arena_trust && (fam & 1 != 0 || (fmp & 1 != 0 && recv.is_some_and(|r| self.in_ar_place(arena, fl.is_ar, r)))) { fl.ar_m |= rm.0 & rd; }
        if fc & 1 != 0 {
            if let Some(r) = recv { self.close_receiver(arena, id, r, fl, fcp & 1 != 0); }
            else if has_r { fl.close |= 1; fl.close_p |= fcp & 1; }
        }
        for (ai, a) in args.iter().enumerate() {
            let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let pt = self.fns[fi].params.get(pi).map_or(NO_TY, |p| p.1);
            let am = if self.borrow_view(a.value, pt) { self.addr_flow(arena, a.value, fl, true) } else { self.expr_flow(arena, a.value, fl) };
            let au = am.0 | am.1;
            let ad = self.dst_slot_mask(arena, a.value, au);
            let slot = pi.min(62) + 1;
            let bit = 1u64 << slot;
            if pi >= 63 { hi_all |= au; }
            slots[slot] |= au; dst_slots[slot] |= ad; spairs[slot] = or_pair(spairs[slot], am); sexprs[slot] = Some(a.value);
            if self.is_global_flow(arena, a.value, fl) { glob_dst |= bit; }
            if fm & bit != 0 { out |= am.0; out_a |= am.1; }
            if fa & bit != 0 { out_a |= au; }
            if fg & bit != 0 { fl.glob |= au; }
            if fmp & bit != 0 && (fc & bit != 0 || !self.is_interior_ptr(arena, a.value, fl)) {
                fl.mut_p |= ad;
                if fl.bm[fi] & bit != 0 && self.transfers_storage(arena, a.value) { fl.backing_m |= ad; }
                else if ad & fl.record_vec != 0 && !self.record_vector(self.expr_ty[a.value.0 as usize]) { fl.backing_m |= ad & fl.record_vec; }
            }
            if !fl.in_arena_trust && (fam & bit != 0 || (fmp & bit != 0 && self.in_ar_place(arena, fl.is_ar, a.value))) { fl.ar_m |= am.0 & ad; }
            if fc & bit != 0 { self.flow_close_arg(arena, id, a.value, fl, fcp & bit != 0); }
        }
        fl.rb.forward(fi, &slots);
        for d in 0..fl.sm[fi].len().max(fl.sm_a[fi].len()) {
            let (mut r0, mut ra) = (fl.sm[fi].get(d).copied().unwrap_or(0), fl.sm_a[fi].get(d).copied().unwrap_or(0));
            let (is_gd, mut sv) = (glob_dst & (1u64 << d) != 0, (0u64, 0u64));
            while r0 != 0 { let s = r0.trailing_zeros() as usize; r0 &= r0 - 1; expand_store(&mut fl.store, dst_slots[d], spairs[s].0); expand_store(&mut fl.store_a, dst_slots[d], spairs[s].1); if is_gd { fl.glob |= slots[s]; } sv = or_pair(sv, spairs[s]); }
            while ra != 0 { let s = ra.trailing_zeros() as usize; ra &= ra - 1; expand_store(&mut fl.store_a, dst_slots[d], slots[s]); if is_gd { fl.glob |= slots[s]; } sv.1 |= slots[s]; }
            if sv != (0, 0) && let Some(de) = sexprs[d] { self.propagate_call_store_flow(arena, de, sv, fl); }
            if d == 0 && let Some(r) = record { self.propagate_call_store_flow(arena, r, sv, fl); }
        }
        if hi_all != 0 {
            let any_slot = slots.iter().fold(0u64, |x, &y| x | y) | hi_all;
            expand_store(&mut fl.store, any_slot, any_slot); fl.glob |= hi_all; fl.mut_p |= hi_all;
            fl.backing_m |= hi_all; if !fl.in_arena_trust { fl.ar_m |= hi_all; }
        }
        (out, out_a)
    }
}
