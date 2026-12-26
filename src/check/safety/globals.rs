//! Mutable global borrow tracking and interprocedural global-mutation summaries.

use super::super::collect::Checker;
use super::super::fx::*;
use super::super::safety_alias::{Access, Operand};
use super::super::safety_borrow::PlaceBorrow;
use super::super::safety_state::*;
use super::super::safety_sum::SafetySummaries;
use super::super::safety_util::{contains_mut_ptr, is_escape_ty, peel_casts};
use super::super::*;

// Distinct from SLICE_PARAM (bit 31), ROW_TABLE (bit 30), and RET_SENTINEL (u32::MAX).
pub(in super::super) const GLOBAL_OWNER: VarId = 1 << 29;
pub(in super::super) const GLOBAL_ANY: VarId = GLOBAL_OWNER | ((1 << 29) - 1);
pub(in super::super) const GLOB_ANY_BIT: u64 = 1u64 << 63;

#[inline] pub(in super::super) fn global_owner(gid: u32) -> VarId { if gid < 63 { GLOBAL_OWNER | gid } else { GLOBAL_ANY } }
#[inline] pub(in super::super) fn is_global_owner(v: VarId) -> bool { (v >> 29) == 1 }
#[inline] pub(in super::super) fn global_bit(gid: u32) -> u64 { if gid < 63 { 1u64 << gid } else { GLOB_ANY_BIT } }

pub(in super::super) fn owner_key(v: VarId) -> String {
    if is_global_owner(v) {
        if v == GLOBAL_ANY { "@g*".into() } else { format!("@g{}", v & !GLOBAL_OWNER) }
    } else { format!("#{v}") }
}

#[inline]
pub(in super::super) fn root_matches(a: &str, b: &str) -> bool {
    a == b || (a == "@g*" && b.starts_with("@g")) || (b == "@g*" && a.starts_with("@g"))
}

pub(in super::super) fn push_global_owners(mut mask: u64, out: &mut FxSet<VarId>) {
    if mask & GLOB_ANY_BIT != 0 { out.insert(GLOBAL_ANY); mask &= !GLOB_ANY_BIT; }
    while mask != 0 { out.insert(global_owner(mask.trailing_zeros())); mask &= mask - 1; }
}

#[derive(Default)]
pub(in super::super) struct GlobalSummaries {
    pub fn_mut: Vec<u64>, pub fn_ret: Vec<u64>, pub fn_out: Vec<(u64, u64)>,
    pub iface_mut: FxMap<(IfaceId, usize), u64>, pub iface_ret: FxMap<(IfaceId, usize), u64>,
    pub fnptr_mut: FxMap<TyId, u64>, pub fnptr_ret: FxMap<TyId, u64>,
}

impl GlobalSummaries {
    #[inline] pub(in super::super) fn fn_mut_mask(&self, f: FnId) -> u64 { self.fn_mut.get(f.0 as usize).copied().unwrap_or(0) }
    #[inline] pub(in super::super) fn fn_ret_mask(&self, f: FnId) -> u64 { self.fn_ret.get(f.0 as usize).copied().unwrap_or(0) }
    #[inline] pub(in super::super) fn fn_out_mask(&self, f: FnId) -> (u64, u64) { self.fn_out.get(f.0 as usize).copied().unwrap_or((0, 0)) }
    #[inline] pub(in super::super) fn iface_mut_mask(&self, i: IfaceId, m: usize) -> u64 { self.iface_mut.get(&(i, m)).copied().unwrap_or(0) }
    #[inline] pub(in super::super) fn iface_ret_mask(&self, i: IfaceId, m: usize) -> u64 { self.iface_ret.get(&(i, m)).copied().unwrap_or(0) }
    #[inline] pub(in super::super) fn fnptr_mut_mask(&self, t: TyId) -> u64 { self.fnptr_mut.get(&t).copied().unwrap_or(0) }
    #[inline] pub(in super::super) fn fnptr_ret_mask(&self, t: TyId) -> u64 { self.fnptr_ret.get(&t).copied().unwrap_or(0) }
}

struct GlobWalk<'a, 'ctx> {
    ck: &'a Checker<'ctx>, arena: &'a Arena, sum: &'a SafetySummaries, gs: &'a GlobalSummaries,
    loc: FxMap<String, u64>, param_slot: FxMap<String, usize>,
    esc_ret: bool, mut_g: u64, ret_g: u64, out_slots: u64, out_globs: u64,
}

impl GlobWalk<'_, '_> {
    fn add_loc(&mut self, name: &str, g: u64) { if g != 0 && name != "_" { *self.loc.entry(name.to_string()).or_default() |= g; } }

    fn stmts(&mut self, body: &[StmtId], tail: bool) -> u64 {
        let mut last = 0;
        for (idx, &sid) in body.iter().enumerate() {
            let is_tail = tail && idx + 1 == body.len();
            last = match self.arena.get_stmt(sid).0 {
                Stmt::Expr(e) => { let g = self.expr(*e); if is_tail && self.esc_ret { self.ret_g |= g; } g }
                Stmt::DeclVar { name, value, .. } => {
                    let g = value.map_or(0, |e| self.expr(e));
                    self.add_loc(name, g);
                    0
                }
                Stmt::UseBind { name, value, .. } => {
                    let g = self.expr(*value);
                    self.add_loc(name, g);
                    if let Some(&cf) = self.ck.stmt_close.get(&sid) {
                        self.mut_g |= self.gs.fn_mut_mask(cf);
                        if self.ck.is_ty(*value, |t| matches!(t, Ty::Ptr { .. })) { self.mut_g |= g; }
                    }
                    0
                }
                Stmt::With(e) => { let _ = self.expr(*e); 0 }
                Stmt::Unpack { names, value, .. } => { let g = self.expr(*value); for v in names { self.add_loc(v, g); } 0 }
                Stmt::Assign { target, op, value } => { let vg = self.expr(*value); let _ = self.expr(*target); self.write_target(*target, *op == AssignOp::Set, vg); 0 }
                Stmt::IncDec { target, .. } => { let _ = self.expr(*target); self.write_target(*target, false, 0); 0 }
                Stmt::Return(val) => { if let Some(e) = val { let g = self.expr(*e); if self.esc_ret { self.ret_g |= g; } } 0 }
                Stmt::Guard { cond, action } => {
                    let _ = self.expr(*cond);
                    if let GuardAction::Return(Some(e)) = action { let g = self.expr(*e); if self.esc_ret { self.ret_g |= g; } }
                    0
                }
                Stmt::If { cond_bind, cond, then_body, elifs, else_body } => self.if_flow(cond_bind.as_deref(), *cond, then_body, elifs, else_body, is_tail),
                Stmt::Match { scrut, arms } => {
                    let sg = self.expr(*scrut);
                    arms.iter().fold(0, |acc, a| { if sg != 0 { self.bind_pat(&a.pat, sg); } acc | self.stmts(&a.body, is_tail) })
                }
                Stmt::While { bind, cond, body, .. } => {
                    for _ in 0..2 { let cg = self.expr(*cond); if let Some(n) = bind { self.add_loc(n, cg); } let _ = self.stmts(body, false); }
                    0
                }
                Stmt::ForRange { start, end, filter, body, .. } => {
                    let _ = self.expr(*start); let _ = self.expr(*end);
                    for _ in 0..2 { if let Some(f) = filter { let _ = self.expr(*f); } let _ = self.stmts(body, false); }
                    0
                }
                Stmt::ForIter { var, iter, filter, body, .. } => {
                    let ig = self.expr(*iter); self.add_loc(var, ig);
                    for _ in 0..2 { if let Some(f) = filter { let _ = self.expr(*f); } let _ = self.stmts(body, false); }
                    0
                }
                Stmt::Defer(b) => { let _ = self.stmts(b, false); 0 }
                Stmt::Trust { body: b, .. } => self.stmts(b, is_tail),
                _ => 0,
            };
        }
        last
    }

    fn if_flow(&mut self, bind: Option<&str>, cond: ExprId, then_b: &[StmtId], elifs: &[(Option<String>, ExprId, Vec<StmtId>)], else_b: &[StmtId], tail: bool) -> u64 {
        let cg = self.expr(cond);
        if let Some(n) = bind { self.add_loc(n, cg); }
        let mut g = self.stmts(then_b, tail);
        for (b, c, bd) in elifs {
            let eg = self.expr(*c);
            if let Some(n) = b { self.add_loc(n, eg); }
            g |= self.stmts(bd, tail);
        }
        g | self.stmts(else_b, tail)
    }

    fn bind_pat(&mut self, p: &Pattern, g: u64) {
        match p {
            Pattern::Variant { name, dot: false, binds } if binds.is_empty() => self.add_loc(name, g),
            Pattern::Variant { binds, .. } => for b in binds { self.add_loc(b, g); },
            Pattern::Or(ps) => for sub in ps { self.bind_pat(sub, g); },
            _ => {}
        }
    }

    fn write_target(&mut self, mut target: ExprId, is_set: bool, vg: u64) {
        if is_set && let Expr::Ident(n) = self.arena.get_expr(target).0 && self.ck.is_local_expr(target) {
            return self.add_loc(n, vg);
        }
        let mut derefed = false;
        loop {
            match self.ck.expr_res.get(&target) {
                Some(ExprRes::Global(gid)) => { self.mut_g |= global_bit(gid.0); return; }
                Some(ExprRes::SelfField(..)) => { if vg != 0 { self.out_slots |= 1; self.out_globs |= vg; } return; }
                Some(ExprRes::Local(n)) => {
                    if derefed || (!is_set && self.ck.is_ty(target, |t| matches!(t, Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Bytes))) {
                        if let Some(&g) = self.loc.get(n) { self.mut_g |= g; }
                        if vg != 0 && let Some(&s) = self.param_slot.get(n) { self.out_slots |= 1u64 << s.min(63); self.out_globs |= vg; }
                    } else { self.add_loc(n, vg); }
                    return;
                }
                _ => {}
            }
            match *self.arena.get_expr(target).0 {
                Expr::Deref(b) => { derefed = true; target = b; }
                Expr::Field { base, .. } => { if self.ck.is_ty(base, |t| matches!(t, Ty::Ptr { .. })) { derefed = true; } target = base; }
                Expr::Index { base, .. } => {
                    let bt = self.ck.expr_ty[base.0 as usize];
                    if !is_set || (bt != NO_TY && (matches!(self.ck.types.get(bt), Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Bytes) || self.ck.vec_buf_elem(bt).is_some())) { derefed = true; }
                    target = base;
                }
                Expr::Cast { inner, .. } | Expr::AddrOf(inner) | Expr::Try(inner) => target = inner,
                _ => { self.mut_g |= self.expr_val(target); return; }
            }
        }
    }

    fn expr_val(&self, id: ExprId) -> u64 {
        if let Some(ExprRes::Global(gid)) = self.ck.expr_res.get(&id) { return global_bit(gid.0); }
        match self.arena.get_expr(id).0 {
            Expr::Ident(n) if self.ck.is_local_expr(id) => self.loc.get(n).copied().unwrap_or(0),
            Expr::AddrOf(x) | Expr::Deref(x) | Expr::Field { base: x, .. } | Expr::Index { base: x, .. }
            | Expr::Slice { base: x, .. } | Expr::Cast { inner: x, .. } | Expr::Try(x) => self.expr_val(*x),
            _ => 0,
        }
    }

    fn propagate_out(&mut self, arg: ExprId, g: u64) {
        if g == 0 { return; }
        let p = match *self.arena.get_expr(peel_casts(self.arena, arg)).0 { Expr::AddrOf(i) => i, _ => arg };
        if let Some(ExprRes::Local(n)) = self.ck.expr_res.get(&p) {
            self.add_loc(n, g);
            if let Some(&s) = self.param_slot.get(n) { self.out_slots |= 1u64 << s.min(63); self.out_globs |= g; }
        } else if let Some(ExprRes::SelfField(..)) = self.ck.expr_res.get(&p) {
            self.out_slots |= 1; self.out_globs |= g;
        }
    }

    fn expr(&mut self, id: ExprId) -> u64 {
        if let Some(ExprRes::Global(gid)) = self.ck.expr_res.get(&id) { return global_bit(gid.0); }
        match self.arena.get_expr(id).0 {
            Expr::Ident(n) if self.ck.is_local_expr(id) => self.loc.get(n).copied().unwrap_or(0),
            Expr::AddrOf(x) | Expr::Deref(x) | Expr::Cast { inner: x, .. } | Expr::Try(x) | Expr::Field { base: x, .. } => self.expr(*x),
            Expr::Index { base, idx, .. } => { let b = self.expr(*base); let _ = self.expr(*idx); b }
            Expr::Slice { base, start, end } => {
                let b = self.expr(*base);
                for x in [*start, *end].into_iter().flatten() { let _ = self.expr(x); }
                b
            }
            Expr::Unary { inner, .. } => { let _ = self.expr(*inner); 0 }
            Expr::Binary { op, lhs, rhs } => { let (l, r) = (self.expr(*lhs), self.expr(*rhs)); if matches!(op, BinOp::Add | BinOp::Sub) { l | r } else { 0 } }
            Expr::Coalesce { lhs, rhs } => self.expr(*lhs) | self.expr(*rhs),
            Expr::InList { val, items } => { let _ = self.expr(*val); for &e in items { let _ = self.expr(e); } 0 }
            Expr::ChainedCmp { vals, .. } => { for &e in vals { let _ = self.expr(e); } 0 }
            Expr::FStr(ps) => { for p in ps { if let FPart::Expr(e, _) = p { let _ = self.expr(*e); } } 0 }
            Expr::ArrayLit(es) => es.iter().fold(0, |a, &e| a | self.expr(e)),
            Expr::StructLit { fields, .. } => fields.iter().fold(0, |a, f| a | self.expr(f.value)),
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => self.if_flow(cond_bind.as_deref(), *cond, then_body, elifs, else_body, false),
            Expr::MatchExpr { scrut, arms } => {
                let sg = self.expr(*scrut);
                arms.iter().fold(0, |acc, a| { if sg != 0 { self.bind_pat(&a.pat, sg); } acc | self.stmts(&a.body, false) })
            }
            Expr::Catch { inner, arms, .. } => arms.iter().fold(self.expr(*inner), |acc, a| acc | self.stmts(&a.body, false)),
            Expr::Trust { body, .. } => self.stmts(body, false),
            Expr::Lambda { .. } => if let Some(ExprRes::Closure { captures, .. }) = self.ck.expr_res.get(&id) {
                captures.iter().fold(0, |a, (cn, _, _)| a | self.loc.get(cn).copied().unwrap_or(0))
            } else { 0 },
            Expr::Call { callee, args, .. } => self.call(id, *callee, args),
            _ => 0,
        }
    }

    fn call(&mut self, id: ExprId, callee: ExprId, args: &[CallArg]) -> u64 {
        let (res, ord) = (self.ck.expr_res.get(&id), self.ck.call_arg_order.get(&id));
        let ags: Vec<u64> = args.iter().map(|a| self.expr(a.value)).collect();
        let known = if matches!(res, None | Some(ExprRes::Local(_))) { self.ck.known_fn(callee, args.len()).map(ExprRes::Fn) } else { None };
        match known.as_ref().or(res) {
            Some(ExprRes::MethodCall { recv, func }) => { let rg = self.expr(*recv); self.direct_call(*func, Some((*recv, rg)), args, ord, &ags) }
            Some(ExprRes::Fn(func)) => self.direct_call(*func, None, args, ord, &ags),
            Some(ExprRes::PushFStr { recv, push_fn, .. }) => { self.mut_g |= self.gs.fn_mut_mask(*push_fn); if let Some(r) = recv { self.mut_g |= self.expr(*r); } 0 }
            Some(ExprRes::IfaceCall { recv, iface, method }) => {
                let rg = self.expr(*recv);
                self.mut_g |= self.gs.iface_mut_mask(*iface, *method) | rg;
                self.gs.iface_ret_mask(*iface, *method) | rg | self.mut_ptr_args(args, &ags)
            }
            Some(ExprRes::ExternFn(eid)) => {
                if self.ck.externs[eid.0 as usize].effects.0 & Effects::STATE.0 != 0 { self.mut_g |= GLOB_ANY_BIT; }
                let _ = self.mut_ptr_args(args, &ags); 0
            }
            Some(ExprRes::Builtin(b)) => match b {
                Builtin::DropVal(Some(cf)) => { self.mut_g |= self.gs.fn_mut_mask(*cf) | ags.first().copied().unwrap_or(0); 0 }
                Builtin::Rt(RuntimeFn::Free | RuntimeFn::Realloc | RuntimeFn::Sha256Block) | Builtin::Store | Builtin::MemZero | Builtin::MemCopy => {
                    if let Some(&g) = ags.first() { self.mut_g |= g; } 0
                }
                Builtin::Load | Builtin::Cast(_) => ags.first().copied().unwrap_or(0),
                _ => 0,
            },
            Some(ExprRes::EnumConstruct(..)) => ags.iter().copied().fold(0, |a, b| a | b),
            _ => {
                let (cg, ct) = (self.expr(callee), self.ck.expr_ty[callee.0 as usize]);
                if ct != NO_TY && matches!(self.ck.types.get(ct), Ty::FnPtr { .. } | Ty::Closure { .. }) {
                    self.mut_g |= self.gs.fnptr_mut_mask(ct) | cg;
                    self.gs.fnptr_ret_mask(ct) | cg | self.mut_ptr_args(args, &ags)
                } else { 0 }
            }
        }
    }

    fn mut_ptr_args(&mut self, args: &[CallArg], ags: &[u64]) -> u64 {
        let mut all = 0;
        for (a, &g) in args.iter().zip(ags) {
            all |= g;
            let at = self.ck.expr_ty[a.value.0 as usize];
            if at != NO_TY && contains_mut_ptr(&self.ck.types, at, &mut Vec::new()) { self.mut_g |= g; }
        }
        all
    }

    fn direct_call(&mut self, func: FnId, recv: Option<(ExprId, u64)>, args: &[CallArg], ord: Option<&Vec<usize>>, ags: &[u64]) -> u64 {
        let fi = func.0 as usize;
        self.mut_g |= self.gs.fn_mut_mask(func);
        let ((dm, gm), fm) = (self.gs.fn_out_mask(func), self.sum.fn_ret_borrows[fi] | self.sum.fn_ret_arena[fi]);
        let mut ret = self.gs.fn_ret_mask(func);
        if let Some((rv, rg)) = recv {
            if self.sum.mutates_receiver(func) || self.sum.closes_slot(func, 0) { self.mut_g |= rg; }
            if fm & 1 != 0 { ret |= rg; }
            if gm != 0 && dm & 1 != 0 { self.propagate_out(rv, gm); }
        }
        for (ai, a) in args.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let (slot, ag) = (pi + 1, ags[ai]);
            if self.sum.mutates_slot(func, slot) || self.sum.closes_slot(func, slot) { self.mut_g |= ag; }
            if pi < 63 && fm & (1u64 << slot) != 0 { ret |= ag; }
            if gm != 0 && pi < 63 && dm & (1u64 << slot) != 0 { self.propagate_out(a.value, gm); }
            if ag != 0 {
                if let Some((rv, _)) = recv && self.sum.stores_into(func, 0, slot) { self.propagate_out(rv, ag); }
                for (di, da) in args.iter().enumerate() {
                    let pd = ord.and_then(|o| o.get(di).copied()).unwrap_or(di);
                    if di != ai && self.sum.stores_into(func, pd + 1, slot) { self.propagate_out(da.value, ag); }
                }
            }
        }
        ret
    }
}

impl Checker<'_> {
    pub(in super::super) fn compute_global_summaries(&self, arena: &Arena, sum: &SafetySummaries, esc_ret: &[bool]) -> GlobalSummaries {
        if self.globals.is_empty() { return GlobalSummaries::default(); }
        let nf = self.fns.len();
        let mut gs = GlobalSummaries { fn_mut: vec![0; nf], fn_ret: vec![0; nf], fn_out: vec![(0, 0); nf], ..Default::default() };
        let (mut taken, mut closures) = (Vec::<FnId>::new(), Vec::<FnId>::new());
        for r in self.expr_res.values() {
            match *r { ExprRes::FnVal(f) => taken.push(f), ExprRes::Closure { thunk, .. } => closures.push(thunk), _ => {} }
        }
        taken.sort_by_key(|f| f.0); taken.dedup();
        closures.sort_by_key(|f| f.0); closures.dedup();
        // Include only actual cleanup sites. Returning an owner transfers it.
        let mut drops = FxMap::<FnId, Vec<FnId>>::default();
        for o in &self.drops.implicit.owners {
            if let Some(method) = o.method { drops.entry(o.caller).or_default().push(method); }
        }
        let mut conv = false;
        for _ in 0..32 {
            self.refresh_indirect_globals(&mut gs, &taken, &closures);
            let mut ch = false;
            for (fid, _, _, _, body) in &self.fn_bodies {
                let fi = fid.0 as usize;
                let (mut_g, ret_g, out_g) = if self.drops.helpers.contains_key(fid) {
                    (self.eff_callees[fi].iter().fold(0u64, |a, &(c, _, _)| a | gs.fn_mut[c]), 0, (0, 0))
                } else {
                    let pslot = self.fns[fi].params.iter().enumerate().map(|(pi, (pn, _, _))| (pn.clone(), pi + 1)).collect();
                    let mut w = GlobWalk { ck: self, arena, sum, gs: &gs, loc: FxMap::default(), param_slot: pslot, esc_ret: esc_ret[fi], mut_g: 0, ret_g: 0, out_slots: 0, out_globs: 0 };
                    if let Some(closes) = drops.get(fid) { for &cf in closes { w.mut_g |= gs.fn_mut_mask(cf); } }
                    let _ = w.stmts(body, true);
                    (w.mut_g, if esc_ret[fi] { w.ret_g } else { 0 }, (w.out_slots, w.out_globs))
                };
                if mut_g != gs.fn_mut[fi] || ret_g != gs.fn_ret[fi] || out_g != gs.fn_out[fi] {
                    (gs.fn_mut[fi], gs.fn_ret[fi], gs.fn_out[fi], ch) = (mut_g, ret_g, out_g, true);
                }
            }
            if !ch { conv = true; break; }
        }
        if !conv {
            gs.fn_mut.fill(GLOB_ANY_BIT);
            for (fi, &e) in esc_ret.iter().enumerate() { if e { gs.fn_ret[fi] = GLOB_ANY_BIT; } }
        }
        self.refresh_indirect_globals(&mut gs, &taken, &closures);
        gs
    }

    fn refresh_indirect_globals(&self, gs: &mut GlobalSummaries, taken: &[FnId], closures: &[FnId]) {
        gs.iface_mut.clear(); gs.iface_ret.clear();
        let mut icnt = FxMap::<IfaceId, usize>::default();
        let mut add_if = |iid: IfaceId, fns: &[FnId]| {
            *icnt.entry(iid).or_default() += 1;
            for (mi, &f) in fns.iter().enumerate() {
                *gs.iface_mut.entry((iid, mi)).or_default() |= gs.fn_mut[f.0 as usize];
                *gs.iface_ret.entry((iid, mi)).or_default() |= gs.fn_ret[f.0 as usize];
            }
        };
        for (iid, _, fns) in &self.vtables { add_if(*iid, fns); }
        for i in 0..self.types.ifaces.len() {
            let iid = IfaceId(i as u32);
            for s in 0..self.types.structs.len() {
                let sid = StructId(s as u32);
                if !self.vtable_map.contains_key(&(iid, sid)) && let Some(fns) = self.struct_impls_iface(sid, iid) { add_if(iid, &fns); }
            }
        }
        drop(add_if);
        for (i, ii) in self.types.ifaces.iter().enumerate() {
            let iid = IfaceId(i as u32);
            if icnt.get(&iid).copied().unwrap_or(0) == 0 {
                for (mi, m) in ii.methods.iter().enumerate() {
                    if m.effects.0 & (Effects::STATE.0 | Effects::MEM.0) != 0 {
                        gs.iface_mut.insert((iid, mi), GLOB_ANY_BIT);
                        if is_escape_ty(&self.types, m.ret, &mut Vec::new()) { gs.iface_ret.insert((iid, mi), GLOB_ANY_BIT); }
                    }
                }
            }
        }
        gs.fnptr_mut.clear(); gs.fnptr_ret.clear();
        for (ti, t) in self.types.tys.iter().enumerate() {
            let (Ty::FnPtr { params, ret } | Ty::Closure { params, ret, .. }) = t else { continue };
            let (ty, mut mm, mut rm, mut any) = (TyId(ti as u32), 0u64, 0u64, false);
            for (shift, fns) in [(0, taken), (1, closures)] {
                if shift == 1 && !matches!(t, Ty::Closure { .. }) { continue; }
                for &fid in fns {
                    let s = &self.fns[fid.0 as usize];
                    if s.fallible || !s.errs.is_empty() || s.recv.is_some() || s.ret != *ret || s.params.len() != params.len() + shift { continue; }
                    if !s.params[shift..].iter().zip(params).all(|((_, pt, _), p)| match t { Ty::FnPtr { .. } => self.types.fn_param_accepts(*pt, *p), _ => pt == p }) { continue; }
                    mm |= gs.fn_mut[fid.0 as usize]; rm |= gs.fn_ret[fid.0 as usize]; any = true;
                }
            }
            let effects = match t { Ty::Closure { effects, .. } => *effects, _ => self.erased.private_targets.get(&ty).copied().unwrap_or(Effects::ALL) };
            if !any && effects.0 & (Effects::STATE.0 | Effects::MEM.0) != 0 {
                mm = GLOB_ANY_BIT;
                if is_escape_ty(&self.types, *ret, &mut Vec::new()) { rm = GLOB_ANY_BIT; }
            }
            if mm != 0 { gs.fnptr_mut.insert(ty, mm); }
            if rm != 0 { gs.fnptr_ret.insert(ty, rm); }
        }
    }

    pub(in super::super) fn global_root(&self, arena: &Arena, mut id: ExprId) -> Option<u32> {
        for _ in 0..32 {
            if let Some(ExprRes::Global(gid)) = self.expr_res.get(&id) { return Some(gid.0); }
            match *arena.get_expr(id).0 {
                Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Slice { base, .. }
                | Expr::Deref(base) | Expr::AddrOf(base) | Expr::Try(base) | Expr::Cast { inner: base, .. } => id = base,
                _ => return None,
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn invalidate_globals(&mut self, sc: &mut SCtx, st: &mut State, mask: u64, skip: Option<VarId>, key: u32, span: Span) {
        if mask == 0 { return; }
        let mut owners = Vec::new();
        if mask & GLOB_ANY_BIT != 0 {
            for bs in st.borrows.values().chain(st.arena_borrows.values()) {
                for &o in bs { if is_global_owner(o) && !owners.contains(&o) { owners.push(o); } }
            }
            for &(o, _) in &sc.index_roots { if is_global_owner(o) && !owners.contains(&o) { owners.push(o); } }
            for &((o, _), _, _) in &sc.iter_owners { if is_global_owner(o) && !owners.contains(&o) { owners.push(o); } }
            if !owners.contains(&GLOBAL_ANY) { owners.push(GLOBAL_ANY); }
        } else {
            let mut m = mask;
            while m != 0 { owners.push(global_owner(m.trailing_zeros())); m &= m - 1; }
            owners.push(GLOBAL_ANY);
        }
        for o in owners {
            self.invalidate_owner(sc, st, o, skip, key, span);
            self.invalidate_arena_owner(st, o, skip, Some(span));
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn apply_out_globals(&mut self, arena: &Arena, func: FnId, recv: Option<ExprId>, args: &[CallArg], ord: Option<&[usize]>, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        let (dm, gm) = sum.globals.fn_out_mask(func);
        if gm == 0 || dm == 0 { return; }
        let mut own = OwnerPair::default();
        push_global_owners(gm, &mut own.0);
        if let Some(rv) = recv && dm & 1 != 0 && let Some(v) = self.store_owners(arena, rv, sum, sc, st, &own) { self.sync_glob_alias(v, st); }
        for (ai, a) in args.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            if pi < 63 && dm & (1u64 << (pi + 1)) != 0 {
                let pl = match *arena.get_expr(peel_casts(arena, a.value)).0 { Expr::AddrOf(p) => p, _ => a.value };
                if let Some(v) = self.store_owners(arena, pl, sum, sc, st, &own) { self.sync_glob_alias(v, st); }
            }
        }
    }

    pub(in super::super) fn sync_glob_alias(&self, vid: VarId, st: &mut State) {
        if let Some(bs) = st.borrows.get(&vid) {
            let gs: Vec<u32> = bs.iter().copied().filter(|&o| is_global_owner(o)).map(|o| if o == GLOBAL_ANY { u32::MAX } else { o & !GLOBAL_OWNER }).collect();
            if !gs.is_empty() { st.glob_alias.entry(vid).or_default().extend(gs); }
        }
    }

    pub(in super::super) fn glob_alias_entry(&self, g: u32) -> (String, String) {
        self.globals.get(g as usize).map_or_else(|| ("@g*".into(), "global state".into()), |gi| (format!("@g{g}"), gi.name.clone()))
    }

    pub(in super::super) fn call_mut_globals(&self, callee: ExprId, args: &[CallArg], res: Option<&ExprRes>, sum: &SafetySummaries) -> u64 {
        if self.globals.is_empty() { return 0; }
        let known = if matches!(res, None | Some(ExprRes::Local(_))) { self.known_fn(callee, args.len()).map(ExprRes::Fn) } else { None };
        match known.as_ref().or(res) {
            Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. } | ExprRes::PushFStr { push_fn: f, .. }) => sum.globals.fn_mut_mask(*f),
            Some(ExprRes::IfaceCall { iface, method, .. }) => sum.globals.iface_mut_mask(*iface, *method),
            Some(ExprRes::ExternFn(eid)) => if self.externs[eid.0 as usize].effects.0 & Effects::STATE.0 != 0 { GLOB_ANY_BIT } else { 0 },
            Some(ExprRes::Builtin(Builtin::DropVal(Some(cf)))) => self.close_globals_mask(sum, *cf),
            _ => {
                let ct = self.expr_ty[callee.0 as usize];
                if ct != NO_TY && matches!(self.types.get(ct), Ty::FnPtr { .. } | Ty::Closure { .. }) { sum.globals.fnptr_mut_mask(ct) } else { 0 }
            }
        }
    }

    pub(in super::super) fn push_global_muts(&self, mut mask: u64, out: &mut Vec<PlaceBorrow>) {
        if mask & GLOB_ANY_BIT != 0 { out.push(("@g*".into(), "global state".into(), String::new(), Access::Exclusive)); mask &= !GLOB_ANY_BIT; }
        while mask != 0 {
            let gid = mask.trailing_zeros() as usize;
            let name = self.globals.get(gid).map_or_else(|| "global state".into(), |g| g.name.clone());
            out.push((format!("@g{gid}"), name, String::new(), Access::Exclusive));
            mask &= mask - 1;
        }
    }

    pub(in super::super) fn global_operand(&self, mask: u64) -> Operand {
        let mut op = Operand::default(); op.call_global = true;
        self.push_global_muts(mask, &mut op.borrows);
        op
    }

    pub(in super::super) fn check_global_view_escape(&mut self, own: &OwnerPair, span: Span, sum: &SafetySummaries, sc: &mut SCtx) {
        if sc.in_trust || sc.fn_has_mem || self.globals.is_empty() { return; }
        let bad = own.0.iter().chain(&own.1).copied().any(|v| {
            is_global_owner(v) && (v == GLOBAL_ANY || self.globals.get((v & !GLOBAL_OWNER) as usize)
                .is_some_and(|g| sum.is_owning_ty(&self.types, g.ty)))
        });
        if bad { self.emit_e122(sc, span, "cannot store a view of mutable owning global into a global variable (may dangle on mutation)".into()); }
    }
}
