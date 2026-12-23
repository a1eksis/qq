//! Forward Safety CFG dataflow with three span shadow findings.
mod solve_run;
pub(crate) use solve_run::{diag_code, diag_msg, solve_cfg};
use super::ir::*;
use super::summary::{call_summary, direct_call_id, Summary};
use super::Facts;
use crate::ast::{Expr, ExprId};
use crate::check::{Builtin, Checked, ExprRes};
use crate::types::Ty;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Event { key: u64, span: ScfgSpan }
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Dep { place: u64, target: u64, generation: u8, origin: ScfgSpan, kind: u8 }
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct State {
    reached: bool,
    trust: u32,
    moved: Vec<Event>,
    closed: Vec<Event>,
    uninit_tracked: Vec<u64>,
    uninit_init: Vec<u64>,
    deps: Vec<Dep>,
    inval: Vec<Event>,
}
pub(crate) const DIAG_CLOSED: u8 = 1;
pub(crate) const DIAG_MOVED: u8 = 2;
pub(crate) const DIAG_VIEW_CLOSED: u8 = 3;
pub(crate) const DIAG_VIEW_MOVED: u8 = 4;
pub(crate) const DIAG_VIEW_MUT: u8 = 5;
pub(crate) const DIAG_SELF_BORROW: u8 = 6;
pub(crate) const DIAG_SELF_ALIAS: u8 = 7;
pub(crate) const DIAG_ESCAPE: u8 = 8;
pub(crate) const DIAG_DBL_CLOSE: u8 = 9;
pub(crate) const DIAG_CLOSE_MOVED: u8 = 10;
pub(crate) const DIAG_UNINIT_TAKE: u8 = 11;
pub(crate) const DIAG_NON_SEND: u8 = 12;
pub(crate) const DIAG_ALIAS_MUT: u8 = 13;
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Diag {
    pub kind: u8,
    pub fn_id: u32,
    pub place: u64,
    pub primary: ScfgSpan,
    pub origin: ScfgSpan,
    pub invalidation: ScfgSpan,
}
#[derive(Clone, Debug, Default)]
pub(crate) struct SolveRes {
    pub iterations: u32,
    pub converged: bool,
    pub widened: bool,
    pub diags: Vec<Diag>,
}
fn event(xs: &[Event], key: u64) -> Option<usize> { xs.iter().position(|e| e.key == key) }
fn has(xs: &[u64], key: u64) -> bool { xs.contains(&key) }
fn add_event(xs: &mut Vec<Event>, key: u64, span: ScfgSpan) -> bool {
    if key == u64::MAX || event(xs, key).is_some() { return false; }
    xs.push(Event { key, span }); true
}
fn add_dep(st: &mut State, dep: Dep) -> bool {
    if dep.place == u64::MAX || dep.target == u64::MAX { return false; }
    if let Some(old) = st.deps.iter_mut().find(|d| d.place == dep.place && d.target == dep.target) {
        if dep.generation > old.generation { old.generation = dep.generation; return true; }
        return false;
    }
    if st.deps.len() >= 256 { return false; }
    st.deps.push(dep); true
}
fn root_kind(k: u64) -> u8 { ((k >> 56) & 0xff) as u8 }
fn root_only(k: u64) -> u64 { k & 0xff00_0000_00ff_ffff }
fn field_tag(k: u64) -> u64 { (k >> 24) & 0x0fff_ffff }
fn overlap(a: u64, b: u64) -> bool {
    if a == u64::MAX || b == u64::MAX { return false; }
    if a == b { return true; }
    if root_only(a) != root_only(b) { return false; }
    let (fa, fb) = (field_tag(a), field_tag(b));
    fa == 0 || fb == 0 || ((a >> 52) & 1) != 0 || ((b >> 52) & 1) != 0 || fa == fb
}
fn place_key(cfg: &Scfg, pid: u32) -> u64 {
    let Some(p) = cfg.places.get(pid as usize) else { return u64::MAX };
    let base = ((p.root_kind as u64) << 56) | (p.root as u64 & 0x00ff_ffff);
    if p.projection_len == 0 { return base; }
    let Some(pr) = cfg.projections.get(p.projection_start as usize) else { return base };
    match pr.kind { SC_PROJ_FIELD => base | ((pr.value as u64 + 1) << 24), SC_PROJ_DEREF => base | (1 << 52), _ => base }
}
fn root_key(cfg: &Scfg, pid: u32) -> u64 {
    cfg.places.get(pid as usize).map_or(u64::MAX, |p| ((p.root_kind as u64) << 56) | (p.root as u64 & 0x00ff_ffff))
}
fn local_temp(k: u64) -> bool { matches!(root_kind(k), SC_ROOT_LOCAL | SC_ROOT_TEMP) }
fn is_scalar_ty(c: &Checked, ty: crate::types::TyId) -> bool {
    matches!(c.types.get(ty), Ty::Bool | Ty::Int { .. } | Ty::Float { .. } | Ty::Str | Ty::Bytes)
}
fn is_view_ty(c: &Checked, ty: crate::types::TyId) -> bool {
    super::super::safety_util::is_escape_ty(&c.types, ty, &mut Vec::new())
}
fn is_view_expr(c: &Checked, eid: u32) -> bool {
    c.expr_ty.get(&ExprId(eid)).is_some_and(|t| is_view_ty(c, *t))
}
fn is_slice_or_str_expr(c: &Checked, eid: u32) -> bool {
    c.expr_ty.get(&ExprId(eid)).is_some_and(|t| matches!(c.types.get(*t), Ty::Str | Ty::Bytes | Ty::Slice { .. }))
}
fn namespace_expr(c: &Checked, eid: ExprId) -> bool {
    matches!(c.expr_res.get(&eid), Some(
        ExprRes::Fn(..) | ExprRes::FnVal(..) | ExprRes::MethodCall { .. } |
        ExprRes::Builtin(..) | ExprRes::ExternFn(..) | ExprRes::EnumVal(..) |
        ExprRes::Const(..) | ExprRes::ConstStr(..) | ExprRes::ConstArray(..)
    ))
}
fn call_returns_view(c: &Checked, op: ScfgOp) -> bool { is_view_expr(c, op.origin_expr) }
fn call_is_arena_reset(c: &Checked, op: ScfgOp) -> bool {
    if op.origin_expr == SC_NO { return false; }
    let Expr::Call { callee, .. } = c.program.arena.get_expr(ExprId(op.origin_expr)).0 else { return false };
    let Expr::Field { base: _, name } = c.program.arena.get_expr(*callee).0 else { return false };
    matches!(name.as_str(), "reset" | "rewind" | "close")
}
impl State {
    fn clear_moved_closed(&mut self, key: u64) { self.moved.retain(|e| e.key != key); self.closed.retain(|e| e.key != key); }
    fn inval(&mut self, target: u64, span: ScfgSpan, arena: bool) {
        if target == u64::MAX { return; }
        let mut hit = false;
        for d in &mut self.deps { if (arena || d.kind != 3) && overlap(d.target, target) { d.generation = 1; hit = true; } }
        if hit { let _ = add_event(&mut self.inval, root_only(target), span); }
    }
    fn clear_deps(&mut self, place: u64) { self.deps.retain(|d| d.place != place); }
    fn reborrow(&mut self, dst: u64, src: u64) {
        if dst == u64::MAX || src == u64::MAX || dst == src { return; }
        let copy: Vec<_> = self.deps.iter().copied().filter(|d| d.place == src && d.target != dst).collect();
        self.clear_deps(dst); for d in copy { let _ = add_dep(self, Dep { place: dst, ..d }); }
    }
    fn copy_deps(&mut self, dst: u64, src: u64) {
        if dst == u64::MAX || src == u64::MAX || dst == src { return; }
        let copy: Vec<_> = self.deps.iter().copied().filter(|d| d.place == src).collect();
        self.clear_deps(dst); for d in copy { let _ = add_dep(self, Dep { place: dst, ..d }); }
    }
    fn reparent(&mut self, old_root: u64, new_root: u64) {
        if old_root == u64::MAX || new_root == u64::MAX || old_root == new_root { return; }
        let old = root_only(old_root); let new = root_only(new_root);
        for d in &mut self.deps {
            if root_only(d.target) == old && field_tag(d.target) != 0 {
                d.target = new | (d.target & 0x00ff_ffff_0000_0000) | (d.target & 0x0000_0000_ff00_0000);
            }
        }
    }
    fn join(&mut self, other: &State) -> bool {
        if !other.reached { return false; }
        if !self.reached { *self = other.clone(); return true; }
        let old = self.clone();
        self.trust = self.trust.min(other.trust);
        for e in &other.moved { let _ = add_event(&mut self.moved, e.key, e.span); }
        for e in &other.closed { let _ = add_event(&mut self.closed, e.key, e.span); }
        for e in &other.inval { let _ = add_event(&mut self.inval, e.key, e.span); }
        for k in &other.uninit_tracked { if !has(&self.uninit_tracked, *k) { self.uninit_tracked.push(*k); } }
        self.uninit_init.retain(|k| has(&other.uninit_init, *k));
        for d in &other.deps { let _ = add_dep(self, *d); }
        *self != old
    }
}

fn emit(out: &mut Vec<Diag>, d: Diag) {
    if out.iter().any(|x| x.kind == d.kind && x.primary.file == d.primary.file && x.primary.line == d.primary.line) { return; }
    out.push(d);
}
fn diag(kind: u8, cfg: &Scfg, place: u64, primary: ScfgSpan, origin: ScfgSpan, invalidation: ScfgSpan) -> Diag {
    Diag { kind, fn_id: cfg.fn_id, place, primary, origin, invalidation }
}
fn check_read(cfg: &Scfg, st: &State, pid: u32, span: ScfgSpan, emit_it: bool, out: &mut Vec<Diag>) {
    if !emit_it || pid == SC_NO || st.trust != 0 { return; }
    let key = place_key(cfg, pid); let rk = root_key(cfg, pid);
    if let Some(i) = event(&st.closed, key).or_else(|| (rk != key).then(|| event(&st.closed, rk)).flatten()) { emit(out, diag(DIAG_CLOSED, cfg, rk, span, ScfgSpan::default(), st.closed[i].span)); return; }
    if let Some(i) = event(&st.moved, key).or_else(|| (rk != key).then(|| event(&st.moved, rk)).flatten()) { emit(out, diag(DIAG_MOVED, cfg, rk, span, ScfgSpan::default(), st.moved[i].span)); return; }
    for d in &st.deps {
        if d.place != key && d.place != rk { continue; }
        let tk = d.target; let tr = root_only(tk);
        if let Some(i) = event(&st.closed, tk).or_else(|| (tr != tk).then(|| event(&st.closed, tr)).flatten()) { emit(out, diag(DIAG_VIEW_CLOSED, cfg, d.place, span, d.origin, st.closed[i].span)); return; }
        if let Some(i) = event(&st.moved, tk).or_else(|| (tr != tk).then(|| event(&st.moved, tr)).flatten()) { emit(out, diag(DIAG_VIEW_MOVED, cfg, d.place, span, d.origin, st.moved[i].span)); return; }
        if d.generation != 0 { let inv = event(&st.inval, tr).map_or(span, |i| st.inval[i].span); emit(out, diag(DIAG_VIEW_MUT, cfg, d.place, span, d.origin, inv)); return; }
    }
}
#[allow(clippy::too_many_arguments)]
fn check_self(st: &State, cfg: &Scfg, dst: u64, src: u64, owner: bool, span: ScfgSpan, emit_it: bool, out: &mut Vec<Diag>) {
    if !emit_it || !owner || dst == u64::MAX || src == u64::MAX || st.trust != 0 || root_kind(dst) == SC_ROOT_TEMP { return; }
    let dr = root_only(dst);
    for d in &st.deps {
        if d.place != src || d.kind == 3 { continue; }
        if root_only(d.target) == dr { emit(out, diag(DIAG_SELF_BORROW, cfg, dr, span, d.origin, span)); return; }
        if st.deps.iter().any(|a| a.place == dr && a.kind != 3 && overlap(a.target, d.target)) { emit(out, diag(DIAG_SELF_ALIAS, cfg, dr, span, d.origin, span)); return; }
    }
}
fn prop_slot(cfg: &Scfg, st: &mut State, dst: u64, src_pid: u32, span: ScfgSpan, kind: u8) {
    if dst == u64::MAX || src_pid == SC_NO || src_pid as usize >= cfg.places.len() { return; }
    let sk = place_key(cfg, src_pid);
    let srk = root_key(cfg, src_pid);
    let deps: Vec<_> = st.deps.iter().copied().filter(|d| d.place == sk || d.place == srk).collect();
    if deps.is_empty() {
        let _ = add_dep(st, Dep { place: dst, target: sk, origin: span, kind, ..Dep::default() });
    } else {
        for d in deps { let _ = add_dep(st, Dep { place: dst, kind: if kind == 3 { 3 } else { d.kind }, ..d }); }
    }
}
fn scalar_ptr(c: &Checked, eid: u32) -> bool {
    let Some(&ty) = c.expr_ty.get(&ExprId(eid)) else { return false };
    matches!(c.types.get(ty), Ty::Bool | Ty::Int { .. } | Ty::Float { .. }) || matches!(c.types.get(ty), Ty::Ptr { inner, .. } if matches!(c.types.get(*inner), Ty::Bool | Ty::Int { .. } | Ty::Float { .. }))
}
#[allow(clippy::too_many_arguments)]
fn effect(c: &Checked, cfg: &Scfg, st: &mut State, pid: u32, eid: u32, span: ScfgSpan, mutates: bool, closes: bool, arena: bool) {
    if pid == SC_NO { return; }
    if mutates && !closes && scalar_ptr(c, eid) { return; }
    let pk = place_key(cfg, pid); let rk = root_key(cfg, pid);
    if root_kind(rk) != SC_ROOT_TEMP { if closes { let _ = add_event(&mut st.closed, pk, span); st.inval(pk, span, true); } else if mutates { st.inval(pk, span, arena); } }
    let aliases: Vec<_> = st.deps.iter().copied().filter(|d| d.place == pk || d.place == rk).collect();
    for d in aliases {
        if d.target == pk || d.target == rk || d.kind == 3 { continue; }
        if closes { let _ = add_event(&mut st.closed, d.target, span); st.inval(d.target, span, true); }
        else if mutates { st.inval(d.target, span, arena); }
    }
}

#[derive(Clone, Copy)]
struct AliasPlace { key: u64, group: usize, mutable: bool, index: u64 }

fn const_index(c: &Checked, eid: ExprId) -> u64 {
    let mut id = eid;
    if let Expr::AddrOf(inner) = c.program.arena.get_expr(id).0 { id = *inner; }
    if let Expr::Field { base, .. } = c.program.arena.get_expr(id).0 { id = *base; }
    if let Expr::Index { idx, .. } = c.program.arena.get_expr(id).0
        && let Expr::Int(n) = c.program.arena.get_expr(*idx).0 { return n.saturating_add(1); }
    0
}

fn check_alias(c: &Checked, cfg: &Scfg, st: &State, facts: &Facts, sum: &Summary, op: ScfgOp) -> bool {
    if op.origin_expr == SC_NO { return false; }
    let Expr::Call { callee, args, .. } = c.program.arena.get_expr(ExprId(op.origin_expr)).0 else { return false };
    if matches!(c.expr_res.get(callee), Some(ExprRes::Builtin(Builtin::Assert | Builtin::Trap | Builtin::Load | Builtin::Cast(_)))) { return false; }
    let cs = call_summary(c, sum, op.origin_expr);
    let total = op.target as usize + usize::from(op.place != SC_NO);
    if total < 2 { return false; }
    let mut vals = Vec::with_capacity(total * 2);
    let mut push_group = |pid: u32, group: usize, mutable: bool, index: u64| {
        let key = place_key(cfg, pid);
        if key != u64::MAX && root_kind(key) != SC_ROOT_TEMP { vals.push(AliasPlace { key, group, mutable, index }); }
        for dep in st.deps.iter().filter(|d| d.place == key && d.kind != 3) {
            vals.push(AliasPlace { key: dep.target, group, mutable, index });
        }
    };
    let mut group = 0;
    if op.place != SC_NO {
        push_group(op.place, group, (cs.mut_p | cs.close_p) & 1 != 0, 0);
        group += 1;
    }
    for (i, arg) in args.iter().enumerate().take((op.target as usize).min(args.len())) {
        let pid = cfg.values.get(op.aux as usize + i).copied().unwrap_or(SC_NO);
        let pi = c.call_arg_order.get(&ExprId(op.origin_expr)).and_then(|v| v.get(i)).copied().unwrap_or(i);
        let bit = if pi < 63 { 1u64 << (pi + 1) } else { 0 };
        let ty = c.ty_of(arg.value);
        if matches!(c.types.get(ty), Ty::Bool | Ty::Int { .. } | Ty::Float { .. }) { group += 1; continue; }
        let writable = matches!(c.types.get(ty), Ty::Ptr { is_const: false, .. } | Ty::Slice { is_const: false, .. });
        let mutable = (cs.mut_p | cs.close_p) & bit != 0 || facts.owns(ty) || writable;
        push_group(pid, group, mutable, const_index(c, arg.value));
        group += 1;
    }
    vals.iter().enumerate().any(|(i, a)| vals.iter().skip(i + 1).any(|b| {
        a.group != b.group && (a.mutable || b.mutable)
            && !(a.index != 0 && b.index != 0 && a.index != b.index)
            && overlap(a.key, b.key)
    }))
}

#[allow(clippy::too_many_arguments)]
fn transfer_call(c: &Checked, cfg: &Scfg, st: &mut State, facts: &Facts, sum: &Summary, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    if op.subkind == 3 && op.src != SC_NO {
        if op.dst != SC_NO { st.copy_deps(place_key(cfg, op.dst), place_key(cfg, op.src)); }
        return;
    }
    if op.subkind == 4 && op.src != SC_NO {
        check_read(cfg, st, op.src, op.span, emit_it, out);
        if op.dst != SC_NO { st.copy_deps(place_key(cfg, op.dst), place_key(cfg, op.src)); }
        return;
    }
    for i in 0..op.target {
        if let Some(&p) = cfg.values.get(op.aux as usize + i as usize) { check_read(cfg, st, p, op.span, emit_it, out); }
    }
    check_read(cfg, st, op.place, op.span, emit_it, out);
    if check_alias(c, cfg, st, facts, sum, op) && emit_it && st.trust == 0 {
        emit(out, diag(DIAG_ALIAS_MUT, cfg, if op.place != SC_NO { place_key(cfg, op.place) } else { 0 }, op.span, op.span, op.span));
    }
    let cs = call_summary(c, sum, op.origin_expr);
    let is_ctor = op.origin_expr != SC_NO && c.expr_ty.get(&ExprId(op.origin_expr)).is_some_and(|t| facts.owns(*t));
    if op.dst != SC_NO {
        let dk = place_key(cfg, op.dst);
        st.clear_deps(dk);
        if call_returns_view(c, op) && !is_ctor {
            let is_ns = op.origin_expr != SC_NO && matches!(c.program.arena.get_expr(ExprId(op.origin_expr)).0,
                Expr::Call { callee, .. } if matches!(c.program.arena.get_expr(*callee).0, Expr::Field { base, .. } if namespace_expr(c, *base)));
            if op.place != SC_NO && !is_ns && (cs.ret_b & 1 != 0 || cs.ret_a & 1 != 0) {
                prop_slot(cfg, st, dk, op.place, op.span, if cs.ret_a & 1 != 0 || cs.is_arena { 3 } else { 0 });
            }
        }
    }
    let recv_eid = if op.origin_expr != SC_NO {
        match c.program.arena.get_expr(ExprId(op.origin_expr)).0 {
            Expr::Call { callee, .. } => match c.program.arena.get_expr(*callee).0 {
                Expr::Field { base, .. } => base.0,
                _ => SC_NO,
            },
            _ => SC_NO,
        }
    } else { SC_NO };
    let mut mut_recv = false;
    if op.place != SC_NO {
        mut_recv = (cs.mut_p & 1 != 0) || (cs.close_p & 1 != 0);
        if mut_recv { effect(c, cfg, st, op.place, recv_eid, op.span, cs.mut_p & 1 != 0, cs.close_p & 1 != 0, call_is_arena_reset(c, op)); }
    }
    if let Expr::Call { args, .. } = c.program.arena.get_expr(ExprId(op.origin_expr)).0 {
        let recv_is_owner = recv_eid != SC_NO && c.expr_ty.get(&ExprId(recv_eid)).is_some_and(|t| facts.owns(*t));
        let recv_mut_owner = mut_recv && recv_is_owner;
        for (i, arg) in args.iter().enumerate().take((op.target as usize).min(args.len())) {
            let pid = cfg.values.get(op.aux as usize + i).copied().unwrap_or(SC_NO);
            let pi = c.call_arg_order.get(&ExprId(op.origin_expr)).and_then(|v| v.get(i)).copied().unwrap_or(i);
            let b = if pi < 63 { 1u64 << (pi + 1) } else { 0 };
            if recv_mut_owner && is_view_expr(c, arg.value.0) && op.place != SC_NO {
                check_self(st, cfg, place_key(cfg, op.place), place_key(cfg, pid), true, op.span, emit_it, out);
            }
            if cs.mut_p & b != 0 || cs.close_p & b != 0 {
                effect(c, cfg, st, pid, arg.value.0, op.span, cs.mut_p & b != 0, cs.close_p & b != 0, call_is_arena_reset(c, op));
            }
            if op.dst != SC_NO && call_returns_view(c, op) && !is_ctor && (cs.ret_b & b != 0 || cs.ret_a & b != 0) {
                prop_slot(cfg, st, place_key(cfg, op.dst), pid, op.span, if cs.ret_a & b != 0 { 3 } else { 0 });
            }
            if emit_it && st.trust == 0 && cs.glob_p & b != 0 && is_view_expr(c, arg.value.0) {
                let ak = place_key(cfg, pid);
                for d in &st.deps { if d.place == ak && local_temp(d.target) { emit(out, diag(DIAG_ESCAPE, cfg, d.target, op.span, d.origin, op.span)); } }
            }
        }
    }
    if let Some(fid) = direct_call_id(c, op.origin_expr)
        && let Expr::Call { .. } = c.program.arena.get_expr(ExprId(op.origin_expr)).0 {
            let arg_place = |slot: u8| -> u32 {
                if slot == 0 { return op.place; }
                let i = slot as usize - 1;
                let ai = c.call_arg_order.get(&ExprId(op.origin_expr)).and_then(|v| v.iter().position(|p| *p == i)).unwrap_or(i);
                cfg.values.get(op.aux as usize + ai).copied().unwrap_or(SC_NO)
            };
            for edge in sum.stores.iter().filter(|e| e.fid == fid) {
                let dst = arg_place(edge.dst_slot); let src = arg_place(edge.src_slot);
                let dk = place_key(cfg, dst);
                prop_slot(cfg, st, dk, src, op.span, 0);
                let copied: Vec<_> = st.deps.iter().copied().filter(|d| d.place == dk && d.target != dk && d.kind != 3).collect();
                for d in copied { prop_slot(cfg, st, d.target, src, op.span, 0); }
                if emit_it && st.trust == 0 && root_kind(dk) == SC_ROOT_PARAM {
                    for d in &st.deps { if d.place == place_key(cfg, src) && local_temp(d.target) { emit(out, diag(DIAG_ESCAPE, cfg, d.target, op.span, d.origin, op.span)); } }
                }
            }
    }
}

#[allow(clippy::too_many_arguments)]
fn pure_scalar_field_write(c: &Checked, cfg: &Scfg, op: ScfgOp) -> bool {
    let Some(p) = cfg.places.get(op.dst as usize) else { return false };
    if p.projection_len == 0 { return false; }
    let Some(pr) = cfg.projections.get(p.projection_start as usize) else { return false };
    if pr.kind != SC_PROJ_FIELD { return false; }
    pr.origin_expr != SC_NO && c.expr_ty.get(&ExprId(pr.origin_expr)).is_some_and(|t| is_scalar_ty(c, *t))
}

#[allow(clippy::too_many_arguments)]
fn transfer(c: &Checked, cfg: &Scfg, st: &mut State, sum: &Summary, op: ScfgOp, facts: &Facts, emit_it: bool, out: &mut Vec<Diag>) {
    match op.kind {
        SC_TRUST => {
            if op.subkind == SC_TRUST_ENTER { st.trust += 1; }
            else if op.subkind == SC_TRUST_EXIT && st.trust > 0 { st.trust -= 1; }
        }
        SC_ASSIGN => {
            check_read(cfg, st, op.src, op.span, emit_it, out);
            if op.dst == SC_NO { return; }
            let dk = place_key(cfg, op.dst); let drk = root_key(cfg, op.dst); let sk = place_key(cfg, op.src);
            if emit_it && st.trust == 0 && sk != u64::MAX {
                let projected = cfg.places.get(op.dst as usize).is_some_and(|p| p.root_kind == SC_ROOT_PARAM && p.projection_len > 0);
                let escaped = root_kind(drk) == SC_ROOT_GLOBAL || projected;
                if escaped && is_view_expr(c, op.origin_expr) {
                    for d in &st.deps { if d.place == sk && local_temp(d.target) { emit(out, diag(DIAG_ESCAPE, cfg, d.target, op.span, d.origin, op.span)); break; } }
                }
            }
            let dst_owner = cfg.places.get(op.dst as usize).is_some_and(|p| {
                p.projection_len > 0 && cfg.projections.get(p.projection_start as usize).is_some_and(|p| p.kind == SC_PROJ_FIELD)
            }) && is_view_expr(c, op.origin_expr);
            check_self(st, cfg, dk, sk, dst_owner, op.span, emit_it, out);
            if dk == u64::MAX { return; }
            if root_kind(drk) != SC_ROOT_TEMP {
                let field = cfg.places.get(op.dst as usize).is_some_and(|p| p.projection_len > 0);
                let inv_key = if field { dk } else { drk };
                let scalar = op.origin_expr != SC_NO && c.expr_ty.get(&ExprId(op.origin_expr)).is_some_and(|t| is_scalar_ty(c, *t));
                if op.subkind == 0 || op.subkind == 1 {
                    st.reborrow(dk, sk);
                    if !scalar && !pure_scalar_field_write(c, cfg, op) { st.inval(inv_key, op.span, false); }
                    if dk == drk { st.clear_moved_closed(drk); }
                } else if !scalar { st.inval(inv_key, op.span, false); }
            } else { st.copy_deps(dk, sk); }
        }
        SC_COPY => {
            check_read(cfg, st, op.src, op.span, emit_it, out);
            if op.place != SC_NO && op.place != op.src { check_read(cfg, st, op.place, op.span, emit_it, out); }
            let dk = place_key(cfg, op.dst); let sk = place_key(cfg, op.src); let drk = root_key(cfg, op.dst);
            if dk == u64::MAX { return; }
            if root_kind(drk) != SC_ROOT_TEMP {
                if dk == drk { st.clear_moved_closed(drk); }
                if op.subkind == 1 { st.clear_deps(dk); } else { st.reborrow(dk, sk); }
                if !is_view_expr(c, op.origin_expr) { st.inval(dk, op.span, false); }
            } else if op.subkind == 1 { st.clear_deps(dk); } else { st.copy_deps(dk, sk); }
        }
        SC_MOVE => {
            check_read(cfg, st, op.src, op.span, emit_it, out);
            let dk = place_key(cfg, op.dst); let drk = root_key(cfg, op.dst);
            let sk = place_key(cfg, op.src); let srk = root_key(cfg, op.src);
            let dst_owner = cfg.places.get(op.dst as usize).is_some_and(|p| {
                p.projection_len > 0 && cfg.projections.get(p.projection_start as usize).is_some_and(|p| p.kind == SC_PROJ_FIELD)
            });
            check_self(st, cfg, dk, sk, dst_owner, op.span, emit_it, out);
            if dk != u64::MAX {
                if root_kind(drk) != SC_ROOT_TEMP {
                    if dk == drk { st.clear_moved_closed(drk); }
                    st.reborrow(dk, sk);
                    st.inval(dk, op.span, false);
                } else { st.copy_deps(dk, sk); }
            }
            if srk != u64::MAX && srk != drk && root_kind(srk) != SC_ROOT_TEMP {
                if dk != u64::MAX && dk == drk && root_kind(drk) == SC_ROOT_LOCAL && sk == srk { st.reparent(srk, drk); }
                let _ = add_event(&mut st.moved, sk, op.span);
                if sk == srk { st.inval(srk, op.span, false); }
            }
        }
        SC_BORROW => {
            check_read(cfg, st, op.place, op.span, emit_it, out);
            let dk = place_key(cfg, op.dst); let drk = root_key(cfg, op.dst);
            let tk = place_key(cfg, op.place); let trk = root_key(cfg, op.place);
            if dk == u64::MAX || tk == u64::MAX { return; }
            if root_kind(drk) != SC_ROOT_TEMP && dk == drk { st.clear_moved_closed(drk); }
            let mut view_base = false;
            if op.origin_expr != SC_NO && let Expr::Slice { base, .. } = c.program.arena.get_expr(ExprId(op.origin_expr)).0
                && is_slice_or_str_expr(c, base.0) { view_base = true; }
            if cfg.places.get(op.place as usize).is_some_and(|p| p.projection_len > 0)
                && cfg.projections.get(cfg.places[op.place as usize].projection_start as usize).is_some_and(|p| p.kind == SC_PROJ_DEREF) { view_base = true; }
            if view_base { st.reborrow(dk, trk); }
            else { st.clear_deps(dk); let _ = add_dep(st, Dep { place: dk, target: tk, origin: op.span, kind: op.flags, ..Dep::default() }); }
        }
        SC_SWAP => {
            check_read(cfg, st, op.src, op.span, emit_it, out);
            check_read(cfg, st, op.place, op.span, emit_it, out);
            let a = place_key(cfg, op.src); let b = place_key(cfg, op.place);
            if overlap(a, b) && emit_it && st.trust == 0 { emit(out, diag(DIAG_ALIAS_MUT, cfg, a, op.span, op.span, op.span)); }
            st.inval(a, op.span, false); st.inval(b, op.span, false);
        }
        SC_CALL => transfer_call(c, cfg, st, facts, sum, op, emit_it, out),
        SC_CLOSE => {
            let tk = place_key(cfg, op.place); let trk = root_key(cfg, op.place);
            if tk != u64::MAX && root_kind(trk) != SC_ROOT_TEMP {
                if emit_it && st.trust == 0 {
                    let ci = event(&st.closed, tk).or_else(|| (trk != tk).then(|| event(&st.closed, trk)).flatten());
                    if let Some(i) = ci { emit(out, diag(DIAG_DBL_CLOSE, cfg, trk, op.span, ScfgSpan::default(), st.closed[i].span)); }
                    else if let Some(i) = event(&st.moved, tk).or_else(|| (trk != tk).then(|| event(&st.moved, trk)).flatten()) { emit(out, diag(DIAG_CLOSE_MOVED, cfg, trk, op.span, ScfgSpan::default(), st.moved[i].span)); }
                }
                let _ = add_event(&mut st.closed, tk, op.span); st.inval(tk, op.span, true);
                let aliases: Vec<_> = st.deps.iter().copied().filter(|d| (d.place == tk || d.place == trk) && d.target != tk && d.target != trk && d.kind != 3).collect();
                for d in aliases { let _ = add_event(&mut st.closed, d.target, op.span); st.inval(d.target, op.span, true); }
            }
        }
        SC_DROP => if op.place != SC_NO {
            let k = if op.subkind == 2 { place_key(cfg, op.place) } else { root_key(cfg, op.place) };
            if k != u64::MAX && (op.subkind == 0 || op.subkind == 2) {
                if op.subkind == 0 && op.flags != 0 && emit_it && st.trust == 0 && let Some(i) = event(&st.closed, k) { emit(out, diag(DIAG_DBL_CLOSE, cfg, k, op.span, ScfgSpan::default(), st.closed[i].span)); }
                let _ = add_event(&mut st.closed, k, op.span); st.inval(k, op.span, true);
            }
        },
        SC_UNINIT => {
            let key = place_key(cfg, op.place);
            if key != u64::MAX && op.subkind == 0 { if !has(&st.uninit_tracked, key) { st.uninit_tracked.push(key); } }
            else if key != u64::MAX && op.subkind == SC_UNINIT_WRITE {
                if op.target > 0 && let Some(&arg) = cfg.values.get(op.aux as usize) { check_read(cfg, st, arg, op.span, emit_it, out); }
                if !has(&st.uninit_tracked, key) { st.uninit_tracked.push(key); }
                if !has(&st.uninit_init, key) { st.uninit_init.push(key); }
            } else if key != u64::MAX && op.subkind == SC_UNINIT_TAKE {
                if emit_it && st.trust == 0 && has(&st.uninit_tracked, key) && !has(&st.uninit_init, key) { emit(out, diag(DIAG_UNINIT_TAKE, cfg, key, op.span, ScfgSpan::default(), op.span)); }
                st.uninit_init.retain(|k| *k != key); st.inval(key, op.span, false);
            }
        }
        SC_CHECK_SEND => if emit_it && st.trust == 0 && op.subkind == 2 && op.aux != SC_NO
            && !super::super::safety_util::is_send_ty(&c.types, &c.program.modules, crate::types::TyId(op.aux), &mut Vec::new()) {
            emit(out, diag(DIAG_NON_SEND, cfg, place_key(cfg, op.src), op.span, op.span, op.span));
        },
        SC_EXIT if op.subkind == SC_RETURN => {
            let ret = c.fns.get(cfg.fn_id as usize).map_or(c.types.error, |f| f.ret);
            if is_view_ty(c, ret) && !facts.owns(ret) {
                check_read(cfg, st, op.src, op.span, emit_it, out);
                let sk = place_key(cfg, op.src); let rk = root_key(cfg, op.src);
                for d in &st.deps { if (d.place == sk || d.place == rk) && local_temp(d.target) && emit_it && st.trust == 0 { emit(out, diag(DIAG_ESCAPE, cfg, d.target, op.span, d.origin, op.span)); break; } }
            }
        }
        SC_EXIT if op.subkind == SC_BRANCH => check_read(cfg, st, op.src, op.span, emit_it, out),
        _ => {}
    }
}
