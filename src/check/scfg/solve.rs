//! Forward Safety CFG dataflow with three span shadow findings.
mod solve_run;
mod helpers;
mod alias;
mod call;
mod split;
mod send;
mod projection;
mod assign;
mod copy;
mod storage;
mod join;
pub(crate) use solve_run::{diag_code, diag_msg, solve_cfg};
use call::{prop_slot, transfer_call};
use helpers::*;
use super::ir::*;
use super::summary::{call_summary, Summary};
use super::Facts;
use crate::ast::{Expr, ExprId};
use crate::check::{Builtin, Checked, ExprRes};
use crate::types::Ty;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Event { key: u64, span: ScfgSpan }
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Dep { place: u64, target: u64, generation: u8, reset_op: u32, origin: ScfgSpan, kind: u8, address: bool, conditional: bool, epoch: bool, storage: Option<storage::StorageRef> }
// A slice of descriptors borrows the table and the backing of its elements separately.
const TABLE: u8 = 4;
const EMBEDDED_TABLE: u8 = 5;
impl Dep {
    fn class(self) -> u8 { if self.kind >= 3 { self.kind } else { 0 } }
    fn physical(self) -> bool { !self.epoch && self.kind != 3 }
    fn closes_target(self) -> bool { self.physical() && self.kind < TABLE }
    fn lifetime(self) -> bool { !self.epoch }
    fn invalidate(&mut self, index: u32) {
        if self.generation == 0 { self.generation = 1; self.reset_op = index; }
    }
    // The first invalidation follows the dependency supplying the stale generation.
    fn reset_from(self, parent: Self) -> u32 { if parent.generation > self.generation { parent.reset_op } else { self.reset_op } }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct State {
    reached: bool,
    trust: u32,
    current_op: u32,
    moved: Vec<Event>,
    closed: Vec<Event>,
    uninit_tracked: Vec<u64>,
    uninit_init: Vec<u64>,
    deps: Vec<Dep>,
    inval: Vec<Event>,
    splits: Vec<split::Split>,
    split_pairs: Vec<(u64, u64)>,
    addressed: Vec<u64>,
    partial_closed: Vec<storage::PartialClose>,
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
pub(crate) const DIAG_CELL_VIEW: u8 = 14;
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
fn swap_retain<T>(xs: &mut Vec<T>, keep: impl Fn(&T) -> bool) {
    let mut i = 0;
    while i < xs.len() { if keep(&xs[i]) { i += 1; } else { xs.swap_remove(i); } }
}
fn event(xs: &[Event], key: u64) -> Option<usize> { xs.iter().position(|e| e.key == key) }
fn has(xs: &[u64], key: u64) -> bool { xs.contains(&key) }
fn add_event(xs: &mut Vec<Event>, key: u64, span: ScfgSpan) -> bool {
    if key == u64::MAX || event(xs, key).is_some() { return false; }
    xs.push(Event { key, span }); true
}
fn add_dep(st: &mut State, dep: Dep) -> bool {
    if dep.place == u64::MAX || dep.target == u64::MAX || dep.place == dep.target { return false; }
    if let Some(old) = st.deps.iter_mut().find(|d| d.place == dep.place && d.target == dep.target && d.storage == dep.storage && d.epoch == dep.epoch && d.class() == dep.class()) {
        return join::merge_dep(old, dep);
    }
    if st.deps.len() >= 256 { return false; }
    st.deps.push(dep); true
}
impl State {
    fn source_deps(&self, key: u64) -> impl Iterator<Item = &Dep> {
        source_deps(&self.deps, key)
    }
    fn clear_moved_closed(&mut self, key: u64) { swap_retain(&mut self.moved, |e| e.key != key); swap_retain(&mut self.closed, |e| e.key != key); }
    fn inval(&mut self, target: u64, span: ScfgSpan, arena: bool) {
        self.inval_except(target, u64::MAX, span, arena);
    }
    fn inval_except(&mut self, target: u64, except: u64, span: ScfgSpan, arena: bool) {
        if target == u64::MAX { return; }
        let mut hit = false;
        for d in &mut self.deps {
            if d.place == except || d.place == root_only(except) || (!arena && d.kind == 3) { continue; }
            if invalidated(*d, target) { d.invalidate(self.current_op); hit = true; }
        }
        if hit { let _ = add_event(&mut self.inval, root_only(target), span); }
    }
    fn end_lifetime(&mut self, target: u64, span: ScfgSpan) {
        let mut hit = false;
        for d in &mut self.deps {
            if d.lifetime() && invalidated(*d, target) { d.invalidate(self.current_op); hit = true; }
        }
        if hit { let _ = add_event(&mut self.inval, root_only(target), span); }
    }
    fn inval_scalar_fields(&mut self, target: u64, span: ScfgSpan) {
        let mut hit = false;
        for d in &mut self.deps {
            if (d.epoch || (d.kind != 3 && field_tag(d.target) != 0)) && invalidated(*d, target) { d.invalidate(self.current_op); hit = true; }
        }
        if hit { let _ = add_event(&mut self.inval, root_only(target), span); }
    }
    fn clear_deps(&mut self, place: u64) {
        swap_retain(&mut self.deps, |d| d.place != place && !(root_only(d.place) == root_only(place)
            && (root_only(place) == place || (place | d.place) & (1 << 52) == 0
                && field_tag(d.place) > field_tag(place) && overlap(d.place, place))));
    }
    fn copied_deps(&self, dst: u64, src: u64, strip_self: bool) -> Vec<Dep> {
        self.deps.iter().filter(|d| !strip_self || d.target != dst).filter_map(|d| {
            copy_dep_place(d.place, dst, src).map(|place| {
                if place & (1 << 52) != 0 {
                    Dep { place: root_only(place), kind: if d.kind == 0 && !d.epoch { 1 } else { d.kind }, ..*d }
                } else { Dep { place, ..*d } }
            })
        }).collect()
    }
    fn reborrow(&mut self, dst: u64, src: u64) {
        if dst == u64::MAX || src == u64::MAX || dst == src { return; }
        let copy = self.copied_deps(dst, src, true);
        self.clear_deps(dst); for d in copy { let _ = add_dep(self, d); }
    }
    fn reborrow_or_anchor(&mut self, dst: u64, src: u64, target: u64, origin: ScfgSpan, kind: u8) {
        if dst == u64::MAX || src == u64::MAX { return; }
        let copy = self.copied_deps(dst, src, true);
        self.clear_deps(dst);
        if copy.is_empty() {
            if target != dst { let _ = add_dep(self, Dep { place: dst, target, origin, kind, ..Dep::default() }); }
        } else { for d in copy { let _ = add_dep(self, d); } }
    }
    fn copy_deps(&mut self, dst: u64, src: u64) {
        if dst == u64::MAX || src == u64::MAX || dst == src { return; }
        let copy = self.copied_deps(dst, src, false);
        self.clear_deps(dst);
        for d in copy { let _ = add_dep(self, d); }
    }
    fn reparent(&mut self, old_root: u64, new_root: u64) {
        if old_root == u64::MAX || new_root == u64::MAX || old_root == new_root { return; }
        let old = root_only(old_root); let new = root_only(new_root);
        for d in &mut self.deps {
            if root_only(d.target) == old && (field_tag(d.target) != 0 || d.storage.is_some()) {
                d.target = new | (d.target & 0x00ff_ffff_0000_0000) | (d.target & 0x0000_0000_ff00_0000);
            }
        }
        for closed in &mut self.partial_closed { if closed.owner == old { closed.owner = new; } }
    }
}

fn source_deps(deps: &[Dep], key: u64) -> impl Iterator<Item = &Dep> {
    let root = root_only(key);
    let exact = key != root && deps.iter().any(|d| d.place == key);
    deps.iter().filter(move |d| d.place == key || (!exact && d.place == root)
        || (key == root && root_only(d.place) == root))
}

fn emit(out: &mut Vec<Diag>, d: Diag) {
    if out.iter().any(|x| x.kind == d.kind && x.primary.file == d.primary.file && x.primary.line == d.primary.line) { return; }
    out.push(d);
}
fn diag(kind: u8, cfg: &Scfg, place: u64, primary: ScfgSpan, origin: ScfgSpan, invalidation: ScfgSpan) -> Diag {
    Diag { kind, fn_id: cfg.fn_id, place, primary, origin, invalidation }
}
fn check_read(cfg: &Scfg, st: &State, pid: u32, span: ScfgSpan, emit_it: bool, out: &mut Vec<Diag>) {
    if !emit_it || pid as usize >= cfg.places.len() || st.trust != 0 { return; }
    let key = place_key(cfg, pid); let rk = root_key(cfg, pid);
    if let Some(i) = event(&st.closed, key).or_else(|| (rk != key).then(|| event(&st.closed, rk)).flatten()) { emit(out, diag(DIAG_CLOSED, cfg, rk, span, ScfgSpan::default(), st.closed[i].span)); return; }
    if let Some(i) = event(&st.moved, key).or_else(|| (rk != key).then(|| event(&st.moved, rk)).flatten()) { emit(out, diag(DIAG_MOVED, cfg, rk, span, ScfgSpan::default(), st.moved[i].span)); return; }
    check_loans(cfg, st, key, span, out);
}
fn check_loans(cfg: &Scfg, st: &State, key: u64, span: ScfgSpan, out: &mut Vec<Diag>) {
    let rk = root_only(key);
    let exact = key != rk && st.deps.iter().any(|d| d.place == key);
    for d in &st.deps {
        if d.place != key && (exact || d.place != rk) { continue; }
        if key != rk && !exact && d.place == rk && d.kind == 0 { continue; }
        let tk = d.target; let tr = root_only(tk);
        if let Some(i) = d.lifetime().then(|| event(&st.closed, tk).or_else(|| (tr != tk).then(|| event(&st.closed, tr)).flatten())).flatten() {
            let kind = if root_kind(tk) == SC_ROOT_TEMP { DIAG_ESCAPE } else { DIAG_VIEW_CLOSED };
            emit(out, diag(kind, cfg, d.place, span, d.origin, st.closed[i].span)); return;
        }
        if let Some(i) = d.lifetime().then(|| event(&st.moved, tk).or_else(|| (tr != tk).then(|| event(&st.moved, tr)).flatten())).flatten() { emit(out, diag(DIAG_VIEW_MOVED, cfg, d.place, span, d.origin, st.moved[i].span)); return; }
        if d.generation != 0 { let inv = invalidation_span(cfg, st, *d, span); emit(out, diag(DIAG_VIEW_MUT, cfg, d.place, span, d.origin, inv)); return; }
    }
}
#[allow(clippy::too_many_arguments)]
fn check_self(st: &State, cfg: &Scfg, dst: u64, src: u64, owner: bool, span: ScfgSpan, emit_it: bool, out: &mut Vec<Diag>) {
    if !emit_it || !owner || dst == u64::MAX || src == u64::MAX || st.trust != 0 || root_kind(dst) == SC_ROOT_TEMP { return; }
    let dr = root_only(dst);
    for d in &st.deps {
        if d.place != src || !d.physical() { continue; }
        if overlap(d.target, dst) { emit(out, diag(DIAG_SELF_BORROW, cfg, dr, span, d.origin, span)); return; }
        if st.deps.iter().any(|a| a.place == dst && a.physical() && matches!(a.kind, 1 | 2) && overlap(a.target, d.target)) { emit(out, diag(DIAG_SELF_ALIAS, cfg, dr, span, d.origin, span)); return; }
    }
}
#[allow(clippy::too_many_arguments)]
fn pure_scalar_field_write(c: &Checked, cfg: &Scfg, op: ScfgOp) -> bool {
    let Some(p) = cfg.places.get(op.dst as usize) else { return false };
    if p.projection_len == 0 { return false; }
    let Some(first) = cfg.projections.get(p.projection_start as usize) else { return false };
    if first.kind != SC_PROJ_FIELD { return false; }
    let Some(last) = p.projection_start.checked_add(p.projection_len - 1)
        .and_then(|i| cfg.projections.get(i as usize)) else { return false };
    last.origin_expr != SC_NO && c.expr_ty.get(&ExprId(last.origin_expr)).is_some_and(|t| is_scalar_ty(c, *t))
}

#[allow(clippy::too_many_arguments)]
fn check_assign_escape(c: &Checked, cfg: &Scfg, st: &State, facts: &Facts, op: ScfgOp, emit_it: bool, out: &mut Vec<Diag>) {
    let sk = place_key(cfg, op.src);
    if !emit_it || st.trust != 0 || sk == u64::MAX { return; }
    let own = c.expr_ty.get(&ExprId(op.origin_expr)).is_some_and(|t| facts.owns(*t));
    if c.expr_ty.contains_key(&ExprId(op.origin_expr)) && !is_view_expr(c, op.origin_expr) && !own { return; }
    let mut local = (local_temp(sk) && own && op.kind != SC_MOVE).then_some((sk, op.span));
    if let Some(d) = st.source_deps(sk).find(|d| d.lifetime() && local_temp(d.target)) { local = Some((d.target, d.origin)); }
    let Some((target, origin)) = local else { return };
    let dk = place_key(cfg, op.dst); let drk = root_key(cfg, op.dst);
    let projected = cfg.places.get(op.dst as usize).is_some_and(|p| p.projection_len > 0);
    let escaped = root_kind(drk) == SC_ROOT_GLOBAL || (root_kind(drk) == SC_ROOT_PARAM && projected)
        || (projected && st.deps.iter().any(|d| (d.place == drk || d.place == dk) && d.physical()
            && (matches!(root_kind(d.target), SC_ROOT_PARAM | SC_ROOT_GLOBAL)
                || st.deps.iter().any(|next| next.place == d.target && next.physical()
                    && matches!(root_kind(next.target), SC_ROOT_PARAM | SC_ROOT_GLOBAL)))));
    if escaped { emit(out, diag(DIAG_ESCAPE, cfg, target, op.span, origin, op.span)); }
}

#[allow(clippy::too_many_arguments)]
fn transfer(c: &Checked, cfg: &Scfg, st: &mut State, sum: &Summary, op: ScfgOp, op_index: u32, facts: &Facts, emit_it: bool, out: &mut Vec<Diag>) {
    st.current_op = op_index.checked_add(1).unwrap_or(0);
    match op.kind {
        SC_TRUST => {
            if op.subkind == SC_TRUST_ENTER { st.trust += 1; }
            else if op.subkind == SC_TRUST_EXIT && st.trust > 0 { st.trust -= 1; }
        }
        SC_ASSIGN => {
            check_read(cfg, st, op.src, op.span, emit_it, out);
            if emit_it && st.trust == 0 && op.origin_expr != SC_NO {
                let eid = ExprId(op.origin_expr);
                let literal = matches!(c.program.arena.get_expr(eid).0, Expr::ArrayLit(_) | Expr::StructLit { .. });
                if literal && alias::literal_alias(c, cfg, st, facts, sum, eid) {
                    emit(out, diag(DIAG_ALIAS_MUT, cfg, 0, op.span, op.span, op.span));
                } else if op.dst != SC_NO && alias::lhs_alias(c, cfg, st, sum, op.dst, eid) {
                    emit(out, diag(DIAG_ALIAS_MUT, cfg, place_key(cfg, op.dst), op.span, op.span, op.span));
                }
            }
            if op.dst == SC_NO { return; }
            let dk = place_key(cfg, op.dst); let drk = root_key(cfg, op.dst); let sk = place_key(cfg, op.src);
            check_assign_escape(c, cfg, st, facts, op, emit_it, out);
            let dst_owner = cfg.places.get(op.dst as usize).is_some_and(|p| {
                p.projection_len > 0 && cfg.projections.get(p.projection_start as usize).is_some_and(|p| p.kind == SC_PROJ_FIELD)
            }) && is_view_expr(c, op.origin_expr);
            check_self(st, cfg, dk, sk, dst_owner, op.span, emit_it, out);
            if dk == u64::MAX { return; }
            if root_kind(drk) != SC_ROOT_TEMP {
                let field = cfg.places.get(op.dst as usize).is_some_and(|p| p.projection_len > 0 && cfg.projections.get(p.projection_start as usize).is_some_and(|q| q.kind == SC_PROJ_FIELD));
                let inv_key = if field { dk } else { drk };
                let scalar = assign::scalar(c, cfg, op);
                let addressed_scalar = scalar && ((dk == drk && st.addressed.contains(&drk))
                    || st.deps.iter().any(|d| field_tag(d.target) != 0 && d.lifetime() && invalidated(*d, dk)));
                if op.subkind == 0 || op.subkind == 1 {
                    let aliases = if cfg.places.get(op.dst as usize).is_some_and(|p| p.projection_len > 0) {
                        st.deps.clone()
                    } else { Vec::new() };
                    if !assign::indexed(c, cfg, st, op, &aliases) {
                        if assign::pure_value(c, cfg, facts, op) { st.clear_deps(dk); } else { st.reborrow(dk, sk); }
                    }
                    projection::anchor_external(c, st, dk, sk, op);
                    if is_slice_or_str_expr(c, op.origin_expr) && matches!(root_kind(sk), SC_ROOT_PARAM | SC_ROOT_GLOBAL)
                        && cfg.places.get(op.src as usize).is_some_and(|p| p.projection_len > 0)
                        && !st.deps.iter().any(|d| d.place == dk) {
                        let _ = add_dep(st, Dep { place: dk, target: sk, origin: op.span, ..Dep::default() });
                    }
                    assign::transfer(c, cfg, st, op, &aliases, scalar);
                    let array_write = cfg.places.get(op.dst as usize).is_some_and(|p| p.projection_len > 0
                        && cfg.projections.get(p.projection_start as usize).is_some_and(|p| p.kind == SC_PROJ_INDEX));
                    if array_write || addressed_scalar || (!scalar && !pure_scalar_field_write(c, cfg, op)) { st.inval(inv_key, op.span, false); }
                    st.clear_moved_closed(dk);
                    if dk == drk || single_deref(cfg, op.dst) { st.clear_moved_closed(drk); }
                    st.update_split(c, cfg, dk, sk, op.origin_expr);
                } else { st.kill_splits(drk); if !scalar || addressed_scalar { st.inval(inv_key, op.span, false); } }
            } else {
                st.copy_deps(dk, sk);
                if op.src != SC_NO && dk != drk {
                    let copy: Vec<_> = st.deps.iter().copied().filter(|d| d.place == sk).collect();
                    for d in copy { let _ = add_dep(st, Dep { place: drk, ..d }); }
                }
            }
        }
        SC_COPY if op.subkind == SC_COPY_ADDRESS => {
            if emit_it && st.trust == 0 { check_loans(cfg, st, place_key(cfg, op.src), op.span, out); }
        }
        SC_COPY => {
            check_read(cfg, st, op.src, op.span, emit_it, out);
            if op.place != SC_NO && op.place != op.src { check_read(cfg, st, op.place, op.span, emit_it, out); }
            if emit_it && st.trust == 0 && op.origin_expr != SC_NO && let Expr::Index { base, idx, .. } = c.program.arena.get_expr(ExprId(op.origin_expr)).0
                && alias::index_alias(c, cfg, st, sum, op.src, *base, *idx) { emit(out, diag(DIAG_ALIAS_MUT, cfg, place_key(cfg, op.src), op.span, op.span, op.span)); }

            let dk = place_key(cfg, op.dst); let sk = place_key(cfg, op.src); let drk = root_key(cfg, op.dst);
            if dk == u64::MAX { return; }
            let is_view = is_view_expr(c, op.origin_expr);
            let pure_scalar = expr_ty(c, op.origin_expr).is_some_and(|ty| is_scalar_ty(c, ty));
            let typed_non_view = expr_ty(c, op.origin_expr).is_some() && !is_view;
            if root_kind(drk) != SC_ROOT_TEMP {
                st.clear_moved_closed(dk);
                if dk == drk { st.clear_moved_closed(drk); }
                if pure_scalar || typed_non_view { st.clear_deps(dk); } else { st.reborrow_or_anchor(dk, sk, if root_kind(sk) != SC_ROOT_TEMP { sk } else { u64::MAX }, op.span, 0); }
                if !is_view { st.inval(dk, op.span, false); }
                st.update_split(c, cfg, dk, sk, op.origin_expr);
            } else if pure_scalar || (op.subkind == 1 && !is_view) { st.clear_deps(dk); }
            else { copy::temporary(c, cfg, st, facts, op); }
        }
        SC_MOVE => {
            check_read(cfg, st, op.src, op.span, emit_it, out);
            check_assign_escape(c, cfg, st, facts, op, emit_it, out);
            let dk = place_key(cfg, op.dst); let drk = root_key(cfg, op.dst);
            let sk = place_key(cfg, op.src); let srk = root_key(cfg, op.src);
            let dst_owner = cfg.places.get(op.dst as usize).is_some_and(|p| {
                p.projection_len > 0 && cfg.projections.get(p.projection_start as usize).is_some_and(|p| p.kind == SC_PROJ_FIELD)
            });
            check_self(st, cfg, dk, sk, dst_owner, op.span, emit_it, out);
            let scalar_move = op.subkind == 1 && unpack_ty(c, op).is_some_and(|t| !is_view_ty(c, t) && !facts.owns(t));
            if dk != u64::MAX {
                if root_kind(drk) != SC_ROOT_TEMP {
                    st.clear_moved_closed(dk);
                    if dk == drk || single_deref(cfg, op.dst) { st.clear_moved_closed(drk); }
                    if scalar_move { st.clear_deps(dk); } else { st.reborrow(dk, sk); }
                    st.inval(dk, op.span, false);
                    st.kill_splits(dk);
                } else {
                    st.copy_deps(dk, sk);
                    if dk != drk {
                        let copy: Vec<_> = st.deps.iter().copied().filter(|d| d.place == sk).collect();
                        for d in copy { let _ = add_dep(st, Dep { place: drk, ..d }); }
                    }
                }
            }
            if srk != u64::MAX && srk != drk && root_kind(srk) != SC_ROOT_TEMP {
                if dk != u64::MAX && dk == drk && root_kind(drk) == SC_ROOT_LOCAL && sk == srk { st.reparent(srk, drk); }
                let _ = add_event(&mut st.moved, sk, op.span);
                if sk == srk && (root_kind(drk) == SC_ROOT_TEMP || (op.origin_expr != SC_NO && c.expr_ty.get(&ExprId(op.origin_expr)).is_some_and(|t| facts.owns(*t)))) { st.inval(srk, op.span, false); }
            }
        }
        SC_BORROW => projection::borrow(c, cfg, st, sum, op, emit_it, out),
        SC_SWAP => {
            check_read(cfg, st, op.src, op.span, emit_it, out);
            check_read(cfg, st, op.place, op.span, emit_it, out);
            let a = place_key(cfg, op.src); let b = place_key(cfg, op.place);
            if overlap(a, b) && emit_it && st.trust == 0 { emit(out, diag(DIAG_ALIAS_MUT, cfg, a, op.span, op.span, op.span)); }
            st.inval(a, op.span, false); st.kill_splits(a); st.inval(b, op.span, false); st.kill_splits(b);
        }
        SC_CALL => transfer_call(c, cfg, st, facts, sum, op, emit_it, out),
        SC_CLOSE => projection::close(c, cfg, st, facts, op, emit_it, out),
        SC_DROP => if op.place != SC_NO {
            let k = if op.subkind == 2 { place_key(cfg, op.place) } else { root_key(cfg, op.place) };
            if k != u64::MAX && (op.subkind == 2 || (op.subkind == 0 && root_kind(k) != SC_ROOT_TEMP)) {
                if op.subkind == 0 && op.flags != 0 && emit_it && st.trust == 0
                    && let Some(span) = event(&st.closed, k).map(|i| st.closed[i].span)
                        .or_else(|| st.partial_closed.iter().find(|e| e.owner == k).map(|e| e.span)) {
                    emit(out, diag(DIAG_DBL_CLOSE, cfg, k, op.span, ScfgSpan::default(), span));
                }
                let _ = add_event(&mut st.closed, k, op.span); st.end_lifetime(k, op.span);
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
                swap_retain(&mut st.uninit_init, |k| *k != key); st.inval(key, op.span, false);
            }
        }
        SC_CHECK_SEND => if emit_it && st.trust == 0 && let Some(kind) = send::diagnose(c, facts, op) {
            emit(out, diag(kind, cfg, if op.subkind == 1 { 0 } else { place_key(cfg, op.src) }, op.span, op.span, op.span));
        },
        SC_EXIT if op.subkind == SC_RETURN => {
            let ret = c.fns.get(cfg.fn_id as usize).map_or(c.types.error, |f| f.ret);
            if is_view_ty(c, ret) || facts.owns(ret) {
                check_read(cfg, st, op.src, op.span, emit_it, out);
                let sk = place_key(cfg, op.src);
                check_descendant_read(cfg, st, sk, op.span, emit_it, out);
                if emit_it && st.trust == 0 && let Some(d) = st.source_deps(sk).find(|d| d.lifetime() && local_temp(d.target)) {
                    emit(out, diag(DIAG_ESCAPE, cfg, d.target, op.span, d.origin, op.span));
                }
            }
        }
        SC_EXIT if op.subkind == SC_BRANCH => check_read(cfg, st, op.src, op.span, emit_it, out),
        _ => {}
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{Arena, Program};
    use crate::span::{DiagBag, SourceMap};

    #[test]
    fn projected_read_follows_pointer_fallback_without_sibling_views() {
        let mut cfg = Scfg::new(0);
        let root = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_LOCAL, root: 0, ..ScfgPlace::default() });
        let field = cfg.project(root, ScfgProjection { kind: SC_PROJ_FIELD, value: 1, origin_expr: SC_NO });
        let rk = root_key(&cfg, root);
        let mut st = State::default();
        let _ = add_dep(&mut st, Dep { place: rk, target: rk + 1, generation: 1, ..Dep::default() });
        let mut out = vec![];
        check_read(&cfg, &st, field, ScfgSpan::default(), true, &mut out);
        assert!(out.is_empty());
        st.deps[0].kind = 1;
        check_read(&cfg, &st, field, ScfgSpan::default(), true, &mut out);
        assert_eq!(out[0].kind, DIAG_VIEW_MUT);
    }

    #[test]
    fn local_copy_retains_str_field_dependencies() {
        let mut c = crate::check::check(Program { arena: Arena::default(), modules: vec![] },
            &SourceMap::new(), &mut DiagBag::default());
        let expr = c.program.arena.expr(Expr::Str(vec![]), crate::span::Span::default());
        c.expr_ty.insert(expr, c.types.str_);
        let facts = Facts::new(&c);
        let mut cfg = Scfg::new(0);
        let src = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_TEMP, root: 0, ..ScfgPlace::default() });
        let dst = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_LOCAL, root: 0, ..ScfgPlace::default() });
        let owner = root_key(&cfg, dst) + 1;
        let mut st = State::default();
        let _ = add_dep(&mut st, Dep { place: place_key(&cfg, src), target: owner, ..Dep::default() });
        let mut operation = op(SC_COPY).sub(1).data(dst, src, SC_NO);
        operation.origin_expr = expr.0;
        transfer(&c, &cfg, &mut st, &Summary::default(), operation, SC_NO, &facts, false, &mut vec![]);
        assert!(st.deps.iter().any(|d| d.place == place_key(&cfg, dst) && d.target == owner));
    }

    #[test]
    fn fresh_capture_refreshes_only_its_dependency() {
        let c = crate::check::check(Program { arena: Arena::default(), modules: vec![] },
            &SourceMap::new(), &mut DiagBag::default());
        let facts = Facts::new(&c);
        let mut cfg = Scfg::new(0);
        let lambda = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_TEMP, root: 0, ..ScfgPlace::default() });
        let saved = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_TEMP, root: 1, ..ScfgPlace::default() });
        let a = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_LOCAL, root: 0, ..ScfgPlace::default() });
        let b = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_LOCAL, root: 1, ..ScfgPlace::default() });
        let (lk, sk, ak, bk) = (place_key(&cfg, lambda), place_key(&cfg, saved), place_key(&cfg, a), place_key(&cfg, b));
        let mut st = State::default();
        for target in [ak, bk] {
            let _ = add_dep(&mut st, Dep { place: lk, target, generation: 1, reset_op: 7, ..Dep::default() });
        }
        st.copy_deps(sk, lk);
        let mut out = vec![];
        for (i, target) in [a, b].into_iter().enumerate() {
            transfer(&c, &cfg, &mut st, &Summary::default(), op(SC_BORROW).sub(3).data(lambda, target, target), SC_NO, &facts, false, &mut out);
            assert_eq!(st.deps.iter().find(|d| d.place == lk && d.target == ak).unwrap().generation, 0);
            assert_eq!(st.deps.iter().find(|d| d.place == lk && d.target == bk).unwrap().generation, u8::from(i == 0));
            assert_eq!(st.deps.iter().find(|d| d.place == lk && d.target == ak).unwrap().reset_op, 0);
            assert_eq!(st.deps.iter().find(|d| d.place == lk && d.target == bk).unwrap().reset_op, if i == 0 { 7 } else { 0 });
            assert!(st.deps.iter().filter(|d| d.place == sk).all(|d| d.generation == 1 && d.reset_op == 7));
        }
        st.inval(ak, ScfgSpan::default(), true);
        check_read(&cfg, &st, lambda, ScfgSpan::default(), true, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, DIAG_VIEW_MUT);
    }
}
