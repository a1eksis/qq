//! Forward Safety CFG dataflow with three span shadow findings.
mod inputs;
pub(crate) use inputs::Inputs;
mod solve_run;
pub(super) mod drop_mut;
mod captured_close;
use captured_close::{DIAG_CAPTURE_CLOSE, DIAG_OWNED_CLOSE, DIAG_CAPTURE_ELEMENT, DIAG_CAPTURE_MOVE};
mod helpers;
mod return_globals;
pub(super) use return_globals::ReturnGlobal;
mod alias;
mod call;
mod split;
mod send;
mod projection;
mod capture;
mod assign;
mod reach;
mod copy;
mod storage;
mod join;
mod temp_receiver;
#[cfg(test)]
mod temp_receiver_tests;
#[cfg(test)]
mod tests;
pub(crate) use solve_run::{diag_code, diag_msg, owner_message, solve_cfg, solve_with_inputs};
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
struct Dep { place: u64, target: u64, generation: u8, reset_op: u32, origin: ScfgSpan, kind: u8, address: bool, conditional: bool, epoch: bool, carried: bool, storage: Option<storage::StorageRef> }
// A slice of descriptors borrows the table and the backing of its elements separately.
const TABLE: u8 = 4;
const MAX_DEPENDENCIES: usize = 4_096;
const EMBEDDED_TABLE: u8 = 5;
impl Dep {
    fn class(self) -> u8 { if self.kind >= 3 { self.kind } else { 0 } }
    fn physical(self) -> bool { !self.epoch && self.kind != 3 }
    fn closes_target(self) -> bool { self.physical() && self.kind < TABLE }
    fn lifetime(self) -> bool { !self.epoch }
    fn escapes(self, source: u64) -> bool {
        self.lifetime() && local_temp(self.target) && !(self.carried && root_only(self.target) == source)
    }
    fn invalidate(&mut self, index: u32) {
        if self.generation == 0 { self.generation = 1; self.reset_op = index; }
    }
    // The first invalidation follows the dependency supplying the stale generation.
    fn reset_from(self, parent: Self) -> u32 { if parent.generation > self.generation { parent.reset_op } else { self.reset_op } }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct State {
    reached: bool,
    saturated: bool,
    trust: u32,
    current_op: u32,
    moved: Vec<Event>,
    closed: Vec<Event>,
    // Replacement skips cleanup only when every incoming path lacks an owner.
    vacant: Vec<u64>,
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
pub(crate) const DIAG_TEMP_RECEIVER: u8 = 15;
pub(crate) const DIAG_PLACE_MOVE: u8 = 16;
pub(crate) const DIAG_FIELD_MOVE: u8 = 17;
pub(crate) const DIAG_CONST_PAYLOAD: u8 = 20;
pub(crate) const DIAG_ENUM_PAYLOAD: u8 = 21;
pub(crate) const DIAG_ITER_MOVE: u8 = 22;
pub(crate) const DIAG_BIND_INTERIOR: u8 = 23;
pub(crate) const DIAG_GLOBAL_MOVE: u8 = 31;
pub(crate) const DIAG_RESERVED_CALL: u8 = 35;
pub(crate) const DIAG_OWNED_CAPTURE: u8 = 36;
pub(crate) const DIAG_UNLOCKED_BORROW: u8 = 37;
pub(crate) const DIAG_BORROW_CLEANUP: u8 = 42;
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
    pub saturated: bool,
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
    if st.deps.len() >= MAX_DEPENDENCIES { st.saturated = true; return false; }
    st.deps.push(dep); true
}
impl State {
    fn source_deps(&self, key: u64) -> impl Iterator<Item = &Dep> {
        source_deps(&self.deps, key)
    }
    fn clear_moved_closed(&mut self, key: u64) { swap_retain(&mut self.vacant, |k| *k != key); swap_retain(&mut self.moved, |e| e.key != key); swap_retain(&mut self.closed, |e| e.key != key); }
    fn inval(&mut self, target: u64, span: ScfgSpan, arena: bool) {
        self.inval_except(target, u64::MAX, span, arena);
    }
    fn inval_except(&mut self, target: u64, except: u64, span: ScfgSpan, arena: bool) {
        self.inval_active(target, except, u64::MAX, span, arena);
    }
    fn inval_active(&mut self, target: u64, except: u64, operand: u64, span: ScfgSpan, arena: bool) {
        if target == u64::MAX { return; }
        let mut hit = false;
        for d in &mut self.deps {
            if d.place == except || d.place == root_only(except) || (!arena && d.kind == 3) { continue; }
            // The evaluated address is the active handle for this write. Other aliases still expire.
            if d.place == operand && d.address && d.target == target { continue; }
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
            copy_dep_place(d.place, dst, src).map(|place| copied_dep(*d, place, dst, src))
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
    // Distinct closed-owner reads and consumptions can share a source line.
    let take = matches!(d.kind, DIAG_CLOSED | DIAG_DBL_CLOSE | DIAG_PLACE_MOVE | DIAG_FIELD_MOVE | DIAG_GLOBAL_MOVE | DIAG_CONST_PAYLOAD | DIAG_ENUM_PAYLOAD
        | DIAG_CAPTURE_CLOSE | DIAG_OWNED_CLOSE | DIAG_CAPTURE_ELEMENT | DIAG_CAPTURE_MOVE);
    if out.iter().any(|x| x.kind == d.kind && x.primary.file == d.primary.file
        && x.primary.line == d.primary.line && (!take || x.primary.col == d.primary.col)) { return; }
    out.push(d);
}
fn diag(kind: u8, cfg: &Scfg, place: u64, primary: ScfgSpan, origin: ScfgSpan, invalidation: ScfgSpan) -> Diag {
    Diag { kind, fn_id: cfg.fn_id, place, primary, origin, invalidation }
}
fn check_read(cfg: &Scfg, st: &State, pid: u32, span: ScfgSpan, emit_it: bool, out: &mut Vec<Diag>) {
    check_selected(cfg, st, pid, span, emit_it, out, None);
}
fn check_selected(cfg: &Scfg, st: &State, pid: u32, span: ScfgSpan, emit_it: bool, out: &mut Vec<Diag>, select: Option<&Checked>) {
    if !emit_it || pid as usize >= cfg.places.len() || st.trust != 0 { return; }
    let key = place_key(cfg, pid); let rk = root_key(cfg, pid);
    if let Some(i) = event(&st.closed, key).or_else(|| (rk != key).then(|| event(&st.closed, rk)).flatten()) { emit(out, diag(DIAG_CLOSED, cfg, rk, span, ScfgSpan::default(), st.closed[i].span)); return; }
    if let Some(i) = event(&st.moved, key).or_else(|| (rk != key).then(|| event(&st.moved, rk)).flatten()) { emit(out, diag(DIAG_MOVED, cfg, rk, span, ScfgSpan::default(), st.moved[i].span)); return; }
    if !copy::sibling_read(select, cfg, st, pid) { check_loans(cfg, st, key, span, out); }
    if single_deref(cfg, pid) && let Some(slot) = assign::local_address(&st.deps, rk) {
        check_loans(cfg, st, slot, span, out);
    }
}
fn check_loans(cfg: &Scfg, st: &State, key: u64, span: ScfgSpan, out: &mut Vec<Diag>) {
    let rk = root_only(key);
    let exact = key != rk && st.deps.iter().any(|d| d.place == key);
    for d in &st.deps {
        if d.place != key && (exact || d.place != rk) { continue; }
        if key != rk && !exact && d.place == rk && d.kind == 0 { continue; }
        if return_drop(cfg, st, *d) { continue; }
        let tk = d.target; let tr = root_only(tk);
        let invalidation = |xs: &[Event]| event(xs, tk).or_else(|| (tr != tk).then(|| event(xs, tr)).flatten()).map(|i| xs[i].span);
        if d.lifetime() && let Some((closed, inv)) = invalidation(&st.closed).map(|s| (true, s)).or_else(|| invalidation(&st.moved).map(|s| (false, s))) {
            if adjacent_anchor(cfg, st, key, *d) { continue; }
            let kind = if !closed { DIAG_VIEW_MOVED } else if root_kind(tk) == SC_ROOT_TEMP { DIAG_ESCAPE } else { DIAG_VIEW_CLOSED };
            emit(out, diag(kind, cfg, d.place, span, d.origin, inv)); return;
        }
        if d.generation != 0 {
            let mut fault = drop_mut::view(cfg, *d, span, invalidation_span(cfg, st, *d, span));
            if reach::operand_conflict(cfg, st, *d) { fault.kind = DIAG_ALIAS_MUT; }
            emit(out, fault);
            return;
        }
    }
}
#[allow(clippy::too_many_arguments)]
fn transfer(c: &Checked, cfg: &Scfg, st: &mut State, sum: &Summary, op: ScfgOp, op_index: u32, facts: &Facts, emit_it: bool, out: &mut Vec<Diag>) {
    st.current_op = op_index.checked_add(1).unwrap_or(0);
    if emit_it && matches!(op.kind, SC_COPY | SC_CLOSE) && matches!(op.flags, SC_CONST_PAYLOAD | SC_ENUM_PAYLOAD) {
        let kind = if op.flags == SC_CONST_PAYLOAD { DIAG_CONST_PAYLOAD } else { DIAG_ENUM_PAYLOAD };
        emit(out, diag(kind, cfg, place_key(cfg, op.src), op.span, op.span, op.span));
    }
    match op.kind {
        SC_TRUST => {
            if op.subkind == SC_TRUST_ENTER { st.trust += 1; }
            else if op.subkind == SC_TRUST_EXIT && st.trust > 0 { st.trust -= 1; }
        }
        SC_ASSIGN => {
            check_read(cfg, st, op.src, op.span, emit_it, out);
            // Self-contained captures are required even inside trust.
            if emit_it && op.src == SC_NO && op.origin_expr != SC_NO
                && matches!(c.program.arena.get_expr(ExprId(op.origin_expr)).0, Expr::StructLit { .. }) {
                assign::check_capture(c, cfg, ExprId(op.origin_expr), op.span, out);
            }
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
            if op.src == SC_NO && !c.globals.is_empty()
                && let Some(ExprRes::Closure { captures, .. }) = c.expr_res.get(&ExprId(op.origin_expr))
                && captures.is_empty() { capture::bind(st, dk, op.span); }
            assign::check_assign_escape(c, cfg, st, facts, op, emit_it, out);
            let dst_owner = cfg.places.get(op.dst as usize).is_some_and(|p| {
                p.projection_len > 0 && cfg.projections.get(p.projection_start as usize).is_some_and(|p| p.kind == SC_PROJ_FIELD)
            }) && (op.flags == SC_VIEW_STORE || is_view_expr(c, op.origin_expr));
            if emit_it && dst_owner { assign::check_owner(c, st, cfg, dk, sk, false, op.span, out); }
            if dk == u64::MAX { return; }
            let projected = cfg.places.get(op.dst as usize).is_some_and(|p| p.projection_len > 0);
            if root_kind(drk) != SC_ROOT_TEMP || projected {
                let field = cfg.places.get(op.dst as usize).is_some_and(|p| p.projection_len > 0 && cfg.projections.get(p.projection_start as usize).is_some_and(|q| q.kind == SC_PROJ_FIELD));
                let inv_key = if field { dk } else { drk };
                let scalar = assign::scalar(c, cfg, op);
                let selected = scalar && projected && assign::scalar_fields(c, cfg, st, op);
                let addressed_scalar = scalar && !selected && ((dk == drk && st.addressed.contains(&drk))
                    || st.deps.iter().any(|d| field_tag(d.target) != 0 && d.lifetime() && invalidated(*d, dk)));
                if op.subkind == 0 || op.subkind == 1 {
                    let aliases = if projected { st.deps.clone() } else { Vec::new() };
                    if !projected && root_kind(drk) == SC_ROOT_PARAM { projection::rebind(c, cfg, st, op, dk, sk); }
                    let indexed = assign::indexed(c, cfg, st, op, &aliases);
                    if root_kind(drk) != SC_ROOT_TEMP && !(single_deref(cfg, op.dst) && assign::local_store(c, cfg, &aliases, op.dst)) {
                        if !indexed {
                            if assign::pure_value(c, cfg, facts, op) && !copy::address_bits(c, cfg, st, op, sk) { st.clear_deps(dk); }
                            else { st.reborrow(dk, sk); }
                        }
                        projection::anchor_external(c, st, dk, sk, op);
                        if is_slice_or_str_expr(c, op.origin_expr) && matches!(root_kind(sk), SC_ROOT_PARAM | SC_ROOT_GLOBAL)
                            && cfg.places.get(op.src as usize).is_some_and(|p| p.projection_len > 0)
                            && !st.deps.iter().any(|d| d.place == dk) {
                            let _ = add_dep(st, Dep { place: dk, target: sk, origin: op.span, ..Dep::default() });
                        }
                    }
                    if !selected { assign::transfer(c, cfg, st, op, &aliases, scalar); }
                    if root_kind(drk) != SC_ROOT_TEMP {
                        let array_write = cfg.places.get(op.dst as usize).is_some_and(|p| p.projection_len > 0
                            && cfg.projections.get(p.projection_start as usize).is_some_and(|p| p.kind == SC_PROJ_INDEX));
                        if array_write || addressed_scalar || (!scalar && !assign::pure_scalar_field_write(c, cfg, op)) {
                            assign::invalidate_store(c, cfg, st, op, inv_key);
                        }
                        st.clear_moved_closed(dk);
                        if dk == drk || single_deref(cfg, op.dst) { st.clear_moved_closed(drk); }
                        st.update_split(c, cfg, dk, sk, op.origin_expr);
                    }
                } else { st.kill_splits(drk); if !scalar || addressed_scalar { st.inval(inv_key, op.span, false); } }
            } else if op.subkind != 0 && expr_ty(c, op.origin_expr).is_some_and(|ty| matches!(c.types.get(ty), Ty::Bool))
                && matches!(c.program.arena.get_expr(ExprId(op.origin_expr)).0, Expr::Binary { .. }) {
                // The operands were read above. The completed comparison retains neither loan.
                st.clear_deps(dk);
            } else { st.copy_deps(dk, sk); }
        }
        SC_COPY if op.subkind == SC_COPY_ADDRESS => {
            if emit_it && st.trust == 0 { check_loans(cfg, st, place_key(cfg, op.src), op.span, out); }
        }
        SC_COPY => {
            check_selected(cfg, st, op.src, op.span, emit_it, out, Some(c));
            if op.place != SC_NO && op.place != op.src { check_read(cfg, st, op.place, op.span, emit_it, out); }
            if emit_it && st.trust == 0 && op.origin_expr != SC_NO && let Expr::Index { base, idx, .. } = c.program.arena.get_expr(ExprId(op.origin_expr)).0
                && alias::index_alias(c, cfg, st, sum, op.src, *base, *idx) { emit(out, diag(DIAG_ALIAS_MUT, cfg, place_key(cfg, op.src), op.span, op.span, op.span)); }

            if op.flags == SC_RETURN_FIELD {
                // Transfer the field and any whole-value loans without borrowing the moved parameter.
                let dst = place_key(cfg, op.dst);
                let root = root_key(cfg, op.place);
                st.copy_deps(dst, place_key(cfg, op.place));
                for i in 0..st.deps.len() {
                    let d = st.deps[i];
                    if d.place == root { let _ = add_dep(st, Dep { place: dst, ..d }); }
                }
                let _ = add_event(&mut st.moved, root, op.span);
                return;
            }
            copy::transfer(c, cfg, st, facts, op);
            if emit_it && st.trust == 0 && op.flags == SC_BIND_INTERIOR {
                emit(out, diag(DIAG_BIND_INTERIOR, cfg, place_key(cfg, op.src), op.span, op.span, op.span));
            } else if emit_it && matches!(op.flags, SC_TAKE_FIELD | SC_TAKE_PLACE | SC_TAKE_GLOBAL | SC_TAKE_CAPTURE) {
                let kind = match op.flags {
                    SC_TAKE_CAPTURE => DIAG_CAPTURE_MOVE,
                    SC_TAKE_GLOBAL => DIAG_GLOBAL_MOVE,
                    SC_TAKE_FIELD => DIAG_FIELD_MOVE, _ => DIAG_PLACE_MOVE,
                };
                emit(out, diag(kind, cfg, place_key(cfg, op.src), op.span, op.span, op.span));
            }
        }
        SC_MOVE => {
            check_read(cfg, st, op.src, op.span, emit_it, out);
            assign::check_assign_escape(c, cfg, st, facts, op, emit_it, out);
            let dk = place_key(cfg, op.dst); let drk = root_key(cfg, op.dst);
            let sk = place_key(cfg, op.src); let srk = root_key(cfg, op.src);
            let dst_owner = cfg.places.get(op.dst as usize).is_some_and(|p| {
                p.projection_len > 0 && cfg.projections.get(p.projection_start as usize).is_some_and(|p| p.kind == SC_PROJ_FIELD)
            });
            if emit_it && dst_owner { assign::check_owner(c, st, cfg, dk, sk, false, op.span, out); }
            drop_mut::apply(c, cfg, st, sum, facts, op, emit_it.then_some(out));
            let scalar_move = op.subkind == 1 && unpack_ty(c, op).is_some_and(|t| !is_view_ty(c, t) && !facts.owns(t));
            if dk != u64::MAX {
                if root_kind(drk) != SC_ROOT_TEMP {
                    st.clear_moved_closed(dk);
                    if dk == drk || single_deref(cfg, op.dst) { st.clear_moved_closed(drk); }
                    if dk != drk { assign::replace_owner(c, cfg, st, op); }
                    // Replacement expires old contents before installing carried fields.
                    st.inval(dk, op.span, false);
                    if scalar_move { st.clear_deps(dk); } else { st.reborrow(dk, sk); }
                    st.kill_splits(dk);
                } else {
                    st.copy_deps(dk, sk);
                    if dk != drk {
                        let copy: Vec<_> = st.deps.iter().copied().filter(|d| d.place == sk).collect();
                        for d in copy { let _ = add_dep(st, Dep { place: drk, ..d }); }
                    }
                }
            }
            if dk == drk && op.origin_expr != SC_NO
                && matches!(c.program.arena.get_expr(ExprId(op.origin_expr)).0, Expr::None) { st.vacate(dk); }
            if srk != u64::MAX && srk != drk && root_kind(srk) != SC_ROOT_TEMP {
                if dk != u64::MAX && dk == drk && root_kind(drk) == SC_ROOT_LOCAL && sk == srk { st.reparent(srk, drk); }
                if st.trust != 0 && sk == srk && dk != drk && root_kind(drk) == SC_ROOT_TEMP {
                    projection::carry_backing(c, cfg, st, op, sk, dk);
                }
                if sk == srk { st.vacate(sk); }
                let _ = add_event(&mut st.moved, sk, op.span);
                if (sk == srk && (root_kind(drk) == SC_ROOT_TEMP || (op.origin_expr != SC_NO && c.expr_ty.get(&ExprId(op.origin_expr)).is_some_and(|t| facts.owns(*t)))))
                    || (op.subkind == 1 && op.dst == SC_NO) {
                    st.inval(sk, op.span, false);
                }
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
        SC_CALL => {
            if emit_it && st.trust == 0 && temp_receiver::unplanned(c, facts, sum, op) {
                emit(out, diag(DIAG_TEMP_RECEIVER, cfg, place_key(cfg, op.place), op.span, op.span, op.span));
            }
            transfer_call(c, cfg, st, facts, sum, op, emit_it, out);
            if !sum.return_globals.is_empty() { return_globals::install(c, cfg, st, sum, op); }
        }
        SC_CLOSE => {
            let mask = drop_mut::explicit(c, cfg, st, sum, op);
            projection::close(c, cfg, st, facts, mask, op, emit_it, out);
        }
        SC_DROP => {
            drop_mut::apply(c, cfg, st, sum, facts, op, emit_it.then_some(out));
            if emit_it && st.trust == 0 { call::close_effects::cleanup(c, cfg, st, sum, op, out); }
            projection::drop_value(cfg, st, op, emit_it, out);
        }
        SC_UNINIT => {
            let key = place_key(cfg, op.place);
            if key != u64::MAX && op.subkind == 0 {
                // A new slot loses outgoing loans. Aliases still refer to its prior value.
                if op.flags != 0 {
                    if op.dst != SC_NO { st.clear_moved_closed(key); st.vacate(key); }
                    st.clear_deps(key);
                }
                else if !has(&st.uninit_tracked, key) { st.uninit_tracked.push(key); }
            }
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
            if op.flags != 0 {
                if op.src != SC_NO { check_read(cfg, st, op.src, op.span, emit_it, out); }
            } else {
                let ret = c.fns.get(cfg.fn_id as usize).map_or(c.types.error, |f| f.ret);
                if is_view_ty(c, ret) || facts.owns(ret) {
                    check_read(cfg, st, op.src, op.span, emit_it, out);
                    let sk = place_key(cfg, op.src);
                    check_descendant_read(cfg, st, sk, op.span, emit_it, out);
                    if emit_it && st.trust == 0 {
                        for d in st.source_deps(sk) {
                            if (d.escapes(sk) && !projection::heap_field(c, cfg, st, facts, *d)) || assign::frame_array(c, cfg, d) {
                                emit(out, diag(DIAG_ESCAPE, cfg, d.target, op.span, d.origin, op.span));
                                break;
                            }
                            if parameter_backing(c, cfg, *d) {
                                emit(out, diag(DIAG_VIEW_CLOSED, cfg, d.target, op.span, d.origin, op.span));
                            }
                        }
                    }
                }
            }
        }
        SC_EXIT if op.subkind == SC_BRANCH => check_read(cfg, st, op.src, op.span, emit_it, out),
        _ => {}
    }
}
