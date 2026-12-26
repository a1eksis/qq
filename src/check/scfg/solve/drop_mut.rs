//! Writes to globals and closes through borrowed fields during cleanup.
use super::*;
use crate::check::fx::FxMap;
use crate::types::{FnId, TyId};

#[derive(Default)]
pub(in crate::check::scfg) struct Cleanup {
    methods: FxMap<(bool, u32), FnId>,
    calls: FxMap<u32, Vec<FnId>>,
}

impl Cleanup {
    pub(in crate::check::scfg) fn new(c: &Checked) -> Self {
        let mut table = Self::default();
        for f in &c.fns {
            if !super::super::summary::is_close(f) { continue; }
            if let Some(r) = f.recv { table.methods.insert((false, r.0), f.id); }
            if let Some(r) = f.recv_enum { table.methods.insert((true, r.0), f.id); }
        }
        if c.globals.is_empty() { return table; }
        for owner in &c.drops.implicit.owners {
            let Some(method) = owner.method else { continue };
            let row = table.calls.entry(owner.caller.0).or_default();
            if !row.contains(&method) { row.push(method); }
        }
        table
    }

    pub(in crate::check::scfg) fn effects(&self, sum: &Summary, id: u32) -> Option<u64> {
        Some(self.calls.get(&id)?.iter().fold(0, |mask, f| mask | sum.fns[f.0 as usize].glob_mut))
    }

    pub(in crate::check::scfg) fn method(&self, c: &Checked, ty: TyId) -> Option<FnId> {
        c.drops.call(ty).or_else(|| self.methods.get(&match *c.types.get(ty) {
            Ty::Struct(s) => (false, s.0),
            Ty::Enum(e) => (true, e.0),
            _ => return None,
        }).copied())
    }
}

// The reset index on each loan preserves the first write, even after a join.
pub(super) fn writes(st: &mut State, mask: u64) {
    if mask == 0 { return; }
    if !st.splits.is_empty() || !st.split_pairs.is_empty() { st.kill_global_splits(mask); }
    for d in &mut st.deps {
        if d.generation == 0 && d.kind != 3 && matches(mask, d.target) { d.invalidate(st.current_op); }
    }
}

pub(super) fn matches(mask: u64, key: u64) -> bool {
    root_kind(key) == SC_ROOT_GLOBAL && mask & slot_bit((key & 0x00ff_ffff) as usize) != 0
}

impl State {
    pub(super) fn vacate(&mut self, key: u64) {
        if key != u64::MAX && !has(&self.vacant, key) { self.vacant.push(key); }
    }
}

// Only a field closed by the method transfers a close to its pointee.
pub(super) fn targets(cfg: &Scfg, st: &State, key: u64, mut fields: u64, targets: &mut Vec<u64>) -> Option<u64> {
    let mut conflict = None;
    while fields != 0 {
        let field = fields.trailing_zeros();
        fields &= fields - 1;
        let place = if field == 63 { key } else { compose_field(key, field.into()) };
        for d in st.source_deps(place) {
            if !d.closes_target() || d.storage.is_some() || targets.contains(&d.target) { continue; }
            let owner = root_only(d.target);
            if owner == root_only(key) { continue; }
            if st.trust == 0 && root_kind(owner) == SC_ROOT_LOCAL && !has(&st.vacant, owner)
                && cfg.ops.iter().any(|o| o.kind == SC_DROP && o.subkind == 0 && root_key(cfg, o.place) == owner) {
                // This owner still has an independent cleanup. Reject the close at its source.
                conflict.get_or_insert(owner);
            } else { targets.push(d.target); }
        }
    }
    conflict
}

pub(super) fn explicit(c: &Checked, cfg: &Scfg, st: &mut State, sum: &Summary, op: ScfgOp) -> u64 {
    let effects = call_summary(c, sum, op.origin_expr);
    writes(st, effects.glob_mut);
    let key = place_key(cfg, op.place);
    if key == root_only(key) && root_kind(key) == SC_ROOT_LOCAL { st.vacate(key); }
    effects.close_borrow
}

pub(super) const DIAG_REPLACE: u8 = 45;

// A pointer expression can carry the address of an owner without proving
// a drop slot. Expire views of every possible destination before the move.
fn indirect_store(cfg: &Scfg, st: &mut State, op: ScfgOp, out: Option<&mut Vec<Diag>>) {
    let root = root_key(cfg, op.dst);
    if root_kind(root) != SC_ROOT_TEMP || !single_deref(cfg, op.dst) { return; }
    if st.trust == 0 && let Some(out) = out {
        emit(out, diag(DIAG_REPLACE, cfg, root, op.span, op.span, op.span));
    }
    for i in 0..st.deps.len() {
        let d = st.deps[i];
        if d.place == root && d.physical() {
            st.inval_except(d.target, root, op.span, false);
            st.kill_splits(d.target);
        }
    }
}

pub(super) fn apply(c: &Checked, cfg: &Scfg, st: &mut State, sum: &Summary, facts: &Facts, op: ScfgOp, mut out: Option<&mut Vec<Diag>>) {
    if op.kind == SC_MOVE && op.target != 0 && op.target != SC_NO && facts.owns(TyId(op.target)) {
        indirect_store(cfg, st, op, out.as_deref_mut());
    }
    if c.globals.is_empty() && (out.is_none() || st.deps.is_empty()) { return; }
    let key = place_key(cfg, op.place);
    if op.target == 0 || op.target == SC_NO || (op.kind == SC_DROP && op.subkind == 1) { return; }
    if has(&st.vacant, key) || (op.kind == SC_MOVE && key == place_key(cfg, op.src)) { return; }
    let mut ty = TyId(op.target);
    while let Ty::Array { inner, len: 1.. } | Ty::Opt(inner) = *c.types.get(ty) { ty = inner; }
    let Some(f) = facts.cleanup.method(c, ty) else { return };
    let effects = sum.fns[f.0 as usize];
    if effects.close_borrow != 0 && st.trust == 0 && let Some(out) = out {
        let discard = op.kind == SC_MOVE && root_kind(root_key(cfg, op.dst)) == SC_ROOT_TEMP;
        let key = if discard { place_key(cfg, op.src) } else { key };
        if let Some(owner) = targets(cfg, st, key, effects.close_borrow, &mut Vec::new()) {
            let site = if op.kind == SC_DROP && op.subkind == 0 {
                cfg.ops.iter().find(|o| matches!(o.kind, SC_UNINIT | SC_MOVE) && place_key(cfg, o.dst) == key)
                    .map_or(op.span, |o| o.span)
            } else { cleanup_site(cfg, op) };
            emit(out, diag(DIAG_BORROW_CLEANUP, cfg, owner, site, ScfgSpan::default(), ScfgSpan::default()));
        }
    }
    writes(st, effects.glob_mut);
}

// Name the binding and the cleanup producer. The operation that flushes a
// pending temporary can belong to a later operand or a different statement.
fn cleanup_site(cfg: &Scfg, op: ScfgOp) -> ScfgSpan {
    if op.kind == SC_DROP && op.subkind == 2 {
        return cfg.ops.iter().find(|o| o.origin_expr == op.aux && o.dst == op.place).map_or(op.span, |o| o.span);
    }
    if op.kind == SC_MOVE && op.subkind == 0 {
        let key = place_key(cfg, op.dst);
        if root_kind(key) == SC_ROOT_TEMP {
            return cfg.ops.iter().find(|o| o.origin_expr == op.origin_expr && o.dst == op.src).map_or(op.span, |o| o.span);
        }
        if root_kind(key) == SC_ROOT_LOCAL && root_only(key) == key {
            return cfg.ops.iter().find(|o| o.kind == SC_MOVE && place_key(cfg, o.dst) == key).map_or(op.span, |o| o.span);
        }
    }
    op.span
}

pub(super) fn view(cfg: &Scfg, d: Dep, span: ScfgSpan, inv: ScfgSpan) -> Diag {
    if root_kind(d.target) != SC_ROOT_GLOBAL { return diag(DIAG_VIEW_MUT, cfg, d.place, span, d.origin, inv); }
    let mut at = d.origin;
    if let Some(borrow) = cfg.ops.iter().find(|o| o.kind == SC_BORROW && o.span == at)
        && let Some(local) = cfg.ops.iter().find(|o| o.kind == SC_ASSIGN && o.src == borrow.dst
            && root_kind(root_key(cfg, o.dst)) == SC_ROOT_LOCAL) { at = local.span; }
    let mutation = d.reset_op.checked_sub(1).and_then(|i| cfg.ops.get(i as usize)).map_or(inv, |o| cleanup_site(cfg, *o));
    diag(DIAG_VIEW_MUT, cfg, root_only(d.target), span, at, mutation)
}
