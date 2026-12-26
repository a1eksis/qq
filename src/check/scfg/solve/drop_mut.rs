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
    if key == root_only(key) && matches!(root_kind(key), SC_ROOT_LOCAL | SC_ROOT_PARAM) { st.vacate(key); }
    effects.close_borrow
}

pub(super) const DIAG_REPLACE: u8 = 45;

// A named replacement needs either a closed parameter or a fresh address
// of storage owned by this frame. A pointer copy carries no drop slot.
fn replacement_slot(c: &Checked, cfg: &Scfg, st: &State, mut key: u64, ty: TyId) -> bool {
    let mut end = st.current_op.saturating_sub(1) as usize;
    let closed = root_kind(key) == SC_ROOT_PARAM && has(&st.vacant, key);
    loop {
        if !closed && (root_kind(key) != SC_ROOT_LOCAL || event(&st.closed, key).is_some()) { return false; }
        let mut binding = None;
        let mut later = false;
        for (i, op) in cfg.ops.iter().enumerate() {
            if i >= end && cfg.ops[end].block == cfg.entry { break; }
            // A later rebind matters only if a loop carries it back past this store
            // without executing the pointer initializer again.
            if later && op.kind == SC_EXIT && op.subkind == SC_BRANCH && op.target == op.target2
                && let Some(b) = cfg.blocks.get(op.target as usize)
                && (b.terminator_op as usize) < end && binding.is_none_or(|(at, _)| at <= b.terminator_op as usize) {
                return false;
            }
            let swap = op.kind == SC_SWAP && (root_key(cfg, op.src) == key || root_key(cfg, op.place) == key);
            let exposed = !closed && op.kind == SC_BORROW && root_key(cfg, op.place) == key
                && cfg.places[op.place as usize].projection_len == 0;
            if !swap && !exposed && (root_key(cfg, op.dst) != key || cfg.places[op.dst as usize].projection_len != 0) { continue; }
            if i >= end { later = true; continue; }
            if swap || exposed { return false; }
            if closed || binding.is_some() || i == 0 || !matches!(op.kind, SC_ASSIGN | SC_COPY | SC_MOVE) { return false; }
            let addr = cfg.ops[i - 1];
            if addr.kind != SC_BORROW || addr.dst != op.src || addr.origin_expr != op.origin_expr
                || !matches!(c.program.arena.exprs.get(addr.origin_expr as usize), Some((Expr::AddrOf(_), _))) { return false; }
            binding = Some((i - 1, addr.place));
        }
        let Some((before, pid)) = binding else { return closed };
        let Some(p) = cfg.places.get(pid as usize) else { return false };
        if p.root_kind != SC_ROOT_LOCAL && !(p.root_kind == SC_ROOT_PARAM && p.root != 0
            && cfg.function(c).is_some_and(|f| p.root as usize <= f.params.len())) { return false; }
        // A fixed array owns its elements. A slice only describes borrowed storage.
        let mut indirect = false;
        for i in 0..p.projection_len {
            let pr = cfg.projections[(p.projection_start + i) as usize];
            match c.program.arena.get_expr(ExprId(pr.origin_expr)).0 {
                Expr::Index { base, .. } if matches!(c.types.get(c.ty_of(*base)), Ty::Array { .. }) => {}
                Expr::Deref(_) if i == 0 => indirect = true,
                Expr::Field { base, .. } => {
                    let mut ty = c.ty_of(*base);
                    if i == 0 && let Ty::Ptr { inner, .. } = *c.types.get(ty) { indirect = true; ty = inner; }
                    if !matches!(c.types.get(ty), Ty::Struct(s) if !c.types.structs[s.0 as usize].packed) { return false; }
                }
                _ => return false,
            }
        }
        if !indirect {
            let target = place_key(cfg, pid);
            return c.types.layout(ty).size != 0 || (has(&st.vacant, target) && event(&st.closed, target).is_none());
        }
        // Resolve the previous pointer at the point where its address was used.
        key = root_key(cfg, pid);
        end = before;
    }
}

// A pointer expression can carry the address of an owner without proving
// a drop slot. Expire views of every possible destination before the move.
fn indirect_store(c: &Checked, cfg: &Scfg, st: &mut State, op: ScfgOp, out: Option<&mut Vec<Diag>>) {
    if !single_deref(cfg, op.dst) { return; }
    let root = root_key(cfg, op.dst);
    let temp = root_kind(root) == SC_ROOT_TEMP;
    if st.trust == 0 && let Some(out) = out
        && (temp || !replacement_slot(c, cfg, st, root, TyId(op.target))) {
        emit(out, diag(DIAG_REPLACE, cfg, root, op.span, op.span, op.span));
    }
    if !temp { return; }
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
        indirect_store(c, cfg, st, op, out.as_deref_mut());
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
