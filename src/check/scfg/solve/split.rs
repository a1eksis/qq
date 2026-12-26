//! Scalar slice interval facts shared by alias checks and dataflow joins.
mod rel;
use super::*;
use super::alias::expr_key;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Bound { val: u64, variable: bool }
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Split { place: u64, root: u64, lo: Bound, hi: Bound }
fn le(a: Bound, b: Bound) -> bool {
    if a.variable || b.variable { a.variable && b.variable && a.val == b.val } else { a.val <= b.val }
}
fn disjoint(a: Split, b: Split) -> bool {
    a.root != u64::MAX && a.root == b.root && (a.lo == a.hi || b.lo == b.hi || le(a.hi, b.lo) || le(b.hi, a.lo))
}
fn hull(a: Split, b: Split) -> Option<Split> {
    if a.root != b.root { return None; }
    let lo = if a.lo == b.lo { a.lo } else if !a.lo.variable && !b.lo.variable { Bound { val: a.lo.val.min(b.lo.val), variable: false } } else { Bound::default() };
    let hi = if a.hi == b.hi { a.hi } else if !a.hi.variable && !b.hi.variable { Bound { val: a.hi.val.max(b.hi.val), variable: false } } else { Bound { val: u64::MAX, variable: false } };
    if lo == Bound::default() && hi == (Bound { val: u64::MAX, variable: false }) { return None; }
    Some(Split { lo, hi, ..a })
}
impl State {
    pub(super) fn is_addressed(&self, key: u64) -> bool { self.addressed.contains(&key) }
    pub(super) fn mark_addressed(&mut self, key: u64) {
        if key == u64::MAX { return; }
        let rk = root_only(key);
        if !self.addressed.contains(&rk) { self.addressed.push(rk); }
        self.kill_splits(rk);
    }
    pub(super) fn kill_splits(&mut self, key: u64) {
        if key == u64::MAX { return; }
        let rk = root_only(key);
        swap_retain(&mut self.splits, |s| s.place != rk && s.root != rk && !(s.lo.variable && s.lo.val == rk) && !(s.hi.variable && s.hi.val == rk));
        swap_retain(&mut self.split_pairs, |&(a, b)| a != rk && b != rk);
    }
    pub(super) fn kill_global_splits(&mut self, mask: u64) {
        let hit = |k| drop_mut::matches(mask, k);
        swap_retain(&mut self.splits, |s| !hit(s.place) && !hit(s.root)
            && !(s.lo.variable && hit(s.lo.val)) && !(s.hi.variable && hit(s.hi.val)));
        swap_retain(&mut self.split_pairs, |&(a, b)| !hit(a) && !hit(b));
    }
    fn addressed_split(&self, s: Split) -> bool {
        self.is_addressed(s.place) || self.is_addressed(s.root) || (s.lo.variable && self.is_addressed(s.lo.val)) || (s.hi.variable && self.is_addressed(s.hi.val))
    }
    fn set_split(&mut self, place: u64, mut split: Split) {
        if place == u64::MAX || split.root == u64::MAX { return; }
        split.place = place;
        if self.addressed_split(split) { return; }
        if let Some(old) = self.splits.iter_mut().find(|s| s.place == place) { *old = split; }
        else if self.splits.len() < 64 { self.splits.push(split); }
        for other in &self.splits {
            if other.place == place || !disjoint(split, *other) { continue; }
            let pair = (place.min(other.place), place.max(other.place));
            if self.split_pairs.len() < 64 && !self.split_pairs.contains(&pair) { self.split_pairs.push(pair); }
        }
    }
    pub(super) fn join_splits(&mut self, other: &State) {
        for &key in &other.addressed { if !self.addressed.contains(&key) { self.addressed.push(key); } }
        let mut i = 0;
        while i < self.splits.len() {
            let split = self.splits[i];
            let joined = if self.addressed_split(split) { None } else { other.splits.iter().find(|s| s.place == split.place).and_then(|s| if *s == split { Some(split) } else { hull(split, *s) }) };
            if let Some(joined) = joined { self.splits[i] = joined; i += 1; } else { self.splits.swap_remove(i); }
        }
        let mut i = 0;
        while i < self.split_pairs.len() {
            let (a, b) = self.split_pairs[i];
            if self.is_addressed(a) || self.is_addressed(b) || !other.split_pairs.contains(&(a, b)) { self.split_pairs.swap_remove(i); } else { i += 1; }
        }
    }
    pub(super) fn update_split(&mut self, c: &Checked, cfg: &Scfg, dst: u64, src: u64, eid: u32) {
        if dst == u64::MAX || root_kind(dst) == SC_ROOT_TEMP || field_tag(dst) != 0 { return; }
        self.kill_splits(dst);
        // Preserve named slice bounds. Caching the whole array on x = a[..]
        // would make x[..i] and x[i..] inherit the same interval.
        if eid != SC_NO && let Some(split) = resolve(c, cfg, self, ExprId(eid), true) {
            if !matches!(c.program.arena.get_expr(strip_casts(c, ExprId(eid))).0,
                Expr::Slice { base, start: None, end: None } if matches!(c.types.get(c.ty_of(*base)), Ty::Array { .. })) {
                self.set_split(dst, split);
            }
            return;
        }
        if src != u64::MAX && field_tag(src) == 0 && let Some(split) = self.splits.iter().find(|s| s.place == src).copied() { self.set_split(dst, split); }
    }
}
fn bound(c: &Checked, cfg: &Scfg, eid: Option<ExprId>, omitted: u64, root: u64, limit: u64, dynamic: bool) -> Option<Bound> {
    let Some(eid) = eid else { return Some(Bound { val: omitted, variable: false }) };
    if c.ty_of(eid) != c.types.u64_ { return None; }
    let val = match c.program.arena.get_expr(eid).0 {
        Expr::Int(n) => *n,
        Expr::Field { base, .. } if matches!(c.expr_res.get(&eid), Some(ExprRes::SliceLen))
            && matches!(c.expr_res.get(base), Some(ExprRes::Local(_))) && expr_key(c, cfg, *base, 0) == root => limit,
        Expr::Ident(_) => match c.expr_res.get(&eid) {
            Some(ExprRes::Const(n)) => *n,
            Some(ExprRes::Local(_)) if dynamic => return Some(Bound { val: expr_key(c, cfg, eid, 0), variable: true }),
            _ => return None,
        },
        _ => return None,
    };
    Some(Bound { val, variable: false })
}
fn strip_casts(c: &Checked, mut eid: ExprId) -> ExprId {
    while let Expr::Cast { inner, .. } = c.program.arena.get_expr(eid).0 { eid = *inner; }
    eid
}
fn extract(c: &Checked, cfg: &Scfg, eid: ExprId, dynamic: bool) -> Option<Split> {
    let mut eid = strip_casts(c, eid);
    while let Expr::Slice { base, start: None, end: None } = c.program.arena.get_expr(eid).0 {
        if matches!(c.program.arena.get_expr(*base).0, Expr::Slice { .. }) { eid = *base; } else { break; }
    }
    let Expr::Slice { base, start, end } = c.program.arena.get_expr(eid).0 else { return None };
    let (root, limit) = scalar_base(c, cfg, *base, dynamic)?;
    let lo = bound(c, cfg, *start, 0, root, limit, dynamic)?;
    let hi = bound(c, cfg, *end, limit, root, limit, dynamic)?;
    if (!lo.variable && !hi.variable && lo.val > hi.val) || (!lo.variable && lo.val > limit) || (!hi.variable && hi.val > limit) { return None; }
    Some(Split { place: u64::MAX, root, lo, hi })
}

fn scalar_base(c: &Checked, cfg: &Scfg, base: ExprId, dynamic: bool) -> Option<(u64, u64)> {
    if !matches!(c.program.arena.get_expr(base).0, Expr::Ident(_))
        || !matches!(c.expr_res.get(&base), Some(ExprRes::Local(_))) { return None; }
    let limit = match *c.types.get(c.ty_of(base)) {
        Ty::Array { inner, len } if is_scalar_ty(c, inner) => len,
        Ty::Slice { inner, .. } if dynamic && is_scalar_ty(c, inner) => u64::MAX,
        Ty::Bytes if dynamic => u64::MAX,
        _ => return None,
    };
    let root = expr_key(c, cfg, base, 0);
    (root != u64::MAX).then_some((root, limit))
}

// A point has an inclusive upper endpoint. Keep it separate from Split,
// where equal endpoints always denote the empty slice.
struct Region { root: u64, lo: Bound, hi: Bound, point: bool }

fn region(c: &Checked, cfg: &Scfg, a: ExprId) -> Option<Region> {
    if matches!(c.program.arena.get_expr(a).0, Expr::Slice { .. }) {
        let Split { root, lo, hi, .. } = extract(c, cfg, a, true)?;
        return Some(Region { root, lo, hi, point: false });
    }
    let Expr::AddrOf(inner) = *c.program.arena.get_expr(a).0 else { return None };
    let Expr::Index { base, idx, .. } = *c.program.arena.get_expr(inner).0 else { return None };
    let (root, limit) = scalar_base(c, cfg, base, true)?;
    let i = bound(c, cfg, Some(idx), 0, root, limit, true)?;
    Some(Region { root, lo: i, hi: i, point: true })
}

// Only reconsider an isolated pair of direct, non-escaping scalar borrows.
// Both expressions use the current descriptor and have no effects of their own.
pub(super) fn guarded_pair(c: &Checked, cfg: &Scfg, st: &State, callee: ExprId, args: &[crate::ast::CallArg]) -> Option<u64> {
    let [a, b] = args else { return None };
    let Some(ExprRes::Fn(fid)) = c.expr_res.get(&callee) else { return None };
    let sig = &c.fns[fid.0 as usize];
    if sig.params.len() != 2 || sig.has_trust || sig.has_arena_trust
        || sig.effective_effects().0 & crate::types::Effects::MEM.0 != 0 { return None; }
    use crate::verify::Rel;
    let x = region(c, cfg, a.value)?;
    let y = region(c, cfg, b.value)?;
    if x.root != y.root { return None; }
    if x.point && y.point {
        return rel::prove(c, cfg, st, x.root, x.lo, y.lo, Rel::Ne).then_some(x.root);
    }
    // A point before a slice must be strictly below its first element.
    let before = |a: &Region, b: &Region| rel::prove(c, cfg, st, a.root, a.hi, b.lo,
        if a.point { Rel::LtU } else { Rel::LeU });
    (before(&x, &y) || before(&y, &x)).then_some(x.root)
}

fn resolve(c: &Checked, cfg: &Scfg, st: &State, eid: ExprId, dynamic: bool) -> Option<Split> {
    let mut eid = strip_casts(c, eid);
    if let Expr::Slice { base, start: None, end: None } = c.program.arena.get_expr(eid).0
        && matches!(c.program.arena.get_expr(*base).0, Expr::Ident(_))
        && !matches!(c.types.get(c.ty_of(*base)), Ty::Array { .. }) { eid = *base; }
    match c.program.arena.get_expr(eid).0 {
        Expr::Ident(_) if matches!(c.expr_res.get(&eid), Some(ExprRes::Local(_))) => {
            return dynamic.then(|| expr_key(c, cfg, eid, 0)).and_then(|key| st.splits.iter().find(|s| s.place == key).copied());
        }
        Expr::Slice { base, .. } if dynamic && matches!(c.program.arena.get_expr(*base).0, Expr::Ident(_)) && matches!(c.expr_res.get(base), Some(ExprRes::Local(_))) => {
            let key = expr_key(c, cfg, *base, 0);
            if let Some(split) = st.splits.iter().find(|s| s.place == key) { return Some(*split); }
        }
        _ => {}
    }
    let split = extract(c, cfg, eid, dynamic)?;
    if (split.lo.variable && st.is_addressed(split.lo.val)) || (split.hi.variable && st.is_addressed(split.hi.val)) || st.is_addressed(split.root) { None } else { Some(split) }
}
pub(super) fn disjoint_exprs(c: &Checked, cfg: &Scfg, st: &State, a: Option<ExprId>, b: Option<ExprId>, dynamic: bool) -> bool {
    let (Some(a), Some(b)) = (a, b) else { return false };
    if dynamic {
        let a = expr_key(c, cfg, a, 0); let b = expr_key(c, cfg, b, 0);
        if a != u64::MAX && b != u64::MAX && a != b && st.split_pairs.contains(&(a.min(b), a.max(b))) { return true; }
    }
    match (resolve(c, cfg, st, a, dynamic), resolve(c, cfg, st, b, dynamic)) { (Some(a), Some(b)) => disjoint(a, b), _ => false }
}
