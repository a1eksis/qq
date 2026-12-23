use super::super::safety_state::VarId;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::check) enum Bound {
    Constant(u64),
    Local(VarId),
}

impl Bound {
    pub(super) fn strictly_before(self, other: Self) -> bool {
        matches!((self, other), (Self::Constant(a), Self::Constant(b)) if a < b)
    }

    pub(super) fn at_most(self, other: Self) -> bool {
        self == other || self.strictly_before(other)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::check) struct Range {
    pub(super) root: VarId,
    pub(super) lo: Bound,
    pub(super) hi: Bound,
}

#[derive(Clone, Copy)]
pub(in crate::check) enum Writer {
    Local(VarId, Option<VarId>),
    Slice(Range),
}

impl Range {
    pub(super) fn touches(self, v: VarId) -> bool {
        self.root == v || self.lo == Bound::Local(v) || self.hi == Bound::Local(v)
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(in crate::check) struct SplitState {
    pub(super) named: Vec<(VarId, u32, Range)>,
    disjoint: Vec<(VarId, VarId)>,
}

impl SplitState {
    pub(in crate::check) fn len(&self) -> usize { self.named.len() }

    pub(in crate::check) fn is_empty(&self) -> bool { self.named.is_empty() }

    pub(in crate::check) fn get(&self, v: VarId) -> Option<Range> {
        self.named.iter().find(|(id, ..)| *id == v).map(|&(_, _, r)| r)
    }

    pub(in crate::check) fn forget(&mut self, v: VarId) {
        self.named.retain(|&(id, _, range)| id != v && !range.touches(v));
        self.disjoint.retain(|&(a, b)| a != v && b != v);
    }

    pub(in crate::check) fn remember(&mut self, v: VarId, depth: u32, range: Range) {
        self.disjoint.retain(|&(a, b)| a != v && b != v);
        if let Some(fact) = self.named.iter_mut().find(|(id, ..)| *id == v) { *fact = (v, depth, range); }
        else { self.named.push((v, depth, range)); }
    }

    pub(in crate::check) fn disjoint_locals(&self, a: VarId, b: VarId) -> bool {
        let pair = if a < b { (a, b) } else { (b, a) };
        self.disjoint.binary_search(&pair).is_ok()
    }

    fn ranges_disjoint_locals(&self, a: VarId, b: VarId) -> bool {
        let Some((_, _, x)) = self.named.iter().find(|(v, ..)| *v == a) else { return false };
        let Some((_, _, y)) = self.named.iter().find(|(v, ..)| *v == b) else { return false };
        Self::disjoint_ranges(*x, *y)
    }

    fn proves_disjoint(&self, a: VarId, b: VarId) -> bool {
        self.disjoint_locals(a, b) || self.ranges_disjoint_locals(a, b)
    }

    fn disjoint_ranges(a: Range, b: Range) -> bool {
        a.root == b.root && (a.lo == a.hi || b.lo == b.hi || a.hi.at_most(b.lo) || b.hi.at_most(a.lo))
    }

    // A surviving interval must enclose the view on every incoming path.
    pub(in crate::check) fn join_from(&mut self, other: &Self) {
        let mut disjoint = Vec::new();
        for &(a, b) in &self.disjoint {
            if other.proves_disjoint(a, b) { disjoint.push((a, b)); }
        }
        for &(a, b) in &other.disjoint {
            let pair = if a < b { (a, b) } else { (b, a) };
            if self.proves_disjoint(a, b) { disjoint.push(pair); }
        }
        for i in 0..self.named.len() {
            let (a, da, ra) = self.named[i];
            let Some((_, _, oa)) = other.named.iter().find(|(v, d, _)| *v == a && *d == da) else { continue };
            for &(b, db, rb) in &self.named[i + 1..] {
                if let Some((_, ob_depth, ob)) = other.named.iter().find(|(v, d, _)| *v == b && *d == db)
                    && *ob_depth == db && Self::disjoint_ranges(ra, rb) && Self::disjoint_ranges(*oa, *ob) {
                    let pair = if a < b { (a, b) } else { (b, a) };
                    if a != b { disjoint.push(pair); }
                }
            }
        }
        disjoint.sort_unstable();
        disjoint.dedup();
        self.named.retain_mut(|(v, d, r)| {
            let Some((_, _, s)) = other.named.iter().find(|(w, e, _)| v == w && d == e) else { return false };
            if r.root != s.root { return false; }
            if !r.lo.at_most(s.lo) {
                r.lo = if s.lo.at_most(r.lo) { s.lo } else { Bound::Constant(0) };
            }
            if !s.hi.at_most(r.hi) {
                r.hi = if r.hi.at_most(s.hi) { s.hi } else { Bound::Constant(u64::MAX) };
            }
            true
        });
        self.disjoint = disjoint;
    }

    // A view of a retiring descriptor is contained in its parent's interval.
    // Retiring a local bound only loses that end of the interval.
    fn leave_since(&mut self, depth: u32, depths: &[(VarId, u32)]) {
        for &(v, _) in depths.iter().rev().filter(|(_, d)| *d >= depth) {
            self.disjoint.retain(|&(a, b)| a != v && b != v);
        }
        for &(v, d) in depths.iter().rev() {
            if self.named.is_empty() { return; }
            if d < depth { continue; }
            let parent = self.get(v);
            self.named.retain_mut(|(id, _, range)| {
                if *id == v { return false; }
                if range.root == v {
                    let Some(p) = parent else { return false };
                    *range = p;
                }
                if range.lo == Bound::Local(v) { range.lo = Bound::Constant(0); }
                if range.hi == Bound::Local(v) { range.hi = Bound::Constant(u64::MAX); }
                range.root != v
            });
        }
    }
}

#[derive(Default)]
pub(in crate::check) struct Splits {
    depths: Vec<(VarId, u32)>,
    pub(in crate::check) depth: u32,
    pub(in crate::check) addressed: Vec<VarId>,
}

impl Splits {
    pub(in crate::check) fn leave_block(&mut self, state: &mut SplitState) {
        state.leave_since(self.depth, &self.depths);
        self.depth -= 1;
    }

    pub(in crate::check) fn leave_loop(&self, state: &mut SplitState, depth: u32) {
        state.leave_since(depth, &self.depths);
    }

    pub(in crate::check) fn set_depth(&mut self, v: VarId, depth: u32) {
        if let Some((_, d)) = self.depths.iter_mut().find(|(id, _)| *id == v) { *d = depth; }
        else { self.depths.push((v, depth)); }
    }

    pub(in crate::check) fn depth_of(&self, v: VarId) -> u32 {
        self.depths.iter().find(|(id, _)| *id == v).map_or(self.depth, |(_, d)| *d)
    }
}
