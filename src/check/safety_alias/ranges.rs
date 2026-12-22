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
}

impl SplitState {
    pub(in crate::check) fn is_empty(&self) -> bool { self.named.is_empty() }

    pub(in crate::check) fn get(&self, v: VarId) -> Option<Range> {
        self.named.iter().find(|(id, ..)| *id == v).map(|&(_, _, r)| r)
    }

    pub(in crate::check) fn forget(&mut self, v: VarId) {
        self.named.retain(|&(id, _, range)| id != v && !range.touches(v));
    }

    pub(in crate::check) fn remember(&mut self, v: VarId, depth: u32, range: Range) {
        if let Some(fact) = self.named.iter_mut().find(|(id, ..)| *id == v) { *fact = (v, depth, range); }
        else { self.named.push((v, depth, range)); }
    }

    pub(in crate::check) fn join_from(&mut self, other: &Self) {
        self.named.retain(|&(v, d, r)| other.named.iter().any(|&(w, e, s)| v == w && d == e && r == s));
    }

    fn leave_depth(&mut self, depth: u32, depths: &[(VarId, u32)]) {
        self.named.retain(|&(id, _, range)| !depths.iter().any(|&(v, d)| d == depth && (id == v || range.touches(v))));
    }

    fn leave_since(&mut self, depth: u32, depths: &[(VarId, u32)]) {
        self.named.retain(|&(id, _, range)| !depths.iter().any(|&(v, d)| d >= depth && (id == v || range.touches(v))));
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
        state.leave_depth(self.depth, &self.depths);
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
