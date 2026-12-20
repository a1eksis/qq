//! Track which callee summaries were read by the last analysis of each body.
use super::{TyId, fx::FxMap};
use std::cell::RefCell;

pub(super) struct FlowCache {
    clock: u64,
    changed: Vec<u64>,
    checked: Vec<u64>,
    reads: Vec<RefCell<Vec<u32>>>,
}

#[derive(Clone, Copy)]
pub(super) struct FlowInputs<'a> {
    borrows: &'a [u64],
    reads: &'a RefCell<Vec<u32>>,
}

impl FlowCache {
    pub(super) fn new(n: usize) -> Self {
        Self { clock: 0, changed: vec![0; n + 1], checked: vec![0; n], reads: vec![RefCell::default(); n] }
    }

    pub(super) fn begin<'a>(&'a mut self, i: usize, borrows: &'a [u64], first: bool) -> Option<FlowInputs<'a>> {
        let reads = &mut self.reads[i];
        if !first && reads.get_mut().iter().all(|&f| self.changed[f as usize] <= self.checked[i]) { return None; }
        // Snapshot before evaluating a recursive call so a change to itself invalidates the body.
        self.checked[i] = self.clock;
        reads.get_mut().clear();
        Some(FlowInputs { borrows, reads })
    }

    pub(super) fn changed(&mut self, i: usize) {
        self.clock += 1;
        self.changed[i] = self.clock;
    }

    // Only flows consulting an indirect call's global-store mask observe this extra slot.
    pub(super) fn update_globals(&mut self, masks: &mut FxMap<TyId, u64>, next: FxMap<TyId, u64>) {
        if *masks != next {
            self.changed(self.reads.len());
            *masks = next;
        }
    }
}

impl FlowInputs<'_> {
    pub(super) fn observe(self, i: usize) {
        let mut reads = self.reads.borrow_mut();
        if reads.last() != Some(&(i as u32)) { reads.push(i as u32); }
    }

    pub(super) fn global_mask(self, masks: &FxMap<TyId, u64>, ty: TyId) -> u64 {
        self.observe(self.borrows.len());
        masks.get(&ty).copied().unwrap_or(u64::MAX)
    }

    pub(super) fn return_mask(self, i: usize) -> u64 {
        self.observe(i);
        self.borrows[i]
    }
}
