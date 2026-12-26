use super::{collect::Checker, safety_sum::SafetySummaries, *};

impl Checker<'_> {
    // Structural helpers can be created after global summaries were built.
    // Their close callees still have current masks.
    pub(super) fn close_globals_mask(&self, sum: &SafetySummaries, root: FnId) -> u64 {
        if !self.drops.helpers.contains_key(&root) { return sum.globals.fn_mut_mask(root); }
        let mut pending = vec![root];
        let mut seen = Vec::new();
        let mut mask = 0;
        while let Some(fid) = pending.pop() {
            if seen.contains(&fid) { continue; }
            seen.push(fid);
            if self.drops.helpers.contains_key(&fid) {
                if let Some(edges) = self.eff_callees.get(fid.0 as usize) {
                    pending.extend(edges.iter().map(|(callee, _, _)| FnId(*callee as u32)));
                }
            } else {
                mask |= sum.globals.fn_mut_mask(fid);
            }
        }
        mask
    }
}
