//! Reuse adjacent free spans or join a free heap suffix to fresh space.

use crate::interp::{MEM_BASE, MIN_STACK_GAP, Vm};
use crate::mir::TRAP_OOM;

const REDZONE: usize = 16;

fn take_adjacent(
    free: &mut Vec<(u64, usize)>, need: usize, fresh: std::ops::Range<u64>,
) -> Option<(u64, usize)> {
    free.sort_unstable();
    let mut first = 0;
    let mut cap = 0;
    for i in 0..free.len() {
        let (p, c) = free[i];
        if i == 0 || p != free[first].0 + (cap + REDZONE) as u64 {
            first = i;
            cap = c;
        } else {
            cap += REDZONE + c;
        }
        let end = p + (c + REDZONE) as u64;
        if cap < need && (end != fresh.start || (need - cap) as u64 >= fresh.end.saturating_sub(end)) {
            continue;
        }
        let start = free[first].0;
        drop(free.drain(first..=i));
        if cap <= need { return Some((start, need)); }
        if cap - need >= 2 * REDZONE {
            free.push((start + (need + REDZONE) as u64, cap - need - REDZONE));
            return Some((start, need));
        }
        return Some((start, cap));
    }
    None
}

impl Vm<'_> {
    fn extend_heap_to(&mut self, end: u64) {
        self.heap_end = end;
        let bm = ((end - MEM_BASE) as usize - self.heap_base).div_ceil(8);
        if self.heap_live.len() < bm { self.heap_live.resize(bm, 0); }
    }

    pub(super) fn grow_live_frontier(&mut self, ptr: u64, old_cap: usize, size: usize) -> Option<usize> {
        if ptr + (old_cap + REDZONE) as u64 != self.heap_end { return None; }
        let cap = size.checked_next_multiple_of(16)?;
        let end = ptr.checked_add(cap.checked_add(REDZONE)? as u64)?;
        if end >= self.sp.saturating_sub(MIN_STACK_GAP) { return None; }
        self.extend_heap_to(end);
        Some(cap)
    }

    pub(crate) fn alloc_usize(&mut self, size: usize) -> Option<u64> {
        let need = self.tr(size.max(1).checked_next_multiple_of(16), TRAP_OOM)?;
        let hit = self.free_list.iter().position(|&(_, cap)| cap >= need);
        let scanned = hit.map_or(self.free_list.len(), |p| p + 1);
        if scanned > 0 { self.charge(scanned as u64)?; }
        let (ptr, cap) = if let Some(pos) = hit {
            self.free_list.swap_remove(pos)
        } else {
            let total = self.tr(need.checked_add(REDZONE), TRAP_OOM)?;
            let ptr = self.heap_end;
            let new_end = self.tr(ptr.checked_add(total as u64), TRAP_OOM)?;
            let limit = self.sp.saturating_sub(MIN_STACK_GAP);
            if new_end < limit {
                self.extend_heap_to(new_end);
                (ptr, need)
            } else {
                let n = self.free_list.len() as u64;
                if n == 0 { return self.trap(TRAP_OOM); }
                if n > 1 { self.charge(n * u64::from(1 + n.ilog2()))?; }
                let span = take_adjacent(&mut self.free_list, need, ptr..limit);
                let (ptr, cap) = self.tr(span, TRAP_OOM)?;
                let end = ptr + (cap + REDZONE) as u64;
                if end > self.heap_end { self.extend_heap_to(end); }
                (ptr, cap)
            }
        };
        self.mark_live(ptr, 0, size, true);
        self.live.insert(ptr, (size, cap));
        Some(ptr)
    }
}

#[cfg(test)]
mod tests {
    use super::take_adjacent;

    #[test]
    fn frontier_keeps_stack_gap() {
        let mut free = vec![(16, 16), (48, 16)];
        assert_eq!(take_adjacent(&mut free, 64, 80..96), None);
        assert_eq!(free, [(16, 16), (48, 16)]);
        assert_eq!(take_adjacent(&mut free, 64, 80..97), Some((16, 64)));
        assert!(free.is_empty());
    }
}
