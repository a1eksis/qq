//! Reuse an adjacent free span when the guest heap cannot grow.

pub(super) const REDZONE: usize = 16;

pub(super) fn take_adjacent(free: &mut Vec<(u64, usize)>, need: usize) -> Option<(u64, usize)> {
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
        if cap >= need {
            let start = free[first].0;
            drop(free.drain(first..=i));
            if cap - need >= 2 * REDZONE {
                free.push((start + (need + REDZONE) as u64, cap - need - REDZONE));
                return Some((start, need));
            }
            return Some((start, cap));
        }
    }
    None
}
