//! Exact unsigned order for guards over at most eight scalar keys.
//! A row holds all successors, so transitivity never fills a work list.
use super::Rel;

#[derive(Clone, Copy, Default)]
pub(crate) struct GuardOrder {
    le: [u8; 8],
    ne: [u8; 8],
}

impl GuardOrder {
    // Every new path uses a prefix ending at x and a suffix starting at y.
    fn link(&mut self, x: usize, y: usize) {
        let suffix = self.le[y] | (1 << y);
        for (i, row) in self.le.iter_mut().enumerate() {
            if i == x || *row & (1 << x) != 0 { *row |= suffix; }
        }
    }

    pub(crate) fn assume(&mut self, x: usize, r: Rel, y: usize) {
        if matches!(r, Rel::LtU | Rel::Ne) { self.ne[x] |= 1 << y; }
        if matches!(r, Rel::LtU | Rel::LeU | Rel::Eq) { self.link(x, y); }
        if r == Rel::Eq { self.link(y, x); }
    }

    pub(crate) fn contradiction(&self) -> bool {
        for (i, &row) in self.ne.iter().enumerate() {
            let mut bits = row & (self.le[i] | (1 << i));
            while bits != 0 {
                let j = bits.trailing_zeros() as usize;
                if i == j || self.le[j] & (1 << i) != 0 { return true; }
                bits &= bits - 1;
            }
        }
        false
    }

    // Equating the indices forces a known distinct pair into the same cycle.
    pub(crate) fn proves(mut self, x: usize, y: usize, distinct: bool) -> bool {
        if !distinct { return x == y || self.le[x] & (1 << y) != 0; }
        self.assume(x, Rel::Eq, y);
        self.contradiction()
    }
}
