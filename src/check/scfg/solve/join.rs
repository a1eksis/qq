//! Merge dependency identities while preserving their original traversal order.
use super::*;
use crate::check::fx::FxMap;

type Key = (u64, u64, Option<storage::StorageRef>, bool, u8);

fn key(d: &Dep) -> Key { (d.place, d.target, d.storage, d.epoch, d.class()) }

pub(super) fn merge_dep(old: &mut Dep, dep: Dep) -> bool {
    let mut changed = false;
    if dep.generation > old.generation { old.generation = dep.generation; old.reset_op = dep.reset_op; changed = true; }
    if old.carried && !dep.carried { old.carried = false; changed = true; }
    if old.address && !dep.address { old.address = false; changed = true; }
    if !old.conditional && dep.conditional { old.conditional = true; changed = true; }
    changed
}

fn dependencies(st: &mut State, other: &[Dep]) {
    let original = st.deps.len();
    if original + other.len() < 64 {
        for d in &mut st.deps { if !other.iter().any(|e| key(d) == key(e)) { d.conditional = true; } }
        for d in other {
            let conditional = d.conditional || !st.deps[..original].iter().any(|e| key(d) == key(e));
            let _ = add_dep(st, Dep { conditional, ..*d });
        }
        return;
    }
    let mut positions = FxMap::<Key, (usize, bool)>::default();
    positions.reserve((original + other.len()).min(MAX_DEPENDENCIES));
    // Reparenting can leave repeated identities. add_dep updates the first occurrence.
    for (i, d) in st.deps.iter().enumerate() { positions.entry(key(d)).or_insert((i, false)); }
    for d in other { if let Some(entry) = positions.get_mut(&key(d)) { entry.1 = true; } }
    for d in &mut st.deps {
        if !positions[&key(d)].1 { d.conditional = true; }
    }
    for d in other {
        if d.place == u64::MAX || d.target == u64::MAX || d.place == d.target { continue; }
        let k = key(d);
        let position = positions.get(&k).map(|entry| entry.0);
        let dep = Dep { conditional: d.conditional || position.is_none_or(|i| i >= original), ..*d };
        if let Some(i) = position { merge_dep(&mut st.deps[i], dep); }
        else if st.deps.len() < MAX_DEPENDENCIES {
            positions.insert(k, (st.deps.len(), false));
            st.deps.push(dep);
        } else { st.saturated = true; }
    }
}

impl State {
    pub(super) fn join(&mut self, other: &State) -> bool {
        if !other.reached { return false; }
        if !self.reached { *self = other.clone(); return true; }
        let old = self.clone();
        self.saturated |= other.saturated;
        self.trust = self.trust.min(other.trust);
        for e in &other.moved { let _ = add_event(&mut self.moved, e.key, e.span); }
        for e in &other.closed { let _ = add_event(&mut self.closed, e.key, e.span); }
        for e in &other.inval { let _ = add_event(&mut self.inval, e.key, e.span); }
        for k in &other.uninit_tracked { if !has(&self.uninit_tracked, *k) { self.uninit_tracked.push(*k); } }
        swap_retain(&mut self.vacant, |k| has(&other.vacant, *k));
        swap_retain(&mut self.uninit_init, |k| has(&other.uninit_init, *k));
        // A dependency present on one incoming path cannot prove a definite target.
        dependencies(self, &other.deps);
        for e in &other.partial_closed { if !self.partial_closed.contains(e) { self.partial_closed.push(e.clone()); } }
        self.join_splits(other);
        *self != old
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(st: &mut State, other: &[Dep]) {
        let old = st.deps.clone();
        for d in &mut st.deps { if !other.iter().any(|e| key(d) == key(e)) { d.conditional = true; } }
        for d in other {
            let conditional = d.conditional || !old.iter().any(|e| key(d) == key(e));
            let _ = add_dep(st, Dep { conditional, ..*d });
        }
    }

    #[test]
    fn dependency_saturation_is_sticky_across_branch_joins() {
        for count in [255, 256, 257, 511, 512, 513] {
            let mut incoming = State { reached: true, ..State::default() };
            for i in 0..count {
                assert_eq!(add_dep(&mut incoming, Dep {
                    place: i as u64 + 1,
                    target: i as u64 + 1024,
                    ..Dep::default()
                }), i < MAX_DEPENDENCIES);
            }
            assert_eq!(incoming.deps.len(), count.min(MAX_DEPENDENCIES));
            assert_eq!(incoming.saturated, count > MAX_DEPENDENCIES);
            let mut joined = State { reached: true, ..State::default() };
            assert!(joined.join(&incoming));
            assert_eq!(joined.saturated, incoming.saturated, "{count}");
        }
        let mut left = State { reached: true, ..State::default() };
        let mut right = State { reached: true, ..State::default() };
        for i in 0..(MAX_DEPENDENCIES / 2 + 1) {
            let i = i as u64;
            let _ = add_dep(&mut left, Dep { place: i + 1, target: i + 2048, ..Dep::default() });
            let _ = add_dep(&mut right, Dep { place: i + 513, target: i + 4096, ..Dep::default() });
        }
        assert!(left.join(&right));
        assert!(left.saturated, "joined {} dependencies at cap {}", left.deps.len(), MAX_DEPENDENCIES);
    }

    #[test]
    fn indexed_join_matches_ordered_reference_with_duplicates_and_capacity() {
        let mut seed = 0x61c8_41d5_b7a2_03e9u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..160 {
            let mut states = [State::default(), State::default()];
            for st in &mut states {
                let count = [0, 1, 16, 31, 32, 63, 64, 127, 255, 256][(next() % 10) as usize];
                for i in 0..count {
                    let bits = next();
                    let place = [u64::MAX, 1, 2, 3, 4, 5, 6, 7][(bits & 7) as usize];
                    let target = [u64::MAX, 1, 2, 3, 4, 5, 6, 7][((bits >> 3) & 7) as usize];
                    st.deps.push(Dep { place, target, generation: (bits >> 6 & 1) as u8, reset_op: (bits >> 16) as u32,
                        kind: (bits >> 7 & 3) as u8, address: bits & (1 << 9) != 0,
                        conditional: bits & (1 << 10) != 0, epoch: bits & (1 << 11) != 0, carried: bits & (1 << 14) != 0,
                        storage: (bits & (1 << 12) != 0).then_some(storage::StorageRef { place: (bits >> 13 & 1) as u32, tail: 0 }),
                        origin: ScfgSpan { start: i, ..ScfgSpan::default() } });
                }
            }
            let [mut actual, other] = states;
            let mut expected = actual.clone();
            reference(&mut expected, &other.deps);
            dependencies(&mut actual, &other.deps);
            assert_eq!(actual, expected, "round {round}");
        }
    }
}
