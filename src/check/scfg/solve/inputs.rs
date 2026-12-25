//! Rebase live loans at a closure literal onto the thunk's hidden parameters.
use super::*;
use crate::check::fx::FxMap;

#[derive(Default)]
pub(crate) struct Inputs(FxMap<u32, Seed>);

#[derive(Default)]
struct Seed {
    deps: Vec<Dep>,
    bindings: Vec<ScfgBinding>,
}

// A reachable owner can be shared by a pointer and a view without being
// captured by name. Keep its identity distinct from all locals in the thunk.
fn slot(index: usize, captures: usize) -> u64 {
    if index < captures { ((SC_ROOT_PARAM as u64) << 56) | (SC_CAPTURE_BASE + index as u64) }
    else { (7 << 56) | index as u64 }
}

fn target(roots: &mut Vec<u64>, captures: usize, key: u64) -> u64 {
    if root_kind(key) == SC_ROOT_GLOBAL { return key; }
    let root = root_only(key);
    let index = roots.iter().position(|&k| k == root).unwrap_or_else(|| {
        roots.push(root);
        roots.len() - 1
    });
    slot(index, captures) | (key ^ root)
}

impl Inputs {
    pub(crate) fn install(&mut self, cfg: &mut Scfg) {
        if let Some(seed) = self.0.get_mut(&cfg.fn_id) {
            cfg.inherited = std::mem::take(&mut seed.bindings);
        }
    }

    pub(super) fn collect(&mut self, c: &Checked, cfg: &Scfg, st: &State, start: usize) {
        if st.deps.is_empty() { return; }
        let first = cfg.ops[start];
        let Some(ExprRes::Closure { thunk, captures }) = c.expr_res.get(&ExprId(first.origin_expr)) else { return };
        let count = captures.len();
        let mut roots = Vec::with_capacity(count);
        for op in cfg.ops[start..].iter().take(count) {
            if op.kind != SC_BORROW || op.subkind != 3 || op.origin_expr != first.origin_expr { return; }
            roots.push(root_key(cfg, op.place));
        }
        if roots.len() != count { return; }
        let seed = self.0.entry(thunk.0).or_default();
        let mut imported = FxMap::default();
        let mut head = 0;
        while head < roots.len() {
            let from = roots[head];
            let to = slot(head, count);
            head += 1;
            for &d in &st.deps {
                if root_only(d.place) != from { continue; }
                // Reset operation and storage indices belong to the enclosing CFG.
                let place = to | (d.place ^ from);
                let target = if capture::marker(&d) {
                    // The operation index encoded in a local identity belongs to the parent.
                    *imported.entry(d.target).or_insert_with(|| {
                        let id = ((capture::INHERITED as u64) << 56) | seed.bindings.len() as u64;
                        let mut i = 0;
                        while let Some(cap) = capture::binding(cfg, d.target, i) {
                            if i != 0 && seed.bindings.last().is_some_and(|b| b.origin_expr != cap.origin_expr) { break; }
                            let key = target(&mut roots, count, cap.key);
                            seed.bindings.push(ScfgBinding { key, ..cap });
                            i += 1;
                        }
                        id
                    })
                } else { target(&mut roots, count, d.target) };
                seed.deps.push(Dep { place, target, generation: 0, reset_op: 0, storage: None, ..d });
            }
        }
    }

    pub(super) fn seed(&mut self, cfg: &Scfg, st: &mut State) {
        if cfg.is_global { return; }
        let Some(Seed { deps, .. }) = self.0.remove(&cfg.fn_id) else { return };
        for &d in &deps {
            let _ = add_dep(st, d);
            // A field accessed through a pointer is read at the pointer's
            // projected place while its backing remains on the pointed-to record.
            if !d.address || !d.physical() { continue; }
            for &child in &deps {
                if child.place == d.target { continue; }
                let Some(place) = copy_dep_place(child.place, d.place, d.target) else { continue };
                let _ = add_dep(st, Dep { place, conditional: d.conditional || child.conditional, ..child });
            }
        }
    }
}
