//! Keep test-only and unused storage out of executable global layouts.
use super::{Inst, MirProgram, reachable_fns};
use crate::check::Checked;
use crate::types::{FnId, align_up};
use std::collections::HashMap;

impl MirProgram {
    pub(crate) fn compact_globals(&mut self, checked: &Checked, entry: FnId) {
        let all_init = checked.globals.iter().all(|g| g.init.is_some());
        if all_init && self.globals_size != 0 { return; }
        // The initializer is a root. Its stores and every function it calls stay live.
        let live = reachable_fns(self, &[entry]);
        let mut offsets = HashMap::new();
        let mut sites = Vec::new();
        for (f, used) in self.fns.iter_mut().zip(live) {
            if !used { continue; }
            for inst in f.blocks.iter_mut().flat_map(|b| &mut b.insts) {
                if let Inst::GlobalDataAddr(_, off) = inst {
                    if *off < checked.globals_size { offsets.insert(*off, 0); }
                    sites.push(off);
                }
            }
        }
        // A reachable zero-sized global can sit at globals_size. Keep a base
        // object for its address even when no global needs compaction.
        if all_init {
            if !sites.is_empty() { self.globals_size = 16; }
            return;
        }

        // Global instructions name bases. Equal offsets can include zero-sized aliases.
        let mut end = 0;
        for g in &checked.globals {
            if g.init.is_some() { offsets.entry(g.offset).or_default(); }
            let Some(slot) = offsets.get_mut(&g.offset) else { continue };
            let layout = checked.types.layout(g.ty);
            end = align_up(end, layout.align);
            *slot = end as u32;
            end += layout.size;
        }
        let Some(delta) = checked.globals_size.checked_sub(align_up(end, 16) as u32) else { return };
        self.globals_size -= delta;
        // An addressable zero-sized global still needs a base symbol.
        if !sites.is_empty() && self.globals_size == 0 { self.globals_size = 16; }
        for off in sites {
            // Vtables follow the aligned global section. Move the whole suffix together.
            *off = if *off >= checked.globals_size { *off - delta } else { offsets[&*off] };
        }
    }
}
