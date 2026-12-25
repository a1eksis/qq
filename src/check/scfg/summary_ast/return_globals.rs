//! A walk copies source ranges. Only globals reaching a return enter the summary.
use super::*;
use super::super::solve::ReturnGlobal;

impl Summary {
    pub(in crate::check::scfg) fn returned_global_count(&self, fid: u32) -> usize {
        self.return_globals.get(fid as usize).map_or(0, Vec::len)
    }
}

impl Walk<'_> {
    fn global_sources(&mut self, start: usize) -> Sources {
        let mut sources = NONE;
        for i in start..self.globals.len() {
            let next = self.origins.single(i as u32, 0);
            sources = self.origins.join(sources, next);
        }
        sources
    }

    pub(super) fn global_mask(&mut self, global: u32, ty: TyId) -> Mask {
        let mut out = EMPTY;
        if self.facts.escape(self.sig.ret) {
            let start = self.globals.len();
            self.globals.push(ReturnGlobal::new(global, ty));
            out.7 = self.global_sources(start);
        }
        out
    }

    pub(super) fn global_field(&mut self, sources: Sources, base: TyId, field: usize, ty: TyId) -> Sources {
        let start = self.globals.len();
        for &(i, _) in self.origins.get(sources) {
            self.globals.push(self.globals[i as usize].field(self.c, base, field, ty));
        }
        self.global_sources(start)
    }

    pub(super) fn returned_fields(&mut self, sources: Sources, base: TyId, mut mask: u64) -> Sources {
        if mask == 0 || mask & (1 << 63) != 0 { return sources; }
        let Some((sid, _)) = self.c.types.struct_id_of(base) else { return sources };
        let mut out = NONE;
        while mask != 0 {
            let index = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let Some(field) = self.c.types.structs[sid.0 as usize].fields.get(index) else { return sources };
            let projected = self.global_field(sources, base, index, field.ty);
            out = self.origins.join(out, projected);
        }
        out
    }

    pub(super) fn inherit_globals(&mut self, fid: u32, out: &mut Mask) {
        let Some(row) = self.sum.return_globals.get(fid as usize) else { return };
        if row.is_empty() || !self.facts.escape(self.sig.ret) { return; }
        let start = self.globals.len();
        self.globals.extend_from_slice(row);
        let sources = self.global_sources(start);
        out.7 = self.origins.join(out.7, sources);
    }

    pub(super) fn record_globals(&mut self, sources: Sources) {
        let rows = &mut self.sum.return_globals;
        let fid = self.fid as usize;
        if fid >= rows.len() { rows.resize_with(fid + 1, Vec::new); }
        let row = &mut rows[fid];
        for &(i, _) in self.origins.get(sources) {
            let source = self.globals[i as usize];
            if !row.contains(&source) { row.push(source); }
        }
    }
}
