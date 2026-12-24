//! Frame storage contributed by the executable cleanup plan.
use super::{collect::Checker, fx::NO_TY, *};

impl Checker<'_> {
    pub(super) fn validate_frame(&mut self, fid: FnId, locals: u64) {
        let total = self.drops.implicit.frame_slots.get(&fid).map_or(locals, |slots|
            slots.iter().filter(|&&ty| ty != NO_TY && ty != self.types.error)
                .fold(locals, |size, &ty| size.saturating_add(self.types.layout(ty).size)));
        if total > MAX_TYPE_BYTES {
            let f = &self.fns[fid.0 as usize];
            self.diags.error("E117", f.span, format!("function '{}' local stack size exceeds 1 GiB", f.display_name(&self.types)));
        }
    }
}
