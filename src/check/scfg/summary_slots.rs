//! Wide signatures use exact slot indices. Bit 63 in the inline masks is only a presence flag.
use super::{Checked, FnSummary, Summary, Ty, TyId, is_const_read_only_param, unknown_extern_summary, unknown_iface_summary};
use crate::check::{safety_arena::has_ext_mut_ptr, safety_util::is_escape_ty};

pub(in crate::check::scfg) const BORROW: u16 = 1;
pub(in crate::check::scfg) const ARENA: u16 = 2;
pub(in crate::check::scfg) const MUTATE: u16 = 4;
pub(in crate::check::scfg) const SCALAR: u16 = 8;
pub(in crate::check::scfg) const CLOSE: u16 = 16;
pub(in crate::check::scfg) const RESET: u16 = 32;
pub(in crate::check::scfg) const GLOBAL: u16 = 64;
pub(in crate::check::scfg) const INVOKE: u16 = 128;
pub(in crate::check::scfg) const MUST_CLOSE: u16 = 256;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SlotFacts {
    pub ret_b: bool,
    pub ret_a: bool,
    pub mut_p: bool,
    pub scalar_mut: bool,
    pub close_p: bool,
    pub reset_p: bool,
    pub glob_p: bool,
    pub invoke_p: bool,
}

fn buf_take(c: &Checked, sig: &crate::check::FnSig) -> bool {
    if sig.name != "take" || !sig.params.is_empty() || sig.fallible || !sig.errs.is_empty() { return false; }
    let Ty::Struct(sid) = *c.types.get(sig.ret) else { return false };
    let ty = &c.types.structs[sid.0 as usize];
    if sig.recv != Some(sid) || sig.module != ty.module || ty.generic_origin.is_some() || !c.is_str_buf_ty(sig.ret) { return false; }
    let [ptr, len, cap] = ty.fields.as_slice() else { return false };
    matches!(c.types.get(ptr.ty), Ty::Ptr { inner, is_const: false } if *inner == c.types.u8_)
        && len.ty == c.types.u64_ && cap.ty == c.types.u64_ && cap.name == "cap"
}

impl FnSummary {
    // Buf.take transfers the allocation. Earlier views still observe the receiver write.
    pub(super) fn detach_buffer(&mut self, c: &Checked, sig: &crate::check::FnSig) {
        if self.ret_b != 1 || self.ret_a != 0 || self.is_arena || self.ret_all || self.wide != 0 || self.mut_p & 1 == 0 {
            return;
        }
        if !buf_take(c, sig) { return; }
        self.ret_b = 0;
        self.ret_self_fmask = 0;
        self.ret_self_anchor = 0;
    }
}

impl SlotFacts {
    pub(in crate::check::scfg) fn write_flags(self) -> u16 {
        let mut flags = 0;
        if self.scalar_mut { flags |= SCALAR; }
        if self.mut_p { flags |= MUTATE; }
        if self.close_p { flags |= CLOSE; }
        if self.reset_p { flags |= RESET; }
        flags
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::check::scfg) struct SlotTable {
    rows: Vec<Vec<u16>>,
    pub changes: usize,
}

pub(super) fn extern_flags(c: &Checked, ty: TyId, ret_view: bool) -> u16 {
    let external = has_ext_mut_ptr(&c.types, &c.program.modules, ty, &mut Vec::new());
    let mut flags = if external && !is_const_read_only_param(c, ty) { MUTATE } else { 0 };
    if external || is_escape_ty(&c.types, ty, &mut Vec::new()) {
        flags |= GLOBAL;
        if ret_view { flags |= BORROW; }
    }
    if matches!(c.types.get(ty), Ty::FnPtr { .. } | Ty::Closure { .. }) { flags |= INVOKE; }
    flags
}

impl SlotTable {
    pub(super) fn open(&mut self, c: &Checked, out: &mut FnSummary, params: impl Iterator<Item = TyId>) {
        let flags = BORROW | INVOKE | if out.glob_p != 0 { GLOBAL } else { 0 };
        for (i, ty) in params.enumerate().skip(62) {
            let write = if is_const_read_only_param(c, ty) { 0 } else { MUTATE };
            self.record(out, i as u32 + 1, flags | write);
        }
    }

    pub fn record(&mut self, dest: &mut FnSummary, slot: u32, flags: u16) {
        if flags == 0 { return; }
        debug_assert!(slot >= 63);
        if dest.wide == 0 {
            self.rows.push(Vec::new());
            dest.wide = self.rows.len() as u32;
        }
        let row = &mut self.rows[dest.wide as usize - 1];
        let index = slot as usize - 63;
        if index >= row.len() { row.resize(index + 1, 0); }
        if flags & !row[index] != 0 {
            row[index] |= flags;
            self.changes += 1;
        }
    }

    pub fn merge(&mut self, dst: &mut FnSummary, src: FnSummary) {
        if src.wide == 0 || src.wide == dst.wide { return; }
        let row = src.wide as usize - 1;
        for i in 0..self.rows[row].len() {
            // A union of possible targets cannot prove a definite close.
            self.record(dst, i as u32 + 63, self.rows[row][i] & !MUST_CLOSE);
        }
    }
}

impl Summary {
    // Open targets depend only on signature types and effects, never on the current round.
    pub(super) fn open_summaries(&mut self, c: &Checked) {
        self.externs.reserve(c.externs.len());
        for ex in &c.externs {
            let mut out = unknown_extern_summary(c, ex.id);
            if ex.params.len() >= 64 {
                let view = out.ret_b != 0;
                for (i, &(_, ty)) in ex.params.iter().enumerate().skip(62) {
                    self.slots.record(&mut out, i as u32 + 1, extern_flags(c, ty, view));
                }
            }
            self.externs.push(out);
        }
        for (iid, iface) in c.types.ifaces.iter().enumerate() {
            for (mid, method) in iface.methods.iter().enumerate() {
                if self.iface_has[iid][mid] && !self.open_world { continue; }
                let mut out = unknown_iface_summary(c, iid, mid);
                if method.params.len() >= 64 {
                    self.slots.open(c, &mut out, method.params.iter().map(|p| p.1));
                }
                self.iface[iid][mid] = out;
            }
        }
    }

    pub(in crate::check::scfg) fn must_close(&self, fid: u32, slot: u32) -> bool {
        let cs = &self.fns[fid as usize];
        if slot < 63 { return cs.must_close & (1 << slot) != 0; }
        cs.wide != 0 && self.slots.rows[cs.wide as usize - 1].get(slot as usize - 63).is_some_and(|f| f & MUST_CLOSE != 0)
    }

    #[inline]
    pub(crate) fn slot_facts(&self, cs: FnSummary, slot: usize) -> SlotFacts {
        if slot >= 63 && cs.wide != 0 {
            let row = &self.slots.rows[cs.wide as usize - 1];
            let flags = row.get(slot - 63).copied().unwrap_or(0);
            return SlotFacts {
                ret_b: flags & BORROW != 0, ret_a: flags & ARENA != 0,
                mut_p: flags & MUTATE != 0, scalar_mut: flags & SCALAR != 0,
                close_p: flags & CLOSE != 0, reset_p: flags & RESET != 0, glob_p: flags & GLOBAL != 0,
                invoke_p: flags & INVOKE != 0,
            };
        }
        // Open calls and enum constructors may conservatively cover every slot.
        let bit = 1u64 << slot.min(63);
        SlotFacts {
            ret_b: cs.ret_b & bit != 0, ret_a: cs.ret_a & bit != 0,
            mut_p: cs.mut_p & bit != 0, scalar_mut: cs.scalar_mut & bit != 0,
            close_p: cs.close_p & bit != 0, reset_p: cs.reset_p & bit != 0, glob_p: cs.glob_p & bit != 0,
            invoke_p: cs.invoke_p & bit != 0,
        }
    }
}

// A walk owns immutable, sorted slices of high sources. Copying a local copies only the range.
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
pub(in crate::check::scfg) struct Sources(u32, u32);

pub(in crate::check::scfg) const NONE: Sources = Sources(0, 0);

#[derive(Default)]
pub(in crate::check::scfg) struct Origins(Vec<(u32, u16)>, Vec<Captured>);

struct Captured { thunk: u32, slot: u32, local: usize }

impl Origins {
    // A closure refers to the local visible at its definition, even when
    // the invocation is nested under another binding with the same spelling.
    pub fn capture(&mut self, thunk: u32, slot: u32, local: usize) {
        self.1.push(Captured { thunk, slot, local });
    }

    pub fn captured(&self, thunk: u32, slot: u32) -> Option<usize> {
        self.1.iter().rev().find(|c| c.thunk == thunk && c.slot == slot).map(|c| c.local)
    }

    pub fn leave_scope(&mut self, scope: usize) {
        self.1.retain(|c| c.local < scope);
    }

    pub fn param(&mut self, slot: usize) -> Sources {
        if slot < 63 { return NONE; }
        self.single(slot as u32, BORROW)
    }

    pub fn single(&mut self, id: u32, flags: u16) -> Sources {
        let start = self.0.len() as u32;
        self.0.push((id, flags));
        Sources(start, start + 1)
    }

    pub fn get(&self, s: Sources) -> &[(u32, u16)] {
        &self.0[s.0 as usize..s.1 as usize]
    }

    pub fn join(&mut self, mut x: Sources, mut y: Sources) -> Sources {
        if x == NONE || x == y { return y; }
        if y == NONE { return x; }
        // A forwarded argument list often visits adjacent parameters in order.
        if x.0 > y.0 { std::mem::swap(&mut x, &mut y); }
        if y.1 <= x.1 { return x; }
        if x.1 == y.0 && self.0[x.1 as usize - 1].0 < self.0[y.0 as usize].0 {
            return Sources(x.0, y.1);
        }
        let start = self.0.len() as u32;
        while x.0 < x.1 || y.0 < y.1 {
            let lhs = if x.0 < x.1 { self.0[x.0 as usize] } else { (u32::MAX, 0) };
            let rhs = if y.0 < y.1 { self.0[y.0 as usize] } else { (u32::MAX, 0) };
            let slot = lhs.0.min(rhs.0);
            let mut flags = 0;
            if lhs.0 == slot { x.0 += 1; flags |= lhs.1; }
            if rhs.0 == slot { y.0 += 1; flags |= rhs.1; }
            self.0.push((slot, flags));
        }
        Sources(start, self.0.len() as u32)
    }

    pub fn intersect(&mut self, mut x: Sources, mut y: Sources) -> Sources {
        if x == y { return x; }
        let start = self.0.len() as u32;
        while x.0 < x.1 && y.0 < y.1 {
            let (a, af) = self.0[x.0 as usize];
            let (b, bf) = self.0[y.0 as usize];
            if a == b && af & bf != 0 { self.0.push((a, af & bf)); }
            if a <= b { x.0 += 1; }
            if b <= a { y.0 += 1; }
        }
        if start as usize == self.0.len() { NONE } else { Sources(start, self.0.len() as u32) }
    }

    pub fn arena(&mut self, s: Sources) -> Sources {
        if s == NONE { return NONE; }
        let start = self.0.len() as u32;
        for i in s.0..s.1 { self.0.push((self.0[i as usize].0, ARENA)); }
        Sources(start, self.0.len() as u32)
    }

    pub fn slots(&self, b: u64, a: u64, high: Sources) -> impl Iterator<Item = (u32, bool)> + '_ {
        let mut bits = (b | a) & !(1 << 63);
        std::iter::from_fn(move || {
            if bits == 0 { return None; }
            let slot = bits.trailing_zeros();
            bits &= bits - 1;
            Some((slot, a & (1 << slot) != 0))
        }).chain(self.get(high).iter().map(|&(slot, flags)| (slot, flags & ARENA != 0)))
    }
}
