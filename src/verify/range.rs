//! Pentagons + `tnum` (known-bits) abstract domain over 64-bit MIR scalar registers.

use crate::mir::{MBinOp, MUnOp, eval_bin, eval_un};

const SIGN: u64 = 1u64 << 63;
const MAX_RELS_CAP: usize = 64;

#[derive(Clone, Copy)]
pub struct Limits { pub rels: usize, pub conds: usize, pub slots: usize, pub steps: usize }

type RelFact = (u32, Rel, u32);
type SlotEntry = (u32, u8, Val, Option<u32>);

#[inline] const fn bit(x: u32) -> u64 { 1u64 << (x & 63) }
fn bloom_rels(r: &[RelFact]) -> u64 { r.iter().fold(0, |m, &(a, _, b)| m | bit(a) | bit(b)) }
fn bloom_conds(c: &[(u32, MBinOp, u32, u32)]) -> u64 { c.iter().fold(0, |m, &(k, _, a, b)| m | bit(k) | bit(a) | bit(b)) }
fn bloom_slots(s: &[SlotEntry]) -> u64 { s.iter().fold(0, |m, e| e.3.map_or(m, |l| m | bit(l))) }
#[inline] fn push_fact(buf: &mut [RelFact], len: &mut usize, f: RelFact) { if *len < buf.len() { buf[*len] = f; *len += 1; } }

/// Tristate known-bits (eBPF verifier domain): `(val & mask) == 0`, `mask` bit 1 = unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tnum { pub val: u64, pub mask: u64 }

impl Tnum {
    pub const TOP: Self = Self { val: 0, mask: u64::MAX };
    #[inline] pub const fn exact(v: u64) -> Self { Self { val: v, mask: 0 } }
    #[inline] pub const fn max_u(self) -> u64 { self.val | self.mask }
    #[inline] pub fn from_range(lo: u64, hi: u64) -> Self {
        let chi = lo ^ hi;
        if chi == 0 { Self::exact(lo) } else { let mask = u64::MAX >> chi.leading_zeros(); Self { val: lo & !mask, mask } }
    }
    #[inline] pub const fn join(self, b: Self) -> Self { let mu = self.mask | b.mask | (self.val ^ b.val); Self { val: self.val & !mu, mask: mu } }
    #[inline] pub const fn meet(self, b: Self) -> Option<Self> {
        let m = self.mask & b.mask;
        if (self.val ^ b.val) & !self.mask & !b.mask != 0 { None } else { Some(Self { val: (self.val | b.val) & !m, mask: m }) }
    }
    const fn and(self, b: Self) -> Self { let v = self.val & b.val; Self { val: v, mask: (self.max_u() & b.max_u()) & !v } }
    const fn or(self, b: Self) -> Self { let v = self.val | b.val; Self { val: v, mask: (self.mask | b.mask) & !v } }
    const fn xor(self, b: Self) -> Self { let m = self.mask | b.mask; Self { val: (self.val ^ b.val) & !m, mask: m } }
    const fn add(self, b: Self) -> Self { let sv = self.val.wrapping_add(b.val); let eta = (self.mask.wrapping_add(b.mask).wrapping_add(sv) ^ sv) | self.mask | b.mask; Self { val: sv & !eta, mask: eta } }
    const fn sub(self, b: Self) -> Self { let dv = self.val.wrapping_sub(b.val); let eta = (dv.wrapping_add(self.mask) ^ dv.wrapping_sub(b.mask)) | self.mask | b.mask; Self { val: dv & !eta, mask: eta } }
    fn mul(self, b: Self) -> Self {
        if (self.mask == u64::MAX && (b.max_u() & 1) != 0) || (b.mask == u64::MAX && (self.max_u() & 1) != 0) { return Self::TOP; }
        let (acc_v, mut acc_m, mut av, mut am, mut bv, mut bm) = (self.val.wrapping_mul(b.val), Self::exact(0), self.val, self.mask, b.val, b.mask);
        while av != 0 || am != 0 {
            if (av & 1) != 0 { acc_m = acc_m.add(Self { val: 0, mask: bm }); }
            else if (am & 1) != 0 { acc_m = acc_m.add(Self { val: 0, mask: bv | bm }); }
            av >>= 1; am >>= 1; bv <<= 1; bm <<= 1;
        }
        acc_m.add(Self::exact(acc_v))
    }
}

/// Reduced product of unsigned interval, signed interval, and `Tnum`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Val { pub lo: u64, pub hi: u64, pub slo: i64, pub shi: i64, pub tn: Tnum }

impl Val {
    pub const TOP: Self = Self { lo: 0, hi: u64::MAX, slo: i64::MIN, shi: i64::MAX, tn: Tnum::TOP };
    pub const BOOL: Self = Self { lo: 0, hi: 1, slo: 0, shi: 1, tn: Tnum { val: 0, mask: 1 } };
    #[inline] pub const fn exact(v: u64) -> Self { Self { lo: v, hi: v, slo: v as i64, shi: v as i64, tn: Tnum::exact(v) } }
    #[inline] pub const fn is_const(self) -> Option<u64> { if self.lo == self.hi { Some(self.lo) } else { None } }
    #[inline] pub fn from_u(lo: u64, hi: u64) -> Self { if lo == 0 && hi == u64::MAX { Self::TOP } else { Self { lo, hi, ..Self::TOP }.tighten().unwrap_or(Self::TOP) } }
    #[inline] pub fn from_s(slo: i64, shi: i64) -> Self { if slo == i64::MIN && shi == i64::MAX { Self::TOP } else { Self { slo, shi, ..Self::TOP }.tighten().unwrap_or(Self::TOP) } }
    pub fn tighten(mut self) -> Option<Self> {
        if self == Self::TOP { return Some(Self::TOP); }
        for _ in 0..2 {
            let prev = self;
            if self.lo > self.hi || self.slo > self.shi { return None; }
            if self.lo != 0 || self.hi != u64::MAX { self.tn = self.tn.meet(Tnum::from_range(self.lo, self.hi))?; }
            (self.lo, self.hi) = (self.lo.max(self.tn.val), self.hi.min(self.tn.max_u()));
            if self.lo > self.hi { return None; }
            if self.slo >= 0 || self.shi < 0 { (self.lo, self.hi) = (self.lo.max(self.slo as u64), self.hi.min(self.shi as u64)); } else {
                if self.lo > self.shi as u64 { self.lo = self.lo.max(self.slo as u64); self.shi = -1; }
                if self.hi < self.slo as u64 { self.hi = self.hi.min(self.shi as u64); self.slo = 0; }
            }
            if self.lo > self.hi || self.slo > self.shi { return None; }
            let (ls, hs) = (self.lo as i64, self.hi as i64);
            if (ls >= 0) == (hs >= 0) { (self.slo, self.shi) = (self.slo.max(ls), self.shi.min(hs)); } else {
                if self.slo > hs { self.slo = self.slo.max(ls); self.hi = i64::MAX as u64; }
                if self.shi < ls { self.shi = self.shi.min(hs); self.lo = SIGN; }
            }
            let (tslo, tshi) = if (self.tn.mask & SIGN) == 0 { (self.tn.val as i64, self.tn.max_u() as i64) } else { ((self.tn.val | SIGN) as i64, (self.tn.val | (self.tn.mask & !SIGN)) as i64) };
            (self.slo, self.shi) = (self.slo.max(tslo), self.shi.min(tshi));
            if self == prev { break; }
        }
        if self.lo > self.hi || self.slo > self.shi { return None; }
        let pt = |x: u64| { let xs = x as i64; (x >= self.lo && x <= self.hi && xs >= self.slo && xs <= self.shi && (x & !self.tn.mask) == self.tn.val).then_some(Self::exact(x)) };
        if self.lo == self.hi { pt(self.lo) } else if self.slo == self.shi { pt(self.slo as u64) } else { Some(self) }
    }
    #[inline] pub fn join(self, b: Self) -> Self { Self { lo: self.lo.min(b.lo), hi: self.hi.max(b.hi), slo: self.slo.min(b.slo), shi: self.shi.max(b.shi), tn: self.tn.join(b.tn) } }
    #[inline] pub fn meet(self, b: Self) -> Option<Self> {
        if self == b || b == Self::TOP { Some(self) } else if self == Self::TOP { Some(b) }
        else { Self { lo: self.lo.max(b.lo), hi: self.hi.min(b.hi), slo: self.slo.max(b.slo), shi: self.shi.min(b.shi), tn: self.tn.meet(b.tn)? }.tighten() }
    }
    #[inline] fn widen(self, new: Self, force_top: bool) -> Self {
        if self == new { self } else if force_top { Self::TOP } else { Self {
            lo: if new.lo < self.lo { 0 } else { self.lo }, hi: if new.hi > self.hi { u64::MAX } else { self.hi },
            slo: if new.slo < self.slo { i64::MIN } else { self.slo }, shi: if new.shi > self.shi { i64::MAX } else { self.shi },
            tn: if new.tn == self.tn { self.tn } else { Tnum::TOP },
        }}
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rel { LtU, LeU, Eq, Ne, LtS, LeS }

#[inline] fn is_int_cmp(op: MBinOp) -> bool {
    matches!(op, MBinOp::Eq | MBinOp::Ne | MBinOp::LtU | MBinOp::LeU | MBinOp::GtU | MBinOp::GeU | MBinOp::LtS | MBinOp::LeS | MBinOp::GtS | MBinOp::GeS)
}
fn invert_cmp(op: MBinOp) -> MBinOp {
    use MBinOp as B;
    match op {
        B::Eq => B::Ne, B::Ne => B::Eq, B::LtU => B::GeU, B::LeU => B::GtU, B::GtU => B::LeU, B::GeU => B::LtU,
        B::LtS => B::GeS, B::LeS => B::GtS, B::GtS => B::LeS, B::GeS => B::LtS, other => other,
    }
}
fn norm_cmp(op: MBinOp, a: u32, b: u32) -> RelFact {
    use MBinOp as B;
    match op {
        B::Eq => (a.min(b), Rel::Eq, a.max(b)), B::Ne => (a.min(b), Rel::Ne, a.max(b)),
        B::LtU => (a, Rel::LtU, b), B::LeU => (a, Rel::LeU, b), B::GtU => (b, Rel::LtU, a), B::GeU => (b, Rel::LeU, a),
        B::LtS => (a, Rel::LtS, b), B::LeS => (a, Rel::LeS, b), B::GtS => (b, Rel::LtS, a), B::GeS => (b, Rel::LeS, a),
        _ => (a, Rel::Ne, b),
    }
}
#[inline] fn canon(a: u32, r: Rel, b: u32) -> RelFact { if matches!(r, Rel::Eq | Rel::Ne) { (a.min(b), r, a.max(b)) } else { (a, r, b) } }
#[inline] fn cmp_rel_val(r: Rel, a: Val, b: Val) -> Option<bool> {
    match r {
        Rel::Eq => if a == Val::TOP || b == Val::TOP { None }
            else if let (Some(x), Some(y)) = (a.is_const(), b.is_const()) { Some(x == y) }
            else { a.meet(b).is_none().then_some(false) },
        Rel::Ne => cmp_rel_val(Rel::Eq, a, b).map(|v| !v),
        Rel::LtU => if a.hi < b.lo { Some(true) } else if a.lo >= b.hi { Some(false) } else { None },
        Rel::LeU => if a.hi <= b.lo { Some(true) } else if a.lo > b.hi { Some(false) } else { None },
        Rel::LtS => if a.shi < b.slo { Some(true) } else if a.slo >= b.shi { Some(false) } else { None },
        Rel::LeS => if a.shi <= b.slo { Some(true) } else if a.slo > b.shi { Some(false) } else { None },
    }
}
fn ne_const(mut v: Val, c: u64) -> Option<Val> {
    let orig = v;
    if v.lo == c { v.lo = v.lo.checked_add(1)?; }
    if v.hi == c { v.hi = v.hi.checked_sub(1)?; }
    if v.slo == c as i64 { v.slo = v.slo.checked_add(1)?; }
    if v.shi == c as i64 { v.shi = v.shi.checked_sub(1)?; }
    if v == orig { Some(v) } else { v.tighten() }
}
fn refine_pair(r: Rel, mut a: Val, mut b: Val) -> Option<(Val, Val)> {
    let (oa, ob) = (a, b);
    match r {
        Rel::Eq => { let m = a.meet(b)?; return Some((m, m)); }
        Rel::Ne => {
            if let Some(c) = b.is_const() { a = ne_const(a, c)?; }
            if let Some(c) = a.is_const() { b = ne_const(b, c)?; }
            return Some((a, b));
        }
        Rel::LtU => { a.hi = a.hi.min(b.hi.checked_sub(1)?); b.lo = b.lo.max(a.lo.checked_add(1)?); }
        Rel::LeU => { a.hi = a.hi.min(b.hi); b.lo = b.lo.max(a.lo); }
        Rel::LtS => { a.shi = a.shi.min(b.shi.checked_sub(1)?); b.slo = b.slo.max(a.slo.checked_add(1)?); }
        Rel::LeS => { a.shi = a.shi.min(b.shi); b.slo = b.slo.max(a.slo); }
    }
    Some((if a == oa { a } else { a.tighten()? }, if b == ob { b } else { b.tighten()? }))
}
fn eval_bin_val(op: MBinOp, a: Val, b: Val) -> Val {
    use MBinOp as B;
    if let (Some(av), Some(bv)) = (a.is_const(), b.is_const()) { return eval_bin(op, av, bv).map_or(Val::TOP, Val::exact); }
    if a == Val::TOP && b == Val::TOP && matches!(op, B::Add | B::Sub | B::Mul | B::And | B::Or | B::Xor | B::Shl | B::ShrU | B::ShrS) { return Val::TOP; }
    let mk = |lo, hi, slo, shi, tn| Val { lo, hi, slo, shi, tn }.tighten().unwrap_or(Val::TOP);
    let mku = |lo, hi, tn| mk(lo, hi, i64::MIN, i64::MAX, tn);
    let mks = |slo, shi, tn| mk(0, u64::MAX, slo, shi, tn);
    match op {
        B::Add => { let (lo, hi) = a.lo.checked_add(b.lo).zip(a.hi.checked_add(b.hi)).unwrap_or((0, u64::MAX)); let (slo, shi) = a.slo.checked_add(b.slo).zip(a.shi.checked_add(b.shi)).unwrap_or((i64::MIN, i64::MAX)); mk(lo, hi, slo, shi, a.tn.add(b.tn)) }
        B::Sub => { let (lo, hi) = a.lo.checked_sub(b.hi).zip(a.hi.checked_sub(b.lo)).unwrap_or((0, u64::MAX)); let (slo, shi) = a.slo.checked_sub(b.shi).zip(a.shi.checked_sub(b.slo)).unwrap_or((i64::MIN, i64::MAX)); mk(lo, hi, slo, shi, a.tn.sub(b.tn)) }
        B::Mul => {
            let (lo, hi) = a.lo.checked_mul(b.lo).zip(a.hi.checked_mul(b.hi)).unwrap_or((0, u64::MAX));
            let (slo, shi) = match (a.slo.checked_mul(b.slo), a.slo.checked_mul(b.shi), a.shi.checked_mul(b.slo), a.shi.checked_mul(b.shi)) {
                (Some(x), Some(y), Some(z), Some(w)) => (x.min(y).min(z.min(w)), x.max(y).max(z.max(w))), _ => (i64::MIN, i64::MAX),
            };
            mk(lo, hi, slo, shi, a.tn.mul(b.tn))
        }
        B::UDiv if b.lo > 0 => Val::from_u(a.lo / b.hi, a.hi / b.lo),
        B::URem if b.lo > 0 => if a.hi < b.lo { a } else { Val::from_u(0, a.hi.min(b.hi - 1)) },
        B::SDiv if b.slo > 0 || (b.shi < 0 && (a.slo > i64::MIN || b.shi < -1)) => { let c = [a.slo / b.slo, a.slo / b.shi, a.shi / b.slo, a.shi / b.shi]; Val::from_s(c[0].min(c[1]).min(c[2].min(c[3])), c[0].max(c[1]).max(c[2].max(c[3]))) }
        B::SRem if b.slo > 0 || (b.shi < 0 && b.slo > i64::MIN) => { let m = if b.slo > 0 { b.shi - 1 } else { (-b.slo) - 1 }; Val::from_s(if a.slo >= 0 { 0 } else { a.slo.max(-m) }, if a.shi <= 0 { 0 } else { a.shi.min(m) }) }
        B::And => { let tn = a.tn.and(b.tn); mku(tn.val, a.hi.min(b.hi).min(tn.max_u()), tn) }
        B::Or => { let tn = a.tn.or(b.tn); mku(a.lo.max(b.lo).max(tn.val), tn.max_u(), tn) }
        B::Xor => mku(0, u64::MAX, a.tn.xor(b.tn)),
        B::Shl => if let Some(bv) = b.is_const() {
            let s = (bv & 63) as u32;
            if s == 0 { return a; }
            let (lo, hi) = if a.hi <= (u64::MAX >> s) { (a.lo << s, a.hi << s) } else { (0, u64::MAX) };
            let (slo, shi) = if a.slo >= (i64::MIN >> s) && a.shi <= (i64::MAX >> s) { (a.slo << s, a.shi << s) } else { (i64::MIN, i64::MAX) };
            mk(lo, hi, slo, shi, Tnum { val: a.tn.val << s, mask: a.tn.mask << s })
        } else if b.hi < 64 && a.hi <= (u64::MAX >> b.hi) { Val::from_u(a.lo << b.lo, a.hi << b.hi) } else { Val::TOP },
        B::ShrU => if let Some(bv) = b.is_const() { let s = (bv & 63) as u32; mku(a.lo >> s, a.hi >> s, Tnum { val: a.tn.val >> s, mask: a.tn.mask >> s }) }
            else if b.hi < 64 { Val::from_u(a.lo >> b.hi, a.hi >> b.lo) } else { Val::TOP },
        B::ShrS => if let Some(bv) = b.is_const() { let s = (bv & 63) as u32; mks(a.slo >> s, a.shi >> s, Tnum { val: ((a.tn.val as i64) >> s) as u64, mask: ((a.tn.mask as i64) >> s) as u64 }) }
            else if b.hi < 64 { Val::from_s((a.slo >> b.lo).min(a.slo >> b.hi), (a.shi >> b.lo).max(a.shi >> b.hi)) } else { Val::TOP },
        B::MinU => mku(a.lo.min(b.lo), a.hi.min(b.hi), a.tn.join(b.tn)), B::MaxU => mku(a.lo.max(b.lo), a.hi.max(b.hi), a.tn.join(b.tn)),
        B::MinS => mks(a.slo.min(b.slo), a.shi.min(b.shi), a.tn.join(b.tn)), B::MaxS => mks(a.slo.max(b.slo), a.shi.max(b.shi), a.tn.join(b.tn)),
        op if is_int_cmp(op) => {
            let (x, y) = if matches!(op, B::GtU | B::GeU | B::GtS | B::GeS) { (b, a) } else { (a, b) };
            match cmp_rel_val(norm_cmp(op, 0, 1).1, x, y) { Some(true) => Val::exact(1), Some(false) => Val::exact(0), None => Val::BOOL }
        }
        B::FEq32 | B::FNe32 | B::FLt32 | B::FLe32 | B::FGt32 | B::FGe32 | B::FEq64 | B::FNe64 | B::FLt64 | B::FLe64 | B::FGt64 | B::FGe64 => Val::BOOL,
        _ => Val::TOP,
    }
}
fn eval_un_val(op: MUnOp, a: Val) -> Val {
    use MUnOp as U;
    if let Some(av) = a.is_const() { return Val::exact(eval_un(op, av)); }
    let zext = |m: u64| if a.hi <= m { a } else { eval_bin_val(MBinOp::And, a, Val::exact(m)) };
    let sext = |s: u64| eval_bin_val(MBinOp::ShrS, eval_bin_val(MBinOp::Shl, a, Val::exact(s)), Val::exact(s));
    match op {
        U::Neg => eval_bin_val(MBinOp::Sub, Val::exact(0), a),
        U::BitNot => Val { lo: !a.hi, hi: !a.lo, slo: !a.shi, shi: !a.slo, tn: Tnum { val: !a.tn.val & !a.tn.mask, mask: a.tn.mask } }.tighten().unwrap_or(Val::TOP),
        U::Zext8 => zext(0xff), U::Zext16 => zext(0xffff), U::Zext32 => zext(0xffff_ffff),
        U::Sext8 => sext(56), U::Sext16 => sext(48), U::Sext32 => sext(32), _ => Val::TOP,
    }
}
fn trans_ord((x, rel, y): RelFact, (p, pr, q): RelFact, lt: Rel, le: Rel, out: &mut [RelFact], len: &mut usize) {
    // A known inequality makes a weak ordering of the same two values strict.
    if ((rel == le && pr == Rel::Ne) || (rel == Rel::Ne && pr == le))
        && ((x == p && y == q) || (x == q && y == p)) {
        push_fact(out, len, if rel == le { (x, lt, y) } else { (p, lt, q) });
    } else if (rel == lt && (pr == lt || pr == le)) || (rel == le && pr == lt) {
        if y == p { push_fact(out, len, (x, lt, q)); }
        if q == x { push_fact(out, len, (p, lt, y)); }
    }
    else if rel == le && pr == le {
        if y == p { push_fact(out, len, if x == q { canon(x, Rel::Eq, y) } else { (x, le, q) }); }
        if q == x { push_fact(out, len, if p == y { canon(p, Rel::Eq, x) } else { (p, le, y) }); }
    }
}
fn eq_subst((x, y): (u32, u32), (p, pr, q): RelFact, out: &mut [RelFact], len: &mut usize) {
    if p == x && q != y { push_fact(out, len, canon(y, pr, q)); } else if p == y && q != x { push_fact(out, len, canon(x, pr, q)); }
    if q == x && p != y { push_fact(out, len, canon(p, pr, y)); } else if q == y && p != x { push_fact(out, len, canon(p, pr, x)); }
}
#[inline] fn chain_bool(eff: MBinOp, c: Option<u64>, hi: u64) -> Option<bool> {
    match (eff, c) { (MBinOp::Eq, Some(0)) => Some(false), (MBinOp::Ne, Some(0)) | (MBinOp::Eq, Some(1)) => Some(true), (MBinOp::Ne, Some(1)) if hi <= 1 => Some(false), _ => None }
}

#[derive(Debug, Clone, Default)]
pub struct State {
    pub vals: Vec<Val>, pub rels: Vec<RelFact>, conds: Vec<(u32, MBinOp, u32, u32)>, slots: Vec<SlotEntry>,
    rel_bloom: u64, cond_bloom: u64, slot_bloom: u64,
}

impl State {
    pub fn reset(&mut self, n: usize) {
        self.vals.truncate(n); self.vals.fill(Val::TOP); self.vals.resize(n, Val::TOP);
        self.rels.clear(); self.conds.clear(); self.slots.clear();
        (self.rel_bloom, self.cond_bloom, self.slot_bloom) = (0, 0, 0);
    }
    pub fn copy_from(&mut self, o: &Self) {
        self.vals.clone_from(&o.vals); self.rels.clone_from(&o.rels); self.conds.clone_from(&o.conds); self.slots.clone_from(&o.slots);
        (self.rel_bloom, self.cond_bloom, self.slot_bloom) = (o.rel_bloom, o.cond_bloom, o.slot_bloom);
    }
    #[inline] fn kill(&mut self, d: u32) {
        let m = bit(d);
        if (self.rel_bloom & m) != 0 { self.rels.retain(|&(a, _, b)| a != d && b != d); if self.rels.is_empty() { self.rel_bloom = 0; } }
        if (self.cond_bloom & m) != 0 { self.conds.retain(|&(k, _, a, b)| k != d && a != d && b != d); if self.conds.is_empty() { self.cond_bloom = 0; } }
        if (self.slot_bloom & m) != 0 { for s in &mut self.slots { if s.3 == Some(d) { s.3 = None; } } }
    }
    #[inline] pub fn set_val(&mut self, d: u32, v: Val) { self.kill(d); self.vals[d as usize] = v; }
    #[inline] fn push_cond(&mut self, d: u32, op: MBinOp, x: u32, y: u32, lim: Limits) {
        if lim.conds == 0 { return; }
        if self.conds.len() >= lim.conds { self.conds.remove(0); }
        self.conds.push((d, op, x, y)); self.cond_bloom |= bit(d) | bit(x) | bit(y);
    }
    pub fn copy(&mut self, d: u32, a: u32, lim: Limits) {
        if d == a { return; }
        let va = self.vals[a as usize];
        let ca = if (self.cond_bloom & bit(a)) != 0 { self.conds.iter().find(|&&(k, ..)| k == a).copied() } else { None };
        self.kill(d); self.vals[d as usize] = va;
        if self.rels.len() < lim.rels { let _ = self.add_rel(d, Rel::Eq, a, lim); }
        if let Some((_, op, x, y)) = ca && x != d && y != d { self.push_cond(d, op, x, y, lim); }
    }
    pub fn apply_bin(&mut self, dst: u32, op: MBinOp, a: u32, b: u32, lim: Limits) {
        let (va, vb) = (self.vals[a as usize], self.vals[b as usize]);
        let mut v = eval_bin_val(op, va, vb);
        if is_int_cmp(op) && v.is_const().is_none() { let (x, r, y) = norm_cmp(op, a, b); if let Some(res) = self.check_rel(x, r, y) { v = Val::exact(u64::from(res)); } }
        let b_lt_a = op == MBinOp::Sub && !self.rels.is_empty() && va.is_const().and(vb.is_const()).is_none() && self.check_rel(b, Rel::LtU, a) == Some(true);
        if b_lt_a && v.lo == 0 && let Some(nv) = (Val { lo: 1, ..v }).tighten() { v = nv; }
        self.kill(dst); self.vals[dst as usize] = v;
        if a == dst || b == dst { return; }
        if is_int_cmp(op) { self.push_cond(dst, op, a, b, lim); return; }
        if self.rels.len() >= lim.rels || (va.is_const().is_some() && vb.is_const().is_some()) { return; }
        use MBinOp as B;
        match op {
            B::Add if va.hi.checked_add(vb.hi).is_some() => {
                if vb.is_const() == Some(0) { let _ = self.add_rel(dst, Rel::Eq, a, lim); } else if vb.lo >= 1 { let _ = self.add_rel(a, Rel::LtU, dst, lim); }
                if va.lo >= 1 { let _ = self.add_rel(b, Rel::LtU, dst, lim); }
            }
            B::Sub if va.lo >= vb.hi => { let _ = self.add_rel(dst, if vb.is_const() == Some(0) { Rel::Eq } else if vb.lo >= 1 { Rel::LtU } else { Rel::LeU }, a, lim); }
            B::Sub if b_lt_a => { let _ = self.add_rel(dst, if vb.lo >= 1 { Rel::LtU } else { Rel::LeU }, a, lim); }
            B::And | B::MinU => { let _ = self.add_rel(dst, Rel::LeU, a, lim); let _ = self.add_rel(dst, Rel::LeU, b, lim); }
            B::Or | B::MaxU => { let _ = self.add_rel(a, Rel::LeU, dst, lim); let _ = self.add_rel(b, Rel::LeU, dst, lim); }
            B::MinS => { let _ = self.add_rel(dst, Rel::LeS, a, lim); let _ = self.add_rel(dst, Rel::LeS, b, lim); }
            B::MaxS => { let _ = self.add_rel(a, Rel::LeS, dst, lim); let _ = self.add_rel(b, Rel::LeS, dst, lim); }
            B::URem if vb.lo >= 1 => { let _ = self.add_rel(dst, Rel::LtU, b, lim); let _ = self.add_rel(dst, Rel::LeU, a, lim); }
            B::UDiv if vb.lo >= 1 => { let _ = self.add_rel(dst, if vb.lo >= 2 && va.lo >= 1 { Rel::LtU } else { Rel::LeU }, a, lim); }
            _ => {}
        }
    }
    pub fn apply_un(&mut self, dst: u32, op: MUnOp, a: u32, lim: Limits) {
        let va = self.vals[a as usize];
        self.kill(dst); self.vals[dst as usize] = eval_un_val(op, va);
        if a == dst || self.rels.len() >= lim.rels { return; }
        let mask = match op { MUnOp::Zext8 => 0xff, MUnOp::Zext16 => 0xffff, MUnOp::Zext32 => 0xffff_ffff, _ => return };
        let _ = self.add_rel(dst, if va.hi <= mask { Rel::Eq } else { Rel::LeU }, a, lim);
    }
    #[inline] fn has(&self, a: u32, r: Rel, b: u32) -> bool { self.rels.binary_search(&canon(a, r, b)).is_ok() }
    fn check_rel_only(&self, x: u32, r: Rel, y: u32) -> Option<bool> {
        if x == y { return Some(matches!(r, Rel::Eq | Rel::LeU | Rel::LeS)); }
        let m = bit(x) | bit(y);
        if (self.rel_bloom & m) != m { return None; }
        if self.has(x, Rel::Eq, y) { return Some(matches!(r, Rel::Eq | Rel::LeU | Rel::LeS)); }
        let (vx, vy) = (self.vals[x as usize], self.vals[y as usize]);
        let ss = (vx.slo >= 0 && vy.slo >= 0) || (vx.shi < 0 && vy.shi < 0);
        let ltu = |p, q| self.has(p, Rel::LtU, q) || (ss && self.has(p, Rel::LtS, q));
        let lts = |p, q| self.has(p, Rel::LtS, q) || (ss && self.has(p, Rel::LtU, q));
        if ltu(x, y) { match r { Rel::LtU | Rel::LeU | Rel::Ne => return Some(true), Rel::Eq => return Some(false), _ => {} } }
        if ltu(y, x) { match r { Rel::LtU | Rel::LeU | Rel::Eq => return Some(false), Rel::Ne => return Some(true), _ => {} } }
        if lts(x, y) { match r { Rel::LtS | Rel::LeS | Rel::Ne => return Some(true), Rel::Eq => return Some(false), _ => {} } }
        if lts(y, x) { match r { Rel::LtS | Rel::LeS | Rel::Eq => return Some(false), Rel::Ne => return Some(true), _ => {} } }
        let leu = |p, q| self.has(p, Rel::LeU, q) || (ss && self.has(p, Rel::LeS, q));
        let les = |p, q| self.has(p, Rel::LeS, q) || (ss && self.has(p, Rel::LeU, q));
        match r {
            Rel::LeU if leu(x, y) => Some(true), Rel::LtU if leu(y, x) => Some(false),
            Rel::LeS if les(x, y) => Some(true), Rel::LtS if les(y, x) => Some(false),
            Rel::Ne if self.has(x, Rel::Ne, y) => Some(true), Rel::Eq if self.has(x, Rel::Ne, y) => Some(false),
            _ => None,
        }
    }
    #[inline] pub fn check_rel(&self, x: u32, r: Rel, y: u32) -> Option<bool> { cmp_rel_val(r, self.vals[x as usize], self.vals[y as usize]).or_else(|| self.check_rel_only(x, r, y)) }
    pub fn add_rel(&mut self, a: u32, r: Rel, b: u32, lim: Limits) -> bool {
        if a == b { return !matches!(r, Rel::LtU | Rel::LtS | Rel::Ne); }
        let (fact, cap) = (canon(a, r, b), lim.rels.min(MAX_RELS_CAP));
        if self.rels.is_empty() {
            let Some((nx, ny)) = refine_pair(fact.1, self.vals[fact.0 as usize], self.vals[fact.2 as usize]) else { return false };
            (self.vals[fact.0 as usize], self.vals[fact.2 as usize]) = (nx, ny);
            if cap > 0 { self.rels.push(fact); self.rel_bloom = bit(fact.0) | bit(fact.2); }
            return true;
        }
        let (mut work, mut wlen, mut steps, mut der) = ([(0u32, Rel::Eq, 0u32); 64], 1usize, 0usize, [(0u32, Rel::Eq, 0u32); 16]);
        work[0] = fact;
        while wlen > 0 {
            wlen -= 1;
            let (x, rel, y) = work[wlen];
            if x == y { if matches!(rel, Rel::LtU | Rel::LtS | Rel::Ne) { return false; } continue; }
            if self.check_rel_only(x, rel, y) == Some(false) { return false; }
            let Some((nx, ny)) = refine_pair(rel, self.vals[x as usize], self.vals[y as usize]) else { return false };
            (self.vals[x as usize], self.vals[y as usize]) = (nx, ny);
            if self.rels.len() >= cap || self.has(x, rel, y) || steps > lim.steps { continue; }
            steps += 1;
            let mut dlen = 0usize;
            for &(p, pr, q) in &self.rels {
                if dlen >= der.len() { break; }
                if rel == Rel::Eq { eq_subst((x, y), (p, pr, q), &mut der, &mut dlen); }
                else if pr == Rel::Eq { eq_subst((p, q), (x, rel, y), &mut der, &mut dlen); }
                else { trans_ord((x, rel, y), (p, pr, q), Rel::LtU, Rel::LeU, &mut der, &mut dlen); trans_ord((x, rel, y), (p, pr, q), Rel::LtS, Rel::LeS, &mut der, &mut dlen); }
            }
            if let Err(pos) = self.rels.binary_search(&(x, rel, y)) { self.rels.insert(pos, (x, rel, y)); self.rel_bloom |= bit(x) | bit(y); }
            let take = dlen.min(work.len() - wlen);
            work[wlen..wlen + take].copy_from_slice(&der[..take]); wlen += take;
        }
        true
    }
    #[inline] fn lookup_cond(&self, cond: u32, truthy: bool) -> Option<(MBinOp, u32, u32)> {
        if (self.cond_bloom & bit(cond)) == 0 { return None; }
        let (_, op, a, b) = self.conds.iter().find(|&&(k, ..)| k == cond).copied()?;
        Some((if truthy { op } else { invert_cmp(op) }, a, b))
    }
    pub fn is_edge_feasible(&self, cond: u32, truthy: bool, depth: u8) -> bool {
        let cv = self.vals[cond as usize];
        if (truthy && cv.hi == 0) || (!truthy && cv.lo > 0) { return false; }
        let Some((eff, a, b)) = (depth < 8).then(|| self.lookup_cond(cond, truthy)).flatten() else { return true };
        let (x, r, y) = norm_cmp(eff, a, b);
        self.check_rel(x, r, y) != Some(false)
            && [(a, self.vals[b as usize].is_const()), (b, self.vals[a as usize].is_const())].into_iter()
                .all(|(v, c)| chain_bool(eff, c, self.vals[v as usize].hi).is_none_or(|t| self.is_edge_feasible(v, t, depth + 1)))
    }
    pub fn refine_branch(&mut self, cond: u32, truthy: bool, depth: u8, lim: Limits) -> bool {
        let cur = self.vals[cond as usize];
        let Some(nv) = (if truthy { if cur.lo >= 1 { Some(cur) } else { (Val { lo: 1, ..cur }).tighten() } } else { cur.meet(Val::exact(0)) }) else { return false };
        self.vals[cond as usize] = nv;
        let Some((eff, a, b)) = (depth < 8).then(|| self.lookup_cond(cond, truthy)).flatten() else { return true };
        let (x, r, y) = norm_cmp(eff, a, b);
        self.add_rel(x, r, y, lim)
            && [(a, self.vals[b as usize].is_const()), (b, self.vals[a as usize].is_const())].into_iter()
                .all(|(v, c)| chain_bool(eff, c, self.vals[v as usize].hi).is_none_or(|t| self.refine_branch(v, t, depth + 1, lim)))
    }
    pub fn invalidate_slots(&mut self, off: u32, len: u64) {
        if self.slots.is_empty() { return; }
        let end = u64::from(off).saturating_add(len);
        self.slots.retain(|&(eo, eb, ..)| u64::from(eo) >= end || u64::from(off) >= u64::from(eo) + u64::from(eb));
        if self.slots.is_empty() { self.slot_bloom = 0; }
    }
    pub fn store_slot(&mut self, off: u32, bytes: u8, val: u32, volatile: bool, lim: Limits) {
        self.invalidate_slots(off, u64::from(bytes));
        if volatile || !matches!(bytes, 1 | 2 | 4 | 8) || self.slots.len() >= lim.slots { return; }
        let vv = self.vals[val as usize];
        let (sv, sl) = match bytes { 8 => (vv, Some(val)), 4 => (eval_un_val(MUnOp::Zext32, vv), None), 2 => (eval_un_val(MUnOp::Zext16, vv), None), _ => (eval_un_val(MUnOp::Zext8, vv), None) };
        if let Some(l) = sl { self.slot_bloom |= bit(l); }
        let pos = self.slots.partition_point(|e| (e.0, e.1) < (off, bytes)); self.slots.insert(pos, (off, bytes, sv, sl));
    }
    pub fn load_slot(&mut self, dst: u32, off: Option<u32>, bytes: u8, volatile: bool, lim: Limits) {
        let hit = if !volatile && let Some(o) = off { self.slots.iter().find(|&&(eo, eb, ..)| eo == o && eb == bytes).copied() } else { None };
        self.kill(dst);
        if let Some((_, _, sv, sl)) = hit {
            self.vals[dst as usize] = sl.filter(|&p| p != dst).and_then(|p| sv.meet(self.vals[p as usize])).unwrap_or(sv);
            if let Some(p) = sl && p != dst && self.rels.len() < lim.rels { let _ = self.add_rel(dst, Rel::Eq, p, lim); }
            return;
        }
        let v = match bytes { 1 => Val::from_u(0, 0xff), 2 => Val::from_u(0, 0xffff), 4 => Val::from_u(0, 0xffff_ffff), _ => Val::TOP };
        self.vals[dst as usize] = v;
        if !volatile && matches!(bytes, 1 | 2 | 4 | 8) && let Some(o) = off && self.slots.len() < lim.slots {
            self.slot_bloom |= bit(dst); let pos = self.slots.partition_point(|e| (e.0, e.1) < (o, bytes)); self.slots.insert(pos, (o, bytes, v, Some(dst)));
        }
    }
    fn join_slots(&mut self, other: &Self, widen: bool, force_top: bool) -> bool {
        if self.slots.is_empty() { return false; }
        if other.slots.is_empty() { self.slots.clear(); self.slot_bloom = 0; return true; }
        let (mut w, mut chg) = (0usize, false);
        for i in 0..self.slots.len() {
            let (o, b, v, l) = self.slots[i];
            if let Some(&(_, _, ov, ol)) = other.slots.iter().find(|&&(oo, ob, ..)| oo == o && ob == b) {
                let nl = if l == ol { l } else { None };
                let nv = if v == ov { v } else { let jv = v.join(ov); if widen && jv != v { v.widen(jv, force_top) } else { jv } };
                if nl.is_some() || nv != Val::TOP { chg |= (nv, nl) != (v, l); self.slots[w] = (o, b, nv, nl); w += 1; continue; }
            }
            chg = true;
        }
        if chg || w != self.slots.len() { self.slots.truncate(w); self.slot_bloom = bloom_slots(&self.slots); true } else { false }
    }
    /// Join `other` into `self`. Returns `true` if `self` changed.
    pub fn join_with(&mut self, other: &Self, widen: bool, force_top: bool, allow_tighten: bool, lim: Limits) -> bool {
        let (mut changed, mut v_chg, cap) = (false, false, lim.rels.min(MAX_RELS_CAP));
        if !(self.rels.is_empty() && (widen || other.rels.is_empty())) && self.rels != other.rels {
            let (mut nr, mut nlen) = ([(0u32, Rel::Eq, 0u32); MAX_RELS_CAP], 0usize);
            for &(a, r, b) in &self.rels {
                let k = if other.check_rel(a, r, b) == Some(true) { Some(r) }
                else if matches!(r, Rel::LtU | Rel::Eq) && other.check_rel(a, Rel::LeU, b) == Some(true) { Some(Rel::LeU) }
                else if matches!(r, Rel::LtS | Rel::Eq) && other.check_rel(a, Rel::LeS, b) == Some(true) { Some(Rel::LeS) } else { None };
                if let Some(kr) = k && nlen < cap { nr[nlen] = canon(a, kr, b); nlen += 1; }
            }
            if !widen { for &(a, r, b) in &other.rels { if nlen < cap && self.check_rel(a, r, b) == Some(true) { nr[nlen] = canon(a, r, b); nlen += 1; } } }
            nr[..nlen].sort_unstable();
            let mut u = 0usize;
            for i in 0..nlen { if u == 0 || nr[i] != nr[u - 1] { nr[u] = nr[i]; u += 1; } }
            if &nr[..u] != self.rels.as_slice() { self.rels.clear(); self.rels.extend_from_slice(&nr[..u]); self.rel_bloom = bloom_rels(&self.rels); changed = true; }
        }
        for (a, &b) in self.vals.iter_mut().zip(&other.vals) {
            if *a != b { let j = a.join(b); let n = if widen && j != *a { a.widen(j, force_top) } else { j }; if n != *a { *a = n; v_chg = true; } }
        }
        changed |= v_chg;
        if !self.conds.is_empty() {
            let old = self.conds.len();
            if other.conds.is_empty() { self.conds.clear(); } else { self.conds.retain(|c| other.conds.contains(c)); }
            if self.conds.len() != old { self.cond_bloom = bloom_conds(&self.conds); changed = true; }
        }
        changed |= self.join_slots(other, widen, force_top);
        if widen && allow_tighten && v_chg && !self.rels.is_empty() {
            let (mut log, mut llen, mut ok) = ([(0u32, Val::TOP); MAX_RELS_CAP * 2], 0usize, true);
            for &(a, r, b) in &self.rels {
                let (oa, ob) = (self.vals[a as usize], self.vals[b as usize]);
                let Some((na, nb)) = refine_pair(r, oa, ob) else { ok = false; break; };
                if na != oa { log[llen] = (a, oa); llen += 1; self.vals[a as usize] = na; }
                if nb != ob { log[llen] = (b, ob); llen += 1; self.vals[b as usize] = nb; }
            }
            if !ok { for &(idx, old) in log[..llen].iter().rev() { self.vals[idx as usize] = old; } }
        }
        changed
    }
}
