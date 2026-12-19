use crate::mir::{
    BasicBlock, BlockId, Inst, Local, MBinOp, MUnOp, MirFn, RuntimeFn, Term, count_defs, for_each_def,
    for_each_term_use, for_each_use,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LK {
    Int,
    Ptr,
    PtrRestrict,
    F32,
    F64,
}

impl LK {
    pub(crate) fn is_ptr(self) -> bool {
        matches!(self, Self::Ptr | Self::PtrRestrict)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lat {
    Top,
    Int,
    Ptr,
    F32,
    F64,
}

impl Lat {
    fn from_lk(k: LK) -> Self {
        match k { LK::Int => Self::Int, LK::Ptr | LK::PtrRestrict => Self::Ptr, LK::F32 => Self::F32, LK::F64 => Self::F64 }
    }

    fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Top, x) | (x, Self::Top) => x,
            (x, y) if x == y => x,
            _ => Self::Int,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hint {
    Top,
    F32,
    F64,
    Other,
}

impl Hint {
    fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Top, x) | (x, Self::Top) => x,
            (x, y) if x == y => x,
            _ => Self::Other,
        }
    }
}

pub(crate) struct FnInfo {
    pub is_param: Vec<bool>,
    pub uses: Vec<u32>,
    pub const_val: Vec<Option<u64>>,
    pub inlined: Vec<bool>,
    pub kind: Vec<LK>,
    pub label_used: Vec<bool>,
}

impl FnInfo {
    pub(crate) fn is_live(&self, l: Local) -> bool {
        let i = l.0 as usize;
        self.uses[i] > 0 && self.const_val[i].is_none() && !self.inlined[i]
    }

    pub(crate) fn is_emitted(&self, l: Local) -> bool {
        self.inlined[l.0 as usize] || self.is_live(l)
    }

    pub(crate) fn need_decl(&self, l: usize) -> bool {
        !self.is_param[l] && self.uses[l] > 0 && self.const_val[l].is_none() && !self.inlined[l]
    }
}

struct Pending {
    dst: u32,
    deps: Vec<u32>,
    mem_read: bool,
    depth: u8,
}

fn bin_arg_hint(op: MBinOp) -> Hint {
    use MBinOp as O;
    match op {
        O::FAdd32 | O::FSub32 | O::FMul32 | O::FDiv32 | O::FEq32 | O::FNe32 | O::FLt32
        | O::FLe32 | O::FGt32 | O::FGe32 => Hint::F32,
        O::FAdd64 | O::FSub64 | O::FMul64 | O::FDiv64 | O::FEq64 | O::FNe64 | O::FLt64
        | O::FLe64 | O::FGt64 | O::FGe64 => Hint::F64,
        _ => Hint::Other,
    }
}

fn mark_hint(h: &mut [Hint], changed: &mut bool, l: Local, v: Hint) {
    let i = l.0 as usize;
    let n = h[i].join(v);
    if n != h[i] {
        h[i] = n;
        *changed = true;
    }
}

fn compute_hints(f: &MirFn) -> Vec<Hint> {
    let mut h = vec![Hint::Top; f.locals as usize];
    for _ in 0..3 {
        let mut ch = false;
        for bb in &f.blocks {
            for inst in &bb.insts {
                match inst {
                    Inst::Bin { op, a, b, .. } => {
                        let bh = bin_arg_hint(*op);
                        mark_hint(&mut h, &mut ch, *a, bh);
                        mark_hint(&mut h, &mut ch, *b, bh);
                    }
                    Inst::Un { op, a, .. } => {
                        use MUnOp as U;
                        let uh = match op {
                            U::FNeg32 | U::F32ToI64 | U::F32ToU64 | U::F32ToF64 => Hint::F32,
                            U::FNeg64 | U::F64ToI64 | U::F64ToU64 | U::F64ToF32 => Hint::F64,
                            _ => Hint::Other,
                        };
                        mark_hint(&mut h, &mut ch, *a, uh);
                    }
                    Inst::Runtime { func: RuntimeFn::PrintF, args, .. } => {
                        if let Some(&a) = args.first() { mark_hint(&mut h, &mut ch, a, Hint::F64); }
                    }
                    Inst::Copy(d, a) => {
                        let dh = h[d.0 as usize];
                        mark_hint(&mut h, &mut ch, *a, dh);
                    }
                    // Leave Store.val unconstrained so raw int/struct copies stay qq_u64.
                    Inst::Store { addr, .. } => mark_hint(&mut h, &mut ch, *addr, Hint::Other),
                    _ => for_each_use(inst, |u| mark_hint(&mut h, &mut ch, u, Hint::Other)),
                }
            }
            for_each_term_use(&bb.term, |u| mark_hint(&mut h, &mut ch, u, Hint::Other));
        }
        if !ch { break; }
    }
    h
}

fn join_lat(lat: &mut [Lat], changed: &mut bool, d: Local, v: Lat) {
    let i = d.0 as usize;
    let n = lat[i].join(v);
    if n != lat[i] {
        lat[i] = n;
        *changed = true;
    }
}

pub(crate) fn bin_result_kind(op: MBinOp, a_ptr: bool, b_ptr: bool) -> LK {
    use MBinOp as O;
    match op {
        O::FAdd32 | O::FSub32 | O::FMul32 | O::FDiv32 => LK::F32,
        O::FAdd64 | O::FSub64 | O::FMul64 | O::FDiv64 => LK::F64,
        O::Add if a_ptr ^ b_ptr => LK::Ptr,
        O::Sub if a_ptr && !b_ptr => LK::Ptr,
        _ => LK::Int,
    }
}

pub(crate) fn un_result_kind(op: MUnOp) -> LK {
    use MUnOp as U;
    match op {
        U::FNeg32 | U::I64ToF32 | U::U64ToF32 | U::F64ToF32 => LK::F32,
        U::FNeg64 | U::I64ToF64 | U::U64ToF64 | U::F32ToF64 => LK::F64,
        _ => LK::Int,
    }
}

fn compute_kinds(f: &MirFn, f_ptr_params: &[bool], hints: &[Hint]) -> Vec<LK> {
    let mut lat = vec![Lat::Top; f.locals as usize];
    for (pi, &p) in f.params.iter().enumerate() {
        lat[p.0 as usize] = if f_ptr_params[pi] { Lat::Ptr } else { Lat::Int };
    }
    for _ in 0..4 {
        let mut ch = false;
        for inst in f.blocks.iter().flat_map(|b| &b.insts) {
            match inst {
                Inst::Const(..) => {}
                Inst::GlobalAddr(d, _) | Inst::GlobalDataAddr(d, _) | Inst::StackAddr(d, _) => {
                    join_lat(&mut lat, &mut ch, *d, Lat::Ptr);
                }
                Inst::Runtime { dst: Some(d), func: RuntimeFn::Alloc | RuntimeFn::Realloc, .. } => {
                    join_lat(&mut lat, &mut ch, *d, Lat::Ptr);
                }
                Inst::Copy(d, a) => {
                    let av = lat[a.0 as usize];
                    join_lat(&mut lat, &mut ch, *d, av);
                }
                Inst::Bin { dst, op, a, b } => {
                    let (la, lb) = (lat[a.0 as usize], lat[b.0 as usize]);
                    let v = if *op == MBinOp::Add && la == Lat::Top && lb == Lat::Top {
                        Lat::Top
                    } else {
                        Lat::from_lk(bin_result_kind(*op, la == Lat::Ptr, lb == Lat::Ptr))
                    };
                    join_lat(&mut lat, &mut ch, *dst, v);
                }
                Inst::Un { dst, op, .. } => {
                    join_lat(&mut lat, &mut ch, *dst, Lat::from_lk(un_result_kind(*op)));
                }
                Inst::Load { dst, bytes, volatile: false, .. } => {
                    let v = match (*bytes, hints[dst.0 as usize]) {
                        (8, Hint::F64) => Lat::F64,
                        (4, Hint::F32) => Lat::F32,
                        _ => Lat::Int,
                    };
                    join_lat(&mut lat, &mut ch, *dst, v);
                }
                _ => for_each_def(inst, |d| join_lat(&mut lat, &mut ch, d, Lat::Int)),
            }
        }
        if !ch { break; }
    }
    lat.into_iter()
        .map(|l| match l {
            Lat::Top | Lat::Int => LK::Int,
            Lat::Ptr => LK::Ptr,
            Lat::F32 => LK::F32,
            Lat::F64 => LK::F64,
        })
        .collect()
}

fn is_skipped_inst(inst: &Inst, uses: &[u32], const_val: &[Option<u64>]) -> bool {
    match inst {
        Inst::Const(d, _)
        | Inst::Copy(d, _)
        | Inst::GlobalAddr(d, _)
        | Inst::GlobalDataAddr(d, _)
        | Inst::StackAddr(d, _)
        | Inst::FnAddr(d, _)
        | Inst::Bin { dst: d, .. }
        | Inst::Un { dst: d, .. } => uses[d.0 as usize] == 0,
        Inst::Load { dst, volatile: false, .. } => uses[dst.0 as usize] == 0,
        Inst::MemCopy { len, .. } | Inst::MemZero { len, .. } => const_val[len.0 as usize] == Some(0),
        _ => false,
    }
}

fn compute_inline(
    f: &MirFn,
    is_param: &[bool],
    defs: &[u32],
    uses: &[u32],
    const_val: &[Option<u64>],
) -> (Vec<bool>, Vec<u32>) {
    let mut inlined = vec![false; f.locals as usize];
    let mut alloc_dests = Vec::new();
    let mut active: Vec<Pending> = Vec::new();
    for bb in &f.blocks {
        active.clear();
        let mut skip_chain_end = 0usize;
        for (ii, inst) in bb.insts.iter().enumerate() {
            if is_skipped_inst(inst, uses, const_val) { continue; }
            // Do not inline pending exprs into operands evaluated more than once.
            match inst {
                Inst::Bin { op: MBinOp::MinU | MBinOp::MaxU | MBinOp::MinS | MBinOp::MaxS, a, b, .. } => {
                    active.retain(|p| p.dst != a.0 && p.dst != b.0);
                }
                Inst::MemCopy { len, .. } | Inst::MemZero { len, .. } => {
                    active.retain(|p| p.dst != len.0);
                }
                _ => {}
            }
            let mut cur_deps: Vec<u32> = Vec::new();
            let mut cur_mem = matches!(inst, Inst::Load { .. });
            let mut cur_depth: u8 = 0;
            for_each_use(inst, |u| {
                let ui = u.0;
                if const_val[ui as usize].is_some() { return; }
                if let Some(pos) = active.iter().position(|p| p.dst == ui) {
                    let p = active.swap_remove(pos);
                    inlined[ui as usize] = true;
                    cur_mem |= p.mem_read;
                    cur_depth = cur_depth.max(p.depth);
                    for d in p.deps {
                        if !cur_deps.contains(&d) { cur_deps.push(d); }
                    }
                } else if !cur_deps.contains(&ui) {
                    cur_deps.push(ui);
                }
            });
            if matches!(inst, Inst::Trap { .. }) {
                active.clear();
            } else if matches!(
                inst,
                Inst::Store { .. } | Inst::MemCopy { .. } | Inst::MemZero { .. } | Inst::Call { .. }
                | Inst::CallIndirect { .. } | Inst::ExternCall { .. } | Inst::Runtime { .. }
                | Inst::Load { volatile: true, .. }
            ) {
                active.retain(|p| !p.mem_read);
            }
            for_each_def(inst, |w| active.retain(|p| !p.deps.contains(&w.0)));
            // Fuse adjacent Alloc -> Copy chain so the fresh owner gets `uint8_t *restrict` (not Realloc, which may alias `p`).
            if let Inst::Runtime { dst: Some(d), func: RuntimeFn::Alloc, .. } = inst {
                let mut cur = *d;
                let mut j = ii + 1;
                while defs[cur.0 as usize] == 1 && uses[cur.0 as usize] == 1 && !is_param[cur.0 as usize] && j < bb.insts.len() {
                    if let Inst::Copy(nx, src) = bb.insts[j]
                        && src == cur && nx != cur && !is_param[nx.0 as usize]
                        && defs[nx.0 as usize] == 1 && uses[nx.0 as usize] > 0
                        && !cur_deps.contains(&nx.0)
                    {
                        inlined[cur.0 as usize] = true;
                        cur = nx;
                        j += 1;
                    } else {
                        break;
                    }
                }
                if j > ii + 1 { skip_chain_end = j; }
                alloc_dests.push(cur.0);
                continue;
            }
            if ii < skip_chain_end { continue; }
            let defer = match inst {
                Inst::Copy(d, _) | Inst::GlobalAddr(d, _) | Inst::GlobalDataAddr(d, _)
                | Inst::StackAddr(d, _) | Inst::Bin { dst: d, .. } | Inst::Un { dst: d, .. } => Some(*d),
                Inst::Load { dst, volatile: false, .. } => Some(*dst),
                _ => None,
            };
            if let Some(d) = defer {
                let di = d.0 as usize;
                // Cap tree depth at 12 to stay far below Clang's `-fbracket-depth=256`.
                if !is_param[di] && defs[di] == 1 && uses[di] == 1 && const_val[di].is_none()
                    && !cur_deps.contains(&d.0) && cur_depth < 12 && cur_deps.len() <= 8
                {
                    active.push(Pending { dst: d.0, deps: cur_deps, mem_read: cur_mem, depth: cur_depth + 1 });
                }
            }
        }
        if !matches!(bb.term, Term::Branch { then_bb, else_bb, .. } if then_bb == else_bb) {
            for_each_term_use(&bb.term, |u| {
                if let Some(pos) = active.iter().position(|p| p.dst == u.0) {
                    active.swap_remove(pos);
                    inlined[u.0 as usize] = true;
                }
            });
        }
    }
    (inlined, alloc_dests)
}

pub(crate) fn analyze_fn(f: &MirFn, f_ptr_params: &[bool]) -> FnInfo {
    let n = f.locals as usize;
    let (mut is_param, mut defs, mut uses) = (vec![false; n], Vec::new(), vec![0u32; n]);
    count_defs(f, &mut defs);
    for &p in &f.params { is_param[p.0 as usize] = true; }
    let mut label_used = vec![false; f.blocks.len()];
    for (bi, bb) in f.blocks.iter().enumerate() {
        for inst in &bb.insts { for_each_use(inst, |u| uses[u.0 as usize] += 1); }
        for_each_term_use(&bb.term, |u| uses[u.0 as usize] += 1);
        let next = f.blocks.get(bi + 1).map_or(u32::MAX, |b| b.id.0);
        match bb.term {
            Term::Jump(t) if t.0 != next => label_used[t.0 as usize] = true,
            Term::Branch { then_bb, else_bb, .. } if then_bb == else_bb => {
                if then_bb.0 != next { label_used[then_bb.0 as usize] = true; }
            }
            Term::Branch { then_bb, else_bb, .. } => {
                let (_, _, tgt, fall) = branch_layout(f, bi, then_bb, else_bb);
                label_used[tgt as usize] = true;
                if let Some(fb) = fall { label_used[fb as usize] = true; }
            }
            _ => {}
        }
    }
    let mut const_val = vec![None; n];
    for inst in f.blocks.iter().flat_map(|b| &b.insts) {
        if let Inst::Const(d, v) = *inst && !is_param[d.0 as usize] && defs[d.0 as usize] == 1 {
            const_val[d.0 as usize] = Some(v);
        }
    }
    let hints = compute_hints(f);
    let mut kind = compute_kinds(f, f_ptr_params, &hints);
    let (inlined, alloc_dests) = compute_inline(f, &is_param, &defs, &uses, &const_val);
    for ad in alloc_dests {
        let i = ad as usize;
        if kind[i] == LK::Ptr && defs[i] == 1 && !is_param[i] && !inlined[i] {
            kind[i] = LK::PtrRestrict;
        }
    }
    FnInfo { is_param, uses, const_val, inlined, kind, label_used }
}

pub(crate) fn is_self_recursive(f: &MirFn) -> bool {
    f.blocks.iter().flat_map(|b| &b.insts).any(|i| matches!(i, Inst::Call { func, .. } if *func == f.id))
}

fn is_cold_bb(bb: &BasicBlock) -> bool {
    if matches!(bb.insts.first(), Some(Inst::Trap { .. })) || matches!(bb.term, Term::Unreachable) {
        return true;
    }
    if let Term::Return { err: Some(e), .. } = bb.term && bb.insts.len() <= 2 {
        return !bb.insts.iter().any(|i| matches!(i, Inst::Const(c, 0) if *c == e));
    }
    false
}

pub(crate) fn branch_layout(f: &MirFn, bi: usize, then_bb: BlockId, else_bb: BlockId) -> (bool, bool, u32, Option<u32>) {
    let next = f.blocks.get(bi + 1).map_or(u32::MAX, |b| b.id.0);
    let (tb, eb) = (then_bb.0, else_bb.0);
    let (tc, ec) = (is_cold_bb(&f.blocks[tb as usize]), is_cold_bb(&f.blocks[eb as usize]));
    let flip = if tc != ec { ec } else { tb == next && eb != next };
    let (tgt, fall, unlikely) = if flip { (eb, tb, ec && !tc) } else { (tb, eb, tc && !ec) };
    (flip, unlikely, tgt, (fall != next).then_some(fall))
}
