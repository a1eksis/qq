use super::opt_loop::{LoopScratch, cfg_simplify, count_uses, hoist_loop_consts, prune_blocks, tail_rec_elim};
use crate::mir::{BasicBlock, BlockId, Inst, Local, MBinOp, MUnOp, MirFn, MirProgram, Term, count_defs, for_each_def, for_each_def_mut, for_each_term_use_mut, for_each_use_mut};

/// Evaluates a binary MIR operation on raw 64-bit register patterns.
/// Returns `None` only on integer division or remainder by zero.
#[allow(clippy::float_cmp)]
pub fn eval_bin(op: MBinOp, a: u64, b: u64) -> Option<u64> {
    use MBinOp as B;
    let f32b = |x: u64| f32::from_bits(x as u32);
    let f64b = f64::from_bits;
    let s = (b & 63) as u32;
    Some(match op {
        B::Add => a.wrapping_add(b), B::Sub => a.wrapping_sub(b), B::Mul => a.wrapping_mul(b),
        B::UDiv => a.checked_div(b)?, B::URem => a.checked_rem(b)?,
        B::SDiv => (a as i64).wrapping_div((b != 0).then_some(b as i64)?) as u64,
        B::SRem => (a as i64).wrapping_rem((b != 0).then_some(b as i64)?) as u64,
        B::And => a & b, B::Or => a | b, B::Xor => a ^ b,
        B::Shl => a.wrapping_shl(s), B::ShrU => a.wrapping_shr(s), B::ShrS => (a as i64).wrapping_shr(s) as u64,
        B::Eq => u64::from(a == b), B::Ne => u64::from(a != b),
        B::LtU => u64::from(a < b), B::LeU => u64::from(a <= b), B::GtU => u64::from(a > b), B::GeU => u64::from(a >= b),
        B::LtS => u64::from((a as i64) < (b as i64)), B::LeS => u64::from((a as i64) <= (b as i64)),
        B::GtS => u64::from((a as i64) > (b as i64)), B::GeS => u64::from((a as i64) >= (b as i64)),
        B::MinU => a.min(b), B::MaxU => a.max(b),
        B::MinS => (a as i64).min(b as i64) as u64, B::MaxS => (a as i64).max(b as i64) as u64,
        B::FAdd32 => u64::from((f32b(a) + f32b(b)).to_bits()), B::FSub32 => u64::from((f32b(a) - f32b(b)).to_bits()),
        B::FMul32 => u64::from((f32b(a) * f32b(b)).to_bits()), B::FDiv32 => u64::from((f32b(a) / f32b(b)).to_bits()),
        B::FEq32 => u64::from(f32b(a) == f32b(b)), B::FNe32 => u64::from(f32b(a) != f32b(b)),
        B::FLt32 => u64::from(f32b(a) < f32b(b)), B::FLe32 => u64::from(f32b(a) <= f32b(b)),
        B::FGt32 => u64::from(f32b(a) > f32b(b)), B::FGe32 => u64::from(f32b(a) >= f32b(b)),
        B::FAdd64 => (f64b(a) + f64b(b)).to_bits(), B::FSub64 => (f64b(a) - f64b(b)).to_bits(),
        B::FMul64 => (f64b(a) * f64b(b)).to_bits(), B::FDiv64 => (f64b(a) / f64b(b)).to_bits(),
        B::FEq64 => u64::from(f64b(a) == f64b(b)), B::FNe64 => u64::from(f64b(a) != f64b(b)),
        B::FLt64 => u64::from(f64b(a) < f64b(b)), B::FLe64 => u64::from(f64b(a) <= f64b(b)),
        B::FGt64 => u64::from(f64b(a) > f64b(b)), B::FGe64 => u64::from(f64b(a) >= f64b(b)),
    })
}

/// Evaluates a unary or conversion MIR operation on a raw 64-bit register pattern.
pub fn eval_un(op: MUnOp, a: u64) -> u64 {
    use MUnOp as U;
    match op {
        U::Neg => a.wrapping_neg(), U::BitNot => !a,
        U::Sext8 => a as i8 as i64 as u64, U::Sext16 => a as i16 as i64 as u64, U::Sext32 => a as i32 as i64 as u64,
        U::Zext8 => a & 0xff, U::Zext16 => a & 0xffff, U::Zext32 => a & 0xffff_ffff,
        U::FNeg32 => u64::from((-f32::from_bits(a as u32)).to_bits()), U::FNeg64 => (-f64::from_bits(a)).to_bits(),
        U::I64ToF64 => (a as i64 as f64).to_bits(), U::U64ToF64 => (a as f64).to_bits(),
        U::I64ToF32 => u64::from((a as i64 as f32).to_bits()), U::U64ToF32 => u64::from((a as f32).to_bits()),
        U::F64ToI64 => f64::from_bits(a) as i64 as u64, U::F64ToU64 => f64::from_bits(a) as u64,
        U::F32ToI64 => f32::from_bits(a as u32) as i64 as u64, U::F32ToU64 => f32::from_bits(a as u32) as u64,
        U::F32ToF64 => f64::from(f32::from_bits(a as u32)).to_bits(),
        U::F64ToF32 => u64::from((f64::from_bits(a) as f32).to_bits()),
    }
}

pub fn optimize(prog: &mut MirProgram) {
    optimize_live(prog, None);
}

pub(crate) fn optimize_live(prog: &mut MirProgram, live: Option<&[bool]>) {
    // Each debug frame must retain its original caller, including recursive calls.
    let preserve_frames = prog.symbols.is_some();
    if !preserve_frames && prog.fns.len() > 1 {
        inline_all(prog, live);
    }
    let (mut env, mut ls) = (BlockEnv::default(), LoopScratch::default());
    let (mut uses, mut defs, mut scratch) = (Vec::new(), Vec::new(), Vec::new());
    for (i, f) in prog.fns.iter_mut().enumerate() {
        if live.is_some_and(|mask| !mask[i]) { continue; }
        for iter in 0..2 {
            let c1 = fold_fn(f, &mut env, &mut defs, &mut scratch);
            let c3 = dce_and_coalesce(f, &mut uses, &mut ls, iter == 0 || c1);
            let c4 = cfg_simplify(f, &mut ls);
            if !(c1 || c3 || c4) { break; }
        }
        if !preserve_frames && tail_rec_elim(f, &mut uses) {
            let c1 = fold_fn(f, &mut env, &mut defs, &mut scratch);
            let _ = dce_and_coalesce(f, &mut uses, &mut ls, c1);
            let _ = cfg_simplify(f, &mut ls);
        }
        hoist_loop_consts(f, &mut defs, &mut ls);
        compact_locals(f, &mut defs);
    }
}

impl MirFn {
    // The native test driver supplies the thread key in place of the SDK fallback.
    pub(crate) const TEST_THREAD: &'static str = "$qq_test_thread";
}

fn is_inline_candidate(f: &MirFn) -> bool {
    !f.fallible && f.frame_size == 0 && matches!(f.blocks.len(), 1..=3)
        && f.name != MirFn::TEST_THREAD && !crate::backend::c11::is_capture_proc(f)
        && f.blocks.iter().map(|b| b.insts.len()).sum::<usize>() <= 24
        && f.blocks.iter().flat_map(|b| &b.insts).all(|i| {
            !matches!(i, Inst::StackAddr(..)) && !matches!(i, Inst::Call { func, .. } if *func == f.id)
        })
}

fn borrow_pair(fns: &mut [MirFn], ci: usize, fi: usize) -> (&mut MirFn, &MirFn) {
    if ci < fi { let (l, r) = fns.split_at_mut(fi); (&mut l[ci], &r[0]) }
    else { let (l, r) = fns.split_at_mut(ci); (&mut r[0], &l[fi]) }
}

fn append_callee_blocks(caller: &mut MirFn, callee: &MirFn, base_loc: u32, base_bb: u32, cont_bb: BlockId, dst: Option<Local>) {
    for cb in &callee.blocks {
        let mut insts = Vec::with_capacity(cb.insts.len() + 1);
        clone_shifted(&cb.insts, base_loc, &mut insts);
        let term = match cb.term {
            Term::Jump(t) => Term::Jump(BlockId(base_bb + t.0)),
            Term::Branch { cond, then_bb, else_bb } => Term::Branch {
                cond: Local(cond.0 + base_loc),
                then_bb: BlockId(base_bb + then_bb.0),
                else_bb: BlockId(base_bb + else_bb.0),
            },
            Term::Return { val, .. } => {
                if let (Some(d), Some(rv)) = (dst, val) { insts.push(Inst::Copy(d, Local(rv.0 + base_loc))); }
                Term::Jump(cont_bb)
            }
            Term::Unreachable => Term::Unreachable,
        };
        caller.blocks.push(BasicBlock { id: BlockId(base_bb + cb.id.0), insts, term });
    }
}

fn inline_all(prog: &mut MirProgram, live: Option<&[bool]>) {
    let nfns = prog.fns.len();
    let mut blocked: Vec<bool> = prog.fns.iter().map(|f| !is_inline_candidate(f)).collect();
    for fid in prog.main_fn.into_iter().chain(prog.init_fn).chain(prog.tests.iter().map(|t| t.1)) {
        if let Some(s) = blocked.get_mut(fid.0 as usize) { *s = true; }
    }
    let mut active = live.map_or_else(|| vec![true; nfns], <[bool]>::to_vec);
    let mut next_active = vec![false; nfns];
    let mut work = Vec::new();
    for round in 0..2 {
        next_active.fill(false);
        let mut any = false;
        for ci in 0..nfns {
            if !active[ci] || prog.fns[ci].blocks.len() > 512 { continue; }
            work.clear();
            work.extend(0..prog.fns[ci].blocks.len());
            let (mut inlines, mut fn_changed) = (0usize, false);
            while let Some(bi) = work.pop() {
                if inlines >= 32 || prog.fns[ci].blocks.len() > 512 { break; }
                let insts = &prog.fns[ci].blocks[bi].insts;
                if insts.len() > 2048 || !insts.iter().any(|i| matches!(i, Inst::Call { err: None, func, args, .. }
                    if (func.0 as usize) != ci && blocked.get(func.0 as usize) == Some(&false)
                        && args.len() == prog.fns[func.0 as usize].params.len()))
                { continue; }
                let orig = std::mem::take(&mut prog.fns[ci].blocks[bi].insts);
                let (mut out, mut it, mut split) = (Vec::with_capacity(orig.len() + 32), orig.into_iter(), false);
                while let Some(inst) = it.next() {
                    let Inst::Call { dst, err: None, func, args } = inst else { out.push(inst); continue; };
                    let fi = func.0 as usize;
                    if inlines >= 32 || prog.fns[ci].blocks.len() > 512 || fi == ci
                        || blocked.get(fi) != Some(&false) || args.len() != prog.fns[fi].params.len()
                    { out.push(Inst::Call { dst, err: None, func, args }); continue; }
                    let (caller, callee) = borrow_pair(&mut prog.fns, ci, fi);
                    let base_loc = caller.locals;
                    caller.locals += callee.locals;
                    out.extend(callee.params.iter().zip(&args).map(|(&p, &a)| Inst::Copy(Local(p.0 + base_loc), a)));
                    inlines += 1; fn_changed = true;
                    if callee.blocks.len() == 1 && let Term::Return { val, .. } = callee.blocks[0].term {
                        clone_shifted(&callee.blocks[0].insts, base_loc, &mut out);
                        if let (Some(d), Some(rv)) = (dst, val) { out.push(Inst::Copy(d, Local(rv.0 + base_loc))); }
                        continue;
                    }
                    let base_bb = caller.blocks.len() as u32;
                    let cont_bb = BlockId(base_bb + callee.blocks.len() as u32);
                    let orig_term = std::mem::replace(&mut caller.blocks[bi].term, Term::Jump(BlockId(base_bb)));
                    caller.blocks[bi].insts = std::mem::take(&mut out);
                    append_callee_blocks(caller, callee, base_loc, base_bb, cont_bb, dst);
                    caller.blocks.push(BasicBlock { id: cont_bb, insts: it.collect(), term: orig_term });
                    work.push(cont_bb.0 as usize);
                    split = true;
                    break;
                }
                if !split { prog.fns[ci].blocks[bi].insts = out; }
            }
            if fn_changed {
                (any, next_active[ci]) = (true, true);
                if !blocked[ci] && !is_inline_candidate(&prog.fns[ci]) { blocked[ci] = true; }
            }
        }
        if !any || round == 1 { break; }
        std::mem::swap(&mut active, &mut next_active);
    }
}

fn clone_shifted(insts: &[Inst], base: u32, out: &mut Vec<Inst>) {
    out.extend(insts.iter().map(|i| { let mut c = i.clone(); visit_inst_locals(&mut c, |l| l.0 += base); c }));
}

enum Reduced {
    None,
    Const(u64),
    Copy(Local),
    BinImm(MBinOp, Local, u64),
}

fn reduce_bin(op: MBinOp, a: Local, b: Local, av: Option<u64>, bv: Option<u64>) -> Reduced {
    use MBinOp as B;
    if a == b {
        return match op {
            B::Sub | B::Xor | B::Ne | B::LtU | B::GtU | B::LtS | B::GtS => Reduced::Const(0),
            B::Eq | B::LeU | B::GeU | B::LeS | B::GeS => Reduced::Const(1),
            B::Add => Reduced::BinImm(B::Shl, a, 1),
            B::And | B::Or | B::MinU | B::MaxU | B::MinS | B::MaxS => Reduced::Copy(a),
            _ => Reduced::None,
        };
    }
    if let Some(c) = bv {
        match op {
            B::Add | B::Sub | B::Or | B::Xor | B::Shl | B::ShrU | B::ShrS if c == 0 => return Reduced::Copy(a),
            B::Mul | B::And | B::LtU if c == 0 => return Reduced::Const(0),
            B::GeU if c == 0 => return Reduced::Const(1),
            B::LeU if c == u64::MAX => return Reduced::Const(1),
            B::GtU if c == u64::MAX => return Reduced::Const(0),
            B::Mul | B::UDiv | B::SDiv if c == 1 => return Reduced::Copy(a),
            B::URem | B::SRem if c == 1 => return Reduced::Const(0),
            B::Mul if c.is_power_of_two() => return Reduced::BinImm(B::Shl, a, u64::from(c.trailing_zeros())),
            B::UDiv if c.is_power_of_two() => return Reduced::BinImm(B::ShrU, a, u64::from(c.trailing_zeros())),
            B::URem if c.is_power_of_two() => return Reduced::BinImm(B::And, a, c - 1),
            _ => {}
        }
    }
    if let Some(c) = av {
        match op {
            B::Add | B::Or | B::Xor if c == 0 => return Reduced::Copy(b),
            B::Mul | B::And | B::GtU if c == 0 => return Reduced::Const(0),
            B::LeU if c == 0 => return Reduced::Const(1),
            B::GeU if c == u64::MAX => return Reduced::Const(1),
            B::LtU if c == u64::MAX => return Reduced::Const(0),
            B::Mul if c == 1 => return Reduced::Copy(b),
            B::Mul if c.is_power_of_two() => return Reduced::BinImm(B::Shl, b, u64::from(c.trailing_zeros())),
            _ => {}
        }
    }
    Reduced::None
}

#[derive(Default)]
struct BlockEnv {
    epoch: u32,
    glob_epoch: u32,
    c_epoch: Vec<u32>,
    c_val: Vec<u64>,
    g_epoch: Vec<u32>,
    g_val: Vec<u64>,
    k_epoch: Vec<u32>,
    copy_of: Vec<u32>,
    src_epoch: Vec<u32>,
    src_head: Vec<u32>,
    copy_nodes: Vec<(u32, u32)>,
}

impl BlockEnv {
    fn ensure(&mut self, n: usize) {
        if n > self.c_epoch.len() {
            let cap = n.next_power_of_two().max(64);
            self.c_epoch.resize(cap, 0); self.c_val.resize(cap, 0);
            self.g_epoch.resize(cap, 0); self.g_val.resize(cap, 0);
            self.k_epoch.resize(cap, 0); self.copy_of.resize(cap, 0);
            self.src_epoch.resize(cap, 0); self.src_head.resize(cap, 0);
        }
    }
    fn reset_block(&mut self, n: usize) {
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.c_epoch.fill(0); self.k_epoch.fill(0); self.src_epoch.fill(0);
            self.epoch = 1;
        }
        self.ensure(n);
        self.copy_nodes.clear();
    }
    fn reset_global(&mut self) {
        self.glob_epoch = self.glob_epoch.wrapping_add(1);
        if self.glob_epoch == 0 { self.g_epoch.fill(0); self.glob_epoch = 1; }
    }
    fn set_const(&mut self, d: Local, v: u64) { self.c_epoch[d.0 as usize] = self.epoch; self.c_val[d.0 as usize] = v; }
    fn set_global(&mut self, d: Local, v: u64) { self.g_epoch[d.0 as usize] = self.glob_epoch; self.g_val[d.0 as usize] = v; }
    fn get_const(&self, l: Local, ug: bool) -> Option<u64> {
        let i = l.0 as usize;
        if self.c_epoch[i] == self.epoch { Some(self.c_val[i]) }
        else if ug && self.g_epoch[i] == self.glob_epoch { Some(self.g_val[i]) }
        else { None }
    }
    fn get_copy(&self, l: Local) -> Option<Local> {
        (self.k_epoch[l.0 as usize] == self.epoch).then(|| Local(self.copy_of[l.0 as usize]))
    }
    fn invalidate(&mut self, d: Local) {
        let (di, dv, ep) = (d.0 as usize, d.0, self.epoch);
        (self.c_epoch[di], self.k_epoch[di]) = (0, 0);
        if self.src_epoch[di] == ep {
            self.src_epoch[di] = 0;
            let mut cur = self.src_head[di];
            while cur != u32::MAX {
                let (k, nxt) = self.copy_nodes[cur as usize];
                let ki = k as usize;
                if self.k_epoch[ki] == ep && self.copy_of[ki] == dv { self.k_epoch[ki] = 0; }
                cur = nxt;
            }
        }
    }
    fn emit_const(&mut self, d: Local, v: u64, out: &mut Vec<Inst>) { self.invalidate(d); self.set_const(d, v); out.push(Inst::Const(d, v)); }
    fn emit_copy(&mut self, d: Local, src: Local, ug: bool, out: &mut Vec<Inst>) -> bool {
        if let Some(v) = self.get_const(src, ug) {
            self.emit_const(d, v, out);
            true
        } else if d != src {
            self.invalidate(d);
            let (di, si, ep) = (d.0 as usize, src.0 as usize, self.epoch);
            (self.k_epoch[di], self.copy_of[di]) = (ep, src.0);
            let prev = if self.src_epoch[si] == ep { self.src_head[si] } else { self.src_epoch[si] = ep; u32::MAX };
            self.src_head[si] = self.copy_nodes.len() as u32;
            self.copy_nodes.push((d.0, prev));
            out.push(Inst::Copy(d, src));
            false
        } else {
            true
        }
    }
}

fn fold_fn(f: &mut MirFn, env: &mut BlockEnv, defs: &mut Vec<u32>, out: &mut Vec<Inst>) -> bool {
    let orig_locals = f.locals;
    let seed_global = f.blocks.len() > 1;
    if seed_global { count_defs(f, defs); }
    let mut changed = false;
    for bi in 0..f.blocks.len() {
        let ug = bi > 0 && seed_global;
        env.reset_block(f.locals as usize);
        let bb = &mut f.blocks[bi];
        let old_len = bb.insts.len();
        out.clear();
        out.reserve(old_len);
        let mut trapped = false;
        for (ii, mut inst) in bb.insts.drain(..).enumerate() {
            for_each_use_mut(&mut inst, |l| if let Some(s) = env.get_copy(*l) { *l = s; changed = true; });
            match inst {
                Inst::Const(d, v) => env.emit_const(d, v, out),
                Inst::Copy(d, a) => changed |= env.emit_copy(d, a, ug, out),
                Inst::Bin { dst, op, a, b } => {
                    let (av, bv) = (env.get_const(a, ug), env.get_const(b, ug));
                    if let (Some(x), Some(y)) = (av, bv) && let Some(r) = eval_bin(op, x, y) {
                        env.emit_const(dst, r, out); changed = true;
                    } else {
                        match reduce_bin(op, a, b, av, bv) {
                            Reduced::Const(r) => { env.emit_const(dst, r, out); changed = true; }
                            Reduced::Copy(src) => { let _ = env.emit_copy(dst, src, ug, out); changed = true; }
                            Reduced::BinImm(nop, x, imm) => {
                                let k = Local(f.locals);
                                f.locals += 1;
                                env.ensure(f.locals as usize);
                                env.set_const(k, imm);
                                out.push(Inst::Const(k, imm));
                                env.invalidate(dst);
                                out.push(Inst::Bin { dst, op: nop, a: x, b: k });
                                changed = true;
                            }
                            Reduced::None => { env.invalidate(dst); out.push(Inst::Bin { dst, op, a, b }); }
                        }
                    }
                }
                Inst::Un { dst, op, a } => match env.get_const(a, ug) {
                    Some(av) => { env.emit_const(dst, eval_un(op, av), out); changed = true; }
                    None => { env.invalidate(dst); out.push(Inst::Un { dst, op, a }); }
                },
                Inst::Trap { .. } => {
                    out.push(inst);
                    if ii + 1 < old_len || !matches!(bb.term, Term::Unreachable) { bb.term = Term::Unreachable; changed = true; }
                    trapped = true;
                    break;
                }
                other => { for_each_def(&other, |d| env.invalidate(d)); out.push(other); }
            }
        }
        bb.insts.append(out);
        if !trapped {
            for_each_term_use_mut(&mut bb.term, |l| if let Some(s) = env.get_copy(*l) { *l = s; changed = true; });
            if let Term::Branch { cond, then_bb, else_bb } = bb.term {
                if let Some(cv) = env.get_const(cond, ug) { bb.term = Term::Jump(if cv != 0 { then_bb } else { else_bb }); changed = true; }
                else if then_bb == else_bb { bb.term = Term::Jump(then_bb); changed = true; }
            }
        }
        if bi == 0 && seed_global {
            env.reset_global();
            for inst in &f.blocks[0].insts {
                if let Inst::Const(d, v) = *inst && d.0 < orig_locals && defs[d.0 as usize] == 1 {
                    env.set_global(d, v);
                }
            }
        }
    }
    changed
}

fn pure_dst(inst: &Inst) -> Option<Local> {
    match *inst {
        Inst::Const(d, _) | Inst::Copy(d, _) | Inst::GlobalAddr(d, _) | Inst::GlobalDataAddr(d, _)
        | Inst::StackAddr(d, _) | Inst::FnAddr(d, _) | Inst::Bin { dst: d, .. }
        | Inst::Un { dst: d, .. } | Inst::Load { dst: d, volatile: false, .. } => Some(d),
        _ => None,
    }
}

fn single_dst_mut(inst: &mut Inst, forbid: Local, want: Local) -> Option<&mut Local> {
    match inst {
        Inst::Const(d, _) | Inst::Copy(d, _) | Inst::GlobalAddr(d, _) | Inst::GlobalDataAddr(d, _)
        | Inst::StackAddr(d, _) | Inst::FnAddr(d, _) | Inst::Bin { dst: d, .. } | Inst::Un { dst: d, .. }
        | Inst::Load { dst: d, .. } | Inst::CallIndirect { dst: Some(d), .. } | Inst::ExternCall { dst: Some(d), .. }
        | Inst::Runtime { dst: Some(d), .. } => (*d == want).then_some(d),
        Inst::Call { dst: Some(d), err, .. } => (*d == want && *err != Some(forbid) && *err != Some(want)).then_some(d),
        _ => None,
    }
}

fn dce_and_coalesce(f: &mut MirFn, uses: &mut Vec<u32>, ls: &mut LoopScratch, prune: bool) -> bool {
    let mut changed = prune && prune_blocks(f, ls);
    loop {
        count_uses(f, uses);
        let mut hit = false;
        for bb in &mut f.blocks {
            let before = bb.insts.len();
            bb.insts.retain(|i| pure_dst(i).is_none_or(|d| uses[d.0 as usize] != 0));
            hit |= bb.insts.len() != before;
        }
        changed |= hit;
        if !hit { break; }
    }
    for bb in &mut f.blocks {
        let mut w = 0usize;
        for i in 0..bb.insts.len() {
            if let Inst::Copy(x, r) = bb.insts[i]
                && x != r
                && uses[r.0 as usize] == 1
                && w > 0
                && let Some(d) = single_dst_mut(&mut bb.insts[w - 1], x, r)
            {
                *d = x;
                uses[r.0 as usize] = 0;
                if matches!(bb.insts[w - 1], Inst::Copy(pd, pa) if pd == pa) {
                    uses[x.0 as usize] = uses[x.0 as usize].saturating_sub(1);
                    w -= 1;
                }
                changed = true;
                continue;
            }
            if w != i { bb.insts.swap(w, i); }
            w += 1;
        }
        bb.insts.truncate(w);
    }
    changed
}

fn compact_locals(f: &mut MirFn, remap: &mut Vec<u32>) {
    remap.clear();
    remap.resize(f.locals as usize, u32::MAX);
    let mut next = 0u32;
    let mut map = |l: &mut Local| {
        let slot = &mut remap[l.0 as usize];
        if *slot == u32::MAX { *slot = next; next += 1; }
        l.0 = *slot;
    };
    f.params.iter_mut().for_each(&mut map);
    for bb in &mut f.blocks {
        bb.insts.iter_mut().for_each(|i| visit_inst_locals(i, &mut map));
        for_each_term_use_mut(&mut bb.term, &mut map);
    }
    f.locals = next;
}

fn visit_inst_locals(inst: &mut Inst, mut f: impl FnMut(&mut Local)) { for_each_def_mut(inst, &mut f); for_each_use_mut(inst, f); }
