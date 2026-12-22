use crate::mir::{
    Inst, Local, MBinOp, MirFn, MirProgram, RuntimeFn, count_defs, for_each_term_use, for_each_use,
};

/// Identify non-address-taken parameters used exclusively as dereferenced pointer bases (keeps `uint8_t *` provenance).
pub(super) fn compute_ptr_params(prog: &MirProgram, live: &[bool]) -> Vec<Vec<bool>> {
    let mut addr_taken = vec![false; prog.fns.len()];
    for &fid in &prog.addr_taken_fns {
        if let Some(slot) = addr_taken.get_mut(fid.0 as usize) { *slot = true; }
    }
    let mut out: Vec<Vec<bool>> = prog.fns.iter().map(|f| vec![false; f.params.len()]).collect();
    let mut defs = Vec::new();
    for _ in 0..4 {
        let mut changed = false;
        for (fi, f) in prog.fns.iter().enumerate() {
            if !live[fi] || addr_taken[fi] || f.params.is_empty() { continue; }
            count_defs(f, &mut defs);
            for (pi, &p) in f.params.iter().enumerate() {
                if !out[fi][pi] && defs[p.0 as usize] == 1 && is_ptr_param(f, fi, pi, p, &defs, &out) {
                    out[fi][pi] = true;
                    changed = true;
                }
            }
        }
        if !changed { break; }
    }
    out
}

fn is_ptr_param(f: &MirFn, fi: usize, pi: usize, p: Local, defs: &[u32], known: &[Vec<bool>]) -> bool {
    let mut derived = vec![false; f.locals as usize];
    derived[p.0 as usize] = true;
    let mut bad = false;
    let mut deref = false;
    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                Inst::Load { addr, .. } if *addr == p => deref = true,
                Inst::Store { addr, val, .. } => {
                    if *addr == p { deref = true; }
                    if *val == p { bad = true; }
                }
                Inst::MemCopy { dst, src, len } => {
                    if *dst == p || *src == p { deref = true; }
                    if *len == p { bad = true; }
                }
                Inst::MemZero { dst, len } => {
                    if *dst == p { deref = true; }
                    if *len == p { bad = true; }
                }
                Inst::Runtime { func: RuntimeFn::Free | RuntimeFn::Realloc, args, .. } => {
                    if args.first() == Some(&p) { deref = true; }
                    if args.iter().skip(1).any(|&a| a == p) { bad = true; }
                }
                // MIR always puts the pointer base on the LHS of Add/Sub (avoids promoting byte indices).
                Inst::Bin { dst, op: MBinOp::Add | MBinOp::Sub, a, b } if *a == p && *b != p => {
                    derived[dst.0 as usize] = true;
                }
                Inst::Call { func, args, .. } if args.contains(&p) => {
                    for (ai, &a) in args.iter().enumerate() {
                        if a == p {
                            if func.0 as usize == fi && ai == pi { continue; }
                            if known.get(func.0 as usize).and_then(|v| v.get(ai)) == Some(&true) { deref = true; }
                            else { bad = true; }
                        }
                    }
                }
                Inst::Copy(d, a) if *a == p && defs[d.0 as usize] == 1 => {
                    derived[d.0 as usize] = true;
                }
                _ => for_each_use(inst, |u| if u == p { bad = true; }),
            }
            if bad { return false; }
        }
        for_each_term_use(&bb.term, |u| if u == p { bad = true; });
        if bad { return false; }
    }
    if deref { return true; }
    for _ in 0..3 {
        let mut changed = false;
        for inst in f.blocks.iter().flat_map(|b| &b.insts) {
            match inst {
                Inst::Copy(d, a) | Inst::Bin { dst: d, op: MBinOp::Add | MBinOp::Sub, a, .. }
                    if derived[a.0 as usize] && !derived[d.0 as usize] =>
                {
                    derived[d.0 as usize] = true;
                    changed = true;
                }
                _ => {}
            }
        }
        if !changed { break; }
    }
    f.blocks.iter().flat_map(|b| &b.insts).any(|inst| match inst {
        Inst::Load { addr, .. } | Inst::Store { addr, .. } => derived[addr.0 as usize],
        Inst::MemCopy { dst, src, .. } => derived[dst.0 as usize] || derived[src.0 as usize],
        Inst::MemZero { dst, .. } => derived[dst.0 as usize],
        Inst::Runtime { func: RuntimeFn::Free | RuntimeFn::Realloc, args, .. } => {
            args.first().is_some_and(|a| derived[a.0 as usize])
        }
        _ => false,
    })
}
