//! CFG analysis, unaliased stack-slot tracking, and static trap elimination.

use super::range::{Limits, State, Val};
use crate::mir::{
    BlockId, Inst, Local, MBinOp, MirFn, MirProgram, TRAP_ASSERT, TRAP_BOUNDS, TRAP_DIV0, TRAP_ENS, TRAP_INV,
    TRAP_REQ, Term, count_defs, for_each_def, for_each_term_use, for_each_use,
};
use std::cmp::Reverse;
use std::collections::BinaryHeap;

const MAX_POOL: usize = 16;

#[derive(Clone, Copy)]
struct Budget {
    max_cells: usize, max_blocks: usize, widen_at: u16, stop_tighten: u16,
    force_top_back: u16, force_top_any: u16, max_pt_depth: u8, lim: Limits,
}
impl Budget {
    const FAST: Self = Self {
        max_cells: 48_000, max_blocks: 128, widen_at: 2, stop_tighten: 3, force_top_back: 4, force_top_any: 6,
        max_pt_depth: 4, lim: Limits { rels: 16, conds: 24, slots: 16, steps: 24 },
    };
}

fn is_tracked_trap(code: u32) -> bool {
    matches!(code, TRAP_REQ | TRAP_ENS | TRAP_ASSERT | TRAP_BOUNDS | TRAP_DIV0 | TRAP_INV)
}
#[inline] fn is_elim_code(code: u32) -> bool { matches!(code, TRAP_BOUNDS | TRAP_DIV0 | TRAP_ASSERT | TRAP_ENS | TRAP_INV) }
fn sole_trap(insts: &[Inst]) -> Option<u32> {
    match insts {
        [Inst::Trap { code }] | [Inst::Site { .. }, Inst::Trap { code }] => Some(*code),
        _ => None,
    }
}
fn fn_has_elim_branch(f: &MirFn) -> bool {
    let code_of = |t: BlockId| sole_trap(&f.blocks.get(t.0 as usize)?.insts);
    let tracked = |c: Option<u32>| c.is_some_and(is_tracked_trap);
    f.blocks.iter().any(|bb| match bb.term {
        Term::Branch { then_bb, else_bb, .. } if then_bb != else_bb => {
            let (ct, ce) = (code_of(then_bb), code_of(else_bb));
            (ct.is_some_and(is_elim_code) && !tracked(ce)) || (ce.is_some_and(is_elim_code) && !tracked(ct))
        }
        _ => false,
    })
}

struct Cfg {
    rpo: Vec<usize>, rpo_pos: Vec<u32>, trap_code: Vec<Option<u32>>,
    is_sink: Vec<bool>, pass_through: Vec<bool>, single_entry: Vec<bool>, has_trap: Vec<bool>,
}
fn build_cfg(f: &MirFn) -> Cfg {
    let n = f.blocks.len();
    let has_trap: Vec<bool> = f.blocks.iter().map(|bb| bb.insts.iter().any(|i| matches!(i, Inst::Trap { .. }))).collect();
    let (mut trap_code, mut is_sink) = (vec![None; n], vec![false; n]);
    for (i, bb) in f.blocks.iter().enumerate() {
        if let Some(code) = sole_trap(&bb.insts) { is_sink[i] = true; if is_tracked_trap(code) { trap_code[i] = Some(code); } }
    }
    let (mut rpo, mut rpo_pos) = (Vec::with_capacity(n), vec![u32::MAX; n]);
    let (mut is_hdr, mut pass_through, mut pred_cnt, mut from_pt) = (vec![false; n], vec![false; n], vec![0u16; n], vec![false; n]);
    if n == 0 { return Cfg { rpo, rpo_pos, trap_code, is_sink, pass_through, single_entry: Vec::new(), has_trap }; }
    let (mut vis, mut stack) = (vec![false; n], vec![(0usize, 0u8)]);
    vis[0] = true;
    while let Some((b, idx)) = stack.pop() {
        let succ = if has_trap[b] { None } else { match (&f.blocks[b].term, idx) {
            (Term::Jump(t), 0) => Some(t.0 as usize), (Term::Branch { then_bb, .. }, 0) => Some(then_bb.0 as usize),
            (Term::Branch { else_bb, .. }, 1) => Some(else_bb.0 as usize), _ => None,
        }};
        if let Some(s) = succ { stack.push((b, idx + 1)); if s < n && !vis[s] { vis[s] = true; stack.push((s, 0)); } }
        else { rpo.push(b); }
    }
    rpo.reverse();
    for (i, &b) in rpo.iter().enumerate() { rpo_pos[b] = i as u32; }
    for &b in &rpo {
        if has_trap[b] { continue; }
        let mut add = |s: usize| if s < n {
            pred_cnt[s] = pred_cnt[s].saturating_add(1);
            if rpo_pos[b] >= rpo_pos[s] { is_hdr[s] = true; }
        };
        match f.blocks[b].term {
            Term::Jump(t) => add(t.0 as usize),
            Term::Branch { then_bb, else_bb, .. } => { add(then_bb.0 as usize); add(else_bb.0 as usize); }
            Term::Return { .. } | Term::Unreachable => {}
        }
    }
    for &b in &rpo {
        if b != 0 && !is_hdr[b] && f.blocks[b].insts.is_empty() && let Term::Branch { then_bb, else_bb, .. } = f.blocks[b].term {
            pass_through[b] = true;
            if (then_bb.0 as usize) < n { from_pt[then_bb.0 as usize] = true; }
            if (else_bb.0 as usize) < n { from_pt[else_bb.0 as usize] = true; }
        }
    }
    let single_entry = (0..n).map(|b| !is_hdr[b] && pred_cnt[b] <= 1 && !from_pt[b]).collect();
    Cfg { rpo, rpo_pos, trap_code, is_sink, pass_through, single_entry, has_trap }
}

/// Identifies exact, in-bounds pointers into non-escaping stack slots (unifies repeated `s.len` loads).
#[derive(Default)]
struct StackInfo { slot_off: Vec<Option<u32>>, sconst: Vec<Option<u64>> }
#[derive(Clone, Copy, PartialEq, Eq)]
enum PtrTag { None, Exact(u32, u32), Dirty }
fn merge_tag(tag: &mut [PtrTag], aliased: &mut [bool], d: Local, nt: PtrTag) -> bool {
    let cur = tag[d.0 as usize];
    if cur == nt || nt == PtrTag::None || cur == PtrTag::Dirty { return false; }
    if cur == PtrTag::None { tag[d.0 as usize] = nt; return true; }
    if let PtrTag::Exact(s, _) = cur { aliased[s as usize] = true; }
    if let PtrTag::Exact(s, _) = nt { aliased[s as usize] = true; }
    tag[d.0 as usize] = PtrTag::Dirty; true
}
impl StackInfo {
    fn build(f: &MirFn) -> Self {
        let n_loc = f.locals as usize;
        if n_loc == 0 || f.frame_size == 0 { return Self::default(); }
        let (mut offs, mut has_load) = (Vec::new(), false);
        for bb in &f.blocks {
            for inst in &bb.insts { match inst {
                Inst::StackAddr(_, off) => { if *off >= f.frame_size { return Self::default(); } offs.push(*off); }
                Inst::Load { .. } => has_load = true, _ => {}
            }}
        }
        if offs.is_empty() || !has_load { return Self::default(); }
        offs.sort_unstable(); offs.dedup();
        let bounds: Vec<u32> = (0..offs.len()).map(|i| offs.get(i + 1).copied().unwrap_or(f.frame_size)).collect();
        let (mut defs, mut sconst) = (Vec::new(), vec![None; n_loc]);
        count_defs(f, &mut defs);
        for bb in &f.blocks { for inst in &bb.insts { if let Inst::Const(d, v) = inst && defs[d.0 as usize] == 1 { sconst[d.0 as usize] = Some(*v); } } }
        let (mut tag, mut aliased, mut changed) = (vec![PtrTag::None; n_loc], vec![false; bounds.len()], true);
        while changed {
            changed = false;
            for bb in &f.blocks { for inst in &bb.insts { match inst {
                Inst::StackAddr(d, off) => {
                    let si = offs.binary_search(off).unwrap() as u32;
                    let nt = if defs[d.0 as usize] == 1 { PtrTag::Exact(si, *off) } else { aliased[si as usize] = true; PtrTag::Dirty };
                    changed |= merge_tag(&mut tag, &mut aliased, *d, nt);
                }
                Inst::Copy(d, a) => {
                    let nt = match tag[a.0 as usize] {
                        PtrTag::Exact(si, o) if defs[d.0 as usize] == 1 => PtrTag::Exact(si, o),
                        PtrTag::Exact(si, _) => { aliased[si as usize] = true; PtrTag::Dirty } other => other,
                    };
                    changed |= merge_tag(&mut tag, &mut aliased, *d, nt);
                }
                Inst::Bin { dst, op: MBinOp::Add, a, b } => for (p, q) in [(*a, *b), (*b, *a)] {
                    let nt = match tag[p.0 as usize] {
                        PtrTag::Exact(si, o) => if defs[dst.0 as usize] == 1 && let Some(c) = sconst[q.0 as usize]
                            && let Some(end) = u64::from(o).checked_add(c) && end < u64::from(bounds[si as usize])
                            { PtrTag::Exact(si, end as u32) } else { aliased.fill(true); PtrTag::Dirty },
                        other => other,
                    };
                    changed |= merge_tag(&mut tag, &mut aliased, *dst, nt);
                },
                Inst::Bin { dst, a, b, .. } if tag[a.0 as usize] != PtrTag::None || tag[b.0 as usize] != PtrTag::None => { changed |= merge_tag(&mut tag, &mut aliased, *dst, PtrTag::Dirty); }
                Inst::Un { dst, a, .. } if tag[a.0 as usize] != PtrTag::None => { changed |= merge_tag(&mut tag, &mut aliased, *dst, PtrTag::Dirty); }
                _ => {}
            }}}
        }
        let mark = |l: Local, al: &mut [bool]| if let PtrTag::Exact(si, _) = tag[l.0 as usize] { al[si as usize] = true; };
        let chk_opt = |l: Local, len: Option<u64>, al: &mut [bool]| {
            let PtrTag::Exact(si, o) = tag[l.0 as usize] else { return };
            match len.and_then(|k| u64::from(o).checked_add(k)) {
                Some(end) if end <= u64::from(bounds[si as usize]) => {}
                Some(end) => for (k, &so) in offs.iter().enumerate() { if u64::from(so) < end && u64::from(bounds[k]) > u64::from(o) { al[k] = true; } },
                None => al[si as usize..].fill(true),
            }
        };
        for bb in &f.blocks {
            for inst in &bb.insts { match inst {
                Inst::Copy(..) | Inst::Const(..) | Inst::StackAddr(..) | Inst::GlobalAddr(..) | Inst::GlobalDataAddr(..) | Inst::FnAddr(..) | Inst::Site { .. } | Inst::Trap { .. } => {}
                Inst::Bin { op: MBinOp::Add, dst, a, b } if matches!(tag[dst.0 as usize], PtrTag::Exact(..)) => {
                    if matches!(tag[a.0 as usize], PtrTag::Exact(..)) && matches!(tag[b.0 as usize], PtrTag::Exact(..)) { mark(*a, &mut aliased); mark(*b, &mut aliased); }
                }
                Inst::Load { addr, bytes, .. } => chk_opt(*addr, (*bytes > 0).then_some(u64::from(*bytes)), &mut aliased),
                Inst::Store { addr, val, bytes, .. } => { mark(*val, &mut aliased); chk_opt(*addr, (*bytes > 0).then_some(u64::from(*bytes)), &mut aliased); }
                Inst::MemCopy { dst, src, len } => { mark(*len, &mut aliased); chk_opt(*dst, sconst[len.0 as usize], &mut aliased); chk_opt(*src, sconst[len.0 as usize], &mut aliased); }
                Inst::MemZero { dst, len } => { mark(*len, &mut aliased); chk_opt(*dst, sconst[len.0 as usize], &mut aliased); }
                Inst::Runtime { func: crate::mir::RuntimeFn::Sha256Block, args, .. } => {
                    if let Some(&d) = args.first() { mark(d, &mut aliased); chk_opt(d, Some(32), &mut aliased); }
                    if let Some(&s) = args.get(1) { mark(s, &mut aliased); chk_opt(s, Some(64), &mut aliased); }
                }
                _ => for_each_use(inst, |l| mark(l, &mut aliased)),
            }}
            for_each_term_use(&bb.term, |l| mark(l, &mut aliased));
        }
        let slot_off = tag.into_iter().map(|t| match t { PtrTag::Exact(si, o) if !aliased[si as usize] => Some(o), _ => None }).collect();
        Self { slot_off, sconst }
    }
    #[inline] pub fn off(&self, l: Local) -> Option<u32> { self.slot_off.get(l.0 as usize).copied().flatten() }
    #[inline] pub fn const_u64(&self, l: Local) -> Option<u64> { self.sconst.get(l.0 as usize).copied().flatten() }
}

struct WorkCtx<'a> {
    f: &'a MirFn, cfg: &'a Cfg, n: usize, budget: Budget, pool: &'a mut Vec<State>,
    bb_in: Vec<Option<State>>, branch_live: Vec<[bool; 2]>,
    in_queue: Vec<bool>, visits: Vec<u16>, is_target: Vec<u8>, remaining: usize, work: BinaryHeap<Reverse<(u32, usize)>>,
}
#[inline] fn recycle(pool: &mut Vec<State>, st: State) { if pool.len() < MAX_POOL { pool.push(st); } }
#[inline] fn clone_state(pool: &mut Vec<State>, src: &State) -> State { let mut d = pool.pop().unwrap_or_default(); d.copy_from(src); d }

fn push_edge(ctx: &mut WorkCtx<'_>, src: usize, dst: usize, st: State, depth: u8) {
    if dst >= ctx.n || ctx.cfg.is_sink[dst] { recycle(ctx.pool, st); return; }
    if ctx.cfg.pass_through[dst] && depth < ctx.budget.max_pt_depth && let Term::Branch { cond, then_bb, else_bb } = ctx.f.blocks[dst].term {
        dispatch_branch(ctx, dst, cond.0, then_bb.0 as usize, else_bb.0 as usize, st, depth + 1); return;
    }
    let is_back = ctx.cfg.rpo_pos[src] >= ctx.cfg.rpo_pos[dst];
    let changed = match &mut ctx.bb_in[dst] {
        None => { ctx.bb_in[dst] = Some(st); true }
        Some(cur) => {
            let (v, b) = (ctx.visits[dst], ctx.budget);
            let ch = cur.join_with(&st, is_back && v >= b.widen_at, v >= b.force_top_any || (is_back && v >= b.force_top_back), v < b.stop_tighten, b.lim);
            recycle(ctx.pool, st); ch
        }
    };
    if changed && !ctx.in_queue[dst] { ctx.in_queue[dst] = true; ctx.work.push(Reverse((ctx.cfg.rpo_pos[dst], dst))); }
}
fn check_sink(ctx: &mut WorkCtx<'_>, src: usize, side: usize, st: &State, cond: u32) {
    if ctx.branch_live[src][side] || !st.is_edge_feasible(cond, side == 0, 0) { return; }
    ctx.branch_live[src][side] = true;
    if (ctx.is_target[src] & (1 << side)) != 0 { ctx.remaining = ctx.remaining.saturating_sub(1); }
}
fn dispatch_branch(ctx: &mut WorkCtx<'_>, src: usize, cond: u32, then_bb: usize, else_bb: usize, st: State, depth: u8) {
    let cv = st.vals[cond as usize];
    let (try_t, try_e) = (cv.hi != 0 && then_bb < ctx.n, cv.lo == 0 && else_bb < ctx.n);
    let (sink_t, sink_e) = (try_t && ctx.cfg.is_sink[then_bb], try_e && ctx.cfg.is_sink[else_bb]);
    if sink_t { check_sink(ctx, src, 0, &st, cond); }
    if sink_e { check_sink(ctx, src, 1, &st, cond); }
    if ctx.remaining == 0 { recycle(ctx.pool, st); return; }
    let (go_t, go_e, lim) = (try_t && !sink_t, try_e && !sink_e, ctx.budget.lim);
    let run = |ctx: &mut WorkCtx<'_>, side: usize, dst: usize, mut s: State| {
        if s.refine_branch(cond, side == 0, 0, lim) { ctx.branch_live[src][side] = true; push_edge(ctx, src, dst, s, depth); }
        else { recycle(ctx.pool, s); }
    };
    if go_t && go_e { let e = clone_state(ctx.pool, &st); run(ctx, 0, then_bb, st); if ctx.remaining > 0 { run(ctx, 1, else_bb, e); } else { recycle(ctx.pool, e); } }
    else if go_t { run(ctx, 0, then_bb, st); } else if go_e { run(ctx, 1, else_bb, st); } else { recycle(ctx.pool, st); }
}
fn analyze_fn(f: &MirFn, cfg: &Cfg, stack: &StackInfo, budget: Budget, pool: &mut Vec<State>) -> Vec<[bool; 2]> {
    let (n, n_loc) = (f.blocks.len(), f.locals as usize);
    let (mut is_target, mut remaining) = (vec![0u8; n], 0usize);
    for &b in &cfg.rpo {
        if !cfg.has_trap[b] && let Term::Branch { then_bb, else_bb, .. } = f.blocks[b].term {
            for (side, tb, ob) in [(0u8, then_bb, else_bb), (1u8, else_bb, then_bb)] {
                if is_eliminable(cfg, tb, ob) && cfg.trap_code.get(tb.0 as usize).copied().flatten().is_some_and(is_elim_code) {
                    is_target[b] |= 1 << side; remaining += 1;
                }
            }
        }
    }
    if remaining == 0 { return vec![[false; 2]; n]; }
    let mut entry = pool.pop().unwrap_or_default();
    entry.reset(n_loc);
    let mut ctx = WorkCtx {
        f, cfg, n, budget, pool, bb_in: vec![None; n], branch_live: vec![[false; 2]; n],
        in_queue: vec![false; n], visits: vec![0; n], is_target, remaining, work: BinaryHeap::new(),
    };
    (ctx.in_queue[0], ctx.bb_in[0]) = (true, Some(entry));
    ctx.work.push(Reverse((0, 0)));
    let lim = budget.lim;
    while ctx.remaining > 0 && let Some(Reverse((_, b))) = ctx.work.pop() {
        ctx.in_queue[b] = false; ctx.visits[b] = ctx.visits[b].saturating_add(1);
        let mut st = if cfg.single_entry[b] { let Some(s) = ctx.bb_in[b].take() else { continue }; s }
        else { let Some(s) = ctx.bb_in[b].as_ref() else { continue }; clone_state(ctx.pool, s) };
        let mut trapped = false;
        for inst in &f.blocks[b].insts { match inst {
            Inst::Const(d, v) => st.set_val(d.0, Val::exact(*v)),
            Inst::Copy(d, a) => st.copy(d.0, a.0, lim),
            Inst::Bin { dst, op, a, b: rhs } => st.apply_bin(dst.0, *op, a.0, rhs.0, lim),
            Inst::Un { dst, op, a } => st.apply_un(dst.0, *op, a.0, lim),
            Inst::Load { dst, addr, bytes, volatile } => st.load_slot(dst.0, stack.off(*addr), *bytes, *volatile, lim),
            Inst::Store { addr, val, bytes, volatile } => if let Some(o) = stack.off(*addr) { st.store_slot(o, *bytes, val.0, *volatile, lim); },
            Inst::MemCopy { dst, len, .. } | Inst::MemZero { dst, len } => if let Some(o) = stack.off(*dst) {
                st.invalidate_slots(o, stack.const_u64(*len).or_else(|| st.vals[len.0 as usize].is_const()).unwrap_or(u64::MAX));
            },
            Inst::Runtime { func: crate::mir::RuntimeFn::Sha256Block, args, .. } => {
                if let Some(&d) = args.first() && let Some(o) = stack.off(d) { st.invalidate_slots(o, 32); }
            }
            Inst::Trap { .. } => { trapped = true; break; }
            _ => for_each_def(inst, |d| st.set_val(d.0, Val::TOP)),
        }}
        if trapped { recycle(ctx.pool, st); continue; }
        match f.blocks[b].term {
            Term::Jump(t) => push_edge(&mut ctx, b, t.0 as usize, st, 0),
            Term::Branch { cond, then_bb, else_bb } => dispatch_branch(&mut ctx, b, cond.0, then_bb.0 as usize, else_bb.0 as usize, st, 0),
            Term::Return { .. } | Term::Unreachable => recycle(ctx.pool, st),
        }
    }
    for s in &mut ctx.bb_in {
        if ctx.pool.len() >= MAX_POOL { break; }
        if let Some(st) = s.take() { ctx.pool.push(st); }
    }
    ctx.branch_live
}

#[inline] fn is_eliminable(cfg: &Cfg, trap_bb: BlockId, other_bb: BlockId) -> bool { trap_bb != other_bb && cfg.trap_code.get(other_bb.0 as usize).copied().flatten().is_none() }
pub(crate) fn eliminate_live(prog: &mut MirProgram, live: Option<&[bool]>) -> (usize, usize, usize) {
    let (mut total, mut bounds, mut div0, mut pool) = (0usize, 0usize, 0usize, Vec::new());
    for (i, f) in prog.fns.iter_mut().enumerate() {
        if live.is_some_and(|mask| !mask[i]) { continue; }
        let n = f.blocks.len();
        if n <= 1 || n > Budget::FAST.max_blocks || (f.locals as usize).saturating_mul(n) > Budget::FAST.max_cells || !fn_has_elim_branch(f) { continue; }
        let (cfg, stack) = (build_cfg(f), StackInfo::build(f));
        let branch_live = analyze_fn(f, &cfg, &stack, Budget::FAST, &mut pool);
        for (b, bb) in f.blocks.iter_mut().enumerate() {
            if cfg.has_trap[b] || cfg.rpo_pos[b] == u32::MAX { continue; }
            let Term::Branch { then_bb, else_bb, .. } = bb.term else { continue };
            for (side, trap_bb, other_bb) in [(0usize, then_bb, else_bb), (1usize, else_bb, then_bb)] {
                if !branch_live[b][side] && is_eliminable(&cfg, trap_bb, other_bb)
                    && let Some(code) = cfg.trap_code.get(trap_bb.0 as usize).copied().flatten() && is_elim_code(code)
                {
                    bb.term = Term::Jump(other_bb); total += 1;
                    if code == TRAP_BOUNDS { bounds += 1; } else if code == TRAP_DIV0 { div0 += 1; }
                    break;
                }
            }
        }
    }
    (total, bounds, div0)
}
