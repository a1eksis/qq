use crate::mir::{BasicBlock, BlockId, Inst, Local, MBinOp, MUnOp, MirFn, Term, count_defs, for_each_def, for_each_term_use, for_each_use};

/// Reusable, epoch-stamped scratch buffers for LICM and CFG passes across functions.
#[derive(Default)]
pub(super) struct LoopScratch {
    fn_ep: u32, loop_ep: u32, seen_ep: u32,
    special_ep: Vec<u32>, const_ep: Vec<u32>, const_val: Vec<u64>, in_loop_def: Vec<u32>,
    pred_ep: Vec<u32>, pred_head: Vec<u32>, pred_edges: Vec<(u32, u32)>,
    outside: Vec<u32>, in_loop: Vec<u32>, seen: Vec<u32>,
    state: Vec<u8>, pred_cnt: Vec<u32>, remap: Vec<BlockId>,
    stack: Vec<usize>, loop_blocks: Vec<usize>, hoisted: Vec<Inst>, pulled: Vec<u32>,
}

impl LoopScratch {
    fn ensure_blocks(&mut self, n: usize) {
        if n > self.pred_ep.len() {
            let cap = n.next_power_of_two().max(32);
            self.pred_ep.resize(cap, 0); self.pred_head.resize(cap, 0);
            self.outside.resize(cap, 0); self.in_loop.resize(cap, 0);
            self.seen.resize(cap, 0);
        }
    }
    fn begin_fn(&mut self, n: usize, nloc: usize) -> u32 {
        self.fn_ep = self.fn_ep.wrapping_add(1);
        if self.fn_ep == 0 {
            self.special_ep.fill(0); self.const_ep.fill(0); self.pred_ep.fill(0);
            self.fn_ep = 1;
        }
        self.ensure_blocks(n);
        if nloc > self.special_ep.len() {
            let cap = nloc.next_power_of_two().max(64);
            self.special_ep.resize(cap, 0); self.const_ep.resize(cap, 0);
            self.const_val.resize(cap, 0); self.in_loop_def.resize(cap, 0);
        }
        self.pred_edges.clear();
        self.fn_ep
    }
    fn next_loop(&mut self) -> u32 {
        self.loop_ep = self.loop_ep.wrapping_add(1);
        if self.loop_ep == 0 {
            self.outside.fill(0); self.in_loop.fill(0); self.in_loop_def.fill(0);
            self.loop_ep = 1;
        }
        self.loop_ep
    }
    fn next_seen(&mut self, n: usize) -> u32 {
        self.seen_ep = self.seen_ep.wrapping_add(1);
        if self.seen_ep == 0 { self.seen.fill(0); self.seen_ep = 1; }
        self.ensure_blocks(n);
        self.seen_ep
    }
    fn add_pred(&mut self, s: usize, p: u32) {
        let ep = self.fn_ep;
        let prev = if self.pred_ep[s] == ep { self.pred_head[s] } else { self.pred_ep[s] = ep; u32::MAX };
        self.pred_head[s] = self.pred_edges.len() as u32;
        self.pred_edges.push((p, prev));
    }
    fn pred_start(&self, s: usize) -> u32 { if self.pred_ep[s] == self.fn_ep { self.pred_head[s] } else { u32::MAX } }
}

pub(super) fn count_uses(f: &MirFn, uses: &mut Vec<u32>) {
    uses.clear(); uses.resize(f.locals as usize, 0);
    for bb in &f.blocks {
        for inst in &bb.insts { for_each_use(inst, |l| uses[l.0 as usize] += 1); }
        for_each_term_use(&bb.term, |l| uses[l.0 as usize] += 1);
    }
}

fn for_each_succ(term: &Term, mut f: impl FnMut(usize)) {
    match *term {
        Term::Jump(t) => f(t.0 as usize),
        Term::Branch { then_bb, else_bb, .. } => { f(then_bb.0 as usize); f(else_bb.0 as usize); }
        Term::Return { .. } | Term::Unreachable => {}
    }
}

#[derive(Clone, Copy)]
enum TailKind {
    None,
    Direct,
    AddAcc(Local),
}

fn emit_param_moves(params: &[Local], args: &[Local], next_local: &mut u32, out: &mut Vec<Inst>) {
    let moves: Vec<(Local, Local)> = params.iter().copied().zip(args.iter().copied()).filter(|(p, a)| p != a).collect();
    if moves.len() == 1 {
        let (p, a) = moves[0];
        out.push(Inst::Copy(p, a));
    } else if moves.len() > 1 {
        let base = *next_local;
        *next_local += moves.len() as u32;
        for (i, &(_, a)) in moves.iter().enumerate() {
            out.push(Inst::Copy(Local(base + i as u32), a));
        }
        for (i, &(p, _)) in moves.iter().enumerate() {
            out.push(Inst::Copy(p, Local(base + i as u32)));
        }
    }
}

/// Eliminates direct self tail-recursion and additive-accumulator self tail-recursion.
pub(super) fn tail_rec_elim(f: &mut MirFn, uses: &mut Vec<u32>) -> bool {
    if f.fallible || f.frame_size != 0 || f.blocks.is_empty() {
        return false;
    }
    let has_tail_cand = f.blocks.iter().any(|bb| {
        if !matches!(bb.term, Term::Return { err: None, .. }) || bb.insts.is_empty() { return false; }
        let start = bb.insts.len().saturating_sub(2);
        bb.insts[start..].iter().any(|i| {
            matches!(i, Inst::Call { err: None, func, args, .. } if *func == f.id && args.len() == f.params.len())
        })
    });
    if !has_tail_cand || f.blocks.iter().flat_map(|b| &b.insts).any(|i| matches!(i, Inst::StackAddr(..))) {
        return false;
    }
    count_uses(f, uses);

    let mut kinds = Vec::with_capacity(f.blocks.len());
    let mut any_tail = false;
    let mut needs_acc = false;
    for bb in &f.blocks {
        let len = bb.insts.len();
        let kind = match bb.term {
            Term::Return { val, err: None } if len >= 1 => match &bb.insts[len - 1] {
                Inst::Call { dst, err: None, func, args }
                    if *func == f.id && args.len() == f.params.len() && *dst == val =>
                {
                    TailKind::Direct
                }
                Inst::Bin { dst: r_sum, op: MBinOp::Add, a, b }
                    if f.returns_val
                        && len >= 2
                        && val == Some(*r_sum)
                        && uses[r_sum.0 as usize] == 1 =>
                {
                    if let Inst::Call { dst: Some(r_rec), err: None, func, args } = &bb.insts[len - 2]
                        && *func == f.id
                        && args.len() == f.params.len()
                        && uses[r_rec.0 as usize] == 1
                    {
                        if *a == *r_rec && *b != *r_rec {
                            TailKind::AddAcc(*b)
                        } else if *b == *r_rec && *a != *r_rec {
                            TailKind::AddAcc(*a)
                        } else {
                            TailKind::None
                        }
                    } else {
                        TailKind::None
                    }
                }
                _ => TailKind::None,
            },
            _ => TailKind::None,
        };
        match kind {
            TailKind::Direct => any_tail = true,
            TailKind::AddAcc(_) => { any_tail = true; needs_acc = true; }
            TailKind::None => {}
        }
        kinds.push(kind);
    }
    if !any_tail || (needs_acc && f.blocks.iter().any(|b| matches!(b.term, Term::Return { val: None, .. }))) {
        return false;
    }
    let loop_bb = BlockId(1);
    let acc_local = needs_acc.then(|| { let acc = Local(f.locals); f.locals += 1; acc });
    let pre = BasicBlock { id: BlockId(0), insts: acc_local.map_or_else(Vec::new, |acc| vec![Inst::Const(acc, 0)]), term: Term::Jump(loop_bb) };
    let (params, next_local) = (&f.params, &mut f.locals);
    let mut blocks = Vec::with_capacity(f.blocks.len() + 1);
    blocks.push(pre);
    for (mut bb, kind) in f.blocks.drain(..).zip(kinds) {
        bb.id = BlockId(bb.id.0 + 1);
        match &mut bb.term {
            Term::Jump(t) => t.0 += 1,
            Term::Branch { then_bb, else_bb, .. } => { then_bb.0 += 1; else_bb.0 += 1; }
            Term::Return { .. } | Term::Unreachable => {}
        }
        match kind {
            TailKind::Direct => {
                let Some(Inst::Call { args, .. }) = bb.insts.pop() else { unreachable!() };
                emit_param_moves(params, &args, next_local, &mut bb.insts);
                bb.term = Term::Jump(loop_bb);
            }
            TailKind::AddAcc(other) => {
                let _ = bb.insts.pop();
                let Some(Inst::Call { args, .. }) = bb.insts.pop() else { unreachable!() };
                let acc = acc_local.unwrap();
                bb.insts.push(Inst::Bin { dst: acc, op: MBinOp::Add, a: acc, b: other });
                emit_param_moves(params, &args, next_local, &mut bb.insts);
                bb.term = Term::Jump(loop_bb);
            }
            TailKind::None => if let (Some(acc), Term::Return { val: Some(v), err }) = (acc_local, &bb.term) {
                let (v, err, rv) = (*v, *err, Local(*next_local));
                *next_local += 1;
                bb.insts.push(Inst::Bin { dst: rv, op: MBinOp::Add, a: acc, b: v });
                bb.term = Term::Return { val: Some(rv), err };
            },
        }
        blocks.push(bb);
    }
    f.blocks = blocks;
    true
}

fn is_hoistable_pure(inst: &Inst) -> Option<Local> {
    use MBinOp as B;
    use MUnOp as U;
    match *inst {
        Inst::StackAddr(d, _) | Inst::GlobalDataAddr(d, _) | Inst::GlobalAddr(d, _) => Some(d),
        Inst::Un { dst: d, op, .. } if !matches!(op, U::F64ToI64 | U::F64ToU64 | U::F32ToI64 | U::F32ToU64) => Some(d),
        Inst::Bin { dst: d, op, .. } if !matches!(op, B::UDiv | B::SDiv | B::URem | B::SRem | B::FDiv32 | B::FDiv64) => Some(d),
        _ => None,
    }
}

/// Hoists loop-invariant constants (up to 8) and pure expressions (up to 6, total cap 10)
/// per natural loop into its unique dominating preheader.
pub(super) fn hoist_loop_consts(f: &mut MirFn, defs: &mut Vec<u32>, ls: &mut LoopScratch) {
    let n = f.blocks.len();
    if !(2..=256).contains(&n) { return; }
    let has_back_edge = f.blocks.iter().enumerate().any(|(bi, bb)| match bb.term {
        Term::Jump(t) => t.0 as usize <= bi,
        Term::Branch { then_bb, else_bb, .. } => then_bb.0 as usize <= bi || else_bb.0 as usize <= bi,
        Term::Return { .. } | Term::Unreachable => false,
    });
    if !has_back_edge { return; }
    count_defs(f, defs);
    let fep = ls.begin_fn(n, f.locals as usize);
    for (bi, bb) in f.blocks.iter().enumerate() {
        for inst in &bb.insts {
            match *inst {
                Inst::Const(d, v) if defs[d.0 as usize] == 1 => {
                    ls.const_ep[d.0 as usize] = fep; ls.const_val[d.0 as usize] = v;
                }
                Inst::Store { val, .. } => ls.special_ep[val.0 as usize] = fep,
                Inst::Bin { op: MBinOp::Mul | MBinOp::Xor | MBinOp::And | MBinOp::Or, a, b, .. } => {
                    ls.special_ep[a.0 as usize] = fep; ls.special_ep[b.0 as usize] = fep;
                }
                _ => {}
            }
        }
        match bb.term {
            Term::Jump(t) => ls.add_pred(t.0 as usize, bi as u32),
            Term::Branch { then_bb, else_bb, .. } => {
                ls.add_pred(then_bb.0 as usize, bi as u32);
                if else_bb != then_bb { ls.add_pred(else_bb.0 as usize, bi as u32); }
            }
            Term::Return { .. } | Term::Unreachable => {}
        }
    }
    for h in 1..n {
        let (mut has_ge, mut cur) = (false, ls.pred_start(h));
        while cur != u32::MAX {
            let (p, nxt) = ls.pred_edges[cur as usize];
            if p as usize >= h { has_ge = true; break; }
            cur = nxt;
        }
        if !has_ge { continue; }
        let stamp = ls.next_loop();
        ls.outside[0] = stamp;
        ls.stack.clear(); ls.stack.push(0);
        while let Some(bi) = ls.stack.pop() {
            for_each_succ(&f.blocks[bi].term, |s| {
                if s != h && ls.outside[s] != stamp { ls.outside[s] = stamp; ls.stack.push(s); }
            });
        }
        let (mut out_pred, mut multi_out, mut has_back, mut cur) = (None, false, false, ls.pred_start(h));
        while cur != u32::MAX {
            let (p, nxt) = ls.pred_edges[cur as usize];
            if ls.outside[p as usize] == stamp {
                if out_pred.is_some() { multi_out = true; break; }
                out_pred = Some(p as usize);
            } else { has_back = true; }
            cur = nxt;
        }
        let (Some(pre), false, true) = (out_pred, multi_out, has_back) else { continue };
        ls.in_loop[h] = stamp;
        ls.loop_blocks.clear(); ls.loop_blocks.push(h);
        ls.stack.clear(); ls.stack.push(h);
        while let Some(bi) = ls.stack.pop() {
            let mut cur = ls.pred_start(bi);
            while cur != u32::MAX {
                let (p, nxt) = ls.pred_edges[cur as usize];
                let pi = p as usize;
                if ls.outside[pi] != stamp && ls.in_loop[pi] != stamp {
                    ls.in_loop[pi] = stamp; ls.loop_blocks.push(pi); ls.stack.push(pi);
                }
                cur = nxt;
            }
        }
        ls.loop_blocks.sort_unstable();
        for &b in &ls.loop_blocks {
            for inst in &f.blocks[b].insts { for_each_def(inst, |d| ls.in_loop_def[d.0 as usize] = stamp); }
        }
        ls.hoisted.clear(); ls.pulled.clear();
        let (mut const_cnt, mut expr_cnt) = (0usize, 0usize);
        for &b in &ls.loop_blocks {
            let insts = &mut f.blocks[b].insts;
            let mut w = 0usize;
            for i in 0..insts.len() {
                let mut take = false;
                if ls.hoisted.len() < 10 && const_cnt < 8
                    && let Inst::Const(d, v) = insts[i]
                    && defs[d.0 as usize] == 1 && ls.in_loop_def[d.0 as usize] == stamp
                    && (!(v <= 0xfff || v.wrapping_neg() <= 0xfff) || ls.special_ep[d.0 as usize] == fep)
                {
                    ls.hoisted.push(Inst::Const(d, v));
                    ls.in_loop_def[d.0 as usize] = 0; const_cnt += 1; take = true;
                } else if ls.hoisted.len() < 10 && expr_cnt < 6
                    && let Some(d) = is_hoistable_pure(&insts[i]) && defs[d.0 as usize] == 1
                {
                    let mut need: [Option<(Local, u64)>; 2] = [None; 2];
                    let (mut n_need, mut ok) = (0usize, true);
                    for_each_use(&insts[i], |l| {
                        let li = l.0 as usize;
                        if !ok || ls.in_loop_def[li] != stamp { return; }
                        if defs[li] == 1 && ls.const_ep[li] == fep {
                            if !need[..n_need].iter().any(|x| x.is_some_and(|(pl, _)| pl == l)) {
                                need[n_need] = Some((l, ls.const_val[li])); n_need += 1;
                            }
                        } else { ok = false; }
                    });
                    if ok && ls.hoisted.len() + n_need < 10 {
                        for &(pl, cv) in need[..n_need].iter().flatten() {
                            ls.hoisted.push(Inst::Const(pl, cv));
                            ls.in_loop_def[pl.0 as usize] = 0; ls.pulled.push(pl.0);
                        }
                        ls.hoisted.push(insts[i].clone());
                        ls.in_loop_def[d.0 as usize] = 0; expr_cnt += 1; take = true;
                    }
                }
                if take { continue; }
                if w != i { insts.swap(w, i); }
                w += 1;
            }
            insts.truncate(w);
            if ls.hoisted.len() >= 10 { break; }
        }
        if !ls.pulled.is_empty() {
            for &b in &ls.loop_blocks {
                f.blocks[b].insts.retain(|i| !matches!(*i, Inst::Const(d, _) if ls.pulled.contains(&d.0)));
            }
        }
        if !ls.hoisted.is_empty() {
            let pre_bb = &mut f.blocks[pre];
            let pos = if let Term::Branch { cond, .. } = pre_bb.term
                && pre_bb.insts.last().is_some_and(|last| {
                    let mut is_cond = false;
                    for_each_def(last, |d| is_cond |= d == cond);
                    is_cond && !ls.hoisted.iter().any(|hi| {
                        let mut bad = false;
                        for_each_use(hi, |l| for_each_def(last, |d| bad |= l == d));
                        bad
                    })
                }) { pre_bb.insts.len() - 1 } else { pre_bb.insts.len() };
            pre_bb.insts.splice(pos..pos, ls.hoisted.drain(..));
        }
    }
}

fn remap_term(term: &mut Term, map: &[BlockId], fold_same: bool) -> bool {
    match term {
        Term::Jump(t) => { let nt = map[t.0 as usize]; let ch = *t != nt; *t = nt; ch }
        Term::Branch { then_bb, else_bb, .. } => {
            let (nt, ne) = (map[then_bb.0 as usize], map[else_bb.0 as usize]);
            let mut ch = *then_bb != nt || *else_bb != ne;
            (*then_bb, *else_bb) = (nt, ne);
            if fold_same && nt == ne { *term = Term::Jump(nt); ch = true; }
            ch
        }
        Term::Return { .. } | Term::Unreachable => false,
    }
}

pub(super) fn cfg_simplify(f: &mut MirFn, ls: &mut LoopScratch) -> bool {
    let n = f.blocks.len();
    if n <= 1 { return false; }
    let mut threaded = false;
    if f.blocks.iter().any(|bb| bb.insts.is_empty() && matches!(bb.term, Term::Jump(t) if t != bb.id)) {
        ls.remap.clear(); ls.remap.extend((0..n).map(|i| BlockId(i as u32)));
        ls.state.clear(); ls.state.resize(n, 0);
        ls.stack.clear();
        for i in 0..n {
            if ls.state[i] != 0 { continue; }
            let mut cur = i;
            while ls.state[cur] == 0 {
                let bb = &f.blocks[cur];
                if bb.insts.is_empty() && let Term::Jump(next) = bb.term && next.0 as usize != cur {
                    ls.state[cur] = 1; ls.stack.push(cur); cur = next.0 as usize;
                } else { break; }
            }
            let dest = if ls.state[cur] == 2 { ls.remap[cur] } else { BlockId(cur as u32) };
            for p in ls.stack.drain(..) { ls.remap[p] = dest; ls.state[p] = 2; }
        }
        for bb in &mut f.blocks { threaded |= remap_term(&mut bb.term, &ls.remap, true); }
    } else {
        for bb in &mut f.blocks {
            if let Term::Branch { then_bb, else_bb, .. } = bb.term && then_bb == else_bb {
                bb.term = Term::Jump(then_bb); threaded = true;
            }
        }
    }
    if threaded { prune_blocks(f, ls); }
    if !f.blocks.iter().any(|bb| matches!(bb.term, Term::Jump(s) if s.0 != 0 && s != bb.id)) { return threaded; }
    ls.pred_cnt.clear(); ls.pred_cnt.resize(f.blocks.len(), 0);
    f.blocks.iter().for_each(|bb| for_each_succ(&bb.term, |s| ls.pred_cnt[s] += 1));
    let mut any_merged = false;
    for bi in 0..f.blocks.len() {
        if bi != 0 && ls.pred_cnt[bi] == 0 { continue; }
        while let Term::Jump(succ) = f.blocks[bi].term {
            let si = succ.0 as usize;
            if si == 0 || si == bi || ls.pred_cnt[si] != 1 { break; }
            let s_insts = std::mem::take(&mut f.blocks[si].insts);
            let s_term = std::mem::replace(&mut f.blocks[si].term, Term::Unreachable);
            f.blocks[bi].insts.extend(s_insts);
            f.blocks[bi].term = s_term;
            ls.pred_cnt[si] = 0; any_merged = true;
        }
    }
    if any_merged { prune_blocks(f, ls); }
    threaded || any_merged
}

pub(super) fn prune_blocks(f: &mut MirFn, ls: &mut LoopScratch) -> bool {
    let n = f.blocks.len();
    if n <= 1 { return false; }
    let ep = ls.next_seen(n);
    ls.stack.clear(); ls.stack.push(0);
    ls.seen[0] = ep;
    let mut reachable = 1usize;
    while let Some(bi) = ls.stack.pop() {
        for_each_succ(&f.blocks[bi].term, |ti| {
            if ls.seen[ti] != ep { ls.seen[ti] = ep; reachable += 1; ls.stack.push(ti); }
        });
    }
    if reachable == n { return false; }
    ls.remap.clear(); ls.remap.resize(n, BlockId(0));
    let mut next = 0u32;
    for (i, dst) in ls.remap[..n].iter_mut().enumerate() {
        if ls.seen[i] == ep { *dst = BlockId(next); next += 1; }
    }
    let mut w = 0usize;
    for i in 0..n {
        if ls.seen[i] != ep { continue; }
        if w != i { f.blocks.swap(w, i); }
        f.blocks[w].id = ls.remap[i];
        remap_term(&mut f.blocks[w].term, &ls.remap, false);
        w += 1;
    }
    f.blocks.truncate(w);
    true
}
