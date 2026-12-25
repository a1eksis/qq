//! Bounded forward worklist runner for the Safety CFG solver.
use super::*;
use super::super::summary::{DIAG_ERASED_CLEANUP, DIAG_ERASED_INVOKE};
use crate::check::erased::retention_message;

// Lowering numbers generated values consecutively above the AST expression IDs.
// Only release a value at its defining block exit when no other block uses it.
// Pointer expressions can be queried indirectly by alias checks on an enclosing call.
fn local_temps(c: &Checked, cfg: &Scfg, base: usize) -> Vec<u32> {
    let mut blocks = vec![0; cfg.places.len()];
    for op in &cfg.ops {
        let mut mark = |pid: u32, keep: bool| {
            let Some(p) = cfg.places.get(pid as usize) else { return };
            if p.root_kind != SC_ROOT_TEMP { return; }
            let Some(index) = (p.root as usize).checked_sub(base) else { return };
            let Some(b) = blocks.get_mut(index) else { return };
            *b = if keep || (*b != 0 && *b != op.block + 1) { SC_NO } else { op.block + 1 };
        };
        let pointer = op.dst != SC_NO && c.expr_ty.get(&ExprId(op.origin_expr)).is_some_and(|&t| matches!(c.types.get(t), Ty::Ptr { .. }));
        mark(op.dst, pointer);
        mark(op.src, false);
        mark(op.place, false);
        if op.kind == SC_CALL && op.subkind == 5 { mark(op.aux, false); }
        if matches!(op.kind, SC_CALL | SC_UNINIT) {
            for &pid in cfg.values.iter().skip(op.aux as usize).take(op.target as usize) { mark(pid, false); }
        }
    }
    blocks
}

fn release_temps(cfg: &Scfg, st: &mut State, blocks: &[u32], base: usize, block: usize) {
    let local = |k| root_kind(k) == SC_ROOT_TEMP && ((k & 0x00ff_ffff) as usize).checked_sub(base)
        .and_then(|i| blocks.get(i)) == Some(&(block as u32 + 1));
    let mut keep = Vec::new();
    for d in &st.deps {
        if local(d.target) { keep.push(root_only(d.target)); }
        if let Some(storage) = d.storage { keep.push(root_key(cfg, storage.place)); }
    }
    st.deps.retain(|d| !local(d.place) || keep.contains(&root_only(d.place)));
}

pub(crate) fn solve_cfg(c: &Checked, cfg: &Scfg, sum: &Summary, facts: &Facts) -> SolveRes {
    let mut res = SolveRes::default();
    if !sum.converged { res.widened = true; return res; }
    if cfg.failed || cfg.blocks.is_empty() { res.converged = true; return res; }
    let mut by_block = vec![Vec::<usize>::new(); cfg.blocks.len()];
    for (i, op) in cfg.ops.iter().enumerate() { if let Some(v) = by_block.get_mut(op.block as usize) { v.push(i); } }
    let base = c.program.arena.exprs.len();
    let temps = local_temps(c, cfg, base);
    let mut states = vec![State::default(); cfg.blocks.len()]; states[cfg.entry as usize].reached = true;
    let mut queue = vec![cfg.entry as usize]; let mut in_queue = vec![false; cfg.blocks.len()]; in_queue[cfg.entry as usize] = true;
    let mut head = 0; let max = (cfg.blocks.len() * 32).clamp(256, 8_192);
    while head < queue.len() && res.iterations < max as u32 {
        let b = queue[head]; head += 1; in_queue[b] = false; res.iterations += 1; let mut st = states[b].clone();
        for &i in &by_block[b] { transfer(c, cfg, &mut st, sum, cfg.ops[i], i as u32, facts, false, &mut res.diags); }
        res.saturated |= st.saturated;
        let term = cfg.blocks[b].terminator_op;
        if term != SC_NO && let Some(op) = cfg.ops.get(term as usize) && op.kind == SC_EXIT && op.subkind == SC_BRANCH {
            release_temps(cfg, &mut st, &temps, base, b);
            for t in [op.target, op.target2] {
                if t == SC_NO { continue; }
                let Some(dst) = states.get_mut(t as usize) else { continue };
                let changed = dst.join(&st);
                res.saturated |= dst.saturated;
                if changed && !in_queue[t as usize] {
                    queue.push(t as usize); in_queue[t as usize] = true;
                }
            }
        }
    }
    res.widened = head < queue.len() || res.saturated || states.iter().any(|s| s.saturated);
    res.converged = !res.widened;
    if res.widened { return res; }
    for (b, mut st) in states.into_iter().enumerate().filter(|(_, s)| s.reached) {
        for &i in &by_block[b] { transfer(c, cfg, &mut st, sum, cfg.ops[i], i as u32, facts, true, &mut res.diags); }
        res.saturated |= st.saturated;
    }
    if res.saturated { res.diags.clear(); res.widened = true; res.converged = false; }
    res
}

pub(crate) fn diag_code(kind: u8) -> &'static str { match kind { 1 | 2 | 9 | 10 | 11 | DIAG_TEMP_RECEIVER => "E123", 3..=7 => "E130", 8 | 16 | DIAG_ERASED_INVOKE | DIAG_ERASED_CLEANUP => "E122", 13 => "E132", DIAG_NON_SEND | DIAG_CELL_VIEW => "E134", _ => "E122" } }
pub(crate) fn diag_msg(kind: u8) -> &'static str { match kind { 1 => "use of closed/freed value", 2 => "use of moved owning value", 3 => "use of view after owner was closed", 4 => "use of view after owner was moved", 5 => "use of view invalidated by owner mutation", 6 => "self-borrowing view stored into its own owner", 7 => "self-borrowing view stored through alias into its owner", 8 => "returned view escapes local or temporary storage", 16 => "view escapes the SharedLock callback while its lock is released", DIAG_ERASED_INVOKE | DIAG_ERASED_CLEANUP => retention_message(kind == DIAG_ERASED_CLEANUP), 9 => "double close of owning value", 10 => "close of moved owning value", 11 => "take/drop of uninitialized mem.Uninit slot", DIAG_NON_SEND => "non-Send value transferred across thread boundary", DIAG_CELL_VIEW => "interior-mutable cell requires a view-free element type", DIAG_TEMP_RECEIVER => "bind the temporary receiver before calling a mutating method", 13 => "cannot borrow value as mutable while also borrowed in the same call", _ => "safety CFG violation" } }
