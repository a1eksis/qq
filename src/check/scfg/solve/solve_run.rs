//! Bounded forward worklist runner for the Safety CFG solver.
use super::*;
use super::super::summary::{DIAG_ERASED_CLEANUP, DIAG_ERASED_INVOKE};
use crate::check::erased::retention_message;

pub(crate) fn solve_cfg(c: &Checked, cfg: &Scfg, sum: &Summary, facts: &Facts) -> SolveRes {
    let mut res = SolveRes::default();
    if cfg.failed || cfg.blocks.is_empty() { res.converged = true; return res; }
    let mut by_block = vec![Vec::<usize>::new(); cfg.blocks.len()];
    for (i, op) in cfg.ops.iter().enumerate() { if let Some(v) = by_block.get_mut(op.block as usize) { v.push(i); } }
    let mut states = vec![State::default(); cfg.blocks.len()]; states[cfg.entry as usize].reached = true;
    let mut queue = vec![cfg.entry as usize]; let mut in_queue = vec![false; cfg.blocks.len()]; in_queue[cfg.entry as usize] = true;
    let mut head = 0; let max = (cfg.blocks.len() * 16).clamp(256, 4_096);
    while head < queue.len() && res.iterations < max as u32 {
        let b = queue[head]; head += 1; in_queue[b] = false; res.iterations += 1; let mut st = states[b].clone();
        for &i in &by_block[b] { transfer(c, cfg, &mut st, sum, cfg.ops[i], i as u32, facts, false, &mut res.diags); }
        let term = cfg.blocks[b].terminator_op;
        if term != SC_NO && let Some(op) = cfg.ops.get(term as usize) && op.kind == SC_EXIT && op.subkind == SC_BRANCH {
            for t in [op.target, op.target2] {
                if t == SC_NO { continue; }
                if let Some(dst) = states.get_mut(t as usize) && dst.join(&st) && !in_queue[t as usize] {
                    queue.push(t as usize); in_queue[t as usize] = true;
                }
            }
        }
    }
    res.converged = head == queue.len(); res.widened = !res.converged;
    for (b, mut st) in states.into_iter().enumerate().filter(|(_, s)| s.reached) {
        for &i in &by_block[b] { transfer(c, cfg, &mut st, sum, cfg.ops[i], i as u32, facts, true, &mut res.diags); }
    }
    res
}

pub(crate) fn diag_code(kind: u8) -> &'static str { match kind { 1 | 2 | 9 | 10 | 11 | DIAG_TEMP_RECEIVER => "E123", 3..=7 => "E130", 8 | DIAG_ERASED_INVOKE | DIAG_ERASED_CLEANUP => "E122", 13 => "E132", DIAG_NON_SEND | DIAG_CELL_VIEW => "E134", _ => "E122" } }
pub(crate) fn diag_msg(kind: u8) -> &'static str { match kind { 1 => "use of closed/freed value", 2 => "use of moved owning value", 3 => "use of view after owner was closed", 4 => "use of view after owner was moved", 5 => "use of view invalidated by owner mutation", 6 => "self-borrowing view stored into its own owner", 7 => "self-borrowing view stored through alias into its owner", 8 => "returned view escapes local or temporary storage", DIAG_ERASED_INVOKE | DIAG_ERASED_CLEANUP => retention_message(kind == DIAG_ERASED_CLEANUP), 9 => "double close of owning value", 10 => "close of moved owning value", 11 => "take/drop of uninitialized mem.Uninit slot", DIAG_NON_SEND => "non-Send value transferred across thread boundary", DIAG_CELL_VIEW => "interior-mutable cell requires a view-free element type", DIAG_TEMP_RECEIVER => "bind the temporary receiver before calling a mutating method", 13 => "cannot borrow value as mutable while also borrowed in the same call", _ => "safety CFG violation" } }
