//! Bounded forward worklist runner for the Safety CFG solver.
use super::*;
use super::call::close_effects::{self, DIAG_CONDITIONAL_CLOSE, DIAG_CLEANUP_MUT};
use super::super::summary::{DIAG_ERASED_CLEANUP, DIAG_ERASED_INVOKE};
use crate::check::erased::retention_message;

// Resolve a named owner while the typed operations are still available.
// The source location alone cannot distinguish captures of the same closure.
pub(crate) fn owner_message(c: &Checked, cfg: &Scfg, d: &Diag) -> Option<String> {
    if d.kind == DIAG_BORROW_CLEANUP {
        for o in &cfg.ops {
            if o.kind == SC_COPY && o.src == o.place && place_key(cfg, o.src) == d.place
                && let Some(ExprRes::Local(name)) = c.expr_res.get(&ExprId(o.origin_expr)) {
                return Some(crate::check::drop_borrow::borrowed_cleanup_msg(name));
            }
        }
    }
    if d.kind == DIAG_VIEW_MUT && root_kind(d.place) == SC_ROOT_GLOBAL {
        let global = &c.globals.get((d.place & 0x00ff_ffff) as usize)?.name;
        for op in &cfg.ops {
            if op.span == d.primary && op.kind == SC_COPY && op.src == op.place
                && let Some(ExprRes::Local(name)) = c.expr_res.get(&ExprId(op.origin_expr)) {
                return Some(format!("use of '{name}' invalidated by mutation of '{global}'"));
            }
        }
        return Some(format!("use of view invalidated by mutation of '{global}'"));
    }
    if matches!(d.kind, DIAG_CONDITIONAL_CLOSE | DIAG_CLEANUP_MUT)
        || (d.kind == DIAG_DBL_CLOSE && cfg.ops.iter().any(|o| o.kind == SC_CALL && o.span == d.primary)) {
        return close_effects::message(c, cfg, d);
    }
    if matches!(d.kind, DIAG_CAPTURE_CLOSE | DIAG_CAPTURE_ELEMENT | DIAG_CAPTURE_MOVE) { return captured_close::message(c, cfg, d); }
    if !matches!(d.kind, DIAG_CLOSED | DIAG_MOVED | DIAG_DBL_CLOSE | DIAG_CLOSE_MOVED)
        || !matches!(root_kind(d.place), SC_ROOT_LOCAL | SC_ROOT_PARAM) { return None; }
    // The read check may report the root even when only a projection was closed.
    if d.kind == DIAG_CLOSED && cfg.ops.iter().any(|o| o.kind == SC_CLOSE && o.span == d.invalidation
        && (place_key(cfg, o.place) != d.place || cfg.places[o.place as usize].projection_len != 0)) { return None; }
    let close = matches!(d.kind, DIAG_DBL_CLOSE | DIAG_CLOSE_MOVED);
    if close && !cfg.ops.iter().any(|o| o.kind == SC_CLOSE && o.span == d.primary
        && place_key(cfg, o.place) == d.place && cfg.places[o.place as usize].projection_len == 0) { return None; }
    for op in &cfg.ops {
        if !close && op.span != d.primary { continue; }
        if op.kind == SC_COPY && op.src == op.place && place_key(cfg, op.src) == d.place
            && let Some(ExprRes::Local(name)) = c.expr_res.get(&ExprId(op.origin_expr)) {
            let text = match d.kind {
                DIAG_CLOSED => "use of closed/freed variable",
                DIAG_DBL_CLOSE => "double-close of already-closed",
                _ => diag_msg(d.kind),
            };
            return Some(format!("{text} '{name}'"));
        }
        if !close && op.kind == SC_BORROW && op.subkind == 3 && place_key(cfg, op.place) == d.place
            && let Some(ExprRes::Closure { captures, .. }) = c.expr_res.get(&ExprId(op.origin_expr)) {
            let name = &captures.get(op.aux as usize)?.0;
            let text = if d.kind == DIAG_MOVED { "moved owning value" } else { "closed/freed variable" };
            return Some(format!("closure captures {text} '{name}'"));
        }
    }
    None
}

// Lowering numbers generated values consecutively above the AST expression IDs.
// Only release a value at its defining block exit when no other block uses it.
// Alias checks can query a computed pointer by its root result key. A field
// initializer carries the operand type on a different place.
fn local_temps(c: &Checked, cfg: &Scfg, base: usize) -> Vec<u32> {
    let mut blocks = vec![0; cfg.places.len()];
    let temp = |pid: u32| {
        let p = cfg.places.get(pid as usize)?;
        if p.root_kind != SC_ROOT_TEMP { return None; }
        (p.root as usize).checked_sub(base)
    };
    let mut last_slice = 0;
    for (i, op) in cfg.ops.iter().enumerate() {
        let mut mark = |pid: u32, keep: bool| {
            let Some(b) = temp(pid).and_then(|j| blocks.get_mut(j)) else { return };
            *b = if keep || (*b != 0 && *b != op.block + 1) { SC_NO } else { op.block + 1 };
        };
        let pointer = op.dst != SC_NO && c.expr_ty.get(&ExprId(op.origin_expr)).is_some_and(|&t| matches!(c.types.get(t), Ty::Ptr { .. }))
            && { let key = place_key(cfg, op.dst); key == root_only(key) };
        let named = pointer && op.kind == SC_COPY && op.src == op.place
            && matches!(c.program.arena.get_expr(ExprId(op.origin_expr)).0, Expr::Ident(_))
            && cfg.places.get(op.src as usize).is_some_and(|p| p.projection_len == 0
                && matches!(p.root_kind, SC_ROOT_LOCAL | SC_ROOT_PARAM | SC_ROOT_GLOBAL));
        mark(op.dst, pointer && !named);
        mark(op.src, false);
        mark(op.place, false);
        if op.kind == SC_BORROW && cfg.blocks.len() > 1
            && let Some((Expr::AddrOf(inner), _)) = c.program.arena.exprs.get(op.origin_expr as usize)
            && let Some((source, _)) = projection::indexed_source(c, cfg, i, *inner) {
            mark(source, false);
        }
        if op.kind == SC_CALL && op.subkind == 5 { mark(op.aux, false); }
        if matches!(op.kind, SC_CALL | SC_UNINIT) {
            for &pid in cfg.values.iter().skip(op.aux as usize).take(op.target as usize) { mark(pid, false); }
        }
        // The callee temporary precedes every argument. Ignore calls that
        // follow the latest slice and retire table reads at their enclosing call.
        if op.kind == SC_CALL && cfg.blocks.len() > 1 {
            if op.target == 0 && op.place != SC_NO && alias::table::slice_call(c, op.origin_expr) {
                last_slice = op.dst;
            } else if op.target != 0 && op.src < last_slice {
                for arg in super::super::args::actual_args(c, op.origin_expr).take(op.target as usize) {
                    alias::table::places(c, cfg, i, arg.expr, |pid| {
                        if let Some(b) = temp(pid).and_then(|j| blocks.get_mut(j)) && *b != SC_NO {
                            *b = op.block + 1;
                        }
                    });
                }
            }
        }
    }
    blocks
}

struct Live { width: usize, outgoing: Vec<u64>, borrowed: Vec<u64> }
fn live_bit(key: u64) -> (usize, u64) { let id = (key & 0x00ff_ffff) as usize; (id / 64, 1 << (id % 64)) }
fn live_mark(row: &mut [u64], key: u64) {
    if root_kind(key) == SC_ROOT_LOCAL { let (i, mask) = live_bit(key); if let Some(word) = row.get_mut(i) { *word |= mask; } }
}
fn borrows_slot(c: &Checked, cfg: &Scfg, facts: &Facts, op: ScfgOp) -> bool {
    if !matches!(op.kind, SC_BORROW | SC_COPY) { return false; }
    let Some(p) = cfg.places.get(op.place as usize).filter(|p| p.root_kind == SC_ROOT_LOCAL) else { return false; };
    if op.kind == SC_BORROW { return true; }
    if !c.expr_ty.get(&ExprId(op.origin_expr)).is_some_and(|&ty| matches!(c.types.get(ty), Ty::Ptr { .. })) { return false; }
    if op.flags != 0 || p.projection_len != 1
        || !cfg.projections.get(p.projection_start as usize).is_some_and(|pr| pr.kind == SC_PROJ_FIELD) { return true; }
    let id = ExprId(op.origin_expr);
    // Reading an ordinary field of an inline record copies the pointer value.
    if matches!(c.expr_res.get(&id), Some(ExprRes::FieldAccess(..)))
        && let Expr::Field { base, .. } = *c.program.arena.get_expr(id).0
        && matches!(c.expr_res.get(&base), Some(ExprRes::Local(_))) {
        let ty = c.ty_of(base);
        return !matches!(c.types.get(ty), Ty::Struct(_)) || facts.owns(ty);
    }
    true
}
impl Live {
    fn new(c: &Checked, cfg: &Scfg, facts: &Facts, blocks: &[Vec<usize>], order: &[usize]) -> Self {
        let width = cfg.places.iter().filter(|p| p.root_kind == SC_ROOT_LOCAL).map(|p| p.root as usize / 64 + 1).max().unwrap_or(0);
        if order.len() < 2 || width == 0 || width > cfg.ops.len().saturating_mul(4) / blocks.len() { return Self { width: 0, outgoing: Vec::new(), borrowed: Vec::new() }; }
        let mut incoming = vec![0; width * blocks.len()]; let mut killed = vec![0; incoming.len()]; let mut outgoing = vec![0; incoming.len()]; let mut borrowed = vec![0; width];
        for &b in order {
            let before = &mut incoming[b * width..(b + 1) * width]; let defs = &mut killed[b * width..(b + 1) * width];
            for &i in blocks[b].iter().rev() {
                let op = cfg.ops[i];
                if borrows_slot(c, cfg, facts, op) { live_mark(&mut borrowed, root_key(cfg, op.place)); }
                if let Some(p) = cfg.places.get(op.dst as usize).filter(|p| p.root_kind == SC_ROOT_LOCAL) {
                    let (j, mask) = live_bit(root_key(cfg, op.dst));
                    if op.kind == SC_ASSIGN && op.subkind <= 1 && op.src != SC_NO && p.projection_len == 0 { defs[j] |= mask; before[j] &= !mask; }
                    else { live_mark(before, root_key(cfg, op.dst)); }
                }
                live_mark(before, root_key(cfg, op.src));
                if op.place != op.dst { live_mark(before, root_key(cfg, op.place)); }
                if op.kind == SC_CALL || (op.kind == SC_UNINIT && op.subkind == SC_UNINIT_WRITE) { for &pid in cfg.values.iter().skip(op.aux as usize).take(op.target as usize) { live_mark(before, root_key(cfg, pid)); } }
                if op.kind == SC_CALL {
                    if op.subkind == 5 { live_mark(before, root_key(cfg, op.aux)); }
                    for arg in super::super::args::actual_args(c, op.origin_expr).take(op.target as usize) { live_mark(before, alias::expr_key(c, cfg, arg.expr, 0)); }
                }
            }
        }
        loop {
            let mut changed = false;
            for &b in order {
                let Some(op) = cfg.ops.get(cfg.blocks[b].terminator_op as usize) else { continue };
                if op.kind != SC_EXIT || op.subkind != SC_BRANCH { continue; }
                for t in [op.target, op.target2] { if t as usize >= blocks.len() { continue; }
                    for k in 0..width { let i = b * width + k; outgoing[i] |= incoming[t as usize * width + k]; let live = outgoing[i] & !killed[i]; changed |= live & !incoming[i] != 0; incoming[i] |= live; }
                }
            }
            if !changed { break; }
        }
        Self { width, outgoing, borrowed }
    }
    fn dead(&self, block: usize, key: u64) -> bool {
        if self.width == 0 || root_kind(key) != SC_ROOT_LOCAL { return false; }
        let (i, mask) = live_bit(key); i < self.width && (self.outgoing[block * self.width + i] | self.borrowed[i]) & mask == 0
    }
}

fn release_temps(cfg: &Scfg, st: &mut State, blocks: &[u32], base: usize, block: usize, live: &Live) {
    let local = |k| root_kind(k) == SC_ROOT_TEMP && ((k & 0x00ff_ffff) as usize).checked_sub(base)
        .and_then(|i| blocks.get(i)) == Some(&(block as u32 + 1));
    // Enclosing expressions can inspect named aliases after evaluating their operands.
    let named_dead = |k| !cfg.blocks[block].in_expression && live.dead(block, k);
    let dead = |k| local(k) || named_dead(k);
    let mut keep = Vec::new();
    for d in &st.deps {
        if dead(d.target) { keep.push(root_only(d.target)); }
        if let Some(storage) = d.storage { keep.push(root_key(cfg, storage.place)); }
    }
    st.deps.retain(|d| !dead(d.place) || keep.contains(&root_only(d.place)) || st.addressed.contains(&root_only(d.place)));
}

pub(crate) fn solve_cfg(c: &Checked, cfg: &Scfg, sum: &Summary, facts: &Facts) -> SolveRes {
    solve_with_inputs(c, cfg, sum, facts, &mut Inputs::default())
}

// Iterative depth-first traversal avoids recursive calls for deep branches.
fn postorder(cfg: &Scfg) -> Vec<usize> {
    let n = cfg.blocks.len();
    if n == 1 { return vec![cfg.entry as usize]; }
    let mut order = Vec::with_capacity(n);
    let mut seen = vec![false; n];
    let mut stack = vec![cfg.entry as usize];
    while let Some(b) = stack.pop() {
        if b >= n {
            order.push(b - n);
            continue;
        }
        if seen[b] { continue; }
        seen[b] = true;
        stack.push(b + n);
        let Some(op) = cfg.ops.get(cfg.blocks[b].terminator_op as usize) else { continue };
        if op.kind != SC_EXIT || op.subkind != SC_BRANCH { continue; }
        if (op.target as usize) < n { stack.push(op.target as usize); }
        if (op.target2 as usize) < n && op.target2 != op.target { stack.push(op.target2 as usize); }
    }
    order
}

pub(crate) fn solve_with_inputs(c: &Checked, cfg: &Scfg, sum: &Summary, facts: &Facts, inputs: &mut Inputs) -> SolveRes {
    let mut res = SolveRes::default();
    if !sum.converged { res.widened = true; return res; }
    if cfg.failed || cfg.blocks.is_empty() { res.converged = true; return res; }
    let mut by_block = vec![Vec::<usize>::new(); cfg.blocks.len()];
    for (i, op) in cfg.ops.iter().enumerate() { if let Some(v) = by_block.get_mut(op.block as usize) { v.push(i); } }
    let base = c.program.arena.exprs.len();
    let temps = local_temps(c, cfg, base);
    let mut states = vec![State::default(); cfg.blocks.len()]; states[cfg.entry as usize].reached = true;
    inputs.seed(cfg, &mut states[cfg.entry as usize]);
    let order = postorder(cfg);
    let live = Live::new(c, cfg, facts, &by_block, &order);
    let mut in_queue = vec![false; cfg.blocks.len()];
    in_queue[cfg.entry as usize] = true;
    let mut pending = 1;
    // Visit pending blocks in reverse postorder. Forward paths meet before the next loop pass.
    let mut head = order.len();
    let max = (cfg.blocks.len() * 32).clamp(256, 8_192);
    while pending != 0 && !res.saturated && res.iterations < max as u32 {
        if head == 0 { head = order.len(); }
        head -= 1;
        let b = order[head];
        if !in_queue[b] { continue; }
        in_queue[b] = false;
        pending -= 1;
        res.iterations += 1;
        let mut st = states[b].clone();
        for &i in &by_block[b] { transfer(c, cfg, &mut st, sum, cfg.ops[i], i as u32, facts, false, &mut res.diags); }
        if st.saturated { res.saturated = true; break; }
        let term = cfg.blocks[b].terminator_op;
        if term != SC_NO && let Some(op) = cfg.ops.get(term as usize) && op.kind == SC_EXIT && op.subkind == SC_BRANCH {
            release_temps(cfg, &mut st, &temps, base, b, &live);
            for t in [op.target, op.target2] {
                if t == SC_NO { continue; }
                let Some(dst) = states.get_mut(t as usize) else { continue };
                let changed = dst.join(&st);
                res.saturated |= dst.saturated;
                if changed && !in_queue[t as usize] {
                    pending += 1; in_queue[t as usize] = true;
                }
            }
        }
    }
    res.widened = pending != 0 || res.saturated || states.iter().any(|s| s.saturated);
    res.converged = !res.widened;
    if res.widened { return res; }
    for (b, mut st) in states.into_iter().enumerate().filter(|(_, s)| s.reached) {
        for &i in &by_block[b] {
            let op = cfg.ops[i];
            if op.kind == SC_BORROW && op.subkind == 3 && op.aux == 0 { inputs.collect(c, cfg, &st, i); }
            transfer(c, cfg, &mut st, sum, op, i as u32, facts, true, &mut res.diags);
        }
        res.saturated |= st.saturated;
    }
    call::cell_reads(c, cfg, &mut res.diags);
    if res.saturated { res.diags.clear(); res.widened = true; res.converged = false; }
    res
}

pub(crate) fn diag_code(kind: u8) -> &'static str {
    match kind {
        drop_mut::DIAG_REPLACE | DIAG_CONDITIONAL_CLOSE | 1 | 2 | 9 | 10 | 11 | DIAG_TEMP_RECEIVER | DIAG_PLACE_MOVE
        | DIAG_FIELD_MOVE | DIAG_CONST_PAYLOAD | DIAG_ENUM_PAYLOAD | DIAG_ITER_MOVE
        | DIAG_BIND_INTERIOR | DIAG_GLOBAL_MOVE | DIAG_CAPTURE_CLOSE | DIAG_OWNED_CLOSE
        | DIAG_CAPTURE_ELEMENT | DIAG_CAPTURE_MOVE | DIAG_BORROW_CLEANUP => "E123",
        DIAG_CLEANUP_MUT | 3..=7 => "E130",
        8 | DIAG_OWNED_CAPTURE | DIAG_UNLOCKED_BORROW | DIAG_ERASED_INVOKE
        | DIAG_ERASED_CLEANUP => "E122",
        DIAG_ALIAS_MUT | DIAG_RESERVED_CALL => "E132",
        DIAG_NON_SEND | DIAG_CELL_VIEW => "E134",
        _ => "E122",
    }
}

pub(crate) fn diag_msg(kind: u8) -> &'static str {
    match kind {
        drop_mut::DIAG_REPLACE => "cannot drop the old value automatically (mutate in place or assign directly to the owner)",
        DIAG_CONDITIONAL_CLOSE => "helper may leave an owner only conditionally closed",
        DIAG_CLEANUP_MUT => "cleanup invalidated by owner mutation",
        DIAG_BORROW_CLEANUP => "cleanup may also close borrowed owner",
        1 => "use of closed/freed value",
        2 => "use of moved owning value",
        3 => "use of view after owner was closed",
        4 => "use of view after owner was moved",
        5 => "use of view invalidated by owner mutation",
        6 => "self-borrowing view stored into its own owner",
        7 => "self-borrowing view stored through alias into its owner",
        8 => "returned view escapes local or temporary storage",
        DIAG_UNLOCKED_BORROW => "view escapes the SharedLock callback while its lock is released",
        DIAG_OWNED_CAPTURE => "owned closure cannot capture borrowed or arena-backed value",
        DIAG_ERASED_INVOKE | DIAG_ERASED_CLEANUP => retention_message(kind == DIAG_ERASED_CLEANUP),
        DIAG_CAPTURE_MOVE => "cannot move captured owning variable out of closure",
        DIAG_CAPTURE_ELEMENT => "cannot manually close element borrowed from a captured owner",
        DIAG_CAPTURE_CLOSE => "cannot close captured variable inside closure",
        DIAG_OWNED_CLOSE => "cannot close a captured owner inside an owned closure",
        9 => "double close of owning value",
        10 => "close of moved owning value",
        11 => "take/drop of uninitialized mem.Uninit slot",
        DIAG_NON_SEND => "non-Send value transferred across thread boundary",
        DIAG_CELL_VIEW => "interior-mutable cell requires a view-free element type",
        DIAG_PLACE_MOVE => "cannot move owning value out of indexed/dereferenced place. Borrow with '&' instead",
        DIAG_GLOBAL_MOVE => "cannot move a global owning value, borrow with '&' instead",
        DIAG_FIELD_MOVE => "cannot move owning field out of struct. Use '.take()' if available or borrow with '&'",
        DIAG_ITER_MOVE => "cannot move owning element out of iterator in 'for' (use '.iter_ref()' to borrow, '.into_iter()' to consume, or index with '&')",
        DIAG_BIND_INTERIOR => "cannot borrow interior-mutable payload by value through pointer",
        DIAG_CONST_PAYLOAD => "cannot move or mutate a borrowed owning payload",
        DIAG_ENUM_PAYLOAD => "cannot move or mutate an owning payload through an enum pointer",
        DIAG_TEMP_RECEIVER => "bind the temporary receiver before calling a mutating method",
        DIAG_RESERVED_CALL => "cannot move a value while its address is needed for a closure call",
        DIAG_ALIAS_MUT => "cannot borrow value as mutable while also borrowed in the same call",
        _ => "safety CFG violation",
    }
}
