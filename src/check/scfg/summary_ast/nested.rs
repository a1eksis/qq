//! Concrete closure values retain their capture bindings through local copies and joins.
use super::*;

impl Walk<'_> {
    pub(super) fn closure_mask(&mut self, id: ExprId) -> Mask {
        let mut m = EMPTY;
        m.6 = self.origins.single(id.0, 0);
        m
    }

    // A capture is a hidden argument of the thunk. Translate it back to the
    // caller's slots only if the callback runs, including forwarded invocations.
    pub(super) fn nested(&mut self, lambdas: Sources) -> Mask {
        if lambdas == NONE { return EMPTY; }
        let mut queue: Vec<_> = self.origins.get(lambdas).iter().map(|&(id, _)| id).collect();
        let direct = queue.len();
        let mut result = EMPTY;
        let mut head = 0;
        while head < queue.len() {
            let id = ExprId(queue[head]);
            head += 1;
            let Some(ExprRes::Closure { thunk, captures }) = self.c.expr_res.get(&id) else { continue };
            let summary = self.sum.fns[thunk.0 as usize];
            let base = self.c.fns[thunk.0 as usize].params.len() + 1;
            self.cur.glob_mut |= summary.glob_mut;
            for (i, (name, outer, receiver)) in captures.iter().enumerate() {
                let m = if let Some(j) = outer { self.param_mask(self.sig.params.len() + j + 1) }
                    else if *receiver { SELF }
                    else { self.named(name) };
                let effect = self.sum.slot_facts(summary, base + i);
                let mut flags = effect.write_flags();
                if effect.close_p { flags |= MUTATE; }
                if outer.is_some() && flags != 0 {
                    // An outer capture is the same binding in the nested thunk.
                    let row = thunk.0 as usize;
                    for j in 0..self.sum.capture_writes[row].len() {
                        let w = self.sum.capture_writes[row][j];
                        if w.slot as usize != base + i { continue; }
                        self.mark_at(m, w.flags, (w.expr != super::super::ir::SC_NO).then_some(ExprId(w.expr)), w.store);
                        flags &= !w.flags;
                    }
                }
                if flags != 0 { self.mark(m, flags); }
                if effect.mut_p || effect.close_p {
                    if (m.0 | m.1) & 1 != 0 { self.cur.mut_self_fmask |= 1 << 63; }
                    if (m.0 | m.1) & 2 != 0 { self.cur.mut_p0_fmask |= 1 << 63; }
                }
                if effect.scalar_mut && (m.0 | m.1) & 1 != 0 { self.cur.scalar_self_fmask |= 1 << 63; }
                if effect.glob_p { self.mark(m, GLOBAL); }
                if effect.invoke_p {
                    self.mark(m, INVOKE);
                    for &(other, _) in self.origins.get(m.6) {
                        if !queue.contains(&other) { queue.push(other); }
                    }
                }
                if head <= direct {
                    if effect.ret_b { result = join(result, m, &mut self.origins); }
                    if effect.ret_a { result = join(result, self.arena_mask(m), &mut self.origins); }
                }
            }
        }
        result
    }

    // Propagate explicit argument stores into captures of an invoked concrete closure.
    pub(super) fn nested_stores(&mut self, lambdas: Sources, actuals: &[(usize, Mask, u64, ExprId)]) {
        if lambdas == NONE || actuals.is_empty() { return; }
        let ids: Vec<_> = self.origins.get(lambdas).iter().map(|&(id, _)| id).collect();
        for raw in ids {
            let Some(ExprRes::Closure { thunk, captures }) = self.c.expr_res.get(&ExprId(raw)) else { continue };
            let par_n = self.c.fns[thunk.0 as usize].params.len();
            let base = par_n + 1;
            let indexed = &self.sum.stores[..self.sum.indexed_stores];
            let start = indexed.partition_point(|e| e.fid < thunk.0);
            let end = indexed.partition_point(|e| e.fid <= thunk.0);
            let edges: Vec<_> = indexed[start..end].to_vec();
            for e in edges {
                if (e.dst_slot as usize) < base || e.src_slot < 2 || e.src_slot as usize > par_n { continue; }
                let Some((name, outer, receiver)) = captures.get(e.dst_slot as usize - base) else { continue };
                let dst = if let Some(j) = outer { self.param_mask(self.sig.params.len() + j + 1) }
                    else if *receiver { SELF }
                    else { self.named(name) };
                let arg_slot = (e.src_slot - 1) as usize;
                let mut src = EMPTY;
                for &(slot, m, _, _) in actuals {
                    if slot == arg_slot { src = join(src, m, &mut self.origins); }
                }
                if (dst.0 | dst.1) != 0 && (src.0 | src.1) != 0 { self.add_edges(dst, src); }
            }
        }
    }
}
