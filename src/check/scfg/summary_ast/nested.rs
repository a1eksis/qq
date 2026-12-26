//! Concrete closure values retain their capture bindings through local copies and joins.
use super::*;

impl Walk<'_> {
    pub(super) fn closure_mask(&mut self, id: ExprId) -> Mask {
        if let Some(ExprRes::Closure { thunk, captures }) = self.c.expr_res.get(&id) {
            let base = self.c.fns[thunk.0 as usize].params.len() + 1;
            for (i, (name, outer, receiver)) in captures.iter().enumerate() {
                if outer.is_none() && !receiver && let Some(local) = self.locals.iter().rposition(|(n, ..)| n == name) {
                    self.origins.capture(thunk.0, (base + i) as u32, local);
                }
            }
        }
        let mut m = EMPTY;
        m.6 = self.origins.single(id.0, 0);
        m
    }

    fn capture_mask(&mut self, fid: u32, slot: u32, (_, outer, receiver): &(String, Option<usize>, bool)) -> Mask {
        if let Some(j) = outer { self.param_mask(self.sig.params.len() + j + 1) }
        else if *receiver { SELF }
        else { self.origins.captured(fid, slot).map_or(EMPTY, |i| self.locals[i].1) }
    }

    // Only inline projections change the contents of the captured binding.
    // A pointer or slice load redirects the write to separate storage.
    fn inline_capture(&self, mut id: ExprId) -> bool {
        loop {
            match self.c.program.arena.exprs.get(id.0 as usize).map(|e| &e.0) {
                Some(Expr::Field { base, .. }) if matches!(self.c.types.get(self.c.ty_of(*base)), Ty::Struct(_)) => id = *base,
                Some(Expr::Index { base, .. }) if matches!(self.c.types.get(self.c.ty_of(*base)), Ty::Array { .. }) => id = *base,
                _ => return matches!(self.c.expr_res.get(&id), Some(ExprRes::Capture(..))),
            }
        }
    }

    // A captured local can receive a view that is used after the call.
    // A store through a captured pointer leaves the pointer binding intact.
    fn capture_store(&mut self, fid: u32, slot: u32, cap: &(String, Option<usize>, bool), src: Mask) {
        let dst = self.capture_mask(fid, slot, cap);
        let mut direct = false;
        let mut through = false;
        for write in &self.sum.capture_writes[fid as usize] {
            if write.slot != slot { continue; }
            if write.store && self.inline_capture(ExprId(write.expr)) { direct = true; }
            else { through = true; }
        }
        if direct && let Some(local) = self.origins.captured(fid, slot) {
            let current = &mut self.locals[local].1;
            *current = join(*current, src, &mut self.origins);
            if !through { return; }
        }
        self.add_edges(dst, src);
    }

    // New edges append after the indexed prefix. Read each by value to avoid copying the entire row.
    fn thunk_edges(&self, fid: u32) -> std::ops::Range<usize> {
        let edges = &self.sum.stores[..self.sum.indexed_stores];
        edges.partition_point(|e| e.fid < fid)..edges.partition_point(|e| e.fid <= fid)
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
            // A callback may write one capture through another, even with no explicit arguments.
            if captures.len() > 1 {
                for i in self.thunk_edges(thunk.0) {
                    let e = self.sum.stores[i];
                    if (e.dst_slot as usize) < base || (e.src_slot as usize) < base { continue; }
                    let Some(d) = captures.get(e.dst_slot as usize - base) else { continue };
                    let Some(s) = captures.get(e.src_slot as usize - base) else { continue };
                    let mut src = self.capture_mask(thunk.0, e.src_slot, s);
                    if e.arena_src { src = self.arena_mask(src); }
                    self.capture_store(thunk.0, e.dst_slot, d, src);
                }
            }
            for (i, cap) in captures.iter().enumerate() {
                let m = self.capture_mask(thunk.0, (base + i) as u32, cap);
                let effect = self.sum.slot_facts(summary, base + i);
                let mut flags = effect.write_flags();
                if effect.close_p { flags |= MUTATE; }
                if cap.1.is_some() && flags != 0 {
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

    // Map stores between a visible argument and a captured binding in either direction.
    pub(super) fn nested_stores(&mut self, lambdas: Sources, actuals: &[(usize, Mask, u64, ExprId)]) {
        if lambdas == NONE || actuals.is_empty() { return; }
        let ids: Vec<_> = self.origins.get(lambdas).iter().map(|&(id, _)| id).collect();
        for raw in ids {
            let Some(ExprRes::Closure { thunk, captures }) = self.c.expr_res.get(&ExprId(raw)) else { continue };
            let par_n = self.c.fns[thunk.0 as usize].params.len();
            let base = par_n + 1;
            for i in self.thunk_edges(thunk.0) {
                let e = self.sum.stores[i];
                let (dst, src) = (e.dst_slot as usize, e.src_slot as usize);
                let (arg, cap) = if dst >= base { (src, dst) } else { (dst, src) };
                if arg < 2 || arg > par_n || cap < base { continue; }
                let Some(capture) = captures.get(cap - base) else { continue };
                let mut actual = EMPTY;
                for &(slot, m, _, _) in actuals {
                    if slot == arg - 1 { actual = join(actual, m, &mut self.origins); }
                }
                let mut src = if dst >= base { actual } else { self.capture_mask(thunk.0, e.src_slot, capture) };
                if e.arena_src { src = self.arena_mask(src); }
                if dst >= base { self.capture_store(thunk.0, e.dst_slot, capture, src); }
                else { self.add_edges(actual, src); }
            }
        }
    }
}
