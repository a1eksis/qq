//! Definite closes must occur on every branch and before every exit.
use super::*;
use super::super::summary::{ClosePath, MUST_CLOSE};

#[derive(Default, Clone, Copy)]
pub(super) struct Closed { low: u64, high: Sources }

impl Closed {
    pub(super) fn intersect(self, other: Self, origins: &mut Origins) -> Self {
        Self { low: self.low & other.low, high: origins.intersect(self.high, other.high) }
    }
}

#[derive(Default)]
pub(super) struct Flow { pub current: Closed, exits: Option<Closed> }

impl Flow {
    fn at_exit(&self, origins: &mut Origins) -> Closed {
        match self.exits {
            Some(prior) => prior.intersect(self.current, origins),
            None => self.current,
        }
    }

    pub(super) fn exit(&mut self, origins: &mut Origins) {
        self.exits = Some(self.at_exit(origins));
    }
}

fn add(sum: &mut Summary, fid: u32, edge: ClosePath) {
    let row = &mut sum.close_paths[fid as usize];
    if !row.contains(&edge) { row.push(edge); row.sort_unstable(); }
}

impl Walk<'_> {
    pub(super) fn failure_payload(&mut self, sid: StmtId) {
        if let Some(&value) = self.c.program.arena.fail_payloads.get(&sid) {
            self.expr(value);
        }
    }

    pub(super) fn guard(&mut self, sid: StmtId, cond: ExprId, action: &GuardAction) {
        self.expr(cond);
        let (value, returns) = match *action {
            GuardAction::Fail(_) => (self.c.program.arena.fail_payloads.get(&sid).copied(), false),
            GuardAction::Return(value) => (value, true),
            GuardAction::Break | GuardAction::Continue => return,
        };
        let continuing = self.close.current;
        // Keep effects from the exit without changing the surviving branch's bindings.
        let locals: Vec<_> = value.map_or_else(Vec::new, |_| self.locals.iter().map(|entry| entry.1).collect());
        if let Some(value) = value {
            if returns {
                let result = self.payload(value, Some(self.sig.ret));
                self.returned(result);
            } else {
                self.expr(value);
            }
        }
        self.close.exit(&mut self.origins);
        self.close.current = continuing;
        for (entry, previous) in self.locals.iter_mut().zip(locals) { entry.1 = previous; }
    }

    pub(super) fn finish_closes(&mut self) {
        let closed = self.close.at_exit(&mut self.origins);
        self.cur.must_close |= closed.low;
        for &(slot, _) in self.origins.get(closed.high) {
            self.sum.slots.record(&mut self.cur, slot, MUST_CLOSE);
        }
    }

    // Returning a wrapper by value does not transfer ownership of its pointer fields.
    pub(super) fn forward_closes(&mut self, fid: u32, input: u32, id: ExprId, m: Mask) {
        if self.sum.close_paths[fid as usize].is_empty() || (m.0 | m.1) == 0 { return; }
        for i in 0..self.sum.close_paths[fid as usize].len() {
            let e = self.sum.close_paths[fid as usize][i];
            if e.slot != input || e.callback != 0 || e.path == 0 { continue; }
            for (slot, arena) in self.origins.slots(m.0, m.1, m.5) {
                if arena || slot == 0 || slot as usize > self.sig.params.len() { continue; }
                let path = store::compose_path(self.store_path(id, slot), e.path);
                if path != super::super::ir::SC_NO { add(self.sum, self.fid, ClosePath { slot, path, ..e }); }
            }
        }
    }

    // A close through a field targets the selected owner. Keep its path and
    // the callback slot so each invocation can select its own close effects.
    pub(super) fn close_path(&mut self, id: ExprId, source: Mask, invoked: Mask, arg: u32, definite: bool) {
        let ty = self.c.ty_of(id);
        if !matches!(self.c.types.get(ty), Ty::Ptr { .. }) { return; }
        let callback = if invoked.0.is_power_of_two() && invoked.0 < 1 << 63 { invoked.0.trailing_zeros() } else { 0 };
        let mut wide = None;
        for (slot, arena) in self.origins.slots(source.0, source.1, source.5) {
            if arena || slot == 0 || slot as usize > self.sig.params.len() { continue; }
            let mut path = self.store_path(id, slot);
            if path == 0 && definite {
                if slot < 63 { self.close.current.low |= 1 << slot; }
                else { wide = Some(slot); }
            }
            if path == super::super::ir::SC_NO {
                // A local returned pointer may still designate the incoming owner.
                if !matches!(self.c.program.arena.get_expr(id).0, Expr::Ident(_))
                    || self.sig.params[slot as usize - 1].1 != ty { continue; }
                path = 0;
            }
            add(self.sum, self.fid, ClosePath { slot, path, callback, arg });
        }
        // Only the parameter named by this expression can have a direct path.
        if let Some(slot) = wide {
            let one = self.origins.param(slot as usize);
            self.close.current.high = self.origins.join(self.close.current.high, one);
        }
    }
}
