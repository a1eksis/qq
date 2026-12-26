//! Replay dominating scalar guards in the verifier's relational domain.
//! A failed proof leaves the original call conflict intact.
use super::*;
use crate::ast::BinOp;
use crate::verify::range::{Limits, Rel, State as Domain, Val};

const LIMITS: Limits = Limits { rels: 48, conds: 0, slots: 0, steps: 64 };

#[derive(Default)]
struct Proof {
    keys: [u64; 8],
    facts: Domain,
}

impl Proof {
    fn slot(&mut self, key: u64) -> Option<u32> {
        let n = self.facts.vals.len();
        if let Some(i) = self.keys[..n].iter().position(|&k| k == key) { return Some(i as u32); }
        *self.keys.get_mut(n)? = key;
        self.facts.vals.push(Val::TOP);
        Some(n as u32)
    }
}

struct Guard<'a> {
    c: &'a Checked,
    cfg: &'a Scfg,
    st: &'a State,
    root: u64,
}

impl Guard<'_> {
    fn operand(&self, e: ExprId) -> Option<u64> {
        if self.c.ty_of(e) != self.c.types.u64_ { return None; }
        let key = |id: ExprId| {
            if !matches!(self.c.expr_res.get(&id), Some(ExprRes::Local(_))) { return None; }
            let k = root_key(self.cfg, *self.cfg.expr_places.get(&id.0)?);
            matches!(root_kind(k), SC_ROOT_PARAM | SC_ROOT_LOCAL).then_some(k)
        };
        match *self.c.program.arena.get_expr(e).0 {
            Expr::Ident(_) => key(e).filter(|&k| !self.st.is_addressed(k)),
            Expr::Field { base, .. } if matches!(self.c.expr_res.get(&e), Some(ExprRes::SliceLen)) =>
                key(base).filter(|&k| k == self.root),
            _ => None,
        }
    }

    // Every leaf must be pure, including the right operand of a short circuit.
    fn assume(&self, proof: &mut Proof, id: ExprId, truth: bool, depth: u8) -> Option<()> {
        if depth == 0 { return None; }
        let expr = self.c.program.arena.get_expr(id).0;
        if let Expr::ChainedCmp { vals, ops } = expr {
            if !truth || ops.len() > 6 || vals.len() != ops.len() + 1 { return None; }
            for (&op, pair) in ops.iter().zip(vals.windows(2)) {
                self.compare(proof, op, pair[0], pair[1], true)?;
            }
            return Some(());
        }
        let Expr::Binary { op, lhs, rhs } = *expr else { return None };
        if (op == BinOp::LogAnd && truth) || (op == BinOp::LogOr && !truth) {
            self.assume(proof, lhs, truth, depth - 1)?;
            return self.assume(proof, rhs, truth, depth - 1);
        }
        self.compare(proof, op, lhs, rhs, truth)
    }

    fn compare(&self, proof: &mut Proof, op: BinOp, lhs: ExprId, rhs: ExprId, truth: bool) -> Option<()> {
        let a = proof.slot(self.operand(lhs)?)?;
        let b = proof.slot(self.operand(rhs)?)?;
        use BinOp::*;
        let (x, r, y) = match (op, truth) {
            (Eq, true) | (Ne, false) => (a, Rel::Eq, b),
            (Ne, true) | (Eq, false) => (a, Rel::Ne, b),
            (Lt, true) | (Ge, false) => (a, Rel::LtU, b),
            (Le, true) | (Gt, false) => (a, Rel::LeU, b),
            (Gt, true) | (Le, false) => (b, Rel::LtU, a),
            (Ge, true) | (Lt, false) => (b, Rel::LeU, a),
            _ => return None,
        };
        proof.facts.add_rel(x, r, y, LIMITS).then_some(())
    }
}

pub(super) fn prove(c: &Checked, cfg: &Scfg, st: &State, root: u64, a: u64, b: u64, indices: bool) -> bool {
    if st.current_op == 0 || a == u64::MAX || b == u64::MAX || st.is_addressed(a) || st.is_addressed(b) || (indices && a == b) { return false; }
    let end = st.current_op as usize - 1;
    let Some(call) = cfg.ops.get(end) else { return false };
    let mut block = call.block;
    let mut stop = end;
    let mut proof = Proof::default();
    let guard = Guard { c, cfg, st, root };
    // Walk only unique predecessors. Stop at joins, back edges or any operation
    // that might change a guard operand. Work limits only decline a proof.
    for _ in 0..8 {
        if block == cfg.entry { break; }
        let incoming = cfg.blocks[block as usize].incoming as usize;
        if incoming == 0 || incoming > stop || end - incoming > 256 { break; }
        for op in &cfg.ops[incoming..stop] {
            if op.block != block || op.kind == SC_CHECK_SEND { continue; }
            if !matches!(op.kind, SC_COPY | SC_ASSIGN | SC_BORROW)
                || cfg.places.get(op.dst as usize).is_none_or(|p| p.root_kind != SC_ROOT_TEMP || p.projection_len != 0) { return false; }
        }
        stop = incoming - 1;
        let edge = cfg.ops[stop];
        if edge.kind != SC_EXIT || edge.subkind != SC_BRANCH || (block != edge.target && block != edge.target2) { break; }
        if cfg.blocks.get(edge.block as usize).is_none_or(|s| s.terminator_op as usize != stop) { break; }
        if edge.target != edge.target2 {
            if edge.flags != SC_GUARD || guard.assume(&mut proof, ExprId(edge.aux), block == edge.target, 6).is_none() { break; }
            let (Some(x), Some(y)) = (proof.slot(a), proof.slot(if a == b { root } else { b })) else { break };
            if proof.facts.check_rel(x, if indices { Rel::Ne } else { Rel::LeU }, y) == Some(true) { return true; }
        }
        block = edge.block;
    }
    false
}
