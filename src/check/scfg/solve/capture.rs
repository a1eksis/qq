//! Effects of a closure's hidden arguments at invocation.
use super::*;
use super::super::{args::actual_args, summary::{call_invoke_args, FnSummary, StoreEdge}};

// The closure value carries the identity of its first capture operation through
// copies, rebindings and joins. The identity itself has no storage lifetime.
const CLOSURE: u8 = 6;
pub(super) fn marker(d: &Dep) -> bool { root_kind(d.target) == CLOSURE }

pub(super) fn bind(st: &mut State, place: u64, origin: ScfgSpan) {
    if st.current_op == 0 { return; }
    let target = ((CLOSURE as u64) << 56) | st.current_op as u64;
    let _ = add_dep(st, Dep { place, target, origin, epoch: true, ..Dep::default() });
}

fn project(key: u64, path: u32) -> u64 {
    if path == SC_NO { return key; }
    copy_dep_place((key & 0xff00_0000_00ff_ffff) | ((path as u64) << 24), key, root_only(key)).unwrap_or(key)
}

struct Call<'a> {
    c: &'a Checked,
    cfg: &'a Scfg,
    st: &'a mut State,
    sum: &'a Summary,
    op: ScfgOp,
    emit: bool,
    out: &'a mut Vec<Diag>,
}

impl Call<'_> {
    fn owner(&self, key: u64) -> bool {
        self.cfg.ops.iter().any(|o| place_key(self.cfg, o.dst) == key && o.kind == SC_MOVE)
    }

    fn forward(&mut self, dst: u64, source: u64, arena: bool) {
        let span = self.op.span;
        let mut deps: Vec<_> = self.st.source_deps(source).filter(|d| d.lifetime()).copied().collect();
        if deps.is_empty() && (self.owner(source) || arena || !local_temp(source)) {
            deps.push(Dep { target: source, origin: span, ..Dep::default() });
        }
        for d in deps {
            if self.emit && local_temp(d.target) && (dst == u64::MAX || matches!(root_kind(dst), SC_ROOT_GLOBAL | SC_ROOT_PARAM)) {
                emit(self.out, diag(DIAG_ESCAPE, self.cfg, d.target, span, d.origin, span));
            }
            if dst != u64::MAX {
                let _ = add_dep(self.st, Dep { place: dst, kind: if arena { 3 } else { d.kind }, address: false, ..d });
            }
        }
    }

    fn effect(&mut self, key: u64, active: u64, bit: u64, cs: FnSummary, indirect: bool) {
        let span = self.op.span;
        let closes = cs.close_p & bit != 0;
        let reset = cs.reset_p & bit != 0;
        if cs.scalar_mut & bit != 0 { self.st.inval_scalar_fields(key, span); }
        if cs.mut_p & bit != 0 || closes || reset {
            let mut keys = vec![key];
            for d in &self.st.deps {
                if d.place == key && d.physical() && d.address { keys.push(d.target); }
            }
            for target in keys {
                if self.emit {
                    for i in 0..self.op.target {
                        let Some(&pid) = self.cfg.values.get((self.op.aux + i) as usize) else { break };
                        let arg = place_key(self.cfg, pid);
                        if arg != active && self.st.source_deps(arg).any(|d| d.lifetime() && overlap(d.target, target)) {
                            emit(self.out, diag(DIAG_ALIAS_MUT, self.cfg, key, span, span, span));
                        }
                    }
                }
                self.st.kill_splits(target);
                if closes {
                    let _ = add_event(&mut self.st.closed, target, span);
                    self.st.end_lifetime(target, span);
                } else {
                    self.st.inval_except(target, key, span, reset);
                }
            }
        }
        if cs.glob_p & bit != 0 { self.forward(u64::MAX, key, false); }
        if !indirect && (cs.ret_b | cs.ret_a) & bit != 0 {
            self.forward(place_key(self.cfg, self.op.dst), key, cs.ret_b & bit == 0);
        }
    }

    fn apply(&mut self, active: u64, indirect: bool, callback_args: &[(u32, u64)]) {
        let cfg = self.cfg;
        let ids: Vec<_> = self.st.deps.iter().filter(|d| d.place == active && marker(d)).map(|d| d.target).collect();
        for identity in ids {
            let start = (identity & 0x00ff_ffff) as usize - 1;
            let Some(first) = cfg.ops.get(start) else { continue };
            let Some(ExprRes::Closure { thunk, captures }) = self.c.expr_res.get(&ExprId(first.origin_expr)) else { continue };
            let fid = thunk.0 as usize;
            let Some(&cs) = self.sum.fns.get(fid) else { continue };
            let base = self.c.fns[fid].params.len() + 1;
            let mut keys = Vec::new();
            for op in cfg.ops[start..].iter().take(captures.len()) {
                if op.kind != SC_BORROW || op.subkind != 3 || op.origin_expr != first.origin_expr { break; }
                let key = place_key(cfg, op.place);
                keys.push(key);
                self.effect(key, active, slot_bit(base + op.aux as usize), cs, indirect);
            }
            let stores = &self.sum.stores;
            let start = stores.partition_point(|e| e.fid < thunk.0);
            for &edge in stores[start..].iter().take_while(|e| e.fid == thunk.0) {
                self.store(&keys, base, edge, indirect, callback_args);
            }
            // The mutating closure still holds its own live receiver. A captured
            // view of the same owner remains stale on subsequent invocations.
            let handles: Vec<_> = self.st.deps.iter().filter(|d| d.target == identity).map(|d| d.place).collect();
            for d in &mut self.st.deps {
                if d.reset_op == self.st.current_op && d.origin == first.span && handles.contains(&d.place) {
                    d.generation = 0;
                    d.reset_op = 0;
                }
            }
        }
    }

    fn store(&mut self, keys: &[u64], base: usize, edge: StoreEdge, indirect: bool,
             callback_args: &[(u32, u64)]) {
        let dst = edge.dst_slot as usize;
        let src = edge.src_slot as usize;
        if dst < base && src < base { return; }
        let slot = |i: usize| {
            if i >= base { return keys.get(i - base).copied(); }
            if indirect { return callback_args.iter().find_map(|&(slot, key)| (slot as usize == i).then_some(key)); }
            if i < 2 { return None; }
            self.cfg.values.get(self.op.aux as usize + i - 2).map(|&p| place_key(self.cfg, p))
        };
        let Some(d) = slot(dst) else { return };
        let Some(s) = slot(src) else { return };
        self.forward(project(d, edge.dst_path), project(s, edge.src_path), edge.arena_src);
    }

    fn argument_place(&self, slot: u32) -> Option<u64> {
        if slot == 0 { return (self.op.place != SC_NO).then(|| place_key(self.cfg, self.op.place)); }
        for (i, arg) in actual_args(self.c, self.op.origin_expr).enumerate() {
            if arg.param.unwrap_or(i) + 1 == slot as usize {
                return self.cfg.values.get(self.op.aux as usize + i).map(|&p| place_key(self.cfg, p));
            }
        }
        None
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn invoke(c: &Checked, cfg: &Scfg, st: &mut State, sum: &Summary, op: ScfgOp, cs: FnSummary, emit: bool, out: &mut Vec<Diag>) {
    let Some((Expr::Call { callee, .. }, _)) = c.program.arena.exprs.get(op.origin_expr as usize) else { return };
    let direct = matches!(c.types.get(c.ty_of(*callee)), Ty::Closure { .. });
    let args = actual_args(c, op.origin_expr).enumerate().take(op.target as usize).collect::<Vec<_>>();
    if !direct && !args.iter().any(|(i, arg)| sum.slot_facts(cs, arg.param.unwrap_or(*i) + 1).invoke_p) { return; }
    let emit = emit && st.trust == 0;
    let mut call = Call { c, cfg, st, sum, op, emit, out };
    if direct { call.apply(place_key(cfg, op.src), false, &[]); }
    let relations = call_invoke_args(c, sum, op.origin_expr);
    for (i, arg) in args {
        if sum.slot_facts(cs, arg.param.unwrap_or(i) + 1).invoke_p
            && let Some(&p) = cfg.values.get(op.aux as usize + i) {
            let callback_slot = arg.param.unwrap_or(i) as u32 + 1;
            let matches: Vec<_> = relations.iter().filter(|edge| edge.callback_slot == callback_slot).collect();
            if matches.is_empty() { call.apply(place_key(cfg, p), true, &[]); }
            for edge in matches {
                let Some(source) = call.argument_place(edge.source_slot) else { continue };
                let source = project(source, edge.source_path);
                let callback = project(place_key(cfg, p), edge.callback_path);
                call.apply(callback, true, &[(edge.callback_arg + 1, source)]);
            }
        }
    }
}
