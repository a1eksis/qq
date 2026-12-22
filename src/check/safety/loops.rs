use super::*;
use super::super::fstr::may_exit;

impl Checker<'_> {
    // Keep the caller's owner as we follow the helper's parameter through wrappers.
    pub(in super::super) fn iter_forward(&self, a: &Arena, sum: &SafetySummaries, sc: &SCtx, mut id: Option<ExprId>, key: u32) -> Option<usize> {
        let owner = if let Some(p) = id {
            let ExprRes::Local(n) = self.expr_res.get(&p)? else { return None };
            sc.lookup(n)?
        } else { sc.self_vid? };
        let mut call = ExprId(key ^ (1 << 30));
        let mut fid = match *self.expr_res.get(&call)? {
            ExprRes::MethodCall { func, recv } if Some(recv) == id => func,
            ExprRes::Fn(f) if self.fns[f.0 as usize].recv.is_some() == id.is_none() => f,
            _ => return None,
        };
        // A wrapper has just one successor. Doubling checkpoints catch short cycles early.
        let mut checkpoint = None;
        'chain: for step in 1..=self.fns.len() {
            if checkpoint == Some(fid) { return None; }
            if step.is_power_of_two() { checkpoint = Some(fid); }
            let f = &self.fns[fid.0 as usize];
            if f.ret != self.types.void || f.has_trust || f.has_arena_trust { return None; }
            let (actual, _, req, ens, body) = self.fn_bodies.get(fid.0 as usize)?;
            if *actual != fid || !req.is_empty() || !ens.is_empty() { return None; }
            let checked = (f.declared_effects.0 | f.inferred_effects.0) & Effects::MEM.0 == 0;
            if !checked && (step > 1 || body.len() > 1) { return None; }
            let mut root = f.recv.map(|_| "self");
            for (name, ty, _) in &f.params {
                if self.iter_value(*ty) { continue; }
                if root.is_some() || *ty == NO_TY || !matches!(self.types.get(*ty), Ty::Ptr { .. }) { return None; }
                let arg = self.actual(a, call, fid, name)?;
                if arg != id? && !matches!(a.get_expr(arg).0, Expr::AddrOf(v) if Some(*v) == id) { return None; }
                root = Some(name.as_str());
            }
            let root = root?;
            // Scalar updates cannot replace a reserved container. Whole roots still conflict.
            if checked && f.recv.is_some() && sum.scalar_receiver(fid) { return Some(cursor::ADVANCE); }
            let mut slot = None;
            for &sid in body {
                let Stmt::Expr(inner) = *a.get_stmt(sid).0 else { return None };
                if body.len() > 1 && self.expr_ty[inner.0 as usize] != self.types.void { return None; }
                let (g, target) = self.iter_operand(a, inner)?;
                let callee = &self.fns[g.0 as usize];
                if checked && body.len() == 1 && callee.is_private && target.map_or(
                    f.recv.is_some() && callee.recv.is_some(),
                    |v| matches!(self.expr_res.get(&v), Some(ExprRes::Local(n)) if n == root),
                ) {
                    (call, fid, id) = (inner, g, target);
                    continue 'chain;
                }
                let mut field = target?;
                if callee.recv.is_none() {
                    let Expr::AddrOf(v) = *a.get_expr(field).0 else { return None };
                    field = v;
                }
                if !self.numeric_storage(field, true) { return None; }
                let next = if f.recv.is_some() { self.direct_self_slot(a, field)? } else {
                    let Expr::Field { base, .. } = *a.get_expr(field).0 else { return None };
                    if !matches!(self.expr_res.get(&base), Some(ExprRes::Local(n)) if n == root) { return None; }
                    let ExprRes::FieldAccess(_, s) = *self.expr_res.get(&field)? else { return None };
                    s
                };
                // Check each distinct run here. The caller checks the final field.
                if let Some(prev) = slot.replace(next)
                    && prev != next && sc.iter_conflict(owner, Some(prev), None) { return None; }
            }
            return slot;
        }
        None
    }

    fn iter_value(&self, ty: TyId) -> bool {
        ty == self.types.str_ || self.numeric_element(ty, true)
    }

    fn iter_operand(&self, a: &Arena, call: ExprId) -> Option<(FnId, Option<ExprId>)> {
        let Expr::Call { args, .. } = a.get_expr(call).0 else { return None };
        let (fid, mut target) = match *self.expr_res.get(&call)? {
            ExprRes::MethodCall { recv, func } => (func, Some(recv)),
            ExprRes::Fn(g) => (g, None),
            ExprRes::PushFStr { recv: Some(recv), push_fn, need_alias_check: false, .. } => {
                // The fused argument has type void. Check each interpolation instead.
                let [arg] = args.as_slice() else { return None };
                let Expr::FStr(parts) = a.get_expr(arg.value).0 else { return None };
                for part in parts {
                    let FPart::Expr(id, _) = part else { continue };
                    let ty = self.expr_ty[id.0 as usize];
                    if may_exit(a, *id) || !self.numeric_element(ty, false) { return None; }
                }
                return Some((push_fn, Some(recv)));
            }
            _ => return None,
        };
        for arg in args {
            if target.is_none() && self.fns[fid.0 as usize].recv.is_none() && self.is_ty(arg.value, |t| matches!(t, Ty::Ptr { .. })) {
                target = Some(arg.value);
            } else if may_exit(a, arg.value) || !self.iter_value(self.expr_ty[arg.value.0 as usize]) { return None; }
        }
        Some((fid, target))
    }

    // Reserve the container for the loop, then bind the element like an indexed read.
    pub(super) fn element_owners(&self, arena: &Arena, iter: ExprId, elem: Option<TyId>, sum: &SafetySummaries, sc: &mut SCtx, st: &State) -> OwnerPair {
        let ty = self.expr_ty[iter.0 as usize];
        let place = ty != NO_TY && (matches!(self.types.get(ty), Ty::Array { .. }) || self.vec_buf_elem(ty).is_some());
        let mut own = self.expr_owners(arena, iter, sum, sc, st);
        if place { self.collect_place_owners(arena, iter, sum, sc, st, &mut own.0); }
        // Copying a numeric row does not borrow its vector. Pin only the field.
        if own.0.len() == 1 && let Some((v, f)) = self.index_slot(arena, iter, sc, st, true) && own.0.contains(&v) {
            sc.iter_owners.push(((v, Some(f)), None));
            return Default::default();
        }
        let copy = elem.filter(|&t| self.copied_pointer(t));
        sc.iter_owners.extend(own.0.iter().map(|&root| ((root, None), copy.filter(|_| root & SLICE_PARAM != 0))));
        if elem.is_some_and(|t| self.copied_row(t)) {
            if place {
                own.0.clear();
                own.1.clear();
                self.index_owners(arena, iter, sum, sc, st, &mut own);
            }
            own.0.retain(|v| v & ROW_TABLE == 0);
        }
        own
    }

    pub(super) fn safety_loop(&mut self, arena: &Arena, lp: &LoopParts<'_>, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, fe: &mut u64) {
        let mark = sc.match_owners.len();
        sc.auto.lseq += 1;
        let myl = sc.auto.lseq;
        let ploop = sc.auto.cloop;
        sc.auto.cloop = myl;
        let mut cur = st.clone();
        let mut brk = None;
        let mut post = None;
        // Recheck writes after a back edge can retire an address proof.
        // Revisit a loop that relied on a binding the back edge may change.
        let proof = sc.auto.proof_uses;
        let mut converged = false;
        let cd = lp.cond.map_or(Dest::Read, |c| self.binding_dest(arena, c, lp.vars[0].is_some(), sum));
        for iter in 0..16 {
            let mut ls = cur.clone();
            sc.scopes.push(FxMap::default());
            let (v0e, v0pa) = match lp.cond {
                Some(c) => {
                    let pa = self.is_param_alias_expr(arena, c, sum, sc, &ls);
                    let e = self.safety_expr(arena, c, sum, sc, &mut ls, cd);
                    // The false edge exits before binding the payload.
                    post = Some(ls.clone());
                    (e, pa)
                }
                None => (lp.v0_esc, lp.v0_pa),
            };
            for (k, v) in lp.vars.into_iter().enumerate() {
                if let Some(vn) = v {
                    let (esc, alias) = (k == 0 && v0e, k == 0 && v0pa);
                    let vid = if let Some(c) = lp.cond {
                        self.bind_condition(arena, c, (vn, esc, alias), sum, sc, &mut ls)
                    } else {
                        let v = sc.def_var((6 + k as u32, lp.sid.0), vn);
                        sc.splits.set_depth(v, sc.splits.depth + 1);
                        let owners = if k == 0 { lp.v0_owners.clone() } else { Default::default() };
                        ls.bind(v, esc, alias, owners);
                        v
                    };
                    if k == 0 && let Some(&ty) = self.stmt_var_ty.get(&lp.sid) { sc.set_var_ty(vid, ty); self.note_const_view(vid, ty, &mut ls); }
                }
            }
            let mut edges = LoopEdges { split_depth: sc.splits.depth + 1, in_index: !sc.index_roots.is_empty(), ..Default::default() };
            if let Some(f) = lp.filter {
                self.safety_expr(arena, f, sum, sc, &mut ls, Dest::Read);
                // The rejected element skips the body and its invariants.
                edges.cont = ls.clone();
                edges.has_cont = true;
            }
            for &iv in lp.invs { self.safety_expr(arena, iv, sum, sc, &mut ls, Dest::Read); }
            // Body defers precede the postcondition. The binding outlives both.
            let binding = !lp.invs.is_empty() && !sc.auto.bindings.is_empty();
            if binding { sc.cleanups.push(std::mem::take(&mut sc.auto.bindings)); }
            edges.cleanup_depth = sc.cleanups.len();
            sc.loops.push(edges);
            let mut lfe = *fe;
            self.safety_block(arena, lp.body, sum, sc, &mut ls, Dest::Statement, if iter == 0 { fe } else { &mut lfe });
            let mut edges = sc.loops.pop().unwrap();
            if !ls.diverged {
                if edges.has_cont { edges.cont.union_from(&ls); }
                else { edges.cont = ls.clone(); edges.has_cont = true; }
            }
            // Check before the next condition replaces a moved or closed binding.
            if lp.cond.is_some() && lp.vars[0].is_some() && edges.has_cont {
                for &iv in lp.invs { self.safety_expr(arena, iv, sum, sc, &mut edges.cont, Dest::Read); }
            }
            if binding {
                let depth = sc.cleanups.len() - 1;
                if edges.has_cont { self.run_cleanups_to(arena, depth, sum, sc, &mut edges.cont, &mut lfe); }
                if edges.has_brk { self.run_cleanups_to(arena, depth, sum, sc, &mut edges.brk, &mut lfe); }
                sc.cleanups.pop();
            }
            if edges.has_cont { self.check_loop_escapes(arena, lp.sid, &edges.cont, sum, sc, myl); }
            if edges.has_brk {
                self.check_loop_escapes(arena, lp.sid, &edges.brk, sum, sc, myl);
                State::merge_into(&mut brk, edges.brk.clone());
            }
            sc.scopes.pop();
            sc.match_owners.truncate(mark);
            if !edges.has_cont { converged = true; break; }
            let before = cur.clone();
            cur.union_from(&edges.cont);
            if cur == before && (iter != 0 || proof == sc.auto.proof_uses) { converged = true; break; }
        }
        sc.auto.cloop = ploop;
        let (raii, deferred) = (std::mem::take(&mut st.raii), std::mem::take(&mut st.deferred));
        *st = post.unwrap_or(cur);
        if let Some(brk) = brk { st.union_from(&brk); }
        if !converged { sc.saturate_state(st); }
        (st.raii, st.deferred) = (raii, deferred);
    }

    fn check_loop_escapes(&mut self, arena: &Arena, sid: StmtId, st: &State, sum: &SafetySummaries, sc: &mut SCtx, myl: u32) {
        if sc.in_trust || sc.fn_has_mem || st.borrows.is_empty() { return; }
        let span = arena.get_stmt(sid).1;
        for (&v, owners) in &st.borrows {
            if sc.auto.born.get(v as usize).copied().unwrap_or(0) >= myl || v >= sc.vid_name.len() as VarId { continue; }
            for &o in owners {
                if o & (SLICE_PARAM | ROW_TABLE) != 0 || super::globals::is_global_owner(o) { continue; }
                if sc.auto.born.get(o as usize).copied().unwrap_or(0) < myl { continue; }
                let ty = sc.var_ty(o);
                if ty != NO_TY && sum.is_owning_ty(&self.types, ty) { continue; }
                let msg = format!("reference to loop-scoped variable '{}' cannot escape loop", sc.name_of(o));
                self.emit_e122(sc, span, msg);
                return;
            }
        }
    }
}

impl SCtx {
    pub(in super::super) fn iter_conflict(&self, owner: VarId, index: Option<usize>, via: Option<TyId>) -> bool {
        self.iter_owners.iter().any(|&((v, slot), copy)|
            v == owner && slot.zip(index).is_none_or(|(a, b)| a == b) && (via.is_none() || via != copy)
        )
    }

    fn saturate_state(&self, st: &mut State) {
        st.independent.clear();
        st.inherited.clear();
        let all: Vec<VarId> = (0..self.vid_name.len() as VarId).collect();
        for &v in &all { st.alias.insert(v); }
        for (&s, owners) in &st.borrows {
            if let Some(&o) = owners.iter().next() { st.invalidated.entry(s).or_insert((o, None)); }
        }
        for (&s, owners) in &st.arena_borrows {
            if let Some(&o) = owners.iter().next() { st.invalidated.entry(s).or_insert((o, None)); }
        }
    }
}
