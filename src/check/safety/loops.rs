use super::*;

impl Checker<'_> {
    // Reserve the container for the loop, then bind the element like an indexed read.
    pub(super) fn element_owners(&self, arena: &Arena, iter: ExprId, elem: Option<TyId>, sum: &SafetySummaries, sc: &mut SCtx, st: &State) -> OwnerPair {
        let ty = self.expr_ty[iter.0 as usize];
        let place = ty != NO_TY && (matches!(self.types.get(ty), Ty::Array { .. }) || self.vec_buf_elem(ty).is_some());
        let mut own = self.expr_owners(arena, iter, sum, sc, st);
        if place { self.collect_place_owners(arena, iter, sum, sc, st, &mut own.0); }
        // A scalar Vec/Buf pins its field. The copied number borrows nothing.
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
        let mut cur = st.clone();
        let mut brk = State::default();
        let mut post = None;
        // Recheck writes after a back edge can retire an address proof.
        // Revisit a loop that relied on a binding the back edge may change.
        let proof = sc.auto.proof_uses;
        let mut converged = false;
        let cd = lp.cond.map_or(Dest::Read, |c| self.binding_dest(arena, c, lp.vars[0].is_some(), sum));
        for iter in 0..16 {
            let mut ls = cur.clone();
            sc.scopes.push(FxMap::default());
            let (v0e, v0pa, v0o) = match lp.cond {
                Some(c) => {
                    let pa = self.is_param_alias_expr(arena, c, sum, sc, &ls);
                    let e = self.safety_expr(arena, c, sum, sc, &mut ls, cd);
                    // The false edge exits before binding the payload.
                    post = Some(ls.clone());
                    let o = self.expr_owners(arena, c, sum, sc, &ls);
                    (e, pa, o)
                }
                None => (lp.v0_esc, lp.v0_pa, lp.v0_owners.clone()),
            };
            for (k, v) in lp.vars.into_iter().enumerate() {
                if let Some(vn) = v {
                    let vid = if let Some(c) = lp.cond { self.bind_condition(arena, c, vn, sum, sc, &mut ls) }
                        else { sc.def_var((6 + k as u32, lp.sid.0), vn) };
                    ls.bind(vid, k == 0 && v0e, k == 0 && v0pa, if k == 0 { v0o.clone() } else { Default::default() });
                    if k == 0 && let Some(&ty) = self.stmt_var_ty.get(&lp.sid) { self.note_const_view(vid, ty, &mut ls); }
                }
            }
            let mut edges = LoopEdges { in_index: !sc.index_roots.is_empty(), ..Default::default() };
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
            if !ls.diverged { edges.cont.union_from(&ls); edges.has_cont = true; }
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
            if edges.has_brk { brk.union_from(&edges.brk); }
            sc.scopes.pop();
            if !edges.has_cont { converged = true; break; }
            let before = cur.clone();
            cur.union_from(&edges.cont);
            if cur == before && (iter != 0 || proof == sc.auto.proof_uses) { converged = true; break; }
        }
        let (raii, deferred) = (std::mem::take(&mut st.raii), std::mem::take(&mut st.deferred));
        *st = post.unwrap_or(cur);
        st.union_from(&brk);
        if !converged { sc.saturate_state(st); }
        (st.raii, st.deferred) = (raii, deferred);
    }
}

impl SCtx {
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
