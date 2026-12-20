use super::*;

impl Checker<'_> {
    pub(super) fn safety_loop(&mut self, arena: &Arena, lp: &LoopParts<'_>, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, fe: &mut u64) {
        let mut cur = st.clone();
        let mut brk = State::default();
        let mut converged = false;
        for iter in 0..16 {
            let mut ls = cur.clone();
            sc.scopes.push(FxMap::default());
            let (v0e, v0pa, v0o) = match lp.cond {
                Some(c) => {
                    let pa = self.is_param_alias_expr(arena, c, sum, sc, &ls);
                    let e = self.safety_expr(arena, c, sum, sc, &mut ls, Dest::Read);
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
                }
            }
            if let Some(f) = lp.filter { self.safety_expr(arena, f, sum, sc, &mut ls, Dest::Read); }
            for &iv in lp.invs { self.safety_expr(arena, iv, sum, sc, &mut ls, Dest::Read); }
            // Body defers precede the postcondition. The binding outlives both.
            let binding = !lp.invs.is_empty() && !sc.auto.bindings.is_empty();
            if binding { sc.cleanups.push(std::mem::take(&mut sc.auto.bindings)); }
            sc.loops.push(LoopEdges { cleanup_depth: sc.cleanups.len(), in_index: !sc.index_roots.is_empty(), ..Default::default() });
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
            if cur == before { converged = true; break; }
        }
        if !converged { sc.saturate_state(&mut cur); }
        let (raii, deferred) = (std::mem::take(&mut st.raii), std::mem::take(&mut st.deferred));
        *st = cur;
        st.union_from(&brk);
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
