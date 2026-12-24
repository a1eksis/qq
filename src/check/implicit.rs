//! Plan destruction on the same paths that check borrowing and moves.
use super::collect::Checker;
use super::fx::{FxMap, NO_TY};
use super::safety_defer::Cleanup;
use super::safety_state::{Dest, OwnerPair, SCtx, State, VarId};
use super::safety_sum::SafetySummaries;
use super::*;

pub(crate) fn borrowed_format(arena: &Arena, id: ExprId) -> Option<ExprId> {
    let Expr::AddrOf(src) = *arena.get_expr(id).0 else { return None };
    matches!(arena.get_expr(src).0, Expr::FStr(_)).then_some(src)
}

// A merged state can contain both possibilities. Never infer liveness by
// negating the may-have-moved bit used to reject reads.
pub(crate) const LIVE: u8 = 1;
const DEAD: u8 = 2;

pub(crate) type Arm = (ExprId, usize);

#[derive(Clone, Copy, Hash, PartialEq, Eq, Debug)]
pub(crate) enum Binding {
    Param(FnId, usize),
    Cond(ExprId),
    Payload(Arm, usize),
    Scrutinee(Arm),
    Ignored(Arm, usize, usize),
    Local(StmtId, usize),
}

#[derive(Clone, Copy)]
pub(crate) struct Owner {
    pub caller: FnId,
    pub span: Span,
    pub ty: TyId,
    pub method: Option<FnId>,
    pub armed: bool,
    pub exits: u8,
    pub flag: bool,
    // An early return inside trust still closes outer locals in their declaration scope.
    scope_trusted: bool,
    // Only live closes contribute, including replacements before the final move.
    pub trusted: bool,
}

impl Owner {
    pub(super) fn new(caller: FnId, span: Span, ty: TyId) -> Self {
        Self { caller, span, ty, method: None, armed: true, exits: 0, flag: false, scope_trusted: false, trusted: true }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Temp { Pending, ArgGuard, Deref, Discard }

#[derive(Default)]
pub(crate) struct Plans {
    pub owners: Vec<Owner>,
    pub temps: FxMap<ExprId, (FnId, Temp)>,
    pub by_site: FxMap<Binding, usize>,
    pub arm_moves: FxMap<Arm, usize>,
    pub changes: FxMap<ExprId, Vec<(usize, bool)>>,
    pub fields: FxMap<usize, Vec<(usize, usize)>>,
    pub writes: FxMap<Binding, (usize, u8)>,
    pub mutations: FxMap<StmtId, usize>,
}

#[derive(Default)]
pub(super) struct Locals {
    pub caller: Option<FnId>,
    pub callback: Option<ExprId>,
    pub allowed_addr: Option<ExprId>,
    pub bindings: Vec<Cleanup>,
    pub ids: FxMap<VarId, usize>,
    pub pointees: FxMap<VarId, VarId>,
    pub guard_views: Vec<(VarId, VarId)>,
    pub string_records: FxMap<VarId, VarId>,
    pub wrapper_slots: FxMap<VarId, (usize, VarId)>,
    pub proof_uses: usize,
    pub born: Vec<u32>,
    pub lseq: u32,
    pub cloop: u32,
    pub conditional: bool,
    pub arm: Option<Arm>,
    argument: Option<ExprId>,
    pending: Vec<VarId>,
}

impl Plans {
    pub(super) fn ret_local(&self, sc: &SCtx, name: &str, id: ExprId, aggregate: ExprId, out: &mut Vec<VarId>) {
        let Some(v) = sc.lookup(name) else { return };
        // A moved owner can only be closed on another path. An earlier operand
        // transfers at aggregate construction, after any fallible siblings.
        if let Some(&i) = sc.auto.ids.get(&v) {
            let disarmed = |e| self.changes.get(&e).is_some_and(|c| c.contains(&(i, false)));
            if disarmed(id) || (aggregate != id && disarmed(aggregate)) { return; }
        }
        if !out.contains(&v) { out.push(v); }
    }

    fn record(&mut self, id: ExprId, index: usize, live: bool) {
        let changes = self.changes.entry(id).or_default();
        if !changes.contains(&(index, live)) { changes.push((index, live)); }
    }

    pub(super) fn disarm(&mut self, sc: &SCtx, st: &mut State, v: VarId, id: ExprId) {
        if let Some(bit) = st.live.get_mut(&v) {
            *bit = DEAD;
            self.record(id, sc.auto.ids[&v], false);
        }
    }

    pub(super) fn take(&mut self, sc: &mut SCtx, st: &mut State, v: VarId, id: ExprId) {
        let Some(state) = st.live.get_mut(&v) else { return };
        if let Some(arm) = sc.auto.arm {
            *state = DEAD;
            self.arm_moves.insert(arm, sc.auto.ids[&v]);
            return;
        }
        if sc.auto.argument == Some(id) {
            sc.auto.pending.push(v);
            return;
        }
        self.disarm(sc, st, v, id);
    }
}

impl Checker<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_expr(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, dest: Dest) -> bool {
        // Plan at the producer. An optional test can select a fresh value on
        // one branch and a borrowed place on the other.
        let discard = dest.discards() && sum.is_owning_expr(&self.types, &self.expr_ty, id)
            && (self.produces_owner(arena, id) || (dest == Dest::Discard && self.is_local_expr(id)));
        if discard {
            self.check_temp_cleanup(arena, sc, st, sum, id);
            self.drop_temp(arena, sc, id, sc.in_trust, Temp::Discard);
        }
        let many = match arena.get_expr(id).0 {
            Expr::Call { args, .. } => args.len() > 1,
            Expr::StructLit { fields, .. } => fields.len() > 1,
            Expr::ArrayLit(items) => items.len() > 1,
            _ => false,
        };
        let pending = matches!(self.drops.implicit.temps.get(&id), Some((_, Temp::Pending)));
        if !many && !discard && !pending { return self.read_expr(arena, id, sum, sc, st, dest, false); }
        let depth = sc.cleanups.last().map_or(0, Vec::len);
        let mark = sc.auto.pending.len();
        let result = self.read_expr(arena, id, sum, sc, st, dest, false);
        while sc.auto.pending.len() > mark {
            let v = sc.auto.pending.pop().unwrap();
            self.drops.implicit.disarm(sc, st, v, id);
        }
        if let Some(scope) = sc.cleanups.last_mut() { scope.truncate(depth); }
        if pending && !st.diverged { self.check_temp_cleanup(arena, sc, st, sum, id); }
        if discard { self.invalidate_temp(arena, id, sum, sc, st); }
        result
    }

    // Only a later operand can strand a completed rvalue. Named sources keep
    // their lexical guard until dispatch, and a failing producer owns no value.
    pub(super) fn operand(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, later: bool) -> bool {
        if !later || !sum.is_owning_expr(&self.types, &self.expr_ty, id) {
            return self.safety_expr(arena, id, sum, sc, st, Dest::Move);
        }
        let source = super::safety_util::peel_casts(arena, id);
        if matches!(arena.get_expr(source).0, Expr::Ident(_)) {
            let prev = sc.auto.argument.replace(source);
            let escapes = self.safety_expr(arena, id, sum, sc, st, Dest::Move);
            sc.auto.argument = prev;
            return escapes;
        }
        let escapes = self.safety_expr(arena, id, sum, sc, st, Dest::Move);
        if !matches!(arena.get_expr(source).0, Expr::None)
            && !matches!(self.expr_res.get(&source), Some(ExprRes::FStr { mode, .. }) if *mode != FStrMode::Owned)
            && let Some(scope) = sc.cleanups.last_mut() {
            scope.push(Cleanup::Pending(id, sc.in_trust));
        }
        escapes
    }

    pub(super) fn produces_owner(&self, arena: &Arena, id: ExprId) -> bool {
        matches!(arena.get_expr(id).0, Expr::Call { .. } | Expr::ArrayLit(_) | Expr::StructLit { .. } | Expr::FStr(_))
            || matches!(self.expr_res.get(&id), Some(ExprRes::EnumVal(..)))
    }

    // Until dispatch, a later operand can return through the receiver's
    // cleanup. Its close may invalidate a global read by an outer defer.
    pub(super) fn pending_receiver(&self, sc: &mut SCtx, owner: ExprId, sum: &SafetySummaries) -> Option<(ExprId, usize)> {
        let &(method, Temp::Pending) = self.drops.implicit.temps.get(&owner)? else { return None };
        if sum.globals.fn_mut_mask(method) == 0 { return None; }
        let scope = sc.cleanups.last_mut()?;
        let depth = scope.len();
        scope.push(Cleanup::Pending(owner, sc.in_trust));
        Some((owner, depth))
    }

    pub(super) fn check_temp_cleanup(&mut self, arena: &Arena, sc: &mut SCtx, st: &State, sum: &SafetySummaries, id: ExprId) {
        if self.closes_borrow(sum, self.expr_ty[id.0 as usize]) {
            let owners = self.expr_owners(arena, id, sum, sc, st).0;
            self.check_live_borrow(sc, st, id, arena.get_expr(id).1, owners.into_iter());
        }
    }

    pub(super) fn invalidate_temp(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if let Some(&(method, _)) = self.drops.implicit.temps.get(&id) {
            self.invalidate_globals(sc, st, sum.globals.fn_mut_mask(method), None, id.0 | (1 << 30), arena.get_expr(id).1);
        }
    }

    pub(super) fn drop_temp(&mut self, arena: &Arena, sc: &SCtx, id: ExprId, trusted: bool, when: Temp) {
        if self.drops.implicit.temps.contains_key(&id) { return; }
        if let Some((_, method)) = self.temp_owner(arena, sc, self.expr_ty[id.0 as usize], arena.get_expr(id).1, trusted) {
            self.drops.implicit.temps.insert(id, (method, when));
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn drop_ignored(&mut self, arena: &Arena, sc: &mut SCtx, st: &mut State, sum: &SafetySummaries,
                              site: Binding, ty: TyId, span: Span) {
        let idx = if let Some(&i) = self.drops.implicit.by_site.get(&site) { i } else {
            let Some((i, _)) = self.temp_owner(arena, sc, ty, span, sc.in_trust) else { return };
            self.drops.implicit.by_site.insert(site, i);
            i
        };
        self.invalidate_drop(sc, st, sum, idx, idx as u32 | (1 << 28), span);
    }

    fn invalidate_drop(&mut self, sc: &mut SCtx, st: &mut State, sum: &SafetySummaries, idx: usize, key: u32, span: Span) {
        if let Some(method) = self.drops.implicit.owners[idx].method {
            self.invalidate_globals(sc, st, sum.globals.fn_mut_mask(method), None, key, span);
        }
    }

    fn temp_owner(&mut self, arena: &Arena, sc: &SCtx, ty: TyId, span: Span, trusted: bool) -> Option<(usize, FnId)> {
        let caller = sc.auto.caller?;
        let method = self.lookup_close_fn(arena, ty, span, true)?;
        let owners = &mut self.drops.implicit.owners;
        let index = owners.len();
        owners.push(Owner { method: Some(method), exits: LIVE, trusted, ..Owner::new(caller, span, ty) });
        Some((index, method))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn track_local(&mut self, sc: &mut SCtx, st: &mut State, sum: &SafetySummaries, site: Binding,
                               var: VarId, ty: TyId, span: Span, armed: bool) {
        let Some(caller) = sc.auto.caller else { return };
        if ty == NO_TY || !sum.is_owning_ty(&self.types, ty) { return; }
        let plans = &mut self.drops.implicit;
        let idx = *plans.by_site.entry(site).or_insert_with(|| {
            let idx = plans.owners.len();
            plans.owners.push(Owner { armed, scope_trusted: sc.in_trust, ..Owner::new(caller, span, ty) });
            idx
        });
        sc.auto.ids.insert(var, idx);
        st.live.insert(var, if armed { LIVE } else { DEAD });
        if !armed { st.first.insert(var, (0, 0)); }
        let item = Cleanup::Implicit(var);
        if matches!(site, Binding::Local(..)) {
            sc.cleanups.last_mut().unwrap().push(item);
        } else {
            sc.auto.bindings.push(item);
        }
    }

    pub(super) fn bind_condition(
        &mut self, arena: &Arena, id: ExprId, (name, esc, alias): (&str, bool, bool),
        sum: &SafetySummaries, sc: &mut SCtx, st: &mut State,
    ) -> VarId {
        let ty = self.expr_ty[id.0 as usize];
        // Resolve the source before shadowing it in "if x=x".
        let mut owners = self.expr_owners(arena, id, sum, sc, st);
        let var = sc.intern_vid((4, id.0), name);
        sc.splits.set_depth(var, sc.splits.depth + 1);
        self.bind_string_child(sum, sc, var, id);
        let inner_ty = if ty == NO_TY { None } else { self.types.unwrap_opt(ty) };
        let payload = inner_ty.filter(|&inner| sum.is_move_ty(&self.types, inner));
        let mut view = owners.0.iter().copied().find(|&root|
            owners.1.is_empty() && self.cursor_view(arena, id, root, sum, sc));
        if let Some(inner) = payload && let Expr::Deref(p) | Expr::Field { base: p, .. } = *arena.get_expr(id).0
            && self.is_ty(p, |t| matches!(t, Ty::Ptr { is_const: true, .. })) {
            if !sc.in_trust && !sc.fn_has_mem
                && super::safety::thread::has_interior_mut(&self.types, self.mod_meta(), inner, &mut Vec::new())
            {
                self.emit_e123(sc, id, arena.get_expr(id).1, "cannot borrow interior-mutable payload by value through pointer".into());
            }
            let field = matches!(arena.get_expr(id).0, Expr::Field { .. });
            if field || owners.0.is_empty() {
                self.collect_place_owners(arena, id, sum, sc, st, &mut owners.0);
            }
            if field && !self.is_escape_expr_ty(id)
                && let Some(ExprRes::Local(n)) = self.expr_res.get(&p) && let Some(v) = sc.lookup(n)
                && let Some((root, _)) = self.close_pointee(sc, st, v, self.expr_ty[p.0 as usize])
                && owners.0.contains(&root) { view = Some(root); }
            sc.match_owners.push((var, true));
        } else {
            self.check_const_value(arena, id, None, sum, sc);
            if let Some(inner) = payload {
                self.consume_place(arena, id, sum, sc, st);
                self.track_local(sc, st, sum, Binding::Cond(id), var, inner, arena.get_expr(id).1, true);
            }
        }
        sc.scopes.last_mut().unwrap().insert(name.to_string(), var);
        st.bind(var, esc, alias, owners);
        if payload.is_none() && let Some(inner) = inner_ty
            && (matches!(self.types.get(inner), Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Iface(_) | Ty::Closure { .. }) || self.is_wrapper_target(inner)) {
            self.mark_inherited(arena, var, id, sum, sc, st);
        }
        if let Some(root) = view { st.fields.insert((var, root), super::safety::cursor::VIEW); }
        self.intra_record_local(arena, var, id, sum, sc, st);
        var
    }

    pub(super) fn arm_call(&mut self, arena: &Arena, place: ExprId, id: ExprId, sc: &SCtx, st: &mut State) {
        if !st.live.is_empty() && let Some(v) = self.local_root_vid(arena, place, sc) {
            if let Some((seen, _)) = st.first.get_mut(&v) { *seen = u64::MAX; }
            if let Some(bit) = st.live.get_mut(&v) && *bit != LIVE {
                *bit = LIVE;
                self.drops.implicit.record(id, sc.auto.ids[&v], true);
            }
        }
    }

    // The parent remains armed. A field needs its own effect edge even when
    // the caller returns the whole record and never closes its other fields.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn replace_field(&mut self, arena: &Arena, sid: StmtId, target: ExprId, reinit: bool,
                                own: &OwnerPair, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        let Some((v, idx)) = self.replacement_slot(arena, sid, target, sc, st, reinit) else { return };
        let ty = self.expr_ty[target.0 as usize];
        let span = arena.get_stmt(sid).1;
        let bits = if !reinit { LIVE } else {
            let (Expr::Field { name, .. } | Expr::Ident(name)) = arena.get_expr(target).0 else { return };
            let field = format!(".{name}");
            let mut bits = 0;
            for ((root, path), &maybe) in &st.closed_paths {
                if *root != v || !super::safety_state::paths_overlap(&field, path) { continue; }
                if path != &field { bits = 0; break; }
                bits = if maybe { LIVE | DEAD } else { DEAD };
            }
            if bits == 0 {
                self.emit_e123(sc, target, span, "cannot replace a field with a closed subfield".into());
                return;
            }
            bits
        };
        if bits & LIVE != 0 {
            self.check_cleanup_borrow(arena, sc, st, v, ty, target, span, sum, false);
            if own.0.contains(&v) || own.1.contains(&v) {
                self.emit_e130(sc, target.0, span, "replacement value borrows from the record being updated".into(), None, None);
            }
            if self.drops.implicit.owners[idx].method.is_none() {
                let method = self.lookup_close_fn(arena, ty, span, true);
                self.drops.implicit.owners[idx].method = method;
                self.drops.implicit.owners[idx].span = span;
            }
            self.drops.implicit.owners[idx].trusted &= sc.in_trust;
            self.invalidate_drop(sc, st, sum, idx, target.0, span);
        }
        let plan = &mut self.drops.implicit;
        let entry = plan.writes.entry(Binding::Local(sid, 0)).or_insert((idx, 0));
        entry.1 |= bits;
        plan.owners[idx].flag |= entry.1 == (LIVE | DEAD);
    }

    pub(super) fn close_field(&mut self, sc: &mut SCtx, v: VarId, path: &str, id: ExprId, span: Span) {
        let Some(&parent) = sc.auto.ids.get(&v) else { return };
        let Some(field) = path.strip_prefix('.').and_then(|nm| self.field_slot(parent, nm)) else { return };
        if sc.auto.conditional {
            self.emit_e123(sc, id, span, "helper may leave an owning field only conditionally closed".into());
        }
        self.drops.implicit.record(id, field, false);
    }

    pub(super) fn drop_local(&mut self, arena: &Arena, sc: &mut SCtx, st: &mut State, sum: &SafetySummaries,
                             v: VarId, replace: Option<Binding>) {
        if replace.is_some() {
            sc.auto.pointees.remove(&v);
            sc.forget_views(st, v);
        }
        let Some(bits) = st.live.remove(&v) else { return };
        let idx = sc.auto.ids[&v];
        let plans = &mut self.drops.implicit;
        let owner = &mut plans.owners[idx];
        if let Some(site) = replace {
            if let Some(slot) = st.first.get_mut(&v) { *slot = (u64::MAX, u64::MAX); }
            let write = plans.writes.entry(site).or_insert((idx, 0));
            write.1 |= bits;
            owner.flag |= write.1 == (LIVE | DEAD);
            st.live.insert(v, LIVE);
        } else {
            owner.exits |= bits;
            owner.flag |= owner.exits == (LIVE | DEAD);
        }
        if bits & LIVE == 0 { return; }
        owner.trusted &= if replace.is_some() { sc.in_trust } else { owner.scope_trusted };
        let (ty, span) = (owner.ty, owner.span);
        let id = ExprId(v | (1 << 28));
        if owner.method.is_none() {
            let Some(method) = self.lookup_close_fn(arena, ty, span, true) else { return };
            self.drops.implicit.owners[idx].method = Some(method);
        }
        if self.partial_drop(st, v, "", ty) || (self.explicit_close(ty) && st.closed_paths.keys().any(|(p, _)| *p == v)) {
            self.emit_e123(sc, id, span, format!("cannot implicitly close '{}' with a closed field", sc.name_of(v)));
        }
        self.check_cleanup_borrow(arena, sc, st, v, ty, id, span, sum, true);
        self.invalidate_drop(sc, st, sum, idx, id.0, span);
        if replace.is_none() {
            let active = std::mem::take(&mut sc.iter_owners);
            // The declaration identifies the owner but does not perform the close.
            self.invalidate_field(sc, st, (v, None), None, id.0, span, None, true, None);
            sc.iter_owners = active;
            self.invalidate_arena_owner(st, v, None, None);
            st.closed.insert(v);
        }
    }

    pub(super) fn check_exit(&mut self, arena: &Arena, sum: &SafetySummaries, sc: &mut SCtx, st: &State) {
        if sc.cleanups.iter().any(|scope| !scope.is_empty()) {
            let mut fail = st.clone();
            self.function_exit(arena, None, sum, sc, &mut fail, &mut 0);
        }
    }

    pub(super) fn function_exit(&mut self, arena: &Arena, value: Option<ExprId>, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, fe: &mut u64) {
        // An operand can break or continue a loop inside an index. In that case, keep
        // the base protected until the operand completes and the exit is certain.
        let indexed = !sc.index_roots.is_empty();
        let delay = indexed && sc.loops.last().is_some_and(|l| l.in_index);
        let mut active = (indexed && !delay).then(|| std::mem::take(&mut sc.index_roots));
        let snap = value.and_then(|v| {
            self.safety_expr(arena, v, sum, sc, st, Dest::Return);
            self.capture_ret_snap(arena, v, sum, sc, st)
        });
        if delay { active = Some(std::mem::take(&mut sc.index_roots)); }
        self.run_cleanups_checking_ret(arena, 0, snap.as_ref(), sum, sc, st, fe);
        if let Some(roots) = active { sc.index_roots = roots; }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn close_argument(&mut self, arena: &Arena, id: ExprId, arg: ExprId, fid: FnId, slot: usize,
                                  span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        let old = std::mem::replace(&mut sc.auto.conditional, !sum.must_close_slot(fid, slot));
        self.close_target(arena, id, arg, span, sum, sc, st, "close");
        sc.auto.conditional = old;
    }

    // A first call to a generic close method can itself create new owners.
    // Only process newly appended bodies; never charge a pure ownership transfer.
    pub(super) fn complete_drops(&mut self, arena: &mut Arena, ctx: &mut super::fx::FnCtx) {
        let mut indirect = false;
        let mut start = 0;
        while start < self.fn_bodies.len() || start == 0 {
            let end = self.fn_bodies.len();
            self.materialize_owned(arena);
            let sum = self.compute_summaries(arena);
            indirect |= sum.indirect_close;
            indirect |= self.check_safety(arena, start, sum);
            if end == self.fn_bodies.len() { break; }
            self.flush_pending_mono(arena);
            if let Err(span) = self.infer_bodies(arena, ctx, end) {
                self.diags.error("E116", span, "type inference did not converge, add an explicit type");
                return;
            }
            self.propagate_effects();
            let mut i = end;
            while i < self.fn_bodies.len() {
                self.check_fn(arena, ctx, i, true);
                self.flush_pending_mono(arena);
                i += 1;
            }
            start = end;
        }
        // Link implicit drops before re-running safety so cleanup effects propagate first.
        let (mut needed, mut drop_state) = (self.has_erased_cleanup(), false);
        for i in 0..self.drops.implicit.owners.len() {
            let owner = self.drops.implicit.owners[i];
            let Some(method) = owner.method else { continue };
            if let Some(msg) = self.invalid_close(method) { self.diags.error("E116", owner.span, msg); }
            self.link_caller(owner.caller, method);
            let edge = (method.0 as usize, owner.trusted, super::effects::EdgeKind::TypeDependent);
            let edges = &mut self.eff_callees[owner.caller.0 as usize];
            if !edges.contains(&edge) { edges.push(edge); }
            drop_state |= (self.fns[method.0 as usize].effective_effects().0 & Effects::STATE.0) != 0;
            needed = true;
        }
        if needed {
            self.propagate_effects();
            if !self.diags.has_errors() {
                for gi in 0..self.globals.len() { self.check_global_init(arena, ctx, gi, true); }
            }
        }
        if (indirect || drop_state) && !self.drops.implicit.owners.is_empty() && !self.diags.has_errors() {
            let sum = self.compute_summaries(arena);
            self.drops.implicit = Plans::default();
            let warn_leaks = std::mem::take(&mut self.warn_leaks); // The first pass reported each projection.
            self.check_safety(arena, 0, sum);
            self.warn_leaks = warn_leaks;
        }
    }
}
