//! Resolve cleanup over inline storage. Queries need no code or monomorphization.
use super::collect::Checker;
use super::fx::FxSet;
use super::safety_sum::SafetySummaries;
use super::safety_state::{SCtx, State, VarId, paths_overlap};
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cleanup { Trivial, Needed, Call(FnId), Unbound, Limit }

#[derive(Default)]
pub(crate) struct Destructors {
    by_type: HashMap<TyId, Cleanup>,
    pub(crate) helpers: HashMap<FnId, TyId>,
    pub(crate) implicit: super::implicit::Plans,
}

impl Destructors {
    fn structural(&self, ty: TyId) -> bool {
        matches!(self.by_type.get(&ty), Some(Cleanup::Call(f)) if self.helpers.contains_key(f))
    }

    pub(crate) fn call(&self, ty: TyId) -> Option<FnId> {
        match self.by_type[&ty] { Cleanup::Call(f) => Some(f), _ => None }
    }
}

impl Checker<'_> {
    // A method with value arguments is unrelated. Receiver type arguments come from
    // the concrete type, but extra method type arguments cannot be inferred here.
    fn declared_close(&self, recv: &Ty) -> Cleanup {
        let (direct, origin, module, name) = match *recv {
            Ty::Struct(id) => {
                let s = &self.types.structs[id.0 as usize];
                (self.method_map[id.0 as usize].get("close"), &s.generic_origin, s.module, &s.name)
            }
            Ty::Enum(id) => {
                let e = &self.types.enums[id.0 as usize];
                (self.enum_method_map.get(&(id, "close".into())), &e.generic_origin, e.module, &e.name)
            }
            _ => return Cleanup::Trivial,
        };
        if let Some(&fid) = direct {
            return if self.fns[fid.0 as usize].params.is_empty() { Cleanup::Call(fid) } else { Cleanup::Trivial };
        }
        if self.generic_methods.is_empty() { return Cleanup::Trivial; }
        let (mi, name) = origin.as_ref().map_or((module, name), |(mi, name, _)| (*mi, name));
        match self.generic_methods.get(&(mi, name.clone(), "close".into())) {
            Some(f) if f.params.is_empty() && f.type_params.is_empty() => Cleanup::Needed,
            Some(f) if f.params.is_empty() => Cleanup::Unbound,
            _ => Cleanup::Trivial,
        }
    }

    pub(super) fn closes_borrow(&self, sum: &SafetySummaries, ty: TyId) -> bool {
        if !sum.indirect_close || ty == super::fx::NO_TY { return false; }
        let how = self.drops.by_type.get(&ty).copied().unwrap_or_else(|| self.declared_close(self.types.get(ty)));
        matches!(how, Cleanup::Call(f) if sum.fn_closes_ptr.get(f.0 as usize).is_some_and(|bits| bits & 1 != 0))
    }

    pub(super) fn known_close_fn(&self, ty: TyId) -> Option<FnId> {
        if ty == super::fx::NO_TY { return None; }
        match self.drops.by_type.get(&ty).copied().unwrap_or_else(|| self.declared_close(self.types.get(ty))) {
            Cleanup::Call(f) => Some(f), _ => None,
        }
    }

    pub(super) fn explicit_close(&self, ty: TyId) -> bool {
        self.declared_close(self.types.get(ty)) != Cleanup::Trivial
    }

    // A missing match arm would synthesize an all-zero value. Only the first
    // enum variant is active, an optional is absent, and empty arrays own nothing.
    pub(super) fn zero_closes(&self, ty: TyId, seen: &mut Vec<TyId>) -> bool {
        if ty == super::fx::NO_TY || seen.contains(&ty) { return false; }
        seen.push(ty);
        if self.explicit_close(ty) { return true; }
        match *self.types.get(ty) {
            Ty::Array { inner, len: 1.. } => self.zero_closes(inner, seen),
            Ty::Struct(s) if super::safety::thread::is_uninit_struct(&self.types, self.mod_meta(), s) => false,
            Ty::Struct(s) => self.types.structs[s.0 as usize].fields.iter().any(|f| self.zero_closes(f.ty, seen)),
            Ty::Enum(e) => self.types.enums[e.0 as usize].variants.first()
                .is_some_and(|v| v.fields.iter().any(|(_, t, _)| self.zero_closes(*t, seen))),
            _ => false,
        }
    }

    pub(super) fn direct_owners(&self) -> Vec<bool> {
        let structs = (0..self.types.structs.len()).map(|i| Ty::Struct(StructId(i as u32)));
        let enums = (0..self.types.enums.len()).map(|i| Ty::Enum(EnumId(i as u32)));
        structs.chain(enums).map(|ty| self.declared_close(&ty) != Cleanup::Trivial).collect()
    }

    fn inline_children(&self, ty: TyId) -> Vec<TyId> {
        match *self.types.get(ty) {
            Ty::Struct(s) if super::safety::thread::is_uninit_struct(&self.types, self.mod_meta(), s) => Vec::new(),
            Ty::Struct(s) => self.types.structs[s.0 as usize].fields.iter().map(|f| f.ty).collect(),
            Ty::Enum(e) => self.types.enums[e.0 as usize].variants.iter()
                .flat_map(|v| v.fields.iter().map(|f| f.1)).collect(),
            Ty::Opt(inner) | Ty::Array { inner, len: 1.. } => vec![inner],
            _ => Vec::new(),
        }
    }

    pub(super) fn has_close(&mut self, ty: TyId) -> bool {
        self.resolve_cleanup(None, ty, None) != Cleanup::Trivial
    }

    pub(super) fn lookup_close_fn(&mut self, arena: &Arena, ty: TyId, span: Span, report: bool) -> Option<FnId> {
        match self.resolve_cleanup(Some(arena), ty, Some(span)) {
            Cleanup::Call(fid) => return Some(fid),
            Cleanup::Unbound if report => {
                self.diags.error("E116", span, "automatic cleanup cannot infer type arguments for 'close()'");
            }
            Cleanup::Limit => self.emit_mono_limit(span, report),
            _ => {}
        }
        None
    }

    fn resolve_cleanup(&mut self, arena: Option<&Arena>, ty: TyId, site: Option<Span>) -> Cleanup {
        let resolved = |known| site.is_none() || known != Cleanup::Needed;
        if let Some(&known) = self.drops.by_type.get(&ty) && resolved(known) { return known; }
        // Postorder traversal. A provisional Trivial entry breaks invalid cycles.
        let mut work = vec![(ty, None)];
        while let Some((current, pending)) = work.pop() {
            if let Some(children) = pending {
                let cleanup = self.derive_cleanup(current, children, site);
                self.drops.by_type.insert(current, cleanup);
                continue;
            }
            if let Some(&known) = self.drops.by_type.get(&current) && resolved(known) { continue; }
            let mut cleanup = self.declared_close(self.types.get(current));
            if cleanup == Cleanup::Needed && let Some(span) = site {
                let a = arena.expect("arena required when materializing cleanup");
                let method = match *self.types.get(current) {
                    Ty::Struct(s) => self.lookup_method(a, s, "close", &[], span, false),
                    Ty::Enum(e) => self.lookup_enum_method(a, e, "close", &[], span, false),
                    _ => unreachable!(),
                };
                cleanup = method.map_or(Cleanup::Limit, Cleanup::Call);
            }
            self.drops.by_type.insert(current, cleanup);
            if cleanup == Cleanup::Trivial {
                let children = self.inline_children(current);
                if !children.is_empty() {
                    let parent = work.len();
                    work.push((current, None));
                    work.extend(children.iter().map(|&t| (t, None)));
                    work[parent].1 = Some(children);
                }
            }
        }
        self.drops.by_type[&ty]
    }

    fn derive_cleanup(&mut self, ty: TyId, children: Vec<TyId>, site: Option<Span>) -> Cleanup {
        let mut calls = Vec::new();
        for child in children {
            match self.drops.by_type[&child] {
                Cleanup::Trivial => continue,
                _ if site.is_none() => return Cleanup::Needed,
                Cleanup::Call(id) => calls.push(id),
                invalid => return invalid,
            }
        }
        if calls.is_empty() { return Cleanup::Trivial; }
        calls.sort_unstable_by_key(|id| id.0);
        calls.dedup();
        Cleanup::Call(self.new_destructor(ty, site.expect("cleanup call site"), &calls))
    }

    fn new_destructor(&mut self, ty: TyId, span: Span, calls: &[FnId]) -> FnId {
        let id = FnId(self.fns.len() as u32);
        let module = self.fns[calls[0].0 as usize].module;
        let ptr = self.types.ptr(false, ty);
        self.fns.push(FnSig {
            id, module, recv: None, recv_enum: None, name: format!("__drop${}", ty.0),
            params: vec![("value".into(), ptr, false)], defaults: vec![None],
            ret: self.types.void, ret_inferred: false, fallible: false, errs_explicit: None,
            errs: ErrSet::new(), declared_effects: Effects::EMPTY, inferred_effects: Effects::EMPTY,
            is_test: false, is_private: true, has_trust: false, has_arena_trust: false,
            trust_blocks: 0, sole_write: false, doc: String::new(), span,
        });
        self.fn_bodies.push((id, module, vec![], vec![], vec![]));
        self.dirty.push(false);
        self.callers.push(Vec::new());
        for &callee in calls { self.link_caller(id, callee); }
        self.eff_callees.push(calls.iter().map(|f| (f.0 as usize, false, super::effects::EdgeKind::TypeDependent)).collect());
        self.drops.helpers.insert(id, ty);
        id
    }

    // Check inferred signatures at actual cleanup sites, never on a trait query alone.
    pub(super) fn invalid_close(&self, fid: FnId) -> Option<&'static str> {
        let mut pending = Vec::new();
        let mut current = Some(fid);
        let mut seen = FxSet::default();
        while let Some(id) = current {
            let sig = &self.fns[id.0 as usize];
            if sig.fallible || !sig.errs.is_empty() {
                return Some("automatic cleanup requires an infallible 'close()'");
            }
            if sig.ret != self.types.void && sig.ret != self.types.error {
                return Some("automatic cleanup requires 'close()' to return void");
            }
            if self.drops.helpers.contains_key(&id) && seen.insert(id) {
                pending.extend(self.eff_callees[id.0 as usize].iter().map(|&(i, _, _)| FnId(i as u32)));
            }
            current = pending.pop();
        }
        None
    }

    // A method borrows its receiver until dispatch returns. Limit implicit cleanup
    // to independent results, known constructors, and non-escaping callees.
    pub(super) fn plan_receiver(&mut self, arena: &Arena, sc: &SCtx, sum: &SafetySummaries, func: FnId, recv: ExprId, call: ExprId) -> bool {
        if sc.auto.caller.is_none() || !sum.is_owning_expr(&self.types, &self.expr_ty, recv) { return false; }
        let f = &self.fns[func.0 as usize];
        if !self.independent_result(f) || sum.closes_slot(func, 0) || sum.stores_to_global(func, 0)
            || !self.receiver_stores_static(arena, sum, func, call)
            || !self.fresh_base_with(arena, recv, self.scalar_storage(recv), sum) {
            return false;
        }
        if let Some(ExprRes::FStr { mode, .. }) = self.expr_res.get_mut(&recv) {
            if *mode == FStrMode::ArgGuard { *mode = FStrMode::ViewHeap; return true; }
            if *mode != FStrMode::Owned { return true; }
        }
        self.drop_temp(arena, sc, recv, sc.in_trust, super::implicit::Temp::Pending);
        true
    }

    // plan_receiver excludes escaping results and stores through arguments.
    // Keep &f"..." in the caller only for read-only, non-transferring calls.
    pub(super) fn check_receiver_args(&mut self, arena: &Arena, sc: &mut SCtx, sum: &SafetySummaries, id: ExprId, args: &[CallArg]) {
        let Some(&ExprRes::MethodCall { func, .. }) = self.expr_res.get(&id) else { return };
        let mut borrowed = false;
        let mut reject = false;
        for (i, arg) in args.iter().enumerate() {
            if let Some(src) = super::implicit::borrowed_format(arena, arg.value) {
                borrowed = true;
                let slot = 1 + self.call_arg_order.get(&id).and_then(|o| o.get(i)).copied().unwrap_or(i);
                reject |= sum.closes_slot(func, slot) || sum.mutates_slot(func, slot) || sum.stores_to_global(func, slot);
                if let Some(ExprRes::FStr { mode, .. }) = self.expr_res.get_mut(&src) {
                    if *mode == FStrMode::ArgGuard { *mode = FStrMode::ViewHeap; }
                    else if *mode == FStrMode::Owned { self.drop_temp(arena, sc, src, sc.in_trust, super::implicit::Temp::Pending); }
                }
            } else { reject |= sum.is_owning_expr(&self.types, &self.expr_ty, arg.value); }
        }
        if borrowed && reject {
            self.emit_e123(sc, id, arena.get_expr(id).1, "bind the formatted buffer before borrowing it as an argument".into());
        }
    }

    // Only a mixed replacement needs a runtime flag. Keep its identity stable
    // across explicit closes, repeated visits to a loop, and all writes.
    pub(super) fn field_slot(&mut self, parent: usize, name: &str) -> Option<usize> {
        let src = self.drops.implicit.owners[parent];
        let Ty::Struct(s) = *self.types.get(src.ty) else { return None };
        let def = &self.types.structs[s.0 as usize];
        if !src.armed || def.packed { return None; }
        let field = def.field_index(name)?;
        let ty = def.fields[field].ty;
        if !self.has_close(ty) { return None; }
        let plan = &mut self.drops.implicit;
        let slots = plan.fields.entry(parent).or_default();
        if let Some(&(_, i)) = slots.iter().find(|(f, _)| *f == field) { return Some(i); }
        let idx = plan.owners.len();
        slots.push((field, idx));
        plan.owners.push(super::implicit::Owner::new(src.caller, src.span, ty));
        Some(idx)
    }

    // Resolve the initializer in its original scope, before a declaration can shadow it.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn def_local(&self, arena: &Arena, key: (u32, u32), name: &str, init: Option<ExprId>,
                            sum: &SafetySummaries, sc: &mut SCtx, st: &State) -> VarId {
        let root = match init.map(|e| arena.get_expr(e).0) {
            Some(Expr::AddrOf(place)) if sum.is_owning_expr(&self.types, &self.expr_ty, *place) => self.projected_root(arena, *place, sc),
            Some(Expr::AddrOf(place)) => self.descriptor_local(*place, sc),
            _ => None,
        };
        let view = init.filter(|&e| matches!(arena.get_expr(e).0, Expr::Slice { .. })
            || matches!(arena.get_expr(e).0, Expr::Ident(_)) && self.is_ty(e, |t| matches!(t, Ty::Bytes | Ty::Slice { .. })));
        let range = view.and_then(|e| self.slice_arg(arena, sc, e, true));
        let guard = init.filter(|&e| matches!(arena.get_expr(e).0, Expr::Call { .. }))
            .and_then(|e| self.guard_receiver(sc, e));
        // A loop reuses the declaration ID even when the input proof no longer holds.
        if !sc.auto.string_records.is_empty() && let Some(&v) = sc.decl_vids.get(&key) { sc.forget_string_record(v); }
        let strings = init.is_some_and(|e| self.string_record_init(arena, sum, sc, st, e));
        let slot = init.and_then(|e| self.wrapper_slot(arena, e, sum, sc));
        let v = sc.def_var(key, name);
        if strings { sc.auto.string_records.insert(v, v); }
        if let Some(target) = slot { sc.auto.wrapper_slots.insert(v, target); }
        if view.is_some() { sc.splits.forget(v); }
        if let Some(r) = range { sc.splits.remember(v, r); }
        if let Some(root) = root { sc.auto.pointees.insert(v, root); }
        if let Some(g) = guard && !sc.auto.guard_views.contains(&(v, g)) { sc.auto.guard_views.push((v, g)); }
        v
    }

    fn member_mask(&self, arena: &Arena, id: ExprId) -> u64 {
        match arena.get_expr(id).0 {
            Expr::Field { base, .. } if self.is_local_expr(*base)
                && self.is_ty(*base, |t| matches!(t, Ty::Struct(_)))
                && let Some(&ExprRes::FieldAccess(_, field)) = self.expr_res.get(&id)
                && field < 64 => 1 << field,
            Expr::Index { base, idx, .. } if self.is_local_expr(*base)
                && self.is_ty(*base, |t| matches!(t, Ty::Array { .. }))
                && let Expr::Int(i) = arena.get_expr(*idx).0 && *i < 64 => 1 << i,
            _ => u64::MAX,
        }
    }

    fn arm_owner(&mut self, v: VarId, sid: StmtId, sc: &SCtx, st: &mut State) {
        if let Some(bit) = st.live.get_mut(&v) && *bit != super::implicit::LIVE {
            *bit = super::implicit::LIVE;
            self.drops.implicit.mutations.insert(sid, sc.auto.ids[&v]);
        }
    }

    pub(super) fn arm_write(&mut self, arena: &Arena, place: ExprId, sid: StmtId, sc: &SCtx, st: &mut State) {
        if !st.live.is_empty() && let Some(v) = self.local_root_vid(arena, place, sc) {
            if let Some((seen, _)) = st.first.get_mut(&v) { *seen |= self.member_mask(arena, place); }
            self.arm_owner(v, sid, sc, st);
        }
    }

    // Keep direct fields on their existing per-field flags. Deeper writes can
    // close only fully initialized inline storage with a definitely live owner.
    pub(super) fn replacement_slot(&mut self, arena: &Arena, sid: StmtId, target: ExprId, sc: &mut SCtx, st: &mut State, reinit: bool) -> Option<(VarId, usize)> {
        use super::implicit::{Binding, LIVE, Owner};
        let caller = sc.auto.caller?;
        let span = arena.get_stmt(sid).1;
        let unknown = |checker: &mut Self, sc: &mut SCtx| {
            if !sc.in_trust {
                checker.emit_e123(sc, target, span, "owning replacement requires a definitely live destination".into());
            }
            None
        };
        let named = self.named_with_base(target, sc);
        // The caller owns the environment. Only its invoke method may assume
        // a direct capture starts live, without registering a drop for self.
        let capture = matches!(self.expr_res.get(&target), Some(&ExprRes::SelfField(s, _))
            if self.types.owned_invoke(s) == Some(caller));
        let root = if capture {
            let Some(v) = sc.self_vid else { return unknown(self, sc) };
            if st.is_path_closed(v, "") || st.is_path_deferred(v, "") || st.moved.contains(&v)
                || st.freed.contains(&v) || st.invalidated.contains_key(&v) { return unknown(self, sc); }
            Some(v)
        } else { self.projected_root(arena, target, sc) };
        // A use binding has no per-field flag. An exact prior close still proves the field empty.
        let Some(v) = root.filter(|v| !reinit || !st.raii.contains(v)) else {
            let direct = matches!(self.expr_res.get(&target), Some(ExprRes::SelfField(..)))
                || named.is_some()
                || matches!(arena.get_expr(target).0, Expr::Field { base, .. }
                    if matches!(arena.get_expr(*base).0, Expr::Ident(_)) && !matches!(self.expr_res.get(base), Some(ExprRes::WithField(..))));
            if direct && !st.closed_paths.is_empty() && let Some((v, path)) = self.extract_var_path(arena, target, sc)
                && !path.is_empty() && st.closed_paths.get(&(v, path)) == Some(&false) { return None; }
            return unknown(self, sc);
        };
        let parent = sc.auto.ids.get(&v).copied();
        if let Some(p) = parent {
            let direct = named == Some(v);
            if let Some((seen, full)) = st.first.get_mut(&v) {
                let mask = match self.expr_res.get(&target) {
                    Some(&ExprRes::WithField(_, _, field)) if direct && field < 64 => 1 << field,
                    _ => self.member_mask(arena, target),
                };
                if *seen & mask == 0 {
                    *seen |= mask;
                    if mask != u64::MAX || (matches!(arena.get_expr(target).0, Expr::Deref(_))
                        && self.expr_ty[target.0 as usize] == self.drops.implicit.owners[p].ty) {
                        *full |= mask;
                    }
                    self.arm_owner(v, sid, sc, st);
                    return None;
                }
                if *full & mask != mask { return unknown(self, sc); }
            } else if let Some(name) = match arena.get_expr(target).0 {
                Expr::Field { base, name } if matches!(self.expr_res.get(base), Some(ExprRes::Local(n)) if sc.lookup(n) == Some(v)) => Some(name),
                Expr::Ident(name) if direct => Some(name),
                _ => None,
            } {
                return self.field_slot(p, name).map(|slot| (v, slot)).or_else(|| unknown(self, sc));
            }
        }
        if self.types.layout(self.expr_ty[target.0 as usize]).size == 0 {
            self.emit_e123(sc, target, span, "cannot replace zero-sized owning storage through an address".into());
            return None;
        }
        if reinit || (!capture && !st.raii.contains(&v) && st.live.get(&v) != Some(&LIVE))
            || (st.closed_paths.keys().any(|(root, _)| *root == v)
                && !self.extract_var_path(arena, target, sc).is_some_and(|(root, p)|
                    root == v && !p.is_empty() && !st.is_path_closed(v, &p))) {
            return unknown(self, sc);
        }
        let plan = &mut self.drops.implicit;
        if let Some(&(idx, _)) = plan.writes.get(&Binding::Local(sid, 0)) { return Some((v, idx)); }
        let idx = plan.owners.len();
        let ty = self.expr_ty[target.0 as usize];
        plan.owners.push(Owner::new(caller, span, ty));
        Some((v, idx))
    }

    // A move can occur without a generated helper. Follow inline storage in the type.
    // A nested explicit hook may read its entire receiver.
    fn drops_path(&self, mut ty: TyId, mut path: &str) -> bool {
        if self.explicit_close(ty) { return true; }
        loop {
            if matches!(self.types.get(ty), Ty::Ptr { .. } | Ty::Slice { .. }) { return false; }
            if path.is_empty() { return true; }
            match *self.types.get(ty) {
                Ty::Struct(s) => {
                    let Some(rest) = path.strip_prefix('.') else { return true };
                    let end = rest.find(['.', '[']).unwrap_or(rest.len());
                    let info = &self.types.structs[s.0 as usize];
                    let Some(i) = info.field_index(&rest[..end]) else { return true };
                    ty = info.fields[i].ty;
                    path = &rest[end..];
                }
                Ty::Array { inner, .. } => {
                    let Some((_, tail)) = path.split_once(']') else { return true };
                    ty = inner;
                    path = tail;
                }
                _ => return true,
            }
            if self.explicit_close(ty) { return true; }
        }
    }

    pub(super) fn partial_drop(&self, st: &State, vid: VarId, root: &str, ty: TyId) -> bool {
        st.closed_paths.keys().any(|(v, path)| {
            *v == vid && paths_overlap(root, path)
                && (path.len() <= root.len() || self.drops_path(ty, &path[root.len()..]))
        })
    }

    // An invalidated sibling view cannot be read by a scalar-only child hook.
    pub(super) fn drops_no_views(&self, ty: TyId) -> bool {
        if !self.drops.structural(ty) { return false; }
        let mut seen = Vec::new();
        self.inline_children(ty).into_iter().all(|t| {
            self.drops.call(t).is_none() || !super::safety_util::is_escape_ty(&self.types, t, &mut seen)
        })
    }

    fn already_closed(&self, id: ExprId, vid: VarId, path: &str, st: &State, kind: &str) -> bool {
        if st.closed.contains(&vid) { return true; }
        if st.closed_paths.is_empty() || (kind == "free" && path.is_empty()) { return false; }
        if let Some(ExprRes::Builtin(Builtin::DropVal(Some(f)))) = self.expr_res.get(&id)
            && let Some(&ty) = self.drops.helpers.get(f) {
            return self.partial_drop(st, vid, path, ty);
        }
        st.is_path_closed(vid, path)
    }

    pub(super) fn note_param_close(&self, id: ExprId, sc: &SCtx, st: &mut State) {
        if !sc.auto.conditional && let Some(v) = self.parameter_root(id, sc, st) && st.closed.contains(&v) {
            st.closed_paths.insert((v, String::new()), false);
        }
    }

    // The closed bit means "may be closed". Only an exact parameter close
    // on every incoming edge proves that an owning slot is empty.
    pub(super) fn restore_param(&self, id: ExprId, sc: &SCtx, st: &mut State) -> bool {
        let Some(v) = self.parameter_root(id, sc, st) else { return false };
        if !st.closed.contains(&v) || st.freed.contains(&v) || st.moved.contains(&v)
            || st.invalidated.contains_key(&v) || st.raii.contains(&v) || st.is_path_deferred(v, "")
            || st.closed_paths.get(&(v, String::new())) != Some(&false) { return false; }
        st.revive_path(v, "");
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn close_vid(&mut self, call_id: ExprId, vid: VarId, path: &str, span: Span, sc: &mut SCtx, st: &mut State, kind: &str, key: u32, skip: Option<VarId>) {
        if super::safety::globals::is_global_owner(vid) {
            self.invalidate_owner(sc, st, vid, skip, key, span);
            return self.invalidate_arena_owner(st, vid, None, Some(span));
        }
        if self.close_captured_owner(sc, vid, call_id, span) { return; }
        let nm = sc.name_of(vid).to_string();
        if sc.cap_vids.contains(&vid) { self.emit_e123(sc, call_id, span, format!("cannot close captured variable '{nm}' inside closure")); return; }
        if st.moved.contains(&vid) { self.emit_e123(sc, call_id, span, format!("use of moved owning value '{nm}'")); }
        else if path.is_empty() && st.raii.contains(&vid) { self.emit_e123(sc, call_id, span, format!("cannot manually {kind} 'use' variable '{nm}' (closed automatically at scope exit)")); }
        else if st.is_path_deferred(vid, path) { self.emit_e123(sc, call_id, span, format!("cannot manually {kind} '{nm}{path}' (already scheduled in 'defer')")); }
        else if self.already_closed(call_id, vid, path, st, kind) { self.emit_e123(sc, call_id, span, format!("double-{kind} of already-closed '{nm}{path}'")); }
        if path.is_empty() {
            if sc.auto.conditional && st.live.contains_key(&vid) { self.emit_e123(sc, call_id, span, format!("helper may leave '{nm}' only conditionally closed")); }
            self.drops.implicit.disarm(sc, st, vid, call_id);
        } else { self.close_field(sc, vid, path, call_id, span); }
        st.mark_path_closed(vid, path);
        if sc.auto.conditional && !path.is_empty() { st.closed_paths.insert((vid, path.to_string()), true); }
        if path.is_empty() && matches!(kind, "free" | "realloc") { st.freed.insert(vid); }
        self.invalidate_owner(sc, st, vid, skip, key, span);
        self.invalidate_arena_owner(st, vid, None, Some(span));
    }
}
