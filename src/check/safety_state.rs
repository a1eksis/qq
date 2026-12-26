use super::{collect::Checker, fx::*, safety_alias::{SplitState, Writer}};
use super::safety_sum::SafetySummaries;
use super::safety_util::contains_mut_ptr;
use super::*;
mod close_origin;
pub(super) use close_origin::ClosedPath;

// A bare place statement reads its source. An explicit _= consumes it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Dest { Read, Place, Move, Return, Statement, Discard }

impl Dest {
    pub fn takes(self) -> bool { matches!(self, Self::Move | Self::Return | Self::Discard) }
    pub fn discards(self) -> bool { matches!(self, Self::Statement | Self::Discard) }
    pub fn nested(self) -> Self { if self == Self::Return { Self::Move } else { self } }
    pub fn value(self) -> Self { if self.takes() { Self::Move } else { Self::Read } }
}

pub(super) type VarId = u32;
// Incoming slice data has a stable identity distinct from its rebindable descriptor.
pub(super) const SLICE_PARAM: VarId = 1 << 31;
pub(super) const ROW_TABLE: VarId = 1 << 30;
type IndexRoot = (VarId, Option<usize>); // None reserves the entire owner.
type WriteArg<'a> = (TyId, &'a Arena, &'a SafetySummaries);
pub(super) type OwnerPair = (FxSet<VarId>, FxSet<VarId>);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Invalidation { pub own: VarId, pub reported: VarId, pub mutation: Option<Span> }

// Keep the first site for each writer without changing the owner used by flow checks.
pub(super) fn record_invalidation(
    map: &mut FxMap<VarId, Invalidation>, src: VarId, own: VarId, mutation: Option<Span>, guard: Option<VarId>,
) {
    let next = Invalidation { own, reported: guard.unwrap_or(own), mutation };
    let prev = map.entry(src).or_insert(next);
    if prev.reported == next.reported { prev.own = own; } else { *prev = next; }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Storage { pub mask: u64, pub isolated: bool }

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct State {
    pub closed: FxSet<VarId>, pub freed: FxSet<VarId>, pub moved: FxSet<VarId>,
    pub closed_paths: FxMap<(VarId, String), ClosedPath>,
    pub live: FxMap<VarId, u8>,
    pub first: FxMap<VarId, (u64, u64)>, // raw owners: possibly / definitely written members
    pub alias: FxSet<VarId>, pub param_alias: FxSet<VarId>, pub retained: FxSet<VarId>,
    pub param_roots: u64, pub param_views: u64, pub diverged: bool,
    pub raii: FxSet<VarId>, pub deferred: FxSet<VarId>,
    pub deferred_paths: FxMap<(VarId, String), usize>, // length through the last pointer
    pub borrows: FxMap<VarId, FxSet<VarId>>, pub inherited: FxSet<(VarId, VarId)>,
    pub independent: FxMap<VarId, Storage>,
    pub pointers: Vec<(VarId, usize, VarId, super::safety_pointer::Origin)>,
    pub fields: FxMap<(VarId, VarId), usize>,
    pub arena_borrows: FxMap<VarId, FxSet<VarId>>, pub glob_alias: FxMap<VarId, FxSet<u32>>,
    pub const_views: FxSet<VarId>, pub invalidated: FxMap<VarId, Invalidation>, pub split_facts: SplitState, pub intra: FxMap<VarId, super::safety::intra::IntraBorrow>,
}

impl State {
    pub(super) fn merge_into(acc: &mut Option<State>, b: State) {
        if b.diverged { return; }
        match acc {
            None => *acc = Some(b),
            Some(a) => a.union_from(&b),
        }
    }

    pub(super) fn union_from(&mut self, b: &State) {
        if !b.closed.is_empty() { self.closed.extend(b.closed.iter().copied()); }
        if !b.freed.is_empty() { self.freed.extend(b.freed.iter().copied()); }
        close_origin::merge(self, b);
        if !b.moved.is_empty() { self.moved.extend(b.moved.iter().copied()); }
        if !b.alias.is_empty() { self.alias.extend(b.alias.iter().copied()); }
        if !b.retained.is_empty() { self.retained.extend(b.retained.iter().copied()); }
        if !b.param_alias.is_empty() { self.param_alias.extend(b.param_alias.iter().copied()); }
        if !b.const_views.is_empty() { self.const_views.extend(b.const_views.iter().copied()); }
        for (&v, &bits) in &b.live { *self.live.entry(v).or_default() |= bits; }
        for (&v, &(seen, full)) in &b.first {
            self.first.entry(v).and_modify(|m| { m.0 |= seen; m.1 &= full; }).or_insert((seen, full));
        }
        self.merge_fields(b);
        merge_borrows(&mut self.borrows, &b.borrows);
        merge_borrows(&mut self.arena_borrows, &b.arena_borrows);
        merge_borrows(&mut self.glob_alias, &b.glob_alias); self.split_facts.join_from(&b.split_facts);
        for (&k, &v) in &b.invalidated { self.invalidated.entry(k).or_insert(v); }
        for (&k, v) in &b.intra { self.intra.entry(k).or_default().union_from(v); }
    }

    pub(super) fn bind(&mut self, vid: VarId, is_esc: bool, is_param_alias: bool, owners: OwnerPair) {
        self.closed.remove(&vid); self.freed.remove(&vid); self.independent.remove(&vid);
        self.inherited.retain(|&(v, _)| v != vid);
        if !self.closed_paths.is_empty() { self.closed_paths.retain(|(v, _), _| *v != vid); }
        self.moved.remove(&vid); self.invalidated.remove(&vid);
        if !self.intra.is_empty() { self.intra.remove(&vid); }
        if is_esc { self.alias.insert(vid); } else { self.alias.remove(&vid); }
        if !self.retained.is_empty() { self.retained.remove(&vid); }
        if is_param_alias { self.param_alias.insert(vid); } else { self.param_alias.remove(&vid); }
        if !self.glob_alias.is_empty() { self.glob_alias.remove(&vid); }
        if !self.fields.is_empty() && let Some(old) = self.borrows.get(&vid) { for &o in old { self.fields.remove(&(vid, o)); } }
        set_opt_map(&mut self.borrows, vid, owners.0);
        set_opt_map(&mut self.arena_borrows, vid, owners.1);
    }

    pub(super) fn is_path_closed(&self, vid: VarId, path: &str) -> bool {
        self.closed.contains(&vid)
            || (!self.closed_paths.is_empty() && self.closed_paths.keys().any(|(v, p)| *v == vid && paths_overlap(p, path)))
    }

    pub(super) fn is_path_deferred(&self, vid: VarId, path: &str) -> bool {
        (path.is_empty() && self.deferred.contains(&vid))
            || (!self.deferred_paths.is_empty() && self.deferred_paths.keys().any(|(v, p)| *v == vid && paths_overlap(p, path)))
    }

    pub(super) fn mark_path_closed(&mut self, vid: VarId, path: &str, maybe: bool, span: Span) {
        close_origin::mark_closed(self, vid, path, maybe, span);
    }

    pub(super) fn revive_path(&mut self, vid: VarId, path: &str) {
        if path.is_empty() {
            self.closed.remove(&vid); self.freed.remove(&vid);
            if !self.closed_paths.is_empty() { self.closed_paths.retain(|(v, _), _| *v != vid); }
        } else if !self.closed_paths.is_empty() {
            self.closed_paths.retain(|(v, p), _| !(*v == vid && path_covers(path, p)));
        }
    }
}

fn set_opt_map(m: &mut FxMap<VarId, FxSet<VarId>>, vid: VarId, v: FxSet<VarId>) {
    if v.is_empty() { if !m.is_empty() { m.remove(&vid); } } else { m.insert(vid, v); }
}

pub(super) fn merge_borrows(dst: &mut FxMap<VarId, FxSet<VarId>>, src: &FxMap<VarId, FxSet<VarId>>) {
    for (&k, vs) in src {
        if !vs.is_empty() { dst.entry(k).or_default().extend(vs.iter().copied()); }
    }
}

pub(super) fn paths_overlap(a: &str, b: &str) -> bool {
    let (sh, lg) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    path_covers(sh, lg)
}

fn path_covers(sh: &str, lg: &str) -> bool {
    lg.starts_with(sh) && (sh.is_empty() || lg.len() == sh.len() || matches!(lg.as_bytes()[sh.len()], b'.' | b'['))
}

#[derive(Default)]
pub(super) struct LoopEdges {
    pub cleanup_depth: usize, pub split_depth: u32,
    pub brk: State,
    pub cont: State,
    pub has_brk: bool,
    pub has_cont: bool,
    pub in_index: bool,
}

#[derive(Clone, Default)]
pub(super) struct WithRoot {
    pub is_param_esc: bool, pub is_local_esc: bool, pub is_const: bool, pub val_esc: bool,
    pub vid: Option<VarId>,
    pub place: Option<super::safety_path::BoundPlace>,
    pub aliases: Vec<(VarId, String)>,
    pub owner: Option<VarId>,
    pub named: bool,
}

pub(super) struct SCtx {
    pub decl_vids: FxMap<(u32, u32), VarId>,
    pub vid_name: Vec<String>, pub glob_names: Vec<String>,
    pub vid_ty: Vec<TyId>,
    pub scopes: Vec<FxMap<String, VarId>>,
    pub self_vid: Option<VarId>,
    pub cap_vids: Vec<VarId>,
    pub params: FxMap<VarId, u8>,
    pub with_roots: FxMap<String, WithRoot>, pub cur_global: Option<usize>,
    pub esc_ret: bool,
    pub in_trust: bool,
    pub fn_has_mem: bool,
    pub skip_send: bool,
    pub loops: Vec<LoopEdges>,
    pub iter_owners: Vec<(IndexRoot, Option<TyId>, Span)>,
    pub match_owners: Vec<(VarId, bool)>, // borrowed payload, const source
    pub index_roots: Vec<IndexRoot>,
    pub reserving: bool,
    pub cleanups: Vec<Vec<super::safety_defer::Cleanup>>,
    pub auto: super::implicit::Locals,
    pub splits: super::safety_alias::Splits,
    pub tail_owners: FxMap<ExprId, (OwnerPair, FxSet<VarId>)>,
    pub ret_snap: Option<super::safety_defer::RetSnap>, pub defer_base: usize, pub arm_view_ty: TyId,
    pub seen_e122: FxSet<(u32, u32)>,
    pub seen_e123: FxSet<u32>,
    pub seen_e130: FxSet<u32>,
    pub seen_e131: FxSet<ExprId>,
    pub seen_e132: FxSet<u32>,
    pub seen_e134: FxSet<(u32, u32)>,
    pub pending_cleanup_notes: Vec<super::safety_defer::PendingCleanupNote>,
}

impl SCtx {
    pub(super) fn intern_vid(&mut self, key: (u32, u32), name: &str) -> VarId {
        if let Some(&v) = self.decl_vids.get(&key) { return v; }
        let v = self.vid_name.len() as VarId;
        self.vid_name.push(name.to_string());
        self.vid_ty.push(NO_TY);
        self.auto.born.push(self.auto.cloop);
        self.decl_vids.insert(key, v);
        v
    }

    pub(super) fn def_var(&mut self, key: (u32, u32), name: &str) -> VarId {
        let v = self.intern_vid(key, name);
        if let Some(top) = self.scopes.last_mut() { top.insert(name.to_string(), v); }
        v
    }

    pub(super) fn lookup(&self, name: &str) -> Option<VarId> {
        self.scopes.iter().rev().find_map(|m| m.get(name).copied())
    }

    pub(super) fn name_of(&self, vid: VarId) -> &str {
        if super::safety::globals::is_global_owner(vid) {
            return self.glob_names.get((vid & !super::safety::globals::GLOBAL_OWNER) as usize).map_or("global state", String::as_str);
        }
        self.vid_name.get((vid & !(SLICE_PARAM | ROW_TABLE)) as usize).map_or("?", |name| FnSig::param_name(name))
    }

    pub(super) fn set_var_ty(&mut self, vid: VarId, ty: TyId) { if ty != NO_TY && let Some(s) = self.vid_ty.get_mut((vid & !(SLICE_PARAM | ROW_TABLE)) as usize) { *s = ty; } }
    pub(super) fn var_ty(&self, vid: VarId) -> TyId { self.vid_ty.get((vid & !(SLICE_PARAM | ROW_TABLE)) as usize).copied().unwrap_or(NO_TY) }
}

impl Checker<'_> {

    pub(super) fn emit_e122(&mut self, sc: &mut SCtx, span: Span, msg: String) {
        self.emit_e122_origin(sc, span, msg, None);
    }

    pub(super) fn emit_e122_origin(&mut self, sc: &mut SCtx, span: Span, msg: String, origin: Option<crate::span::EffectOrigin>) {
        if !sc.seen_e122.insert((span.file.0, span.start)) { return; }
        self.diags.error("E122", span, msg);
        self.diags.items.last_mut().unwrap().origin = origin;
    }

    pub(super) fn emit_e123(&mut self, sc: &mut SCtx, id: ExprId, span: Span, msg: String) {
        if sc.seen_e123.insert(id.0) { self.diags.error("E123", span, msg); }
    }

    pub(super) fn emit_e132(&mut self, sc: &mut SCtx, key: u32, span: Span, msg: String) {
        if sc.seen_e132.insert(key) { self.diags.error("E132", span, msg); }
    }
    pub(super) fn invalidate_owner(&mut self, sc: &mut SCtx, st: &mut State, owner: VarId, skip: Option<VarId>, key: u32, span: Span) {
        if !st.intra.is_empty() && skip.is_some() && skip != Some(owner) { self.intra_invalidate_off(st, owner, usize::MAX, 0, usize::MAX, false, Some(span)); }
        self.invalidate_field(sc, st, (owner, None), skip.map(|v| Writer::Local(v, None)), key, span, None, false, None);
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn invalidate_field(&mut self, sc: &mut SCtx, st: &mut State, (owner, index): IndexRoot,
        writer: Option<Writer>, key: u32, span: Span, field: Option<usize>, implicit: bool, arg: Option<WriteArg<'_>>) {
        self.invalidate_write(sc, st, (owner, index.into()), writer, key, span, field, implicit, arg);
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn invalidate_write(&mut self, sc: &mut SCtx, st: &mut State, (owner, index): (VarId, super::safety::WriteIndex),
        writer: Option<Writer>, key: u32, span: Span, field: Option<usize>, implicit: bool, arg: Option<WriteArg<'_>>) {
        let via = arg.map(|a| a.0);
        if let Some(&(_, readonly)) = sc.match_owners.iter().find(|(v, _)| *v == owner) {
            if readonly && self.seen_e114.contains(&(key & !(1 << 30))) { return; }
            let msg = if readonly { "cannot move or mutate a borrowed owning payload" } else { "cannot move or mutate an owning payload through an enum pointer" };
            self.emit_e123(sc, ExprId(key), span, msg.into());
            return;
        }
        if !sc.iter_owners.is_empty() { self.check_iter_write(sc, (owner, index), via, key, span); }
        let conflict = |(v, slot): IndexRoot| v == owner && slot.zip(index.slot).is_none_or(|(a, b)| a == b);
        if sc.index_roots.iter().copied().any(conflict) {
            let context = if sc.auto.callback.is_some() { "a closure call" } else { "indexing or assignment" };
            let msg = format!("cannot mutate '{}' while its address is needed for {context}", sc.name_of(owner));
            return self.emit_e132(sc, sc.auto.callback.map_or(key, |c| c.0), span, msg);
        }
        sc.forget_records(owner, field);
        if !matches!(writer, Some(Writer::Local(v, _)) if v == owner) && self.string_param(sc, owner) {
            st.alias.insert(owner);
        }
        if st.borrows.is_empty() { return; }
        let (sp, raw) = (owner & SLICE_PARAM != 0, owner & !(SLICE_PARAM | ROW_TABLE));
        if sp && via.is_some_and(|t| self.copied_pointer(t)) { return; }
        let mut chain = None;
        st.independent.remove(&owner);
        for (&s, owners) in &st.borrows {
            if s == owner || s == raw || !owners.contains(&owner) || (sp && !st.reads_const_view(s, owner)) { continue; }
            if let Some(w) = writer {
                if let Writer::Local(a, guard) = w && (s == a || guard == Some(s) || st.separate_storage(a, s, true)) { continue; }
                let ctx = arg.map(|(_, arena, sum)| (arena, sum, &*st));
                if self.separate_slices(sc, st, w, s, key, ctx, &mut chain) { continue; }
            }
            if let Some(f) = field && let Some(&g) = st.fields.get(&(s, owner)) && super::safety_field::disjoint(f, g) { if owner < 64 && super::safety_field::param_vec(g) { st.param_views |= 1 << owner; } continue; }
            let guard = self.view_guard(sc, st, writer, s, owner);
            record_invalidation(&mut st.invalidated, s, owner, (!implicit).then_some(span), guard);
        }
    }

    pub(super) fn invalidate_arena_owner(&self, st: &mut State, owner: VarId, skip: Option<VarId>, site: Option<Span>) {
        for (&s, owners) in &st.arena_borrows { if s != owner && skip != Some(s) && owners.contains(&owner) { record_invalidation(&mut st.invalidated, s, owner, site, None); } }
    }

    /// Walk through arbitrary `Field`/`Deref`/`Index` chains and invalidate `owner` + `borrows` of any dereferenced ptr.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn invalidate_target(&mut self, arena: &Arena, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, target: ExprId, key: u32, span: Span) {
        self.invalidate_via(arena, sum, sc, st, (target, None, false), key, span);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn invalidate_via(&mut self, arena: &Arena, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, (mut target, arg, views): (ExprId, Option<TyId>, bool), key: u32, span: Span) {
        let orig = target;
        let assignment = key == target.0 | (1 << 30);
        let expr = arena.get_expr(target).0;
        let indexed = if assignment && let Expr::Index { base, .. } = *expr { Some(base) } else { None };
        if assignment {
            if let Some(base) = indexed && !sc.iter_owners.is_empty() && !st.pointers.is_empty() {
                self.check_iter_alias(arena, base, sc, st, key, span);
            }
            self.retire_views(sc, st, target);
            if !st.deferred_paths.is_empty() { self.check_defer_write(arena, target, sc, st, span); }
        } else if matches!(expr, Expr::Field { .. }) || self.pointer_alias(target, sc, st) {
            self.affect_pointers(arena, target, key, span, sum, sc, st, None);
        }
        if !st.arena_borrows.is_empty() && self.mutates_storage(arena, target) { self.invalidate_target_arena(arena, sum, sc, st, target, span); }
        if !st.intra.is_empty() && !self.in_ar_place(arena, &sum.is_ar, target) && !self.ty_has_ar_expr(&sum.has_ar, target) { self.intra_invalidate_target(arena, target, false, sum, sc, st, span); }
        // A completed element store selects its container. Keep enclosing indices pinned.
        let index = if !sc.index_roots.is_empty() {
            self.index_slot(arena, target, sc, st, false).map(|s| s.1).into()
        } else if sc.iter_owners.is_empty() { Default::default() }
        else if let Some((_, slot)) = self.index_slot(arena, indexed.unwrap_or(target), sc, st, true) { Some(slot).into() }
        else if assignment { self.scalar_write_slot(arena, target).into() }
        else { self.iter_forward(arena, sum, sc, Some(target), key) };
        if !st.fields.is_empty() || st.param_views != 0 {
            let field = self.write_slot(arena, target, indexed, sum, sc, st);
            if let Some((v, f)) = field { return self.invalidate_write(sc, st, (v, index), None, key, span, Some(f), false, None); }
        }
        let projection = self.cursor_write(arena, target, key, sum, sc, st);
        // Use the parameter type before peeling '&' to distinguish p from &rows[i].
        let via = if assignment && !sc.iter_owners.is_empty() && let Expr::Deref(p) = *expr {
            Some(self.expr_ty[p.0 as usize])
        } else { arg };
        let (mut derefed, mut via_idx) = (false, false);
        loop {
            if let Some(ExprRes::Global(gid)) = self.expr_res.get(&target) {
                st.invalidate_param_views(None, Some(span));
                return self.invalidate_globals(sc, st, super::safety::globals::global_bit(gid.0), None, key, span);
            }
            if let Some(ExprRes::SelfField(..)) = self.expr_res.get(&target) {
                st.invalidate_param_views(None, Some(span));
                if let Some(sv) = sc.self_vid { self.invalidate_write(sc, st, (sv, index), None, key, span, projection, false, None); }
                return;
            }
            if let Some(ExprRes::WithField(wn, ..)) = self.expr_res.get(&target) {
                st.invalidate_param_views(None, Some(span));
                let vid = sc.with_roots.get(wn).and_then(|w| w.vid).or_else(|| sc.lookup(wn));
                if let Some(v) = vid { self.invalidate_vid_deep(sc, st, (v, Default::default()), (derefed, None, None, false), None, key, span); }
                return;
            }
            if let Some(ExprRes::Capture(ci, _)) = self.expr_res.get(&target) {
                st.invalidate_param_views(None, Some(span));
                if let Some(&v) = sc.cap_vids.get(*ci) { self.invalidate_vid_deep(sc, st, (v, Default::default()), (derefed || via_idx, None, None, false), None, key, span); }
                return;
            }
            let mut write_item = |id: ExprId| {
                let ty = self.expr_ty[id.0 as usize];
                if ty != NO_TY && contains_mut_ptr(&self.types, ty, &mut Vec::new()) {
                    self.invalidate_target(arena, sum, sc, st, id, key, span);
                }
            };
            match arena.get_expr(target).0 {
                Expr::Ident(n) => {
                    if let Some(v) = sc.lookup(n) {
                        let et = self.expr_ty[target.0 as usize];
                        let is_ptr = et != NO_TY && super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), et, &mut Vec::new());
                        // A field write changes the pointee without rebinding the pointer.
                        let keep = if derefed { st.independent.get(&v).copied().filter(|p| p.isolated) } else { None };
                        // A local vector can contain pointers without retaining any parameter yet.
                        let expand = derefed || via_idx || is_ptr && (matches!(self.types.get(et), Ty::Ptr { .. })
                            || st.borrows.contains_key(&v) || st.arena_borrows.contains_key(&v) || st.glob_alias.contains_key(&v));
                        if is_ptr && !expand && !st.param_alias.contains(&v)
                            && self.vec_buf_elem(et).is_none() {
                            st.invalidate_param_views(Some(v), None);
                        }
                        let guard = if !sc.auto.guard_views.is_empty() && (assignment && derefed || self.guard_update(arena, sc, sum, orig, key)) {
                            Self::write_guard(sc, st, v)
                        } else { None };
                        let views = views || et != NO_TY && matches!(self.types.get(et), Ty::Closure { .. })
                            || derefed && !st.inherited.is_empty() && (self.row_storage(sum, target) || self.shared_view_slice(sum, et));
                        self.invalidate_vid_deep(sc, st, (v, index), (expand, via.map(|t| (t, arena, sum)), projection, views), guard, key, span);
                        if let Some(info) = keep { st.independent.insert(v, info); }
                    } else if n != "_" { st.invalidate_param_views(None, Some(span)); }
                    return;
                }
                Expr::Field { base, .. } => {
                    if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) { derefed = true; }
                    target = *base;
                }
                Expr::Index { base, .. } => {
                    if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Bytes)) { derefed = true; }
                    if !assignment || !self.shared_views(sum, self.expr_ty[target.0 as usize]) { via_idx = true; }
                    target = *base;
                }
                Expr::Deref(inner) => { derefed = true; target = *inner; }
                Expr::Slice { base, .. } if views => { derefed = true; target = *base; }
                Expr::Cast { inner, .. } | Expr::AddrOf(inner) => target = *inner,
                Expr::StructLit { fields, .. } => return fields.iter().for_each(|f| write_item(f.value)),
                Expr::ArrayLit(es) => return es.iter().copied().for_each(write_item),
                Expr::Lambda { .. } => return self.invalidate_lambda_target(target, sum, sc, st, key, span),
                _ => {
                    st.invalidate_param_views(None, Some(span));
                    let writer = self.computed_writer(arena, sum, sc, st, key, (target, orig, via, assignment));
                    if let Some(root) = self.returned_storage(arena, sum, target, sc) { self.invalidate_field(sc, st, (root, None), writer, key, span, None, false, None); }
                    else { for o in self.expr_owners(arena, target, sum, sc, st).0 { self.invalidate_field(sc, st, (o, None), writer, key, span, None, false, None); } }
                    return;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn invalidate_vid_deep(&mut self, sc: &mut SCtx, st: &mut State, (v, index): (VarId, super::safety::WriteIndex),
        (expand_borrows, via, field, views): (bool, Option<WriteArg<'_>>, Option<usize>, bool), guard: Option<VarId>, key: u32, span: Span) {
        if st.param_roots != 0 && (expand_borrows || st.param_alias.contains(&v) || st.retained.contains(&v)) {
            let keep = self.keeps_row(st, v, key).then_some(v);
            st.invalidate_rows(Some(v), Some(span), keep);
        }
        if expand_borrows && let Some(mut bs) = st.borrows.get(&v).cloned() {
            if views { bs.retain(|&o| !st.inherited.contains(&(v, o))); }
            for o in bs {
                if !st.intra.is_empty() && o != v { self.intra_invalidate_off(st, o, usize::MAX, 0, usize::MAX, false, Some(span)); }
                self.invalidate_field(sc, st, (o, None), Some(Writer::Local(v, guard)), key, span, None, false, via);
            }
        }
        self.invalidate_write(sc, st, (v, index), None, key, span, field, false, None);
    }

    pub(super) fn invalidate_target_arena(&self, arena: &Arena, sum: &super::safety_sum::SafetySummaries, sc: &SCtx, st: &mut State, target: ExprId, span: Span) {
        if self.invalidate_closure_arena(arena, target, sum, sc, st, span) { return; }
        if !st.intra.is_empty() { self.intra_invalidate_target(arena, target, true, sum, sc, st, span); }
        if st.arena_borrows.is_empty() { return; }
        let mut owns = FxSet::default();
        self.collect_place_owners(arena, target, sum, sc, st, &mut owns);
        owns.extend(self.expr_owners(arena, target, sum, sc, st).0);
        let skip = self.local_root_vid(arena, target, sc);
        for o in owns { self.invalidate_arena_owner(st, o, skip, Some(span)); }
    }

    pub(super) fn can_skip_e130(&self, arena: &Arena, mut id: ExprId) -> bool {
        loop {
            let t = self.expr_ty[id.0 as usize];
            if t == NO_TY || matches!(self.types.get(t), Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Str | Ty::Bytes | Ty::Iface(_) | Ty::Closure { .. }) || self.vec_buf_elem(t).is_some() {
                return false;
            }
            match arena.get_expr(id).0 {
                Expr::Ident(_) => return matches!(self.types.get(t), Ty::Struct(_)),
                Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Cast { inner: base, .. } => id = *base,
                Expr::Deref(_) => return false,
                _ => return false,
            }
        }
    }

    pub(super) fn expr_globals(&self, arena: &Arena, id: ExprId, sc: &SCtx, st: &State, out: &mut FxSet<u32>) {
        if let Some(ExprRes::Global(gid)) = self.expr_res.get(&id) { out.insert(gid.0); return; }
        match arena.get_expr(id).0 {
            Expr::Ident(n) if self.is_local_expr(id) => {
                if let Some(v) = sc.lookup(n) && let Some(gs) = st.glob_alias.get(&v) { out.extend(gs.iter().copied()); }
            }
            Expr::AddrOf(i) | Expr::Cast { inner: i, .. } | Expr::Try(i) | Expr::Field { base: i, .. }
            | Expr::Index { base: i, .. } | Expr::Slice { base: i, .. } | Expr::Deref(i) => self.expr_globals(arena, *i, sc, st, out),
            Expr::Coalesce { lhs, rhs } | Expr::Binary { op: BinOp::Add | BinOp::Sub, lhs, rhs } => {
                self.expr_globals(arena, *lhs, sc, st, out); self.expr_globals(arena, *rhs, sc, st, out);
            }
            Expr::ArrayLit(es) => for &e in es { self.expr_globals(arena, e, sc, st, out); },
            Expr::StructLit { fields, .. } => for f in fields { self.expr_globals(arena, f.value, sc, st, out); },
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                for b in [then_body.as_slice(), else_body.as_slice()] { self.tail_globals(arena, b, sc, st, out); }
                for (_, _, b) in elifs { self.tail_globals(arena, b, sc, st, out); }
            }
            Expr::MatchExpr { arms, .. } => for a in arms { self.tail_globals(arena, &a.body, sc, st, out); },
            Expr::Catch { inner, arms, .. } => { self.expr_globals(arena, *inner, sc, st, out); for a in arms { self.tail_globals(arena, &a.body, sc, st, out); } }
            Expr::Trust { body, .. } => self.tail_globals(arena, body, sc, st, out),
            _ => {}
        }
    }

    fn tail_globals(&self, arena: &Arena, body: &[StmtId], sc: &SCtx, st: &State, out: &mut FxSet<u32>) {
        if let Some(&s) = body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { self.expr_globals(arena, *e, sc, st, out); }
    }

    pub(super) fn bind_globals(&self, arena: &Arena, vid: VarId, val: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        self.note_const_view(vid, self.expr_ty[val.0 as usize], st);
        self.bind_field(arena, vid, val, sum, sc, st);
        if self.globals.is_empty() || self.is_ty(val, |t| matches!(t, Ty::Bool | Ty::Int { .. } | Ty::Float { .. })) { return; }
        let mut gs = FxSet::default();
        self.expr_globals(arena, val, sc, st, &mut gs);
        set_opt_map(&mut st.glob_alias, vid, gs);
        self.sync_glob_alias(vid, st);
    }
}
