use super::{collect::Checker, fx::*, safety_borrow::{PlaceBorrow, PlaceKey}};
use super::{lambda::send_container_args, safety_sum::SafetySummaries};
use super::safety_util::{contains_mut_ptr, has_nonnull_default, is_send_ty};
use super::*;

pub(super) type VarId = u32;
pub(super) type OwnerPair = (FxSet<VarId>, FxSet<VarId>);

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct State {
    pub closed: FxSet<VarId>,
    pub freed: FxSet<VarId>,
    pub closed_paths: FxSet<(VarId, String)>,
    pub moved: FxSet<VarId>,
    pub alias: FxSet<VarId>,
    pub param_alias: FxSet<VarId>,
    pub raii: FxSet<VarId>,
    pub deferred: FxSet<VarId>,
    pub deferred_paths: FxSet<(VarId, String)>,
    pub borrows: FxMap<VarId, FxSet<VarId>>,
    pub independent: FxMap<VarId, u64>,
    pub pointers: Vec<(VarId, usize, VarId)>,
    pub fields: FxMap<(VarId, VarId), usize>,
    pub arena_borrows: FxMap<VarId, FxSet<VarId>>,
    pub glob_alias: FxMap<VarId, FxSet<u32>>,
    pub invalidated: FxMap<VarId, VarId>,
    pub param_views: u64,
    pub diverged: bool,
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
        if !b.closed_paths.is_empty() { self.closed_paths.extend(b.closed_paths.iter().cloned()); }
        if !b.moved.is_empty() { self.moved.extend(b.moved.iter().copied()); }
        if !b.alias.is_empty() { self.alias.extend(b.alias.iter().copied()); }
        if !b.param_alias.is_empty() { self.param_alias.extend(b.param_alias.iter().copied()); }
        self.merge_fields(b);
        merge_borrows(&mut self.borrows, &b.borrows);
        merge_borrows(&mut self.arena_borrows, &b.arena_borrows);
        merge_borrows(&mut self.glob_alias, &b.glob_alias);
        for (&k, &v) in &b.invalidated { self.invalidated.entry(k).or_insert(v); }
    }

    pub(super) fn bind(&mut self, vid: VarId, is_esc: bool, is_param_alias: bool, owners: OwnerPair) {
        self.closed.remove(&vid);
        self.freed.remove(&vid);
        self.independent.remove(&vid);
        if !self.closed_paths.is_empty() { self.closed_paths.retain(|(v, _)| *v != vid); }
        self.moved.remove(&vid);
        self.invalidated.remove(&vid);
        if is_esc { self.alias.insert(vid); } else { self.alias.remove(&vid); }
        if is_param_alias { self.param_alias.insert(vid); } else { self.param_alias.remove(&vid); }
        if !self.glob_alias.is_empty() { self.glob_alias.remove(&vid); }
        if !self.fields.is_empty() && let Some(old) = self.borrows.get(&vid) { for &o in old { self.fields.remove(&(vid, o)); } }
        set_opt_map(&mut self.borrows, vid, owners.0);
        set_opt_map(&mut self.arena_borrows, vid, owners.1);
    }

    pub(super) fn is_path_closed(&self, vid: VarId, path: &str) -> bool {
        self.closed.contains(&vid)
            || (!self.closed_paths.is_empty() && self.closed_paths.iter().any(|(v, p)| *v == vid && paths_overlap(p, path)))
    }

    pub(super) fn is_path_deferred(&self, vid: VarId, path: &str) -> bool {
        (path.is_empty() && self.deferred.contains(&vid))
            || (!self.deferred_paths.is_empty() && self.deferred_paths.iter().any(|(v, p)| *v == vid && paths_overlap(p, path)))
    }

    pub(super) fn mark_path_closed(&mut self, vid: VarId, path: &str) {
        if path.is_empty() { self.closed.insert(vid); } else { self.closed_paths.insert((vid, path.to_string())); }
    }

    pub(super) fn revive_path(&mut self, vid: VarId, path: &str) {
        if path.is_empty() {
            self.closed.remove(&vid);
            self.freed.remove(&vid);
            if !self.closed_paths.is_empty() { self.closed_paths.retain(|(v, _)| *v != vid); }
        } else if !self.closed_paths.is_empty() {
            self.closed_paths.retain(|(v, p)| !(*v == vid && path_covers(path, p)));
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
    pub cleanup_depth: usize,
    pub brk: State,
    pub cont: State,
    pub has_brk: bool,
    pub has_cont: bool,
}

#[derive(Clone, Copy, Default)]
pub(super) struct WithRoot {
    pub is_param_esc: bool,
    pub is_local_esc: bool,
    pub vid: Option<VarId>,
}

pub(super) struct SCtx {
    pub decl_vids: FxMap<(u32, u32), VarId>,
    pub vid_name: Vec<String>,
    pub scopes: Vec<FxMap<String, VarId>>,
    pub self_vid: Option<VarId>,
    pub cap_vids: Vec<VarId>,
    pub params: FxMap<VarId, bool>,
    pub with_roots: FxMap<String, WithRoot>,
    pub esc_ret: bool,
    pub in_trust: bool,
    pub fn_has_mem: bool,
    pub skip_send: bool,
    pub warn_leaks: bool,
    pub loops: Vec<LoopEdges>,
    pub iter_owners: Vec<FxSet<VarId>>,
    pub match_owners: Vec<VarId>,
    pub index_roots: Vec<FxSet<VarId>>,
    pub cleanups: Vec<Vec<super::safety_defer::Cleanup>>,
    pub tail_owners: FxMap<ExprId, OwnerPair>,
    pub ret_snap: Option<super::safety_defer::RetSnap>,
    pub defer_base: usize,
    pub owned_scopes: Vec<Vec<(VarId, Span)>>,
    pub seen_owned: FxSet<VarId>,
    pub seen_e114: FxSet<u32>,
    pub seen_e122: FxSet<(u32, u32)>,
    pub seen_e123: FxSet<u32>,
    pub seen_e130: FxSet<u32>,
    pub seen_e131: FxSet<(VarId, u32)>,
    pub seen_e132: FxSet<u32>,
    pub seen_e134: FxSet<(u32, u32)>,
}

impl SCtx {
    pub(super) fn intern_vid(&mut self, key: (u32, u32), name: &str) -> VarId {
        if let Some(&v) = self.decl_vids.get(&key) { return v; }
        let v = self.vid_name.len() as VarId;
        self.vid_name.push(name.to_string());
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
        self.vid_name.get(vid as usize).map_or("?", String::as_str)
    }

    pub(super) fn saturate_state(&self, st: &mut State) {
        st.independent.clear();
        let all: Vec<VarId> = (0..self.vid_name.len() as VarId).collect();
        for &v in &all { st.alias.insert(v); }
        for (&s, owners) in &st.borrows {
            if let Some(&o) = owners.iter().next() { st.invalidated.entry(s).or_insert(o); }
        }
        for (&s, owners) in &st.arena_borrows {
            if let Some(&o) = owners.iter().next() { st.invalidated.entry(s).or_insert(o); }
        }
    }
}

impl Checker<'_> {
    pub(super) fn emit_e114(&mut self, sc: &mut SCtx, id: ExprId, span: Span, msg: String) {
        if sc.seen_e114.insert(id.0) { self.diags.error("E114", span, msg); }
    }

    pub(super) fn emit_e122(&mut self, sc: &mut SCtx, span: Span, msg: String) {
        if sc.seen_e122.insert((span.file.0, span.start)) { self.diags.error("E122", span, msg); }
    }

    pub(super) fn emit_e123(&mut self, sc: &mut SCtx, id: ExprId, span: Span, msg: String) {
        if sc.seen_e123.insert(id.0) { self.diags.error("E123", span, msg); }
    }

    pub(super) fn emit_e130(&mut self, sc: &mut SCtx, key: u32, span: Span, msg: String) {
        if sc.seen_e130.insert(key) { self.diags.error("E130", span, msg); }
    }

    pub(super) fn emit_e132(&mut self, sc: &mut SCtx, key: u32, span: Span, msg: String) {
        if sc.seen_e132.insert(key) { self.diags.error("E132", span, msg); }
    }

    pub(super) fn invalidate_owner(&mut self, sc: &mut SCtx, st: &mut State, owner: VarId, skip: Option<VarId>, key: u32, span: Span) {
        self.invalidate_field(sc, st, owner, skip, key, span, None);
    }

    #[allow(clippy::too_many_arguments)]
    fn invalidate_field(&mut self, sc: &mut SCtx, st: &mut State, owner: VarId, skip: Option<VarId>, key: u32, span: Span, field: Option<usize>) {
        if sc.match_owners.contains(&owner) { self.emit_e123(sc, ExprId(key), span, "cannot move or mutate an owning payload through an enum pointer".into()); return; }
        if !sc.index_roots.is_empty() && sc.index_roots.iter().any(|s| s.contains(&owner)) {
            let on = sc.name_of(owner).to_string();
            self.emit_e132(sc, key, span, format!("cannot mutate '{on}' while indexing it"));
        }
        if !sc.iter_owners.is_empty() && sc.iter_owners.iter().any(|s| s.contains(&owner)) {
            let on = sc.name_of(owner).to_string();
            self.emit_e130(sc, key, span, format!("cannot mutate '{on}' while iterating over it"));
        }
        if st.borrows.is_empty() { return; }
        st.independent.remove(&owner);
        for (&s, owners) in &st.borrows {
            if s == owner || skip == Some(s) || !owners.contains(&owner) { continue; }
            if let Some(f) = field && let Some(&g) = st.fields.get(&(s, owner)) && f != g { if owner < 64 && g == super::safety_field::PARAM_VEC { st.param_views |= 1 << owner; } continue; }
            st.invalidated.insert(s, owner);
        }
    }

    pub(super) fn invalidate_arena_owner(&self, st: &mut State, owner: VarId, skip: Option<VarId>) {
        if st.arena_borrows.is_empty() { return; }
        let mut to_inv = Vec::new();
        for (&s, owners) in &st.arena_borrows {
            if s != owner && skip != Some(s) && owners.contains(&owner) { to_inv.push(s); }
        }
        for s in to_inv { st.invalidated.insert(s, owner); }
    }

    /// Walk through arbitrary `Field`/`Deref`/`Index` chains and invalidate `owner` + `borrows` of any dereferenced ptr.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn invalidate_target(&mut self, arena: &Arena, sum: &super::safety_sum::SafetySummaries, sc: &mut SCtx, st: &mut State, mut target: ExprId, key: u32, span: Span) {
        if !st.pointers.is_empty() && key != target.0 | (1 << 30) { self.affect_pointers(arena, target, key, span, sc, st, None); }
        if !st.arena_borrows.is_empty() && self.mutates_storage(arena, target) { self.invalidate_target_arena(arena, sum, sc, st, target); }
        if (!st.fields.is_empty() || st.param_views != 0) && let Some((v, f)) = self.inline_field(arena, target, sc, st) { return self.invalidate_field(sc, st, v, None, key, span, Some(f)); }
        let (mut derefed, mut via_idx) = (false, false);
        loop {
            if let Some(ExprRes::SelfField(..)) = self.expr_res.get(&target) {
                st.invalidate_param_views(None);
                if let Some(sv) = sc.self_vid { self.invalidate_owner(sc, st, sv, None, key, span); }
                return;
            }
            if let Some(ExprRes::WithField(wn, ..)) = self.expr_res.get(&target) {
                st.invalidate_param_views(None);
                let vid = sc.with_roots.get(wn).and_then(|w| w.vid).or_else(|| sc.lookup(wn));
                if let Some(v) = vid { self.invalidate_vid_deep(sc, st, v, derefed, key, span); }
                return;
            }
            if let Some(ExprRes::Capture(ci, _)) = self.expr_res.get(&target) {
                st.invalidate_param_views(None);
                if let Some(&v) = sc.cap_vids.get(*ci) { self.invalidate_vid_deep(sc, st, v, derefed || via_idx, key, span); }
                return;
            }
            match arena.get_expr(target).0 {
                Expr::Ident(n) => {
                    if let Some(v) = sc.lookup(n) {
                        let et = self.expr_ty[target.0 as usize];
                        let is_ptr = et != NO_TY && super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), et, &mut Vec::new());
                        self.invalidate_vid_deep(sc, st, v, derefed || is_ptr || via_idx, key, span);
                    } else if n != "_" { st.invalidate_param_views(None); }
                    return;
                }
                Expr::Deref(inner) => { derefed = true; target = *inner; }
                Expr::Field { base, .. } => {
                    if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) { derefed = true; }
                    target = *base;
                }
                Expr::Index { base, .. } => {
                    if self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. } | Ty::Slice(_) | Ty::Bytes)) { derefed = true; }
                    via_idx = true;
                    target = *base;
                }
                Expr::Cast { inner, .. } | Expr::AddrOf(inner) => target = *inner,
                Expr::StructLit { fields, .. } => {
                    for f in fields {
                        let ft = self.expr_ty[f.value.0 as usize];
                        if ft != NO_TY && contains_mut_ptr(&self.types, ft, &mut Vec::new()) { self.invalidate_target(arena, sum, sc, st, f.value, key, span); }
                    }
                    return;
                }
                Expr::ArrayLit(es) => {
                    for &e in es {
                        let et = self.expr_ty[e.0 as usize];
                        if et != NO_TY && contains_mut_ptr(&self.types, et, &mut Vec::new()) { self.invalidate_target(arena, sum, sc, st, e, key, span); }
                    }
                    return;
                }
                _ => {
                    st.invalidate_param_views(None);
                    for o in self.expr_owners(arena, target, sum, sc, st).0 { self.invalidate_owner(sc, st, o, None, key, span); }
                    return;
                }
            }
        }
    }

    pub(super) fn invalidate_vid_deep(&mut self, sc: &mut SCtx, st: &mut State, v: VarId, expand_borrows: bool, key: u32, span: Span) {
        if expand_borrows || st.param_alias.contains(&v) { st.invalidate_param_views(Some(v)); }
        if expand_borrows && let Some(bs) = st.borrows.get(&v).cloned() {
            for o in bs { self.invalidate_owner(sc, st, o, Some(v), key, span); }
        }
        self.invalidate_owner(sc, st, v, None, key, span);
    }

    pub(super) fn invalidate_target_arena(&self, arena: &Arena, sum: &super::safety_sum::SafetySummaries, sc: &SCtx, st: &mut State, target: ExprId) {
        let mut owns = FxSet::default();
        self.collect_place_owners(arena, target, sum, sc, st, &mut owns);
        let pair = self.expr_owners(arena, target, sum, sc, st);
        owns.extend(pair.0);
        let skip = self.local_root_vid(arena, target, sc);
        for o in owns { self.invalidate_arena_owner(st, o, skip); }
    }

    pub(super) fn can_skip_e130(&self, arena: &Arena, mut id: ExprId) -> bool {
        loop {
            let t = self.expr_ty[id.0 as usize];
            if t == NO_TY || matches!(self.types.get(t), Ty::Ptr { .. } | Ty::Slice(_) | Ty::Str | Ty::Bytes | Ty::Iface(_) | Ty::Closure { .. }) || self.vec_buf_elem(t).is_some() {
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

    pub(super) fn bind_globals(&self, arena: &Arena, vid: VarId, val: ExprId, sc: &SCtx, st: &mut State) {
        self.bind_field(arena, vid, val, sc, st);
        let mut gs = FxSet::default();
        self.expr_globals(arena, val, sc, st, &mut gs);
        set_opt_map(&mut st.glob_alias, vid, gs);
    }

    pub(super) fn local_root_vid(&self, arena: &Arena, mut id: ExprId, sc: &SCtx) -> Option<VarId> {
        loop {
            match arena.get_expr(id).0 {
                Expr::Ident(n) => return self.is_local_expr(id).then(|| sc.lookup(n)).flatten(),
                Expr::Field { base, .. } if self.is_ty(*base, |t| matches!(t, Ty::Struct(_))) => id = *base,
                Expr::Index { base, .. } => {
                    let bt = self.expr_ty[base.0 as usize];
                    if bt != NO_TY && (matches!(self.types.get(bt), Ty::Array { .. }) || self.vec_buf_elem(bt).is_some()) { id = *base; } else { return None; }
                }
                Expr::AddrOf(inner) | Expr::Cast { inner, .. } => id = *inner,
                _ => return None,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn report_aliasing(&mut self, id: ExprId, groups: &[Vec<PlaceBorrow>], muts: &[Vec<PlaceBorrow>], reads: &[Vec<PlaceKey>], arena_g: &[Vec<PlaceKey>], arena_slot: &[bool], check_pairs: bool, call: Option<(&Arena, &SafetySummaries, &State)>, sc: &mut SCtx, span: Span) {
        for i in 0..groups.len() {
            for j in 0..groups.len() {
                if i == j { continue; }
                let mut hit = if check_pairs && i < j {
                    groups[i].iter().find_map(|(r1, dn, p1, m1)| groups[j].iter().any(|(r2, _, p2, m2)| (*m1 || *m2) && r1 == r2 && paths_overlap(p1, p2)).then_some(dn.as_str()))
                } else { None };
                if hit.is_none() && check_pairs && !arena_g[i].is_empty() && !arena_slot[j] {
                    hit = arena_g[i].iter().find_map(|(r1, dn, p1)| groups[j].iter().any(|(r2, _, p2, m2)| *m2 && r1 == r2 && paths_overlap(p1, p2)).then_some(dn.as_str()));
                }
                if hit.is_none() && !muts[j].is_empty() {
                    hit = muts[j].iter().find_map(|(r2, dn, p2, _)| (groups[i].iter().any(|(r1, _, p1, _)| r1 == r2 && paths_overlap(p1, p2)) && !call.is_some_and(|ctx| self.can_reserve(ctx, sc, id, i, j))
                        || reads[i].iter().any(|(r1, _, p1)| r1 == r2 && paths_overlap(p1, p2))
                        || arena_g[i].iter().any(|(r1, _, p1)| r1 == r2 && paths_overlap(p1, p2))).then_some(dn.as_str()));
                }
                if let Some(dn) = hit {
                    self.emit_e132(sc, id.0, span, format!("cannot borrow '{dn}' as mutable while also borrowed in the same call"));
                    return;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_sibling_list_aliasing(&mut self, arena: &Arena, id: ExprId, elems: &[ExprId], sum: &SafetySummaries, sc: &mut SCtx, st: &State, span: Span) {
        if sc.in_trust || elems.len() < 2 { return; }
        let n = elems.len();
        let (mut groups, mut muts, mut reads, mut arena_g) = (vec![Vec::new(); n], vec![Vec::new(); n], vec![Vec::new(); n], vec![Vec::new(); n]);
        for (i, &e) in elems.iter().enumerate() {
            let et = self.expr_ty[e.0 as usize];
            let em = et != NO_TY && contains_mut_ptr(&self.types, et, &mut Vec::new());
            self.push_arg_borrows(arena, e, em, sum, sc, st, &mut groups[i]);
            self.collect_expr_muts(arena, e, sum, sc, st, &mut muts[i], &mut reads[i]);
            for o in self.expr_owners(arena, e, sum, sc, st).1 { arena_g[i].push((format!("#{o}"), sc.name_of(o).to_string(), String::new())); }
        }
        let slots = vec![false; n];
        self.report_aliasing(id, &groups, &muts, &reads, &arena_g, &slots, true, None, sc, span);
    }

    pub(super) fn check_chan_send(&mut self, ty: TyId, span: Span, sc: &mut SCtx) {
        if sc.in_trust || sc.fn_has_mem || sc.skip_send || ty == NO_TY { return; }
        self.check_chan_send_rec(ty, span, sc, &mut Vec::new());
    }

    fn check_chan_send_rec(&mut self, ty: TyId, span: Span, sc: &mut SCtx, seen: &mut Vec<TyId>) {
        if ty == NO_TY || seen.contains(&ty) { return; }
        seen.push(ty);
        let mm = self.mod_meta();
        if let Some((cname, args)) = send_container_args(&self.types, mm, ty) {
            let cname = cname.to_string();
            let bad: Vec<TyId> = args.iter().copied().filter(|&et| !is_send_ty(&self.types, mm, et, &mut Vec::new())).collect();
            if let Some(et) = bad.first().copied() && sc.seen_e134.insert((span.file.0, span.start)) {
                self.diags.error("E134", span, format!("'{cname}<{}>' requires a Send element type", self.types.display(et)));
            }
            return;
        }
        match self.types.get(ty).clone() {
            Ty::Ptr { inner, .. } | Ty::Opt(inner) | Ty::Slice(inner) | Ty::Array { inner, .. } => self.check_chan_send_rec(inner, span, sc, seen),
            Ty::Struct(sid) => { let fs: Vec<TyId> = self.types.structs[sid.0 as usize].fields.iter().map(|f| f.ty).collect(); for ft in fs { self.check_chan_send_rec(ft, span, sc, seen); } }
            Ty::Enum(eid) => { let fs: Vec<TyId> = self.types.enums[eid.0 as usize].variants.iter().flat_map(|v| v.fields.iter().map(|f| f.1)).collect(); for ft in fs { self.check_chan_send_rec(ft, span, sc, seen); } }
            _ => {}
        }
    }

    pub(super) fn check_struct_lit_init(&mut self, sid: StructId, ty: TyId, fields: &[LitField], span: Span, sc: &SCtx) {
        if sc.in_trust || sc.fn_has_mem || self.vec_buf_elem(ty).is_some() { return; }
        let si = &self.types.structs[sid.0 as usize];
        let mut init = vec![false; si.fields.len()];
        for (i, lf) in fields.iter().enumerate() {
            if let Some(fnm) = &lf.name { if let Some(k) = si.field_index(fnm) { init[k] = true; } } else if i < init.len() { init[i] = true; }
        }
        let sname = si.name.clone();
        let flds: Vec<(String, TyId)> = si.fields.iter().map(|f| (f.name.clone(), f.ty)).collect();
        for (k, (fnm, fty)) in flds.into_iter().enumerate() {
            if !init[k] && has_nonnull_default(&self.types, self.mod_meta(), fty, &mut Vec::new()) {
                self.diags.error("E133", span, format!("struct literal '{sname}' omits non-null field '{fnm}'"));
            }
        }
    }

    pub(super) fn track_owned_local(&self, vid: VarId, name: &str, ty: TyId, span: Span, sum: &SafetySummaries, sc: &mut SCtx) {
        if !sc.warn_leaks || name == "_" || sc.params.contains_key(&vid) || sc.seen_owned.contains(&vid) { return; }
        if ty != NO_TY && sum.is_owning_ty(&self.types, ty) && let Some(top) = sc.owned_scopes.last_mut() { sc.seen_owned.insert(vid); top.push((vid, span)); }
    }

    pub(super) fn warn_unclosed_slice(&mut self, items: &[(VarId, Span)], st: &State, sc: &SCtx, seen: &mut FxSet<(VarId, u32)>) {
        for &(vid, sp) in items {
            if !st.closed.contains(&vid) && !st.moved.contains(&vid) && !st.raii.contains(&vid) && !st.deferred.contains(&vid) && seen.insert((vid, sp.start)) {
                self.diags.warn("E131", sp, format!("owning variable '{}' may leak without calling '.close()'", sc.name_of(vid)));
            }
        }
    }

    pub(super) fn warn_all_leaks(&mut self, st: &State, sc: &mut SCtx) {
        if !sc.warn_leaks { return; }
        let mut seen = std::mem::take(&mut sc.seen_e131);
        for scope in &sc.owned_scopes { self.warn_unclosed_slice(scope, st, sc, &mut seen); }
        sc.seen_e131 = seen;
    }
}
