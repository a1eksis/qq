//! Scoped `defer` (LIFO) and snapshotted `use` RAII cleanup execution for safety analysis.

use super::collect::Checker;
use super::fx::*;
use super::safety_state::*;
use super::safety_sum::SafetySummaries;
use super::safety_util::{collect_defer_closes, contains_mut_ptr};
use super::*;

pub(super) const RET_SENTINEL: VarId = u32::MAX;
pub(super) type RetSnap = (Span, ExprId, OwnerPair, Vec<VarId>, Option<usize>);

#[derive(Clone)]
pub(super) enum Cleanup {
    Implicit(VarId),
    Pending(ExprId, bool),
    Raii { cid: ExprId, bind_vid: VarId, ty: TyId, targets: Vec<(VarId, String)>, span: Span },
    Defer {
        sid: StmtId,
        scopes: Vec<FxMap<String, VarId>>,
        with_roots: FxMap<String, WithRoot>,
        in_trust: bool,
        managed: Vec<VarId>,
        managed_paths: Vec<(VarId, String)>,
    },
}

pub(super) fn new_sctx(esc_ret: bool, fn_has_mem: bool, skip_send: bool) -> SCtx {
    SCtx {
        auto: Default::default(), decl_vids: FxMap::default(), vid_name: Vec::new(), scopes: vec![FxMap::default()],
        self_vid: None, cap_vids: Vec::new(), params: FxMap::default(), with_roots: FxMap::default(),
        esc_ret, in_trust: false, fn_has_mem, skip_send,
        loops: Vec::new(), iter_owners: Vec::new(), match_owners: Vec::new(), index_roots: Vec::new(), cleanups: Vec::new(),
        tail_owners: FxMap::default(), ret_snap: None, defer_base: 0,
        seen_e114: FxSet::default(), seen_e122: FxSet::default(), seen_e123: FxSet::default(),
        seen_e130: FxSet::default(), seen_e131: FxSet::default(), seen_e132: FxSet::default(), seen_e134: FxSet::default(),
    }
}

pub(super) fn merge_ret_snap(dst: &mut Option<RetSnap>, src: Option<RetSnap>) {
    let Some((sp, eid, own, vids, field)) = src else { return };
    match dst {
        None => *dst = Some((sp, eid, own, vids, field)),
        Some((_, _, do_, dv, df)) => {
            *df = if do_.0 == own.0 { df.zip(field).and_then(|(a, b)| super::safety_field::join_slot(a, b)) } else { None };
            do_.0.extend(own.0);
            do_.1.extend(own.1);
            for v in vids { if !dv.contains(&v) { dv.push(v); } }
        }
    }
}

impl Checker<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn register_raii(&mut self, arena: &Arena, sid: StmtId, bind_vid: VarId, value: ExprId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &State) {
        if !self.stmt_close.contains_key(&sid) { return; }
        let ptr = self.is_ty(value, |t| matches!(t, Ty::Ptr { .. }));
        let targets = if ptr { self.snapshot_raii_targets(arena, value, sum, sc, st) } else { Vec::new() };
        if targets.len() > 1 { self.check_close_roots(sc, st, value, span, targets.iter().map(|t| t.0)); }
        if (!ptr || !targets.is_empty()) && let Some(top) = sc.cleanups.last_mut() {
            // Transfer responsibility as soon as the initializer succeeds.
            top.push(Cleanup::Raii { cid: value, bind_vid, ty: self.expr_ty[value.0 as usize], targets, span });
        }
    }

    fn snapshot_raii_targets(&self, arena: &Arena, target: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> Vec<(VarId, String)> {
        if let Some(ExprRes::Capture(ci, _)) = self.expr_res.get(&target) && let Some(&v) = sc.cap_vids.get(*ci) {
            return vec![(v, String::new())];
        }
        if !st.live.is_empty() && self.is_ty(target, |t| matches!(t, Ty::Ptr { .. })) {
            let roots = self.pointer_values(arena, target, sum, sc, st, false);
            if !roots.is_empty() {
                let mut targets = Vec::new();
                for (v, _, via) in roots {
                    let item = (v, via.map_or_else(String::new, |p| p.path.clone()));
                    if !targets.contains(&item) { targets.push(item); }
                }
                return targets;
            }
        }
        if let Some((vid, path)) = self.extract_var_path(arena, target, sc) {
            let is_ptr = path.is_empty() && self.is_ty(target, |t| matches!(t, Ty::Ptr { .. }));
            if is_ptr && let Some(bs) = st.borrows.get(&vid) && !bs.is_empty() {
                return bs.iter().map(|&o| (o, String::new())).collect();
            }
            return vec![(vid, path)];
        }
        let mut out = Vec::new();
        match arena.get_expr(target).0 {
            Expr::AddrOf(i) | Expr::Try(i) | Expr::Cast { inner: i, .. } => return self.snapshot_raii_targets(arena, *i, sum, sc, st),
            Expr::StructLit { fields, .. } => for f in fields {
                let ft = self.expr_ty[f.value.0 as usize];
                if ft != NO_TY && contains_mut_ptr(&self.types, ft, &mut Vec::new()) {
                    out.extend(self.snapshot_raii_targets(arena, f.value, sum, sc, st));
                }
            },
            Expr::ArrayLit(es) => for &e in es {
                let et = self.expr_ty[e.0 as usize];
                if et != NO_TY && contains_mut_ptr(&self.types, et, &mut Vec::new()) {
                    out.extend(self.snapshot_raii_targets(arena, e, sum, sc, st));
                }
            },
            Expr::Call { .. } | Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Trust { .. } | Expr::Catch { .. } => {
                for o in self.expr_owners(arena, target, sum, sc, st).0 { out.push((o, String::new())); }
            }
            _ => {}
        }
        out
    }

    pub(super) fn register_defer(&self, arena: &Arena, sid: StmtId, body: &[StmtId], sc: &mut SCtx, st: &mut State) {
        let mut closes = Vec::new();
        collect_defer_closes(arena, &self.expr_res, body, &mut closes);
        let (mut managed, mut managed_paths) = (Vec::new(), Vec::new());
        for ce in closes {
            if let Some((v, p)) = self.extract_var_path(arena, ce, sc) {
                if p.is_empty() && self.is_ty(ce, |t| matches!(t, Ty::Ptr { .. })) && let Some(bs) = st.borrows.get(&v).cloned() && !bs.is_empty() {
                    for o in bs { if st.deferred.insert(o) { managed.push(o); } }
                } else if p.is_empty() {
                    if st.deferred.insert(v) { managed.push(v); }
                } else if st.deferred_paths.insert((v, p.clone())) {
                    managed_paths.push((v, p));
                }
            }
        }
        if let Some(top) = sc.cleanups.last_mut() {
            top.push(Cleanup::Defer { sid, scopes: sc.scopes.clone(), with_roots: sc.with_roots.clone(), in_trust: sc.in_trust, managed, managed_paths });
        }
    }

    // Dropping inline buffers and resetting borrowed fields never reads a stale view.
    fn shallow_close(&self, arena: &Arena, sid: StructId, sum: &SafetySummaries) -> bool {
        let Some(fid) = self.method_map[sid.0 as usize].get("close") else { return false };
        let (_, _, reqs, ens, body) = &self.fn_bodies[fid.0 as usize];
        if !reqs.is_empty() || !ens.is_empty() || body.is_empty() { return false; }
        let field = |id| matches!(self.expr_res.get(&id), Some(ExprRes::SelfField(s, _)) if *s == sid);
        body.iter().all(|&s| match arena.get_stmt(s).0 {
            Stmt::Assign { target, op: AssignOp::Set, value } => field(*target) && matches!(arena.get_expr(*value).0, Expr::Str(_)),
            Stmt::Expr(e) => {
                let Some(ExprRes::MethodCall { recv, func }) = self.expr_res.get(e) else { return false };
                field(*recv) && self.fns[func.0 as usize].name == "close"
                    && matches!(arena.get_expr(*e).0, Expr::Call { args, .. } if args.is_empty())
                    && self.vec_buf_elem(self.expr_ty[recv.0 as usize]).is_some_and(|(_, ptr, et)| !ptr && !sum.is_owning_ty(&self.types, et))
            }
            _ => false,
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_cleanup_borrow(&mut self, arena: &Arena, sc: &mut SCtx, st: &mut State, vid: VarId, ty: TyId, id: ExprId, span: Span, sum: &SafetySummaries, whole: bool) {
        if whole { self.drop_retained(st, vid, ty, sum, ((id.0 as usize) < arena.exprs.len()).then_some(span)); }
        if let Some(&(owner, mutation)) = st.invalidated.get(&vid) {
            if whole && self.drops_no_views(ty) { return; }
            if super::safety_util::is_send_ty(&self.types, self.mod_meta(), ty, &mut Vec::new()) { return; }
            // Freeing a Vec of views does not dereference the views.
            if let Some((_, false, et)) = self.vec_buf_elem(ty) && !sum.is_owning_ty(&self.types, et) { return; }
            if let Ty::Struct(sid) = *self.types.get(ty) {
                if self.shallow_close(arena, sid, sum) { return; }
                // Concurrent readers and permits can mutate counters while the owner is live.
                let si = &self.types.structs[sid.0 as usize];
                if matches!(si.name.as_str(), "RwReadGuard" | "SemGuard") && super::safety_util::is_sync_mod(self.mod_meta(), si.module)
                    && !st.closed.contains(&owner) && !st.moved.contains(&owner) { return; }
            }
            let msg = format!("cleanup of '{}' invalidated by mutation of '{}'", sc.name_of(vid), sc.name_of(owner));
            if matches!(self.types.get(ty), Ty::Ptr { .. }) && (st.closed.contains(&owner) || st.moved.contains(&owner)) {
                self.emit_e123(sc, id, span, msg);
            } else {
                self.emit_e130(sc, id.0, span, msg, mutation);
            }
        }
    }

    fn run_cleanup_item(&mut self, arena: &Arena, item: &Cleanup, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, fe: &mut u64) {
        match item {
            Cleanup::Pending(id, trusted) => self.drop_temp(arena, sc, *id, *trusted, super::implicit::Temp::Pending),
            Cleanup::Implicit(v) => self.drop_local(arena, sc, st, sum, *v, None),
            Cleanup::Raii { cid, bind_vid, ty, targets, span } => {
                st.raii.remove(bind_vid);
                let inner = match *self.types.get(*ty) { Ty::Ptr { inner, .. } => inner, _ => *ty };
                if self.partial_drop(st, *bind_vid, "", inner) {
                    self.emit_e123(sc, *cid, *span, format!("double-close of a field during cleanup of '{}'", sc.name_of(*bind_vid)));
                }
                self.check_cleanup_borrow(arena, sc, st, *bind_vid, *ty, *cid, *span, sum, true);
                if targets.is_empty() {
                    // A local's own scope ends after its loops. Still invalidate any returned views.
                    let active = std::mem::take(&mut sc.iter_owners);
                    self.invalidate_owner(sc, st, *bind_vid, None, cid.0 | (1 << 30), *span);
                    sc.iter_owners = active;
                    self.invalidate_arena_owner(st, *bind_vid, None, Some(*span));
                }
                for (vid, path) in targets { self.close_vid(*cid, *vid, path, *span, sc, st, "close", cid.0 | (1 << 30), None); }
            }
            Cleanup::Defer { sid, scopes, with_roots, in_trust, managed, managed_paths } => {
                for v in managed { st.deferred.remove(v); }
                for mp in managed_paths { st.deferred_paths.remove(mp); }
                let (os, ow, ot, od) = (
                    std::mem::replace(&mut sc.scopes, scopes.clone()),
                    std::mem::replace(&mut sc.with_roots, with_roots.clone()),
                    std::mem::replace(&mut sc.in_trust, *in_trust),
                    std::mem::replace(&mut st.diverged, false),
                );
                let outer = std::mem::replace(&mut sc.defer_base, sc.cleanups.len());
                if let Stmt::Defer(body) = arena.get_stmt(*sid).0 {
                    let mut dfe = *fe;
                    self.safety_block(arena, body, sum, sc, st, Dest::Statement, &mut dfe);
                }
                sc.defer_base = outer;
                (sc.scopes, sc.with_roots, sc.in_trust, st.diverged) = (os, ow, ot, od);
            }
        }
    }

    pub(super) fn run_cleanups_to(&mut self, arena: &Arena, from_depth: usize, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, fe: &mut u64) {
        // An invalid exit inside a defer must not re-enter the active cleanup.
        if from_depth < sc.defer_base || from_depth >= sc.cleanups.len() { return; }
        for fi in (from_depth..sc.cleanups.len()).rev() {
            if sc.cleanups[fi].is_empty() { continue; }
            let frame = sc.cleanups[fi].clone();
            for item in frame.iter().rev() { self.run_cleanup_item(arena, item, sum, sc, st, fe); }
        }
    }

    fn collect_ret_vids(&self, arena: &Arena, id: ExprId, aggregate: ExprId, sc: &SCtx, out: &mut Vec<VarId>, d: u32) {
        if d > 32 || !self.is_escape_expr_ty(id) { return; }
        match arena.get_expr(id).0 {
            Expr::Ident(n) if self.is_local_expr(id) => self.drops.implicit.ret_local(sc, n, id, aggregate, out),
            Expr::Cast { inner, .. } => self.collect_ret_vids(arena, *inner, aggregate, sc, out, d + 1),
            Expr::Try(x) | Expr::AddrOf(x) | Expr::Field { base: x, .. } | Expr::Index { base: x, .. } | Expr::Slice { base: x, .. } =>
                self.collect_ret_vids(arena, *x, *x, sc, out, d + 1),
            Expr::StructLit { fields, .. } => for f in fields { self.collect_ret_vids(arena, f.value, id, sc, out, d + 1); },
            Expr::ArrayLit(es) => for &e in es { self.collect_ret_vids(arena, e, id, sc, out, d + 1); },
            Expr::Coalesce { lhs, rhs } => for &e in [lhs, rhs] { self.collect_ret_vids(arena, e, e, sc, out, d + 1); },
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                for b in [then_body.as_slice(), else_body.as_slice()] { self.collect_tail_ret_vids(arena, b, sc, out, d + 1); }
                for (_, _, b) in elifs { self.collect_tail_ret_vids(arena, b, sc, out, d + 1); }
            }
            Expr::MatchExpr { arms, .. } => for a in arms { self.collect_tail_ret_vids(arena, &a.body, sc, out, d + 1); },
            Expr::Catch { inner, arms, .. } => {
                self.collect_ret_vids(arena, *inner, *inner, sc, out, d + 1);
                for a in arms { self.collect_tail_ret_vids(arena, &a.body, sc, out, d + 1); }
            }
            Expr::Trust { body, .. } => self.collect_tail_ret_vids(arena, body, sc, out, d + 1),
            _ => {}
        }
    }

    fn collect_tail_ret_vids(&self, arena: &Arena, body: &[StmtId], sc: &SCtx, out: &mut Vec<VarId>, d: u32) {
        if let Some(&s) = body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 { self.collect_ret_vids(arena, *e, *e, sc, out, d); }
    }

    pub(super) fn capture_ret_snap(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> Option<RetSnap> {
        if !self.is_escape_expr_ty(id) { return None; }
        let own = self.expr_owners(arena, id, sum, sc, st);
        let mut vids = Vec::new();
        self.collect_ret_vids(arena, id, id, sc, &mut vids, 0);
        if own.0.is_empty() && own.1.is_empty() && vids.is_empty() { return None; }
        let field = if own.0.len() == 1 && own.1.is_empty() {
            self.view_slot(arena, id, *own.0.iter().next().unwrap(), sc, st)
        } else { None };
        Some((arena.get_expr(id).1, id, own, vids, field))
    }

    pub(super) fn scope_result(&self, arena: &Arena, body: &[StmtId], sum: &SafetySummaries, sc: &SCtx, st: &State) -> Option<RetSnap> {
        let &sid = body.last()?;
        let (last, span) = arena.get_stmt(sid);
        if let Stmt::Expr(id) = last { return self.capture_ret_snap(arena, *id, sum, sc, st); }
        let mut own = OwnerPair::default();
        self.collect_tail_owners(arena, body, sum, sc, st, &mut own);
        if own.0.is_empty() && own.1.is_empty() { return None; }
        Some((span, ExprId(sid.0 | (1 << 27)), own, Vec::new(), None))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_cleanups_checking_ret(&mut self, arena: &Arena, from_depth: usize, snap: Option<&RetSnap>, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, fe: &mut u64) {
        if from_depth >= sc.cleanups.len() || sc.cleanups[from_depth..].iter().all(Vec::is_empty) { return; }
        // A move can invalidate a view already packed with its owner. No cleanup ran to invalidate it.
        if snap.is_some() && sc.cleanups[from_depth..].iter().flatten().all(|c| {
            matches!(c, Cleanup::Implicit(v) if st.live.get(v).is_none_or(|bits| bits & super::implicit::LIVE == 0))
        }) {
            return self.run_cleanups_to(arena, from_depth, sum, sc, st, fe);
        }
        // A nested defer may itself contain a value-producing block.
        let sent = RET_SENTINEL - sc.defer_base as VarId;
        let mut prior = FxMap::default();
        if let Some((_, _, own, vids, field)) = snap {
            // A view already packed with its moved owner can coexist with an
            // unrelated defer. Only invalidations caused by this cleanup count.
            if !st.invalidated.is_empty() {
                prior.extend(vids.iter().filter_map(|v| st.invalidated.get(v).map(|&(owner, _)| (*v, owner))));
            }
            if !own.0.is_empty() { st.borrows.insert(sent, own.0.clone()); }
            if !own.1.is_empty() { st.arena_borrows.insert(sent, own.1.clone()); }
            if let Some(&root) = own.0.iter().next() && let Some(f) = field {
                st.fields.insert((sent, root), *f);
                if root < 64 && super::safety_field::param_vec(*f) { st.param_roots |= 1 << root; st.param_views |= 1 << root; }
            }
        }
        self.run_cleanups_to(arena, from_depth, sum, sc, st, fe);
        if let Some((span, eid, own, vids, field)) = snap {
            let sent_inv = st.invalidated.remove(&sent);
            st.borrows.remove(&sent);
            st.arena_borrows.remove(&sent);
            if field.is_some() && let Some(&root) = own.0.iter().next() { st.fields.remove(&(sent, root)); }
            if let Some(&v) = vids.iter().find(|v| st.closed.contains(v)) {
                let nm = sc.name_of(v).to_string();
                self.emit_e123(sc, ExprId(eid.0 | (1 << 28)), *span, format!("returned value '{nm}' is closed by 'defer'/'use' before returning"));
            } else if let Some((own, mutation)) = sent_inv.or_else(|| {
                vids.iter().find_map(|v| st.invalidated.get(v).filter(|(owner, _)| prior.get(v) != Some(owner)).copied())
            })
                && !sc.seen_e122.contains(&(span.file.0, span.start)) {
                let on = sc.name_of(own).to_string();
                self.emit_e130(sc, eid.0 | (1 << 28), *span, format!("value is invalidated by 'defer'/'use' cleanup of '{on}'"), mutation);
            }
        }
    }

    pub(super) fn check_index_arg(&mut self, arena: &Arena, base: ExprId, idx: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        let mut roots = FxSet::default();
        self.collect_place_owners(arena, base, sum, sc, st, &mut roots);
        if roots.is_empty() { self.safety_expr(arena, idx, sum, sc, st, Dest::Read); return; }
        sc.index_roots.push(roots);
        self.safety_expr(arena, idx, sum, sc, st, Dest::Read);
        sc.index_roots.pop();
    }

    pub(super) fn consume_place(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        let sp = arena.get_expr(id).1;
        match arena.get_expr(id).0 {
            Expr::Ident(n) if self.is_local_expr(id) => if let Some(v) = sc.lookup(n) {
                if st.raii.contains(&v) || st.deferred.contains(&v) {
                    self.emit_e123(sc, id, sp, format!("cannot move '{n}' while managed by 'use'/'defer'"));
                }
                if self.partial_drop(st, v, "", self.expr_ty[id.0 as usize]) {
                    self.emit_e123(sc, id, sp, format!("cannot move '{n}' with a closed field"));
                }
                self.drops.implicit.take(sc, st, v, id);
                st.moved.insert(v);
                self.invalidate_owner(sc, st, v, None, id.0 | (1 << 30), sp);
                self.invalidate_arena_owner(st, v, None, Some(sp));
            },
            Expr::Ident(n) if matches!(self.expr_res.get(&id), Some(ExprRes::Capture(..))) => {
                self.emit_e123(sc, id, sp, format!("cannot move captured owning variable '{n}' out of closure"));
            }
            _ if matches!(self.expr_res.get(&id), Some(ExprRes::Global(_))) => self.emit_e123(sc, id, sp, "cannot move a global owning value, borrow with '&' instead".into()),
            Expr::Ident(_) if matches!(self.expr_res.get(&id), Some(ExprRes::SelfField(..) | ExprRes::WithField(..))) =>
                self.emit_e123(sc, id, sp, "cannot move owning field out of struct; borrow with '&' instead".into()),
            Expr::Field { .. } if !matches!(self.expr_res.get(&id), Some(ExprRes::EnumVal(..))) => self.emit_e123(sc, id, sp, "cannot move owning field out of struct; borrow with '&' instead".into()),
            Expr::Index { .. } | Expr::Deref(_) => self.emit_e123(sc, id, sp, "cannot move owning value out of indexed/dereferenced place; borrow with '&' instead".into()),
            Expr::Cast { inner, .. } if sum.is_owning_expr(&self.types, &self.expr_ty, *inner) => self.consume_place(arena, *inner, sum, sc, st),
            _ => {}
        }
    }

    pub(super) fn loop_jump(&mut self, arena: &Arena, is_break: bool, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, fe: &mut u64) {
        let Some(depth) = sc.loops.last().map(|l| l.cleanup_depth) else { return };
        self.run_cleanups_to(arena, depth, sum, sc, st, fe);
        if let Some(l) = sc.loops.last_mut() {
            if is_break { l.brk.union_from(st); l.has_brk = true; } else { l.cont.union_from(st); l.has_cont = true; }
        }
    }

    fn capture_root_name<'a>(&self, arena: &'a Arena, mut id: ExprId) -> Option<&'a str> {
        loop {
            if matches!(self.expr_res.get(&id), Some(ExprRes::Capture(..))) {
                return Some(match arena.get_expr(id).0 { Expr::Ident(n) => n.as_str(), _ => "?" });
            }
            match arena.get_expr(id).0 {
                Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base)
                | Expr::AddrOf(base) | Expr::Cast { inner: base, .. } => id = *base,
                _ => return None,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn affect_pointers(&mut self, arena: &Arena, target: ExprId, key: u32, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, close: Option<(ExprId, &str)>) {
        let mut id = target;
        loop {
            if self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) {
                let roots = self.pointer_values(arena, id, sum, sc, st, close.is_none());
                if let Some((cid, kind)) = close {
                    let root = self.extract_var_path(arena, id, sc);
                    let mut suffix = String::new();
                    if id != target {
                        let Some((_, path)) = self.extract_var_path(arena, target, sc) else { return };
                        let Some((_, prefix)) = &root else { return };
                        let Some(rest) = path.strip_prefix(prefix) else { return };
                        suffix.push_str(rest);
                    }
                    let skip = self.pointer_borrower(arena, id, sc);
                    if roots.len() > 1 { self.check_close_roots(sc, st, cid, span, roots.iter().map(|r| r.0)); }
                    let mut seen = FxSet::default();
                    for (v, _, origin) in roots {
                        if root.as_ref().is_some_and(|p| p.0 == v) { continue; }
                        let mut path = origin.map_or_else(String::new, |p| p.path.clone());
                        path.push_str(&suffix);
                        if seen.insert((v, path.clone())) { self.close_vid(cid, v, &path, span, sc, st, kind, key, skip); }
                    }
                    return;
                }
                for (v, _, _) in roots {
                    self.invalidate_owner(sc, st, v, self.pointer_root(arena, id, sc), key, span);
                }
            }
            if let Expr::Deref(inner) = arena.get_expr(id).0 { id = *inner; continue; }
            let Expr::Field { base, .. } = arena.get_expr(id).0 else { break };
            id = *base;
            if close.is_none() && !matches!(arena.get_expr(id).0, Expr::Field { .. }) && !self.pointer_alias(id, sc, st) { break; }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn close_target(&mut self, arena: &Arena, call_id: ExprId, target: ExprId, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, kind: &str) {
        if let Some(cn) = self.capture_root_name(arena, target) {
            self.emit_e123(sc, call_id, span, format!("cannot close captured variable '{cn}' inside closure"));
            return;
        }
        let key = call_id.0 | (1 << 30);
        if let Some((vid, path)) = self.extract_var_path(arena, target, sc) {
            let nm = sc.name_of(vid).to_string();
            let tt = self.expr_ty[target.0 as usize];
            let whole = matches!(self.expr_res.get(&target), Some(ExprRes::Local(_)));
            // A field reached through an invalidated pointer has stale storage even
            // when its own type contains no references.
            if !whole && let Some(&(owner, mutation)) = st.invalidated.get(&vid)
                && self.local_root_vid(arena, target, sc).is_none() {
                let msg = format!("cleanup of '{nm}{path}' invalidated by mutation of '{}'", sc.name_of(owner));
                self.emit_e130(sc, call_id.0, span, msg, mutation);
                return;
            }
            self.check_cleanup_borrow(arena, sc, st, vid, tt, call_id, span, sum, whole);
            let is_ptr = path.is_empty() && tt != NO_TY && !sum.is_owning_ty(&self.types, tt) && (matches!(self.types.get(tt), Ty::Ptr { .. }) || super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), tt, &mut Vec::new()));
            if is_ptr {
                if st.moved.contains(&vid) { self.emit_e123(sc, call_id, span, format!("use of moved owning value '{nm}'")); }
                else if st.closed.contains(&vid) { self.emit_e123(sc, call_id, span, format!("double-{kind} of already-closed variable '{nm}'")); }
                if let Some(bs) = st.borrows.get(&vid).cloned() && !bs.is_empty() {
                    if bs.len() > 1 { self.check_close_roots(sc, st, call_id, span, bs.iter().copied()); }
                    for o in bs {
                        for p in self.close_paths(st, vid, o) { self.close_vid(call_id, o, &p, span, sc, st, kind, key, Some(vid)); }
                        if o != vid { record_invalidation(&mut st.invalidated, vid, o, Some(span)); }
                    }
                    return;
                }
            }
            if !path.is_empty() {
                self.affect_pointers(arena, target, key, span, sum, sc, st, Some((call_id, kind)));
                if !st.arena_borrows.is_empty() && self.mutates_storage(arena, target) {
                    self.invalidate_target_arena(arena, sum, sc, st, target, span);
                }
            }
            self.close_vid(call_id, vid, &path, span, sc, st, kind, key, None);
        } else {
            match arena.get_expr(target).0 {
                Expr::AddrOf(inner) | Expr::Deref(inner) | Expr::Try(inner) | Expr::Cast { inner, .. } => self.close_target(arena, call_id, *inner, span, sum, sc, st, kind),
                Expr::Field { .. } => self.affect_pointers(arena, target, key, span, sum, sc, st, Some((call_id, kind))),
                Expr::StructLit { fields, .. } => for f in fields {
                    if self.expr_ty[f.value.0 as usize] != NO_TY && contains_mut_ptr(&self.types, self.expr_ty[f.value.0 as usize], &mut Vec::new()) {
                        self.close_target(arena, call_id, f.value, span, sum, sc, st, kind);
                    }
                },
                Expr::ArrayLit(es) => for &e in es {
                    if self.expr_ty[e.0 as usize] != NO_TY && contains_mut_ptr(&self.types, self.expr_ty[e.0 as usize], &mut Vec::new()) {
                        self.close_target(arena, call_id, e, span, sum, sc, st, kind);
                    }
                },
                Expr::Call { .. } | Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Trust { .. } | Expr::Catch { .. } => {
                    let owners = self.expr_owners(arena, target, sum, sc, st).0;
                    if owners.len() > 1 { self.check_close_roots(sc, st, call_id, span, owners.iter().copied()); }
                    for o in owners { self.close_vid(call_id, o, "", span, sc, st, kind, key, None); }
                }
                _ => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn close_vid(&mut self, call_id: ExprId, vid: VarId, path: &str, span: Span, sc: &mut SCtx, st: &mut State, kind: &str, key: u32, skip: Option<VarId>) {
        let nm = sc.name_of(vid).to_string();
        if sc.cap_vids.contains(&vid) {
            self.emit_e123(sc, call_id, span, format!("cannot close captured variable '{nm}' inside closure"));
            return;
        }
        if st.moved.contains(&vid) { self.emit_e123(sc, call_id, span, format!("use of moved owning value '{nm}'")); }
        else if path.is_empty() && st.raii.contains(&vid) { self.emit_e123(sc, call_id, span, format!("cannot manually {kind} 'use' variable '{nm}' (closed automatically at scope exit)")); }
        else if st.is_path_deferred(vid, path) { self.emit_e123(sc, call_id, span, format!("cannot manually {kind} '{nm}{path}' (already scheduled in 'defer')")); }
        else if self.already_closed(call_id, vid, path, st, kind) {
            self.emit_e123(sc, call_id, span, format!("double-{kind} of already-closed '{nm}{path}'"));
        }
        if path.is_empty() {
            if sc.auto.conditional && st.live.contains_key(&vid) {
                self.emit_e123(sc, call_id, span, format!("helper may leave '{nm}' only conditionally closed"));
            }
            self.drops.implicit.disarm(sc, st, vid, call_id);
        }
        st.mark_path_closed(vid, path);
        if path.is_empty() && matches!(kind, "free" | "realloc") { st.freed.insert(vid); }
        self.invalidate_owner(sc, st, vid, skip, key, span);
        self.invalidate_arena_owner(st, vid, None, Some(span));
    }
}
