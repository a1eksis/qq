//! A pointer copied into a fresh record still denotes the same parameter.
use super::*;
pub(in super::super) mod retaining_args;

fn atom(arena: &Arena, id: ExprId) -> bool {
    matches!(arena.get_expr(id).0, Expr::Ident(_) | Expr::Int(_) | Expr::Bool(_) | Expr::Char(_) | Expr::Str(_) | Expr::Float(_) | Expr::None)
}

fn path(arena: &Arena, mut id: ExprId) -> bool {
    while let Expr::Field { base, .. } = arena.get_expr(id).0 { id = *base; }
    atom(arena, id)
}

pub(in super::super) struct Rebind {
    pub target: VarId,
    pub source: usize,
    pub param: bool,
    pub wrapper: Option<(VarId, usize)>,
}

impl SCtx {
    pub(in super::super) fn forget_string_record(&mut self, v: VarId) {
        if self.auto.string_records.remove(&v) == Some(v) {
            self.auto.string_records.retain(|_, root| *root != v);
        }
    }

    pub(in super::super) fn forget_records(&mut self, v: VarId, field: Option<usize>) {
        if field != Some(cursor::ADVANCE) || self.auto.string_records.get(&v) != Some(&v) {
            self.forget_string_record(v);
        }
        self.auto.wrapper_slots.remove(&v);
    }
}

impl Checker<'_> {
    // Neither the use nor its arguments may rebind a field before it is read.
    pub(in super::super) fn immediate_record_use(&self, arena: &Arena, next: StmtId) -> bool {
        match arena.get_stmt(next).0 {
            Stmt::Assign { target, value, .. } => path(arena, *target) && path(arena, *value),
            Stmt::DeclVar { value: Some(v), .. } => path(arena, *v),
            Stmt::Return(Some(v)) | Stmt::Expr(v) => match arena.get_expr(*v).0 {
                Expr::Call { callee, args, .. } => matches!(self.expr_res.get(v), Some(ExprRes::MethodCall { .. } | ExprRes::Fn(_)))
                    && path(arena, *callee) && args.iter().all(|a| path(arena, a.value)),
                _ => path(arena, *v),
            },
            _ => false,
        }
    }

    fn record_literal(&self, arena: &Arena, base: ExprId, fl: &FlowCtx<'_>) -> Option<ExprId> {
        if matches!(arena.get_expr(base).0, Expr::StructLit { .. }) { return Some(base); }
        let def = fl.record?;
        let ExprRes::Local(key) = self.expr_res.get(&base)? else { return None };
        match arena.get_stmt(def).0 {
            Stmt::DeclVar { name, value, .. } if name == key => *value,
            Stmt::Assign { target, value, .. } if matches!(self.expr_res.get(target), Some(ExprRes::Local(n)) if n == key) => Some(*value),
            _ => None,
        }
    }

    fn pointer_argument(&self, arena: &Arena, lit: ExprId, slot: usize, setter: bool) -> Option<ExprId> {
        let Expr::StructLit { fields, .. } = arena.get_expr(lit).0 else { return None };
        let ty = self.expr_ty[lit.0 as usize];
        if ty == NO_TY { return None; }
        let Ty::Struct(sid) = self.types.get(ty) else { return None };
        let expected = &self.types.structs[sid.0 as usize].fields.get(slot)?.name;
        let mut arg = None;
        for (i, f) in fields.iter().enumerate() {
            let addr = setter && matches!(arena.get_expr(f.value).0, Expr::AddrOf(v) if self.is_local_expr(*v));
            if !addr && !path(arena, f.value) { return None; }
            if f.name.as_ref().map_or(i == slot, |n| n == expected) && (addr || self.is_local_expr(f.value)) {
                arg = Some(f.value);
            }
        }
        let a = arg?;
        self.is_ty(a, |t| matches!(t, Ty::Ptr { .. })).then_some(a)
    }

    // Resolve &p in the initializer's scope. A later shadow must not redirect a store.
    // Only one field may carry an address, and the wrapper must have no cleanup.
    pub(in super::super) fn wrapper_slot(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx)
        -> Option<(usize, VarId)>
    {
        if !matches!(arena.get_expr(id).0, Expr::StructLit { .. }) || sc.in_trust || sc.fn_has_mem || sc.defer_base != 0 {
            return None;
        }
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY { return None; }
        let Ty::Struct(sid) = *self.types.get(ty) else { return None };
        let fields = &self.types.structs[sid.0 as usize].fields;
        let mut slots = fields.iter().enumerate().filter(|(_, f)| !self.numeric_element(f.ty, false));
        let (slot, f) = slots.next()?;
        if f.ty == NO_TY { return None; }
        let Ty::Ptr { inner, is_const: false } = *self.types.get(f.ty) else { return None };
        if inner == NO_TY { return None; }
        let Ty::Ptr { inner: elem, is_const: false } = *self.types.get(inner) else { return None };
        if !self.numeric_element(elem, false) || slots.next().is_some() || sum.is_owning_ty(&self.types, ty) { return None; }
        let arg = self.pointer_argument(arena, id, slot, true)?;
        let Expr::AddrOf(p) = *arena.get_expr(arg).0 else { return None };
        let v = self.descriptor_local(p, sc)?;
        (self.expr_ty[p.0 as usize] == inner && !sc.params.contains_key(&v)).then_some((slot, v))
    }

    // A may-store row alone cannot replace p's dependencies. Require the exact
    // assignment and a still-unmodified, directly initialized wrapper.
    pub(in super::super) fn wrapper_rebind(&self, arena: &Arena, (id, f): (ExprId, FnId), owners: &[OwnerPair],
                                          sum: &SafetySummaries, sc: &mut SCtx, st: &State) -> Option<Rebind> {
        if sc.in_trust || sc.fn_has_mem || sc.defer_base != 0 { return None; }
        let sig = &self.fns[f.0 as usize];
        if sig.params.len() != 2 || sig.recv.is_some() || sig.recv_enum.is_some() || sig.ret != self.types.void
            || sig.fallible || !sig.errs.is_empty() || sig.has_trust || sig.has_arena_trust
            || (sig.declared_effects.0 | sig.inferred_effects.0) & Effects::MEM.0 != 0 { return None; }
        let Stmt::Assign { target, op: AssignOp::Set, value } = self.single_body(arena, f)? else { return None };
        let Expr::Deref(field) = *arena.get_expr(*target).0 else { return None };
        let Expr::Field { base, .. } = *arena.get_expr(field).0 else { return None };
        let &ExprRes::FieldAccess(sid, slot) = self.expr_res.get(&field)? else { return None };
        let ExprRes::Local(dst) = self.expr_res.get(&base)? else { return None };
        let ExprRes::Local(src) = self.expr_res.get(value)? else { return None };
        let to = sig.params.iter().position(|p| &p.0 == dst)?;
        let from = 1 - to;
        if &sig.params[from].0 != src || !sum.stores_into(f, to + 1, from + 1) { return None; }
        let arg = self.actual(arena, id, f, dst)?;
        let source = self.actual(arena, id, f, src)?;
        let (wrapper, (expected, p)) = if let Some(ExprRes::Local(name)) = self.expr_res.get(&arg) {
            let w = sc.lookup(name)?;
            (Some(w), *sc.auto.wrapper_slots.get(&w)?)
        } else { (None, self.wrapper_slot(arena, arg, sum, sc)?) };
        if let Some(w) = wrapper && (!st.borrows.get(&w)?.contains(&p) || st.inherited.contains(&(w, p))) { return None; }
        let ty = self.expr_ty[target.0 as usize];
        if slot != expected || !self.is_ty(arg, |t| matches!(t, Ty::Struct(s) if *s == sid))
            || self.expr_ty[base.0 as usize] != self.expr_ty[arg.0 as usize]
            || ty != self.expr_ty[value.0 as usize] || ty != self.expr_ty[source.0 as usize] { return None; }
        let place = if let Expr::AddrOf(v) = *arena.get_expr(source).0 { v } else { source };
        let ExprRes::Local(n) = self.expr_res.get(&place)? else { return None };
        let q = sc.lookup(n)?;
        if q == p || [p, q].into_iter().chain(wrapper).any(|v| st.invalidated.contains_key(&v) || st.moved.contains(&v)
            || st.freed.contains(&v) || st.is_path_closed(v, "") || st.is_path_deferred(v, "") || st.raii.contains(&v)
            || st.retained.contains(&v) || st.glob_alias.contains_key(&v) || st.arena_borrows.contains_key(&v)) { return None; }
        let Expr::Call { args, .. } = arena.get_expr(id).0 else { return None };
        let index = args.iter().position(|a| a.value == source)?;
        let (roots, arena_roots) = &owners[index];
        if !arena_roots.is_empty() || roots.contains(&p) || wrapper.is_some_and(|w| roots.contains(&w)) { return None; }
        sc.auto.proof_uses += 1;
        let param = self.is_param_alias_expr(arena, source, sum, sc, st);
        Some(Rebind { target: p, source: index, param, wrapper: wrapper.map(|w| (w, slot)) })
    }

    pub(in super::super) fn projected_pointer(&self, arena: &Arena, id: ExprId, fl: &FlowCtx<'_>) -> Option<ExprId> {
        let Expr::Field { base, .. } = arena.get_expr(id).0 else { return None };
        let Some(&ExprRes::FieldAccess(_, slot)) = self.expr_res.get(&id) else { return None };
        if !self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) { return None; }
        self.pointer_argument(arena, self.record_literal(arena, *base, fl)?, slot, false)
    }

    fn indirect_arg(&self, arena: &Arena, lit: ExprId, id: ExprId) -> Option<ExprId> {
        let Expr::Field { base, .. } = arena.get_expr(id).0 else { return None };
        if !self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) { return None; }
        self.pointer_argument(arena, lit, self.direct_self_slot(arena, *base)?, true)
    }

    // Keep a single write through self.a separate from a possible self.b source.
    pub(in super::super) fn setter_args(&self, arena: &Arena, recv: ExprId, f: FnId, n: usize, fl: &FlowCtx<'_>)
        -> Option<(ExprId, Option<ExprId>)>
    {
        let sig = &self.fns[f.0 as usize];
        if sig.recv.is_none() || n != sig.params.len() || n > 1 || sig.ret != self.types.void || sig.has_trust || sig.has_arena_trust { return None; }
        let Stmt::Assign { target, op: AssignOp::Set, value } = self.single_body(arena, f)? else { return None };
        let ty = self.expr_ty[target.0 as usize];
        if ty == NO_TY || ty != self.expr_ty[value.0 as usize] || !(self.types.is_slice_like(ty) || matches!(self.types.get(ty), Ty::Ptr { .. })) { return None; }
        let lit = self.record_literal(arena, recv, fl)?;
        let dst = self.indirect_arg(arena, lit, *target)?;
        if n == 0 { return Some((dst, Some(self.indirect_arg(arena, lit, *value)?))); }
        (matches!(self.expr_res.get(value), Some(ExprRes::Local(name)) if name == &sig.params[0].0) && sig.params[0].1 == ty).then_some((dst, None))
    }

    pub(in super::super) fn is_writable_field(&self, ty: TyId) -> bool {
        ty != NO_TY && super::super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), ty, &mut Vec::new())
            && self.can_receive_escape(ty)
    }

    pub(in super::super) fn is_wrapper_target(&self, ty: TyId) -> bool {
        ty != NO_TY && !matches!(self.types.get(ty), Ty::Ptr { .. } | Ty::Slice { .. }) && self.is_writable_field(ty)
    }

    pub(in super::super) fn is_wrapper_recv(&self, id: ExprId) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        let inner = if ty != NO_TY && let Ty::Ptr { inner, .. } = *self.types.get(ty) { inner } else { ty };
        self.is_wrapper_target(inner) && self.vec_buf_elem(inner).is_none()
    }

    // Through a pointer to a vector, only dependencies already known to be inherited
    // stay read-only. The vector owner remains a possible destination.
    fn inherited_place(&self, a: &Arena, id: ExprId, sc: &SCtx, st: &State, root: VarId) -> bool {
        if let Some(v) = self.place_root(a, id, sc, true) { return v != root; }
        self.local_root_vid(a, id, sc).is_some_and(|v| v != root && st.inherited.contains(&(v, root)))
    }

    pub(super) fn inherited_owner(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, root: VarId) -> bool {
        let tail = |body: &[StmtId]| {
            let Some(&s) = body.last() else { return false };
            let Stmt::Expr(e) = arena.get_stmt(s).0 else { return false };
            sc.tail_owners.get(e).is_some_and(|((bs, _), via)| !bs.contains(&root) || via.contains(&root))
        };
        match arena.get_expr(id).0 {
            Expr::AddrOf(v) => self.inherited_place(arena, *v, sc, st, root),
            Expr::Lambda { .. } => !self.closure_mutates_owner(id, sum, sc, st, root),
            Expr::Cast { inner: v, .. } | Expr::Try(v) => self.inherited_owner(arena, *v, sum, sc, st, root),
            Expr::Slice { base, .. } => if self.is_ty(*base, |t| matches!(t, Ty::Slice { .. })) {
                self.inherited_owner(arena, *base, sum, sc, st, root)
            } else {
                self.inherited_place(arena, *base, sc, st, root)
            },
            Expr::StructLit { fields, .. } => fields.iter().enumerate().all(|(i, f)| {
                let ft = self.struct_field_type(id, i, f);
                let ty = if ft != NO_TY { ft } else { self.expr_ty[f.value.0 as usize] };
                !self.is_writable_field(ty) || self.inherited_owner(arena, f.value, sum, sc, st, root)
            }),
            Expr::ArrayLit(es) => es.iter().all(|&e| !self.is_writable_field(self.expr_ty[e.0 as usize])
                || self.inherited_owner(arena, e, sum, sc, st, root)),
            Expr::Call { args, .. } if matches!(self.expr_res.get(&id), Some(ExprRes::EnumConstruct(..))) =>
                args.iter().all(|a| !self.is_writable_field(self.expr_ty[a.value.0 as usize])
                    || self.inherited_owner(arena, a.value, sum, sc, st, root)),
            Expr::Ident(n) if self.is_local_expr(id) => sc.lookup(n).is_some_and(|v| {
                st.inherited.contains(&(v, root)) || !st.borrows.get(&v).is_some_and(|bs| bs.contains(&root))
            }),
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                tail(then_body) && tail(else_body) && elifs.iter().all(|(_, _, b)| tail(b))
            }
            Expr::MatchExpr { arms, .. } => arms.iter().all(|a| tail(&a.body)),
            _ => false,
        }
    }

    pub(in super::super) fn mark_inherited(&self, arena: &Arena, v: VarId, val: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        let Some(owners) = st.borrows.get(&v) else { return };
        if owners.is_empty() { return; }
        let receiver = self.returned_storage(arena, sum, val, sc)
            .or_else(|| {
                let &ExprRes::MethodCall { recv, func } = self.expr_res.get(&val)? else { return None };
                let i = func.0 as usize;
                let (vt, rt) = (self.expr_ty[val.0 as usize], self.expr_ty[recv.0 as usize]);
                let inner = (vt != NO_TY).then(|| self.types.unwrap_opt(vt).unwrap_or(vt))?;
                let ok = super::thread::is_writable_ptr(&self.types, self.mod_meta(), self.types.get(inner))
                    || matches!(self.types.get(inner), Ty::Slice { .. });
                let inline = rt != NO_TY && !super::super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), rt, &mut Vec::new());
                (ok && inline && sum.fn_ret_borrows[i] == 1 && sum.fn_ret_arena[i] == 0)
                    .then(|| self.place_root(arena, recv, sc, true))?
            })
            .filter(|r| owners.contains(r));
        for &root in owners {
            if receiver.is_some_and(|r| r != root) || self.inherited_owner(arena, val, sum, sc, st, root) {
                st.inherited.insert((v, root));
            }
        }
    }

    fn push_target(out: &mut Vec<VarId>, v: VarId) {
        if v & (SLICE_PARAM | ROW_TABLE) == 0 && !super::globals::is_global_owner(v) && !out.contains(&v) { out.push(v); }
    }

    fn push_direct_borrows(st: &State, v: VarId, out: &mut Vec<VarId>) {
        if let Some(bs) = st.borrows.get(&v) {
            for &o in bs {
                if o != v && !st.inherited.contains(&(v, o)) { Self::push_target(out, o); }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_wrapper_targets(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, through: &mut Vec<VarId>, roots: &mut Vec<VarId>) {
        let tail = |body: &[StmtId], through: &mut Vec<VarId>, roots: &mut Vec<VarId>| {
            if let Some(&s) = body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 {
                self.collect_wrapper_targets(arena, *e, sum, sc, st, through, roots);
            }
        };
        match arena.get_expr(id).0 {
            Expr::AddrOf(p) => if let Some(v) = self.local_root_vid(arena, *p, sc) {
                Self::push_target(through, v);
                if self.is_writable_field(self.expr_ty[p.0 as usize]) { Self::push_direct_borrows(st, v, through); }
            } else {
                self.collect_wrapper_targets(arena, *p, sum, sc, st, through, roots);
            },
            Expr::Cast { inner: p, .. } | Expr::Try(p) => self.collect_wrapper_targets(arena, *p, sum, sc, st, through, roots),
            Expr::StructLit { fields, .. } => for f in fields {
                if self.is_writable_field(self.expr_ty[f.value.0 as usize]) {
                    self.collect_wrapper_targets(arena, f.value, sum, sc, st, through, roots);
                }
            },
            Expr::ArrayLit(es) => for &e in es {
                if self.is_writable_field(self.expr_ty[e.0 as usize]) {
                    self.collect_wrapper_targets(arena, e, sum, sc, st, through, roots);
                }
            },
            Expr::Call { args, .. } if matches!(self.expr_res.get(&id), Some(ExprRes::EnumConstruct(..))) => for a in args {
                if self.is_writable_field(self.expr_ty[a.value.0 as usize]) {
                    self.collect_wrapper_targets(arena, a.value, sum, sc, st, through, roots);
                }
            },
            Expr::Slice { base, .. } => {
                let b = Self::store_base(arena, *base);
                if let Some(v) = self.local_root_vid(arena, b, sc) {
                    if self.is_ty(b, |t| matches!(t, Ty::Slice { .. })) {
                        Self::push_direct_borrows(st, v, through);
                        Self::push_target(roots, v);
                    } else { Self::push_target(through, v); }
                } else { self.collect_wrapper_targets(arena, b, sum, sc, st, through, roots); }
            }
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                tail(then_body, through, roots); tail(else_body, through, roots);
                for (_, _, b) in elifs { tail(b, through, roots); }
            }
            Expr::MatchExpr { arms, .. } => for a in arms { tail(&a.body, through, roots); },
            Expr::Coalesce { lhs, rhs } => {
                self.collect_wrapper_targets(arena, *lhs, sum, sc, st, through, roots);
                self.collect_wrapper_targets(arena, *rhs, sum, sc, st, through, roots);
            }
            Expr::Trust { body, .. } => tail(body, through, roots),
            Expr::Catch { inner, arms, .. } => {
                self.collect_wrapper_targets(arena, *inner, sum, sc, st, through, roots);
                for a in arms { tail(&a.body, through, roots); }
            }
            Expr::Lambda { .. } => { self.collect_lambda_wrapper(id, sum, sc, st, through); }
            _ => if let Some(r) = self.local_root_vid(arena, id, sc) { Self::push_direct_borrows(st, r, through); Self::push_target(roots, r); }
            else {
                let (tgts, _) = self.indirect_store_targets(arena, id, sum, sc, st);
                if !tgts.is_empty() {
                    for v in tgts { Self::push_target(through, v); Self::push_direct_borrows(st, v, through); }
                } else {
                    for v in self.expr_owners(arena, id, sum, sc, st).0 { Self::push_target(through, v); }
                }
            },
        }
    }

    pub(super) fn add_owners_other(st: &mut State, v: VarId, own: &OwnerPair, skip: Option<VarId>) {
        let keep = |o| o != v && Some(o) != skip;
        let has_b = own.0.iter().any(|&o| keep(o));
        let has_a = own.1.iter().any(|&o| o != v);
        if !has_b && !has_a { return; }
        st.independent.remove(&v);
        if has_b {
            if !st.inherited.is_empty() { for &o in &own.0 { if keep(o) { st.inherited.remove(&(v, o)); } } }
            if !st.fields.is_empty() { for &o in &own.0 { if keep(o) { st.fields.remove(&(v, o)); } } }
            let entry = st.borrows.entry(v).or_default();
            for &o in &own.0 { if keep(o) { entry.insert(o); } }
        }
        if has_a {
            let entry = st.arena_borrows.entry(v).or_default();
            for &o in &own.1 { if o != v { entry.insert(o); } }
        }
    }

    pub(in super::super) fn retain_wrapper(&self, arena: &Arena, target: ExprId, own: &OwnerPair, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        if own.0.is_empty() && own.1.is_empty() { return; }
        let (mut through, mut roots) = (Vec::new(), Vec::new());
        self.collect_wrapper_targets(arena, target, sum, sc, st, &mut through, &mut roots);
        // Follow stored pointer fields and multi-level addresses, never payload lifetime edges.
        // Collect before retaining so the new source cannot become a destination.
        let mut i = 0;
        while i < through.len() {
            let v = through[i];
            let vty = sc.var_ty(v);
            if vty == NO_TY || self.is_writable_field(vty) {
                let mut had_ptr = false;
                for &(src, _, owner, _) in &st.pointers {
                    if src == v && !st.inherited.contains(&(v, owner)) { Self::push_target(&mut through, owner); had_ptr = true; }
                }
                if !had_ptr && vty != NO_TY && matches!(self.types.get(vty), Ty::Ptr { inner, is_const: false } if matches!(self.types.get(*inner), Ty::Ptr { .. })) {
                    Self::push_direct_borrows(st, v, &mut through);
                }
            }
            i += 1;
        }
        for &v in &through { Self::add_owners_other(st, v, own, None); }
        for &r in &roots {
            Self::add_owners_other(st, r, own, None);
            for &o in &own.0 {
                if o != r && !through.contains(&o) { st.inherited.insert((r, o)); }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn taint_mut_ptr_args(&mut self, arena: &Arena, id: ExprId, func: FnId, recv: Option<(ExprId, bool)>, args: &[CallArg], ord: Option<&[usize]>, arg_escs: &[bool], arg_owns: &[OwnerPair], span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        for (ai, a) in args.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let Some(&(_, pt, _)) = self.fns[func.0 as usize].params.get(pi) else { continue };
            let direct = matches!(self.types.get(pt), Ty::Ptr { .. } | Ty::Slice { .. })
                && can_store_escape(&self.types, self.mod_meta(), pt, &mut Vec::new());
            if direct {
                let pl = if let Expr::AddrOf(p) = arena.get_expr(a.value).0 { *p } else { a.value };
                let pl = if matches!(self.types.get(pt), Ty::Slice { .. }) { Self::store_base(arena, pl) } else { pl };
                let pvid = self.local_root_vid(arena, pl, sc);
                let through = self.store_pointees(arena, a.value, pvid, sum, sc, st);
                let wrap_pl = self.is_wrapper_target(self.expr_ty[pl.0 as usize])
                    || matches!(self.types.get(pt), Ty::Ptr { inner, .. } | Ty::Slice { inner, .. } if self.is_writable_field(*inner));
                if let Some((rv, rv_esc)) = recv && sum.stores_into(func, pi + 1, 0) {
                    if rv_esc { self.taint_retaining_arg(arena, pl, rv, span, sum, sc, st); }
                    let own = sum.stored_owners(func, pi + 1, 0, &arg_owns[args.len()]);
                    self.retain_through(arena, id, (pl, pvid, &through), (rv, &own, None), sum, sc, st);
                    if wrap_pl { self.retain_wrapper(arena, pl, &own, sum, sc, st); }
                }
                for (j, &e) in arg_escs.iter().enumerate() {
                    let pj = ord.and_then(|o| o.get(j).copied()).unwrap_or(j);
                    if j != ai && sum.stores_into(func, pi + 1, pj + 1) {
                        if e && !(self.view_setter(arena, func, pi, pj, false)
                            && self.view_store(arena, sum, st, sc, a.value, args[j].value)) {
                            self.taint_retaining_arg(arena, pl, args[j].value, span, sum, sc, st);
                        }
                        // A descriptor copy drops just the address added by &local.
                        let src = args[j].value;
                        self.check_temporary_view(arena, src, sum, sc);
                        let skip = if !through.is_empty() && !self.is_local_expr(pl)
                            && let Expr::AddrOf(base) = arena.get_expr(src).0
                            && let Some(ExprRes::Local(name)) = self.expr_res.get(base)
                            && self.view_setter(arena, func, pi, pj, true)
                        {
                            sc.lookup(name).filter(|v| st.borrows.get(v).is_none_or(|os| !os.contains(v)))
                        } else { None };
                        let own = sum.stored_owners(func, pi + 1, pj + 1, &arg_owns[j]);
                        self.retain_through(arena, id, (pl, pvid, &through), (src, &own, skip), sum, sc, st);
                        if wrap_pl { self.retain_wrapper(arena, pl, &own, sum, sc, st); }
                    }
                }
            } else if self.is_wrapper_target(pt) {
                if let Some((rv, rv_esc)) = recv && sum.stores_into(func, pi + 1, 0) {
                    if rv_esc { self.taint_retaining_arg(arena, a.value, rv, span, sum, sc, st); }
                    let own = sum.stored_owners(func, pi + 1, 0, &arg_owns[args.len()]);
                    self.retain_wrapper(arena, a.value, &own, sum, sc, st);
                }
                for (j, &e) in arg_escs.iter().enumerate() {
                    let pj = ord.and_then(|o| o.get(j).copied()).unwrap_or(j);
                    if j != ai && sum.stores_into(func, pi + 1, pj + 1) {
                        if e { self.taint_retaining_arg(arena, a.value, args[j].value, span, sum, sc, st); }
                        self.check_temporary_view(arena, args[j].value, sum, sc);
                        let own = sum.stored_owners(func, pi + 1, pj + 1, &arg_owns[j]);
                        self.retain_wrapper(arena, a.value, &own, sum, sc, st);
                    }
                }
            }
        }
    }

    // A join can select multiple records. A field selects only the addresses
    // stored at its own offset, never the other borrows of its container.
    pub(in super::super) fn store_pointees(&self, arena: &Arena, actual: ExprId, root: Option<VarId>, sum: &SafetySummaries, sc: &SCtx, st: &State) -> Vec<VarId> {
        let ptr = peel_casts(arena, actual);
        let writable = self.is_ty(ptr, |t| super::thread::is_writable_ptr(&self.types, self.mod_meta(), t));
        let mut out = Vec::new();
        if writable && (self.is_local_expr(ptr) || matches!(arena.get_expr(ptr).0, Expr::Deref(_) | Expr::Index { .. })
            || root.is_none() && matches!(arena.get_expr(ptr).0, Expr::AddrOf(_))) {
            for p in self.pointer_values(arena, ptr, sum, sc, st, false) {
                if root.is_some() || !sc.params.contains_key(&p.0) { Self::push_target(&mut out, p.0); }
            }
            if out.is_empty() {
                if let Some(v) = root {
                    if self.is_local_expr(ptr) { Self::push_direct_borrows(st, v, &mut out); }
                    else if let Expr::Index { base, .. } = *arena.get_expr(ptr).0
                        && self.is_ty(base, |t| matches!(t, Ty::Slice { .. })) {
                        for o in self.indirect_store_targets(arena, ptr, sum, sc, st).0 { if o != v { Self::push_target(&mut out, o); } }
                    }
                } else {
                    for o in self.expr_owners(arena, ptr, sum, sc, st).0 { Self::push_target(&mut out, o); }
                }
            }
            return out;
        }
        if let Some(v) = root {
            if matches!(self.expr_res.get(&ptr), Some(ExprRes::FieldAccess(..)))
                && (self.view_record_ptr(sum, ptr) || writable) {
                let (base, off) = self.pointer_path(arena, ptr);
                if self.is_local_expr(base) && self.is_ty(base, |t| matches!(t, Ty::Struct(_))) {
                    for &(src, k, owner, ref via) in &st.pointers {
                        if src == v && k == off && owner != v && (via.is_none() || writable) { Self::push_target(&mut out, owner); }
                    }
                    if !out.is_empty() || !writable { return out; }
                }
                if writable {
                    for o in self.expr_owners(arena, ptr, sum, sc, st).0 {
                        if o != v && !st.inherited.contains(&(v, o)) { Self::push_target(&mut out, o); }
                    }
                    return out;
                }
            }
            if let Expr::Index { base, .. } = *arena.get_expr(ptr).0
                && self.is_ty(base, |t| matches!(t, Ty::Slice { .. })) {
                for o in self.indirect_store_targets(arena, ptr, sum, sc, st).0 { if o != v { Self::push_target(&mut out, o); } }
            } else if self.is_ty(ptr, |t| matches!(t, Ty::Slice { is_const: false, .. })) && self.is_ty(Self::store_base(arena, ptr), |t| matches!(t, Ty::Slice { .. })) {
                Self::push_direct_borrows(st, v, &mut out);
            }
            return out;
        }
        if writable || matches!(arena.get_expr(ptr).0, Expr::Index { .. } | Expr::Deref(_)) || self.is_ty(ptr, |t| matches!(t, Ty::Slice { is_const: false, .. })) {
            for o in self.expr_owners(arena, ptr, sum, sc, st).0 { Self::push_target(&mut out, o); }
        }
        out
    }

}
