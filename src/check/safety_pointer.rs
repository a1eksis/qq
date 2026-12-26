use super::{collect::Checker, fx::{FxSet, NO_TY}, safety_state::{SCtx, State, VarId}, safety_sum::SafetySummaries};
use super::*;

mod slots;
// Inline layouts fit in 1 GiB. Mark subrecord addresses separately from pointer leaves.
pub(super) const ADDRESS: usize = 1 << 31;
// Only subrecord addresses need a path. Preserve it across copies and repeated projections.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Projection { off: usize, pub path: String }
pub(super) type Origin = Option<std::rc::Rc<Projection>>;
type Place = (VarId, usize, Origin);

impl State {
    // A join must retain the incoming address on paths that never rebind the parameter.
    pub(super) fn seed_pointer_param(&mut self, v: VarId) { self.pointers.push((v, ADDRESS, v, None)); }

    // Only a whole-object address preserves field numbers at the destination.
    pub(super) fn pointer_targets(&self, v: VarId) -> impl Iterator<Item = (VarId, bool)> {
        self.pointers.iter().filter_map(move |&(src, k, root, ref via)|
            (src == v && k >= ADDRESS && root != v).then_some((root, k == ADDRESS && via.is_none())))
    }

    fn store_pointers(&mut self, places: &[Place], size: usize, inputs: &[Place]) {
        // Only a definite write replaces the old facts. An alias may select either branch.
        if let Some(&(vid, off, _)) = places.first()
            && places.iter().all(|p| p.0 == vid && p.1 == off)
        {
            self.pointers.retain(|&(v, k, _, _)| v != vid || !(off..off + size).contains(&k));
        }
        for &(v, off, _) in places {
            for &(owner, k, ref via) in inputs {
                let edge = (v, off + k, owner, via.clone());
                if !self.pointers.contains(&edge) { self.pointers.push(edge); }
            }
        }
    }
}

impl Checker<'_> {
    pub(super) fn single_body<'a>(&self, arena: &'a Arena, f: FnId) -> Option<&'a Stmt> {
        let (fid, _, req, ens, body) = self.fn_bodies.get(f.0 as usize)?;
        if *fid != f || !req.is_empty() || !ens.is_empty() || body.len() != 1 { return None; }
        Some(arena.get_stmt(body[0]).0)
    }

    // Returning a field through a single temporary preserves the same address.
    pub(super) fn getter_result(&self, arena: &Arena, f: FnId) -> Option<ExprId> {
        self.getter_part(arena, f, None)
    }

    fn getter_part(&self, arena: &Arena, f: FnId, slot: Option<usize>) -> Option<ExprId> {
        let (fid, _, req, ens, body) = self.fn_bodies.get(f.0 as usize)?;
        if *fid != f || !req.is_empty() || !ens.is_empty() || body.len() > 2 { return None; }
        let (Stmt::Expr(ret) | Stmt::Return(Some(ret))) = arena.get_stmt(*body.last()?).0 else { return None };
        let ret = if let Some(i) = slot { Self::tuple_part(arena, *ret, i)? } else { *ret };
        if body.len() == 1 { return Some(ret); }
        self.local_init(arena, body[0], ret)
    }

    fn tuple_part(arena: &Arena, id: ExprId, i: usize) -> Option<ExprId> {
        let Expr::StructLit { ty: Some(TypeExpr::Tuple(_)), fields } = arena.get_expr(id).0 else { return None };
        let v = fields.get(i)?.value;
        // An earlier call could rebind the selected parameter.
        fields[..i].iter().all(|f| matches!(arena.get_expr(f.value).0, Expr::Ident(_) | Expr::Int(_) |
            Expr::Char(_) | Expr::Bool(_) | Expr::Float(_) | Expr::Str(_) | Expr::None)).then_some(v)
    }

    pub(super) fn forwarded_arg(&self, arena: &Arena, id: ExprId, slot: Option<usize>) -> Option<ExprId> {
        let Some(ExprRes::Fn(f)) = self.expr_res.get(&id) else { return Self::tuple_part(arena, id, slot?) };
        let ret = self.getter_part(arena, *f, slot)?;
        let ExprRes::Local(name) = self.expr_res.get(&ret)? else { return None };
        let arg = self.actual(arena, id, *f, name)?;
        let ty = if slot.is_some() { ret } else { id };
        (self.expr_ty[arg.0 as usize] == self.expr_ty[ty.0 as usize]).then_some(arg)
    }

    pub(super) fn local_init(&self, arena: &Arena, first: StmtId, ret: ExprId) -> Option<ExprId> {
        let ExprRes::Local(name) = self.expr_res.get(&ret)? else { return None };
        match arena.get_stmt(first).0 {
            Stmt::DeclVar { name: n, value, .. } if n == name => *value,
            Stmt::Assign { target, op: AssignOp::Set, value }
                if matches!(self.expr_res.get(target), Some(ExprRes::Local(n)) if n == name) => Some(*value),
            _ => None,
        }
    }

    pub(super) fn actual(&self, arena: &Arena, call: ExprId, f: FnId, name: &str) -> Option<ExprId> {
        let Expr::Call { args, .. } = arena.get_expr(call).0 else { return None };
        let params = &self.fns[f.0 as usize].params;
        let order = self.call_arg_order.get(&call);
        args.iter().enumerate().find_map(|(i, arg)| {
            let pi = order.and_then(|o| o.get(i)).copied().unwrap_or(i);
            params.get(pi).and_then(|p| (p.0 == name).then_some(arg.value))
        })
    }

    // Sum inline displacements only. Dereferencing a pointer starts another allocation.
    #[allow(clippy::too_many_arguments)]
    fn pointer_tail(&self, arena: &Arena, body: &[StmtId], sum: &SafetySummaries, sc: &SCtx, st: &State, call: Option<(ExprId, FnId)>, off: usize, out: &mut Vec<Place>) -> bool {
        if call.is_some() && body.len() != 1 { return false; }
        let Some(&s) = body.last() else { return false };
        match arena.get_stmt(s).0 {
            Stmt::Expr(e) | Stmt::Return(Some(e)) => self.pointer_inputs(arena, *e, sum, sc, st, call, off, out),
            Stmt::If { then_body, elifs, else_body, .. } => {
                let mut visit = |b: &[StmtId]| self.pointer_tail(arena, b, sum, sc, st, call, off, out);
                let mut ok = visit(then_body) & visit(else_body);
                for (_, _, b) in elifs { ok &= visit(b); }
                ok
            }
            _ => false,
        }
    }

    fn projection(&self, arena: &Arena, mut cur: ExprId, base: ExprId, off: usize, via: Origin) -> Origin {
        let mut names = Vec::new();
        while cur != base && let Expr::Field { base, name } = arena.get_expr(cur).0 {
            names.push(name);
            cur = *base;
        }
        let mut path = via.map_or_else(String::new, |p| p.path.clone());
        for n in names.into_iter().rev() { path.push('.'); path.push_str(n); }
        Some(std::rc::Rc::new(Projection { off, path }))
    }

    // A getter may return the address of an inline field or a pointer held in one.
    #[allow(clippy::too_many_arguments)]
    fn getter(&self, arena: &Arena, call: ExprId, f: FnId, value: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut Vec<Place>) -> bool {
        let take = matches!(arena.get_expr(value).0, Expr::AddrOf(_));
        let field = if let Expr::AddrOf(v) = arena.get_expr(value).0 { *v } else { value };
        if !matches!(self.expr_res.get(&field), Some(ExprRes::FieldAccess(..))) { return false; }
        let (base, off) = self.pointer_path(arena, field);
        let Some(ExprRes::Local(name)) = self.expr_res.get(&base) else { return false };
        let Some(arg) = self.actual(arena, call, f, name) else { return false };
        let ptr = self.is_ty(base, |t| matches!(t, Ty::Ptr { .. }));
        if take && !ptr { return false; }
        let mut input = Vec::new();
        self.pointer_inputs(arena, arg, sum, sc, st, None, if ptr { ADDRESS } else { 0 }, &mut input);
        for (root, k, via) in input {
            if take {
                let pos = k - ADDRESS + off;
                out.push((root, ADDRESS + pos, self.projection(arena, field, base, pos, via)));
            } else if ptr {
                for &(src, key, owner, ref origin) in &st.pointers {
                    if src == root && key == k - ADDRESS + off {
                        out.push((owner, ADDRESS + origin.as_ref().map_or(0, |p| p.off), origin.clone()));
                    }
                }
            } else if k == off {
                out.push((root, ADDRESS + via.as_ref().map_or(0, |p| p.off), via));
            }
        }
        true
    }

    // Collect before storing. The RHS may read the destination, e.g. n.a=Holder{n.a.p}.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn pointer_inputs(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, call: Option<(ExprId, FnId)>, off: usize, out: &mut Vec<Place>) -> bool {
        let id = self.pointer_source(arena, id);
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY { return false; }
        let address = off >= ADDRESS;
        let (is_ptr, view_leaf) = match *self.types.get(ty) {
            Ty::Ptr { inner, .. } if self.alias_elem(ty) =>
                (true, !address && matches!(self.types.get(inner), Ty::Struct(_)) && !sum.is_owning_ty(&self.types, inner)),
            Ty::Iface(_) => (true, false),
            Ty::Array { inner, .. } if !address && self.alias_elem(inner) => (false, false),
            Ty::Struct(_) if !address => (false, false),
            _ => return true,
        };
        let tail = |body: &[StmtId], out: &mut Vec<Place>| self.pointer_tail(arena, body, sum, sc, st, call, off, out);
        match arena.get_expr(id).0 {
            Expr::Try(v) if call.is_none() => return self.pointer_inputs(arena, *v, sum, sc, st, None, off, out),
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                let mut ok = tail(then_body, out) & tail(else_body, out);
                for (_, _, b) in elifs { ok &= tail(b, out); }
                return ok;
            }
            Expr::MatchExpr { arms, .. } if call.is_none() => for a in arms { tail(&a.body, out); },
            Expr::ArrayLit(items) => {
                let Ty::Array { inner, .. } = *self.types.get(ty) else { return false };
                let size = self.types.layout(inner).size as usize;
                let mut ok = true;
                for (i, &item) in items.iter().enumerate() {
                    ok &= self.pointer_inputs(arena, item, sum, sc, st, call, off + i * size, out);
                }
                return ok;
            }
            Expr::StructLit { fields, .. } => {
                let Ty::Struct(sid) = *self.types.get(ty) else { return false };
                let si = &self.types.structs[sid.0 as usize];
                let mut ok = true;
                for (i, f) in fields.iter().enumerate() {
                    if !self.is_ty(f.value, |t| matches!(t, Ty::Ptr { .. } | Ty::Iface(_) | Ty::Struct(_) | Ty::Array { .. })) { continue; }
                    let slot = match &f.name { Some(n) => si.field_index(n), None => Some(i) };
                    let Some(info) = slot.and_then(|k| si.fields.get(k)) else { return false };
                    ok &= self.pointer_inputs(arena, f.value, sum, sc, st, call, off + info.offset as usize, out);
                }
                return ok;
            }
            Expr::Ident(n) if self.is_local_expr(id) => {
                if let Some((cid, f)) = call {
                    let Some(arg) = self.actual(arena, cid, f, n) else { return false };
                    out.push((arg.0, off, None));
                    return true;
                }
                let Some(v) = sc.lookup(n) else { return false };
                if address {
                    for (root, k, via) in self.pointer_places(arena, id, sum, sc, st) { out.push((root, ADDRESS + k, via)); }
                } else if is_ptr {
                    let start = out.len();
                    for &(src, k, own, ref via) in &st.pointers {
                        if src == v && k >= ADDRESS { out.push((own, off, via.clone())); }
                    }
                    // Keep the parameter address. A view's payload owners are not destinations.
                    if start == out.len() {
                        if sc.params.contains_key(&v) { out.push((v, off, None)); }
                        if !view_leaf && let Some(bs) = st.borrows.get(&v) { out.extend(bs.iter().map(|&o| (o, off, None))); }
                    }
                } else {
                    for &(src, k, own, ref via) in &st.pointers {
                        if src == v && k < ADDRESS { out.push((own, off + k, via.clone())); }
                    }
                }
            }
            _ if call.is_some() => return false,
            Expr::AddrOf(v) => {
                if let Some(ExprRes::Local(name)) = self.expr_res.get(v) && let Some(root) = sc.lookup(name) {
                    out.push((root, if address { ADDRESS } else { off }, None));
                    return true;
                }
                let (base, _) = self.pointer_path(arena, *v);
                for (root, k, mut via) in self.pointer_places(arena, *v, sum, sc, st) {
                    if base != *v {
                        via = self.projection(arena, *v, base, k, via);
                    }
                    out.push((root, if address { ADDRESS + k } else { off }, via));
                }
            }
            Expr::Index { .. } if is_ptr => self.slot_inputs(arena, id, sum, sc, st, off, out),
            Expr::Ident(_) if matches!(self.expr_res.get(&id), Some(ExprRes::SelfField(..) | ExprRes::WithField(..))) => self.shorthand_inputs(arena, id, sum, sc, st, off, out),
            Expr::Field { .. } | Expr::Deref(_) if address => self.field_addr_inputs(arena, id, sum, sc, st, out),
            Expr::Field { .. } | Expr::Deref(_) if !address => {
                let (base, start) = self.pointer_path(arena, id);
                let size = self.types.layout(ty).size as usize;
                if self.is_local_expr(base) || (base != id && self.is_ty(base, |t| matches!(t, Ty::Ptr { .. }))) {
                    if st.pointers.is_empty() { return true; }
                    for (v, pos, _) in self.pointer_places(arena, id, sum, sc, st) {
                        for &(src, k, own, ref via) in &st.pointers {
                            if v != src { continue; }
                            if is_ptr && matches!(arena.get_expr(id).0, Expr::Deref(_)) && pos == 0 && k >= ADDRESS { out.push((own, off, via.clone())); }
                            else if (pos..pos + size).contains(&k) { out.push((own, off + (k - pos), via.clone())); }
                        }
                    }
                } else if base != id && self.is_ty(base, |t| matches!(t, Ty::Struct(_))) {
                    let mut tmp = Vec::new();
                    self.pointer_inputs(arena, base, sum, sc, st, None, 0, &mut tmp);
                    for (owner, k, via) in tmp {
                        if (start..start + size).contains(&k) { out.push((owner, off + (k - start), via)); }
                    }
                }
            }
            Expr::Call { args, .. } => {
                let Some(ExprRes::Fn(f) | ExprRes::MethodCall {func: f, ..}) = self.expr_res.get(&id) else { return false };
                let fm = sum.fn_ret_borrows[f.0 as usize];
                if fm == 0 && args.len() < 64 { return true; }
                // Resolve direct factory returns by parameter before falling back to the borrow mask.
                let mut refs = Vec::new();
                if matches!(self.expr_res.get(&id), Some(ExprRes::Fn(_))) {
                    if address && let Some(v) = self.getter_result(arena, *f)
                        && self.getter(arena, id, *f, v, sum, sc, st, out) { return true; }
                    if self.single_body(arena, *f).is_some() && self.pointer_tail(arena, &self.fn_bodies[f.0 as usize].4, sum, sc, st, Some((id,*f)), off, &mut refs) {
                        self.resolve_inputs(arena, sum, sc, st, &refs, out);
                        return true;
                    }
                    refs.clear();
                }
                for (i, arg) in args.iter().enumerate() {
                    let pi = self.call_arg_order.get(&id).and_then(|o| o.get(i).copied()).unwrap_or(i);
                    if pi < 63 && fm & (1 << (pi+1)) == 0 { continue; }
                    let at = self.expr_ty[arg.value.0 as usize];
                    if ty == at { refs.push((arg.value.0, off, None)); }
                    else if let Ty::Struct(sid) = self.types.get(ty) && self.is_ty(arg.value, |t| matches!(t, Ty::Ptr { .. })) {
                        for f in &self.types.structs[sid.0 as usize].fields {
                            if f.ty == at { refs.push((arg.value.0, off + f.offset as usize, None)); }
                        }
                    }
                }
                self.resolve_inputs(arena, sum, sc, st, &refs, out);
            }
            _ => return false,
        }
        true
    }

    // A factory may repeat an argument in many fields or branches. Evaluate its expression once.
    fn resolve_inputs(&self, arena: &Arena, sum: &SafetySummaries, sc: &SCtx, st: &State, refs: &[Place], out: &mut Vec<Place>) {
        for (i, &(arg, off, _)) in refs.iter().enumerate() {
            if refs[..i].iter().any(|p| p.0 == arg) { continue; }
            if off >= ADDRESS {
                self.pointer_inputs(arena, ExprId(arg), sum, sc, st, None, off, out);
                continue;
            }
            let start = out.len();
            self.pointer_inputs(arena, ExprId(arg), sum, sc, st, None, 0, out);
            for j in start..out.len() {
                let (owner, k, via) = out[j].clone();
                out[j].1 += off;
                for &(other, pos, _) in &refs[i+1..] {
                    if other == arg && pos != off { out.push((owner, pos + k, via.clone())); }
                }
            }
        }
    }

    pub(super) fn bind_checked_value(&self, arena: &Arena, vid: VarId, value: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        self.bind_globals(arena, vid, value, sum, sc, st); self.intra_record_local(arena, vid, value, sum, sc, st);
        if let Some(ExprRes::Local(n)) = self.expr_res.get(&value) && sc.lookup(n) == Some(vid) { return; }
        let ty = self.expr_ty[value.0 as usize];
        if ty == NO_TY { return; }
        let inh = matches!(self.types.get(ty), Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Iface(_) | Ty::Closure { .. });
        if inh || self.is_wrapper_target(ty) { self.mark_inherited(arena, vid, value, sum, sc, st); }
        let off = match *self.types.get(ty) {
            Ty::Ptr { .. } if self.alias_elem(ty) => ADDRESS,
            Ty::Iface(_) => ADDRESS,
            Ty::Array { inner, .. } if self.alias_elem(inner) => 0,
            Ty::Slice { inner, .. } if self.alias_elem(inner) => {
                let mut tables = self.table_places(arena, value, sum, sc, st);
                for place in &mut tables { place.1 += ADDRESS; }
                st.store_pointers(&[(vid, 0, None)], usize::MAX, &tables);
                return;
            }
            Ty::Struct(_) => 0,
            _ => return,
        };
        let mut input = Vec::new();
        self.pointer_inputs(arena, value, sum, sc, st, None, off, &mut input);
        if off == ADDRESS && matches!(arena.get_expr(value).0, Expr::Call { .. } | Expr::Try(_)) {
            for &(owner, _, _) in &input {
                if owner != vid { st.borrows.entry(vid).or_default().insert(owner); }
            }
        }
        st.store_pointers(&[(vid, 0, None)], usize::MAX, &input);
    }

    // A setter with a single assignment writes the projected field in the caller.
    pub(super) fn apply_setter(&self, arena: &Arena, id: ExprId, f: FnId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        let Some(Stmt::Assign { target, op: AssignOp::Set, value }) = self.single_body(arena, f) else { return };
        if !self.pointer_target(arena, *target) { return; }
        let (base, off) = self.pointer_path(arena, *target);
        let Some(ExprRes::Local(name)) = self.expr_res.get(&base) else { return };
        if !self.is_ty(base, |t| matches!(t, Ty::Ptr { .. })) { return; }
        let Some(arg) = self.actual(arena, id, f, name) else { return };
        let dest = if let Expr::AddrOf(e) = arena.get_expr(arg).0 { *e } else { arg };
        let mut places = self.pointer_places(arena, dest, sum, sc, st);
        if places.is_empty() { return; }
        for p in &mut places { p.1 += off; }
        let mut refs = Vec::new();
        if self.pointer_inputs(arena, *value, sum, sc, st, Some((id, f)), 0, &mut refs) {
            let mut input = Vec::new();
            self.resolve_inputs(arena, sum, sc, st, &refs, &mut input);
            st.store_pointers(&places, self.types.layout(self.expr_ty[target.0 as usize]).size as usize, &input);
        }
    }

    pub(super) fn pointer_values(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, incoming: bool) -> Vec<Place> {
        let mut input = Vec::new();
        if let Some(ExprRes::Local(name)) = self.expr_res.get(&id) {
            // A dependency alone can point into a different layout, e.g. a slot in a channel.
            if let Some(v) = sc.lookup(name) {
                for &(src, k, own, ref via) in &st.pointers {
                    if src == v && k >= ADDRESS && own != v { input.push((own, 0, via.clone())); }
                }
            }
        } else if self.is_ty(id, |t| matches!(t, Ty::Ptr { .. } | Ty::Iface(_))) {
            self.pointer_inputs(arena, id, sum, sc, st, None, 0, &mut input);
            // The caller may already have put a matching record into a vector argument.
            if incoming && !st.retained.is_empty() && let Some(fid) = sc.auto.caller
                && matches!(self.expr_res.get(&id), Some(ExprRes::FieldAccess(..)))
                && let Expr::Index { base, .. } = arena.get_expr(self.pointer_path(arena, id).0).0
                && self.pointer_root(arena, *base, sc).is_some_and(|v| sc.params.contains_key(&v) && st.retained.contains(&v))
                && let Ty::Ptr { inner, .. } = *self.types.get(self.expr_ty[id.0 as usize])
                && self.isolated_storage(inner, &mut 32) && sum.is_owning_ty(&self.types, inner) {
                for (i, (_, ty, _)) in self.fns[fid.0 as usize].params.iter().enumerate() {
                    if *ty != NO_TY && matches!(*self.types.get(*ty), Ty::Ptr { inner: t, .. } if inner == t)
                        && let Some(&v) = sc.decl_vids.get(&(0, i as u32 + 1)) {
                        input.push((v, 0, None));
                    }
                }
            }
        }
        input
    }

    pub(super) fn pointer_alias(&self, id: ExprId, sc: &SCtx, st: &State) -> bool {
        if !self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) { return false; }
        match self.expr_res.get(&id) {
            Some(ExprRes::SelfField(..) | ExprRes::WithField(..)) => !st.pointers.is_empty(),
            Some(ExprRes::Local(n)) => !st.param_alias.is_empty()
                && sc.lookup(n).is_some_and(|v| st.param_alias.contains(&v) && !st.borrows.contains_key(&v)),
            _ => false,
        }
    }

    // A retained aggregate can contain parameter pointers without borrow edges.
    pub(super) fn store_origins(&self, arena: &Arena, src: ExprId, v: VarId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        let Some(fid) = sc.auto.caller else { return };
        let mut inputs = Vec::new();
        self.pointer_inputs(arena, src, sum, sc, st, None, 0, &mut inputs);
        for (i, (_, ty, _)) in self.fns[fid.0 as usize].params.iter().enumerate() {
            let Some(&root) = sc.decl_vids.get(&(0, i as u32 + 1)) else { continue };
            if root == v || *ty == NO_TY || !inputs.iter().any(|e| e.0 == root) { continue; }
            if let Ty::Ptr { inner, .. } = *self.types.get(*ty) && self.isolated_storage(inner, &mut 32) {
                st.independent.remove(&v);
                st.borrows.entry(v).or_default().insert(root);
                // A push through a pointer stores the parameter in the vector itself.
                for &(alias, key, owner, _) in &st.pointers {
                    if alias != v || key < ADDRESS || owner == v || owner == root { continue; }
                    st.independent.remove(&owner);
                    st.retained.insert(owner);
                    st.borrows.entry(owner).or_default().insert(root);
                }
            }
        }
    }

    // A mutating helper can write through a record pointer stored by its caller.
    pub(super) fn invalidate_incoming(&mut self, id: ExprId, key: u32, span: Span, sc: &mut SCtx, st: &mut State, sum: &SafetySummaries) {
        let Some(fid) = sc.auto.caller else { return };
        let Some(ExprRes::Local(n)) = self.expr_res.get(&id) else { return };
        if st.borrows.is_empty() || !sc.lookup(n).is_some_and(|v| st.retained.contains(&v) && sc.params.contains_key(&v)) { return; }
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY { return; }
        let Some((_, _, elem)) = self.vec_buf_elem(ty) else { return };
        if elem == NO_TY { return; }
        let Ty::Struct(sid) = *self.types.get(elem) else { return };
        for pi in 0..self.fns[fid.0 as usize].params.len() {
            let t = self.fns[fid.0 as usize].params[pi].1;
            if t == NO_TY { continue; }
            let Ty::Ptr { inner, .. } = *self.types.get(t) else { continue };
            if self.types.structs[sid.0 as usize].fields.iter().any(|f| f.ty != NO_TY &&
                matches!(self.types.get(f.ty), Ty::Ptr { inner: u, is_const: false } if *u == inner))
                && sum.is_owning_ty(&self.types, inner) && self.isolated_storage(inner, &mut 32)
                && let Some(&v) = sc.decl_vids.get(&(0, pi as u32 + 1)) { self.invalidate_owner(sc, st, v, None, key, span); }
        }
    }

    pub(super) fn pointer_roots(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut FxSet<VarId>) {
        for (owner, _, _) in self.pointer_values(arena, id, sum, sc, st, true) { out.insert(owner); }
    }

    // A fresh &local also carries the borrows inside the local. Require its
    // original binding and exact address before selecting the whole owner.
    pub(super) fn close_pointee(&self, sc: &mut SCtx, st: &State, v: VarId, ty: TyId) -> Option<(VarId, TyId)> {
        if sc.in_trust || sc.defer_base != 0 { return None; }
        let Ty::Ptr { inner, .. } = *self.types.get(ty) else { return None };
        let owner = *sc.auto.pointees.get(&v)?;
        if self.drops.implicit.owners[*sc.auto.ids.get(&owner)?].ty != inner
            || !st.pointers.contains(&(v, ADDRESS, owner, None)) { return None; }
        sc.auto.proof_uses += 1;
        Some((owner, inner))
    }

    pub(super) fn close_paths(&self, st: &State, v: VarId, owner: VarId) -> FxSet<String> {
        let mut paths = FxSet::default();
        for &(src, k, root, ref via) in &st.pointers {
            if src != v || k < ADDRESS || root != owner { continue; }
            let path = via.as_ref().map_or_else(String::new, |p| p.path.clone());
            paths.insert(path);
        }
        if paths.is_empty() { paths.insert(String::new()); }
        paths
    }

    fn forwarded_slot(&self, arena: &Arena, f: FnId, pi: usize) -> Option<usize> {
        let (Stmt::Expr(call) | Stmt::Return(Some(call))) = self.single_body(arena, f)? else { return None };
        let ExprRes::MethodCall {recv, func} = self.expr_res.get(call)? else { return None };
        if !self.fns[func.0 as usize].params.is_empty() || !self.is_ty(*recv, |t| matches!(t, Ty::Ptr { .. })) { return None; }
        let (base, off) = self.pointer_path(arena, *recv);
        let ExprRes::Local(name) = self.expr_res.get(&base)? else { return None };
        (*name == self.fns[f.0 as usize].params.get(pi)?.0).then_some(off)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn mutate_wrapper(&mut self, arena: &Arena, id: ExprId, f: FnId, pi: usize, key: u32, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if !self.is_ty(id, |t| matches!(t, Ty::Struct(_))) { return; }
        let mut input = Vec::new();
        self.pointer_inputs(arena, id, sum, sc, st, None, 0, &mut input);
        let slot = self.forwarded_slot(arena, f, pi);
        // close_target checks the forwarding wrapper before invalidating it.
        let skip = if sum.closes_slot(f, pi + 1) && !sum.is_owning_expr(&self.types, &self.expr_ty, id)
            && let Some(ExprRes::Local(n)) = self.expr_res.get(&id) { sc.lookup(n) } else { None };
        for (owner, field, _) in input {
            if slot.is_none_or(|k| k == field) {
                self.invalidate_owner(sc, st, owner, skip, key, span);
                self.invalidate_arena_owner(st, owner, skip, Some(span));
            }
        }
    }
}
