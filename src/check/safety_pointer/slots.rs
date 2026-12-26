//! Sparse owner aliases in inline storage and indexed tables.
use super::*;

// A pointer slot starts strictly below the maximum 1 GiB inline layout.
// A dynamic store, or a vector push, may name any slot in its table.
const ANY: usize = 1 << 30;

impl Checker<'_> {
    pub(in super::super) fn pointer_path(&self, arena: &Arena, mut id: ExprId) -> (ExprId, usize) {
        let mut off = 0;
        while let Expr::Field { base, .. } = arena.get_expr(id).0 {
            let Some(&ExprRes::FieldAccess(sid, slot)) = self.expr_res.get(&id) else { break };
            off += self.types.structs[sid.0 as usize].fields[slot].offset as usize;
            id = *base;
            if self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) { return (id, off); }
        }
        if let Expr::Deref(v) = arena.get_expr(id).0 { id = *v; }
        (id, off)
    }

    pub(in super::super) fn pointer_root(&self, arena: &Arena, id: ExprId, sc: &SCtx) -> Option<VarId> {
        let (root, _) = self.pointer_path(arena, id);
        let ExprRes::Local(name) = self.expr_res.get(&root)? else { return None };
        sc.lookup(name)
    }

    // The alias itself can still project an open sibling. A wrapper with other fields may hold a view.
    pub(in super::super) fn pointer_borrower(&self, arena: &Arena, id: ExprId, sc: &SCtx) -> Option<VarId> {
        let mut cur = id;
        while let Some(ExprRes::FieldAccess(sid, _)) = self.expr_res.get(&cur) {
            if self.types.structs[sid.0 as usize].fields.len() != 1 { return None; }
            let Expr::Field { base, .. } = arena.get_expr(cur).0 else { return None };
            cur = *base;
        }
        let ExprRes::Local(name) = self.expr_res.get(&cur)? else { return None };
        sc.lookup(name)
    }

    pub(super) fn pointer_places(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> Vec<Place> {
        let (root, off) = self.pointer_path(arena, id);
        let mut out = Vec::new();
        // A pointer-valued field or explicit dereference starts a new allocation.
        if root != id && (matches!(self.expr_res.get(&root), Some(ExprRes::FieldAccess(..)))
            || matches!(arena.get_expr(root).0, Expr::Deref(_))) {
            for (own, _, via) in self.pointer_values(arena, root, sum, sc, st, false) {
                out.push((own, off + via.as_ref().map_or(0, |p| p.off), via));
            }
            return out;
        }
        if let Some((v, field_off, _)) = self.shorthand_slot(root, sc) {
            return self.vid_places(v, field_off + off, st);
        }
        let Some(ExprRes::Local(name)) = self.expr_res.get(&root) else {
            if let Some(v) = self.local_root_vid(arena, id, sc) { out.push((v, ANY, None)); }
            return out;
        };
        let Some(v) = sc.lookup(name) else { return out };
        if self.is_ty(root, |t| matches!(t, Ty::Ptr { .. } | Ty::Iface(_))) {
            for &(src, slot, own, ref via) in &st.pointers {
                if src == v && slot >= ADDRESS { out.push((own, slot - ADDRESS + off, via.clone())); }
            }
            if out.is_empty() && let Some(owners) = st.borrows.get(&v) {
                for &owner in owners {
                    if owners.len() == 1 || st.pointers.iter().any(|e| e.0 == owner) { out.push((owner, off, None)); }
                }
            }
        }
        if out.is_empty() { out.push((v, off, None)); }
        out
    }

    // Changing pointer constness preserves both the address and the field layout.
    pub(in super::super) fn pointer_source(&self, arena: &Arena, mut id: ExprId) -> ExprId {
        while let Expr::Cast { inner: src, .. } = *arena.get_expr(id).0 {
            let ty = self.expr_ty[id.0 as usize];
            if ty == NO_TY { break; }
            let Ty::Ptr { inner, .. } = self.types.get(ty) else { break };
            if !self.is_ty(src, |t| matches!(t, Ty::Ptr { inner: base, .. } if base == inner)) { break; }
            id = src;
        }
        id
    }

    pub(super) fn alias_elem(&self, ty: TyId) -> bool {
        if ty == NO_TY { return false; }
        if matches!(self.types.get(ty), Ty::Iface(_)) { return true; }
        if !matches!(self.types.get(ty), Ty::Ptr { .. }) { return false; }
        let mut inner = ty;
        while let Ty::Ptr { inner: t, .. } = self.types.get(inner) { inner = *t; }
        matches!(self.types.get(inner), Ty::Struct(_) | Ty::Str | Ty::Bytes | Ty::Slice { .. } | Ty::Iface(_) | Ty::Opt(_))
    }

    // A slice denotes its backing table, not a copy of the pointer values.
    pub(super) fn table_places(&self, arena: &Arena, base: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> Vec<Place> {
        let ty = self.expr_ty[base.0 as usize];
        if ty == NO_TY { return Vec::new(); }
        if let Ty::Slice { inner, .. } = *self.types.get(ty) {
            if let Expr::Slice { base: src, start, .. } = *arena.get_expr(base).0 {
                let mut places = self.table_places(arena, src, sum, sc, st);
                if let Some(id) = start { self.shift_slots(arena, id, inner, &mut places); }
                return places;
            }
            if let Some(ExprRes::Local(name)) = self.expr_res.get(&base) && let Some(v) = sc.lookup(name) {
                return st.pointers.iter().filter(|e| e.0 == v && e.1 >= ADDRESS)
                    .map(|e| (e.2, e.1 - ADDRESS, None)).collect();
            }
            return Vec::new();
        }
        let mut p = self.pointer_places(arena, base, sum, sc, st);
        if !matches!(self.types.get(ty), Ty::Array { .. }) {
            for (_, k, _) in &mut p { *k = ANY; }
        }
        p
    }

    // Keep the first back edge exact. A slice that keeps shifting within
    // the same table can reach any slot, without changing its owner.
    pub(in super::super) fn widen_slots(&self, sc: &SCtx, head: &State, edge: &mut State) {
        for (v, k, owner, _) in &mut edge.pointers {
            if *k < ADDRESS || *k == ADDRESS + ANY { continue; }
            let ty = sc.var_ty(*v);
            if ty == NO_TY || !matches!(self.types.get(ty), Ty::Slice { .. }) { continue; }
            let mut shifted = false;
            for &(src, slot, own, _) in &head.pointers {
                if src != *v || own != *owner || slot < ADDRESS { continue; }
                shifted = slot != *k;
                if !shifted { break; }
            }
            if shifted { *k = ADDRESS + ANY; }
        }
    }

    fn shift_slots(&self, arena: &Arena, idx: ExprId, elem: TyId, places: &mut [Place]) {
        let delta = match *arena.get_expr(idx).0 {
            Expr::Int(n) if n <= ANY as u64 => (n as usize).saturating_mul(self.types.layout(elem).size as usize),
            _ => ANY,
        };
        for (_, k, _) in places { *k = k.saturating_add(delta).min(ANY); }
    }

    pub(super) fn slot_places(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State) -> Vec<Place> {
        let Expr::Index { base, idx, .. } = *arena.get_expr(id).0 else { return Vec::new() };
        let mut places = self.table_places(arena, base, sum, sc, st);
        self.shift_slots(arena, idx, self.expr_ty[id.0 as usize], &mut places);
        places
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn slot_inputs(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, off: usize, out: &mut Vec<Place>) {
        for (v, slot, _) in self.slot_places(arena, id, sum, sc, st) {
            for &(src, k, own, ref via) in &st.pointers {
                if src == v && k < ADDRESS && (slot == k || slot == ANY || k == ANY) {
                    let key = if off >= ADDRESS { ADDRESS + via.as_ref().map_or(0, |p| p.off) } else { off };
                    out.push((own, key, via.clone()));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn retain_slot(&self, arena: &Arena, dst: ExprId, v: VarId, src: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        if !self.alias_elem(self.expr_ty[src.0 as usize]) { return; }
        let ty = self.expr_ty[dst.0 as usize];
        if ty == NO_TY || !self.vec_buf_elem(ty).is_some_and(|(_, _, elem)| self.alias_elem(elem)) { return; }
        let mut input = Vec::new();
        self.pointer_inputs(arena, src, sum, sc, st, None, 0, &mut input);
        st.store_pointers(&[(v, ANY, None)], 0, &input);
    }

    pub(super) fn pointer_target(&self, arena: &Arena, id: ExprId) -> bool {
        if matches!(arena.get_expr(id).0, Expr::Deref(_)) { return self.is_ty(id, |t| matches!(t, Ty::Struct(_) | Ty::Array { .. })) || self.alias_elem(self.expr_ty[id.0 as usize]); }
        matches!(self.expr_res.get(&id), Some(ExprRes::FieldAccess(..) | ExprRes::SelfField(..) | ExprRes::WithField(..)))
            && self.is_ty(id, |t| matches!(t, Ty::Ptr { .. } | Ty::Iface(_) | Ty::Struct(_) | Ty::Array { .. }))
    }

    pub(in super::super) fn with_root_vid(&self, sc: &SCtx, wn: &str, sid: StructId) -> Option<VarId> {
        if let Some(w) = sc.with_roots.get(wn) {
            return w.vid.or(w.owner).or_else(|| w.place.as_ref().map(|p| p.vid));
        }
        self.use_param_vid(sc, wn, sid)
    }

    // Resolve use fields at their declaration. A local can shadow the name and two inputs can share it.
    pub(in super::super) fn use_param_vid(&self, sc: &SCtx, wn: &str, sid: StructId) -> Option<VarId> {
        let f = &self.fns[sc.auto.caller?.0 as usize];
        let i = f.params.iter().rposition(|(n, ty, fields)| *fields && n == wn
            && self.types.struct_id_of(*ty).is_some_and(|(s, _)| s == sid))?;
        sc.decl_vids.get(&(0, i as u32 + 1)).copied()
    }

    pub(super) fn shorthand_slot(&self, id: ExprId, sc: &SCtx) -> Option<(VarId, usize, String)> {
        match self.expr_res.get(&id)? {
            ExprRes::SelfField(sid, idx) => {
                let f = &self.types.structs[sid.0 as usize].fields[*idx];
                Some((sc.self_vid?, f.offset as usize, format!(".{}", f.name)))
            }
            ExprRes::WithField(wn, sid, idx) => {
                let v = self.with_root_vid(sc, wn, *sid)?;
                let f = &self.types.structs[sid.0 as usize].fields[*idx];
                Some((v, f.offset as usize, format!(".{}", f.name)))
            }
            _ => None,
        }
    }

    fn vid_places(&self, v: VarId, off: usize, st: &State) -> Vec<Place> {
        let mut out = Vec::new();
        for &(src, slot, own, ref via) in &st.pointers {
            if src == v && slot >= ADDRESS { out.push((own, slot - ADDRESS + off, via.clone())); }
        }
        if out.is_empty() { out.push((v, off, None)); }
        out
    }

    pub(in super::super) fn isolated_ptr_field(&self, id: ExprId, sum: &SafetySummaries) -> bool {
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY { return false; }
        let Ty::Ptr { inner, .. } = *self.types.get(ty) else { return false };
        sum.is_owning_ty(&self.types, inner)
            && !super::super::safety_arena::has_ext_mut_ptr(&self.types, self.mod_meta(), inner, &mut Vec::new())
    }

    pub(in super::super) fn push_param_alias_keys(&self, vid: VarId, suffix: &str, sc: &SCtx, st: &State, out: &mut Vec<(String, String, String)>) {
        if !st.param_alias.contains(&vid) { return; }
        for &(src, k, own, ref via) in &st.pointers {
            if src != vid || k < ADDRESS || own == vid { continue; }
            let mut full = via.as_ref().map_or_else(String::new, |p| p.path.clone());
            full.push_str(suffix);
            out.push((super::super::safety::globals::owner_key(own), sc.name_of(own).to_string(), full));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_param_ptr_root(&self, id: ExprId, v: VarId, is_param_esc: bool, off: usize, path: String, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut Vec<Place>) {
        if !self.isolated_ptr_field(id, sum) { return; }
        let pos = off.min(ANY - 1);
        let proj = Some(std::rc::Rc::new(Projection { off: pos, path }));
        if st.param_alias.contains(&v) {
            let start = out.len();
            for (root, _) in st.pointer_targets(v) { out.push((root, ADDRESS + pos, proj.clone())); }
            if out.len() > start { return; }
        }
        if is_param_esc || sc.params.contains_key(&v) || sc.self_vid == Some(v) {
            out.push((v, ADDRESS + pos, proj));
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn shorthand_inputs(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, off: usize, out: &mut Vec<Place>) {
        let Some((v, field_off, path)) = self.shorthand_slot(id, sc) else { return };
        if off >= ADDRESS {
            let start = out.len();
            for (owner, _, via) in self.pointer_values(arena, id, sum, sc, st, false) {
                let pos = via.as_ref().map_or(0, |p| p.off);
                out.push((owner, ADDRESS + pos, via));
            }
            if out.len() == start {
                let param_esc = match self.expr_res.get(&id) {
                    Some(ExprRes::SelfField(..)) => true,
                    Some(ExprRes::WithField(wn, ..)) => sc.with_roots.get(wn).is_some_and(|w| w.is_param_esc),
                    _ => false,
                };
                self.emit_param_ptr_root(id, v, param_esc, field_off, path, sum, sc, st, out);
            }
            return;
        }
        let size = self.types.layout(self.expr_ty[id.0 as usize]).size as usize;
        for (pv, pos, _) in self.vid_places(v, field_off, st) {
            for &(src, k, own, ref via) in &st.pointers {
                if src == pv && (pos..pos + size).contains(&k) { out.push((own, off + (k - pos), via.clone())); }
            }
        }
    }

    pub(super) fn field_addr_inputs(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, out: &mut Vec<Place>) {
        let start = out.len();
        for (owner, _, via) in self.pointer_values(arena, id, sum, sc, st, false) {
            let pos = via.as_ref().map_or(0, |p| p.off);
            out.push((owner, ADDRESS + pos, via));
        }
        if out.len() > start { return; }
        let (mut cur, mut names, mut first_off) = (id, Vec::new(), None);
        loop {
            match self.expr_res.get(&cur) {
                Some(ExprRes::SelfField(sid, idx)) => {
                    let f = &self.types.structs[sid.0 as usize].fields[*idx];
                    names.push(f.name.clone());
                    let off = first_off.unwrap_or(f.offset as usize);
                    let Some(sv) = sc.self_vid else { return };
                    let mut path = String::new();
                    for n in names.into_iter().rev() { path.push('.'); path.push_str(&n); }
                    return self.emit_param_ptr_root(id, sv, true, off, path, sum, sc, st, out);
                }
                Some(ExprRes::WithField(wn, sid, idx)) => {
                    let f = &self.types.structs[sid.0 as usize].fields[*idx];
                    names.push(f.name.clone());
                    let off = first_off.unwrap_or(f.offset as usize);
                    let Some(v) = self.with_root_vid(sc, wn, *sid) else { return };
                    let p_esc = sc.with_roots.get(wn).is_some_and(|w| w.is_param_esc);
                    let mut path = String::new();
                    for n in names.into_iter().rev() { path.push('.'); path.push_str(&n); }
                    return self.emit_param_ptr_root(id, v, p_esc, off, path, sum, sc, st, out);
                }
                Some(ExprRes::Local(n)) => {
                    if names.is_empty() { return; }
                    let Some(v) = sc.lookup(n) else { return };
                    let mut path = String::new();
                    for nm in names.into_iter().rev() { path.push('.'); path.push_str(&nm); }
                    return self.emit_param_ptr_root(id, v, false, first_off.unwrap_or(0), path, sum, sc, st, out);
                }
                _ => {}
            }
            match arena.get_expr(cur).0 {
                Expr::Field { base, name } => {
                    if first_off.is_none() && let Some(&ExprRes::FieldAccess(sid, idx)) = self.expr_res.get(&cur) {
                        first_off = Some(self.types.structs[sid.0 as usize].fields[idx].offset as usize);
                    }
                    names.push(name.clone());
                    cur = *base;
                }
                Expr::Deref(b) | Expr::Cast { inner: b, .. } | Expr::Try(b) => cur = *b,
                _ => return,
            }
        }
    }

    pub(in super::super) fn write_pointer(&self, arena: &Arena, target: ExprId, val: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &mut State) {
        let ty = self.expr_ty[target.0 as usize];
        let places = if matches!(arena.get_expr(target).0, Expr::Index { .. }) && self.alias_elem(ty) {
            self.slot_places(arena, target, sum, sc, st)
        } else if self.pointer_target(arena, target) {
            self.pointer_places(arena, target, sum, sc, st)
        } else { return };
        if places.is_empty() { return; }
        let mut input = Vec::new();
        self.pointer_inputs(arena, val, sum, sc, st, None, 0, &mut input);
        let size = if places[0].1 == ANY { 0 } else { self.types.layout(ty).size as usize };
        st.store_pointers(&places, size, &input);
    }
}
