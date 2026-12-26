//! Order long dependency chains by concrete by-value fields and the constants
//! used for lengths. Short chains keep the ordinary declaration scan.
use super::collect::Checker;
use super::fx::*;
use super::*;

/// Struct and enum indices share one by-value graph. Optional and fixed
/// array elements embed the inner type. Layout cycle checks include empty arrays.
pub(super) fn value_node(types: &TypeArena, mut ty: TyId, include_empty: bool) -> Option<usize> {
    if ty == NO_TY { return None; }
    loop {
        match *types.get(ty) {
            Ty::Struct(s) => return Some(s.0 as usize),
            Ty::Enum(e) => return Some(types.structs.len() + e.0 as usize),
            Ty::Array { len: 0, .. } if !include_empty => return None,
            Ty::Array { inner, .. } | Ty::Opt(inner) => ty = inner,
            _ => return None,
        }
    }
}

impl Checker<'_> {
    fn array_int_len(&mut self, ty: TyId, raw: u64, exact: Option<super::consts::ExactInt>, span: Span, size_span: Span, report: bool) -> Option<u64> {
        let overflow = exact.is_some_and(|v| v.ovf);
        let invalid = exact.map_or_else(|| self.types.is_signed(ty) && (raw as i64) < 0, |v| !v.fits(64, false));
        if invalid {
            if report {
                if overflow { self.diags.error("E117", size_span, "array type exceeds maximum size of 1 GiB"); }
                else { self.diags.error("E015", span, "array length cannot be negative"); }
            }
            None
        } else { Some(exact.map_or(raw, |v| v.mag)) }
    }

    pub(super) fn resolve_array_len(
        &mut self, arena: &Arena, mi: usize, len: &ArrayLen, span: Span, subst: Option<&FxMap<String, TyId>>, report: bool,
    ) -> Option<u64> {
        match len {
            ArrayLen::Lit(n) => Some(*n),
            ArrayLen::Const(name) if name == "_" => {
                if report { self.diags.error("E116", span, "inferred array length '_' is only allowed on const arrays"); }
                None
            }
            ArrayLen::Const(name) => match self.lookup_const_mod(mi, name, span, report).ok()? {
                Some((owner, ty, raw)) if self.types.is_int(ty) =>
                    self.array_int_len(ty, raw, self.const_untyped[owner].get(name).copied(), span, span, report),
                Some(_) => {
                    if report { self.diags.error("E116", span, format!("array length constant '{name}' must be an integer")); }
                    None
                }
                None => {
                    if report { self.diags.error("E108", span, format!("unknown array length constant '{name}'")); }
                    None
                }
            },
            ArrayLen::Prop(base, prop) if prop == "len" => {
                let owner = if self.has_non_fn_value(mi, base) { Some(mi) }
                    else { self.resolve_imported_mod(mi, base, span, report, Self::has_non_fn_value).ok()? };
                let Some(owner) = owner else {
                    if report { self.diags.error("E108", span, format!("unknown array length constant '{base}'")); }
                    return None;
                };
                if let Some((ConstVal::Int(n), _, _, _)) = self.const_array_len(owner, base) { return Some(n as u64); }
                if let Some(&(ty, raw, _)) = self.consts[owner].get(base) && ty == self.types.str_
                    && let Some(s) = self.const_strs.get(raw as usize) { return Some(s.len() as u64); }
                if report { self.diags.error("E116", span, format!("array length '{base}.len' requires a constant string or array")); }
                None
            }
            ArrayLen::Prop(base, prop) if prop == "size" || prop == "align" => {
                let ty = self.resolve_named_type(mi, base, span, subst, report);
                if ty == self.types.error { return None; }
                use super::reflect::PropSite;
                let site = if subst.is_some_and(|m| m.contains_key(base)) { PropSite::Reflected } else { PropSite::Const };
                if let Some((_, ConstVal::Int(n))) = self.eval_type_prop(ty, prop, site, (span, report)).ok()? { return Some(n as u64); }
                if report { self.diags.error("E116", span, format!("array length '{base}.{prop}' must be an integer")); }
                None
            }
            ArrayLen::Prop(base, prop) => {
                if let Some(tmi) = self.lookup_member_mod(mi, base, prop) {
                    if let Some(&(ty, raw, _)) = self.consts[tmi].get(prop) {
                        if !self.check_privacy(mi, tmi, prop, span, report) { return None; }
                        if !self.types.is_int(ty) {
                            if report { self.diags.error("E116", span, format!("array length constant '{base}.{prop}' must be an integer")); }
                            return None;
                        }
                        return self.array_int_len(ty, raw, self.const_untyped[tmi].get(prop).copied(), span, span, report);
                    }
                    if report { self.diags.error("E108", span, format!("unknown array length constant '{base}.{prop}'")); }
                    return None;
                }
                if report { self.diags.error("E015", span, "expected T.size, T.align or NAME.len for array length"); }
                None
            }
            ArrayLen::Expr(eid) => {
                let prev = self.diags.items.len();
                let Some((cv, ty, exact, _)) = self.eval_const_as(arena, mi, *eid, report, None, subst) else {
                    if report && self.diags.items.len() == prev {
                        self.diags.error("E124", arena.get_expr(*eid).1, "array length must be a compile-time constant");
                    }
                    return None;
                };
                if !self.types.is_int(ty) {
                    if report { self.diags.error("E116", arena.get_expr(*eid).1, "array length must be an integer"); }
                    return None;
                }
                match cv {
                    ConstVal::Int(v) => self.array_int_len(ty, v as u64, exact, arena.get_expr(*eid).1, span, report),
                    _ => None,
                }
            }
        }
    }

    pub(super) fn resolve_types_and_consts(&mut self, arena: &Arena, modules: &[Module]) {
        let mut pending = None;
        let mut settled = false;
        let mut cyclic = false;
        for pass in 0..modules.iter().map(|m| m.decls.len()).sum::<usize>() + 8 {
            let source = self.step_types(arena, modules, false);
            pending = source.or(pending);
            let changed = source.is_some() | self.step_mono_types_from(arena, 0, 0, false) | self.step_consts(arena, modules, false);
            if !changed { settled = true; break; }
            if pass == 3 {
                let mut deps = self.value_edges(false);
                self.postorder(&deps, true);
                if !self.reported_cycles.is_empty() { break; }
                cyclic = !self.order_layouts(arena, modules, &mut deps);
            }
            // Cyclic size equations may settle. Bound unstable retries
            // independently of unrelated declarations in the program.
            if cyclic && pass >= 64 { break; }
        }
        self.step_types(arena, modules, true);
        self.step_mono_types_from(arena, 0, 0, true);
        self.step_consts(arena, modules, true);
        self.check_type_cycles();
        if !settled && !self.diags.has_errors() && let Some(span) = pending.or_else(|| self.struct_spans.first().or(self.enum_spans.first()).copied()) {
            self.diags.error("E117", span, "type layout did not converge");
        }
    }

    // Keep an already diagnosed name available to body checking without publishing a constant value.
    pub(super) fn report_const(&mut self, arena: &Arena, mi: usize, d: &Decl) -> bool {
        let before = self.diags.items.len();
        let changed = self.step_const(arena, mi, d, true);
        if self.diags.items[before..].iter().any(|d| d.level == crate::span::Level::Error)
            && let Decl::Const { name, .. } = d
            && !self.has_const(mi, name) && !self.has_const_array(mi, name)
        {
            self.rejected_consts.entry(mi).or_default().insert(name.clone());
        }
        changed
    }

    pub(super) fn check_type_cycles(&mut self) {
        self.postorder(&self.value_edges(false), true);
    }

    // Layouts visit dependencies. Ownership facts flow to users.
    pub(super) fn value_edges(&self, for_owners: bool) -> Vec<Vec<usize>> {
        let ns = self.types.structs.len();
        let mut edges = vec![Vec::new(); ns + self.types.enums.len()];
        let mut add = |parent: usize, ty| {
            if let Some(child) = value_node(&self.types, ty, !for_owners) {
                if for_owners { edges[child].push(parent); } else { edges[parent].push(child); }
            }
        };
        for (i, s) in self.types.structs.iter().enumerate() {
            for f in &s.fields { add(i, f.ty); }
        }
        for (i, e) in self.types.enums.iter().enumerate() {
            for v in &e.variants { for f in &v.fields { add(ns + i, f.1); } }
        }
        edges
    }

    fn synthetic(&self, i: usize) -> bool {
        self.types.structs.get(i).is_some_and(|s| s.name.starts_with("__tup$"))
    }

    fn report_cycle(&mut self, i: usize) {
        let (node, name, span) = if let Some(s) = self.types.structs.get(i) {
            (TypeNode::Struct(StructId(i as u32)), s.generic_origin.as_ref().map_or(&s.name, |(_, n, _)| n), self.struct_spans[i])
        } else {
            let j = i - self.types.structs.len();
            let e = &self.types.enums[j];
            (TypeNode::Enum(EnumId(j as u32)), e.generic_origin.as_ref().map_or(&e.name, |(_, n, _)| n), self.enum_spans[j])
        };
        if self.reported_cycles.insert(node) {
            self.diags.error("E117", span, format!("recursive by-value type '{name}'"));
        }
    }

    // No native stack growth on long forward chains. Symbolic edges such as
    // a table's length are only ordering hints, never proof of a type cycle.
    fn postorder(&mut self, deps: &[Vec<usize>], structural: bool) -> (Vec<usize>, bool) {
        let mut acyclic = true;
        let mut state = vec![0u8; deps.len()];
        let mut stack = Vec::new();
        let mut order = Vec::new();
        for root in 0..deps.len() {
            if state[root] != 0 || (structural && self.synthetic(root)) { continue; }
            stack.push((root, 0));
            state[root] = 1;
            while let Some((node, field)) = stack.last_mut() {
                let Some(&next) = deps[*node].get(*field) else {
                    state[*node] = 2;
                    if !structural { order.push(*node); }
                    stack.pop();
                    continue;
                };
                *field += 1;
                if state[next] == 0 {
                    state[next] = 1;
                    stack.push((next, 0));
                } else if state[next] == 1 {
                    state[next] = 3;
                    acyclic = false;
                    if !structural { continue; }
                    let source = if self.synthetic(next) {
                        stack.iter().rev().map(|p| p.0).find(|&n| !self.synthetic(n)).unwrap_or(next)
                    } else { next };
                    self.report_cycle(source);
                }
            }
        }
        (order, acyclic)
    }

    fn order_layouts(&mut self, arena: &Arena, modules: &[Module], deps: &mut Vec<Vec<usize>>) -> bool {
        let ns = self.types.structs.len();
        let nt = deps.len();
        let mut jobs = vec![None; nt];
        let mut templates = FxMap::default();
        let mut names: Vec<FxMap<&str, usize>> = vec![FxMap::default(); modules.len()];
        for (mi, m) in modules.iter().enumerate() {
            for (di, d) in m.decls.iter().enumerate() {
                if self.is_dup(mi, di) { continue; }
                let (name, node) = match d {
                    Decl::Struct { name, type_params, .. } | Decl::Enum { name, type_params, .. } if !type_params.is_empty() => {
                        templates.insert((mi, name), d);
                        continue;
                    }
                    Decl::Struct { name, .. } => (name, self.struct_map[mi][name].0 as usize),
                    Decl::Enum { name, .. } => (name, ns + self.enum_map[mi][name].0 as usize),
                    Decl::Const { name, .. } => {
                        deps.push(Vec::new());
                        jobs.push(None);
                        (name, jobs.len() - 1)
                    }
                    _ => continue,
                };
                names[mi].insert(name, node);
                jobs[node] = Some((mi, d));
            }
        }
        for (i, origin) in self.types.structs.iter().map(|s| &s.generic_origin)
            .chain(self.types.enums.iter().map(|e| &e.generic_origin)).enumerate() {
            if let Some((mi, name, _)) = origin && let Some(&d) = templates.get(&(*mi, name)) {
                jobs[i] = Some((*mi, d));
            }
        }
        for (i, job) in jobs.iter().enumerate() {
            let Some(&(mi, d)) = job.as_ref() else { continue };
            let mut add = |owner: usize, name: &str| {
                let find = |m: usize| names[self.exports.owner(m, name)].get(name);
                if let Some(&id) = find(owner).or_else(|| self.sel_imports[owner].get(name)?.iter().find_map(|&m| find(m)))
                    .or_else(|| self.glob_imports[owner].iter().find_map(|&m| find(m))) {
                    deps[i].push(id);
                }
            };
            match d {
                Decl::Const { value, ty, .. } => {
                    if let Some(t) = ty { self.lengths(arena, t, mi, &mut add); }
                    self.const_deps(arena, mi, *value, &mut add);
                }
                Decl::Struct { fields, .. } => for f in fields { self.lengths(arena, &f.ty, mi, &mut add); },
                Decl::Enum { variants, .. } => for v in variants { for f in &v.fields { self.lengths(arena, &f.ty, mi, &mut add); } },
                _ => {}
            }
        }
        let saved = self.mono_depth;
        let (order, acyclic) = self.postorder(deps, false);
        for i in order {
            if i < ns && self.synthetic(i) {
                let elems: Vec<_> = self.types.structs[i].fields.iter().map(|f| f.ty).collect();
                self.intern_tuple(&elems, self.struct_spans[i]);
                continue;
            }
            let Some((mi, d)) = jobs[i] else { continue };
            match d {
                Decl::Const { .. } => { self.step_const(arena, mi, d, false); }
                Decl::Struct { fields, type_params, .. } => {
                    let sid = StructId(i as u32);
                    let subst = self.types.structs[i].generic_origin.as_ref().map(|(_, _, args)| Self::make_subst(type_params, args));
                    self.mono_depth = u32::from(self.ty_mono_depth.get(&TypeNode::Struct(sid)).copied().unwrap_or(0));
                    self.layout_struct(arena, sid, mi, fields, subst.as_ref(), false);
                }
                Decl::Enum { variants, type_params, .. } => {
                    let j = i - ns;
                    let eid = EnumId(j as u32);
                    let subst = self.types.enums[j].generic_origin.as_ref().map(|(_, _, args)| Self::make_subst(type_params, args));
                    self.mono_depth = u32::from(self.ty_mono_depth.get(&TypeNode::Enum(eid)).copied().unwrap_or(0));
                    self.layout_enum(arena, eid, mi, variants, subst.as_ref(), false);
                }
                _ => {}
            }
        }
        self.mono_depth = saved;
        acyclic
    }

    fn const_deps(&self, arena: &Arena, mi: usize, id: ExprId, add: &mut impl FnMut(usize, &str)) {
        match arena.get_expr(id).0 {
            Expr::Ident(name) => add(mi, name),
            Expr::Field { base, name } => {
                if let Expr::Ident(module) = arena.get_expr(*base).0 && let Some(m) = self.lookup_member_mod(mi, module, name) {
                    add(m, name);
                }
                self.const_deps(arena, mi, *base, add);
            }
            Expr::Unary { inner, .. } | Expr::Cast { inner, .. } => self.const_deps(arena, mi, *inner, add),
            Expr::Binary { lhs, rhs, .. } => {
                self.const_deps(arena, mi, *lhs, add);
                self.const_deps(arena, mi, *rhs, add);
            }
            Expr::Call { args, .. } if args.len() == 1 || args.len() == 2 => {
                for a in args { self.const_deps(arena, mi, a.value, add); }
            }
            Expr::ArrayLit(items) => for &item in items { self.const_deps(arena, mi, item, add); },
            _ => {}
        }
    }

    fn lengths(&self, arena: &Arena, ty: &TypeExpr, mi: usize, add: &mut impl FnMut(usize, &str)) {
        match ty {
            TypeExpr::Array { inner, len } => {
                match len {
                    ArrayLen::Const(name) => add(mi, name),
                    ArrayLen::Prop(name, prop) => {
                        if let Some(m) = self.lookup_member_mod(mi, name, prop) { add(m, prop); }
                        add(mi, name);
                    }
                    ArrayLen::Expr(eid) => self.const_deps(arena, mi, *eid, add),
                    ArrayLen::Lit(_) => {}
                }
                self.lengths(arena, inner, mi, add);
            }
            TypeExpr::Opt(inner) => self.lengths(arena, inner, mi, add),
            TypeExpr::Generic { args, .. } | TypeExpr::Tuple(args) => for arg in args { self.lengths(arena, arg, mi, add); },
            _ => {}
        }
    }
}
