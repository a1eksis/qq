use super::collect::Checker;
use super::fx::*;
use super::*;

impl reexport::Exports {
    // A name reaches its consumers only from a declaration. Each edge runs at most once,
    // even when a cycle has a source or two paths converge on the same declaration.
    pub(super) fn collect(modules: &[Module]) -> Self {
        let mut users: FxMap<(usize, &str), Vec<usize>> = FxMap::default();
        for (mi, m) in modules.iter().enumerate() {
            for imp in m.imports.iter().filter(|i| i.reexport) {
                let (Some(target), ImportItems::List(items)) = (imp.target, &imp.items) else { continue };
                for (name, _) in items {
                    if !name.is_empty() && !name.starts_with('_') {
                        users.entry((target, name)).or_default().push(mi);
                    }
                }
            }
        }
        if users.is_empty() { return Self::default(); }
        let mut owners = vec_fx(modules.len());
        let mut ready = Vec::new();
        for (mi, m) in modules.iter().enumerate() {
            for d in &m.decls {
                if matches!(d, Decl::Fn(f) if f.recv.is_some()) { continue; }
                let Some((name, pkg)) = d.name_and_pkg() else { continue };
                if name.starts_with('_') { continue; }
                owners[mi].insert(name.to_owned(), mi);
                if !pkg && users.contains_key(&(mi, name)) { ready.push((mi, name, mi)); }
            }
        }
        while let Some((from, name, origin)) = ready.pop() {
            let Some(targets) = users.remove(&(from, name)) else { continue };
            for target in targets {
                if owners[target].contains_key(name) { continue; }
                owners[target].insert(name.to_owned(), origin);
                ready.push((target, name, origin));
            }
        }
        Self(owners)
    }
}

impl Checker<'_> {
    pub(super) fn hidden(&self, from: usize, target: usize, name: &str) -> bool {
        from != target && (name.starts_with('_') || self.modules[target].hides(&self.modules[from], name))
    }

    pub(super) fn method_hidden(&self, from: usize, fid: FnId, name: &str) -> bool {
        let f = &self.fns[fid.0 as usize];
        from != f.module && f.is_private && (name.starts_with('_') || self.modules[f.module].outside(&self.modules[from]))
    }

    pub(super) fn check_method_privacy(&mut self, from: usize, fid: FnId, name: &str, span: Span, report: bool) {
        if report && self.method_hidden(from, fid, name) {
            self.privacy_error(self.fns[fid.0 as usize].module, name, span);
        }
    }

    pub(super) fn check_privacy(&mut self, from: usize, target: usize, name: &str, span: Span, report: bool) -> bool {
        if !self.hidden(from, target, name) { return true; }
        if report { self.privacy_error(target, name, span); }
        false
    }

    pub(super) fn privacy_error(&mut self, target: usize, name: &str, span: Span) {
        let scope = if name.starts_with('_') { "module" } else { "package of" };
        self.diags.error("E113", span, format!("'{name}' is private to {scope} '{}'", self.modules[target].name));
    }

    #[inline]
    pub(super) fn vec_buf_elem(&self, id: TyId) -> Option<(StructId, bool, TyId)> {
        vec_buf_elem_with(&self.types, id, |mi| &self.modules[mi].name, |mi| self.modules[mi].is_std)
    }

    pub(super) fn register_modules(&mut self, modules: &mut [Module]) {
        for (mi, m) in modules.iter().enumerate() {
            self.mod_names.insert(m.name.clone(), mi);
            match self.std_source(m) {
                Some("str") => { self.mod_names.insert("std/str".into(), mi); }
                Some("vec") => { self.mod_names.insert("std/vec".into(), mi); }
                _ => {}
            }
        }
        for (mi, m) in modules.iter_mut().enumerate() {
            for imp in &mut m.imports {
                let last = imp.path.rsplit('/').next().unwrap_or(&imp.path);
                let stem = last.strip_suffix(".qq").unwrap_or(last);
                let alias = imp.alias.as_deref().unwrap_or(stem);
                // In-memory modules can be supplied by name, never by an unrelated path's stem.
                if imp.target.is_none() { imp.target = self.mod_names.get(&imp.path).copied(); }
                let Some(tmi) = imp.target else {
                    let msg = self.unknown_module(&imp.path);
                    self.diags.error("E108", imp.span, msg);
                    continue;
                };
                self.mod_aliases[mi].insert(alias.to_string(), tmi);
                match &imp.items {
                    ImportItems::None => {}
                    ImportItems::All => {
                        if tmi != mi && !self.glob_imports[mi].contains(&tmi) {
                            self.glob_imports[mi].push(tmi);
                        }
                    }
                    ImportItems::List(items) => {
                        for (name, _) in items {
                            if name.is_empty() || name.starts_with('_') { continue; }
                            let entry = self.sel_imports[mi].entry(name.clone()).or_default();
                            if !entry.contains(&tmi) { entry.push(tmi); }
                        }
                    }
                }
            }
        }
        self.exports = reexport::Exports::collect(modules);
    }

    pub(super) fn validate_selective_imports(&mut self, modules: &[Module]) {
        for (mi, m) in modules.iter().enumerate() {
            for imp in &m.imports {
                let ImportItems::List(items) = &imp.items else { continue };
                let Some(tmi) = imp.target else { continue };
                let mname = &self.modules[tmi].name;
                for (name, sp) in items {
                    if name.is_empty() { continue; }
                    let tmi = self.exports.owner(tmi, name);
                    if name.starts_with('_') || self.hidden(mi, tmi, name) || (imp.reexport && self.modules[tmi].pkg_item(name)) {
                        self.diags.error("E113", *sp, format!("cannot import private symbol '{name}' from '{mname}'"));
                    } else if imp.reexport && self.exports.owner(mi, name) != tmi && self.mod_has_any_symbol(tmi, name) {
                        self.diags.error("E118", *sp, format!("conflicting public definitions of '{name}'"));
                    } else if !self.mod_has_any_symbol(tmi, name)
                        && !modules[tmi].decls.iter().any(|d| matches!(d, Decl::Const { name: n, .. } if n == name))
                    {
                        let sdk = self.std_name(tmi);
                        let mut msg = format!("module '{}' has no symbol '{name}'", sdk.unwrap_or(mname));
                        Self::std_hint(sdk, &mut msg);
                        self.diags.error("E108", *sp, msg);
                    }
                }
            }
        }
    }

    #[inline] pub(super) fn has_const(&self, mi: usize, name: &str) -> bool { self.consts[mi].contains_key(name) }
    #[inline] pub(super) fn has_const_array(&self, mi: usize, name: &str) -> bool { self.const_array_map[mi].contains_key(name) }
    #[inline] pub(super) fn has_global(&self, mi: usize, name: &str) -> bool { self.global_map[mi].contains_key(name) }
    #[inline] pub(super) fn has_enum(&self, mi: usize, name: &str) -> bool { self.enum_map[mi].contains_key(name) }
    #[inline] pub(super) fn has_generic_enum(&self, mi: usize, name: &str) -> bool { self.generic_enums[mi].contains_key(name) }
    #[inline] pub(super) fn has_err_alias(&self, mi: usize, name: &str) -> bool { self.known_aliases.contains(&(mi, name.to_string())) }

    fn err_alias_target<'a>(&self, mi: usize, name: &'a str) -> Option<(usize, &'a str)> {
        if let Some((qual, member)) = name.split_once('.') {
            if member.is_empty() || member.contains('.') { return None; }
            let tmi = self.lookup_member_mod(mi, qual, member)?;
            return (self.has_err_alias(tmi, member) && !self.hidden(mi, tmi, member)).then_some((tmi, member));
        }
        if self.has_err_alias(mi, name) { return Some((mi, name)); }
        self.find_imported_mod_ro(mi, name, Self::has_err_alias).ok().flatten().map(|tmi| (tmi, name))
    }

    #[inline]
    pub(super) fn has_non_fn_value(&self, mi: usize, name: &str) -> bool {
        self.global_map[mi].contains_key(name) || self.consts[mi].contains_key(name) || self.const_array_map[mi].contains_key(name)
    }

    #[inline]
    pub(super) fn has_body_non_fn_value(&self, mi: usize, name: &str) -> bool {
        self.has_non_fn_value(mi, name) || self.has_rejected_const(mi, name)
    }

    pub(super) fn has_rejected_const(&self, mi: usize, name: &str) -> bool {
        self.rejected_consts.get(&mi).is_some_and(|names| names.contains(name))
    }

    pub(super) fn rejected_const_type(&mut self, ctx: &FnCtx, mi: usize, name: &str, span: Span) -> Option<TyId> {
        if !self.has_rejected_const(mi, name) { return None; }
        self.check_privacy(ctx.module, mi, name, span, ctx.report);
        Some(self.types.error)
    }

    #[inline]
    pub(super) fn has_value(&self, mi: usize, name: &str) -> bool {
        self.has_non_fn_value(mi, name) || self.fn_map[mi].contains_key(name) || self.extern_map[mi].contains_key(name)
            || self.has_rejected_const(mi, name)
    }

    #[inline]
    pub(super) fn has_callable(&self, mi: usize, name: &str) -> bool {
        self.fn_map[mi].contains_key(name) || self.generic_fns[mi].contains_key(name)
            || self.extern_map[mi].contains_key(name) || self.global_map[mi].contains_key(name)
    }

    #[inline]
    pub(super) fn has_type(&self, mi: usize, name: &str) -> bool {
        self.struct_map[mi].contains_key(name) || self.enum_map[mi].contains_key(name) || self.iface_map[mi].contains_key(name)
    }

    #[inline]
    pub(super) fn has_generic_type(&self, mi: usize, name: &str) -> bool {
        self.generic_structs[mi].contains_key(name) || self.generic_enums[mi].contains_key(name)
    }

    fn mod_has_any_symbol(&self, mi: usize, name: &str) -> bool {
        self.has_value(mi, name) || self.generic_fns[mi].contains_key(name)
            || self.has_type(mi, name) || self.has_generic_type(mi, name) || self.has_err_alias(mi, name)
    }

    pub(super) fn find_imported_mod_ro(
        &self,
        mi: usize,
        name: &str,
        pred: fn(&Self, usize, &str) -> bool,
    ) -> Result<Option<usize>, (usize, usize)> {
        if name.starts_with('_') || (self.sel_imports[mi].is_empty() && self.glob_imports[mi].is_empty()) {
            return Ok(None);
        }
        if let Some(list) = self.sel_imports[mi].get(name) {
            let mut found = None;
            for &tmi in list {
                let tmi = self.exports.owner(tmi, name);
                if pred(self, tmi, name) && !self.hidden(mi, tmi, name) {
                    if let Some(prev) = found && prev != tmi { return Err((prev, tmi)); }
                    found = Some(tmi);
                }
            }
            if found.is_some() { return Ok(found); }
        }
        let mut found = None;
        for &tmi in &self.glob_imports[mi] {
            let tmi = self.exports.owner(tmi, name);
            if tmi != mi && pred(self, tmi, name) && !self.hidden(mi, tmi, name) {
                if let Some(prev) = found && prev != tmi { return Err((prev, tmi)); }
                found = Some(tmi);
            }
        }
        Ok(found)
    }

    pub(super) fn resolve_imported_mod(
        &mut self,
        mi: usize,
        name: &str,
        span: Span,
        report: bool,
        pred: fn(&Self, usize, &str) -> bool,
    ) -> Result<Option<usize>, ()> {
        match self.find_imported_mod_ro(mi, name, pred) {
            Ok(v) => Ok(v),
            Err((a, b)) => {
                if report {
                    let (a, b) = (&self.modules[a].name, &self.modules[b].name);
                    let (ma, mb) = if a < b { (a, b) } else { (b, a) };
                    self.diags.error("E118", span, format!("ambiguous symbol '{name}', qualify as '{ma}.{name}' or '{mb}.{name}'"));
                }
                Err(())
            }
        }
    }

    pub(super) fn resolve_prelude_mod(&self, mi: usize, name: &str, pred: fn(&Self, usize, &str) -> bool) -> Option<usize> {
        let key = match name {
            "Vec" => "std/vec",
            "Buf" => "std/str",
            _ => return None,
        };
        let &tmi = self.mod_names.get(key)?;
        (tmi != mi && self.modules[tmi].is_std && pred(self, tmi, name) && !self.hidden(mi, tmi, name)).then_some(tmi)
    }

    // Only explicit nongeneric signatures use the suggested type for recovery.
    pub(super) fn missing_generic_module(&mut self, mi: usize, name: &str, arity: usize, span: Span, (report, recover): (bool, bool)) -> Option<usize> {
        if !report { return None; }
        let hit = self.generic_qualifier(mi, name, arity);
        match hit {
            Some((alias, tmi)) => {
                let msg = format!("unknown generic type '{name}', qualify as '{alias}.{name}'");
                self.diags.error("E102", span, msg);
                recover.then_some(tmi)
            }
            None => { self.diags.error("E102", span, format!("unknown generic type '{name}'")); None }
        }
    }

    fn generic_qualifier(&self, mi: usize, name: &str, arity: usize) -> Option<(&str, usize)> {
        let mut found = None;
        for tmi in self.modules[mi].imports.iter().filter_map(|imp| imp.target) {
            if tmi == mi || self.hidden(mi, tmi, name) { continue; }
            let count = self.generic_structs[tmi].get(name).map(|t| t.type_params.len())
                .or_else(|| self.generic_enums[tmi].get(name).map(|t| t.type_params.len()));
            if count != Some(arity) { continue; }
            // A shadowed alias can still hide a competing declaration.
            if found.is_some_and(|prev| prev != tmi) { return None; }
            found = Some(tmi);
        }
        let tmi = found?;
        let alias = self.mod_aliases[mi].iter().filter_map(|(alias, &target)| {
            if target != tmi || self.lookup_member_mod(mi, alias, name) != Some(tmi) { return None; }
            // A filename-derived alias may not be spellable as a qualifier.
            let mut bytes = alias.bytes();
            (bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && matches!(crate::lexer::token::keyword_or_ident(alias), crate::lexer::TokKind::Ident(_)))
                .then_some(alias.as_str())
        }).min()?;
        Some((alias, tmi))
    }

    pub(super) fn resolve_unqual_type(&mut self, mi: usize, name: &str, span: Span, report: bool) -> Result<Option<TyId>, ()> {
        if let Some(ty) = self.resolve_local_type(mi, name) { return Ok(Some(ty)); }
        if let Some(tmi) = self.resolve_imported_mod(mi, name, span, report, Self::has_type)? {
            return Ok(self.lookup_user_type(tmi, name));
        }
        if let Some(tmi) = self.resolve_prelude_mod(mi, name, Self::has_type) {
            return Ok(self.lookup_user_type(tmi, name));
        }
        Ok(None)
    }

    pub(super) fn lookup_const_val(&mut self, mi: usize, name: &str, span: Span, report: bool) -> Result<Option<(TyId, u64, bool)>, ()> {
        if let Some(&v) = self.consts[mi].get(name) { return Ok(Some(v)); }
        if let Some(tmi) = self.resolve_imported_mod(mi, name, span, report, Self::has_const)? {
            return Ok(self.consts[tmi].get(name).copied());
        }
        Ok(None)
    }

    pub(super) fn lookup_err_alias_any(&mut self, mi: usize, name: &str, span: Span, report: bool) -> Option<Option<ErrSet>> {
        if let Some((qual, member)) = name.split_once('.') {
            if member.is_empty() || member.contains('.') { return None; }
            let Some(tmi) = self.lookup_member_mod(mi, qual, member) else {
                if report { self.diags.error("E108", span, format!("unknown module '{qual}' in error set")); }
                return Some(None);
            };
            if !self.has_err_alias(tmi, member) {
                if report { self.diags.error("E108", span, format!("module '{}' has no error alias '{member}'", self.modules[tmi].name)); }
                return Some(None);
            }
            if self.hidden(mi, tmi, member) {
                if report { self.privacy_error(tmi, member, span); }
                return Some(None);
            }
            return Some(self.err_aliases.get(&(tmi, member.to_string())).cloned());
        }
        let key = (mi, name.to_string());
        if let Some(a) = self.err_aliases.get(&key) { return Some(Some(a.clone())); }
        if self.known_aliases.contains(&key) { return Some(None); }
        match self.resolve_imported_mod(mi, name, span, report, Self::has_err_alias) {
            Ok(Some(tmi)) => Some(self.err_aliases.get(&(tmi, name.to_string())).cloned()),
            Ok(None) => None,
            Err(()) => Some(None),
        }
    }

    pub(super) fn is_const_array_expr(&self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> bool {
        match arena.get_expr(id).0 {
            Expr::Ident(n) => {
                if ctx.lookup(n).is_some() || self.lookup_implicit_field(ctx, n).is_some()
                    || self.global_map[ctx.module].contains_key(n) || self.consts[ctx.module].contains_key(n)
                { return false; }
                if self.const_array_map[ctx.module].contains_key(n) { return true; }
                matches!(self.find_imported_mod_ro(ctx.module, n, Self::has_const_array), Ok(Some(_)))
            }
            Expr::Field { base, name } => self.as_mod_prefix(arena, ctx, *base, name)
                .is_some_and(|(tmi, _)| self.const_array_map[tmi].contains_key(name)),
            _ => false,
        }
    }

    pub(super) fn check_assign_const_or_import(&mut self, ctx: &mut FnCtx, target: ExprId, name: &str, span: Span) -> Option<Result<TyId, ()>> {
        if self.const_array_map[ctx.module].contains_key(name) {
            if ctx.report { self.diags.error("E114", span, format!("cannot assign to constant '{name}'")); }
            return Some(Err(()));
        }
        if self.has_value(ctx.module, name) {
            return self.has_rejected_const(ctx.module, name).then_some(Err(()));
        }
        // During recovery, resolve the rejected name in the same import tier as other values.
        let with_rejected = !self.rejected_consts.is_empty()
            && !matches!(self.find_imported_mod_ro(ctx.module, name, Self::has_rejected_const), Ok(None));
        let pred: fn(&Self, usize, &str) -> bool = if with_rejected { Self::has_body_non_fn_value } else { Self::has_global };
        let tmi = match self.resolve_imported_mod(ctx.module, name, span, ctx.report, pred) {
            Ok(Some(tmi)) => {
                if let Some(&gid) = self.global_map[tmi].get(name) {
                    ctx.used_effects = ctx.used_effects.union(Effects::STATE);
                    if ctx.report { self.expr_res.insert(target, ExprRes::Global(gid)); }
                    return Some(Ok(self.globals[gid.0 as usize].ty));
                }
                Some(tmi)
            }
            Err(()) => return Some(Err(())),
            Ok(None) => self.find_imported_mod_ro(ctx.module, name, |s, m, n| s.has_const(m, n) || s.has_const_array(m, n)).ok().flatten(),
        }?;
        if ctx.report && !self.has_rejected_const(tmi, name) { self.diags.error("E114", span, format!("cannot assign to constant '{name}'")); }
        Some(Err(()))
    }

    pub(super) fn resolve_all_err_aliases(&mut self, arena: &Arena, modules: &[Module]) {
        if self.known_aliases.is_empty() { return; }
        let mut nodes: Vec<(usize, String, ErrSetExpr, Span)> = Vec::new();
        let mut id_of: FxMap<(usize, String), usize> = FxMap::default();
        for (mi, m) in modules.iter().enumerate() {
            for (di, d) in m.decls.iter().enumerate() {
                if !self.is_dup(mi, di) && let Decl::ErrAlias { name, expr, span, .. } = d {
                    let id = nodes.len();
                    id_of.insert((mi, name.clone()), id);
                    nodes.push((mi, name.clone(), expr.clone(), *span));
                }
            }
        }
        let n = nodes.len();
        let (mut color, mut cyclic, mut in_pos) = (vec![0u8; n], vec![false; n], vec![0usize; n]);
        let (mut stack, mut order): (Vec<(usize, usize)>, Vec<usize>) = (Vec::new(), Vec::with_capacity(n));
        for root in 0..n {
            if color[root] != 0 { continue; }
            color[root] = 1;
            in_pos[root] = 0;
            stack.push((root, 0));
            while let Some((u, ti)) = stack.last_mut() {
                let (u, cur) = (*u, *ti);
                let (mi, _, ref expr, _) = nodes[u];
                let total = expr.add.len() + expr.sub.len();
                if cur >= total {
                    stack.pop();
                    color[u] = 2;
                    order.push(u);
                    continue;
                }
                *ti += 1;
                if expr.payloads.iter().any(|x| x.0 == cur) { continue; }
                let term = if cur < expr.add.len() { &expr.add[cur] } else { &expr.sub[cur - expr.add.len()] };
                let target = self.err_alias_target(mi, term)
                    .and_then(|(tmi, alias)| id_of.get(&(tmi, alias.to_string())).copied());
                let Some(v) = target else { continue };
                match color[v] {
                    0 => { color[v] = 1; in_pos[v] = stack.len(); stack.push((v, 0)); }
                    1 => { for &(w, _) in &stack[in_pos[v]..] { cyclic[w] = true; } }
                    _ => {}
                }
            }
        }
        for (i, (mi, name, expr, span)) in nodes.iter().enumerate() {
            let mut seen: FxSet<&str> = FxSet::default();
            for (i, term) in expr.add.iter().enumerate() {
                if expr.payloads.iter().any(|x| x.0 == i) { continue; }
                if seen.insert(term) { let _ = self.lookup_err_alias_any(*mi, term, *span, true); }
            }
            for term in &expr.sub {
                if seen.insert(term) { let _ = self.lookup_err_alias_any(*mi, term, *span, true); }
            }
            if cyclic[i] {
                self.diags.error("E117", *span, format!("cyclic error alias '{name}'"));
                self.err_aliases.insert((*mi, name.clone()), ErrSet::new());
            }
        }
        for u in order {
            if cyclic[u] { continue; }
            let (mi, ref name, ref expr, span) = nodes[u];
            let set = self.resolve_err_set(arena, mi, expr, span, None, false);
            self.err_aliases.insert((mi, name.clone()), set);
        }
        for (mi, name, _, span) in &nodes {
            for tag in &self.err_aliases.get(&(*mi, name.clone())).cloned().unwrap_or_default() {
                self.register_tag_checked(tag, *span, true);
            }
        }
    }
}
