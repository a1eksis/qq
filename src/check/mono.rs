use super::collect::*;
use super::fx::*;
use super::*;

fn mentions(ty: &TypeExpr, name: &str) -> bool {
    let has = |t| mentions(t, name);
    match ty {
        TypeExpr::Named(n) => n == name,
        TypeExpr::Ptr { inner, .. } | TypeExpr::Slice { inner, .. }
        | TypeExpr::Array { inner, .. } | TypeExpr::Opt(inner) => has(inner),
        TypeExpr::Generic { args, .. } | TypeExpr::Tuple(args) => args.iter().any(has),
        TypeExpr::FnPtr { params, ret } | TypeExpr::Closure { params, ret, .. } =>
            params.iter().any(has) || ret.as_deref().is_some_and(has),
        TypeExpr::Qual(..) | TypeExpr::Void => false,
    }
}

impl Checker<'_> {
    pub(super) fn flush_pending_mono(&mut self, arena: &mut Arena) {
        if self.pending_mono.is_empty() { return; }
        for pm in std::mem::take(&mut self.pending_mono) {
            let (reqs, ens, body) = (self.clone_exprs(arena, &pm.reqs, pm.mi, &pm.subst), self.clone_exprs(arena, &pm.ens, pm.mi, &pm.subst), self.clone_stmts(arena, &pm.body, pm.mi, &pm.subst));
            let defs = std::mem::take(&mut self.fns[pm.fid.0 as usize].defaults);
            if !defs.is_empty() { self.fns[pm.fid.0 as usize].defaults = defs.into_iter().map(|d| d.map(|e| self.clone_expr(arena, e, pm.mi, &pm.subst))).collect(); }
            let slot = &mut self.fn_bodies[pm.fid.0 as usize]; (slot.2, slot.3, slot.4) = (reqs, ens, body);
            self.maybe_expand_reflect(arena, pm.fid.0 as usize);
        }
        self.expr_ty.resize(arena.exprs.len(), NO_TY); self.expr_has_err.resize(arena.exprs.len(), false);
    }

    pub(super) fn step_mono_types_from(&mut self, arena: &Arena, min_s: usize, min_e: usize, report: bool) -> bool {
        if self.mono_structs.is_empty() && self.mono_enums.is_empty() { return false; }
        let mut changed = false;
        let mut slist: Vec<_> = self.mono_structs.iter().filter(|(_, v)| v.0 as usize >= min_s).map(|(k, &v)| (v, k.clone())).collect();
        slist.sort_by_key(|(id, _)| id.0);
        let prev = self.mono_depth;
        for (sid, (mi, name, args)) in slist {
            if let Some(t) = self.generic_structs[mi].get(&name).cloned() {
                self.mono_depth = u32::from(self.ty_mono_depth.get(&TypeNode::Struct(sid)).copied().unwrap_or(0));
                let s = Self::make_subst(&t.type_params, &args);
                let rep = report && self.reported_gen_sigs.insert((mi, format!("s:{}", sid.0)));
                changed |= self.layout_struct(arena, sid, mi, &t.fields, Some(&s), rep);
            }
        }
        let mut elist: Vec<_> = self.mono_enums.iter().filter(|(_, v)| v.0 as usize >= min_e).map(|(k, &v)| (v, k.clone())).collect();
        elist.sort_by_key(|(id, _)| id.0);
        for (eid, (mi, name, args)) in elist {
            if let Some(t) = self.generic_enums[mi].get(&name).cloned() {
                self.mono_depth = u32::from(self.ty_mono_depth.get(&TypeNode::Enum(eid)).copied().unwrap_or(0));
                let s = Self::make_subst(&t.type_params, &args);
                let rep = report && self.reported_gen_sigs.insert((mi, format!("e:{}", eid.0)));
                changed |= self.layout_enum(arena, eid, mi, &t.variants, Some(&s), rep);
            }
        }
        self.mono_depth = prev;
        changed
    }

    pub(super) fn make_subst(params: &[String], args: &[TyId]) -> FxMap<String, TyId> {
        params.iter().zip(args.iter().copied()).map(|(p, a)| (p.clone(), a)).collect()
    }

    pub(super) fn push_struct_shell(&mut self, mi: usize, name: String, packed: bool, origin: Option<MonoKey>, span: Span) -> StructId {
        let id = StructId(self.types.structs.len() as u32);
        self.types.structs.push(StructInfo {
            module: mi, name: name.clone(), generic_origin: origin, packed, owned_invoke: None, erased_signature: None,
            fields: Vec::new(), layout: Layout { size: 0, align: 1 },
        });
        self.struct_map[mi].insert(name, id);
        self.struct_spans.push(span);
        self.method_map.push(FxMap::default());
        id
    }

    pub(super) fn push_enum_shell(&mut self, mi: usize, name: String, variants: &[EnumVariant], non_exhaustive: bool, span: Span) -> EnumId {
        let id = EnumId(self.types.enums.len() as u32);
        let is_tagged = variants.iter().any(|v| !v.fields.is_empty());
        let vinfos = variants.iter().map(|v| EnumVariantInfo { name: v.name.clone(), fields: Vec::new() }).collect();
        self.types.enums.push(EnumInfo { module: mi, name: name.clone(), generic_origin: None, non_exhaustive, variants: vinfos, is_tagged, layout: Layout { size: 4, align: 4 } });
        self.enum_map[mi].insert(name, id);
        self.enum_spans.push(span);
        id
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_fn_sig(&mut self, arena: &Arena, id: FnId, mi: usize, recv: Option<StructId>, name: String, f: &FnDecl, subst: Option<&FxMap<String, TyId>>) -> FnSig {
        let report = subst.is_none() || self.reported_gen_sigs.insert((mi, format!("f:{}", id.0)));
        let report_errs = subst.is_none() || self.reported_gen_sigs.insert((mi, format!("a:{}:{}", f.span.file.0, f.span.start)));
        let params = f.params.iter().enumerate().map(|(i, p)| {
            let ty = self.resolve_type_mode(arena, mi, &p.ty, p.span, subst, (report, subst.is_none()));
            // Bare T slots carry their own effects unless a Box<T>-like slot fixes T.
            if subst.is_some() && matches!(self.types.get(ty), Ty::Closure { .. })
                && let TypeExpr::Named(n) = &p.ty && f.type_params.contains(n)
                && !f.params.iter().any(|p| !matches!(p.ty, TypeExpr::Named(_)) && mentions(&p.ty, n))
            {
                let shared = f.params.iter().enumerate().any(|(j, q)| i != j && p.ty == q.ty);
                let result = f.ret.as_ref().is_some_and(|r| mentions(r, n));
                self.closure_bounds.parameter(id, i, shared, result);
            }
            (FnSig::param_binding(&f.params, i), ty, p.use_fields)
        }).collect();
        let (ret, ret_inferred) = f.ret.as_ref().map_or((self.types.void, true), |t| (self.resolve_type_mode(arena, mi, t, f.span, subst, (report, subst.is_none())), false));
        self.record_header(id, mi, f);
        let errs_explicit = f.err_set.as_ref().map(|e| self.resolve_err_set(arena, mi, e, f.span, subst, report_errs));
        let (errs, declared_effects) = (errs_explicit.clone().unwrap_or_default(), self.parse_effects(&f.effects, f.span, report));
        let defaults = super::defaults::extract_param_defaults(f);
        let is_private = f.is_pkg || f.name.starts_with('_') || f.recv.as_ref().is_some_and(|n| self.modules[mi].pkg_item(n));
        FnSig { id, module: mi, recv, recv_enum: None, name, params, defaults, ret, ret_inferred, fallible: f.fallible || errs_explicit.is_some(), errs_explicit, errs, declared_effects, inferred_effects: Effects::EMPTY, is_test: false, is_private, is_mono: subst.is_some(), has_trust: false, has_arena_trust: false, trust_blocks: 0, sole_write: false, doc: f.doc.clone(), span: f.span }
    }

    pub(super) fn resolve_type_ctx(&mut self, arena: &Arena, ctx: &FnCtx, te: &TypeExpr, span: Span) -> TyId {
        let subst = (!ctx.type_subst.is_empty()).then_some(&ctx.type_subst);
        self.resolve_type_impl(arena, ctx.module, te, span, subst, ctx.report)
    }

    #[inline]
    pub(super) fn resolve_local_type(&mut self, mi: usize, name: &str) -> Option<TyId> {
        self.types.scalar_by_name(name).or_else(|| self.lookup_user_type(mi, name))
    }

    #[inline]
    pub(super) fn lookup_user_type(&mut self, mi: usize, name: &str) -> Option<TyId> {
        if let Some(&sid) = self.struct_map[mi].get(name) { return Some(self.types.intern(Ty::Struct(sid))); }
        if let Some(&eid) = self.enum_map[mi].get(name) { return Some(self.types.intern(Ty::Enum(eid))); }
        self.iface_map[mi].get(name).copied().map(|iid| self.types.intern(Ty::Iface(iid)))
    }

    pub(super) fn resolve_named_type(&mut self, mi: usize, n: &str, span: Span, subst: Option<&FxMap<String, TyId>>, report: bool) -> TyId {
        if let Some(ty) = super::reflect::parse_rf_ty(n) { return ty; }
        if let Some(s) = subst && let Some(&t) = s.get(n) { return t; }
        match self.resolve_unqual_type(mi, n, span, report) {
            Ok(Some(ty)) => ty,
            Err(()) => self.types.error,
            Ok(None) => { if report { self.diags.error("E102", span, format!("unknown type '{n}'")); } self.types.error }
        }
    }

    pub(super) fn resolve_type_impl(&mut self, arena: &Arena, mi: usize, te: &TypeExpr, span: Span, subst: Option<&FxMap<String, TyId>>, report: bool) -> TyId { self.resolve_type_mode(arena, mi, te, span, subst, (report, false)) }
    fn resolve_type_mode(&mut self, arena: &Arena, mi: usize, te: &TypeExpr, span: Span, subst: Option<&FxMap<String, TyId>>, (report, recover): (bool, bool)) -> TyId {
        match te {
            TypeExpr::Void => self.types.void,
            TypeExpr::Named(n) => self.resolve_named_type(mi, n, span, subst, report),
            TypeExpr::Qual(m, n) => {
                if let Some(tmi) = self.lookup_member_mod(mi, m, n) && let Some(ty) = self.lookup_user_type(tmi, n) {
                    let from_subst = subst.is_some_and(|s| s.values().any(|&v| v == ty));
                    if !from_subst && !n.contains('$') { self.check_privacy(mi, tmi, n, span, report); }
                    return ty;
                }
                if report { self.diags.error("E102", span, format!("unknown type '{m}.{n}'")); }
                self.types.error
            }
            TypeExpr::Generic { module, name, args } => {
                let tmi = if let Some(m) = module {
                    if let Some(t) = self.lookup_member_mod(mi, m, name) { Some(t) }
                    else { if report { self.diags.error("E102", span, format!("unknown type '{m}.{name}'")); } return self.types.error; }
                } else if self.has_generic_type(mi, name) { Some(mi) } else {
                    match self.resolve_imported_mod(mi, name, span, report, Self::has_generic_type) {
                        Ok(t) => t.or_else(|| self.resolve_prelude_mod(mi, name, Self::has_generic_type)),
                        Err(()) => return self.types.error,
                    }
                };
                let rargs: Vec<TyId> = args.iter().map(|a| self.resolve_type_mode(arena, mi, a, span, subst, (report, recover))).collect();
                let Some(tmi) = tmi.or_else(|| self.missing_generic_module(mi, name, args.len(), span, (report, recover))) else { return self.types.error; };
                if self.generic_structs[tmi].contains_key(name) {
                    self.check_privacy(mi, tmi, name, span, report);
                    self.instantiate_struct(arena, tmi, name, &rargs, span, report).map_or(self.types.error, |sid| self.types.intern(Ty::Struct(sid)))
                } else if self.generic_enums[tmi].contains_key(name) {
                    self.check_privacy(mi, tmi, name, span, report);
                    self.instantiate_enum(arena, tmi, name, &rargs, span, report).map_or(self.types.error, |eid| self.types.intern(Ty::Enum(eid)))
                } else {
                    if report { self.diags.error("E102", span, format!("unknown generic type '{name}'")); }
                    self.types.error
                }
            }
            TypeExpr::Ptr { is_const, inner } => { let it = self.resolve_type_mode(arena, mi, inner, span, subst, (report, recover)); self.types.ptr(*is_const, it) }
            TypeExpr::Slice { is_const, inner } => { let it = self.resolve_type_mode(arena, mi, inner, span, subst, (report, recover)); self.types.slice(*is_const, it) }
            TypeExpr::Opt(inner) => { let it = self.resolve_type_mode(arena, mi, inner, span, subst, (report, recover)); self.types.opt(it) }
            TypeExpr::Array { inner, len } => {
                let it = self.resolve_type_mode(arena, mi, inner, span, subst, (report, recover));
                let n = self.resolve_array_len(arena, mi, len, span, subst, report).unwrap_or(0);
                let esz = self.types.layout(it).size;
                if it != self.types.error && (n > MAX_TYPE_BYTES || esz.checked_mul(n).is_none_or(|s| s > MAX_TYPE_BYTES)) {
                    if report { self.diags.error("E117", span, "array type exceeds maximum size of 1 GiB"); }
                    return self.types.array(it, 0);
                }
                self.types.array(it, n)
            }
            TypeExpr::FnPtr { params, ret } => { let ps = params.iter().map(|p| self.resolve_type_mode(arena, mi, p, span, subst, (report, recover))).collect(); let rt = ret.as_ref().map_or(self.types.void, |r| self.resolve_type_mode(arena, mi, r, span, subst, (report, recover))); self.types.fn_ptr(ps, rt) }
            TypeExpr::Closure { params, ret, effects, owned } => {
                let ps = params.iter().map(|p| self.resolve_type_mode(arena, mi, p, span, subst, (report, recover))).collect();
                let rt = ret.as_ref().map_or(self.types.void, |r| self.resolve_type_mode(arena, mi, r, span, subst, (report, recover)));
                let ef = self.parse_effects(effects, span, report);
                let sig = self.types.closure(ps, rt, ef);
                if *owned { self.erased_type(mi, sig, span, report) } else { sig }
            }
            TypeExpr::Tuple(elems) => { let es: Vec<TyId> = elems.iter().map(|e| self.resolve_type_mode(arena, mi, e, span, subst, (report, recover))).collect(); self.intern_tuple(&es, span) }
        }
    }

    pub(super) fn pad_type_args(&mut self, name: &str, params: &[String], args: &[TyId], span: Span, report: bool) -> Vec<TyId> {
        if report && args.len() != params.len() {
            self.diags.error("E111", span, format!("'{name}' expects {} type argument(s), got {}", params.len(), args.len()));
        }
        let mut out = args.to_vec();
        out.resize(params.len(), self.types.error);
        out
    }

    pub(super) fn instantiate_struct(&mut self, arena: &Arena, tmpl_mod: usize, name: &str, args: &[TyId], span: Span, report: bool) -> Option<StructId> {
        let tmpl = self.generic_structs[tmpl_mod][name].clone();
        let args = self.pad_type_args(name, &tmpl.type_params, args, span, report);
        if !self.check_map_key(tmpl_mod, name, &args, span, report) { return None; }
        let key = (tmpl_mod, name.to_string(), args.clone());
        if let Some(&sid) = self.mono_structs.get(&key) { return Some(sid); }
        if !self.check_mono_limit(&args, span, report) { return None; }
        let mangled = self.try_mangle(name, &args, span, report)?;
        if super::mono_name::is_compact_name(&mangled)
            && (self.struct_map[tmpl_mod].contains_key(&mangled)
                || self.enum_map[tmpl_mod].contains_key(&mangled)
                || self.iface_map[tmpl_mod].contains_key(&mangled))
        {
            self.mono_error(span, report, "generic specialization name fingerprint collision");
            return None;
        }
        let sid = self.push_struct_shell(tmpl_mod, mangled, tmpl.packed, Some(key.clone()), tmpl.span);
        self.mono_structs.insert(key, sid);
        self.mono_depth += 1;
        self.ty_mono_depth.insert(TypeNode::Struct(sid), self.mono_depth as u16);
        let subst = Self::make_subst(&tmpl.type_params, &args);
        self.layout_struct(arena, sid, tmpl_mod, &tmpl.fields, Some(&subst), report);
        self.mono_depth -= 1;
        Some(sid)
    }

    pub(super) fn instantiate_enum(&mut self, arena: &Arena, tmpl_mod: usize, name: &str, args: &[TyId], span: Span, report: bool) -> Option<EnumId> {
        let tmpl = self.generic_enums[tmpl_mod][name].clone();
        let args = self.pad_type_args(name, &tmpl.type_params, args, span, report);
        let key = (tmpl_mod, name.to_string(), args.clone());
        if let Some(&eid) = self.mono_enums.get(&key) { return Some(eid); }
        if !self.check_mono_limit(&args, span, report) { return None; }
        let mangled = self.try_mangle(name, &args, span, report)?;
        if super::mono_name::is_compact_name(&mangled)
            && (self.struct_map[tmpl_mod].contains_key(&mangled)
                || self.enum_map[tmpl_mod].contains_key(&mangled)
                || self.iface_map[tmpl_mod].contains_key(&mangled))
        {
            self.mono_error(span, report, "generic specialization name fingerprint collision");
            return None;
        }
        let eid = self.push_enum_shell(tmpl_mod, mangled, &tmpl.variants, tmpl.non_exhaustive, tmpl.span);
        self.types.enums[eid.0 as usize].generic_origin = Some(key.clone());
        self.mono_enums.insert(key, eid);
        self.mono_depth += 1;
        self.ty_mono_depth.insert(TypeNode::Enum(eid), self.mono_depth as u16);
        let subst = Self::make_subst(&tmpl.type_params, &args);
        self.layout_enum(arena, eid, tmpl_mod, &tmpl.variants, Some(&subst), report);
        self.mono_depth -= 1;
        Some(eid)
    }

    pub(super) fn instantiate_fn(&mut self, arena: &Arena, tmpl_mod: usize, name: &str, args: &[TyId], span: Span, report: bool) -> Option<FnId> {
        let tmpl = self.generic_fns[tmpl_mod][name].clone();
        let args = self.pad_type_args(name, &tmpl.type_params, args, span, report);
        if !self.check_map_key(tmpl_mod, name, &args, span, report) { return None; }
        let key = (tmpl_mod, name.to_string(), args.clone());
        if let Some(&fid) = self.mono_fns.get(&key) { return Some(fid); }
        if !self.check_mono_limit(&args, span, report) { return None; }
        let mangled = self.try_mangle(name, &args, span, report)?;
        if super::mono_name::has_compact_fn_name_collision(&self.fns, tmpl_mod, None, None, &mangled) {
            self.mono_error(span, report, "generic specialization name fingerprint collision"); return None;
        }
        let subst = Self::make_subst(&tmpl.type_params, &args);
        let fid = FnId(self.fns.len() as u32);
        self.mono_fns.insert(key, fid);
        self.push_mono_fn(arena, fid, tmpl_mod, None, mangled, &tmpl, subst, span);
        Some(fid)
    }

    #[inline]
    pub(super) fn lookup_method(&mut self, arena: &Arena, sid: StructId, method_name: &str, extra_args: &[TyId], span: Span, report: bool) -> Option<FnId> {
        self.mono_limit_hit = false;
        if extra_args.is_empty() && let Some(&fid) = self.method_map[sid.0 as usize].get(method_name) { return Some(fid); }
        if self.generic_methods.is_empty() { return None; }
        self.instantiate_method(arena, sid, method_name, extra_args, span, report)
    }

    pub(super) fn instantiate_method(&mut self, arena: &Arena, sid: StructId, method_name: &str, extra_args: &[TyId], span: Span, report: bool) -> Option<FnId> {
        self.mono_limit_hit = false;
        let (tmpl_mod, tmpl_name, recv_args) = match &self.types.structs[sid.0 as usize].generic_origin {
            Some(o) => o.clone(),
            None => (self.types.structs[sid.0 as usize].module, self.types.structs[sid.0 as usize].name.clone(), Vec::new()),
        };
        let tmpl = self.generic_methods.get(&(tmpl_mod, tmpl_name.clone(), method_name.to_string()))?.clone();
        let rparams = if tmpl.recv_type_params.is_empty() && !recv_args.is_empty() {
            self.generic_structs[tmpl_mod].get(&tmpl_name).map_or_else(Vec::new, |g| g.type_params.clone())
        } else { tmpl.recv_type_params.clone() };
        let extra = self.pad_type_args(method_name, &tmpl.type_params, extra_args, span, report);
        let key = (sid, method_name.to_string(), extra.clone());
        if let Some(&fid) = self.mono_methods.get(&key) { return Some(fid); }
        if !self.check_mono_limit(&recv_args, span, report) || !self.check_mono_limit(&extra, span, report) { return None; }
        let mangled = if extra.is_empty() { method_name.to_string() } else { self.try_mangle(method_name, &extra, span, report)? };
        if super::mono_name::has_compact_fn_name_collision(&self.fns, tmpl_mod, Some(sid), None, &mangled) {
            self.mono_error(span, report, "generic specialization name fingerprint collision"); return None;
        }
        let mut subst = Self::make_subst(&rparams, &recv_args);
        subst.extend(Self::make_subst(&tmpl.type_params, &extra));
        let fid = FnId(self.fns.len() as u32);
        self.mono_methods.insert(key, fid);
        if extra.is_empty() { self.method_map[sid.0 as usize].insert(method_name.to_string(), fid); }
        self.push_mono_fn(arena, fid, tmpl_mod, Some(sid), mangled, &tmpl, subst, span);
        Some(fid)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_mono_fn(&mut self, arena: &Arena, fid: FnId, mi: usize, recv: Option<StructId>, name: String, tmpl: &FnDecl, subst: FxMap<String, TyId>, inst_span: Span) {
        self.mono_depth += 1;
        self.fn_mono_depth.insert(fid, self.mono_depth as u16);
        if let Some(sp) = self.cur_inst_span.or_else(|| (inst_span.start != 0 || inst_span.end != 0).then_some(inst_span)) { self.fn_inst_span.insert(fid, sp); }
        let sig = self.build_fn_sig(arena, fid, mi, recv, name, tmpl, Some(&subst));
        self.mono_depth -= 1;
        self.fns.push(sig);
        self.fn_bodies.push((fid, mi, Vec::new(), Vec::new(), Vec::new()));
        self.dirty.push(true);
        self.callers.push(Vec::new());
        self.eff_callees.push(Vec::new());
        self.fn_type_subst.insert(fid, subst.clone());
        self.pending_mono.push(PendingMono { fid, mi, reqs: tmpl.reqs.clone(), ens: tmpl.ens.clone(), body: tmpl.body.clone(), subst });
    }

    pub(super) fn emit_mono_limit(&mut self, span: Span, report: bool) {
        self.mono_error(span, report, "monomorphization depth limit exceeded");
    }

    pub(super) fn mono_error(&mut self, span: Span, report: bool, message: &str) {
        self.mono_limit_hit = true;
        if report && self.reported_gen_sigs.insert((usize::MAX, format!("m:{}:{}", span.file.0, span.start))) {
            self.diags.error("E020", span, message);
        }
    }

    pub(super) fn try_mangle(&self, base: &str, args: &[TyId], _span: Span, _report: bool) -> Option<String> {
        Some(super::mono_name::try_mangle(&self.types, self.modules, base, args))
    }

    pub(super) fn check_dup_decl_members(&mut self, d: &Decl) {
        let mut check = |kind: &str, items: &mut dyn Iterator<Item = (&str, Span)>, skip_wild: bool| {
            let mut seen: FxSet<&str> = FxSet::default();
            for (nm, sp) in items {
                if skip_wild && nm == "_" { continue; }
                if !nm.is_empty() && !seen.insert(nm) {
                    self.diags.error("E118", sp, format!("duplicate {kind} '{nm}'"));
                }
            }
        };
        match d {
            Decl::Struct { fields, .. } => check("field", &mut fields.iter().map(|f| (f.name.as_str(), f.span)), false),
            Decl::Enum { variants, .. } => {
                check("variant", &mut variants.iter().map(|v| (v.name.as_str(), v.span)), false);
                for v in variants { check("field", &mut v.fields.iter().map(|f| (f.name.as_str(), f.span)), false); }
            }
            Decl::Fn(f) => check("parameter", &mut f.params.iter().map(|p| (p.name.as_str(), p.span)), true),
            Decl::ExternFn { params, .. } => check("parameter", &mut params.iter().map(|p| (p.name.as_str(), p.span)), true),
            Decl::Iface { methods, .. } => {
                check("method", &mut methods.iter().map(|m| (m.name.as_str(), m.span)), false);
                for m in methods { check("parameter", &mut m.params.iter().map(|p| (p.name.as_str(), p.span)), true); }
            }
            _ => {}
        }
    }

    fn ty_to_type_expr(&self, ty: TyId, from_mod: usize) -> TypeExpr {
        let mut budget = 4096u32;
        self.ty_to_te(ty, from_mod, &mut budget)
    }

    fn ty_to_te(&self, ty: TyId, from_mod: usize, budget: &mut u32) -> TypeExpr {
        if *budget == 0 { return TypeExpr::Void; }
        *budget -= 1;
        let qual = |m: usize, n: &str| if m == from_mod { TypeExpr::Named(n.to_string()) } else { TypeExpr::Named(format!("__rf${}", ty.0)) };
        match self.types.get(ty) {
            Ty::Void | Ty::Error => TypeExpr::Void,
            Ty::Bool => TypeExpr::Named("bool".into()),
            Ty::Int { bits, signed: false } => TypeExpr::Named(format!("u{bits}")),
            Ty::Int { bits, signed: true } => TypeExpr::Named(format!("i{bits}")),
            Ty::Float { bits } => TypeExpr::Named(format!("f{bits}")),
            Ty::Str => TypeExpr::Named("str".into()),
            Ty::Bytes => TypeExpr::Named("bytes".into()),
            Ty::Ptr { is_const, inner } => TypeExpr::Ptr { is_const: *is_const, inner: Box::new(self.ty_to_te(*inner, from_mod, budget)) },
            Ty::Slice { is_const, inner } => TypeExpr::Slice { is_const: *is_const, inner: Box::new(self.ty_to_te(*inner, from_mod, budget)) },
            Ty::Array { inner, len } => TypeExpr::Array { inner: Box::new(self.ty_to_te(*inner, from_mod, budget)), len: ArrayLen::Lit(*len) },
            Ty::Opt(inner) => TypeExpr::Opt(Box::new(self.ty_to_te(*inner, from_mod, budget))),
            Ty::Struct(sid) => {
                let si = &self.types.structs[sid.0 as usize];
                if si.name.starts_with("__tup$") {
                    TypeExpr::Tuple(si.fields.iter().map(|f| self.ty_to_te(f.ty, from_mod, budget)).collect())
                } else { qual(si.module, &si.name) }
            }
            Ty::Enum(eid) => { let ei = &self.types.enums[eid.0 as usize]; qual(ei.module, &ei.name) }
            Ty::Iface(iid) => { let ii = &self.types.ifaces[iid.0 as usize]; qual(ii.module, &ii.name) }
            Ty::FnPtr { params, ret } => TypeExpr::FnPtr { params: params.iter().map(|&p| self.ty_to_te(p, from_mod, budget)).collect(), ret: (*ret != self.types.void).then(|| Box::new(self.ty_to_te(*ret, from_mod, budget))) },
            Ty::Closure { params, ret, effects } => TypeExpr::Closure { owned: false, params: params.iter().map(|&p| self.ty_to_te(p, from_mod, budget)).collect(), ret: (*ret != self.types.void).then(|| Box::new(self.ty_to_te(*ret, from_mod, budget))), effects: effects.names().into_iter().map(String::from).collect() },
        }
    }

    fn subst_te(&self, te: &TypeExpr, mi: usize, s: &FxMap<String, TyId>) -> TypeExpr {
        match te {
            TypeExpr::Named(n) => s.get(n).map_or_else(|| TypeExpr::Named(n.clone()), |&t| self.ty_to_type_expr(t, mi)),
            TypeExpr::Qual(m, n) => TypeExpr::Qual(m.clone(), n.clone()),
            TypeExpr::Generic { module, name, args } => TypeExpr::Generic { module: module.clone(), name: name.clone(), args: args.iter().map(|a| self.subst_te(a, mi, s)).collect() },
            TypeExpr::Ptr { is_const, inner } => TypeExpr::Ptr { is_const: *is_const, inner: Box::new(self.subst_te(inner, mi, s)) },
            TypeExpr::Slice { is_const, inner } => TypeExpr::Slice { is_const: *is_const, inner: Box::new(self.subst_te(inner, mi, s)) },
            TypeExpr::Array { inner, len } => TypeExpr::Array { inner: Box::new(self.subst_te(inner, mi, s)), len: len.clone() },
            TypeExpr::Opt(i) => TypeExpr::Opt(Box::new(self.subst_te(i, mi, s))),
            TypeExpr::FnPtr { params, ret } => TypeExpr::FnPtr { params: params.iter().map(|p| self.subst_te(p, mi, s)).collect(), ret: ret.as_ref().map(|r| Box::new(self.subst_te(r, mi, s))) },
            TypeExpr::Closure { params, ret, effects, owned } => TypeExpr::Closure { owned: *owned, params: params.iter().map(|p| self.subst_te(p, mi, s)).collect(), ret: ret.as_ref().map(|r| Box::new(self.subst_te(r, mi, s))), effects: effects.clone() },
            TypeExpr::Tuple(es) => TypeExpr::Tuple(es.iter().map(|e| self.subst_te(e, mi, s)).collect()),
            TypeExpr::Void => TypeExpr::Void,
        }
    }

    fn clone_stmts(&self, a: &mut Arena, ids: &[StmtId], mi: usize, s: &FxMap<String, TyId>) -> Vec<StmtId> { ids.iter().map(|&id| self.clone_stmt(a, id, mi, s)).collect() }
    fn clone_exprs(&self, a: &mut Arena, ids: &[ExprId], mi: usize, s: &FxMap<String, TyId>) -> Vec<ExprId> { ids.iter().map(|&id| self.clone_expr(a, id, mi, s)).collect() }
    fn clone_arms(&self, a: &mut Arena, arms: &[MatchArm], mi: usize, s: &FxMap<String, TyId>) -> Vec<MatchArm> { arms.iter().map(|x| MatchArm { pat: x.pat.clone(), body: self.clone_stmts(a, &x.body, mi, s), span: x.span }).collect() }
    fn clone_elifs(&self, a: &mut Arena, elifs: Vec<(Option<String>, ExprId, Vec<StmtId>)>, mi: usize, s: &FxMap<String, TyId>) -> Vec<(Option<String>, ExprId, Vec<StmtId>)> {
        elifs.into_iter().map(|(b, c, bd)| (b, self.clone_expr(a, c, mi, s), self.clone_stmts(a, &bd, mi, s))).collect()
    }

    fn clone_stmt(&self, a: &mut Arena, id: StmtId, mi: usize, s: &FxMap<String, TyId>) -> StmtId {
        let (st, span) = (a.get_stmt(id).0.clone(), a.get_stmt(id).1);
        let ns = match st {
            Stmt::Assign { target, op, value } => Stmt::Assign { target: self.clone_expr(a, target, mi, s), op, value: self.clone_expr(a, value, mi, s) },
            Stmt::IncDec { target, inc } => Stmt::IncDec { target: self.clone_expr(a, target, mi, s), inc },
            Stmt::DeclVar { name, ty, value } => Stmt::DeclVar { name, ty: ty.map(|t| self.subst_te(&t, mi, s)), value: value.map(|v| self.clone_expr(a, v, mi, s)) },
            Stmt::Expr(e) => Stmt::Expr(self.clone_expr(a, e, mi, s)),
            Stmt::Return(v) => Stmt::Return(v.map(|e| self.clone_expr(a, e, mi, s))),
            Stmt::Guard { cond, action } => Stmt::Guard { cond: self.clone_expr(a, cond, mi, s), action: match action { GuardAction::Return(v) => GuardAction::Return(v.map(|e| self.clone_expr(a, e, mi, s))), o => o } },
            Stmt::If { cond_bind, cond, then_body, elifs, else_body } => Stmt::If { cond_bind, cond: self.clone_expr(a, cond, mi, s), then_body: self.clone_stmts(a, &then_body, mi, s), elifs: self.clone_elifs(a, elifs, mi, s), else_body: self.clone_stmts(a, &else_body, mi, s) },
            Stmt::While { bind, cond, invs, body } => Stmt::While { bind, cond: self.clone_expr(a, cond, mi, s), invs: self.clone_exprs(a, &invs, mi, s), body: self.clone_stmts(a, &body, mi, s) },
            Stmt::ForRange { var, start, end, inclusive, filter, invs, body } => Stmt::ForRange {
                var, start: self.clone_expr(a, start, mi, s), end: self.clone_expr(a, end, mi, s), inclusive,
                filter: filter.map(|f| self.clone_expr(a, f, mi, s)),
                invs: self.clone_exprs(a, &invs, mi, s), body: self.clone_stmts(a, &body, mi, s),
            },
            Stmt::ForIter { idx_var, var, iter, filter, invs, body } => Stmt::ForIter { idx_var, var, iter: self.clone_expr(a, iter, mi, s), filter: filter.map(|f| self.clone_expr(a, f, mi, s)), invs: self.clone_exprs(a, &invs, mi, s), body: self.clone_stmts(a, &body, mi, s) },
            Stmt::Match { scrut, arms } => Stmt::Match { scrut: self.clone_expr(a, scrut, mi, s), arms: self.clone_arms(a, &arms, mi, s) },
            Stmt::Defer(body) => Stmt::Defer(self.clone_stmts(a, &body, mi, s)),
            Stmt::Trust { is_arena, body } => Stmt::Trust { is_arena, body: self.clone_stmts(a, &body, mi, s) },
            Stmt::With(e) => Stmt::With(self.clone_expr(a, e, mi, s)),
            Stmt::UseBind { name, value } => Stmt::UseBind { name, value: self.clone_expr(a, value, mi, s) },
            Stmt::Unpack { names, value, shadow } => Stmt::Unpack { names, value: self.clone_expr(a, value, mi, s), shadow },
            other @ (Stmt::Fail(_) | Stmt::Break | Stmt::Continue) => other,
        };
        let sid = a.stmt(ns, span);
        if let Some(&e) = a.fail_payloads.get(&id) { let v = self.clone_expr(a, e, mi, s); a.fail_payloads.insert(sid, v); }
        sid
    }

    fn clone_expr(&self, a: &mut Arena, id: ExprId, mi: usize, s: &FxMap<String, TyId>) -> ExprId {
        let (e, span) = (a.get_expr(id).0.clone(), a.get_expr(id).1);
        let ne = match e {
            Expr::ArrayLit(es) => Expr::ArrayLit(self.clone_exprs(a, &es, mi, s)),
            Expr::FStr(ps) => Expr::FStr(ps.into_iter().map(|p| match p { FPart::Lit(b) => FPart::Lit(b), FPart::Expr(e, sp) => FPart::Expr(self.clone_expr(a, e, mi, s), sp) }).collect()),
            Expr::Unary { op, inner } => Expr::Unary { op, inner: self.clone_expr(a, inner, mi, s) },
            Expr::Binary { op, lhs, rhs } => Expr::Binary { op, lhs: self.clone_expr(a, lhs, mi, s), rhs: self.clone_expr(a, rhs, mi, s) },
            Expr::ChainedCmp { vals, ops } => Expr::ChainedCmp { vals: self.clone_exprs(a, &vals, mi, s), ops },
            Expr::InList { val, items } => Expr::InList { val: self.clone_expr(a, val, mi, s), items: self.clone_exprs(a, &items, mi, s) },
            Expr::Call { callee, type_args, args } => Expr::Call {
                callee: self.clone_expr(a, callee, mi, s),
                type_args: type_args.iter().map(|t| self.subst_te(t, mi, s)).collect(),
                args: args.into_iter().map(|x| CallArg { name: x.name, value: self.clone_expr(a, x.value, mi, s) }).collect(),
            },
            Expr::Field { base, name } => Expr::Field { base: self.clone_expr(a, base, mi, s), name },
            Expr::Index { base, idx, checked } => Expr::Index { base: self.clone_expr(a, base, mi, s), idx: self.clone_expr(a, idx, mi, s), checked },
            Expr::Slice { base, start, end } => Expr::Slice { base: self.clone_expr(a, base, mi, s), start: start.map(|x| self.clone_expr(a, x, mi, s)), end: end.map(|x| self.clone_expr(a, x, mi, s)) },
            Expr::Cast { ty, inner } => Expr::Cast { ty: self.subst_te(&ty, mi, s), inner: self.clone_expr(a, inner, mi, s) },
            Expr::StructLit { ty, fields } => Expr::StructLit { ty: ty.as_ref().map(|t| self.subst_te(t, mi, s)), fields: fields.into_iter().map(|f| LitField { value: self.clone_expr(a, f.value, mi, s), ..f }).collect() },
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } => Expr::IfExpr { cond_bind, cond: self.clone_expr(a, cond, mi, s), then_body: self.clone_stmts(a, &then_body, mi, s), elifs: self.clone_elifs(a, elifs, mi, s), else_body: self.clone_stmts(a, &else_body, mi, s) },
            Expr::MatchExpr { scrut, arms } => Expr::MatchExpr { scrut: self.clone_expr(a, scrut, mi, s), arms: self.clone_arms(a, &arms, mi, s) },
            Expr::Trust { is_arena, body } => Expr::Trust { is_arena, body: self.clone_stmts(a, &body, mi, s) },
            Expr::Try(i) => Expr::Try(self.clone_expr(a, i, mi, s)),
            Expr::Catch { inner, arms, propagate } => Expr::Catch { inner: self.clone_expr(a, inner, mi, s), arms: arms.into_iter().map(|x| CatchArm { tags: x.tags, is_payload: x.is_payload, bind: x.bind, body: self.clone_stmts(a, &x.body, mi, s) }).collect(), propagate },
            Expr::Coalesce { lhs, rhs } => Expr::Coalesce { lhs: self.clone_expr(a, lhs, mi, s), rhs: self.clone_expr(a, rhs, mi, s) },
            Expr::AddrOf(i) => Expr::AddrOf(self.clone_expr(a, i, mi, s)),
            Expr::Deref(i) => Expr::Deref(self.clone_expr(a, i, mi, s)),
            Expr::GenericRef { base, type_args } => Expr::GenericRef {
                base: self.clone_expr(a, base, mi, s),
                type_args: type_args.iter().map(|t| self.subst_te(t, mi, s)).collect(),
            },
            Expr::Lambda { params, body, move_captures } => Expr::Lambda {
                move_captures,
                params: params.into_iter().map(|p| LambdaParam { name: p.name, ty: p.ty.map(|t| self.subst_te(&t, mi, s)), span: p.span }).collect(),
                body: self.clone_stmts(a, &body, mi, s),
            },
            lit => lit,
        };
        a.expr(ne, span)
    }
}
