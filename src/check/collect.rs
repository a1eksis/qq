use super::fx::*;
use super::*;
pub(super) struct Checker<'a> {
    pub types: TypeArena,
    pub fns: Vec<FnSig>,
    pub fn_bodies: Vec<FnBody>,
    pub globals: Vec<GlobalInfo>,
    pub global_inferred: Vec<bool>,
    pub globals_size: u32,
    pub externs: Vec<ExternInfo>,
    pub consts: Vec<FxMap<String, (TyId, u64, bool)>>,
    pub const_untyped: Vec<FxMap<String, super::consts::ExactInt>>,
    pub const_untyped_float: Vec<FxSet<String>>,
    pub const_strs: Vec<Vec<u8>>,
    pub const_str_map: FxMap<Vec<u8>, u32>,
    pub const_arrays: Vec<ConstArrayInfo>,
    pub const_array_map: Vec<FxMap<String, u32>>,
    pub exports: reexport::Exports,
    pub sel_imports: Vec<FxMap<String, Vec<usize>>>,
    pub glob_imports: Vec<Vec<usize>>,
    pub err_aliases: FxMap<(usize, String), ErrSet>,
    pub known_aliases: FxSet<(usize, String)>,
    pub dup_decls: FxSet<(usize, usize)>,
    pub mod_names: FxMap<String, usize>,
    pub modules: &'a [Module],
    pub mod_aliases: Vec<FxMap<String, usize>>,
    pub struct_map: Vec<FxMap<String, StructId>>,
    pub enum_map: Vec<FxMap<String, EnumId>>,
    pub iface_map: Vec<FxMap<String, IfaceId>>,
    pub struct_spans: Vec<Span>,
    pub pkg_fields: FxSet<(StructId, usize)>,
    pub enum_spans: Vec<Span>,
    pub fn_map: Vec<FxMap<String, FnId>>,
    pub method_map: Vec<FxMap<String, FnId>>,
    pub enum_method_map: FxMap<(EnumId, String), FnId>,
    pub global_map: Vec<FxMap<String, GlobalId>>,
    pub extern_map: Vec<FxMap<String, ExternId>>,
    pub generic_structs: Vec<FxMap<String, GenericStructTmpl>>,
    pub generic_enums: Vec<FxMap<String, GenericEnumTmpl>>,
    pub generic_fns: Vec<FxMap<String, FnDecl>>,
    pub generic_methods: FxMap<(usize, String, String), FnDecl>,
    pub mono_structs: FxMap<MonoKey, StructId>,
    pub mono_enums: FxMap<MonoKey, EnumId>,
    pub mono_fns: FxMap<MonoKey, FnId>,
    pub mono_methods: FxMap<MethodMonoKey, FnId>,
    pub mono_enum_methods: FxMap<(EnumId, String, Vec<TyId>), FnId>,
    pub lambda_fns: FxMap<super::closure::LambdaKey, (FnId, Effects)>,
    pub owned: super::owned::Owned,
    pub erased: super::erased::Erased,
    pub fn_values: super::locals::FnValues,
    pub closure_bounds: super::closure::ClosureBounds,
    pub fn_captures: FxMap<FnId, Vec<ScopeBinding>>,
    // Capture-index view and intra-aggregate provenance retained for standalone thunk checks.
    pub closure_capture_arena: FxMap<FnId, Vec<Vec<usize>>>,
    pub closure_capture_borrows: FxMap<FnId, Vec<Vec<usize>>>,
    pub closure_capture_intra: FxMap<FnId, Vec<Option<super::safety::intra::IntraBorrow>>>,
    pub tuple_map: FxMap<Vec<TyId>, StructId>,
    pub fn_type_subst: FxMap<FnId, FxMap<String, TyId>>,
    pub pending_mono: Vec<PendingMono>,
    pub pending_iter_desugar: Vec<(StmtId, Option<FnId>, super::iter_desugar::IterRewrite)>,
    pub pending_vec_lit: Vec<(ExprId, TyId, Option<FnId>)>,
    pub callers: Vec<Vec<u32>>,
    pub callbacks: super::infer::Callbacks,
    pub eff_callees: Vec<Vec<(usize, bool, super::effects::EdgeKind)>>,
    pub type_only: FxMap<usize, Effects>,
    pub header_ends: Vec<(u32, u32)>,
    pub excluded: FxMap<FnId, ErrSet>,
    pub dirty: Vec<bool>,
    pub seen_e114: FxSet<u32>,
    pub reported_cycles: FxSet<TypeNode>,
    pub rejected_consts: FxMap<usize, FxSet<String>>,
    pub reported_gen_sigs: FxSet<(usize, String)>,
    pub mono_depth: u32,
    pub mono_limit_hit: bool,
    pub fn_mono_depth: FxMap<FnId, u16>,
    pub fn_inst_span: FxMap<FnId, Span>,
    pub cur_inst_span: Option<Span>,
    pub ty_mono_depth: FxMap<TypeNode, u16>,
    pub expr_ty: Vec<TyId>,
    pub expr_has_err: Vec<bool>,
    pub expr_err: FxMap<ExprId, ErrSet>,
    // ExprId values are dense arena indices, so this checker-only lookup needs no randomized hashing.
    pub expr_res: FxMap<ExprId, ExprRes>,
    pub call_arg_order: HashMap<ExprId, Vec<usize>>,
    pub loop_break: bool,
    pub len_sites: FxMap<usize, (Span, &'static str)>,
    pub fn_pointer_hints: FxSet<(FnId, ExprId)>,
    pub std_recv_mem_sites: FxMap<usize, ExprId>,
    pub forever_loops: FxSet<StmtId>,
    pub stmt_var_ty: HashMap<StmtId, TyId>,
    pub drops: destruction::Destructors,
    pub stmt_close: HashMap<StmtId, FnId>,
    pub stmt_with_key: HashMap<StmtId, (String, StructId)>,
    pub vtables: Vec<(IfaceId, StructId, Vec<FnId>)>,
    pub vtable_map: FxMap<(IfaceId, StructId), u32>,
    pub expr_iface_box: HashMap<ExprId, u32>,
    pub docs: HashMap<(usize, String), String>,
    pub const_arr_exprs: FxSet<ExprId>,
    pub packed_arr_exprs: FxSet<ExprId>,
    pub fn_calls_extern: FxSet<FnId>,
    pub expanded_reflect: FxSet<usize>,
    pub library_mode: bool,
    pub warn_leaks: bool, pub freestanding: bool, pub stack_limit: Option<u64>, pub legacy_safety_runs: u32,
    pub sm: &'a SourceMap, pub diags: &'a mut DiagBag,
}
pub fn check(program: Program, sm: &SourceMap, diags: &mut DiagBag) -> Checked {
    check_with_opts(program, sm, diags, CheckOpts::default())
}
pub fn check_with_opts(program: Program, sm: &SourceMap, diags: &mut DiagBag, opts: CheckOpts) -> Checked {
    let Program { mut arena, mut modules } = program;
    let nm = modules.len();
    let mut c = Checker {
        types: TypeArena::new(), fns: Vec::new(), fn_bodies: Vec::new(),
        globals: Vec::new(), global_inferred: Vec::new(), globals_size: 0, externs: Vec::new(),
        consts: vec_fx(nm), const_untyped: vec_fx(nm), const_untyped_float: vec![FxSet::default(); nm], const_strs: Vec::new(), const_str_map: FxMap::default(), const_arrays: Vec::new(), const_array_map: vec_fx(nm),
        exports: reexport::Exports::default(), sel_imports: vec_fx(nm), glob_imports: vec![Vec::new(); nm],
        err_aliases: FxMap::default(), known_aliases: FxSet::default(),
        dup_decls: FxSet::default(), mod_names: FxMap::default(), modules: &[],
        mod_aliases: vec_fx(nm), struct_map: vec_fx(nm), enum_map: vec_fx(nm), iface_map: vec_fx(nm),
        pkg_fields: FxSet::default(), struct_spans: Vec::new(), enum_spans: Vec::new(), fn_map: vec_fx(nm),
        method_map: Vec::new(), enum_method_map: FxMap::default(), global_map: vec_fx(nm), extern_map: vec_fx(nm),
        generic_structs: vec_fx(nm), generic_enums: vec_fx(nm), generic_fns: vec_fx(nm),
        generic_methods: FxMap::default(), mono_structs: FxMap::default(), mono_enums: FxMap::default(),
        mono_fns: FxMap::default(), mono_methods: FxMap::default(), mono_enum_methods: FxMap::default(), lambda_fns: FxMap::default(), fn_captures: FxMap::default(), closure_capture_arena: FxMap::default(), closure_capture_borrows: FxMap::default(), closure_capture_intra: FxMap::default(), tuple_map: FxMap::default(), fn_type_subst: FxMap::default(),
        owned: Default::default(), erased: Default::default(), fn_values: Default::default(), closure_bounds: Default::default(), header_ends: Vec::new(), excluded: FxMap::default(),
        pending_mono: Vec::new(), pending_iter_desugar: Vec::new(), pending_vec_lit: Vec::new(), callers: Vec::new(), callbacks: Default::default(), eff_callees: Vec::new(), type_only: FxMap::default(), dirty: Vec::new(),
        seen_e114: FxSet::default(), reported_cycles: FxSet::default(), reported_gen_sigs: FxSet::default(), mono_depth: 0, mono_limit_hit: false, fn_mono_depth: FxMap::default(), fn_inst_span: FxMap::default(), cur_inst_span: None, ty_mono_depth: FxMap::default(),
        rejected_consts: FxMap::default(),
        expr_ty: Vec::new(), expr_has_err: Vec::new(), expr_err: FxMap::default(),
        expr_res: FxMap::default(), call_arg_order: HashMap::new(),
        len_sites: FxMap::default(), std_recv_mem_sites: FxMap::default(),
        fn_pointer_hints: FxSet::default(),
        loop_break: false, forever_loops: FxSet::default(),
        drops: destruction::Destructors::default(),
        stmt_var_ty: HashMap::new(), stmt_close: HashMap::new(), stmt_with_key: HashMap::new(), vtables: Vec::new(),
        vtable_map: FxMap::default(), expr_iface_box: HashMap::new(), docs: HashMap::new(),
        const_arr_exprs: FxSet::default(), packed_arr_exprs: FxSet::default(), fn_calls_extern: FxSet::default(), expanded_reflect: FxSet::default(), library_mode: opts.library_mode, warn_leaks: opts.warn_leaks, freestanding: opts.freestanding, stack_limit: opts.stack_limit, legacy_safety_runs: 0, sm, diags,
    };
    c.register_modules(&mut modules);
    c.modules = &modules;
    c.register_shells(&modules);
    c.resolve_types_and_consts(&arena, &modules);
    c.resolve_all_err_aliases(&arena, &modules);
    let ntypes = c.types.structs.len() + c.types.enums.len();
    c.register_externs_globals_fns(&arena, &modules);
    c.prepare_erased();
    c.check_extern_types();
    c.validate_selective_imports(&modules);
    c.recompute_global_offsets(false);
    let (pre_s, pre_e) = (c.types.structs.len(), c.types.enums.len());
    c.dirty = vec![true; c.fns.len()];
    c.callers = vec![Vec::new(); c.fns.len()];
    c.eff_callees = vec![Vec::new(); c.fns.len()];
    c.expr_ty = vec![NO_TY; arena.exprs.len()];
    c.expr_has_err = vec![false; arena.exprs.len()];
    let mut ctx = FnCtx::default();
    if let Err(span) = c.infer_bodies(&mut arena, &mut ctx, 0) {
        c.diags.error("E116", span, "type inference did not converge, add an explicit type");
    } else {
        c.propagate_effects();
        c.recompute_global_offsets(true);
        if c.types.structs.len() > pre_s || c.types.enums.len() > pre_e {
            c.step_mono_types_from(&arena, pre_s, pre_e, true);
        }
        c.expr_err.clear();
        c.expr_has_err.fill(false);
        c.vtables.clear();
        c.vtable_map.clear();
        c.expr_res.reserve(arena.exprs.len());
        c.stmt_var_ty.reserve(arena.stmts.len() / 2);
        c.check_bodies_report(&mut arena, &mut ctx);
        if c.types.structs.len() + c.types.enums.len() > ntypes { c.check_type_cycles(); }
        if c.reported_cycles.is_empty() && opts.safety_cfg_cutover {
            c.materialize_owned(&mut arena);
            c.validate_cutover(&mut arena, &modules, &mut ctx);
        } else if c.reported_cycles.is_empty() { c.complete_drops(&mut arena, &mut ctx); }
        c.report_effects(&arena, &mut ctx);
        c.check_erased_effects(&arena);
        c.check_freestanding();
        c.check_stack_limit(&arena);
    }

    let thread_substs = c.fn_type_subst.into_iter().filter(|(f, _)| matches!(safety_util::std_short_name(&modules, c.fns[f.0 as usize].module), Some("par" | "sync"))).collect();
    Checked {
        library_mode: c.library_mode,
        types: c.types, fns: c.fns, fn_bodies: c.fn_bodies, globals: c.globals,
        globals_size: c.globals_size, externs: c.externs, consts: mod_maps_to_std(c.consts), const_strs: c.const_strs, const_arrays: c.const_arrays,
        err_aliases: fx_to_std(c.err_aliases), mod_names: fx_to_std(c.mod_names),
        exports: c.exports, mod_aliases: mod_maps_to_std(c.mod_aliases), expr_ty: ty_vec_to_std(c.expr_ty, ExprId),
        expr_err: fx_to_std(c.expr_err), expr_res: fx_to_std(c.expr_res), call_arg_order: c.call_arg_order,
        drops: c.drops, fn_values: c.fn_values, erased_bounds: c.erased.bounds,
        thread_substs,
        stmt_var_ty: c.stmt_var_ty, stmt_close: c.stmt_close, stmt_with_key: c.stmt_with_key, vtables: c.vtables,
        expr_iface_box: c.expr_iface_box, docs: c.docs, erased_generated: c.erased.generated, legacy_safety_runs: c.legacy_safety_runs,
        program: Program { arena, modules },
    }
}

impl Checker<'_> {
    pub(super) fn check_mono_limit(&mut self, args: &[TyId], span: Span, report: bool) -> bool {
        const MAX_DEPTH: u32 = 64;
        const MAX_TOTAL: usize = 8192;
        let total = self.mono_structs.len() + self.mono_enums.len() + self.mono_fns.len() + self.mono_methods.len();
        let mut budget = 512u32;
        if self.mono_depth < MAX_DEPTH && total < MAX_TOTAL && args.iter().all(|&a| self.ty_mono_ok(a, 0, &mut budget)) { return true; }
        self.emit_mono_limit(span, report);
        false
    }

    fn ty_mono_ok(&self, ty: TyId, d: u32, budget: &mut u32) -> bool {
        if d >= 64 || *budget == 0 { return false; }
        *budget -= 1;
        match self.types.get(ty) {
            Ty::Ptr { inner, .. } | Ty::Slice { inner, .. } | Ty::Array { inner, .. } | Ty::Opt(inner) => self.ty_mono_ok(*inner, d + 1, budget),
            Ty::FnPtr { params, ret } | Ty::Closure { params, ret, .. } => self.ty_mono_ok(*ret, d + 1, budget) && params.iter().all(|&p| self.ty_mono_ok(p, d + 1, budget)),
            Ty::Struct(sid) => {
                let si = &self.types.structs[sid.0 as usize];
                if si.name.starts_with("__tup$") { si.fields.iter().all(|f| self.ty_mono_ok(f.ty, d + 1, budget)) }
                else { si.generic_origin.as_ref().is_none_or(|(_, _, a)| a.iter().all(|&x| self.ty_mono_ok(x, d + 1, budget))) }
            }
            Ty::Enum(eid) => self.types.enums[eid.0 as usize].generic_origin.as_ref().is_none_or(|(_, _, a)| a.iter().all(|&x| self.ty_mono_ok(x, d + 1, budget))),
            _ => true,
        }
    }

    #[inline]
    pub(super) fn is_dup(&self, mi: usize, di: usize) -> bool {
        !self.dup_decls.is_empty() && self.dup_decls.contains(&(mi, di))
    }

    #[inline]
    pub(super) fn set_expr_err(&mut self, id: ExprId, errs: ErrSet) {
        self.expr_has_err[id.0 as usize] = true;
        self.expr_err.insert(id, errs);
    }

    #[inline]
    pub(super) fn clear_expr_err(&mut self, id: ExprId) {
        if self.expr_has_err[id.0 as usize] {
            self.expr_has_err[id.0 as usize] = false;
            self.expr_err.remove(&id);
        }
    }

    pub(super) fn register_tag_checked(&mut self, tag: &str, span: Span, report: bool) {
        if let (_, Some(prev)) = self.types.register_tag(tag) && report {
            self.diags.error("E120", span, format!("error tag '{tag}' hash-collides with '{prev}'"));
        }
    }

    pub(super) fn record_header(&mut self, id: FnId, mi: usize, f: &FnDecl) {
        let i = id.0 as usize;
        if i >= self.header_ends.len() { self.header_ends.resize(i + 1, (0, 0)); }
        self.header_ends[i] = f.header_ends;
        if let Some(set) = &f.err_set && !set.sub.is_empty() {
            let mut removed = ErrSet::new();
            for t in &set.sub {
                if let Some(Some(alias)) = self.lookup_err_alias_any(mi, t, f.span, false) {
                    for tag in &alias { removed.insert(tag.clone()); }
                } else { removed.insert(t.clone()); }
            }
            self.excluded.insert(id, removed);
        }
    }

    pub(super) fn parse_effects(&mut self, names: &[String], span: Span, report: bool) -> Effects {
        let mut out = Effects::EMPTY;
        for ename in names {
            if let Some(ef) = Effects::from_name(ename) { out = out.union(ef); }
            else if report { self.diags.error("E101", span, format!("unknown effect '{ename}'")); }
        }
        out
    }

    fn register_shells(&mut self, modules: &[Module]) {
        let mut seen: FxSet<(usize, String)> = FxSet::default();
        for (mi, m) in modules.iter().enumerate() {
            for (di, d) in m.decls.iter().enumerate() {
                let meta = match d {
                    Decl::Const { name, doc, span, .. } | Decl::Global { name, doc, span, .. }
                    | Decl::Struct { name, doc, span, .. } | Decl::Enum { name, doc, span, .. }
                    | Decl::Iface { name, doc, span, .. } | Decl::ErrAlias { name, doc, span, .. }
                    | Decl::ExternFn { name, doc, span, .. } => Some((name.clone(), doc.as_str(), *span)),
                    Decl::Fn(f) => Some((f.recv.as_ref().map_or_else(|| f.name.clone(), |r| format!("{r}.{}", f.name)), f.doc.as_str(), f.span)),
                    Decl::Test { .. } => None,
                };
                if let Some((k, doc, span)) = meta {
                    if !seen.insert((mi, k.clone())) {
                        self.diags.error("E118", span, format!("duplicate declaration '{k}'"));
                        self.dup_decls.insert((mi, di));
                        continue;
                    }
                    if !doc.is_empty() { self.docs.insert((mi, k), doc.to_string()); }
                }
                self.check_dup_decl_members(d);
                match d {
                    Decl::Struct { name, type_params, packed, opaque, span, .. } if type_params.is_empty() => {
                        let id = self.push_struct_shell(mi, name.clone(), *packed, None, *span);
                        self.types.structs[id.0 as usize].opaque = *opaque;
                    }
                    Decl::Struct { name, type_params, packed, fields, span, .. } => {
                        self.generic_structs[mi].insert(name.clone(), GenericStructTmpl {
                            packed: *packed, type_params: type_params.clone(), fields: fields.clone(), span: *span,
                        });
                    }
                    Decl::Enum { name, type_params, variants, non_exhaustive, span, .. } if type_params.is_empty() => {
                        self.push_enum_shell(mi, name.clone(), variants, *non_exhaustive, *span);
                    }
                    Decl::Enum { name, type_params, variants, non_exhaustive, span, .. } => {
                        self.generic_enums[mi].insert(name.clone(), GenericEnumTmpl {
                            non_exhaustive: *non_exhaustive, type_params: type_params.clone(), variants: variants.clone(), span: *span,
                        });
                    }
                    Decl::Iface { name, doc, .. } => {
                        let id = IfaceId(self.types.ifaces.len() as u32);
                        self.types.ifaces.push(IfaceInfo { module: mi, name: name.clone(), methods: Vec::new(), doc: doc.clone() });
                        self.iface_map[mi].insert(name.clone(), id);
                    }
                    Decl::ErrAlias { name, .. } => { self.known_aliases.insert((mi, name.clone())); }
                    _ => {}
                }
            }
        }
    }

    pub(super) fn step_types(&mut self, arena: &Arena, modules: &[Module], report: bool) -> Option<Span> {
        let mut changed = None;
        for (mi, m) in modules.iter().enumerate() {
            for (di, d) in m.decls.iter().enumerate() {
                if self.is_dup(mi, di) { continue; }
                match d {
                    Decl::Struct { name, type_params, fields, span, .. } if type_params.is_empty() => {
                        if let Some(&sid) = self.struct_map[mi].get(name) && self.layout_struct(arena, sid, mi, fields, None, report) { changed = Some(*span); }
                    }
                    Decl::Enum { name, type_params, variants, span, .. } if type_params.is_empty() => {
                        if let Some(&eid) = self.enum_map[mi].get(name) && self.layout_enum(arena, eid, mi, variants, None, report) { changed = Some(*span); }
                    }
                    Decl::Iface { name, methods, .. } => {
                        if let Some(&iid) = self.iface_map[mi].get(name) {
                            let ms = methods.iter().map(|im| IfaceMethodInfo {
                                name: im.name.clone(),
                                params: im.params.iter().map(|p| (p.name.clone(), self.resolve_type_impl(arena, mi, &p.ty, p.span, None, report))).collect(),
                                ret: im.ret.as_ref().map_or(self.types.void, |t| self.resolve_type_impl(arena, mi, t, im.span, None, report)),
                                effects: self.parse_effects(&im.effects, im.span, report),
                            }).collect();
                            self.types.ifaces[iid.0 as usize].methods = ms;
                        }
                    }
                    _ => {}
                }
            }
        }
        changed
    }

    pub(super) fn layout_struct(&mut self, arena: &Arena, sid: StructId, mi: usize, fields: &[FieldDecl], subst: Option<&FxMap<String, TyId>>, report: bool) -> bool {
        let info = &self.types.structs[sid.0 as usize];
        if info.opaque { return false; }
        let packed = info.packed;
        let (mut off, mut max_align, mut infos, mut ovf) = (0u64, 1u64, Vec::with_capacity(fields.len()), false);
        for f in fields {
            let ty = self.resolve_type_impl(arena, mi, &f.ty, f.span, subst, report);
            let fl = self.types.layout(ty);
            let fa = if packed { 1 } else { fl.align.max(1) };
            off = align_up(off, fa);
            if f.is_pkg { self.pkg_fields.insert((sid, infos.len())); }
            infos.push(StructFieldInfo { name: f.name.clone(), ty, offset: off });
            match off.checked_add(fl.size) { Some(n) if n <= MAX_TYPE_BYTES => off = n, _ => { ovf = true; off = MAX_TYPE_BYTES; } }
            max_align = max_align.max(fa);
        }
        let sz = if packed { off } else { align_up(off, max_align) };
        if report && (ovf || sz > MAX_TYPE_BYTES) {
            let s = &self.types.structs[sid.0 as usize];
            let nm = s.generic_origin.as_ref().map_or(&s.name, |(_, name, _)| name);
            self.diags.error("E117", self.struct_spans[sid.0 as usize], format!("struct '{nm}' exceeds maximum size of 1 GiB"));
        }
        let layout = Layout { size: if ovf || sz > MAX_TYPE_BYTES { 0 } else { sz }, align: max_align };
        let cur = &mut self.types.structs[sid.0 as usize];
        let changed = cur.layout != layout || cur.fields.len() != infos.len()
            || cur.fields.iter().zip(&infos).any(|(a, b)| a.ty != b.ty || a.offset != b.offset);
        (cur.fields, cur.layout) = (infos, layout);
        changed
    }

    pub(super) fn layout_enum(&mut self, arena: &Arena, eid: EnumId, mi: usize, variants: &[EnumVariant], subst: Option<&FxMap<String, TyId>>, report: bool) -> bool {
        let is_tagged = variants.iter().any(|v| !v.fields.is_empty());
        let tag_sz = if !is_tagged { 4 } else if variants.len() <= 256 { 1 } else if variants.len() <= 65536 { 2 } else { 4 };
        let (mut resolved, mut max_align) = (Vec::with_capacity(variants.len()), tag_sz);
        for v in variants {
            let mut rfs = Vec::with_capacity(v.fields.len());
            for f in &v.fields {
                let ty = self.resolve_type_impl(arena, mi, &f.ty, f.span, subst, report);
                max_align = max_align.max(self.types.layout(ty).align.max(1));
                rfs.push((f.name.clone(), ty));
            }
            resolved.push(rfs);
        }
        let (mut max_end, mut vinfos, mut ovf) = (tag_sz, Vec::with_capacity(variants.len()), false);
        for (v, rfs) in variants.iter().zip(resolved) {
            let (mut off, mut vfs) = (tag_sz, Vec::with_capacity(rfs.len()));
            for (fname, ty) in rfs {
                let fl = self.types.layout(ty);
                off = align_up(off, fl.align.max(1));
                vfs.push((fname, ty, off));
                match off.checked_add(fl.size) { Some(n) if n <= MAX_TYPE_BYTES => off = n, _ => { ovf = true; off = MAX_TYPE_BYTES; } }
            }
            if !vfs.is_empty() { max_end = max_end.max(off); }
            vinfos.push(EnumVariantInfo { name: v.name.clone(), fields: vfs });
        }
        let align = if is_tagged { max_align } else { 4 };
        let sz = if is_tagged { align_up(max_end, align) } else { 4 };
        if report && (ovf || sz > MAX_TYPE_BYTES) {
            let e = &self.types.enums[eid.0 as usize];
            let nm = e.generic_origin.as_ref().map_or(&e.name, |(_, name, _)| name);
            self.diags.error("E117", self.enum_spans[eid.0 as usize], format!("enum '{nm}' exceeds maximum size of 1 GiB"));
        }
        let layout = Layout { size: if ovf || sz > MAX_TYPE_BYTES { 4 } else { sz }, align };
        let cur = &mut self.types.enums[eid.0 as usize];
        let changed = cur.layout != layout || cur.is_tagged != is_tagged || cur.variants.len() != vinfos.len()
            || cur.variants.iter().zip(&vinfos).any(|(a, b)| a.fields.len() != b.fields.len() || a.fields.iter().zip(&b.fields).any(|(x, y)| x.1 != y.1 || x.2 != y.2));
        (cur.is_tagged, cur.variants, cur.layout) = (is_tagged, vinfos, layout);
        changed
    }

    fn register_externs_globals_fns(&mut self, arena: &Arena, modules: &[Module]) {
        for (mi, m) in modules.iter().enumerate() {
            for (di, d) in m.decls.iter().enumerate() {
                if self.is_dup(mi, di) { continue; }
                match d {
                    Decl::ExternFn { name, link_name, params, ret, effects, reqs, ens, doc, span } => {
                        let id = ExternId(self.externs.len() as u32);
                        let ps = params.iter().map(|p| (p.name.clone(), self.resolve_type_impl(arena, mi, &p.ty, p.span, None, true))).collect();
                        let rty = ret.as_ref().map_or(self.types.void, |t| self.resolve_type_impl(arena, mi, t, *span, None, true));
                        let eff = self.parse_effects(effects, *span, true);
                        self.extern_map[mi].insert(name.clone(), id);
                        self.externs.push(ExternInfo {
                            id, module: mi, name: name.clone(), link_name: link_name.clone().unwrap_or_else(|| name.clone()),
                            params: ps, ret: rty, effects: eff, reqs: reqs.clone(), ens: ens.clone(),
                            is_private: name.starts_with('_'), doc: doc.clone(), span: *span,
                        });
                    }
                    Decl::Global { name, ty, value, doc, span } => {
                        let id = GlobalId(self.globals.len() as u32);
                        let init_ty = if value.is_some() { self.types.void } else { self.types.u64_ };
                        let (gty, inf) = ty.as_ref().map_or((init_ty, true), |t| (self.resolve_type_impl(arena, mi, t, *span, None, true), false));
                        self.global_map[mi].insert(name.clone(), id);
                        self.globals.push(GlobalInfo {
                            id, module: mi, name: name.clone(), ty: gty, offset: 0, init: *value,
                            is_private: name.starts_with('_'), doc: doc.clone(), span: *span,
                        });
                        self.global_inferred.push(inf);
                    }
                    Decl::Fn(f) => {
                        self.validate_fn_decl_defaults(arena, f);
                        self.register_fn(arena, mi, f);
                    }
                    Decl::Test { name, body, span } => {
                        let id = FnId(self.fns.len() as u32);
                        self.fns.push(FnSig {
                            id, module: mi, recv: None, recv_enum: None, name: name.clone(), params: Vec::new(), defaults: Vec::new(),
                            ret: self.types.void, ret_inferred: false, fallible: true, errs_explicit: None,
                            errs: ErrSet::new(), declared_effects: Effects::ALL, inferred_effects: Effects::EMPTY,
                            is_test: true, is_private: true, is_mono: false, has_trust: false, has_arena_trust: false, trust_blocks: 0, sole_write: false, doc: String::new(), span: *span,
                        });
                        self.fn_bodies.push((id, mi, Vec::new(), Vec::new(), body.clone()));
                    }
                    _ => {}
                }
            }
        }
    }

    fn register_fn(&mut self, arena: &Arena, mi: usize, f: &FnDecl) {
        if let Some(rn) = &f.recv { self.register_method_decl(arena, mi, rn, f); return; }
        if !f.type_params.is_empty() { self.generic_fns[mi].insert(f.name.clone(), f.clone()); return; }
        let id = FnId(self.fns.len() as u32);
        let sig = self.build_fn_sig(arena, id, mi, None, f.name.clone(), f, None);
        self.fn_map[mi].insert(f.name.clone(), id);
        self.fns.push(sig);
        self.fn_bodies.push((id, mi, f.reqs.clone(), f.ens.clone(), f.body.clone()));
    }

    pub(super) fn recompute_global_offsets(&mut self, report: bool) {
        let (mut off, limit) = (0u64, i32::MAX as u64);
        for g in &mut self.globals {
            let l = self.types.layout(g.ty);
            off = align_up(off, l.align.max(1));
            g.offset = off.min(limit) as u32;
            off = off.saturating_add(l.size);
            if off > limit {
                if report { self.diags.error("E117", g.span, format!("total globals size exceeds {} bytes at '{}'", i32::MAX, g.name)); }
                off = limit;
            }
        }
        self.globals_size = align_up(off, 16).min(limit & !15) as u32;
    }
}
