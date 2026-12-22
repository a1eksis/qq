use super::collect::*;
use super::fx::*;
use super::*;

pub(super) struct CallSite<'b> {
    pub(super) arena: &'b Arena,
    pub(super) id: ExprId,
    pub(super) callee: ExprId,
    pub(super) type_args: &'b [TypeExpr],
    pub(super) args: &'b [CallArg],
    pub(super) expected: Option<TyId>,
    pub(super) literal_hint: bool,
    pub(super) span: Span,
}

#[derive(Clone, Copy)]
pub(super) struct ClosureArg {
    pub slot: usize,
    shared: bool,
    pub bound: Option<TyId>,
    pub returned: Option<ExprId>,
}

#[derive(Clone, Copy)]
enum ParamList { Fn(FnId), Extern(ExternId), Enum(EnumId, usize), Iface(IfaceId, usize) }

impl Checker<'_> {
    pub(super) fn check_call(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, expected: Option<TyId>, literal_hint: bool) -> TyId {
        let (Expr::Call { callee, type_args, args }, span) = arena.get_expr(id) else { unreachable!() };
        let call = CallSite { arena, id, callee: *callee, type_args, args, expected, literal_hint, span };
        let ty = match arena.get_expr(*callee).0 {
            Expr::Ident(n) => self.check_ident_call(ctx, n, &call),
            Expr::DotIdent(vname) => {
                let exp_in = self.unwrap_exp(expected);
                if let Some((eid, idx)) = self.resolve_dot_variant(ctx.module, vname, exp_in) { return self.check_enum_ctor(ctx, eid, idx, &call); }
                if ctx.report { self.suggest_dot(arena.get_expr(*callee).1, vname, exp_in); }
                self.check_args_untyped(ctx, &call)
            }
            Expr::Field { base, name } => self.check_field_call(ctx, *base, name, &call),
            Expr::GenericRef { base, type_args } => {
                let Some(fid) = self.resolve_generic_ref(arena, ctx, *callee, *base, type_args) else { return self.check_args_untyped(ctx, &call) };
                self.finish_direct_call(ctx, fid, &CallSite { type_args, ..call })
            }
            _ => {
                let ct = self.check_expr_inner(arena, ctx, *callee, None, MODE_CALLEE);
                self.check_fn_ptr_call(ctx, ct, &call)
            }
        };
        if args.len() > 1 || (!args.is_empty() && matches!(arena.get_expr(*callee).0, Expr::Field { .. })) {
            self.guard_call_temps(ctx, &call);
        }
        ty
    }

    fn try_mod_call(&mut self, ctx: &mut FnCtx, tmi: usize, name: &str, call: &CallSite<'_>) -> Option<TyId> {
        if let Some(&fid) = self.fn_map[tmi].get(name) {
            self.non_generic(ctx, call);
            self.check_privacy(ctx.module, tmi, name, call.span, ctx.report);
            return Some(self.finish_direct_call(ctx, fid, call));
        }
        if !self.generic_fns[tmi].is_empty() && self.generic_fns[tmi].contains_key(name) {
            self.check_privacy(ctx.module, tmi, name, call.span, ctx.report);
            return Some(self.check_generic_fn_call(ctx, tmi, name, call));
        }
        if let Some(&eid) = self.extern_map[tmi].get(name) {
            self.non_generic(ctx, call);
            self.check_privacy(ctx.module, tmi, name, call.span, ctx.report);
            if ctx.report {
                self.expr_res.insert(call.callee, ExprRes::ExternFn(eid));
                self.expr_res.insert(call.id, ExprRes::ExternFn(eid));
            }
            return Some(self.finish_extern_call(ctx, eid, call));
        }
        if let Some(&gid) = self.global_map[tmi].get(name) {
            self.check_privacy(ctx.module, tmi, name, call.span, ctx.report);
            let gt = self.global_ty(ctx, gid);
            ctx.used_effects = ctx.used_effects.union(Effects::STATE);
            if ctx.report { self.expr_res.insert(call.callee, ExprRes::Global(gid)); }
            self.expr_ty[call.callee.0 as usize] = gt;
            return Some(self.check_fn_ptr_call(ctx, gt, call));
        }
        None
    }

    fn check_ident_call(&mut self, ctx: &mut FnCtx, name: &str, call: &CallSite<'_>) -> TyId {
        if let Some(lt) = ctx.lookup(name) {
            if ctx.report { self.expr_res.insert(call.callee, ExprRes::Local(name.to_string())); }
            self.expr_ty[call.callee.0 as usize] = lt;
            return self.check_fn_ptr_call(ctx, lt, call);
        }
        if let Some((ci, lt, is_s)) = ctx.lookup_capture(name) {
            if ctx.report { self.expr_res.insert(call.callee, ExprRes::Capture(ci, is_s)); }
            self.expr_ty[call.callee.0 as usize] = lt;
            return self.check_fn_ptr_call(ctx, lt, call);
        }
        if let Some(im) = self.lookup_implicit_field(ctx, name) {
            let ft = self.implicit_field_ty(im);
            if self.callable_field(ft) || matches!(im, ImplicitField::SelfField(s, _) if self.types.owned_invoke(s).is_some()) {
                self.check_implicit_std_ptr(ctx, im, ft);
                if ctx.report { self.expr_res.insert(call.callee, self.implicit_to_res(ctx, im)); }
                self.expr_ty[call.callee.0 as usize] = ft;
                return self.check_fn_ptr_call(ctx, ft, call);
            }
        }
        if let Some(sid) = ctx.recv && let Some(rt) = self.try_method_call(ctx, None, sid, name, call) { return rt; }
        if let Some(eid) = ctx.recv_enum && let Some(rt) = self.try_enum_method_call(ctx, None, eid, name, call) { return rt; }
        if let Some(rt) = self.try_mod_call(ctx, ctx.module, name, call) { return rt; }
        match self.resolve_imported_mod(ctx.module, name, call.span, ctx.report, Self::has_callable) {
            Ok(Some(tmi)) => if let Some(rt) = self.try_mod_call(ctx, tmi, name, call) { return rt; },
            Err(()) => { return self.check_args_untyped(ctx, call); }
            Ok(None) => {}
        }
        if !ctx.type_subst.is_empty() && let Some(&ty) = ctx.type_subst.get(name) {
            return self.check_builtin_call(ctx, Builtin::Cast(ty), name, call);
        }
        if let Some(b) = self.resolve_builtin(name) { return self.check_builtin_call(ctx, b, name, call); }
        if ctx.report { self.suggest_name(ctx, call.arena.get_expr(call.callee).1, name, None, true); }
        self.check_args_untyped(ctx, call)
    }

    fn check_field_call(&mut self, ctx: &mut FnCtx, base: ExprId, name: &str, call: &CallSite<'_>) -> TyId {
        let prev_d = self.diags.items.len();
        if let Some((eid, idx)) = self.resolve_enum_field_base(call.arena, ctx, base, name, call.arena.get_expr(call.callee).1) {
            return self.check_enum_ctor(ctx, eid, idx, call);
        }
        if let Some((tmi, en)) = self.resolve_generic_enum_base(call.arena, ctx, base, call.span) {
            return self.check_generic_enum_ctor(ctx, tmi, en, name, call);
        }
        if self.diags.items.len() != prev_d { return self.check_args_untyped(ctx, call); }
        if let Some((tmi, _)) = self.as_mod_prefix(call.arena, ctx, base) {
            if let Some(rt) = self.try_mod_call(ctx, tmi, name, call) { return rt; }
            if ctx.report { self.suggest_name(ctx, call.arena.get_expr(call.callee).1, name, Some(tmi), true); }
            return self.check_args_untyped(ctx, call);
        }
        let bt = self.check_expr(call.arena, ctx, base, None);
        if let Ty::Iface(iid) = *self.types.get(bt)
            && let Some(midx) = self.types.ifaces[iid.0 as usize].method_index(name)
        {
            self.non_generic(ctx, call);
            let (imod, ieff, iret) = {
                let ii = &self.types.ifaces[iid.0 as usize];
                (ii.module, ii.methods[midx].effects, ii.methods[midx].ret)
            };
            if ctx.report && ctx.module != imod && name.starts_with('_') { self.privacy_error(imod, name, call.span); }
            self.check_std_field_write(call.arena, ctx, base);
            ctx.used_effects = ctx.used_effects.union(ieff);
            if ctx.report {
                let res = ExprRes::IfaceCall { recv: base, iface: iid, method: midx };
                self.expr_res.insert(call.callee, res.clone());
                self.expr_res.insert(call.id, res);
            }
            self.check_named_args(ctx, ParamList::Iface(iid, midx), call);
            return iret;
        }
        if let Some((sid, _)) = self.types.source_record(bt) {
            let field = self.types.structs[sid.0 as usize].field_index(name).map(|i| (i, self.types.structs[sid.0 as usize].fields[i].ty));
            if let Some((i, ft)) = field && self.callable_field(ft) {
                self.check_std_ptr_field(ctx, sid, ft);
                if ctx.report { self.expr_res.insert(call.callee, ExprRes::FieldAccess(sid, i)); }
                self.expr_ty[call.callee.0 as usize] = ft;
                return self.check_fn_ptr_call(ctx, ft, call);
            }
            if let Some(rt) = self.try_method_call(ctx, Some(base), sid, name, call) { return rt; }
            if let Some((_, ft)) = field { return self.check_fn_ptr_call(ctx, ft, call); }
        }
        if let Some((eid, _)) = self.types.enum_id_of(bt) && let Some(rt) = self.try_enum_method_call(ctx, Some(base), eid, name, call) { return rt; }
        if ctx.report && bt != self.types.error {
            self.suggest_member(ctx, call.arena.get_expr(call.callee).1, bt, name, true);
        }
        self.check_args_untyped(ctx, call);
        self.failed_projection(ctx, bt)
    }

    fn resolve_generic_enum_base<'a>(&mut self, arena: &'a Arena, ctx: &FnCtx, base: ExprId, span: Span) -> Option<(usize, &'a str)> {
        match arena.get_expr(base).0 {
            Expr::Ident(en) if !self.is_value_ident(ctx, en) => {
                if self.generic_enums[ctx.module].contains_key(en) { Some((ctx.module, en.as_str())) }
                else { self.resolve_imported_mod(ctx.module, en, span, ctx.report, Self::has_generic_enum).ok()?.map(|t| (t, en.as_str())) }
            }
            Expr::Field { base: mb, name: en } => {
                let (tmi, _) = self.as_mod_prefix(arena, ctx, *mb)?;
                if !self.generic_enums[tmi].contains_key(en) { return None; }
                if !self.check_privacy(ctx.module, tmi, en, span, ctx.report) { return None; }
                Some((tmi, en.as_str()))
            }
            _ => None,
        }
    }

    fn try_method_call(&mut self, ctx: &mut FnCtx, recv: Option<ExprId>, sid: StructId, name: &str, call: &CallSite<'_>) -> Option<TyId> {
        let fid = if call.type_args.is_empty() && let Some(&fid) = self.method_map[sid.0 as usize].get(name) {
            fid
        } else if !call.type_args.is_empty() {
            let extra: Vec<TyId> = call.type_args.iter().map(|te| self.resolve_type_ctx(call.arena, ctx, te, call.span)).collect();
            match self.lookup_method(call.arena, sid, name, &extra, call.span, ctx.report) { Some(f) => f, None => return self.mono_limit_hit.then(|| self.check_args_untyped(ctx, call)) }
        } else {
            if self.generic_methods.is_empty() { return None; }
            let (tmod, tname, rargs) = match &self.types.structs[sid.0 as usize].generic_origin {
                Some(o) => o.clone(),
                None => (self.types.structs[sid.0 as usize].module, self.types.structs[sid.0 as usize].name.clone(), Vec::new()),
            };
            let tmpl = self.generic_methods.get(&(tmod, tname.clone(), name.to_string()))?.clone();
            let inferred = if tmpl.type_params.is_empty() { Some(Vec::new()) } else {
                let rps = if tmpl.recv_type_params.is_empty() && !rargs.is_empty() { self.generic_structs[tmod].get(&tname).map_or_else(Vec::new, |g| g.type_params.clone()) } else { tmpl.recv_type_params.clone() };
                let mut preset = Self::make_subst(&rps, &rargs);
                self.infer_call_targs(ctx, &tmpl.type_params, (tmod, &tmpl.params), call, tmpl.ret.as_ref(), &mut preset)
            };
            let Some(inferred) = inferred else { return Some(self.types.void); };
            match self.instantiate_method(call.arena, sid, name, &inferred, call.span, ctx.report) { Some(f) => f, None => return self.mono_limit_hit.then(|| self.check_args_untyped(ctx, call)) }
        };
        self.check_method_privacy(ctx.module, fid, name, call.span, ctx.report);
        if let Some(r) = recv { self.retire_local_fn(call.arena, ctx, r); self.check_std_field_write(call.arena, ctx, r); }
        if let Some(rt) = self.try_push_fstr(ctx, recv, sid, fid, name, call) { return Some(rt); }
        if ctx.report {
            let res = recv.map_or(ExprRes::Fn(fid), |r| ExprRes::MethodCall { recv: r, func: fid });
            self.expr_res.insert(call.callee, res.clone());
            self.expr_res.insert(call.id, res);
        }
        Some(self.finish_fn_call(ctx, fid, call))
    }

    fn check_generic_fn_call(&mut self, ctx: &mut FnCtx, tmod: usize, name: &str, call: &CallSite<'_>) -> TyId {
        let tmpl = self.generic_fns[tmod][name].clone();
        let mut map = FxMap::default();
        let Some(targs) = self.infer_call_targs(ctx, &tmpl.type_params, (tmod, &tmpl.params), call, tmpl.ret.as_ref(), &mut map)
            else { self.note_void_call(ctx, call, &tmpl); return self.types.void; };
        let Some(fid) = self.instantiate_fn(call.arena, tmod, name, &targs, call.span, ctx.report) else { return self.check_args_untyped(ctx, call); };
        self.finish_direct_call(ctx, fid, call)
    }

    fn finish_direct_call(&mut self, ctx: &mut FnCtx, fid: FnId, call: &CallSite<'_>) -> TyId {
        if ctx.report {
            self.expr_res.insert(call.callee, ExprRes::Fn(fid));
            self.expr_res.insert(call.id, ExprRes::Fn(fid));
        }
        self.finish_fn_call(ctx, fid, call)
    }

    fn check_generic_enum_ctor(&mut self, ctx: &mut FnCtx, tmod: usize, ename: &str, vname: &str, call: &CallSite<'_>) -> TyId {
        let tmpl = self.generic_enums[tmod][ename].clone();
        let Some(vidx) = tmpl.variants.iter().position(|v| v.name == vname) else {
            if ctx.report { self.suggest_ctor(call.arena.get_expr(call.callee).1, vname, &tmpl.variants); }
            return self.check_args_untyped(ctx, call);
        };
        if call.type_args.is_empty() && let Some(t) = self.unwrap_exp(call.expected)
            && let Ty::Enum(eid) = *self.types.get(t)
            && let Some((m, n, _)) = &self.types.enums[eid.0 as usize].generic_origin
            && *m == tmod && n == ename
        {
            return self.check_enum_ctor(ctx, eid, vidx, call);
        }
        let vparams: Vec<Param> = tmpl.variants[vidx].fields.iter().map(|f| Param { name: f.name.clone(), ty: f.ty.clone(), use_fields: false, default: None, span: f.span }).collect();
        let mut map = FxMap::default();
        let Some(targs) = self.infer_call_targs(ctx, &tmpl.type_params, (tmod, &vparams), call, None, &mut map)
            else { return self.types.void; };
        let Some(eid) = self.instantiate_enum(call.arena, tmod, ename, &targs, call.span, ctx.report) else { return self.check_args_untyped(ctx, call); };
        self.check_enum_ctor(ctx, eid, vidx, call)
    }

    fn check_enum_ctor(&mut self, ctx: &mut FnCtx, eid: EnumId, vidx: usize, call: &CallSite<'_>) -> TyId {
        self.check_named_args(ctx, ParamList::Enum(eid, vidx), call);
        if ctx.report {
            let empty = self.types.enums[eid.0 as usize].variants[vidx].fields.is_empty();
            let res = if empty { ExprRes::EnumVal(eid, vidx as u32) } else { ExprRes::EnumConstruct(eid, vidx as u32) };
            self.expr_res.insert(call.id, res);
        }
        self.types.intern(Ty::Enum(eid))
    }

    pub(super) fn finish_fn_call(&mut self, ctx: &mut FnCtx, fid: FnId, call: &CallSite<'_>) -> TyId {
        self.apply_site_call(ctx, fid, call);
        if matches!(self.types.get(self.fns[fid.0 as usize].ret), Ty::Closure { .. }) { self.closure_bounds.reset_value(call.id); }
        self.check_named_args(ctx, ParamList::Fn(fid), call);
        let s = &self.fns[fid.0 as usize];
        let ret = s.ret;
        // A declared '!' with no inferred tags still has a fallible ABI (err:"*").
        if s.fallible || !s.errs.is_empty() { self.set_expr_err(call.id, s.errs.clone()); }
        ret
    }

    fn finish_extern_call(&mut self, ctx: &mut FnCtx, eid: ExternId, call: &CallSite<'_>) -> TyId {
        self.check_named_args(ctx, ParamList::Extern(eid), call);
        let ext = &self.externs[eid.0 as usize];
        if ctx.report { if let Some(f) = ctx.fn_id { self.fn_calls_extern.insert(f); } else { ctx.called_extern = true; } }
        ctx.used_effects = ctx.used_effects.union(ext.effects).union(Effects::MEM);
        ext.ret
    }

    fn check_fn_ptr_call(&mut self, ctx: &mut FnCtx, callee_ty: TyId, call: &CallSite<'_>) -> TyId {
        if let Some(ret) = self.owned_call(ctx, callee_ty, call) { return ret; }
        if matches!(self.types.get(callee_ty), Ty::FnPtr { .. }) { self.note_fn_call(call.arena, ctx, call.callee); }
        let (n, ret, ceff) = match self.types.get(callee_ty) {
            Ty::FnPtr { params, ret } => (params.len(), *ret, Effects::EMPTY),
            Ty::Closure { params, ret, effects } => {
                let sig = (params.len(), *ret, *effects);
                self.closure_use(call.arena, ctx, call.callee, callee_ty, None, None);
                sig
            }
            _ => {
                if ctx.report && callee_ty != self.types.error {
                    self.diags.error("E110", call.span, format!("cannot call value of type '{}'", self.types.display(callee_ty)));
                }
                return self.check_args_untyped(ctx, call);
            }
        };
        self.non_generic(ctx, call);
        ctx.used_effects = ctx.used_effects.union(ceff);
        let label = if matches!(self.types.get(callee_ty), Ty::Closure { .. }) { "closure" } else { "function pointer" };
        self.check_arity(ctx, label, n, call.args.len(), call.span);
        for (i, a) in call.args.iter().enumerate() {
            let exp = (i < n).then(|| match self.types.get(callee_ty) { Ty::FnPtr { params, .. } | Ty::Closure { params, .. } => params[i], _ => unreachable!() });
            let at = self.check_expr(call.arena, ctx, a.value, exp);
            if let Some(et) = exp { self.check_argument(call.arena, ctx, a.value, at, et, None); }
        }
        ret
    }

    #[inline]
    pub(super) fn check_arity(&mut self, ctx: &FnCtx, label: &str, want: usize, got: usize, span: Span) {
        if ctx.report && want != got {
            self.diags.error("E111", span, format!("'{label}' expects {want} argument(s), got {got}"));
        }
    }

    #[inline]
    fn param_len(&self, pl: ParamList) -> usize {
        match pl {
            ParamList::Fn(f) => self.fns[f.0 as usize].params.len(),
            ParamList::Extern(e) => self.externs[e.0 as usize].params.len(),
            ParamList::Enum(e, v) => self.types.enums[e.0 as usize].variants[v].fields.len(),
            ParamList::Iface(i, m) => self.types.ifaces[i.0 as usize].methods[m].params.len(),
        }
    }

    #[inline]
    fn param_ty(&self, pl: ParamList, i: usize) -> TyId {
        match pl {
            ParamList::Fn(f) => self.fns[f.0 as usize].params[i].1,
            ParamList::Extern(e) => self.externs[e.0 as usize].params[i].1,
            ParamList::Enum(e, v) => self.types.enums[e.0 as usize].variants[v].fields[i].1,
            ParamList::Iface(id, m) => self.types.ifaces[id.0 as usize].methods[m].params[i].1,
        }
    }

    fn param_find(&self, pl: ParamList, name: &str) -> Option<usize> {
        match pl {
            ParamList::Fn(f) => self.fns[f.0 as usize].params.iter().position(|(n, _, _)| n == name),
            ParamList::Extern(e) => self.externs[e.0 as usize].params.iter().position(|(n, _)| n == name),
            ParamList::Enum(e, v) => self.types.enums[e.0 as usize].variants[v].fields.iter().position(|(n, _, _)| n == name),
            ParamList::Iface(i, m) => self.types.ifaces[i.0 as usize].methods[m].params.iter().position(|(n, _)| n == name),
        }
    }

    fn param_label(&self, pl: ParamList) -> String {
        match pl {
            ParamList::Fn(f) => self.fns[f.0 as usize].display_name(&self.types),
            ParamList::Extern(e) => self.externs[e.0 as usize].name.clone(),
            ParamList::Enum(e, v) => format!("{}.{}", self.types.enums[e.0 as usize].name, self.types.enums[e.0 as usize].variants[v].name),
            ParamList::Iface(i, m) => format!("{}.{}", self.types.ifaces[i.0 as usize].name, self.types.ifaces[i.0 as usize].methods[m].name),
        }
    }

    // Propagate a direct return to its uses. Keep any aggregate bound local to this call.
    fn closure_slot(&self, fid: FnId, index: usize, pt: TyId, call: &CallSite<'_>) -> Option<ClosureArg> {
        let (slot, shared, result) = self.closure_bounds.slot(fid, index)?;
        let ret = self.fns[fid.0 as usize].ret;
        let bound = call.expected.filter(|&t| result && ret != pt && t != self.types.error && self.types.can_widen(ret, t))
            .map(|t| if self.types.unwrap_opts(ret) == pt { self.types.unwrap_opts(t) } else { pt });
        let returned = (ret == pt && result).then_some(call.id);
        Some(ClosureArg { slot, shared, bound, returned })
    }

    // Do not turn a closure's own provisional signature into an effect bound.
    fn own_hint(&self, arena: &Arena, id: ExprId, pt: TyId) -> bool {
        if self.expr_ty[id.0 as usize] != pt { return false; }
        let first = match arena.get_expr(id).0 {
            Expr::Lambda { params, .. } => return params.iter().all(|p| p.ty.is_some()),
            Expr::IfExpr { then_body, .. } | Expr::Trust { body: then_body, .. } => then_body.last(),
            Expr::MatchExpr { arms, .. } => arms.first().and_then(|a| a.body.last()),
            _ => None,
        };
        let Some(&s) = first else { return false };
        let Stmt::Expr(head) = arena.get_stmt(s).0 else { return false };
        self.expr_ty[head.0 as usize] == pt && matches!(arena.get_expr(*head).0, Expr::Ident(_) | Expr::Lambda { .. })
    }

    fn check_named_args(&mut self, ctx: &mut FnCtx, pl: ParamList, call: &CallSite<'_>) {
        let want = self.param_len(pl);
        let mut views = None;
        let mut arg = |this: &mut Self, ctx: &mut FnCtx, id: ExprId, index: Option<usize>| {
            let exp = index.filter(|&i| i < want).map(|i| this.param_ty(pl, i));
            let param = match (pl, index, exp) {
                (ParamList::Fn(fid), Some(i), Some(pt)) if call.type_args.is_empty() && matches!(this.types.get(pt), Ty::Closure { .. }) =>
                    this.closure_slot(fid, i, pt, call),
                _ => None,
            };
            let hint = exp.filter(|&pt| !param.is_some_and(|p| !p.shared && this.own_hint(call.arena, id, pt)));
            let ty = this.check_expr(call.arena, ctx, id, hint);
            let Some(pt) = exp else { return };
            if pt == this.types.str_ && ty != pt && let ParamList::Fn(fid) = pl
                && matches!(call.arena.get_expr(id).0, Expr::FStr(_))
                && *views.get_or_insert_with(|| this.accepts_format_views(fid))
                && this.borrow_format(call.arena, ctx, id, ty) { return; }
            this.check_argument(call.arena, ctx, id, ty, pt, param);
        };
        if !call.args.iter().any(|a| a.name.is_some()) {
            if ctx.report && want != call.args.len() {
                if let ParamList::Fn(fid) = pl { self.check_fn_pos_arity(fid, want, call.args.len(), call.span); }
                else { let l = self.param_label(pl); self.diags.error("E111", call.span, format!("'{l}' expects {want} argument(s), got {}", call.args.len())); }
            }
            for (i, a) in call.args.iter().enumerate() {
                arg(self, ctx, a.value, Some(i));
            }
            return;
        }
        if ctx.report && (call.args.len() > want || (!matches!(pl, ParamList::Fn(_)) && call.args.len() != want)) {
            let label = self.param_label(pl);
            self.diags.error("E111", call.span, format!("'{label}' expects {want} argument(s), got {}", call.args.len()));
        }
        let mut order = if ctx.report { Vec::with_capacity(call.args.len()) } else { Vec::new() };
        let mut used = if ctx.report { vec![false; want] } else { Vec::new() };
        for (i, a) in call.args.iter().enumerate() {
            let sp = call.arena.get_expr(a.value).1;
            let pidx = match &a.name {
                Some(an) => match self.param_find(pl, an) {
                    Some(idx) => {
                        if ctx.report {
                            if used[idx] { let l = self.param_label(pl); self.diags.error("E121", sp, format!("duplicate named argument '{an}' in call to '{l}'")); }
                            used[idx] = true;
                        }
                        Some(idx)
                    }
                    None => {
                        if ctx.report { let l = self.param_label(pl); self.diags.error("E121", sp, format!("unknown named argument '{an}' in call to '{l}'")); }
                        None
                    }
                },
                None => {
                    if ctx.report && i < want {
                        if used[i] { let l = self.param_label(pl); self.diags.error("E121", sp, format!("argument {} already provided in call to '{l}'", i + 1)); }
                        used[i] = true;
                    }
                    Some(i)
                }
            };
            if ctx.report { order.push(pidx.unwrap_or(i)); }
            arg(self, ctx, a.value, pidx);
        }
        if ctx.report {
            if let ParamList::Fn(fid) = pl && call.args.len() < want { self.check_missing_fn_args(fid, &used, call.span); }
            self.call_arg_order.insert(call.id, order);
        }
    }

    pub(super) fn check_args_untyped(&mut self, ctx: &mut FnCtx, call: &CallSite<'_>) -> TyId {
        for a in call.args { self.check_expr(call.arena, ctx, a.value, None); }
        self.types.error
    }

    pub(super) fn non_generic(&mut self, ctx: &FnCtx, call: &CallSite<'_>) {
        if ctx.report && !call.type_args.is_empty() {
            for t in call.type_args { self.resolve_type_ctx(call.arena, ctx, t, call.span); }
            self.diags.error("E111", call.span, "non-generic call takes no type arguments");
        }
    }

    pub(super) fn check_asm_u32_call(&mut self, ctx: &mut FnCtx, call: &CallSite<'_>) -> TyId {
        ctx.used_effects = ctx.used_effects.union(Effects::MMIO);
        self.check_arity(ctx, "asm_u32", 1, call.args.len(), call.span);
        if let Some(a0) = call.args.first() {
            let (sp, prev_d) = (call.arena.get_expr(a0.value).1, self.diags.items.len());
            let at = self.check_expr(call.arena, ctx, a0.value, Some(self.types.u32_));
            self.check_compat_expr(call.arena, ctx, a0.value, at, self.types.u32_, sp);
            let mut word = 0u32;
        match (!self.expr_uses_local_or_implicit(call.arena, ctx, a0.value)).then(|| self.eval_const(call.arena, ctx.module, a0.value, false)).flatten() {
            Some((ConstVal::Int(v), _, ex, _)) if ex.map_or((0..=u32::MAX as i128).contains(&v), |e| e.fits(32, false)) => word = v as u32,
            Some((ConstVal::Int(v), _, _, _)) if ctx.report && self.diags.items.len() == prev_d => self.diags.error("E116", sp, format!("asm_u32 instruction {v} out of range for 'word'")),
            Some((ConstVal::Int(_), _, _, _)) => {}
            _ if ctx.report => self.diags.error("E124", sp, "asm_u32 argument must be a compile-time constant 'word'"),
            _ => {}
        }
            if ctx.report { self.expr_res.insert(call.id, ExprRes::Builtin(Builtin::AsmU32(word))); }
        }
        self.types.void
    }

    fn expr_uses_local_or_implicit(&self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> bool {
        match arena.get_expr(id).0 {
            Expr::Ident(n) => ctx.lookup(n).is_some() || self.lookup_implicit_field(ctx, n).is_some(),
            Expr::Unary { inner, .. } | Expr::Cast { inner, .. } | Expr::Try(inner)
            | Expr::AddrOf(inner) | Expr::Deref(inner) => self.expr_uses_local_or_implicit(arena, ctx, *inner),
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } => {
                self.expr_uses_local_or_implicit(arena, ctx, *lhs) || self.expr_uses_local_or_implicit(arena, ctx, *rhs)
            }
            Expr::Field { base, .. } => self.expr_uses_local_or_implicit(arena, ctx, *base),
            Expr::Call { args, .. } => args.iter().any(|a| self.expr_uses_local_or_implicit(arena, ctx, a.value)),
            _ => false,
        }
    }
}
