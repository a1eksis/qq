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
    pub(super) span: Span,
}

#[derive(Clone, Copy)]
enum ParamList { Fn(FnId), Extern(ExternId), Enum(EnumId, usize), Iface(IfaceId, usize) }

impl Checker<'_> {
    pub(super) fn check_call(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, expected: Option<TyId>) -> TyId {
        let (Expr::Call { callee, type_args, args }, span) = arena.get_expr(id) else { unreachable!() };
        let call = CallSite { arena, id, callee: *callee, type_args, args, expected, span };
        let ty = match arena.get_expr(*callee).0 {
            Expr::Ident(n) => self.check_ident_call(ctx, n, &call),
            Expr::DotIdent(vname) => {
                let exp_in = self.unwrap_exp(expected);
                if let Some((eid, idx)) = self.resolve_dot_variant(ctx.module, vname, exp_in) {
                    return self.check_enum_ctor(ctx, eid, idx, &call);
                }
                if ctx.report { self.suggest_dot(arena.get_expr(*callee).1, vname, exp_in); }
                self.check_args_untyped(ctx, &call)
            }
            Expr::Field { base, name } => self.check_field_call(ctx, *base, name, &call),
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
            if ctx.report {
                self.expr_res.insert(call.callee, ExprRes::Fn(fid));
                self.expr_res.insert(call.id, ExprRes::Fn(fid));
            }
            return Some(self.finish_fn_call(ctx, fid, call));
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
            let gt = self.globals[gid.0 as usize].ty;
            ctx.used_effects = ctx.used_effects.union(Effects::MEM);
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
            if matches!(self.types.get(ft), Ty::FnPtr { .. } | Ty::Closure { .. }) {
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
            self.check_privacy(ctx.module, imod, name, call.span, ctx.report);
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
        if let Some((sid, _)) = self.types.struct_id_of(bt) {
            let field = self.types.structs[sid.0 as usize].field_index(name).map(|i| (i, self.types.structs[sid.0 as usize].fields[i].ty));
            if let Some((i, ft)) = field && matches!(self.types.get(ft), Ty::FnPtr { .. } | Ty::Closure { .. }) {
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
        self.check_args_untyped(ctx, call)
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
            let extra: Vec<TyId> = call.type_args.iter().map(|te| self.resolve_type_ctx(ctx, te, call.span)).collect();
            match self.lookup_method(sid, name, &extra, call.span, ctx.report) { Some(f) => f, None => return self.mono_limit_hit.then(|| self.check_args_untyped(ctx, call)) }
        } else {
            if self.generic_methods.is_empty() { return None; }
            let (tmod, tname, rargs) = match &self.types.structs[sid.0 as usize].generic_origin {
                Some(o) => o.clone(),
                None => (self.types.structs[sid.0 as usize].module, self.types.structs[sid.0 as usize].name.clone(), Vec::new()),
            };
            let tmpl = self.generic_methods.get(&(tmod, tname.clone(), name.to_string()))?.clone();
            let inferred = if tmpl.type_params.is_empty() { Vec::new() } else {
                let rps = if tmpl.recv_type_params.is_empty() && !rargs.is_empty() { self.generic_structs[tmod].get(&tname).map_or_else(Vec::new, |g| g.type_params.clone()) } else { tmpl.recv_type_params.clone() };
                let mut preset = Self::make_subst(&rps, &rargs);
                self.infer_call_targs(ctx, &tmpl.type_params, &tmpl.params, call, tmpl.ret.as_ref(), &mut preset)
            };
            match self.instantiate_method(sid, name, &inferred, call.span, ctx.report) { Some(f) => f, None => return self.mono_limit_hit.then(|| self.check_args_untyped(ctx, call)) }
        };
        let smod = self.types.structs[sid.0 as usize].module;
        self.check_privacy(ctx.module, smod, name, call.span, ctx.report);
        if let Some(r) = recv { self.check_std_field_write(call.arena, ctx, r); }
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
        let targs = self.infer_call_targs(ctx, &tmpl.type_params, &tmpl.params, call, tmpl.ret.as_ref(), &mut map);
        let Some(fid) = self.instantiate_fn(tmod, name, &targs, call.span, ctx.report) else { return self.check_args_untyped(ctx, call); };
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
        let vparams: Vec<Param> = tmpl.variants[vidx].fields.iter().map(|f| Param { name: f.name.clone(), ty: f.ty.clone(), use_fields: false, default: None, span: f.span }).collect();
        let mut map = FxMap::default();
        let targs = self.infer_call_targs(ctx, &tmpl.type_params, &vparams, call, None, &mut map);
        let Some(eid) = self.instantiate_enum(tmod, ename, &targs, call.span, ctx.report) else { return self.check_args_untyped(ctx, call); };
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
        self.apply_call(ctx, fid, false);
        self.check_named_args(ctx, ParamList::Fn(fid), call);
        let s = &self.fns[fid.0 as usize];
        let ret = s.ret;
        if !s.errs.is_empty() { self.set_expr_err(call.id, s.errs.clone()); }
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
        let (n, ret, ceff) = match self.types.get(callee_ty) {
            Ty::FnPtr { params, ret } => (params.len(), *ret, Effects::EMPTY),
            Ty::Closure { params, ret, effects } => (params.len(), *ret, *effects),
            _ => {
                if ctx.report && callee_ty != self.types.error {
                    self.diags.error("E110", call.span, format!("cannot call value of type '{}'", self.types.display(callee_ty)));
                }
                return self.check_args_untyped(ctx, call);
            }
        };
        self.non_generic(ctx, call);
        ctx.used_effects = ctx.used_effects.union(ceff);
        self.check_arity(ctx, "function pointer", n, call.args.len(), call.span);
        for (i, a) in call.args.iter().enumerate() {
            let exp = (i < n).then(|| match self.types.get(callee_ty) { Ty::FnPtr { params, .. } | Ty::Closure { params, .. } => params[i], _ => unreachable!() });
            let at = self.check_expr(call.arena, ctx, a.value, exp);
            if let Some(et) = exp { self.check_compat_expr(ctx, a.value, at, et, call.arena.get_expr(a.value).1); }
        }
        ret
    }

    #[inline]
    pub(super) fn check_arity(&mut self, ctx: &FnCtx, label: &str, want: usize, got: usize, span: Span) {
        if ctx.report && want != got {
            self.diags.error("E111", span, format!("'{label}' expects {want} argument(s), got {got}"));
        }
    }

    fn check_pos_args(&mut self, ctx: &mut FnCtx, label: &str, want: &[TyId], call: &CallSite<'_>) {
        self.check_arity(ctx, label, want.len(), call.args.len(), call.span);
        for (i, a) in call.args.iter().enumerate() {
            let exp = want.get(i).copied();
            let at = self.check_expr(call.arena, ctx, a.value, exp);
            if let Some(et) = exp { self.check_compat_expr(ctx, a.value, at, et, call.arena.get_expr(a.value).1); }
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

    fn check_named_args(&mut self, ctx: &mut FnCtx, pl: ParamList, call: &CallSite<'_>) {
        let want = self.param_len(pl);
        if !call.args.iter().any(|a| a.name.is_some()) {
            if ctx.report && want != call.args.len() {
                if let ParamList::Fn(fid) = pl { self.check_fn_pos_arity(fid, want, call.args.len(), call.span); }
                else { let l = self.param_label(pl); self.diags.error("E111", call.span, format!("'{l}' expects {want} argument(s), got {}", call.args.len())); }
            }
            for (i, a) in call.args.iter().enumerate() {
                let exp = (i < want).then(|| self.param_ty(pl, i));
                let at = self.check_expr(call.arena, ctx, a.value, exp);
                if let Some(et) = exp { self.check_compat_expr(ctx, a.value, at, et, call.arena.get_expr(a.value).1); }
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
            let exp = pidx.filter(|&k| k < want).map(|k| self.param_ty(pl, k));
            let at = self.check_expr(call.arena, ctx, a.value, exp);
            if let Some(et) = exp { self.check_compat_expr(ctx, a.value, at, et, sp); }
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

    fn non_generic(&mut self, ctx: &FnCtx, call: &CallSite<'_>) {
        if ctx.report && !call.type_args.is_empty() { self.diags.error("E111", call.span, "non-generic call takes no type arguments"); }
    }

    fn check_builtin_call(&mut self, ctx: &mut FnCtx, b: Builtin, name: &str, call: &CallSite<'_>) -> TyId {
        self.non_generic(ctx, call);
        if matches!(b, Builtin::SizeOf | Builtin::AlignOf) {
            self.check_arity(ctx, name, 1, call.args.len(), call.span);
            let ty = call.args.first().map_or(self.types.error, |a| {
                self.resolve_type_expr_node(call.arena, ctx, a.value).unwrap_or_else(|| self.check_expr(call.arena, ctx, a.value, None))
            });
            if ctx.report { let r = self.size_align_res(ty, b == Builtin::SizeOf); self.expr_res.insert(call.id, r); }
            return self.types.u64_;
        }
        if ctx.report { self.expr_res.insert(call.id, ExprRes::Builtin(b)); }
        if let Builtin::Cast(t) = b {
            self.check_arity(ctx, name, 1, call.args.len(), call.span);
            for a in call.args {
                let at = self.check_expr(call.arena, ctx, a.value, None);
                if self.cast_needs_mem(call.arena, ctx, a.value, at, t) { ctx.used_effects = ctx.used_effects.union(Effects::MEM); }
            }
            return t;
        }
        if let Builtin::DropVal(_) = b { return self.check_drop_val(ctx, call); }
        if matches!(b, Builtin::Load | Builtin::Store | Builtin::MemZero | Builtin::MemCopy) {
            return self.check_mem_builtin(ctx, b, name, call);
        }
        let (u, i, s, v, bl, f, u8t, w) = (self.types.u64_, self.types.i64_, self.types.str_, self.types.void, self.types.bool_, self.types.f64_, self.types.u8_, self.types.u32_);
        let (sm, im, am, nm, asm) = (Effects::SYNC.union(Effects::MEM), Effects::IO.union(Effects::MEM), Effects::ALLOC.union(Effects::MEM), Effects::NET.union(Effects::MEM), Effects::ALLOC.union(Effects::SYNC).union(Effects::MEM));
        use RuntimeFn as R;
        let (want, ret, eff): (&[TyId], TyId, Effects) = match b {
            Builtin::Rt(R::PrintStr | R::EprintStr) => (&[s], v, Effects::IO),
            Builtin::Rt(R::PrintU) => (&[u], v, Effects::IO),
            Builtin::Rt(R::PrintI) => (&[i], v, Effects::IO),
            Builtin::Rt(R::PrintF) => (&[f], v, Effects::IO),
            Builtin::Rt(R::Alloc) => (&[u], self.types.ptr(false, u8t), am),
            Builtin::Rt(R::Realloc | R::Free) => return self.check_alloc_builtin(ctx, b == Builtin::Rt(R::Realloc), name, call),
            Builtin::Rt(R::WriteFd | R::ReadFd) => { let p = self.types.ptr(b == Builtin::Rt(R::WriteFd), u8t); return self.check_fd_call(ctx, name, &[p, u], call); }
            Builtin::Rt(R::OpenFd) => (&[s, u, u], i, Effects::IO),
            Builtin::Rt(R::CloseFd | R::FileSize) => return self.check_fd_call(ctx, name, &[], call),
            Builtin::Rt(R::FileExists) => (&[s], bl, Effects::IO),
            Builtin::Rt(R::RemoveFile | R::Mkdir | R::ChmodExec | R::PathKind | R::RemoveDir) => (&[s], i, Effects::IO),
            Builtin::Rt(R::Rename) => (&[s, s], i, Effects::IO),
            Builtin::Rt(R::ArgsLen | R::ClockNs | R::GetPid) => (&[], u, Effects::IO),
            Builtin::Arg => (&[u], s, Effects::IO),
            Builtin::Rt(R::RunProc) => { let pu = self.types.ptr(false, u); return self.finish_rt_call(ctx, name, &[pu, pu, u], i, im, call); }
            Builtin::Getenv => (&[s], self.types.opt(s), Effects::IO),
            Builtin::ReadDir | Builtin::RealPath => (&[s], self.types.opt(s), Effects::IO.union(Effects::ALLOC)),
            Builtin::Rt(R::Exit) => (&[u], v, Effects::IO),
            Builtin::Rt(R::AtomicLoad | R::AtomicStore | R::AtomicAdd | R::AtomicSub | R::AtomicXchg | R::AtomicCas) => {
                let pu = self.types.ptr(false, u);
                let (w2, r2): (&[TyId], TyId) = match b { Builtin::Rt(R::AtomicLoad) => (&[pu], u), Builtin::Rt(R::AtomicStore) => (&[pu, u], v), Builtin::Rt(R::AtomicCas) => (&[pu, u, u], u), _ => (&[pu, u], u) };
                return self.finish_rt_call(ctx, name, w2, r2, sm, call);
            }
            Builtin::Rt(R::ThreadSpawn) => {
                ctx.used_effects = ctx.used_effects.union(sm);
                self.check_arity(ctx, name, 2, call.args.len(), call.span);
                let fty = self.types.fn_ptr(vec![u], v);
                for (k, a) in call.args.iter().enumerate() {
                    let t = self.check_expr(call.arena, ctx, a.value, match k { 0 => Some(fty), 1 => Some(u), _ => None });
                    let sp = call.arena.get_expr(a.value).1;
                    if k == 0 && ctx.report && t != u && !self.types.can_widen(t, fty) {
                        self.diags.error("E116", sp, format!("thread_spawn expects 'fn(uint)' or 'uint', got '{}'", self.types.display(t)));
                    } else if k == 1 { self.check_compat_expr(ctx, a.value, t, u, sp); }
                }
                return u;
            }
            Builtin::Rt(R::ThreadJoin) => (&[u], i, sm),
            Builtin::Rt(R::SleepNs) => (&[u], v, Effects::SYNC),
            Builtin::Rt(R::MutexLock | R::MutexUnlock | R::CondSignal | R::CondBroadcast) => (&[u], v, sm),
            Builtin::Rt(R::CpuCount) => (&[], u, Effects::IO),
            Builtin::Rt(R::MutexNew | R::CondNew) => (&[], u, asm),
            Builtin::Rt(R::MutexFree | R::CondFree) => (&[u], v, asm),
            Builtin::Rt(R::CondWait) => (&[u, u], v, sm),
            Builtin::Rt(R::TcpListen | R::TcpConnect) => (&[s, u], i, Effects::NET),
            Builtin::Rt(R::TcpLocalPort | R::TcpAccept) => (&[i], i, Effects::NET),
            Builtin::Rt(R::FdSetNonblock) => (&[i, bl], i, Effects::NET),
            Builtin::Rt(R::PollFds) => { let (pi, pu) = (self.types.ptr(false, i), self.types.ptr(false, u)); return self.finish_rt_call(ctx, name, &[pi, pu, pu, u, i], i, nm, call); }
            Builtin::Rt(R::Crc32U8) => (&[w, u8t], w, Effects::EMPTY),
            Builtin::Rt(R::Crc32U32) => (&[w, w], w, Effects::EMPTY),
            Builtin::Rt(R::Crc32U64) => (&[w, u], w, Effects::EMPTY),
            Builtin::Rt(R::Popcnt | R::Clz | R::Ctz | R::Bswap64) => (&[u], u, Effects::EMPTY),
            Builtin::Rt(R::Bswap32) => (&[w], w, Effects::EMPTY),
            Builtin::Rt(R::SysRandom) => { let pb = self.types.ptr(false, u8t); return self.finish_rt_call(ctx, name, &[pb, u], i, im, call); }
            Builtin::AsmU32(_) => return self.check_asm_u32_call(ctx, call),
            Builtin::Rt(R::Sha256Block) => return self.check_sha256_block(ctx, call),
            Builtin::Assert => (&[bl], v, Effects::EMPTY),
            Builtin::Trap => (&[], v, Effects::PANIC),
            Builtin::AlignUp => (&[u, u], u, Effects::EMPTY),
            _ => unreachable!(),
        };
        self.finish_rt_call(ctx, name, want, ret, eff, call)
    }

    fn finish_rt_call(&mut self, ctx: &mut FnCtx, name: &str, want: &[TyId], ret: TyId, eff: Effects, call: &CallSite<'_>) -> TyId {
        ctx.used_effects = ctx.used_effects.union(eff);
        self.check_pos_args(ctx, name, want, call);
        ret
    }
}
