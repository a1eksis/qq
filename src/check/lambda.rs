use super::collect::*;
use super::fx::*;
use super::safety_state::SCtx;
use super::safety_util::{ModMeta, std_short_name};
use super::*;

#[inline]
pub(super) fn is_par_mod(m: ModMeta<'_>, mi: usize) -> bool { std_short_name(m, mi) == Some("par") }

pub(super) fn is_std_pod(m: ModMeta<'_>, mi: usize, name: &str) -> bool {
    matches!(
        (std_short_name(m, mi), name),
        (Some("http"), "Header") | (Some("url"), "Url") | (Some("regex"), "Match" | "Captures")
        | (Some("regex_ext"), "Op") | (Some("time"), "Instant" | "Dur" | "DateTime") | (Some("toml"), "Item" | "Kv")
        | (Some("tar"), "Entry") | (Some("rand"), "Rng") | (Some("async"), "Step")
        | (Some("sync"), "Job") | (Some("h2"), "Setting" | "Prio") | (Some("hpack"), "Hdr")
        | (Some("tls"), "RawExt") | (Some("math3d"), "Vec3" | "Mat4")
        | (Some("webgl" | "webaudio"), "Options")
    )
}

pub(super) fn send_container_args<'a>(types: &'a TypeArena, m: ModMeta<'_>, ty: TyId) -> Option<(&'a str, &'a [TyId])> {
    let Ty::Struct(sid) = *types.get(ty) else { return None };
    let (mi, orig, args) = types.structs[sid.0 as usize].generic_origin.as_ref()?;
    let ok = (orig == "Chan" && args.len() == 1 && std_short_name(m, *mi) == Some("sync"))
        || (orig == "SyncCell" && args.len() == 1 && std_short_name(m, *mi) == Some("cell"))
        || (is_par_mod(m, *mi) && matches!(orig.as_str(), "Future" | "Locked" | "Shared" | "SharedLock" | "OneShot" | "VoidJob" | "FnJob" | "JoinBox"));
    ok.then_some((orig.as_str(), args.as_slice()))
}

impl Checker<'_> {
    pub(super) fn resolve_generic_type_node(&mut self, arena: &Arena, ctx: &FnCtx, base: ExprId, type_args: &[TypeExpr], span: Span) -> Option<TyId> {
        let (module, name) = match arena.get_expr(base).0 {
            Expr::Ident(n) => (None, n.clone()),
            Expr::Field { base: mb, name } => { let (_, m) = self.as_mod_prefix(arena, ctx, *mb)?; (Some(m.to_string()), name.clone()) }
            _ => return None,
        };
        Some(self.resolve_type_ctx(arena, ctx, &TypeExpr::Generic { module, name, args: type_args.to_vec() }, span))
    }

    pub(super) fn resolve_generic_ref(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, base: ExprId, type_args: &[TypeExpr]) -> Option<FnId> {
        let span = arena.get_expr(id).1;
        let resolved: Vec<TyId> = type_args.iter().map(|te| self.resolve_type_ctx(arena, ctx, te, span)).collect();
        let target = match arena.get_expr(base).0 {
            Expr::Ident(n) => {
                if self.generic_fns[ctx.module].contains_key(n) {
                    Some((ctx.module, n.clone()))
                } else {
                    self.resolve_imported_mod(ctx.module, n, span, ctx.report, Self::has_callable)
                        .ok()
                        .flatten()
                        .filter(|&tmi| self.generic_fns[tmi].contains_key(n))
                        .map(|tmi| (tmi, n.clone()))
                }
            }
            Expr::Field { base: mb, name } => self.as_mod_prefix(arena, ctx, *mb).and_then(|(tmi, _)| {
                self.generic_fns[tmi].contains_key(name).then(|| (tmi, name.clone()))
            }),
            _ => None,
        };
        let Some((tmi, name)) = target else {
            if ctx.report {
                self.diags.error("E108", span, "generic type arguments require a generic function or type");
            }
            return None;
        };
        self.check_privacy(ctx.module, tmi, &name, span, ctx.report);
        self.instantiate_fn(arena, tmi, &name, &resolved, span, ctx.report)
    }

    pub(super) fn fn_value(&mut self, ctx: &mut FnCtx, id: ExprId, fid: FnId, exp_in: Option<TyId>, span: Span) -> TyId {
        if let Some(cty) = self.fn_as_closure(ctx, id, fid, exp_in, span) { return cty; }
        self.apply_call(ctx, fid, super::effects::EdgeKind::Call);
        if ctx.report {
            let sig = &self.fns[fid.0 as usize];
            if sig.fallible || !sig.errs.is_empty() {
                self.diags.error("E116", span, format!("cannot convert fallible function '{}' to function pointer", sig.display_name(&self.types)));
            }
            self.expr_res.insert(id, ExprRes::FnVal(fid));
        }
        self.fn_ptr_ty(fid)
    }

    pub(super) fn lambda_param_types(&mut self, arena: &Arena, ctx: &FnCtx, params: &[LambdaParam], exp_params: &[TyId]) -> Option<Vec<TyId>> {
        let mut ptys = Vec::with_capacity(params.len());
        let mut missing = false;
        for (i, lp) in params.iter().enumerate() {
            let pt = if let Some(te) = &lp.ty {
                self.resolve_type_ctx(arena, ctx, te, lp.span)
            } else if let Some(&et) = exp_params.get(i).filter(|&&t| t != NO_TY && t != self.types.error) {
                et
            } else {
                missing = true;
                if ctx.report { self.diags.error("E116", lp.span, format!("cannot infer type for lambda parameter '{}'; add a type annotation", lp.name)); }
                self.types.error
            };
            ptys.push(pt);
        }
        (!missing).then_some(ptys)
    }

    pub(super) fn check_lambda(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, params: &[LambdaParam], body: &[StmtId], expected: Option<TyId>) -> TyId {
        let span = arena.get_expr(id).1;
        let (exp_params, exp_ret, exp_clos, exp_fnptr): (Vec<TyId>, Option<TyId>, Option<Effects>, bool) = match expected.map(|t| self.types.get(self.types.unwrap_opts(t)).clone()) {
            Some(Ty::FnPtr { params: ep, ret: er }) => (ep, (er != NO_TY && er != self.types.error).then_some(er), None, true),
            Some(Ty::Closure { params: ep, ret: er, effects }) => (ep, (er != NO_TY && er != self.types.error).then_some(er), Some(effects), false),
            _ => (Vec::new(), None, None, false),
        };
        let Some(ptys) = self.lambda_param_types(arena, ctx, params, &exp_params) else { return self.types.error };
        if !exp_fnptr {
            let caps = self.find_lambda_captures(arena, ctx, params, body, false);
            if exp_clos.is_some() || !caps.is_empty() {
                return self.check_closure_lambda(arena, ctx, id, params, ptys, body, caps, exp_ret, exp_clos, span);
            }
        }
        if ctx.in_probe {
            let mut lctx = FnCtx::default();
            lctx.reset(None, ctx.module, None, false);
            lctx.in_probe = true;
            lctx.type_subst = ctx.type_subst.clone();
            lctx.push_scope();
            for (lp, &pt) in params.iter().zip(&ptys) { lctx.scopes.push((lp.name.clone(), pt)); }
            let bt = self.check_block(arena, &mut lctx, body, exp_ret);
            let rty = exp_ret.unwrap_or_else(|| lctx.inferred_ret.unwrap_or(bt));
            if exp_ret.is_some() || !self.contains_void(rty) {
                return self.types.fn_ptr(ptys, rty);
            }
        }
        let key = (id, ptys.clone());
        let fid = if let Some(&(existing, _)) = self.lambda_fns.get(&key) {
            existing
        } else {
            let name = format!("__lam_{}", self.fns.len());
            let sig_params = params.iter().zip(&ptys).map(|(lp, &pt)| (lp.name.clone(), pt, false)).collect();
            let fid = self.register_lambda(ctx, body, span, name, sig_params, exp_ret);
            let mut lctx = FnCtx::default();
            lctx.reset(Some(fid), ctx.module, None, false);
            lctx.type_subst = ctx.type_subst.clone();
            lctx.push_scope();
            for (lp, &pt) in params.iter().zip(&ptys) { lctx.scopes.push((lp.name.clone(), pt)); }
            self.lambda_fns.insert(key, (fid, Effects::EMPTY));
            let bt = self.check_block(arena, &mut lctx, body, exp_ret);
            let rty = exp_ret.unwrap_or_else(|| lctx.inferred_ret.unwrap_or(bt));
            let s = &mut self.fns[fid.0 as usize];
            s.ret = rty;
            s.inferred_effects = lctx.used_effects;
            fid
        };
        self.apply_call(ctx, fid, super::effects::EdgeKind::Call);
        if ctx.report {
            let sig = &self.fns[fid.0 as usize];
            if sig.fallible || !sig.errs.is_empty() {
                self.diags.error("E116", span, "cannot convert fallible lambda to function pointer");
            }
            self.expr_res.insert(id, ExprRes::FnVal(fid));
        }
        self.fn_ptr_ty(fid)
    }

    pub(super) fn ensure_iface_methods(&mut self, arena: &Arena, sid: StructId, iid: IfaceId, span: Span) {
        if self.types.structs[sid.0 as usize].generic_origin.is_none() { return; }
        let missing: Vec<String> = self.types.ifaces[iid.0 as usize].methods.iter()
            .filter(|m| !self.method_map[sid.0 as usize].contains_key(&m.name))
            .map(|m| m.name.clone())
            .collect();
        for mn in missing {
            let _ = self.lookup_method(arena, sid, &mn, &[], span, false);
        }
    }

    pub(super) fn intern_tuple(&mut self, elems: &[TyId], span: Span) -> TyId {
        let sid = if let Some(&id) = self.tuple_map.get(elems) {
            id
        } else {
            let mut name = String::from("__tup");
            for &e in elems { name.push('$'); name.push_str(&e.0.to_string()); }
            let id = self.push_struct_shell(0, name, false, None, span);
            self.types.structs[id.0 as usize].fields = elems.iter().enumerate()
                .map(|(i, &ty)| StructFieldInfo { name: format!("_{i}"), ty, offset: 0 }).collect();
            self.tuple_map.insert(elems.to_vec(), id);
            id
        };
        self.layout_inline_record(sid)
    }

    // A forward-declared element can change layout while retaining its type ID.
    pub(super) fn layout_inline_record(&mut self, sid: StructId) -> TyId {
        let (mut off, mut max_al) = (0u64, 1u64);
        for i in 0..self.types.structs[sid.0 as usize].fields.len() {
            let ty = self.types.structs[sid.0 as usize].fields[i].ty;
            let lay = self.types.layout(ty); let al = lay.align.max(1);
            off = align_up(off, al);
            self.types.structs[sid.0 as usize].fields[i].offset = off;
            off = off.saturating_add(lay.size); max_al = max_al.max(al);
        }
        self.types.structs[sid.0 as usize].layout = Layout { size: align_up(off, max_al), align: max_al };
        self.types.intern(Ty::Struct(sid))
    }

    fn tuple_sid(&self, ty: TyId) -> Option<StructId> {
        let Ty::Struct(sid) = *self.types.get(ty) else { return None };
        self.types.structs[sid.0 as usize].name.starts_with("__tup$").then_some(sid)
    }

    pub(super) fn check_tuple_lit(&mut self, arena: &Arena, ctx: &mut FnCtx, fields: &[LitField], expected: Option<TyId>, span: Span) -> TyId {
        let tuple = self.unwrap_exp(expected).and_then(|ty| self.tuple_sid(ty))
            .filter(|sid| self.types.structs[sid.0 as usize].fields.len() == fields.len());
        let mut tys = Vec::with_capacity(fields.len());
        for (i, lf) in fields.iter().enumerate() {
            let exp_i = tuple.map(|sid| self.types.structs[sid.0 as usize].fields[i].ty);
            let vt = self.check_expr(arena, ctx, lf.value, exp_i);
            let fty = if let Some(et) = exp_i {
                self.check_compat_expr(arena, ctx, lf.value, vt, et, arena.get_expr(lf.value).1);
                et
            } else { vt };
            tys.push(fty);
        }
        self.intern_tuple(&tys, span)
    }

    pub(super) fn check_unpack(&mut self, arena: &Arena, ctx: &mut FnCtx, names: &[String], value: ExprId, shadow: bool, span: Span) {
        let vt = self.check_expr(arena, ctx, value, None);
        let fields = self.tuple_sid(vt).map_or(&[][..], |sid| self.types.structs[sid.0 as usize].fields.as_slice());
        let (values, bindings) = (fields.len(), names.len());
        if ctx.report && values != bindings && vt != self.types.error {
            let msg = if values == 0 {
                let hint = match *self.types.get(vt) {
                    Ty::Void => "Remove the bindings or return a tuple",
                    Ty::Opt(inner) if self.tuple_sid(inner).is_some() => "Unwrap the tuple first with 'if' or '??'",
                    _ => "Use a single binding",
                };
                format!("cannot unpack non-tuple type '{}'. {hint}", self.diagnostic_type(vt))
            } else {
                let hint = if values > bindings { "Use '_' for each unused value" } else { "Remove extra bindings" };
                format!("tuple has {values} values but {bindings} bindings. {hint}")
            };
            self.diags.error("E116", span, msg);
        }
        for (i, nm) in names.iter().enumerate() {
            if nm == "_" { continue; }
            let ft = fields.get(i).map_or(self.types.error, |f| f.ty);
            let binding = if shadow { None } else { ctx.local(nm).or_else(|| ctx.captures.iter().find(|b| b.2 == BindingKind::Receiver && b.0.as_ref() == nm)) };
            if let Some(&(_, prev, kind)) = binding {
                if values != bindings { continue; }
                if ctx.report { self.fn_values.retire(kind); }
                if ctx.report && kind.immutable() && ft != self.types.error {
                    self.diags.error("E116", span, format!("cannot assign to immutable binding '{nm}'"));
                }
                if kind == BindingKind::Receiver { continue; }
                if ctx.report && prev != self.types.error && ft != self.types.error && !self.types.can_widen(ft, prev) {
                    if !kind.immutable() && self.is_owner_view(ft, prev) {
                        self.diags.error("E116", span, format!("cannot unpack an owner into view '{nm}' (bind the owner first)"));
                    } else {
                        self.diags.error("E116", span, format!("type mismatch unpacking '{nm}': expected '{}', got '{}'", self.diagnostic_type(prev), self.diagnostic_type(ft)));
                    }
                } else if ctx.report && !kind.immutable()
                    && matches!(self.types.get(ft), Ty::Array { .. }) && self.types.is_slice_like(self.types.unwrap_opts(prev))
                {
                    self.diags.error("E116", span, format!("cannot unpack an array into view '{nm}' (bind the array first)"));
                }
            } else {
                ctx.define(nm, ft);
            }
        }
    }

    pub(super) fn check_opt_try(&mut self, ctx: &mut FnCtx, id: ExprId, it: TyId, span: Span) -> TyId {
        let Ty::Opt(inner_ty) = *self.types.get(it) else { return it };
        if self.post_return(ctx, span, "optional '?' would return 'none' inside 'ens'. Use '??' for a local fallback") { return inner_ty; }
        let is_test = ctx.fn_id.is_some_and(|fid| self.fns[fid.0 as usize].is_test);
        let ok = is_test || ctx.fn_id.is_some_and(|fid| matches!(self.types.get(self.fns[fid.0 as usize].ret), Ty::Opt(_)));
        if !ok {
            if ctx.report {
                let opt = self.types.display(it);
                let msg = if let Some(fid) = ctx.fn_id {
                    let ret = self.fns[fid.0 as usize].ret;
                    if ret == self.types.error && self.diags.has_errors() { return inner_ty; }
                    format!("'?' on '{opt}' can return 'none', but this function returns '{}'. Use '(opt ?? fallback)'", self.types.display(ret))
                } else {
                    format!("'?' on '{opt}' needs an enclosing function that can return 'none'. Use '(opt ?? fallback)'")
                };
                self.diags.error("E116", span, msg);
            }
            return inner_ty;
        }
        if is_test {
            self.register_tag_checked("none", span, ctx.report);
            if !ctx.raised_errs.contains("none") { ctx.raised_errs.insert("none".into()); }
        }
        if ctx.report { self.expr_res.insert(id, ExprRes::OptTry); }
        inner_ty
    }

    pub(super) fn self_intra_rebind(&self, arena: &Arena, v: super::safety_state::VarId, value: ExprId, sum: &super::safety_sum::SafetySummaries, sc: &SCtx, st: &mut super::safety_state::State) -> bool {
        if st.intra.is_empty() { return false; }
        self.intra_record_local(arena, u32::MAX, value, sum, sc, st);
        st.intra.remove(&u32::MAX).is_some_and(|ib| ib.locals.iter().any(|l| l.own == v))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn safety_unpack(&mut self, arena: &Arena, sid: StmtId, names: &[String], value: ExprId, shadow: bool, span: Span, sum: &super::safety_sum::SafetySummaries, sc: &mut SCtx, st: &mut super::safety_state::State) {
        let pa = self.is_param_alias_expr(arena, value, sum, sc, st);
        let esc = self.safety_expr(arena, value, sum, sc, st, super::safety_state::Dest::Move);
        let vt = self.expr_ty[value.0 as usize];
        let tuple = match *self.types.get(vt) { Ty::Struct(id) => Some(id), _ => None };
        // Tuple components are evaluated before any destination changes.
        let fields = match arena.get_expr(value).0 {
            Expr::StructLit { ty: Some(TypeExpr::Tuple(_)), fields } if fields.len() == names.len() => Some(fields),
            _ => None,
        };
        let shared = fields.is_none().then(|| self.expr_owners(arena, value, sum, sc, st));
        let mut replaced = Vec::new();
        let mut frozen = Vec::new();
        if !shadow && let Some(items) = fields && self.is_escape_expr_ty(value)
            && names.iter().any(|n| n != "_" && sc.lookup(n).is_some()) {
            frozen.extend(items.iter().map(|f| self.expr_owners(arena, f.value, sum, sc, st)));
        }
        let rebind_literal = !frozen.is_empty();
        for (i, nm) in names.iter().enumerate() {
            let ft = tuple.and_then(|t| self.types.structs[t.0 as usize].fields.get(i)).map_or(NO_TY, |f| f.ty);
            let key = super::implicit::Binding::Local(sid, i);
            if nm == "_" {
                if ft != NO_TY && sum.is_owning_ty(&self.types, ft) {
                    if self.closes_borrow(sum, ft) {
                        let item = fields.map_or(value, |fs| fs[i].value);
                        let own = self.expr_owners(arena, item, sum, sc, st);
                        self.check_live_borrow(sc, st, item, span, own.0.into_iter());
                    }
                    self.drop_ignored(arena, sc, st, sum, key, ft, span);
                }
                continue;
            }
            let f_esc = ft != NO_TY && super::safety_util::is_escape_ty(&self.types, ft, &mut Vec::new());
            let (vid, is_rebind) = if !shadow && let Some(vid) = sc.lookup(nm) {
                if st.raii.contains(&vid) || st.deferred.contains(&vid) {
                    self.emit_e123(sc, value, span, format!("cannot reassign '{nm}' while managed by 'use'/'defer'"));
                }
                self.drop_local(arena, sc, st, sum, vid, Some(key));
                replaced.push((vid, ft));
                (vid, true)
            } else {
                let vid = sc.def_var(((1 << 31) | i as u32, sid.0), nm);
                self.track_local(sc, st, sum, key, vid, ft, span, true);
                (vid, false)
            };
            if ft != NO_TY { self.check_chan_send(ft, span, sc); }
            let src = fields.map_or(value, |items| items[i].value);
            let owners = if !f_esc { Default::default() }
                else if let Some(owners) = frozen.get_mut(i) { std::mem::take(owners) }
                else if let Some(owners) = &shared { owners.clone() }
                else { self.expr_owners(arena, src, sum, sc, st) };
            if is_rebind && ft != NO_TY && sum.is_owning_ty(&self.types, ft)
                && (owners.0.contains(&vid) || owners.1.contains(&vid) || self.self_intra_rebind(arena, vid, src, sum, sc, st))
            {
                self.emit_e130(sc, src.0, span, "replacement value borrows from the record being updated".into(), None, None);
            }
            st.bind(vid, esc && f_esc, pa && f_esc, owners);
            if f_esc {
                if rebind_literal {
                    self.note_const_view(vid, self.expr_ty[src.0 as usize], st);
                    if !self.globals.is_empty() && !self.is_ty(src, |t| matches!(t, Ty::Bool | Ty::Int { .. } | Ty::Float { .. })) {
                        let mut gs = FxSet::default();
                        self.expr_globals(arena, src, sc, st, &mut gs);
                        if !gs.is_empty() { st.glob_alias.insert(vid, gs); self.sync_glob_alias(vid, st); }
                    }
                } else {
                    self.bind_globals(arena, vid, src, sum, sc, st);
                }
            }
        }
        // A later binding can itself borrow the old destination.
        for (vid, ft) in replaced {
            self.invalidate_owner(sc, st, vid, Some(vid), value.0 | (1 << 30), span);
            if !st.arena_borrows.is_empty() && ft != NO_TY && sum.is_owning_ty(&self.types, ft) {
                self.invalidate_arena_owner(st, vid, Some(vid), Some(span));
            }
        }
    }

    pub(super) fn register_method_decl(&mut self, arena: &Arena, mi: usize, rn: &str, f: &FnDecl) {
        if self.generic_structs[mi].get(rn).is_some_and(|g| g.fields.iter().any(|fd| fd.name == f.name))
            || self.struct_map[mi].get(rn).is_some_and(|&sid| self.types.structs[sid.0 as usize].fields.iter().any(|fd| fd.name == f.name))
        {
            self.diags.error("E116", f.span, format!("method '{rn}.{}' conflicts with field of the same name", f.name)); return;
        }
        if self.generic_enums[mi].get(rn).is_some_and(|g| g.variants.iter().any(|v| v.name == f.name))
            || self.enum_map[mi].get(rn).is_some_and(|&eid| self.types.enums[eid.0 as usize].variants.iter().any(|v| v.name == f.name))
        {
            self.diags.error("E116", f.span, format!("method '{rn}.{}' conflicts with variant of the same name", f.name)); return;
        }
        let is_gen_recv = !f.recv_type_params.is_empty() || self.generic_structs[mi].contains_key(rn) || self.generic_enums[mi].contains_key(rn);
        if is_gen_recv || !f.type_params.is_empty() {
            if !is_gen_recv && !self.struct_map[mi].contains_key(rn) && !self.enum_map[mi].contains_key(rn) {
                self.diags.error("E100", f.span, format!("unknown receiver type '{rn}'"));
            } else { self.generic_methods.insert((mi, rn.to_string(), f.name.clone()), f.clone()); }
            return;
        }
        let id = FnId(self.fns.len() as u32);
        if let Some(&sid) = self.struct_map[mi].get(rn) {
            let sig = self.build_fn_sig(arena, id, mi, Some(sid), f.name.clone(), f, None);
            self.method_map[sid.0 as usize].insert(f.name.clone(), id);
            self.fns.push(sig); self.fn_bodies.push((id, mi, f.reqs.clone(), f.ens.clone(), f.body.clone()));
        } else if let Some(&eid) = self.enum_map[mi].get(rn) {
            let mut sig = self.build_fn_sig(arena, id, mi, None, f.name.clone(), f, None);
            sig.recv_enum = Some(eid);
            self.enum_method_map.insert((eid, f.name.clone()), id);
            self.fns.push(sig); self.fn_bodies.push((id, mi, f.reqs.clone(), f.ens.clone(), f.body.clone()));
        } else { self.diags.error("E100", f.span, format!("unknown receiver type '{rn}'")); }
    }

    pub(super) fn lookup_enum_method(&mut self, arena: &Arena, eid: EnumId, name: &str, extra_args: &[TyId], span: Span, report: bool) -> Option<FnId> {
        self.mono_limit_hit = false;
        if extra_args.is_empty() && let Some(&fid) = self.enum_method_map.get(&(eid, name.to_string())) { return Some(fid); }
        if self.generic_methods.is_empty() { return None; }
        let (tmod, tname, rargs) = match &self.types.enums[eid.0 as usize].generic_origin {
            Some(o) => o.clone(),
            None => (self.types.enums[eid.0 as usize].module, self.types.enums[eid.0 as usize].name.clone(), Vec::new()),
        };
        let tmpl = self.generic_methods.get(&(tmod, tname.clone(), name.to_string()))?.clone();
        let rparams = if tmpl.recv_type_params.is_empty() && !rargs.is_empty() {
            self.generic_enums[tmod].get(&tname).map_or_else(Vec::new, |g| g.type_params.clone())
        } else { tmpl.recv_type_params.clone() };
        let extra = self.pad_type_args(name, &tmpl.type_params, extra_args, span, report);
        let key = (eid, name.to_string(), extra.clone());
        if let Some(&fid) = self.mono_enum_methods.get(&key) { return Some(fid); }
        if !self.check_mono_limit(&rargs, span, report) || !self.check_mono_limit(&extra, span, report) { return None; }
        let mangled = if extra.is_empty() { name.to_string() } else { self.try_mangle(name, &extra, span, report)? };
        if super::mono_name::has_compact_fn_name_collision(&self.fns, tmod, None, Some(eid), &mangled) {
            self.mono_error(span, report, "generic specialization name fingerprint collision"); return None;
        }
        let mut subst = Self::make_subst(&rparams, &rargs);
        subst.extend(Self::make_subst(&tmpl.type_params, &extra));
        let fid = FnId(self.fns.len() as u32);
        self.mono_enum_methods.insert(key, fid);
        if extra.is_empty() { self.enum_method_map.insert((eid, name.to_string()), fid); }
        self.push_mono_fn(arena, fid, tmod, None, mangled, &tmpl, subst, span);
        self.fns[fid.0 as usize].recv_enum = Some(eid);
        Some(fid)
    }

    pub(super) fn try_enum_method_call(&mut self, ctx: &mut FnCtx, recv: Option<ExprId>, eid: EnumId, name: &str, call: &super::call::CallSite<'_>) -> Option<TyId> {
        let fid = if call.type_args.is_empty() && let Some(&f) = self.enum_method_map.get(&(eid, name.to_string())) { f }
        else if !call.type_args.is_empty() {
            let extra: Vec<TyId> = call.type_args.iter().map(|te| self.resolve_type_ctx(call.arena, ctx, te, call.span)).collect();
            match self.lookup_enum_method(call.arena, eid, name, &extra, call.span, ctx.report) { Some(f) => f, None => return self.mono_limit_hit.then(|| { self.check_args_untyped(ctx, call); self.types.error }) }
        } else {
            if self.generic_methods.is_empty() { return None; }
            let (tmod, tname, rargs) = match &self.types.enums[eid.0 as usize].generic_origin {
                Some(o) => o.clone(),
                None => (self.types.enums[eid.0 as usize].module, self.types.enums[eid.0 as usize].name.clone(), Vec::new()),
            };
            let tmpl = self.generic_methods.get(&(tmod, tname.clone(), name.to_string()))?.clone();
            let inferred = if tmpl.type_params.is_empty() { Some(Vec::new()) } else {
                let rps = if tmpl.recv_type_params.is_empty() && !rargs.is_empty() { self.generic_enums[tmod].get(&tname).map_or_else(Vec::new, |g| g.type_params.clone()) } else { tmpl.recv_type_params.clone() };
                let mut preset = Self::make_subst(&rps, &rargs);
                self.infer_call_targs(ctx, &tmpl.type_params, (tmod, &tmpl.params), call, tmpl.ret.as_ref(), &mut preset)
            };
            let Some(inferred) = inferred else { return Some(self.types.void); };
            match self.lookup_enum_method(call.arena, eid, name, &inferred, call.span, ctx.report) { Some(f) => f, None => return self.mono_limit_hit.then(|| { self.check_args_untyped(ctx, call); self.types.error }) }
        };
        self.check_method_privacy(ctx.module, fid, name, call.span, ctx.report);
        if let Some(r) = recv { self.check_packed_recv(call.arena, ctx, r, call.span); }
        if ctx.report {
            let res = recv.map_or(ExprRes::Fn(fid), |r| ExprRes::MethodCall { recv: r, func: fid });
            self.expr_res.insert(call.callee, res.clone());
            self.expr_res.insert(call.id, res);
        }
        Some(self.finish_fn_call(ctx, fid, call))
    }

    pub(super) fn check_drop_val(&mut self, ctx: &mut FnCtx, call: &super::call::CallSite<'_>) -> TyId {
        self.check_arity(ctx, "drop_val", 1, call.args.len(), call.span);
        let mut cfid = None;
        if let Some(a0) = call.args.first() {
            let pt = self.check_expr(call.arena, ctx, a0.value, None);
            match *self.types.get(pt) {
                Ty::Ptr { is_const: true, .. } if ctx.report => self.diags.error("E114", call.arena.get_expr(a0.value).1, "'drop_val' requires a mutable pointer"),
                Ty::Ptr { is_const: false, inner } => if let Some(cf) = self.lookup_close_fn(call.arena, inner, call.span, ctx.report) {
                    cfid = Some(cf);
                    self.apply_close(ctx, cf, call.span, true);
                },
                _ if ctx.report && pt != self.types.error => self.diags.error("E116", call.arena.get_expr(a0.value).1, format!("'drop_val' expects '*T', got '{}'", self.types.display(pt))),
                _ => {}
            }
        }
        for a in call.args.iter().skip(1) { self.check_expr(call.arena, ctx, a.value, None); }
        if ctx.report { self.expr_res.insert(call.id, ExprRes::Builtin(Builtin::DropVal(cfid))); }
        self.types.void
    }
}
