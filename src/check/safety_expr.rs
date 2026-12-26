use super::{collect::Checker, fx::*};
use super::safety::projection::retaining_args::RetainingCall;
use super::safety_state::*;
use super::safety_sum::*;
use super::safety_util::*;
use super::*;

impl Checker<'_> {
    pub(super) fn invalidation_msg(owner: &str, subject: Option<std::fmt::Arguments<'_>>) -> String {
        if owner.starts_with("__source$") {
            let subject = subject.unwrap_or(format_args!("use of this value"));
            format!("{subject} after the loop closed its temporary buffer (bind the buffer before the loop and any container that borrows it)")
        } else if let Some(subject) = subject {
            let s = subject.to_string();
            format!("{} invalidated by mutation of '{owner}'", if s.contains("'__iter$") { "active loop iterator" } else { &s })
        } else {
            format!("value is invalidated by 'defer'/'use' cleanup of '{owner}'")
        }
    }
    pub(super) fn emit_e130(&mut self, sc: &mut SCtx, key: u32, span: Span, msg: String, mutation: Option<Span>, view: Option<(&Arena, VarId)>) {
        if !sc.seen_e130.insert(key) { return; }
        let binding = view.and_then(|(arena, v)| self.view_site(arena, sc, v)); self.diags.error("E130", span, msg);
        let d = self.diags.items.last_mut().unwrap(); d.mutation = mutation; d.binding = binding;
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn read_expr(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, dest: Dest, proj: u8) -> bool {
        let (projected, storage_proj) = (proj != 0, proj >= 2);
        let (ret_pos, consume) = (dest == Dest::Return, dest.takes());
        let (e, span) = arena.get_expr(id);
        if let Some(&ExprRes::FnVal(f)) = self.expr_res.get(&id) { self.check_par_call_send(f, None, span, sc); }
        if let Some(r) = self.safety_block_expr(arena, id, sum, sc, st, dest) { return r; }
        if ret_pos {
            let rt = sc.auto.caller.map(|f| self.fns[f.0 as usize].ret);
            self.check_temp_view(arena, id, rt.unwrap_or(NO_TY), sum, sc,
                "cannot return a view of a temporary owner (return the owner and take the view in the caller)");
        }
        let esc = match e {
            Expr::Ident(n) => {
                if self.is_local_expr(id) && let Some(v) = sc.lookup(n) {
                    if st.closed.contains(&v) { self.emit_e123(sc, id, span, format!("use of closed/freed variable '{n}'")); }
                    else if st.moved.contains(&v) { self.emit_e123(sc, id, span, format!("use of moved owning value '{n}'")); }
                    else if let Some(&Invalidation { reported, mutation, .. }) = st.invalidated.get(&v) {
                        let msg = self.stale_use_msg(sc, reported, n);
                        self.emit_e130(sc, id.0, span, msg, mutation, Some((arena, v)));
                    }
                    if consume && sum.is_move_expr(&self.types, &self.expr_ty, id) && !self.ret_owner_view(id, ret_pos, sc) { self.consume_place(arena, id, sum, sc, st); }
                    st.alias.contains(&v) || self.is_ty(id, |t| matches!(t, Ty::Array { .. })) && !(ret_pos && self.returns_array(id, sc))
                } else if let Some(ExprRes::Capture(ci, _)) = self.expr_res.get(&id) {
                    if let Some(&v) = sc.cap_vids.get(*ci) {
                        if st.closed.contains(&v) { self.emit_e123(sc, id, span, format!("use of closed/freed variable '{n}'")); }
                        else if st.moved.contains(&v) { self.emit_e123(sc, id, span, format!("use of moved owning value '{n}'")); }
                        else if let Some(&Invalidation { reported, mutation, .. }) = st.invalidated.get(&v) {
                            let msg = self.stale_use_msg(sc, reported, n);
                            self.emit_e130(sc, id.0, span, msg, mutation, Some((arena, v)));
                        }
                    }
                    if consume && sum.is_move_expr(&self.types, &self.expr_ty, id) && !self.ret_owner_view(id, ret_pos, sc) { self.consume_place(arena, id, sum, sc, st); }
                    false
                } else {
                    let esc = self.read_bound_field(arena, id, sc, st, projected, dest);
                    if consume && sum.is_move_expr(&self.types, &self.expr_ty, id) && !self.ret_owner_view(id, ret_pos, sc) { self.consume_place(arena, id, sum, sc, st); }
                    esc
                }
            }
            Expr::AddrOf(inner) => {
                self.check_addrof_temp(arena, id, *inner, sum, sc);
                if !sc.in_trust && !self.is_ty(id, |t| matches!(t, Ty::Ptr { is_const: true, .. })) && self.in_ar_place(arena, &sum.is_ar, *inner) { self.invalidate_target_arena(arena, sum, sc, st, *inner, span); }
                self.safety_place(arena, *inner, sum, sc, st)
            }
            Expr::Call { callee, args, .. } => self.safety_call(arena, id, *callee, args, span, sum, sc, st)
                || self.array_call_storage(arena, id),
            Expr::FStr(ps) => {
                for (i, p) in ps.iter().enumerate() {
                    let FPart::Expr(x, _) = p else { continue };
                    let _ = self.plan_arg_view(arena, sc, sum, id, i, *x);
                    self.plan_fstr_part(arena, sc, sum, *x);
                    self.safety_expr(arena, *x, sum, sc, st, self.receiver_dest(*x, sum));
                }
                self.is_format_view_ty(self.expr_ty[id.0 as usize])
            }
            Expr::ArrayLit(es) => {
                self.check_elements((arena, sum, st), sc, id, es.iter().copied(), span);
                let et = self.array_element_type(id);
                let mut a = false;
                for (i, &x) in es.iter().enumerate() {
                    self.check_temp_owner_view(arena, x, et, sum, sc);
                    let e = if self.is_borrowed_view(x, et) { self.safety_expr(arena, x, sum, sc, st, Dest::Read) } else { self.operand(arena, x, sum, sc, st, i + 1 < es.len()) };
                    a |= self.stored_escape(arena, x, et, e, sum, sc, st);
                }
                a || (ret_pos && sc.esc_ret && !self.returns_array(id, sc)) || self.is_ty(id, |t| matches!(t, Ty::Slice { .. } | Ty::Str | Ty::Bytes))
            }
            Expr::StructLit { fields, .. } => {
                let ty = self.expr_ty[id.0 as usize];
                self.check_chan_send(ty, span, sc);
                if ty != NO_TY && let Ty::Struct(sid) = *self.types.get(ty)
                    && self.types.owned_invoke(sid).is_some() && !self.check_owned_fields(arena, fields, sum, sc, st) { return false; }
                self.check_elements((arena, sum, st), sc, id, fields.iter().map(|f| f.value), span);
                let (mut a, mut bad_pack, mut packed) = (false, false, Vec::new());
                for (fi, f) in fields.iter().enumerate() {
                    let ft = self.view_field_type(arena, id, fi, f);
                    self.check_temp_owner_view(arena, f.value, ft, sum, sc);
                    if let Some(v) = self.trusted_pack_direct_owner(arena, (id, fi), f, sum, sc, st) { packed.push(v); }
                    let escapes = if self.is_borrowed_view(f.value, ft) { self.safety_expr(arena, f.value, sum, sc, st, Dest::Read) } else { self.operand(arena, f.value, sum, sc, st, fi + 1 < fields.len()) };
                    let fe = self.stored_escape(arena, f.value, ft, escapes, sum, sc, st);
                    if fe { a = true; if sc.in_trust && !self.trusted_pack_field(arena, f.value, ft, sum, sc, st) { bad_pack = true; } }
                }
                if a && !bad_pack && self.trusted_own_param_pack(arena, (id, ret_pos), &packed, sum, sc, st) { a = false; }
                a
            }
            Expr::ChainedCmp { vals, .. } => { self.lazy_operands(arena, vals, 2, sum, sc, st, Dest::Read); false }
            Expr::Cast { inner, .. } => {
                let (t, from) = (self.expr_ty[id.0 as usize], self.expr_ty[inner.0 as usize]);
                let next = if t == from || (t != NO_TY && self.types.unwrap_opt(t) == Some(from)) { dest }
                    else if self.owner_view(*inner, t) { Dest::Read } else { dest.value() };
                let ie = self.safety_expr(arena, *inner, sum, sc, st, next);
                ie || ((matches!(arena.get_expr(*inner).0, Expr::ArrayLit(_)) || self.temp_array_slice(arena, *inner, sc)) && t != NO_TY && self.types.is_slice_like(self.types.unwrap_opts(t)))
                    || self.owner_view_escapes(arena, *inner, t, sum, sc, st)
            }
            Expr::Try(inner) => {
                if matches!(dest, Dest::Read | Dest::Place) { self.check_opt_try_place(arena, id, sum, sc, false); }
                let ie = self.safety_expr(arena, *inner, sum, sc, st, dest.nested());
                if self.try_can_exit(id, *inner) { self.check_exit(arena, sum, sc, st); }
                ie
            }
            Expr::Unary { inner, .. } => { self.safety_expr(arena, *inner, sum, sc, st, Dest::Read); false }
            Expr::Deref(inner) => {
                if !projected && dest != Dest::Place { self.plan_deref(arena, id, sc, sum); }
                let be = self.safety_expr(arena, *inner, sum, sc, st, Dest::Read);
                if consume && sum.is_move_expr(&self.types, &self.expr_ty, id) && !self.ret_owner_view(id, ret_pos, sc) { self.consume_place(arena, id, sum, sc, st); }
                be && (storage_proj || dest == Dest::Place || self.deref_escapes(arena, id, sc, st))
            }
            Expr::Field { .. } if self.folded_field(id) => false,
            Expr::Field { base, name } => {
                if !projected && dest != Dest::Place { self.plan_deref(arena, id, sc, sum); }
                let temporary = self.plan_projection(arena, sc, sum, id, *base, dest);
                let carries_ref = name == "ptr" || self.is_escape_expr_ty(id);
                let arr_ret = ret_pos && self.returns_array(id, sc);
                let arr_ref = self.is_ty(id, |t| matches!(t, Ty::Array { .. })) && !arr_ret;
                let base_storage = storage_proj || name == "ptr" || arr_ref
                    || matches!(self.expr_res.get(&id), Some(ExprRes::MethodCall { .. } | ExprRes::IfaceCall { .. }));
                let skip_e130 = !carries_ref && matches!(self.expr_res.get(&id), Some(ExprRes::FieldAccess(..))) && self.can_skip_e130(arena, *base);
                let be = if skip_e130 && let Some((v, _)) = self.extract_var_path(arena, *base, sc)
                    && !sc.match_owners.contains(&(v, true)) && !self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) {
                    let mut cur = *base;
                    loop { match arena.get_expr(cur).0 {
                        Expr::Field { base: b, .. } | Expr::Deref(b) | Expr::Cast { inner: b, .. } => cur = *b,
                        Expr::Index { base: b, idx, .. } => { self.check_index_arg(arena, *b, *idx, sum, sc, st); cur = *b; }
                        Expr::Slice { base: b, start, end } => { for x in [*start, *end].into_iter().flatten() { self.check_index_arg(arena, *b, x, sum, sc, st); } cur = *b; }
                        _ => break,
                    }}
                    let nm = sc.name_of(v).to_string();
                    if st.closed.contains(&v) { self.emit_e123(sc, *base, span, format!("use of closed/freed variable '{nm}'")); }
                    else if st.moved.contains(&v) { self.emit_e123(sc, *base, span, format!("use of moved owning value '{nm}'")); }
                    st.alias.contains(&v)
                } else { self.safety_expr_proj(arena, *base, sum, sc, st, self.receiver_dest(*base, sum), if base_storage { 2 } else { 1 }) };
                if let Some(root) = temporary { self.invalidate_temp(arena, root, sum, sc, st); }
                if !projected { self.check_closed_field(arena, id, sc, st); }
                let is_skip_scalar = matches!(self.expr_res.get(&id), Some(ExprRes::FieldAccess(..))) && !carries_ref && { let bt = self.expr_ty[base.0 as usize]; bt != NO_TY && self.vec_buf_elem(bt).is_some() };
                if !st.intra.is_empty() && dest != Dest::Place && !is_skip_scalar && !(projected && { let it = self.expr_ty[id.0 as usize]; it != NO_TY && self.vec_buf_elem(it).is_some() }) { self.intra_check_read(arena, id, sc, st); }
                if consume && sum.is_move_expr(&self.types, &self.expr_ty, id) && !self.ret_owner_view(id, ret_pos, sc) { self.consume_field(arena, id, sum, sc, st, ret_pos); }
                (be && (carries_ref || arr_ref || storage_proj || matches!(self.expr_res.get(&id), Some(ExprRes::MethodCall { .. } | ExprRes::IfaceCall { .. }))))
                    || (arr_ref && (self.local_root_vid(arena, id, sc).is_some() || self.with_copy_root(arena, id, sc)))
                    || self.array_call_storage(arena, id) || (matches!(self.expr_res.get(&id), Some(ExprRes::FieldAccess(sid, _)) if self.owning_field_view(id, *sid, sum, sc))
                        && !self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) && self.place_root(arena, *base, sc, true).is_some_and(|v| !sc.is_ref_param(v)))
            }
            Expr::Slice { base, start, end } => {
                let temporary = if dest.discards() { self.plan_projection(arena, sc, sum, id, id, dest) } else { None };
                if self.warn_leaks && sum.is_owning_expr(&self.types, &self.expr_ty, *base) {
                    self.warn_projection(arena, sc, sum, self.field_root(arena, *base));
                }
                let be = self.safety_expr_proj(arena, *base, sum, sc, st, self.receiver_dest(*base, sum), 2);
                for x in [*start, *end].into_iter().flatten() { self.check_index_arg(arena, *base, x, sum, sc, st); }
                if let Some(root) = temporary { self.invalidate_temp(arena, root, sum, sc, st); }
                let bt = self.expr_ty[base.0 as usize];
                if !be && bt != NO_TY && matches!(self.types.get(bt), Ty::Array { .. }) {
                    self.local_root_vid(arena, *base, sc).is_some() || self.temp_array_root(arena, *base) || self.with_copy_root(arena, *base, sc)
                } else if !be && bt != NO_TY && let Some((_, is_ptr, _)) = self.vec_buf_elem(bt) {
                    let rvid = self.local_root_vid(arena, *base, sc);
                    let is_temp = rvid.is_none() && !is_ptr && self.escape_store_target(arena, *base, sum, sc, st, true).is_none();
                    is_temp || (!is_ptr && rvid.is_some_and(|v| !sc.is_ref_param(v)))
                        || rvid.is_some_and(|v| st.alias.contains(&v) || st.raii.contains(&v) || st.deferred.contains(&v))
                } else { be }
            }
            Expr::Index { base, idx, .. } => {
                let temporary = self.plan_projection(arena, sc, sum, id, *base, dest);
                let arr_ret = ret_pos && self.returns_array(id, sc);
                let arr_ref = self.is_ty(id, |t| matches!(t, Ty::Array { .. })) && !arr_ret;
                let base_proj = if storage_proj || arr_ref { 2 } else { u8::from(projected) };
                let be = self.safety_expr_proj(arena, *base, sum, sc, st, self.receiver_dest(*base, sum), base_proj);
                self.check_index_arg(arena, *base, *idx, sum, sc, st);
                if let Some(root) = temporary { self.invalidate_temp(arena, root, sum, sc, st); }
                if let Some((v, p)) = self.extract_var_path(arena, id, sc) && !p.is_empty() && st.is_path_closed(v, &p) {
                    self.emit_e123(sc, id, span, format!("use of closed element '{}{p}'", sc.name_of(v)));
                }
                if consume && sum.is_move_expr(&self.types, &self.expr_ty, id) && !self.ret_owner_view(id, ret_pos, sc) { self.consume_place(arena, id, sum, sc, st); }
                be && (arr_ref || storage_proj || self.is_escape_expr_ty(id) && (!consume || self.array_contents_escape(*base, sc, st)))
                    || (arr_ref && self.with_copy_root(arena, id, sc))
                    || self.array_call_storage(arena, id)
            }
            Expr::Coalesce { lhs, rhs } => self.safety_coalesce(arena, id, *lhs, *rhs, sum, sc, st, dest),
            Expr::Binary { op: BinOp::LogAnd | BinOp::LogOr, lhs, rhs } => {
                self.lazy_operands(arena, &[*lhs, *rhs], 1, sum, sc, st, Dest::Read); false
            }
            Expr::Binary { op, lhs, rhs } => {
                let cmp = matches!(op, BinOp::Eq | BinOp::Ne);
                if cmp { self.plan_cmp_views(arena, sc, sum, id, *lhs, *rhs); }
                let d = if op.is_cmp() && arena.presence_operand(*lhs, *rhs).is_some() { Dest::Statement } else { Dest::Read };
                let le = self.safety_expr(arena, *lhs, sum, sc, st, if d == Dest::Read { self.receiver_dest(*lhs, sum) } else { d });
                let guard = if cmp { self.byte_cleanup(arena, *lhs).and_then(|v| self.pending_receiver(sc, v, sum)) } else { None };
                let pin = self.pin_cmp_view(arena, *lhs, cmp && d == Dest::Read && self.cmp_reads_view(*lhs, *rhs), sum, sc, st);
                let offset = matches!(op, BinOp::Add | BinOp::Sub);
                let re = if offset && self.is_ty(*lhs, |t| matches!(t, Ty::Ptr { .. })) {
                    self.check_index_arg(arena, *lhs, *rhs, sum, sc, st)
                } else { self.safety_expr(arena, *rhs, sum, sc, st, if d == Dest::Read { self.receiver_dest(*rhs, sum) } else { d }) };
                if let Some(p) = pin { self.check_cmp_view(arena, id, *lhs, p, true, true, sc, st); }
                if cmp && let Some(v) = self.byte_cleanup(arena, *rhs) { self.invalidate_temp(arena, v, sum, sc, st); }
                self.finish_receiver(arena, guard, sum, sc, st);
                offset && (le || re)
            }
            Expr::InList { val, items } => {
                self.plan_in_list_view(arena, sc, sum, id, *val, items);
                self.safety_expr(arena, *val, sum, sc, st, self.receiver_dest(*val, sum));
                self.lazy_in_items(arena, id, *val, items, sum, sc, st); false
            }
            Expr::Catch { inner, arms, propagate } => return self.safety_catch(arena, id, *inner, arms, *propagate, span, sum, sc, st, dest),
            Expr::Lambda { .. } => self.safety_lambda(arena, id, span, sum, sc, st),
            _ => false,
        };
        if ret_pos && !st.diverged && sc.esc_ret && (esc || self.ret_view_escapes(arena, id, sum, sc, st) || (!st.intra.is_empty() && self.intra_expr_escapes(arena, id, sc, st))) {
            self.return_escape(arena, id, span, sum, sc, st);
        }
        esc
    }
    #[allow(clippy::too_many_arguments)]
    fn safety_call(&mut self, arena: &Arena, id: ExprId, callee: ExprId, args: &[CallArg], span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) -> bool {
        self.check_call_send(self.expr_ty[id.0 as usize], span, sc, Some(id));
        let ce = arena.get_expr(callee).0;
        let res = self.expr_res.get(&id).cloned();
        if let Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) = res.as_ref() {
            self.check_par_call_send(*f, Some((id, args)), span, sc);
            self.check_shared_lock_callback(arena, id, *f, args, sum, sc);
        }
        match res.as_ref() {
            Some(ExprRes::MethodCall { recv, func }) if self.is_receiver_cleanup(ce, args, res.as_ref()) => {
                self.close_explicit(arena, id, *recv, sum, sc, st);
                self.invalidate_globals(sc, st, sum.globals.fn_mut_mask(*func), None, id.0 | (1 << 30), span);
                self.note_param_close(*recv, sc, st);
                return false;
            }
            Some(ExprRes::IfaceCall { recv, iface, method }) if self.is_receiver_cleanup(ce, args, res.as_ref()) => {
                self.close_explicit(arena, id, *recv, sum, sc, st);
                self.invalidate_globals(sc, st, sum.globals.iface_mut_mask(*iface, *method), None, id.0 | (1 << 30), span);
                return false;
            }
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::Free))) if args.len() == 1 => {
                let arg = peel_casts(arena, args[0].value);
                self.close_target(arena, id, arg, span, sum, sc, st, "free");
                return false;
            }
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::Realloc))) if args.len() == 2 => {
                self.safety_expr(arena, args[1].value, sum, sc, st, Dest::Read);
                let arg = peel_casts(arena, args[0].value);
                self.close_target(arena, id, arg, span, sum, sc, st, "realloc");
                return false;
            }
            Some(ExprRes::Builtin(Builtin::DropVal(cf))) if args.len() == 1 => {
                let arg = args[0].value;
                if let Some(f) = cf {
                    self.close_explicit(arena, id, arg, sum, sc, st);
                    self.invalidate_globals(sc, st, self.close_globals_mask(sum, *f), None, id.0 | (1 << 30), span);
                    self.note_param_close(arg, sc, st);
                } else { self.safety_expr(arena, arg, sum, sc, st, Dest::Read); }
                return false;
            }
            Some(ExprRes::PushFStr { recv, push_fn, .. }) => {
                self.check_call_aliasing(arena, id, callee, args, res.as_ref(), sum, sc, st, span);
                if let Some(r) = *recv { self.check_push_fstr_recv(arena, sc, st, sum, (*push_fn, r, id)); }
                for a in args { self.safety_expr(arena, a.value, sum, sc, st, Dest::Read); }
                if let Some(r) = *recv {
                    self.check_receiver_live(arena, r, span, sc, st);
                    let key = id.0 | (1 << 30);
                    self.invalidate_target(arena, sum, sc, st, r, key, span);
                    self.invalidate_globals(sc, st, sum.globals.fn_mut_mask(*push_fn), None, key, span);
                    if self.in_ar_place(arena, &sum.is_ar, r) { self.invalidate_target_arena(arena, sum, sc, st, r, span); }
                }
                return false;
            }
            Some(ExprRes::TypeSize(_) | ExprRes::TypeAlign(_)) => return false,
            _ => {}
        }
        if sc.in_trust && matches!(res, Some(ExprRes::Builtin(Builtin::MemCopy))) && args.len() == 3 { self.revive_trust_dst(arena, args[0].value, sc, st); }
        self.check_call_aliasing(arena, id, callee, args, res.as_ref(), sum, sc, st, span);
        let pending_recv = if let Some(&ExprRes::MethodCall { func, recv }) = res.as_ref() {
            self.plan_receiver_checked(arena, sc, sum, func, recv, id)
        } else { None };
        let mut recv_esc = false;
        if !matches!(ce, Expr::Ident(_)) || matches!(res, None | Some(ExprRes::Local(_))) { recv_esc = self.safety_expr(arena, callee, sum, sc, st, Dest::Read); }
        let ord = self.call_arg_order.get(&id).cloned();
        let known = if matches!(res, None | Some(ExprRes::Local(_))) {
            self.known_fn(callee, args.len()).map(ExprRes::Fn)
        } else { None };
        let dispatch = known.as_ref().or(res.as_ref());
        let wide = args.len() >= 64 || ord.as_ref().is_some_and(|o| o.iter().any(|&p| p >= 63));
        let track = match dispatch {
            Some(ExprRes::IfaceCall { .. }) => true,
            Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) => wide || !sum.fn_stores_arg[f.0 as usize].is_empty(),
            _ => self.is_ty(callee, |t| matches!(t, Ty::Closure { .. }) || (args.len() > 1 && matches!(t, Ty::FnPtr { .. }))),
        };
        let extra_recv = match res.as_ref() {
            Some(ExprRes::IfaceCall { recv, .. }) => Some(*recv),
            Some(ExprRes::MethodCall { recv, func }) if wide || sum.fn_stores_arg[func.0 as usize].len() > 1 => Some(*recv),
            _ => None,
        };
        let mut arg_owns = Vec::with_capacity(if track { args.len() + usize::from(extra_recv.is_some()) } else { 0 });
        let (mut arg_escs, mut any_esc, mut view_close) = (Vec::with_capacity(args.len()), false, 0);
        let guard = pending_recv.and_then(|owner| self.pending_receiver(sc, owner, sum));
        let mark = (sc.index_roots.len(), sc.auto.callback);
        self.reserve_callback(arena, id, dispatch, args, sum, sc, st);
        if pending_recv.is_some() { self.check_receiver_args(arena, sc, sum, id, args); }
        for (i, a) in args.iter().enumerate() {
            let pi = ord.as_ref().and_then(|o| o.get(i).copied()).unwrap_or(i);
            let (pt, owner) = self.plan_call_view(arena, sc, sum, id, callee, i, pi, a.value);
            let view = self.is_borrowed_view(a.value, pt);
            let later_exit = args[i + 1..].iter().any(|x| super::fstr::may_exit(arena, x.value));
            let prev_aa = std::mem::replace(&mut sc.auto.allowed_addr, self.allow_close_addr(arena, res.as_ref(), pi, a.value, later_exit, sum));
            let mut ae = if view { self.safety_expr(arena, a.value, sum, sc, st, self.view_dest(a.value, pt, sum)) }
                else { self.operand(arena, a.value, sum, sc, st, i + 1 < args.len()) };
            sc.auto.allowed_addr = prev_aa;
            if !self.globals.is_empty() && (view || owner != a.value) && !st.diverged {
                view_close |= self.pending_view(sc, sum, owner, later_exit);
            }
            if pt != NO_TY { ae = self.stored_escape(arena, a.value, pt, ae, sum, sc, st); }
            if track { arg_owns.push(self.binding_owners(arena, a.value, if view { pt } else { NO_TY }, sum, sc, st)); }
            any_esc |= ae;
            arg_escs.push(ae);
        }
        sc.index_roots.truncate(mark.0); sc.auto.callback = mark.1;
        if let Some(recv) = extra_recv && !args.is_empty() {
            arg_owns.push(self.recv_arg_owners(arena, recv, res.as_ref(), sum, sc, st));
        }
        let (key, mut ret) = (id.0 | (1 << 30), false);
        if let Some(ExprRes::Fn(f)) = res.as_ref() && sum.mutates_receiver(*f) && let Some(sv) = sc.self_vid {
            st.invalidate_param_views(None, Some(span));
            let index = if !sc.iter_owners.is_empty() && sc.index_roots.is_empty() { self.iter_forward(arena, sum, sc, None, key) } else { Default::default() };
            let field = sum.scalar_receiver(*f).then_some(super::safety::cursor::ADVANCE);
            self.invalidate_write(sc, st, (sv, index), None, key, span, field, false, None);
            if sum.arena_mutates_slot(*f, 0) || sum.closes_slot(*f, 0) || sum.fn_backing_mut[f.0 as usize] & 1 != 0 { self.invalidate_arena_owner(st, sv, None, Some(span)); }
        }
        match dispatch {
            Some(ExprRes::MethodCall { recv, func }) => {
                let rt = self.expr_ty[recv.0 as usize];
                let can_st = rt != NO_TY && can_store_escape(&self.types, self.mod_meta(), rt, &mut Vec::new());
                let rvid = self.local_root_vid(arena, *recv, sc);
                let recv_is_ptr = self.is_ty(*recv, |t| matches!(t, Ty::Ptr { .. }));
                let recv_is_temp = rvid.is_none() && !recv_is_ptr && (self.with_copy_root(arena, *recv, sc) || self.escape_store_target(arena, *recv, sum, sc, st, true).is_none());
                let by_val = self.is_uninit_method(*func, "take") || self.is_uninit_method(*func, "take_live") || self.is_cell_method(*func, "get") || self.is_cell_method(*func, "replace") || self.is_cell_method(*func, "swap") || self.pure_cursor_recv(arena, *recv, *func, sum, sc);
                let recv_is_local = recv_esc || (!by_val && (recv_is_temp || (!recv_is_ptr && rvid.is_some_and(|v| !sc.is_ref_param(v)))))
                    || rvid.is_some_and(|v| st.alias.contains(&v) || st.raii.contains(&v) || st.deferred.contains(&v));
                if recv_is_local && sum.stores_to_global(*func, 0) && !self.erased.generated.contains(func) {
                    self.emit_e122(sc, span, "method may store a reference to the local receiver in a global (use a global receiver or copy the data)".into());
                }
                if sum.closes_slot(*func, 0) { self.close_argument(arena, id, *recv, *func, 0, span, sum, sc, st); }
                else if sum.mutates_receiver(*func) {
                    self.arm_call(arena, *recv, id, sc, st);
                    let views = self.writes_view_record(sum, st, *recv) || self.writes_view_storage(sum, st, *recv);
                    self.invalidate_via(arena, sum, sc, st, (*recv, None, views), key, span);
                    self.clear_container_borrows(arena, *recv, *func, sc, st);
                    if sum.arena_mutates_slot(*func, 0) || self.in_ar_place(arena, &sum.is_ar, *recv) { self.invalidate_target_arena(arena, sum, sc, st, *recv, span); }
                    else if sum.fn_backing_mut[func.0 as usize] & 1 != 0 { self.invalidate_storage(arena, sum, sc, st, *recv, span); }
                }
                let local = recv_is_local && (recv_esc || !rvid.is_some_and(|v| self.input_view(arena, sum, sc, st, *recv, *func, v)));
                ret = self.check_call_args(arena, id, *func, Some((*recv, rvid, can_st, local, recv_is_local)), args, ord.as_deref(), &arg_escs, &arg_owns, key, span, sum, sc, st);
            }
            Some(ExprRes::IfaceCall { recv, iface, method }) => {
                ret = self.safety_iface_call(arena, id, *recv, *iface, *method, args, ord.as_deref(), &arg_escs, &arg_owns, any_esc, recv_esc, key, span, sum, sc, st);
            }
            Some(ExprRes::Fn(func)) => ret = self.check_call_args(arena, id, *func, None, args, ord.as_deref(), &arg_escs, &arg_owns, key, span, sum, sc, st),
            Some(ExprRes::Builtin(_)) if self.is_div_call(arena, id) => { st.diverged = true; }
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::Sha256Block))) => if let Some(a0) = args.first() {
                let pl = if let Expr::AddrOf(p) = arena.get_expr(a0.value).0 { *p } else { a0.value };
                self.invalidate_target(arena, sum, sc, st, pl, key, span);
            },
            Some(ExprRes::ExternFn(eid)) => {
                if self.externs[eid.0 as usize].effects.0 & Effects::STATE.0 != 0 {
                    self.invalidate_globals(sc, st, super::safety::globals::GLOB_ANY_BIT, None, key, span);
                }
            }
            Some(ExprRes::Builtin(_)) => {}
            Some(ExprRes::EnumConstruct(..)) => ret = any_esc,
            _ => {
                let ct = self.expr_ty[callee.0 as usize];
                if ct != NO_TY && matches!(self.types.get(ct), Ty::FnPtr { .. } | Ty::Closure { .. }) {
                    ret = self.safety_fnptr_call(arena, id, callee, ct, args, &arg_escs, &arg_owns, any_esc, recv_esc, key, span, sum, sc, st);
                }
            }
        }
        if view_close != 0 { self.invalidate_globals(sc, st, view_close, None, key, span); }
        self.finish_receiver(arena, guard, sum, sc, st);
        ret
    }
    #[allow(clippy::too_many_arguments)]
    fn check_call_args(&mut self, arena: &Arena, id: ExprId, func: FnId, recv: Option<(ExprId, Option<VarId>, bool, bool, bool)>, args: &[CallArg], ord: Option<&[usize]>, arg_escs: &[bool], arg_owns: &[OwnerPair], key: u32, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) -> bool {
        let rebind = if recv.is_none() && args.len() == 2 && arg_owns.len() == 2 {
            self.wrapper_rebind(arena, (id, func), arg_owns, sum, sc, st)
        } else { None };
        self.invalidate_mut_ptr_args(arena, id, func, args, ord, span, sum, sc, st, key);
        self.invalidate_globals(sc, st, sum.globals.fn_mut_mask(func), None, key, span);
        if args.len() > 1 && recv.is_none() { self.apply_setter(arena, id, func, sum, sc, st); }
        let before = self.diags.items.len();
        let retaining = (!arg_owns.is_empty()).then(|| std::mem::replace(&mut sc.retaining_call, RetainingCall::new(span)));
        if recv.is_none() && arg_owns.len() > 1 { self.taint_mut_ptr_args(arena, id, func, None, args, ord, arg_escs, arg_owns, span, sum, sc, st); }
        let ptr_reports = before..self.diags.items.len();
        if let Some(r) = rebind {
            st.bind(r.target, arg_escs[r.source], r.param, arg_owns[r.source].clone());
            self.bind_checked_value(arena, r.target, args[r.source].value, sum, sc, st);
            if let Some((w, slot)) = r.wrapper { sc.auto.wrapper_slots.insert(w, (slot, r.target)); }
        }
        let fm = sum.fn_ret_borrows[func.0 as usize] | sum.fn_ret_arena[func.0 as usize];
        let mut ret_esc = recv.is_some_and(|(_, _, _, rl, _)| rl && fm & 1 != 0);
        for (ai, &ae) in arg_escs.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let at = self.expr_ty[args[ai].value.0 as usize];
            if sum.closes_slot(func, pi + 1) && at != NO_TY {
                if sum.is_owning_ty(&self.types, at) {
                    if sum.fn_closes_ptr[func.0 as usize] & (1 << (pi + 1).min(63)) != 0 {
                        let arg = args[ai].value;
                        let own = self.expr_owners(arena, arg, sum, sc, st);
                        self.check_live_borrow(sc, st, arg, arena.get_expr(arg).1, own.0.into_iter());
                    }
                } else if contains_mut_ptr(&self.types, at, &mut Vec::new()) {
                    self.close_argument(arena, id, args[ai].value, func, pi+1, span, sum, sc, st);
                }
            }
            let pt = self.fns[func.0 as usize].params.get(pi).map_or(NO_TY, |p| p.1);
            self.check_call_temp_owner_view(arena, func, pi + 1, args[ai].value, pt, sum, sc);
            if ae && self.is_format_view_ty(at) && matches!(arena.get_expr(args[ai].value).0, Expr::FStr(_))
                && self.reject_format_view(arena, sc, sum, (func, pi + 1), recv.map(|r| r.0), args[ai].value) { continue; }
            if pi >= 63 && self.wide_forward(arena, id, args[ai].value, &arg_owns[ai], sum, sc) {
                ret_esc |= ae;
            } else if sum.stores_to_global(func, pi + 1) {
                if ae { self.global_escape(sc, span, arena.get_expr(args[ai].value).1, ai, "call", ptr_reports.clone()); }
                else if !self.globals.is_empty() {
                    let own = arg_owns.get(ai).cloned().unwrap_or_else(|| self.expr_owners(arena, args[ai].value, sum, sc, st));
                    self.check_global_view_escape(&own, span, sum, sc);
                }
            }
            if let Some((rv_e, rvid, can_st, _, _)) = recv && can_st && sum.stores_into(func, 0, pi + 1) {
                if ae { self.taint_retaining_arg(arena, rv_e, args[ai].value, span, sum, sc, st); }
                self.check_temporary_view(arena, args[ai].value, sum, sc);
                let is_cell = self.is_cell_method(func, "set") || self.is_cell_method(func, "replace");
                let ao = !is_cell && sum.fn_stores_arena[func.0 as usize].first().is_some_and(|r| r & (1u64 << (pi + 1).min(63)) != 0);
                self.intra_record_store(arena, rv_e, args[ai].value, ao, !is_cell, sum, sc, st);
                let own = sum.stored_owners(func, 0, pi + 1, &arg_owns[ai]);
                if self.is_wrapper_recv(rv_e) { self.retain_wrapper(arena, rv_e, &own, sum, sc, st); }
                else {
                    let through = self.store_pointees(arena, rv_e, rvid, sum, sc, st);
                    self.retain_through(arena, id, (rv_e, rvid, &through), (args[ai].value, &own, None), sum, sc, st);
                }
            }
            ret_esc |= ae && pi < 63 && fm & (1u64 << (pi + 1)) != 0;
        }
        if let Some((rv, _, _, _, rloc)) = recv && arg_owns.len() > args.len() {
            self.taint_mut_ptr_args(arena, id, func, Some((rv, rloc)), args, ord, arg_escs, arg_owns, span, sum, sc, st);
        }
        self.apply_out_globals(arena, func, recv.map(|r| r.0), args, ord, sum, sc, st);
        self.apply_call_self_stores(arena, func, recv.map(|r| r.0), args, ord, span, sum, sc, st);
        self.apply_call_intra(arena, id, func, recv.map(|r| r.0), args, ord, span, sum, sc, st);
        if let Some(prev) = retaining { self.finish_retaining_call(arena, (id, func, before), sum, sc, prev); }
        ret_esc
    }
    #[allow(clippy::too_many_arguments)]
    fn invalidate_mut_ptr_args(&mut self, arena: &Arena, id: ExprId, func: FnId, args: &[CallArg], ord: Option<&[usize]>, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, key: u32) {
        for (ai, a) in args.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let Some(&(_, pt, _)) = self.fns[func.0 as usize].params.get(pi) else { continue };
            let (is_ptr, ms) = (matches!(self.types.get(pt), Ty::Ptr { is_const: false, .. }), sum.mutates_slot(func, pi + 1));
            if is_ptr && !ms && sum.fn_ret_borrows[func.0 as usize] & (1 << (pi + 1)) != 0
                && !sum.closes_slot(func, pi + 1) && !sum.arena_mutates_slot(func, pi + 1)
                && sc.index_roots.is_empty() && sc.iter_owners.is_empty() && sc.match_owners.is_empty()
                && self.packs_record(arena, sum, func, &mut 64) { continue; }
            if !is_ptr && !(ms && contains_mut_ptr(&self.types, pt, &mut Vec::new())) { continue; }
            let pl = if let Expr::AddrOf(p) = arena.get_expr(a.value).0 { *p } else { a.value };
            if ms && !sum.closes_slot(func, pi + 1) { self.arm_call(arena, pl, id, sc, st); }
            if !is_ptr { self.mutate_wrapper(arena, pl, func, pi, key, span, sum, sc, st); }
            let views = (is_ptr && (self.writes_view_record(sum, st, a.value) || self.writes_view_storage(sum, st, a.value)))
                || self.shared_view_slice(sum, pt);
            self.invalidate_via(arena, sum, sc, st, (pl, Some(pt), views), key, span);
            if ms && !st.retained.is_empty() && (pi >= 63 || sum.fn_backing_mut[func.0 as usize] & (1 << (pi + 1)) != 0) { self.invalidate_incoming(pl, key, span, sc, st, sum); }
            if sum.arena_mutates_slot(func, pi + 1) || (ms && self.in_ar_place(arena, &sum.is_ar, pl)) {
                self.invalidate_target_arena(arena, sum, sc, st, pl, span);
            } else if ms && (pi >= 63 || sum.fn_backing_mut[func.0 as usize] & (1 << (pi + 1)) != 0) {
                self.invalidate_storage(arena, sum, sc, st, pl, span);
            }
        }
    }
}
