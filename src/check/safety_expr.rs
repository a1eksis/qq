use super::{collect::Checker, fx::*, stmt::IfParts};
use super::safety_state::*;
use super::safety_sum::*;
use super::safety_util::*;
use super::*;

impl Checker<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn read_expr(&mut self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, dest: Dest, projected: bool) -> bool {
        let (ret_pos, consume) = (dest == Dest::Return, dest.takes());
        let (e, span) = arena.get_expr(id);
        if let Some(&ExprRes::FnVal(f)) = self.expr_res.get(&id) { self.check_par_call_send(f, span, sc); }
        let mut dfe = 0u64;
        match e {
            Expr::IfExpr { cond_bind, cond, then_body, elifs, else_body } =>
                return self.safety_if(arena, &IfParts { cond_bind, cond: *cond, then_body, elifs, else_body }, sum, sc, st, dest, &mut dfe),
            Expr::MatchExpr { scrut, arms } => return self.safety_match(arena, *scrut, arms, sum, sc, st, dest, &mut dfe),
            Expr::Trust { body, .. } => {
                let prev = sc.in_trust; sc.in_trust = true;
                let r = self.safety_block(arena, body, sum, sc, st, dest, &mut dfe);
                sc.in_trust = prev;
                return r;
            }
            _ => {}
        }
        if ret_pos { let rt = sc.auto.caller.map(|f| self.fns[f.0 as usize].ret); self.check_const_value(arena, id, rt, sum, sc); }
        let esc = match e {
            Expr::Ident(n) => {
                if self.is_local_expr(id) && let Some(v) = sc.lookup(n) {
                    if st.closed.contains(&v) { self.emit_e123(sc, id, span, format!("use of closed/freed variable '{n}'")); }
                    else if st.moved.contains(&v) { self.emit_e123(sc, id, span, format!("use of moved owning value '{n}'")); }
                    else if let Some(&(own, mutation)) = st.invalidated.get(&v) {
                        let on = sc.name_of(own).to_string();
                        self.emit_e130(sc, id.0, span, format!("use of '{n}' invalidated by mutation of '{on}'"), mutation);
                    }
                    if consume && sum.is_owning_expr(&self.types, &self.expr_ty, id) { self.consume_place(arena, id, sum, sc, st); }
                    self.is_ty(id, |t| matches!(t, Ty::Array { .. })) || st.alias.contains(&v)
                } else {
                    let esc = self.read_with_field(arena, id, sc, st, projected);
                    if consume && sum.is_owning_expr(&self.types, &self.expr_ty, id) { self.consume_place(arena, id, sum, sc, st); }
                    esc
                }
            }
            Expr::AddrOf(inner) => {
                if !sc.in_trust && !self.is_ty(id, |t| matches!(t, Ty::Ptr { is_const: true, .. })) && self.in_ar_place(arena, &sum.is_ar, *inner) { self.invalidate_target_arena(arena, sum, sc, st, *inner, span); }
                self.safety_place(arena, *inner, sum, sc, st, &mut dfe)
            }
            Expr::Call { callee, args, .. } => self.safety_call(arena, id, *callee, args, span, sum, sc, st),
            Expr::FStr(ps) => {
                for p in ps { if let FPart::Expr(x, _) = p { self.safety_expr(arena, *x, sum, sc, st, Dest::Read); } }
                self.expr_ty[id.0 as usize] == self.types.str_
            }
            Expr::ArrayLit(es) => {
                self.check_const_array_lit(arena, id, es, sum, sc); self.check_elements((arena, sum, st), sc, id, es.iter().copied(), span);
                let mut a = false;
                for (i, &x) in es.iter().enumerate() {
                    a |= self.operand(arena, x, sum, sc, st, i + 1 < es.len());
                }
                a || (ret_pos && sc.esc_ret) || self.is_ty(id, |t| matches!(t, Ty::Slice { .. } | Ty::Str | Ty::Bytes))
            }
            Expr::StructLit { fields, .. } => {
                let ty = self.expr_ty[id.0 as usize];
                self.check_chan_send(ty, span, sc);
                if ty != NO_TY && let Ty::Struct(sid) = *self.types.get(ty) { self.check_const_struct_lit(arena, sid, fields, sum, sc); self.check_struct_lit_init(sid, ty, fields, span, sc); }
                self.check_elements((arena, sum, st), sc, id, fields.iter().map(|f| f.value), span);
                let sid_opt = (ty != NO_TY).then(|| if let Ty::Struct(s) = *self.types.get(ty) { Some(s) } else { None }).flatten();
                let mut a = false;
                for (fi, f) in fields.iter().enumerate() {
                    let escapes = self.operand(arena, f.value, sum, sc, st, fi + 1 < fields.len());
                    if a { continue; }
                    a = escapes;
                    if let Some(sid) = sid_opt && (matches!(arena.get_expr(f.value).0, Expr::ArrayLit(_))
                        || escapes && self.is_ty(f.value, |t| matches!(t, Ty::Array { .. }))) {
                        let si = &self.types.structs[sid.0 as usize];
                        let k = f.name.as_ref().and_then(|n| si.field_index(n)).unwrap_or(fi);
                        if let Some(fd) = si.fields.get(k) { a = self.stored_escape(arena, f.value, fd.ty, escapes); }
                    }
                }
                a
            }
            Expr::ChainedCmp { vals, .. } => { self.lazy_operands(arena, vals, 2, sum, sc, st, Dest::Read); false }
            Expr::Cast { inner, .. } => {
                let t = self.expr_ty[id.0 as usize];
                let from = self.expr_ty[inner.0 as usize];
                let next = if t == from || (t != NO_TY && self.types.unwrap_opt(t) == Some(from)) { dest.nested() } else { dest.value() };
                let ie = self.safety_expr(arena, *inner, sum, sc, st, next);
                ie || (matches!(arena.get_expr(*inner).0, Expr::ArrayLit(_)) && t != NO_TY && self.types.is_slice_like(self.types.unwrap_opts(t)))
            }
            Expr::Try(inner) => {
                let ie = self.safety_expr(arena, *inner, sum, sc, st, dest.nested());
                self.check_exit(arena, sum, sc, st);
                ie
            }
            Expr::Unary { inner, .. } => { self.safety_expr(arena, *inner, sum, sc, st, Dest::Read); false }
            Expr::Deref(inner) => {
                let be = self.safety_expr(arena, *inner, sum, sc, st, Dest::Read);
                if consume && sum.is_owning_expr(&self.types, &self.expr_ty, id) { self.consume_place(arena, id, sum, sc, st); }
                be && self.deref_escapes(arena, id, sc, st)
            }
            Expr::Field { base, name } => {
                self.plan_projection(arena, sc, sum, id, *base, dest);
                let carries_ref = name == "ptr" || self.is_escape_expr_ty(id);
                let skip_e130 = !carries_ref && matches!(self.expr_res.get(&id), Some(ExprRes::FieldAccess(..))) && self.can_skip_e130(arena, *base);
                let be = if skip_e130 && let Some((v, _)) = self.extract_var_path(arena, *base, sc) && !self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) {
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
                } else if matches!(arena.get_expr(*base).0, Expr::Field { .. }) || matches!(self.expr_res.get(base), Some(ExprRes::WithField(..))) {
                    self.read_expr(arena, *base, sum, sc, st, Dest::Read, true)
                } else { self.safety_expr(arena, *base, sum, sc, st, Dest::Read) };
                if !projected { self.check_closed_field(arena, id, sc, st); }
                if consume && sum.is_owning_expr(&self.types, &self.expr_ty, id) { self.consume_place(arena, id, sum, sc, st); }
                (be && (carries_ref || matches!(self.expr_res.get(&id), Some(ExprRes::MethodCall { .. } | ExprRes::IfaceCall { .. }))))
                    || (self.is_ty(id, |t| matches!(t, Ty::Array { .. })) && self.local_root_vid(arena, id, sc).is_some())
            }
            Expr::Slice { base, start, end } => {
                let be = self.safety_expr(arena, *base, sum, sc, st, Dest::Read);
                for x in [*start, *end].into_iter().flatten() { self.check_index_arg(arena, *base, x, sum, sc, st); }
                let bt = self.expr_ty[base.0 as usize];
                if !be && bt != NO_TY && let Some((_, is_ptr, _)) = self.vec_buf_elem(bt) {
                    let rvid = self.local_root_vid(arena, *base, sc);
                    let is_temp = rvid.is_none() && !is_ptr && self.escape_store_target(arena, *base, sum, sc, st, true).is_none();
                    is_temp || (!is_ptr && rvid.is_some_and(|v| !sc.params.contains_key(&v)))
                        || rvid.is_some_and(|v| st.alias.contains(&v) || st.raii.contains(&v) || st.deferred.contains(&v))
                } else { be }
            }
            Expr::Index { base, idx, .. } => {
                self.plan_projection(arena, sc, sum, id, *base, dest);
                let be = self.safety_expr(arena, *base, sum, sc, st, Dest::Read);
                self.check_index_arg(arena, *base, *idx, sum, sc, st);
                if let Some((v, p)) = self.extract_var_path(arena, id, sc) && !p.is_empty() && st.is_path_closed(v, &p) {
                    self.emit_e123(sc, id, span, format!("use of closed element '{}{p}'", sc.name_of(v)));
                }
                if consume && sum.is_owning_expr(&self.types, &self.expr_ty, id) { self.consume_place(arena, id, sum, sc, st); }
                be && self.is_escape_expr_ty(id)
            }
            Expr::Coalesce { lhs, rhs } => self.lazy_operands(arena, &[*lhs, *rhs], 1, sum, sc, st, dest.nested()),
            Expr::Binary { op: BinOp::LogAnd | BinOp::LogOr, lhs, rhs } => {
                self.lazy_operands(arena, &[*lhs, *rhs], 1, sum, sc, st, Dest::Read); false
            }
            Expr::Binary { op, lhs, rhs } => {
                let d = if op.is_cmp() && self.is_ty(*lhs, |t| matches!(t, Ty::Opt(_))) { Dest::Statement } else { Dest::Read };
                let (le, re) = (self.safety_expr(arena, *lhs, sum, sc, st, d), self.safety_expr(arena, *rhs, sum, sc, st, d));
                matches!(op, BinOp::Add | BinOp::Sub) && (le || re)
            }
            Expr::InList { val, items } => {
                self.safety_expr(arena, *val, sum, sc, st, Dest::Read);
                self.lazy_operands(arena, items, 1, sum, sc, st, Dest::Read); false
            }
            Expr::Catch { inner, arms, propagate } => {
                let ie = self.safety_expr(arena, *inner, sum, sc, st, dest.nested());
                if *propagate { self.check_exit(arena, sum, sc, st); }
                let base_st = st.clone();
                let mut ae = false;
                for a in arms {
                    let mut as_ = base_st.clone();
                    ae |= self.safety_block(arena, &a.body, sum, sc, &mut as_, dest, &mut dfe);
                    if !as_.diverged { st.union_from(&as_); }
                }
                if ret_pos && !st.diverged && sc.esc_ret && ie {
                    self.emit_e122(sc, span, "cannot return reference/slice to local stack variable (dangling pointer)".into());
                }
                return ie || ae;
            }
            Expr::Lambda { .. } => self.safety_lambda(id, span, sum, sc, st),
            _ => false,
        };
        if ret_pos && !st.diverged && sc.esc_ret && esc {
            self.emit_e122(sc, span, "cannot return reference/slice to local stack variable (dangling pointer)".into());
        }
        esc
    }

    #[allow(clippy::too_many_arguments)]
    fn safety_call(&mut self, arena: &Arena, id: ExprId, callee: ExprId, args: &[CallArg], span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) -> bool {
        self.check_chan_send(self.expr_ty[id.0 as usize], span, sc);
        let ce = arena.get_expr(callee).0;
        let res = self.expr_res.get(&id).cloned();
        if let Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) = res.as_ref() { self.check_par_call_send(*f, span, sc); }
        match res.as_ref() {
            Some(ExprRes::MethodCall { recv, func }) if args.is_empty()
                && matches!(ce, Expr::Field { name, .. } if name == "close") =>
            {
                self.check_const_method_call(arena, id, *recv, *func, span, sum, sc, true);
                self.close_target(arena, id, *recv, span, sum, sc, st, "close");
                return false;
            }
            Some(ExprRes::IfaceCall { recv, .. }) if args.is_empty()
                && matches!(ce, Expr::Field { name, .. } if name == "close") =>
            {
                self.close_target(arena, id, *recv, span, sum, sc, st, "close");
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
                if cf.is_some() { self.close_target(arena, id, args[0].value, span, sum, sc, st, "close"); } else { self.safety_expr(arena, args[0].value, sum, sc, st, Dest::Read); }
                return false;
            }
            Some(ExprRes::PushFStr { recv, push_fn, .. }) => {
                if let Some(r) = *recv {
                    self.check_const_method_call(arena, id, r, *push_fn, span, sum, sc, false);
                    self.safety_expr(arena, r, sum, sc, st, Dest::Read);
                }
                for a in args { self.safety_expr(arena, a.value, sum, sc, st, Dest::Read); }
                if let Some(r) = *recv {
                    if let Some((v, p)) = self.extract_var_path(arena, r, sc) {
                        let nm = sc.name_of(v).to_string();
                        if st.closed.contains(&v) || (!p.is_empty() && st.is_path_closed(v, &p)) {
                            self.emit_e123(sc, r, span, format!("use of closed/freed variable '{nm}'"));
                        } else if st.moved.contains(&v) {
                            self.emit_e123(sc, r, span, format!("use of moved owning value '{nm}'"));
                        }
                    }
                    let key = id.0 | (1 << 30);
                    self.invalidate_target(arena, sum, sc, st, r, key, span);
                    if self.in_ar_place(arena, &sum.is_ar, r) { self.invalidate_target_arena(arena, sum, sc, st, r, span); }
                }
                return false;
            }
            Some(ExprRes::TypeSize(_) | ExprRes::TypeAlign(_)) => return false,
            _ => {}
        }
        if sc.in_trust && matches!(res, Some(ExprRes::Builtin(Builtin::MemCopy))) && args.len() == 3 { self.revive_trust_dst(arena, args[0].value, sc, st); }
        self.check_call_aliasing(arena, id, callee, args, res.as_ref(), sum, sc, st, span);
        let pending_recv = matches!(res.as_ref(), Some(ExprRes::MethodCall { func, recv })
            if self.plan_receiver(arena, sc, sum, *func, *recv, id));
        let mut recv_esc = false;
        if !matches!(ce, Expr::Ident(_)) || matches!(res, None | Some(ExprRes::Local(_))) { recv_esc = self.safety_expr(arena, callee, sum, sc, st, Dest::Read); }
        let ord = self.call_arg_order.get(&id).cloned();
        self.check_const_call_args(arena, callee, args, res.as_ref(), ord.as_deref(), sum, sc);
        let wide = args.len() >= 64 || ord.as_ref().is_some_and(|o| o.iter().any(|&p| p >= 63));
        let track = match res.as_ref() {
            Some(ExprRes::IfaceCall { .. }) => true,
            Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) => wide || !sum.fn_stores_arg[f.0 as usize].is_empty(),
            _ => args.len() > 1 && self.is_ty(callee, |t| matches!(t, Ty::FnPtr { .. } | Ty::Closure { .. })),
        };
        let extra = usize::from(matches!(res, Some(ExprRes::IfaceCall { .. })));
        let mut arg_owns = Vec::with_capacity(if track { args.len() + extra } else { 0 });
        let (mut arg_escs, mut any_esc) = (Vec::with_capacity(args.len()), false);
        for (i, a) in args.iter().enumerate() {
            let ae = self.operand(arena, a.value, sum, sc, st, i + 1 < args.len());
            if track { arg_owns.push(self.expr_owners(arena, a.value, sum, sc, st)); }
            any_esc |= ae;
            arg_escs.push(ae);
        }
        if pending_recv { self.check_receiver_args(arena, sc, sum, id, args); }
        let key = id.0 | (1 << 30);
        if let Some(ExprRes::Fn(f)) = res.as_ref() && sum.fn_mutates_self[f.0 as usize] && let Some(sv) = sc.self_vid {
            st.invalidate_param_views(None, Some(span));
            self.invalidate_owner(sc, st, sv, None, key, span);
            if sum.arena_mutates_slot(*f, 0) || sum.closes_slot(*f, 0) || sum.fn_backing_mut[f.0 as usize] & 1 != 0 { self.invalidate_arena_owner(st, sv, None, Some(span)); }
        }
        match res.as_ref() {
            Some(ExprRes::MethodCall { recv, func }) => {
                self.check_const_method_call(arena, id, *recv, *func, span, sum, sc, false);
                let rt = self.expr_ty[recv.0 as usize];
                let can_st = rt != NO_TY && can_store_escape(&self.types, self.mod_meta(), rt, &mut Vec::new());
                let rvid = self.local_root_vid(arena, *recv, sc);
                let recv_is_ptr = self.is_ty(*recv, |t| matches!(t, Ty::Ptr { .. }));
                let recv_is_temp = rvid.is_none() && !recv_is_ptr && self.escape_store_target(arena, *recv, sum, sc, st, true).is_none();
                let recv_is_local = recv_esc || recv_is_temp || (!recv_is_ptr && rvid.is_some_and(|v| !sc.params.contains_key(&v)))
                    || rvid.is_some_and(|v| st.alias.contains(&v) || st.raii.contains(&v) || st.deferred.contains(&v));
                if recv_is_local && sum.stores_to_global(*func, 0) {
                    self.emit_e122(sc, span, "cannot call method storing receiver reference to local stack variable in a global".into());
                }
                if sum.closes_slot(*func, 0) { self.close_argument(arena, id, *recv, *func, 0, span, sum, sc, st); }
                else if sum.fn_mutates_self[func.0 as usize] {
                    self.arm_call(arena, *recv, id, sc, st);
                    self.invalidate_target(arena, sum, sc, st, *recv, key, span);
                    if sum.arena_mutates_slot(*func, 0) || self.in_ar_place(arena, &sum.is_ar, *recv) { self.invalidate_target_arena(arena, sum, sc, st, *recv, span); }
                    else if sum.fn_backing_mut[func.0 as usize] & 1 != 0 { self.invalidate_storage(arena, sum, sc, st, *recv, span); }
                }
                return self.check_call_args(arena, id, *func, Some((*recv, rvid, can_st, recv_is_local)), args, ord.as_deref(), &arg_escs, &arg_owns, key, span, sum, sc, st);
            }
            Some(ExprRes::IfaceCall { recv, iface, method }) => {
                if !args.is_empty() { arg_owns.push(self.expr_owners(arena, *recv, sum, sc, st)); }
                return self.safety_iface_call(arena, id, *recv, *iface, *method, args, ord.as_deref(), &arg_escs, &arg_owns, any_esc, recv_esc, key, span, sum, sc, st);
            }
            Some(ExprRes::Fn(func)) => return self.check_call_args(arena, id, *func, None, args, ord.as_deref(), &arg_escs, &arg_owns, key, span, sum, sc, st),
            Some(ExprRes::Builtin(_)) if self.is_div_call(arena, id) => { st.diverged = true; return false; }
            Some(ExprRes::Builtin(Builtin::Rt(RuntimeFn::Sha256Block))) => if let Some(a0) = args.first() {
                let pl = if let Expr::AddrOf(p) = arena.get_expr(a0.value).0 { *p } else { a0.value };
                self.invalidate_target(arena, sum, sc, st, pl, key, span);
            },
            Some(ExprRes::Builtin(_)) => {}
            Some(ExprRes::EnumConstruct(..)) => return any_esc,
            _ => {
                let ct = self.expr_ty[callee.0 as usize];
                if ct != NO_TY && matches!(self.types.get(ct), Ty::FnPtr { .. } | Ty::Closure { .. }) {
                    return self.safety_fnptr_call(arena, id, callee, ct, args, &arg_escs, &arg_owns, any_esc, recv_esc, key, span, sum, sc, st);
                }
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn check_call_args(&mut self, arena: &Arena, id: ExprId, func: FnId, recv: Option<(ExprId, Option<VarId>, bool, bool)>, args: &[CallArg], ord: Option<&[usize]>, arg_escs: &[bool], arg_owns: &[OwnerPair], key: u32, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) -> bool {
        self.invalidate_mut_ptr_args(arena, id, func, args, ord, span, sum, sc, st, key);
        if args.len() > 1 && recv.is_none() { self.apply_setter(arena, id, func, sum, sc, st); }
        if recv.is_none() && arg_owns.len() > 1 { self.taint_mut_ptr_args(arena, id, func, args, ord, arg_escs, arg_owns, span, sum, sc, st); }
        let fm = sum.fn_ret_borrows[func.0 as usize] | sum.fn_ret_arena[func.0 as usize];
        let mut ret_esc = recv.is_some_and(|(_, _, _, rl)| rl && fm & 1 != 0);
        for (ai, &ae) in arg_escs.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            let at = self.expr_ty[args[ai].value.0 as usize];
            if sum.closes_slot(func, pi + 1) && at != NO_TY && !sum.is_owning_ty(&self.types, at) && contains_mut_ptr(&self.types, at, &mut Vec::new()) {
                self.close_argument(arena, id, args[ai].value, func, pi+1, span, sum, sc, st);
            }
            if ae && at == self.types.str_ && matches!(arena.get_expr(args[ai].value).0, Expr::FStr(_))
                && self.reject_format_view(arena, sc, sum, (func, pi + 1), recv.map(|r| r.0), args[ai].value) { continue; }
            if ae && sum.stores_to_global(func, pi + 1) {
                self.emit_e122(sc, span, "cannot pass reference to local stack variable into function storing it in a global".into());
            }
            if let Some((rv_e, rvid, can_st, _)) = recv && can_st && sum.stores_into(func, 0, pi + 1) {
                if ae { self.taint_escape_target(arena, rv_e, span, sum, sc, st); }
                self.retain_arg(arena, id, rv_e, rvid, args[ai].value, &arg_owns[ai], sum, sc, st);
            }
            ret_esc |= ae && pi < 63 && fm & (1u64 << (pi + 1)) != 0;
        }
        if recv.is_some() && arg_owns.len() > 1 { self.taint_mut_ptr_args(arena, id, func, args, ord, arg_escs, arg_owns, span, sum, sc, st); }
        ret_esc
    }
    #[allow(clippy::too_many_arguments)]
    fn invalidate_mut_ptr_args(&mut self, arena: &Arena, id: ExprId, func: FnId, args: &[CallArg], ord: Option<&[usize]>, span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State, key: u32) {
        for (ai, a) in args.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            if let Some(&(_, pt, _)) = self.fns[func.0 as usize].params.get(pi) {
                let is_ptr = matches!(self.types.get(pt), Ty::Ptr { is_const: false, .. });
                let ms = sum.mutates_slot(func, pi + 1);
                if is_ptr || (ms && contains_mut_ptr(&self.types, pt, &mut Vec::new())) {
                    let pl = if let Expr::AddrOf(p) = arena.get_expr(a.value).0 { *p } else { a.value };
                    if ms && !sum.closes_slot(func, pi + 1) { self.arm_call(arena, pl, id, sc, st); }
                    if !is_ptr { self.mutate_wrapper(arena, pl, func, pi, key, span, sum, sc, st); }
                    self.invalidate_via(arena, sum, sc, st, (pl, Some(pt)), key, span);
                    if ms && !st.retained.is_empty() && (pi >= 63 || sum.fn_backing_mut[func.0 as usize] & (1 << (pi + 1)) != 0) { self.invalidate_incoming(pl, key, span, sc, st, sum); }
                    if sum.arena_mutates_slot(func, pi + 1) || (ms && self.in_ar_place(arena, &sum.is_ar, pl)) {
                        self.invalidate_target_arena(arena, sum, sc, st, pl, span);
                    } else if ms && (pi >= 63 || sum.fn_backing_mut[func.0 as usize] & (1 << (pi+1)) != 0) {
                        self.invalidate_storage(arena, sum, sc, st, pl, span);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn taint_mut_ptr_args(&mut self, arena: &Arena, id: ExprId, func: FnId, args: &[CallArg], ord: Option<&[usize]>, arg_escs: &[bool], arg_owns: &[OwnerPair], span: Span, sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        for (ai, a) in args.iter().enumerate() {
            let pi = ord.and_then(|o| o.get(ai).copied()).unwrap_or(ai);
            if let Some(&(_, pt, _)) = self.fns[func.0 as usize].params.get(pi) && matches!(self.types.get(pt), Ty::Ptr { is_const: false, .. } | Ty::Slice { is_const: false, .. })
                && can_store_escape(&self.types, self.mod_meta(), pt, &mut Vec::new())
            {
                let pl = if let Expr::AddrOf(p) = arena.get_expr(a.value).0 { *p } else { a.value };
                let pl = if matches!(self.types.get(pt), Ty::Slice { .. }) { Self::store_base(arena, pl) } else { pl };
                let pvid = self.local_root_vid(arena, pl, sc);
                for (j, &e) in arg_escs.iter().enumerate() {
                    let pj = ord.and_then(|o| o.get(j).copied()).unwrap_or(j);
                    if j != ai && sum.stores_into(func, pi + 1, pj + 1) {
                        if e { self.taint_escape_target(arena, pl, span, sum, sc, st); }
                        self.retain_arg(arena, id, pl, pvid, args[j].value, &arg_owns[j], sum, sc, st);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn collect_expr_muts(&self, arena: &Arena, id: ExprId, sum: &SafetySummaries, sc: &SCtx, st: &State, muts: &mut Vec<super::safety_borrow::PlaceBorrow>, reads: &mut Vec<super::safety_borrow::PlaceKey>) {
        match arena.get_expr(id).0 {
            Expr::Trust { body, .. } => self.collect_stmts_muts(arena, body, sum, sc, st, muts, reads),
            Expr::Call { callee, args, .. } => {
                let res = self.expr_res.get(&id);
                let is_close = args.is_empty() && matches!(arena.get_expr(*callee).0, Expr::Field { name, .. } if name == "close");
                match res {
                    Some(ExprRes::MethodCall { recv, func }) => {
                        let is_arena = !sum.closes_slot(*func, 0) && !sum.arena_mutates_slot(*func, 0) && !self.in_ar_place(arena, &sum.is_ar, *recv) && (sum.fn_ret_arena[func.0 as usize] & 1 != 0);
                        if is_close || (sum.fn_mutates_self[func.0 as usize] && !is_arena) { self.push_recv_borrows(arena, *recv, true, sum, sc, st, muts); }
                        self.collect_expr_muts(arena, *recv, sum, sc, st, muts, reads);
                    }
                    Some(ExprRes::Fn(f)) if sum.fn_mutates_self[f.0 as usize] => {
                        if let Some((borrow, arena_slot)) = self.implicit_borrow(res, sum, sc)
                            && (!arena_slot || sum.fn_ret_arena[f.0 as usize] & 1 == 0) { muts.push(borrow); }
                    }
                    Some(ExprRes::PushFStr { recv, .. }) => if let Some(r) = recv {
                        self.push_recv_borrows(arena, *r, true, sum, sc, st, muts);
                        self.collect_expr_muts(arena, *r, sum, sc, st, muts, reads);
                    },
                    Some(ExprRes::IfaceCall { recv, .. }) => {
                        self.push_recv_borrows(arena, *recv, true, sum, sc, st, muts);
                        self.collect_expr_muts(arena, *recv, sum, sc, st, muts, reads);
                    }
                    Some(ExprRes::Builtin(Builtin::DropVal(Some(_)) | Builtin::Rt(RuntimeFn::Free | RuntimeFn::Realloc))) => {
                        if let Some(a0) = args.first() { self.push_arg_borrows(arena, peel_casts(arena, a0.value), true, sum, sc, st, muts); }
                    }
                    _ => if !matches!(arena.get_expr(*callee).0, Expr::Ident(_)) { self.collect_expr_muts(arena, *callee, sum, sc, st, muts, reads); },
                }
                for (ai, a) in args.iter().enumerate() {
                    let pi = self.call_arg_order.get(&id).and_then(|o| o.get(ai).copied()).unwrap_or(ai);
                    let (arena_arg, fn_muts) = match res {
                        Some(ExprRes::Fn(f) | ExprRes::MethodCall { func: f, .. }) => (!sum.closes_slot(*f, pi + 1) && !sum.arena_mutates_slot(*f, pi + 1) && !self.in_ar_place(arena, &sum.is_ar, a.value) && (pi < 63 && sum.fn_ret_arena[f.0 as usize] & (1u64 << (pi + 1)) != 0), sum.mutates_slot(*f, pi + 1)),
                        _ => (false, true),
                    };
                    if fn_muts {
                        self.push_arg_mutations((arena, sum, st), sc, a.value, (*callee, res, pi), arena_arg, muts);
                    }
                    self.collect_expr_muts(arena, a.value, sum, sc, st, muts, reads);
                }
            }
            Expr::Index { base, idx, .. } => {
                self.collect_place_keys(arena, id, sc, st, reads);
                self.collect_expr_muts(arena, *base, sum, sc, st, muts, reads);
                self.collect_expr_muts(arena, *idx, sum, sc, st, muts, reads);
            }
            Expr::Slice { base, start, end } => {
                self.collect_place_keys(arena, *base, sc, st, reads);
                self.collect_expr_muts(arena, *base, sum, sc, st, muts, reads);
                for x in [*start, *end].into_iter().flatten() { self.collect_expr_muts(arena, x, sum, sc, st, muts, reads); }
            }
            Expr::Field { base: x, .. } | Expr::Unary { inner: x, .. } | Expr::Deref(x) | Expr::Cast { inner: x, .. } | Expr::Try(x) | Expr::AddrOf(x) =>
                self.collect_expr_muts(arena, *x, sum, sc, st, muts, reads),
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } => {
                self.collect_expr_muts(arena, *lhs, sum, sc, st, muts, reads);
                self.collect_expr_muts(arena, *rhs, sum, sc, st, muts, reads);
            }
            Expr::FStr(ps) => for p in ps { if let FPart::Expr(e, _) = p { self.collect_expr_muts(arena, *e, sum, sc, st, muts, reads); } },
            Expr::ArrayLit(es) | Expr::ChainedCmp { vals: es, .. } => for &e in es { self.collect_expr_muts(arena, e, sum, sc, st, muts, reads); },
            Expr::StructLit { fields, .. } => for f in fields { self.collect_expr_muts(arena, f.value, sum, sc, st, muts, reads); },
            Expr::InList { val, items } => { self.collect_expr_muts(arena, *val, sum, sc, st, muts, reads); for &e in items { self.collect_expr_muts(arena, e, sum, sc, st, muts, reads); } }
            Expr::IfExpr { cond, then_body, elifs, else_body, .. } =>
                self.collect_if_muts(arena, *cond, then_body, elifs, else_body, sum, sc, st, muts, reads),
            Expr::MatchExpr { scrut, arms } => {
                self.collect_expr_muts(arena, *scrut, sum, sc, st, muts, reads);
                for a in arms { self.collect_stmts_muts(arena, &a.body, sum, sc, st, muts, reads); }
            }
            Expr::Catch { inner, arms, .. } => {
                self.collect_expr_muts(arena, *inner, sum, sc, st, muts, reads);
                for a in arms { self.collect_stmts_muts(arena, &a.body, sum, sc, st, muts, reads); }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_if_muts(&self, arena: &Arena, cond: ExprId, then_b: &[StmtId], elifs: &[(Option<String>, ExprId, Vec<StmtId>)], else_b: &[StmtId], sum: &SafetySummaries, sc: &SCtx, st: &State, muts: &mut Vec<super::safety_borrow::PlaceBorrow>, reads: &mut Vec<super::safety_borrow::PlaceKey>) {
        self.collect_expr_muts(arena, cond, sum, sc, st, muts, reads);
        self.collect_stmts_muts(arena, then_b, sum, sc, st, muts, reads);
        for (_, c, b) in elifs { self.collect_expr_muts(arena, *c, sum, sc, st, muts, reads); self.collect_stmts_muts(arena, b, sum, sc, st, muts, reads); }
        self.collect_stmts_muts(arena, else_b, sum, sc, st, muts, reads);
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_stmts_muts(&self, arena: &Arena, stmts: &[StmtId], sum: &SafetySummaries, sc: &SCtx, st: &State, muts: &mut Vec<super::safety_borrow::PlaceBorrow>, reads: &mut Vec<super::safety_borrow::PlaceKey>) {
        for &sid in stmts {
            match arena.get_stmt(sid).0 {
                Stmt::Assign { target, value, .. } => {
                    self.push_keys(arena, *target, true, sc, st, muts);
                    self.collect_expr_muts(arena, *target, sum, sc, st, muts, reads);
                    self.collect_expr_muts(arena, *value, sum, sc, st, muts, reads);
                }
                Stmt::IncDec { target, .. } => { self.push_keys(arena, *target, true, sc, st, muts); self.collect_expr_muts(arena, *target, sum, sc, st, muts, reads); }
                Stmt::Expr(e) | Stmt::UseBind { value: e, .. } | Stmt::Unpack { value: e, .. } | Stmt::With(e) | Stmt::DeclVar { value: Some(e), .. } | Stmt::Return(Some(e)) =>
                    self.collect_expr_muts(arena, *e, sum, sc, st, muts, reads),
                Stmt::Guard { cond, action } => {
                    self.collect_expr_muts(arena, *cond, sum, sc, st, muts, reads);
                    if let GuardAction::Return(Some(e)) = action { self.collect_expr_muts(arena, *e, sum, sc, st, muts, reads); }
                }
                Stmt::If { cond, then_body, elifs, else_body, .. } =>
                    self.collect_if_muts(arena, *cond, then_body, elifs, else_body, sum, sc, st, muts, reads),
                Stmt::While { cond, body, .. } => { self.collect_expr_muts(arena, *cond, sum, sc, st, muts, reads); self.collect_stmts_muts(arena, body, sum, sc, st, muts, reads); }
                Stmt::ForRange { start, end, body, .. } => { self.collect_expr_muts(arena, *start, sum, sc, st, muts, reads); self.collect_expr_muts(arena, *end, sum, sc, st, muts, reads); self.collect_stmts_muts(arena, body, sum, sc, st, muts, reads); }
                Stmt::ForIter { iter, filter, body, .. } => { self.collect_expr_muts(arena, *iter, sum, sc, st, muts, reads); if let Some(f) = filter { self.collect_expr_muts(arena, *f, sum, sc, st, muts, reads); } self.collect_stmts_muts(arena, body, sum, sc, st, muts, reads); }
                Stmt::Match { scrut, arms } => { self.collect_expr_muts(arena, *scrut, sum, sc, st, muts, reads); for a in arms { self.collect_stmts_muts(arena, &a.body, sum, sc, st, muts, reads); } }
                Stmt::Defer(b) | Stmt::Trust { body: b, .. } => self.collect_stmts_muts(arena, b, sum, sc, st, muts, reads),
                _ => {}
            }
        }
    }
}
