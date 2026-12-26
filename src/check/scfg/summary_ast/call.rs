//! Propagate call summaries through receiver and argument slots.
use super::*;
#[path = "storage.rs"] mod storage;
use super::super::summary::{call_invoke_args, call_store_edges, call_summary_in, closes_value, direct_call_id, resolved_call, InvokeArg};
use super::super::args::actual_args;

impl Walk<'_> {
    // A receiver may own inline fields yet close a distinct borrowed owner through a pointer.
    fn close_borrow(&mut self, m: Mask, id: ExprId) {
        if m.0 & 1 == 0 { return; }
        let base = match *self.c.program.arena.get_expr(id).0 { Expr::Deref(base) => base, _ => id };
        if matches!(self.c.types.get(self.c.ty_of(base)), Ty::Ptr { .. }) { self.cur.close_borrow |= m.2; }
    }

    // A child cleanup may delegate through a pointer even when its summary
    // has no resolved close. Keep the loan if it can reach another owner.
    fn inline_storage(&self, ty: TyId, budget: &mut u8) -> bool {
        if *budget == 0 || ty == self.c.types.error { return false; }
        if !self.facts.escape(ty) { return true; }
        *budget -= 1;
        match *self.c.types.get(ty) {
            Ty::Str | Ty::Bytes => true,
            Ty::Ptr { inner, .. } => !self.facts.owns(inner) && self.inline_storage(inner, budget),
            Ty::Struct(s) => {
                if let Some((_, _, elem)) = self.c.vec_buf_elem(ty) {
                    return self.inline_storage(elem, budget);
                }
                self.c.types.structs[s.0 as usize].fields.iter().all(|f| self.inline_storage(f.ty, budget))
            }
            _ => false,
        }
    }

    // A structural drop takes the address of its storage. Only the child
    // cleanup can close a borrowed owner through that field.
    fn inline_drop(&self, call: ExprId, arg: ExprId) -> bool {
        let c = self.c;
        let Expr::AddrOf(field) = *c.program.arena.get_expr(arg).0 else { return false };
        let Some(ExprRes::Builtin(Builtin::DropVal(Some(fid)))) = c.expr_res.get(&call) else { return false };
        if c.drops.helpers.get(fid) != Some(&c.ty_of(field))
            || self.sum.fns.get(fid.0 as usize).is_none_or(|s| s.close_borrow != 0) { return false; }
        let Ty::Struct(s) = *c.types.get(c.ty_of(field)) else { return false };
        let direct = match (c.program.arena.get_expr(field).0, c.expr_res.get(&field)) {
            (Expr::Ident(_), Some(ExprRes::SelfField(..))) => true,
            (Expr::Field { base, .. }, Some(ExprRes::FieldAccess(..))) => self.receiver_ident(*base),
            _ => false,
        };
        direct && c.types.structs[s.0 as usize].fields.iter()
            .all(|f| !self.facts.owns(f.ty) || self.inline_storage(f.ty, &mut 64))
    }

    fn scalar_storage(&self, mut id: ExprId) -> bool {
        for _ in 0..16 {
            match self.c.program.arena.get_expr(id).0 {
                Expr::Binary { lhs, .. } => id = *lhs,
                Expr::Cast { inner, .. } => id = *inner,
                Expr::Field { base, name } if name == "ptr" => return self.c.vec_buf_elem(self.c.ty_of(*base))
                    .is_some_and(|(_, _, elem)| !self.facts.escape(elem)),
                Expr::Ident(_) => {
                    let Some(ExprRes::SelfField(sid, 0)) = self.c.expr_res.get(&id) else { return false };
                    let record = &self.c.types.structs[sid.0 as usize];
                    let standard = super::super::super::safety_util::std_short_name(&self.c.program.modules, record.module);
                    let container = standard == Some("str") && record.name == "Buf"
                        || standard == Some("vec") && record.generic_origin.as_ref().is_some_and(|(_, name, args)| name == "Vec" && args.len() == 1);
                    return container && matches!(self.c.types.get(self.c.ty_of(id)), Ty::Ptr { inner, .. }
                        if !self.facts.escape(*inner));
                }
                _ => return false,
            }
        }
        false
    }

    // A typed slice supplies only its element bytes. Keep the edge for raw
    // pointers, descriptor elements and counts derived from another slice.
    fn scalar_slice_copy(&self, source: ExprId, count: ExprId) -> bool {
        let c = self.c;
        let expr = |id| c.program.arena.get_expr(id).0;
        let source = match *expr(source) { Expr::Cast { inner, .. } => inner, _ => source };
        let Expr::Field { base, .. } = *expr(source) else { return false };
        if !matches!(c.expr_res.get(&source), Some(ExprRes::SlicePtr)) { return false; }
        let Ty::Slice { inner, .. } = *c.types.get(c.ty_of(base)) else { return false };
        if self.facts.escape(inner) || self.facts.moves(inner) { return false; }
        let (len, width) = match *expr(count) {
            Expr::Binary { op: crate::ast::BinOp::Mul, lhs, rhs } => {
                let n = match (expr(rhs), c.expr_res.get(&rhs)) {
                    (Expr::Int(n), _) | (_, Some(ExprRes::Const(n) | ExprRes::TypeSize(n) | ExprRes::TypeAlign(n))) => *n,
                    _ => return false,
                };
                (lhs, n)
            }
            _ => (count, 1),
        };
        let Expr::Field { base: other, .. } = *expr(len) else { return false };
        matches!(c.expr_res.get(&len), Some(ExprRes::SliceLen))
            && matches!((c.expr_res.get(&base), c.expr_res.get(&other)),
                (Some(ExprRes::Local(a)), Some(ExprRes::Local(b))) if a == b)
            && width == c.types.layout(inner).size
    }

    // A string initialized in arena storage borrows the destination arena.
    // Match the reservation, payload and returned range against the same input.
    fn arena_string_copy(&self, dst: Mask, destination: ExprId, source: ExprId, count: ExprId) -> bool {
        let c = self.c;
        if dst.0 != 0 || dst.1 != 1 || dst.5 != NONE || dst.7 != NONE
            || self.sig.recv.is_none() || self.sig.ret != c.types.str_ || self.sig.fallible { return false; }
        let expr = |e| c.program.arena.get_expr(e).0;
        let local = |id| match c.expr_res.get(&id) {
            Some(ExprRes::Local(name)) if matches!(expr(id), Expr::Ident(_)) => Some(name),
            _ => None,
        };
        let Expr::Field { base, .. } = *expr(source) else { return false };
        let (Some(p), Some(s)) = (local(destination), local(base)) else { return false };
        if !matches!(c.expr_res.get(&source), Some(ExprRes::SlicePtr)) || c.ty_of(base) != c.types.str_
            || !self.direct_param(base) || self.direct_param(destination)
            || !matches!(c.types.get(c.ty_of(destination)), Ty::Ptr { is_const: false, inner } if *inner == c.types.u8_) { return false; }
        let length = |e| matches!(expr(e), Expr::Field { base, .. } if local(*base) == Some(s))
            && matches!(c.expr_res.get(&e), Some(ExprRes::SliceLen));
        if !length(count) { return false; }
        let Some((id, _, _, _, body)) = c.fn_bodies.get(self.fid as usize) else { return false };
        let [.., reserve, block] = body.as_slice() else { return false };
        let stmt = |sid| c.program.arena.get_stmt(sid).0;
        let Stmt::Assign { target, op: crate::ast::AssignOp::Set, value } = *stmt(*reserve) else { return false };
        let Expr::Call { callee, ref args, .. } = *expr(value) else { return false };
        let Some(fid) = direct_call_id(c, value.0) else { return false };
        let allocator = &c.fns[fid as usize];
        if id.0 != self.fid || local(target) != Some(p) || !matches!(expr(callee), Expr::Ident(_))
            || allocator.recv != self.sig.recv || !allocator.has_arena_trust || allocator.ret != c.ty_of(destination)
            || args.len() != 1 || !length(args[0].value) { return false; }
        let Stmt::Trust { body, .. } = stmt(*block) else { return false };
        let [copy, result] = body.as_slice() else { return false };
        let (Stmt::Expr(call), Stmt::Expr(view)) = (stmt(*copy), stmt(*result)) else { return false };
        let Expr::Call { ref args, .. } = *expr(*call) else { return false };
        if args.first().is_none_or(|a| a.value != destination) { return false; }
        let Expr::Cast { inner, .. } = *expr(*view) else { return false };
        let Expr::Slice { base, start, end: Some(end) } = *expr(inner) else { return false };
        local(base) == Some(p) && start.is_none_or(|e| matches!(expr(e), Expr::Int(0))) && length(end)
    }

    fn copied_views(&self, dst: Mask, destination: ExprId, source: ExprId, count: ExprId) -> bool {
        // Const validation tracks exported references. The lifetime solver must
        // still account for descriptors copied through scalar storage.
        if self.facts.const_validation && self.scalar_slice_copy(source, count) { return false; }
        if self.arena_string_copy(dst, destination, source, count) { return false; }
        if !self.scalar_storage(destination) {
            return self.facts.const_validation || !storage::local_bytes(self, destination, source);
        }
        let source = super::super::super::safety_util::peel_casts(&self.c.program.arena, source);
        match *self.c.types.get(self.c.ty_of(source)) {
            Ty::Ptr { inner, .. } => self.facts.escape(inner),
            _ => true,
        }
    }

    pub(super) fn call(&mut self, id: ExprId, callee: ExprId, args: &[crate::ast::CallArg], next: Option<StmtId>) -> Mask {
        self.has_calls = true;
        let c = self.c;
        let ce = c.program.arena.get_expr(callee).0;
        let indirect = matches!(c.types.get(c.ty_of(callee)), Ty::FnPtr { .. } | Ty::Closure { .. });
        let invoked = if indirect { self.expr(callee) } else { EMPTY };
        if indirect { self.mark(invoked, super::INVOKE); }
        let inherited_invokes = call_invoke_args(c, self.sum, id.0).to_vec();
        let mut recv = EMPTY;
        // A computed receiver can have a type without its own name resolution.
        if let Expr::Field { base, .. } = ce
            && ((matches!(c.program.arena.get_expr(*base).0, Expr::Deref(_) | Expr::AddrOf(_) | Expr::Call { .. } | Expr::Try(_) | Expr::Catch { .. })
                && c.ty_of(*base) != c.types.error)
                || !matches!(c.expr_res.get(base), None | Some(ExprRes::Fn(..) | ExprRes::FnVal(..)
                    | ExprRes::MethodCall { .. } | ExprRes::Builtin(..) | ExprRes::ExternFn(..)
                    | ExprRes::EnumVal(..) | ExprRes::Const(..) | ExprRes::ConstStr(..) | ExprRes::ConstArray(..))))
        {
            recv = self.expr(*base);
        }
        let implicit_receiver = matches!(ce, Expr::Ident(_)) && direct_call_id(self.c, id.0).is_some_and(|f| {
            let sig = &self.c.fns[f as usize]; sig.recv.is_some() || sig.recv_enum.is_some()
        });
        if implicit_receiver { recv = SELF; }
        let mut recv_param = matches!(ce, Expr::Field { base, .. } if self.direct_param(*base))
            || implicit_receiver;
        let recv_global = match ce { Expr::Field { base, .. } => self.global_root(*base), _ => 0 };
        let mut recv_expr = match ce { Expr::Field { base, .. } => Some(*base), _ => None };
        let cs = call_summary_in(self.c, self.sum, id.0, Some(self.sig));
        let callee_m = if matches!(self.c.types.get(self.c.ty_of(callee)), Ty::Closure { .. }) { self.expr(callee) } else { EMPTY };
        // An invoked closure parameter contributes writes at its binding site.
        // Literal thunks supply their own writes through nested().
        if !matches!(c.types.get(c.ty_of(callee)), Ty::Closure { .. })
            || (invoked.0 | invoked.1 == 0 && invoked.6 == super::NONE) {
            self.cur.glob_mut |= cs.glob_mut;
        }
        let closing = closes_value(self.c, id.0);
        if (closing || cs.close_p & 1 != 0) && let Expr::Field { base, .. } = ce
            && let Expr::Deref(p) = *c.program.arena.get_expr(*base).0 && self.direct_param(p) {
            recv_param = true;
            recv_expr = Some(p);
        }
        if closing {
            let mut arg = None;
            let mut argument = EMPTY;
            for actual in actual_args(c, id.0) {
                let value = self.expr(actual.expr);
                if arg.is_none() { arg = Some(actual); argument = value; }
            }
            if cs.glob_p & 1 != 0 {
                self.mark(if arg.is_some() { argument } else { recv }, GLOBAL);
            }
            if let Expr::Field { base, .. } = ce {
                self.mark_at(recv, MUTATE, recv_expr, false);
                if (recv.0 | recv.1) & 1 != 0 { self.mark_self_mut(*base); }
            }
            self.cur.glob_mut |= recv_global;
            let m = if recv_param { recv } else {
                arg.filter(|a| self.direct_param(a.expr)).map_or(EMPTY, |_| argument)
            };
            if let Some(a) = arg {
                if argument.0 & 1 != 0 && !self.inline_drop(id, a.expr) { self.close_borrow(argument, a.expr); }
                if matches!(c.program.arena.get_expr(a.expr).0, Expr::Field { .. }) {
                    self.close_path(a.expr, argument, EMPTY, 0, false);
                }
            } else if let Some(id) = recv_expr {
                self.close_borrow(recv, id);
                if recv.0 & 1 != 0 && cs.close_borrow != 0 { self.cur.close_borrow |= recv.2; }
            }
            let target = if recv_param { recv_expr } else { arg.map(|a| a.expr) };
            let replaced = target.is_some_and(|base| self.replaces(base, next));
            self.mark_at(m, if replaced { MUTATE } else { CLOSE | MUTATE }, target, false);
            if !replaced && let Some(base) = recv_expr { self.close_path(base, recv, EMPTY, 0, true); }
            return EMPTY;
        }
        let builtin = resolved_call(self.c, id.0);
        if matches!(builtin, Some(ExprRes::Builtin(Builtin::Store | Builtin::MemCopy))) && args.len() >= 2 {
            let d = self.expr(args[0].value);
            let s = self.expr(args[1].value);
            for arg in &args[2..] { self.expr(arg.value); }
            if matches!(builtin, Some(ExprRes::Builtin(Builtin::Store))) {
                let global = self.global_root(args[0].value);
                self.cur.glob_mut |= global;
                if global != 0 { self.mark(s, GLOBAL); }
                if self.view(args[1].value) { self.add_edges(d, s); }
            } else if args.len() != 3 || self.copied_views(d, args[0].value, args[1].value, args[2].value) {
                // Copying a descriptor retains its views. Copying scalar elements does not.
                self.add_edges(d, s);
            }
            self.mark_at(d, MUTATE, Some(args[0].value), false);
            if (d.0 | d.1) & 1 != 0 { self.cur.mut_self_fmask |= 1 << 63; }
            if (d.0 | d.1) & 2 != 0 { self.cur.mut_p0_fmask |= 1 << 63; }
            return EMPTY;
        }
        let rm = recv.0 | recv.1;
        let mut pending = close::Closed::default();
        if rm & 1 != 0 && recv.2 & (1 << 63) != 0 { self.cur.close_borrow |= cs.close_borrow; }
        if cs.reset_p & 1 != 0 { self.mark_at(recv, RESET, recv_expr, false); }
        if cs.mut_p & 1 != 0 {
            self.mark_at(recv, MUTATE, recv_expr, false);
            self.cur.glob_mut |= recv_global;
            if rm & 1 != 0 {
                if let Expr::Field { base, .. } = ce { self.mark_self_mut(*base); }
                else { self.cur.mut_self_fmask |= if cs.mut_self_fmask != 0 { cs.mut_self_fmask } else { 1 << 63 }; }
            }
            if rm & 2 != 0 {
                if let Expr::Field { base, .. } = ce { self.mark_param0_mut(*base); }
                else { self.cur.mut_p0_fmask |= 1 << 63; }
            }
        }
        if cs.scalar_mut & 1 != 0 {
            self.mark_at(recv, SCALAR, recv_expr, false); self.cur.glob_mut |= recv_global;
            if rm & 1 != 0 {
                if let Expr::Field { base, .. } = ce {
                    if self.receiver_ident(*base) { self.cur.scalar_self_fmask |= cs.scalar_self_fmask; }
                    else { self.mark_self_scalar(*base); }
                } else { self.cur.scalar_self_fmask |= cs.scalar_self_fmask; }
            }
        }
        if cs.close_p & 1 != 0 {
            if recv_param { self.mark_at(recv, CLOSE, recv_expr, false); }
            if let Some(base) = recv_expr { pending = self.close_path_effect(base, recv, EMPTY, 0, cs.must_close & 1 != 0); }
            self.mark_at(recv, MUTATE, recv_expr, false);
            self.cur.glob_mut |= recv_global;
            if rm & 1 != 0 {
                if let Expr::Field { base, .. } = ce { self.mark_self_mut(*base); }
                else { self.cur.mut_self_fmask |= 1 << 63; }
            }
            if rm & 2 != 0 {
                if let Expr::Field { base, .. } = ce { self.mark_param0_mut(*base); }
                else { self.cur.mut_p0_fmask |= 1 << 63; }
            }
        }
        if cs.glob_p & 1 != 0 { self.mark(recv, GLOBAL); }
        let mut out = self.nested(invoked.6);
        if cs.ret_b & 1 != 0 {
            let mut returned = recv;
            if recv.7 != NONE && let Some(base) = recv_expr {
                returned.7 = self.returned_fields(recv.7, c.ty_of(base), cs.ret_self_fmask);
            }
            if recv.0 & 2 != 0 && cs.ret_self_anchor == 0
                && recv_expr.is_some_and(|base| self.param0_strings(base, cs.ret_self_fmask)) {
                returned.4 = cs.ret_self_fmask;
            }
            if recv.2 & (1 << 63) != 0 && cs.ret_self_fmask != 0 {
                returned.2 = cs.ret_self_fmask;
                returned.3 = cs.ret_self_anchor;
            } else {
                returned.3 = 0;
                if cs.ret_self_anchor != 0 && let Expr::Field { base, .. } = ce {
                    returned = self.anchor_receiver(*base, returned, matches!(self.c.types.get(self.c.ty_of(*base)), Ty::Ptr { .. }));
                }
            }
            out = join(out, returned, &mut self.origins);
        }
        if cs.ret_a & 1 != 0 { out = join(out, self.arena_mask(recv), &mut self.origins); }
        let close_fid = direct_call_id(c, id.0);
        if let Some(fid) = close_fid { self.inherit_globals(fid, &mut out); }
        let edges = call_store_edges(self.c, self.sum, id.0).to_vec();
        let track_actuals = !edges.is_empty() || !inherited_invokes.is_empty() || invoked.6 != NONE;
        let mut actuals = Vec::with_capacity(if track_actuals { actual_args(self.c, id.0).len() } else { 0 });
        for (i, a) in actual_args(self.c, id.0).enumerate() {
            let expected = super::super::args::parameter_ty(self.c, id.0, a.param);
            let m = self.payload(a.expr, expected);
            let pi = a.param.unwrap_or(i);
            let slot = pi + 1;
            let effect = self.sum.slot_facts(cs, slot);
            let global = self.global_root(a.expr);
            if indirect { self.record_invoke_args(invoked, callee, slot as u32, m, a.expr); }
            if effect.invoke_p { self.mark(m, super::INVOKE); self.nested(m.6); }
            if effect.reset_p { self.mark_at(m, RESET, Some(a.expr), false); }
            if effect.mut_p {
                self.mark_at(m, MUTATE, Some(a.expr), false);
                self.cur.glob_mut |= global;
                if (m.0 | m.1) & 1 != 0 { self.mark_self_mut(a.expr); }
                if (m.0 | m.1) & 2 != 0 {
                    if pi == 0 && self.param0_ident(a.expr) && cs.mut_p0_fmask != 0 { self.cur.mut_p0_fmask |= cs.mut_p0_fmask; }
                    else { self.mark_param0_mut(a.expr); }
                }
            }
            if effect.scalar_mut {
                self.mark_at(m, SCALAR, Some(a.expr), false); self.cur.glob_mut |= global;
                if (m.0 | m.1) & 1 != 0 { self.mark_self_scalar(a.expr); }
            }
            if effect.close_p {
                self.close_borrow(m, a.expr);
                if self.direct_param(a.expr) { self.mark_at(m, CLOSE, Some(a.expr), false); }
                let definite = close_fid.is_some_and(|fid| self.sum.must_close(fid, slot as u32));
                let closed = self.close_path_effect(a.expr, m, invoked, slot as u32, definite);
                pending.accumulate(closed, &mut self.origins);
                self.mark_at(m, MUTATE, Some(a.expr), false);
                self.cur.glob_mut |= global;
                if (m.0 | m.1) & 1 != 0 { self.mark_self_mut(a.expr); }
                if (m.0 | m.1) & 2 != 0 { self.mark_param0_mut(a.expr); }
            }
            if let Some(fid) = close_fid { self.forward_closes(fid, slot as u32, a.expr, m); }
            if effect.glob_p { self.mark(m, GLOBAL); }
            if effect.ret_b {
                let mut returned = m;
                if pi == 0 && m.7 != NONE { returned.7 = self.returned_fields(m.7, c.ty_of(a.expr), cs.ret_p0_fmask); }
                if pi == 0 && self.param0_ident(a.expr) && cs.ret_p0_fmask != 0 { returned.4 = cs.ret_p0_fmask; }
                out = join(out, returned, &mut self.origins);
            }
            if effect.ret_a { out = join(out, self.arena_mask(m), &mut self.origins); }
            if track_actuals { actuals.push((slot, m, global, a.expr)); }
            if (callee_m.0 | callee_m.1) != 0 && effect.mut_p {
                // Calling a captured closure may store its argument into the closure's environment.
                let ct = self.c.ty_of(callee);
                let stores = self.sum.fnptr_stores.get(ct.0 as usize).map_or(&[][..], Vec::as_slice);
                if stores.iter().any(|e| e.dst_slot == 0 && e.src_slot == slot as u32) {
                    self.add_edges(callee_m, m);
                }
            }
        }
        // An operand can return before the enclosing call executes.
        self.close.current.accumulate(pending, &mut self.origins);
        if invoked.6 != NONE { self.nested_stores(invoked.6, &actuals); }
        for edge in inherited_invokes {
            let (callback, callback_expr) = if edge.callback_slot == 0 { (recv, recv_expr) }
                else { actuals.iter().find(|(slot, ..)| *slot == edge.callback_slot as usize)
                    .map_or((EMPTY, None), |(_, value, _, expr)| (*value, Some(*expr))) };
            let (source, source_expr) = if edge.source_slot == 0 { (recv, recv_expr) }
                else { actuals.iter().find(|(slot, ..)| *slot == edge.source_slot as usize)
                    .map_or((EMPTY, None), |(_, value, _, expr)| (*value, Some(*expr))) };
            let callback_slots: Vec<_> = self.origins.slots(callback.0, callback.1, callback.5).map(|(slot, _)| slot).collect();
            let source_slots: Vec<_> = self.origins.slots(source.0, source.1, source.5).map(|(slot, _)| slot).collect();
            for callback_slot in callback_slots {
                for &source_slot in &source_slots {
                    let callback_prefix = callback_expr.map_or(0, |expr| self.store_path(expr, callback_slot));
                    let invoke = InvokeArg {
                        callback_slot,
                        callback_path: super::store::compose_path(callback_prefix, edge.callback_path),
                        callback_arg: edge.callback_arg,
                        source_slot,
                        source_path: source_expr.map_or(0, |expr| self.source_path(expr, source_slot, edge.source_path)),
                    };
                    let row = &mut self.sum.invoke_args[self.fid as usize];
                    if !row.contains(&invoke) { row.push(invoke); row.sort_unstable(); }
                }
            }
        }
        if !edges.is_empty() {
            let slot = |wanted: u32, origins: &mut Origins| {
                if wanted == 0 { return (recv, recv_global, recv_expr) }
                actuals.iter().filter(|(slot, ..)| *slot == wanted as usize)
                    .fold((EMPTY, 0, None), |(m, g, _), (_, value, global, expr)| (join(m, *value, origins), g | *global, Some(*expr)))
            };
            for edge in edges {
                let (dst, global, expression) = slot(edge.dst_slot, &mut self.origins);
                let (mut src, _, source) = slot(edge.src_slot, &mut self.origins);
                if edge.arena_src { src = self.arena_mask(src); }
                if global != 0 { self.mark(src, GLOBAL); }
                self.add_store_edges(dst, src, expression, edge.dst_path, source.map(|id| (id, edge.src_path, edge.borrow_src)));
            }
        }
        out
    }

    fn record_invoke_args(&mut self, callback: Mask, callback_expr: ExprId, callback_arg: u32,
                          source: Mask, source_expr: ExprId) {
        let callback_slots: Vec<_> = self.origins.slots(callback.0, callback.1, callback.5).map(|(slot, _)| slot).collect();
        let source_slots: Vec<_> = self.origins.slots(source.0, source.1, source.5).map(|(slot, _)| slot).collect();
        for callback_slot in callback_slots {
            for &source_slot in &source_slots {
                let invoke = InvokeArg {
                    callback_slot,
                    callback_path: self.store_path(callback_expr, callback_slot),
                    callback_arg,
                    source_slot,
                    source_path: self.source_path(source_expr, source_slot, 0),
                };
                let row = &mut self.sum.invoke_args[self.fid as usize];
                if !row.contains(&invoke) { row.push(invoke); row.sort_unstable(); }
            }
        }
    }
}
