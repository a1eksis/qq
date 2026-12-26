//! AST evaluation order and exit edges. Every operation has a source site.
use super::*;
use crate::ast::{FPart, GuardAction};
use crate::check::stmt::IfParts;
mod control;

#[derive(Clone, Copy)]
struct Tail { dst: u32, origin: Option<ExprId>, take: bool, returning: bool }

impl<'a> Walker<'a> {
    fn scalar(&self, id: ExprId) -> u8 {
        (!matches!(self.c.expr_res.get(&id), Some(ExprRes::Fn(_) | ExprRes::FnVal(_)
            | ExprRes::MethodCall { .. } | ExprRes::Builtin(_) | ExprRes::ExternFn(_)
            | ExprRes::IfaceCall { .. } | ExprRes::Closure { .. }))
            && matches!(self.c.types.get(self.c.ty_of(id)), Ty::Bool | Ty::Int { .. } | Ty::Float { .. } | Ty::Str | Ty::Bytes)) as u8
    }

    pub(super) fn expr_value(&mut self, id: ExprId) -> u32 { self.input(id, false) }

    pub(super) fn input(&mut self, id: ExprId, take: bool) -> u32 { self.value(id, take, false, false) }

    fn value(&mut self, id: ExprId, take: bool, returning: bool, callback: bool) -> u32 {
        if self.cfg.failed || self.depth >= 512 { self.cfg.failed = true; return SC_NO; }
        self.depth += 1;
        let e = self.expr(id);
        self.cfg.expr_seen |= 1 << expr_kind(e);
        let dst = self.temp();
        let take = take || (callback && self.computed_receiver(id));
        let val = self.eval(id, e, dst, take, returning, callback);
        if matches!(e, Expr::StructLit { .. } | Expr::ArrayLit(_) | Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Trust { .. }
            | Expr::Catch { .. } | Expr::Try(_) | Expr::Coalesce { .. }) {
            self.add_temp_drop(id, val);
        }
        self.depth -= 1;
        val
    }

    fn eval(&mut self, id: ExprId, e: &'a Expr, dst: u32, take: bool, returning: bool, callback: bool) -> u32 {
        let out = Tail { dst, origin: Some(id), take, returning };
        let assign = op(SC_ASSIGN).data(dst, SC_NO, SC_NO);
        let mut operation = match *e {
            Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Char(_) | Expr::Str(_)
            | Expr::None | Expr::DotIdent(_) => assign,
            Expr::Ident(_) => {
                let src = self.place(id);
                op(SC_COPY).data(dst, src, src)
            }
            Expr::Unary { inner, .. } | Expr::Deref(inner) | Expr::Field { base: inner, .. }
            | Expr::GenericRef { base: inner, .. } => {
                let recv = matches!(e, Expr::Field { .. }) && (callback || self.callback_field(id));
                let a = self.value(inner, false, false, recv);
                let p = if matches!(e, Expr::Deref(_) | Expr::Field { .. }) { self.place(id) } else { SC_NO };
                op(SC_COPY).sub(self.scalar(id)).data(dst, a, p)
            }
            Expr::Binary { op: bin, lhs, rhs } => {
                let a = self.expr_value(lhs);
                let b = if matches!(bin, BinOp::LogAnd | BinOp::LogOr) {
                    let rhs_block = self.cfg.new_block();
                    let join = self.cfg.new_block();
                    self.expr_op(id, jump(rhs_block, join).data(SC_NO, a, SC_NO));
                    self.block = rhs_block;
                    let v = self.expr_value(rhs);
                    self.expr_goto(join, id);
                    self.block = join;
                    v
                } else { self.expr_value(rhs) };
                assign.sub(bin_code(bin)).data(dst, a, b)
            }
            Expr::ChainedCmp { ref vals, ref ops } => {
                let mut last = SC_NO;
                for &x in vals { last = self.expr_value(x); }
                assign.data(dst, last, SC_NO).targets(ops.len() as u32, 0)
            }
            Expr::InList { val, ref items } => {
                let a = self.expr_value(val);
                let mut b = SC_NO;
                for &x in items { b = self.expr_value(x); }
                assign.data(dst, a, b).targets(items.len() as u32, 0)
            }
            Expr::Call { callee, ref args, .. } => return self.call(id, callee, args),
            Expr::Index { base, idx, .. } => {
                let a = self.value(base, false, false, callback);
                let b = self.expr_value(idx);
                op(SC_COPY).sub(self.scalar(id)).data(dst, a, b)
            }
            Expr::Slice { base, start, end } => {
                let a = self.expr_value(base);
                for x in [start, end].into_iter().flatten() { self.expr_value(x); }
                op(SC_BORROW).data(dst, a, self.bind_temp(base, a)).aux(start.map_or(SC_NO, |x| x.0))
                    .targets(end.map_or(SC_NO, |x| x.0), 0).flag(true)
            }
            Expr::AddrOf(inner) | Expr::Cast { inner, .. } => {
                let borrow = matches!(e, Expr::AddrOf(_)) || self.view_target(inner, self.c.ty_of(id));
                let a = self.operand(inner, take && !borrow, returning);
                if borrow {
                    let p = if matches!(e, Expr::AddrOf(_)) { self.address_place(inner, a, 0) } else { self.bind_temp(inner, a) };
                    op(SC_BORROW).data(dst, a, p).flag(true)
                } else { assign.data(dst, a, SC_NO) }
            }
            Expr::StructLit { ref fields, .. } => {
                if self.block != self.cfg.entry { self.expr_op(id, op(SC_UNINIT).data(SC_NO, SC_NO, dst).flag(true)); }
                let ty = self.c.ty_of(id);
                let fs = match self.c.types.get(ty) {
                    Ty::Struct(s) => self.c.types.structs[s.0 as usize].fields.as_slice(),
                    _ => &[],
                };
                for (i, f) in fields.iter().enumerate() {
                    let index = f.name.as_ref().and_then(|n| fs.iter().position(|v| v.name == *n)).unwrap_or(i);
                    self.init_value(id, dst, index, f.value, fs.get(index).map(|f| f.ty));
                }
                if self.facts.send(ty) { self.expr_op(id, op(SC_CHECK_SEND).sub(2).data(SC_NO, dst, SC_NO).aux(ty.0)); }
                assign.targets(fields.len() as u32, 0)
            }
            Expr::ArrayLit(ref items) => {
                if self.block != self.cfg.entry { self.expr_op(id, op(SC_UNINIT).data(SC_NO, SC_NO, dst).flag(true)); }
                let elem = match *self.c.types.get(self.c.ty_of(id)) {
                    Ty::Array { inner, .. } | Ty::Slice { inner, .. } => Some(inner),
                    _ => None,
                };
                for (i, &v) in items.iter().enumerate() { self.init_value(id, dst, i, v, elem); }
                assign.targets(items.len() as u32, 0)
            }
            Expr::IfExpr { ref cond_bind, cond, ref then_body, ref elifs, ref else_body } => {
                self.if_else(id, IfParts { cond_bind, cond, then_body, elifs, else_body }, Some(out));
                return dst;
            }
            Expr::MatchExpr { scrut, ref arms } => {
                self.match_arms(Ok(id), scrut, arms, Some(out));
                return dst;
            }
            Expr::Catch { inner, ref arms, .. } => {
                self.arms(Ok(id), inner, arms.iter().map(|a| (a.body.as_slice(), None)), control::Dispatch::Catch, Some(out));
                return dst;
            }
            Expr::Try(inner) | Expr::Coalesce { lhs: inner, .. } => {
                let a = self.operand(inner, take, false);
                let yes = self.cfg.new_block();
                let no = self.cfg.new_block();
                let join = self.cfg.new_block();
                self.expr_op(id, jump(yes, no).data(SC_NO, a, SC_NO).flag(matches!(e, Expr::Try(_))));
                if matches!(e, Expr::Try(_)) {
                    self.failed_operand(no, id, a);
                    self.expr_op(id, op(SC_EXIT).sub(SC_RETURN).data(SC_NO, a, SC_NO).targets(SC_NO, 0).flag(true));
                }
                self.block = yes;
                self.branch_value(Tail { take: false, ..out }, inner, a);
                self.expr_goto(join, id);
                if let Expr::Coalesce { rhs, .. } = *e {
                    self.block = no;
                    let b = self.input(rhs, take);
                    self.branch_value(out, rhs, b);
                    self.expr_goto(join, id);
                }
                self.block = join;
                return dst;
            }
            Expr::Trust { ref body, .. } => {
                self.expr_op(id, op(SC_TRUST).sub(SC_TRUST_ENTER).targets(body.len() as u32, 0));
                self.tail(body, Some(out));
                if !self.closed() { self.expr_op(id, op(SC_TRUST).sub(SC_TRUST_EXIT)); }
                return dst;
            }
            Expr::Lambda { ref params, .. } => {
                self.lambda_captures(id, dst);
                assign.targets(params.len() as u32, 0)
            }
            Expr::FStr(ref parts) => {
                for part in parts { if let FPart::Expr(x, _) = part { self.expr_value(*x); } }
                // Formatting materializes an owning buffer even when the call consumes a read-only view.
                self.temp_drops.push((id, dst));
                // Interpolations are evaluated above and do not occupy call operand slots.
                op(SC_CALL).data(dst, SC_NO, SC_NO).flag(true)
            }
        };
        if take && operation.kind == SC_COPY {
            operation.flags = self.projection_use(id, operation.place, returning);
        }
        self.expr_op(id, operation);
        if matches!(e, Expr::Ident(_) | Expr::Field { .. } | Expr::GenericRef { .. })
            && matches!(self.c.expr_res.get(&id), Some(ExprRes::FnVal(_)))
        {
            self.expr_op(id, op(SC_CHECK_SEND).sub(1).aux(id.0));
        }
        dst
    }

    fn tail(&mut self, body: &'a [StmtId], output: Option<Tail>) {
        let (Some(out), Some((&last, head))) = (output, body.split_last()) else { return self.stmts(body) };
        let mark = self.mark();
        self.sequence(head);
        if !self.closed() {
            if let Stmt::Expr(e) = *self.stmt_ref(last).0 {
                let val = self.value(e, out.take, out.returning, false);
                self.branch_value(out, e, val);
            } else {
                self.stmt(last, output);
            }
        }
        self.leave_scope(mark, self.source_span);
    }

    fn if_else(&mut self, origin: ExprId, parts: IfParts<'a>, output: Option<Tail>) {
        let cond = self.optional_value(parts.cond, parts.cond_bind.is_some());
        let yes = self.cfg.new_block();
        let mut no = self.cfg.new_block();
        let join = self.cfg.new_block();
        self.expr_op(if parts.cond_bind.is_some() { parts.cond } else { origin }, jump(yes, no).guard(parts.cond).data(SC_NO, cond, SC_NO));
        self.block = yes;
        let mark = self.mark();
        self.bind_opt(parts.cond_bind.as_deref(), parts.cond, cond);
        self.tail(parts.then_body, output);
        self.leave_scope(mark, self.span(parts.cond));
        self.expr_goto(join, origin);
        for (i, (bind, c, body)) in parts.elifs.iter().enumerate() {
            self.block = no;
            no = if i + 1 < parts.elifs.len() || !parts.else_body.is_empty() { self.cfg.new_block() } else { join };
            let val = self.optional_value(*c, bind.is_some());
            let yes = self.cfg.new_block();
            self.expr_op(if bind.is_some() { *c } else { origin }, jump(yes, no).guard(*c).data(SC_NO, val, SC_NO));
            self.block = yes;
            let mark = self.mark();
            self.bind_opt(bind.as_deref(), *c, val);
            self.tail(body, output);
            self.leave_scope(mark, self.span(*c));
            self.expr_goto(join, origin);
        }
        self.block = no;
        self.tail(parts.else_body, output);
        if no != join { self.expr_goto(join, origin); }
        self.block = join;
    }

    fn lvalue(&mut self, id: ExprId) -> u32 {
        let mut evaluated = SC_NO;
        match *self.expr(id) {
            // A direct store checks the pointer loan without reading the previous pointee.
            Expr::Deref(base) if matches!(self.expr(base), Expr::Ident(_)) => {
                let src = self.place(base);
                self.expr_op(base, op(SC_COPY).sub(SC_COPY_ADDRESS).data(SC_NO, src, SC_NO));
            }
            Expr::Field { base, .. } | Expr::Deref(base) => { evaluated = self.expr_value(base); }
            Expr::Index { base, idx, .. } => { evaluated = self.expr_value(base); self.expr_value(idx); }
            _ => {}
        }
        let place = self.place(id);
        if self.cfg.places.get(place as usize).is_some_and(|p| p.root_kind == SC_ROOT_TEMP && p.projection_len > 0) {
            return self.address_place(id, evaluated, 0);
        }
        place
    }
    fn check_send(&mut self, sid: StmtId, dst: u32, ty: TyId) {
        if self.facts.send(ty) { self.stmt_op(sid, op(SC_CHECK_SEND).sub(2).data(SC_NO, dst, SC_NO).aux(ty.0)); }
    }
    fn assign(&mut self, sid: StmtId, lhs: ExprId, rhs: ExprId, mode: AssignOp) -> u32 {
        let before = self.bindings.len();
        let dst = self.lvalue(lhs);
        let fresh = self.bindings.len() != before;
        let base = self.temp_base;
        let join = (mode == AssignOp::QQ).then(|| self.coalesce_branch(sid, dst));
        let mode = if join.is_some() { AssignOp::Set } else { mode };
        let ty = self.c.ty_of(lhs);
        let view = self.view_target(rhs, ty);
        let moved = !view && mode == AssignOp::Set && self.facts.moves(self.c.ty_of(rhs));
        let val = self.input(rhs, moved);
        let p = if view { self.bind_temp(rhs, val) } else if moved { self.source_place(rhs, val) } else { val };
        let d = self.next_generation(dst, p, moved);
        // A first assignment binds an inferred local for the lifetime of this scope.
        if moved && fresh && matches!(self.expr(lhs), Expr::Ident(_)) {
            self.locals.push(Local { place: d, ty: self.c.ty_of(rhs), stmt: sid, managed: false });
        }
        let mut store = if moved { op(SC_MOVE) } else { op(SC_ASSIGN).sub(op_code(mode)) }.data(d, p, d);
        if view {
            // Materialize the loan before the store so projected destinations use the usual transfer.
            let borrowed = self.temp();
            self.expr_op(rhs, op(SC_BORROW).data(borrowed, val, p).flag(true));
            store.src = borrowed;
            store.flags = SC_VIEW_STORE;
            store.aux = ty.0;
        }
        let discard = matches!(self.expr(lhs), Expr::Ident(name) if name == "_");
        if moved && join.is_none() && (discard || !fresh) { store.target = if !discard && self.facts.owns(ty) { ty } else { self.c.ty_of(rhs) }.0; }
        self.stmt_op(sid, store);
        self.check_send(sid, d, ty);
        let keep = if moved { val } else { SC_NO };
        if let Some(done) = join { self.coalesce_join(sid, done, base, keep); return SC_NO; }
        keep
    }

    fn declare(&mut self, sid: StmtId, name: &'a str, value: Option<ExprId>, managed: bool) -> u32 {
        let ty = self.var_ty(sid);
        let moved = managed || self.facts.moves(ty);
        let val = value.map_or(SC_NO, |e| self.input(e, moved));
        let mut p = self.bind(name);
        // A declaration without an initializer can acquire an owner later.
        self.locals.push(Local { place: p, ty, stmt: sid, managed });
        let mut keep = SC_NO;
        if let Some(v) = value {
            if !managed && self.view_target(v, ty) {
                let source = self.bind_temp(v, val);
                p = self.next_generation(p, source, false);
                self.stmt_op(sid, op(SC_BORROW).data(p, val, source).flag(true));
            } else {
                let source = if moved { self.source_place(v, val) } else { val };
                p = self.next_generation(p, source, moved);
                if moved { keep = val; }
                self.stmt_op(sid, control::binding(p, source, moved));
            }
        } else if self.uninit(ty) { self.stmt_op(sid, op(SC_UNINIT).data(p, SC_NO, p)); }
        else if self.facts.owns(ty) { self.stmt_op(sid, op(SC_UNINIT).data(p, SC_NO, p).flag(true)); }
        self.check_send(sid, p, ty);
        keep
    }

    fn var_ty(&self, sid: StmtId) -> TyId {
        self.c.stmt_var_ty.get(&sid).copied().unwrap_or(self.c.types.error)
    }

    fn loop_stmt(&mut self, sid: StmtId, body: &'a [StmtId], filter: Option<ExprId>, kind: Loop<'a>) {
        let span = self.stmt_ref(sid).1;
        let head = self.cfg.new_block();
        let body_bb = self.cfg.new_block();
        let done = self.cfg.new_block();
        self.stmt_op(sid, jump(head, head));
        let mark = self.mark();
        self.block = head;
        let cond = match kind {
            Loop::While(e, bind) => self.optional_value(e, bind.is_some()),
            Loop::Range(..) | Loop::Iter(..) => {
                let (sub, lo, hi) = match kind {
                    Loop::Range(lo, hi, _) => (5, lo, hi),
                    Loop::Iter(iter, _, _) => (4, iter, SC_NO),
                    _ => unreachable!(),
                };
                let dst = self.temp();
                self.stmt_op(sid, op(SC_CALL).sub(sub).data(dst, lo, SC_NO).aux(hi));
                dst
            }
        };
        let branch = jump(body_bb, done).data(SC_NO, cond, SC_NO);
        self.stmt_op(sid, if let Loop::While(e, _) = kind { branch.guard(e) } else { branch });
        self.loops.push(LoopMark { brk: done, cont: head, mark });
        self.block = body_bb;
        if let Loop::Range(_, _, name) = kind { self.bind(name); }
        if let Loop::Iter(_, _, Some(index)) = kind { self.bind(index); }
        if let Loop::While(e, Some(name)) = kind {
            self.bind_opt(Some(name), e, cond);
        } else if let Loop::Iter(_, name, _) = kind {
            let ty = self.var_ty(sid);
            let p = self.bind(name);
            self.locals.push(Local { place: p, ty, stmt: sid, managed: false });
            self.stmt_op(sid, control::binding(p, cond, false));
        }
        self.flush(span, cond);
        if let Some(f) = filter {
            let v = self.expr_value(f);
            let pass = self.cfg.new_block();
            let skip = self.cfg.new_block();
            self.flush(span, SC_NO);
            self.stmt_op(sid, jump(pass, skip).guard(f).data(SC_NO, v, SC_NO));
            self.block = skip;
            self.goto(head, None, span);
            self.block = pass;
        }
        self.stmts(body);
        self.leave_scope(mark, span);
        if !self.closed() { self.goto(head, None, span); }
        self.loops.pop();
        self.block = done;
    }

    fn jump_loop(&mut self, id: StmtId, brk: bool) {
        let Some(lp) = self.loops.last().copied() else { self.cfg.failed = true; return };
        self.cleanup(lp.mark, None, self.stmt_ref(id).1, SC_NO, true);
        let target = if brk { lp.brk } else { lp.cont };
        self.stmt_op(id, jump(target, target));
    }

    fn finish(&mut self, sid: Option<StmtId>, value: Option<ExprId>, failed: bool) {
        let mut v = value.map_or(SC_NO, |e| self.value(e, self.facts.moves(if failed { self.c.ty_of(e) } else { self.ret }), true, false));
        let mut skip = SC_NO;
        if let Some(e) = value {
            if !failed && self.view_target(e, self.ret) {
                let dst = self.temp();
                let p = self.bind_temp(e, v);
                self.expr_op(e, op(SC_BORROW).data(dst, v, p).flag(true));
                v = dst;
            } else if matches!(self.expr(e), Expr::Ident(_)) { skip = self.place(e); }
        }
        let span = sid.map_or(self.source_span, |s| self.stmt_ref(s).1);
        self.flush(span, v);
        self.cleanup(Mark::default(), None, span, skip, sid.is_some());
        let ret = op(SC_EXIT).sub(SC_RETURN).data(SC_NO, v, SC_NO).flag(failed);
        if let Some(id) = sid { self.stmt_op(id, ret); }
        else if !self.closed() { self.point(None, span, ret.aux(SC_NO)); }
    }

    fn stmt(&mut self, id: StmtId, output: Option<Tail>) {
        let (st, span) = self.stmt_ref(id);
        self.cfg.stmt_seen |= 1 << stmt_kind(st);
        let mut keep = SC_NO;
        // Nested statements own only their suffix of the pending temporaries.
        let base = std::mem::replace(&mut self.temp_base, self.temp_drops.len());
        match *st {
            Stmt::Assign { target, op, value } => keep = self.assign(id, target, value, op),
            Stmt::IncDec { target, inc } => {
                let p = self.lvalue(target);
                self.stmt_op(id, op(SC_ASSIGN).sub(if inc { 2 } else { 3 }).data(p, p, p).aux(1));
                self.next_generation(p, p, false);
            }
            Stmt::DeclVar { ref name, value, .. } => keep = self.declare(id, name, value, false),
            Stmt::UseBind { ref name, value } => keep = self.declare(id, name, Some(value), true),
            Stmt::Expr(e) => { self.expr_value(e); }
            Stmt::Return(e) => self.finish(Some(id), e, false),
            Stmt::Fail(_) => self.finish(Some(id), self.c.program.arena.fail_payloads.get(&id).copied(), true),
            Stmt::Guard { cond, ref action } => {
                let v = self.expr_value(cond);
                let pass = self.cfg.new_block();
                let exit = self.cfg.new_block();
                self.stmt_op(id, jump(pass, exit).guard(cond).data(SC_NO, v, SC_NO));
                self.block = exit;
                match *action {
                    GuardAction::Return(e) => self.finish(Some(id), e, false),
                    GuardAction::Break => self.jump_loop(id, true),
                    GuardAction::Continue => self.jump_loop(id, false),
                    GuardAction::Fail(_) => self.finish(Some(id), self.c.program.arena.fail_payloads.get(&id).copied(), true),
                }
                self.block = pass;
            }
            Stmt::Break | Stmt::Continue => self.jump_loop(id, matches!(st, Stmt::Break)),
            Stmt::If { ref cond_bind, cond, ref then_body, ref elifs, ref else_body } => {
                self.if_else(cond, IfParts { cond_bind, cond, then_body, elifs, else_body }, output);
            }
            Stmt::While { ref bind, cond, ref body, .. } => self.loop_stmt(id, body, None, Loop::While(cond, bind.as_deref())),
            Stmt::ForRange { ref var, start, end, ref body, filter, .. } => {
                let lo = self.expr_value(start);
                let hi = self.expr_value(end);
                self.loop_stmt(id, body, filter, Loop::Range(lo, hi, var));
            }
            Stmt::ForIter { iter, ref idx_var, ref var, ref body, filter, .. } => {
                let iv = self.expr_value(iter);
                let it = self.temp();
                self.stmt_op(id, op(SC_CALL).sub(3).data(it, iv, SC_NO).flag(self.facts.moves(self.var_ty(id))));
                self.loop_stmt(id, body, filter, Loop::Iter(it, var, idx_var.as_deref()));
            }
            Stmt::Match { scrut, ref arms } => self.match_arms(Err(id), scrut, arms, output),
            Stmt::Defer(ref body) => self.defers.push(Defer { stmt: id, body, bindings: self.bindings.clone() }),
            Stmt::Trust { ref body, .. } => {
                self.stmt_op(id, op(SC_TRUST).sub(SC_TRUST_ENTER).targets(body.len() as u32, 0));
                self.tail(body, output);
                if !self.closed() { self.stmt_op(id, op(SC_TRUST).sub(SC_TRUST_EXIT)); }
            }
            Stmt::With(e) => {
                let v = self.expr_value(e);
                let p = self.bind_temp(e, v);
                let dst = self.c.stmt_with_key.get(&id).map_or(SC_NO, |(key, _)| self.bind(key));
                if dst != SC_NO { self.locals.push(Local { place: dst, ty: self.c.ty_of(e), stmt: id, managed: false }); }
                self.stmt_op(id, op(SC_BORROW).sub(2).data(dst, v, p));
            }
            Stmt::Unpack { ref names, value, shadow } => keep = self.unpack(id, names, value, shadow),
        }
        if self.closed() { self.temp_drops.truncate(self.temp_base); }
        else if output.is_none() { self.flush(span, keep); }
        self.temp_base = base;
    }

    fn sequence(&mut self, body: &'a [StmtId]) {
        for &id in body { if self.closed() { break; } self.stmt(id, None); }
    }

    fn stmts(&mut self, body: &'a [StmtId]) {
        let mark = self.mark();
        self.sequence(body);
        self.leave_scope(mark, self.source_span);
    }

    pub(super) fn body(&mut self, body: &'a [StmtId]) {
        for ty in self.params().iter().map(|p| p.1).chain([self.ret]) {
            if self.facts.send(ty) { self.point(None, self.source_span, op(SC_CHECK_SEND).sub(2).aux(ty.0)); }
        }
        if self.ret != self.c.types.void && let Some((&last, head)) = body.split_last()
            && let Stmt::Expr(e) = *self.stmt_ref(last).0 {
            self.sequence(head);
            if !self.closed() { self.finish(None, Some(e), false); }
        } else if self.ret != self.c.types.void && body.last().is_some_and(|&s|
            matches!(self.stmt_ref(s).0, Stmt::If { .. } | Stmt::Match { .. } | Stmt::Trust { .. })) {
            let dst = self.temp();
            self.tail(body, Some(Tail { dst, origin: None, take: self.facts.moves(self.ret), returning: true }));
            if !self.closed() {
                self.flush(self.source_span, dst);
                self.point(None, self.source_span, op(SC_EXIT).sub(SC_RETURN).data(SC_NO, dst, SC_NO).aux(SC_NO));
            }
        } else {
            self.stmts(body);
            if !self.closed() { self.finish(None, None, false); }
        }
    }
}

enum Loop<'a> { While(ExprId, Option<&'a str>), Range(u32, u32, &'a str), Iter(u32, &'a str, Option<&'a str>) }
