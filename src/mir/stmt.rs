use crate::ast::{AssignOp, BinOp, Expr, ExprId, GuardAction, Stmt, StmtId};
use crate::check::{ExprRes, implicit::Binding};
use crate::mir::lower::{Cleanup, Lowerer, TailDest, Val, VarLoc};
use crate::mir::{Inst, Local, MBinOp, TRAP_DIV0, Term};
use crate::types::{Ty, TyId, hash_err_tag};
use std::collections::HashMap;

impl Lowerer<'_> {
    pub(super) fn lower_stmts(&mut self, stmts: &[StmtId]) {
        for &sid in stmts {
            if self.terminated {
                break;
            }
            self.lower_stmt(sid);
        }
    }

    pub(super) fn lower_tail(&mut self, stmts: &[StmtId], dest: TailDest) {
        self.scopes.push(HashMap::new());
        let cd = self.cleanups.len();
        let Some((&last, body)) = stmts.split_last() else {
            if let TailDest::Store(rv) = dest { self.zero_var(rv); }
            self.finish_scope(cd);
            return;
        };
        self.lower_stmts(body);
        if !self.terminated {
            let arena = &self.c.program.arena;
            match arena.get_stmt(last).0 {
                Stmt::Expr(e) => match dest {
                    TailDest::None => self.lower_expr_discard(*e),
                    // A void expression in a value position must diverge, even
                    // when lowering creates a syntactic join after the exit.
                    _ if self.c.ty_of(*e) == self.c.types.void => {
                        self.lower_expr_discard(*e);
                        self.terminate(Term::Unreachable);
                    }
                    TailDest::Return(rt) => self.lower_return(Some(*e), rt),
                    TailDest::Store(rv) => {
                        if let Some(v) = self.lower_expr_ok(*e) { self.write_var(rv, v, self.c.ty_of(*e)); }
                    }
                },
                Stmt::If { cond_bind, cond, then_body, elifs, else_body }
                    if !matches!(dest, TailDest::None) && !else_body.is_empty() =>
                {
                    let bind = cond_bind.as_deref().map(|n| (n, self.c.stmt_var_ty.get(&last).copied()));
                    self.lower_if(bind, *cond, then_body, elifs, else_body, dest);
                }
                Stmt::Match { scrut, arms } if !matches!(dest, TailDest::None) => {
                    self.lower_match(*scrut, arms, dest);
                }
                Stmt::Trust { body, .. } if !matches!(dest, TailDest::None) => {
                    self.lower_tail(body, dest);
                }
                _ => {
                    self.lower_stmt(last);
                    if !self.terminated && let TailDest::Store(rv) = dest {
                        self.zero_var(rv);
                    }
                }
            }
        }
        self.finish_scope(cd);
    }

    pub(super) fn lower_stmt(&mut self, sid: StmtId) {
        if self.terminated {
            return;
        }
        let c = self.c;
        match c.program.arena.get_stmt(sid).0 {
            Stmt::Expr(e) => self.lower_expr_discard(*e),
            Stmt::DeclVar { name, value, .. } => {
                let ty = c.stmt_var_ty.get(&sid).copied()
                    .unwrap_or_else(|| value.map_or(c.types.u64_, |v| c.ty_of(v)));
                if let Some(ve) = *value {
                    let vt = c.ty_of(ve);
                    if let Some(v) = self.lower_expr_ok(ve) {
                        let loc = self.bind_var_shadow(name, ty);
                        self.write_var(loc, v, vt);
                        self.bind_drop(Binding::Local(sid, 0), loc);
                    }
                } else {
                    let loc = self.bind_var_shadow(name, ty);
                    self.zero_var(loc);
                    self.bind_drop(Binding::Local(sid, 0), loc);
                }
            }
            Stmt::Assign { target, op, value } => {
                if let (Expr::Ident(name), _) = c.program.arena.get_expr(*target) && name == "_" {
                    self.lower_expr_discard(*value);
                    return;
                }
                if *op == AssignOp::Set
                    && let Some(ExprRes::Local(name)) = c.expr_res.get(target)
                    && self.lookup_var(name).is_none()
                {
                    let (vt, tt) = (c.ty_of(*value), c.ty_of(*target));
                    let bind_ty = if tt != c.types.error { tt } else { vt };
                    if let Some(v) = self.lower_expr_ok(*value) {
                        let loc = self.bind_var(name, bind_ty);
                        self.write_var(loc, v, vt);
                        self.bind_drop(Binding::Local(sid, 0), loc);
                    }
                    return;
                }
                self.lower_assign(sid, *target, *op, *value);
            }
            Stmt::IncDec { target, inc } => self.lower_inc_dec(*target, *inc),
            Stmt::Return(opt_e) => self.lower_return(*opt_e, self.sig.ret),
            Stmt::Fail(tag) => {
                let el = self.const_u64(u64::from(hash_err_tag(tag)));
                self.emit_return_err(el);
            }
            Stmt::Guard { cond, action } => self.lower_guard(*cond, action),
            Stmt::Break => self.emit_loop_jump(true),
            Stmt::Continue => self.emit_loop_jump(false),
            Stmt::If { cond_bind, cond, then_body, elifs, else_body } => {
                let bind = cond_bind.as_deref().map(|n| (n, c.stmt_var_ty.get(&sid).copied()));
                self.lower_if(bind, *cond, then_body, elifs, else_body, TailDest::None);
            }
            Stmt::While { bind, cond, invs, body } => {
                let b = bind.as_deref().map(|n| (n, c.stmt_var_ty.get(&sid).copied()));
                self.lower_while(b, *cond, invs, body);
            }
            Stmt::ForRange { var, start, end, inclusive, invs, body } => {
                self.lower_for_range(var, c.stmt_var_ty.get(&sid).copied(), *start, *end, *inclusive, invs, body);
            }
            Stmt::ForIter { idx_var, var, iter, filter, invs, body } => {
                let vars = (idx_var.as_deref(), var.as_str(), c.stmt_var_ty.get(&sid).copied());
                self.lower_for_iter(vars, *iter, *filter, invs, body);
            }
            Stmt::Match { scrut, arms } => self.lower_match(*scrut, arms, TailDest::None),
            Stmt::Defer(_) => self.register_defer(sid),
            Stmt::Trust { body, .. } => self.lower_tail(body, TailDest::None),
            Stmt::With(e) => {
                let et = c.ty_of(*e);
                let Some(v) = self.lower_expr_ok(*e) else { return };
                let key = c.stmt_with_key.get(&sid).map(|(k, _)| k.clone())
                    .or_else(|| c.types.struct_id_of(et).map(|(s, _)| format!("__with_{}", s.0)));
                if let Some(key) = key {
                    let loc = self.bind_var_shadow(&key, et);
                    self.write_var(loc, v, et);
                }
            }
            Stmt::UseBind { name, value } => {
                let vt = c.ty_of(*value);
                let bt = c.stmt_var_ty.get(&sid).copied().unwrap_or(vt);
                let Some(v) = self.lower_expr_ok(*value) else { return };
                let loc = self.bind_var_shadow(name, bt);
                self.write_var(loc, v, vt);
                if let Some(&method) = c.stmt_close.get(&sid) {
                    let is_ptr = matches!(c.types.get(bt), Ty::Ptr { .. });
                    self.cleanups.push(Cleanup::Close { var_loc: loc, is_ptr, method, flag: None });
                }
            }
            Stmt::Unpack { names, value } => self.lower_unpack(sid, names, *value),
        }
        self.arm_mutation(sid);
    }

    fn lower_return(&mut self, opt_e: Option<ExprId>, rt: TyId) {
        let Some(e) = opt_e else { self.emit_return_ok(None); return };
        let et = self.c.ty_of(e);
        let none = matches!(self.c.program.arena.get_expr(e).0, Expr::None);
        if let Ty::Opt(inner) = *self.c.types.get(rt)
            && (none || et == inner && self.c.types.is_scalar(et))
        {
            // Evaluate first, then initialize the entire option, including padding, before cleanup.
            let value = if none { None } else { self.lower_expr_ok(e) };
            if !self.terminated { self.emit_opt_return(value); }
        } else if let Some(cv) = self.lower_expr_ok(e).and_then(|v| self.coerce_ok(v, et, rt)) {
            self.emit_return_ok(Some(cv));
        }
    }

    fn lower_guard(&mut self, cond: ExprId, action: &GuardAction) {
        let (cont_bb, fail_bb) = (self.new_block(), self.new_block());
        self.lower_cond_branch(cond, cont_bb, fail_bb);
        self.switch_to(fail_bb);
        match action {
            GuardAction::Fail(tag) => {
                let el = self.const_u64(u64::from(hash_err_tag(tag)));
                self.emit_return_err(el);
            }
            GuardAction::Return(v) => self.lower_return(*v, self.sig.ret),
            GuardAction::Break => self.emit_loop_jump(true),
            GuardAction::Continue => self.emit_loop_jump(false),
        }
        self.switch_to(cont_bb);
    }

    fn emit_loop_jump(&mut self, is_break: bool) {
        if let Some(lp) = self.loops.last().copied() {
            self.run_cleanups_from(if is_break { lp.break_depth } else { lp.cont_depth }, false);
            self.jump(if is_break { lp.break_bb } else { lp.cont_bb });
        }
    }

    fn lookup_local_target(&self, target: ExprId) -> Option<VarLoc> {
        match self.c.expr_res.get(&target) {
            Some(ExprRes::Local(n)) => self.lookup_var(n),
            _ => None,
        }
    }

    fn step_one(&mut self, cur: Local, ty: TyId, inc: bool) -> Local {
        if self.c.types.is_float(ty) {
            let one = self.const_float(1.0, ty);
            let op = match (ty == self.c.types.f32_, inc) {
                (true, true) => MBinOp::FAdd32,
                (true, false) => MBinOp::FSub32,
                (false, true) => MBinOp::FAdd64,
                (false, false) => MBinOp::FSub64,
            };
            self.bin(op, cur, one)
        } else {
            let one = self.const_u64(1);
            let nv = self.bin(if inc { MBinOp::Add } else { MBinOp::Sub }, cur, one);
            self.normalize_scalar(nv, ty)
        }
    }

    fn lower_inc_dec(&mut self, target: ExprId, inc: bool) {
        let tt = self.c.ty_of(target);
        if let Some(VarLoc::Reg(r, t)) = self.lookup_local_target(target) {
            let nv = self.step_one(r, t, inc);
            self.emit(Inst::Copy(r, nv));
            return;
        }
        let Some(addr) = self.lvalue_ok(target) else { return };
        let cur = self.load_scalar(addr, tt, false);
        let nv = self.step_one(cur, tt, inc);
        self.store_scalar(addr, nv, tt);
    }

    fn lower_assign(&mut self, sid: StmtId, target: ExprId, op: AssignOp, value: ExprId) {
        let (tt, vt) = (self.c.ty_of(target), self.c.ty_of(value));
        if op == AssignOp::QQ { return self.lower_assign_qq(target, tt, value, vt); }
        if op == AssignOp::Set {
            if let Some(loc) = self.lookup_local_target(target) {
                if let Some(v) = self.lower_expr_ok(value) {
                    self.drop_before_write(Binding::Local(sid, 0), loc);
                    self.write_var(loc, v, vt);
                }
            } else if self.late_address(target, false) {
                if let Some(cv) = self.lower_expr_ok(value).and_then(|v| self.coerce_ok(v, vt, tt)) && let Some(addr) = self.lvalue_ok(target) { self.store_after_drop(sid, addr, cv, tt); }
            } else if let Some(addr) = self.lvalue_ok(target) && let Some(cv) = self.lower_expr_ok(value).and_then(|v| self.coerce_ok(v, vt, tt)) {
                self.store_after_drop(sid, addr, cv, tt);
            }
            return;
        }
        let (reg, addr, lhs, rhs) = if let Some(VarLoc::Reg(r, _)) = self.lookup_local_target(target) {
            let l = self.copy_local(r);
            let Some(rv) = self.lower_expr_ok(value).and_then(|v| self.coerce_ok(v, vt, tt)).map(Val::as_scalar) else { return };
            (Some(r), None, l, rv)
        } else if self.late_address(target, false) {
            let Some(rv) = self.lower_expr_ok(value).and_then(|v| self.coerce_ok(v, vt, tt)).map(Val::as_scalar) else { return };
            let Some(a) = self.lvalue_ok(target) else { return };
            (None, Some(a), self.load_scalar(a, tt, false), rv)
        } else {
            let Some(a) = self.lvalue_ok(target) else { return };
            let l = self.load_scalar(a, tt, false);
            let Some(rv) = self.lower_expr_ok(value).and_then(|v| self.coerce_ok(v, vt, tt)).map(Val::as_scalar) else { return };
            (None, Some(a), l, rv)
        };
        let res = match op.to_bin() {
            Some(bop) => self.emit_arith_op(bop, lhs, rhs, value, tt),
            None => self.emit_min_max(lhs, rhs, tt, op == AssignOp::Max),
        };
        let res = self.normalize_scalar(res, tt);
        if let Some(r) = reg {
            self.emit(Inst::Copy(r, res));
        } else if let Some(a) = addr {
            self.store_scalar(a, res, tt);
        }
    }

    // Index evaluation reserves the base, so snapshot its address once before the RHS.
    fn late_address(&self, id: ExprId, ptr: bool) -> bool {
        match self.c.program.arena.get_expr(id).0 {
            Expr::Index { .. } => false,
            Expr::Slice { .. } | Expr::Call { .. } => true,
            Expr::Deref(p) => self.late_address(*p, true),
            Expr::Field { base, .. } => self.late_address(*base, ptr || matches!(self.c.types.get(self.c.ty_of(*base)), Ty::Ptr { .. })),
            Expr::Cast { inner, .. } => self.late_address(*inner, ptr),
            _ => ptr,
        }
    }

    pub(super) fn expr_may_mutate(&self, id: ExprId) -> bool {
        match self.c.program.arena.get_expr(id).0 {
            Expr::Call { .. } | Expr::Trust { .. } | Expr::IfExpr { .. } | Expr::MatchExpr { .. } | Expr::Catch { .. } => true,
            Expr::Unary { inner: x, .. } | Expr::Deref(x) | Expr::Cast { inner: x, .. } | Expr::Try(x) | Expr::Field { base: x, .. } | Expr::AddrOf(x) => self.expr_may_mutate(*x),
            Expr::Binary { lhs: a, rhs: b, .. } | Expr::Coalesce { lhs: a, rhs: b } | Expr::Index { base: a, idx: b, .. } => self.expr_may_mutate(*a) || self.expr_may_mutate(*b),
            Expr::Slice { base: a, start, end } => self.expr_may_mutate(*a) || [*start, *end].into_iter().flatten().any(|x| self.expr_may_mutate(x)),
            Expr::FStr(ps) => ps.iter().any(|p| matches!(p, crate::ast::FPart::Expr(x, _) if self.expr_may_mutate(*x))),
            Expr::ArrayLit(es) | Expr::ChainedCmp { vals: es, .. } => es.iter().any(|&x| self.expr_may_mutate(x)),
            Expr::StructLit { fields, .. } => fields.iter().any(|f| self.expr_may_mutate(f.value)),
            Expr::InList { val: a, items: es } => self.expr_may_mutate(*a) || es.iter().any(|&x| self.expr_may_mutate(x)),
            _ => false,
        }
    }

    fn lower_assign_qq(&mut self, target: ExprId, tt: TyId, value: ExprId, vt: TyId) {
        let reeval = self.late_address(target, false) && self.expr_may_mutate(value);
        if let Ty::Opt(inner) = *self.c.types.get(tt) {
            let Some(addr) = self.lvalue_ok(target) else { return };
            let haddr = self.opt_tag_addr(addr, inner);
            let has = self.load_scalar(haddr, self.c.types.u8_, false);
            let (done_bb, set_bb) = (self.new_block(), self.new_block());
            self.branch(has, done_bb, set_bb);
            self.switch_to(set_bb);
            if let Some(v) = self.lower_expr_ok(value) {
                if self.c.types.is_opt(vt) {
                    if let Some(cv) = self.coerce_ok(v, vt, tt)
                        && let Some(a) = if reeval { self.lvalue_ok(target) } else { Some(addr) }
                    { self.store_val(a, cv, tt); }
                } else if let Some(cv) = self.coerce_ok(v, vt, inner)
                    && let Some(a) = if reeval { self.lvalue_ok(target) } else { Some(addr) }
                { self.write_opt_some(a, cv, inner); }
                self.jump(done_bb);
            }
            self.switch_to(done_bb);
            return;
        }
        let (reg, addr, cur) = if let Some(VarLoc::Reg(r, _)) = self.lookup_local_target(target) {
            (Some(r), None, r)
        } else {
            let Some(a) = self.lvalue_ok(target) else { return };
            (None, Some(a), self.load_scalar(a, tt, false))
        };
        let (done_bb, set_bb) = (self.new_block(), self.new_block());
        self.branch(cur, done_bb, set_bb);
        self.switch_to(set_bb);
        if let Some(cv) = self.lower_expr_ok(value).and_then(|v| self.coerce_ok(v, vt, tt)) {
            if let Some(r) = reg { self.emit(Inst::Copy(r, cv.as_scalar())); }
            else if let Some(a) = if reeval { self.lvalue_ok(target) } else { addr } { self.store_val(a, cv, tt); }
            self.jump(done_bb);
        }
        self.switch_to(done_bb);
    }

    fn emit_min_max(&mut self, a: Local, b: Local, ty: TyId, is_max: bool) -> Local {
        if self.c.types.is_float(ty) {
            let cmp = match (ty == self.c.types.f32_, is_max) {
                (true, true) => MBinOp::FGt32,
                (true, false) => MBinOp::FLt32,
                (false, true) => MBinOp::FGt64,
                (false, false) => MBinOp::FLt64,
            };
            let take_b = self.bin(cmp, b, a);
            let res = self.copy_local(a);
            let (b_bb, done_bb) = (self.new_block(), self.new_block());
            self.branch(take_b, b_bb, done_bb);
            self.switch_to(b_bb);
            self.emit(Inst::Copy(res, b));
            self.jump(done_bb);
            self.switch_to(done_bb);
            return res;
        }
        let op = match (self.c.types.is_signed(ty), is_max) {
            (false, false) => MBinOp::MinU,
            (false, true) => MBinOp::MaxU,
            (true, false) => MBinOp::MinS,
            (true, true) => MBinOp::MaxS,
        };
        self.bin(op, a, b)
    }

    fn emit_div_rem(&mut self, a: Local, b: Local, rhs: ExprId, op_ty: TyId, signed: bool, rem: bool) -> Local {
        let raw = match self.c.program.arena.get_expr(rhs).0 {
            Expr::Int(v) => Some(*v),
            _ => match self.c.expr_res.get(&rhs) {
                Some(ExprRes::Const(v)) => Some(*v),
                _ => None,
            },
        };
        let mask = match *self.c.types.get(op_ty) {
            Ty::Int { bits: 8, .. } | Ty::Bool => 0xff,
            Ty::Int { bits: 16, .. } => 0xffff,
            Ty::Int { bits: 32, .. } => 0xffff_ffff,
            _ => u64::MAX,
        };
        if !self.unchecked && !raw.is_some_and(|v| (v & mask) != 0) {
            self.emit_trap_if_zero(b, TRAP_DIV0);
        }
        let op = match (signed, rem) {
            (false, false) => MBinOp::UDiv,
            (false, true) => MBinOp::URem,
            (true, false) => MBinOp::SDiv,
            (true, true) => MBinOp::SRem,
        };
        self.bin(op, a, b)
    }

    pub(super) fn emit_arith_op(&mut self, op: BinOp, a: Local, b: Local, rhs: ExprId, op_ty: TyId) -> Local {
        if self.c.types.is_float(op_ty) {
            let mop = match (op, op_ty == self.c.types.f32_) {
                (BinOp::Add, true) => MBinOp::FAdd32,
                (BinOp::Sub, true) => MBinOp::FSub32,
                (BinOp::Mul, true) => MBinOp::FMul32,
                (BinOp::Div, true) => MBinOp::FDiv32,
                (BinOp::Add, false) => MBinOp::FAdd64,
                (BinOp::Sub, false) => MBinOp::FSub64,
                (BinOp::Mul, false) => MBinOp::FMul64,
                (BinOp::Div, false) => MBinOp::FDiv64,
                _ => return a,
            };
            return self.bin(mop, a, b);
        }
        let signed = self.c.types.is_signed(op_ty);
        match op {
            BinOp::Add => self.bin(MBinOp::Add, a, b),
            BinOp::Sub => self.bin(MBinOp::Sub, a, b),
            BinOp::Mul => self.bin(MBinOp::Mul, a, b),
            BinOp::Div => self.emit_div_rem(a, b, rhs, op_ty, signed, false),
            BinOp::Rem => self.emit_div_rem(a, b, rhs, op_ty, signed, true),
            BinOp::And => self.bin(MBinOp::And, a, b),
            BinOp::Or => self.bin(MBinOp::Or, a, b),
            BinOp::Xor => self.bin(MBinOp::Xor, a, b),
            BinOp::Shl => self.bin(MBinOp::Shl, a, b),
            BinOp::Shr => self.bin(if signed { MBinOp::ShrS } else { MBinOp::ShrU }, a, b),
            _ => unreachable!(),
        }
    }

    pub(super) fn lower_presence(&mut self, op: BinOp, lhs: ExprId, rhs: ExprId, inner: TyId) -> Option<Val> {
        let id = if matches!(self.c.program.arena.get_expr(lhs).0, Expr::None) { rhs } else { lhs };
        let addr = self.lower_expr_ok(id)?.as_addr();
        let tag = self.opt_tag_addr(addr, inner);
        let has = self.load_scalar(tag, self.c.types.u8_, false);
        let zero = self.const_u64(0);
        Some(Val::Scalar(self.bin(if op == BinOp::Eq { MBinOp::Eq } else { MBinOp::Ne }, has, zero)))
    }

    pub(super) fn emit_cmp(&mut self, op: BinOp, lv: Val, lt: TyId, rv: Val, rt: TyId) -> Local {
        use MBinOp as B;
        let types = &self.c.types;
        if matches!(op, BinOp::Eq | BinOp::Ne) && (types.is_slice_like(lt) || types.is_slice_like(rt)) {
            let st = if types.is_slice_like(lt) { lt } else { rt };
            let esz = types.layout(types.elem_ty(st).unwrap_or(types.u8_)).size;
            let (ls, rs) = (self.val_to_slice_addr(lv, lt), self.val_to_slice_addr(rv, rt));
            let eq = self.emit_slice_eq(ls, rs, esz);
            return if op == BinOp::Ne { let z = self.const_u64(0); self.bin(B::Eq, eq, z) } else { eq };
        }
        if types.is_float(lt) || types.is_float(rt) {
            let fty = if lt == types.f64_ || rt == types.f64_ { types.f64_ } else { types.f32_ };
            let (a, b) = (self.coerce(lv, lt, fty).as_scalar(), self.coerce(rv, rt, fty).as_scalar());
            let mop = match (op, fty == types.f32_) {
                (BinOp::Eq, true) => B::FEq32, (BinOp::Ne, true) => B::FNe32,
                (BinOp::Lt, true) => B::FLt32, (BinOp::Le, true) => B::FLe32,
                (BinOp::Gt, true) => B::FGt32, (BinOp::Ge, true) => B::FGe32,
                (BinOp::Eq, false) => B::FEq64, (BinOp::Ne, false) => B::FNe64,
                (BinOp::Lt, false) => B::FLt64, (BinOp::Le, false) => B::FLe64,
                (BinOp::Gt, false) => B::FGt64, (BinOp::Ge, false) => B::FGe64,
                _ => unreachable!(),
            };
            return self.bin(mop, a, b);
        }
        let signed = types.is_signed(lt) || types.is_signed(rt);
        let mop = match (op, signed) {
            (BinOp::Eq, _) => B::Eq, (BinOp::Ne, _) => B::Ne,
            (BinOp::Lt, false) => B::LtU, (BinOp::Le, false) => B::LeU,
            (BinOp::Gt, false) => B::GtU, (BinOp::Ge, false) => B::GeU,
            (BinOp::Lt, true) => B::LtS, (BinOp::Le, true) => B::LeS,
            (BinOp::Gt, true) => B::GtS, (BinOp::Ge, true) => B::GeS,
            _ => unreachable!(),
        };
        self.bin(mop, lv.as_scalar(), rv.as_scalar())
    }

    pub(super) fn emit_slice_eq(&mut self, a_slice: Local, b_slice: Local, elem_sz: u64) -> Local {
        let u64_ = self.c.types.u64_;
        let (ap, bp) = (self.load_scalar(a_slice, u64_, false), self.load_scalar(b_slice, u64_, false));
        let (ala, bla) = (self.add_imm(a_slice, 8), self.add_imm(b_slice, 8));
        let (al, bl) = (self.load_scalar(ala, u64_, false), self.load_scalar(bla, u64_, false));
        let len_eq = self.bin(MBinOp::Eq, al, bl);
        if elem_sz == 0 { return len_eq; }
        let (zero, one) = (self.const_u64(0), self.const_u64(1));
        let res = self.copy_local(zero);
        let (init_bb, head_bb, body_bb) = (self.new_block(), self.new_block(), self.new_block());
        let (eq_bb, done_bb) = (self.new_block(), self.new_block());
        self.branch(len_eq, init_bb, done_bb);
        self.switch_to(init_bb);
        let total = if elem_sz == 1 { al } else { let sc = self.const_u64(elem_sz); self.bin(MBinOp::Mul, al, sc) };
        let idx = self.copy_local(zero);
        self.jump(head_bb);
        self.switch_to(head_bb);
        let more = self.bin(MBinOp::LtU, idx, total);
        self.branch(more, body_bb, eq_bb);
        self.switch_to(body_bb);
        let (aa, ba) = (self.bin(MBinOp::Add, ap, idx), self.bin(MBinOp::Add, bp, idx));
        let (ab, bb) = (self.load_scalar(aa, self.c.types.u8_, false), self.load_scalar(ba, self.c.types.u8_, false));
        let ni = self.bin(MBinOp::Add, idx, one); self.emit(Inst::Copy(idx, ni));
        let same = self.bin(MBinOp::Eq, ab, bb); self.branch(same, head_bb, done_bb);
        self.switch_to(eq_bb); self.emit(Inst::Copy(res, one)); self.jump(done_bb);
        self.switch_to(done_bb); res
    }
}
