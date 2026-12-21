//! Emit the checker's cleanup plan. Only mixed control paths need a flag.
use crate::ast::{CallArg, Expr, ExprId, StmtId};
use crate::check::ExprRes;
use crate::check::implicit::{Binding, LIVE, Temp};
use crate::mir::lower::{Cleanup, Lowerer, Val, VarLoc};
use crate::mir::{Inst, Local, MBinOp, fn_is_fallible};
use crate::types::{FnId, Ty, TyId};

impl Lowerer<'_> {
    pub(super) fn deref_receiver(&self, ptr: ExprId) -> bool {
        matches!(self.c.expr_res.get(&ptr), Some(ExprRes::MethodCall { recv, .. })
            if matches!(self.c.drops.implicit.temps.get(recv), Some((_, Temp::Deref))))
    }

    // The destination's temporary owner stays armed while the RHS can still fail.
    pub(super) fn store_reserved(&mut self, sid: StmtId, target: ExprId, value: ExprId) {
        let base = self.cleanups.len();
        let (tt, vt) = (self.c.ty_of(target), self.c.ty_of(value));
        if let Some(addr) = self.lvalue_ok(target)
            && let Some(cv) = self.lower_expr_ok(value).and_then(|v| self.coerce_ok(v, vt, tt)) {
            self.store_after_drop(sid, addr, cv, tt);
        }
        if self.cleanups.len() > base { self.run_cleanups_from(base, true); }
    }

    pub(super) fn finish_call(&mut self, id: ExprId, args: &[CallArg], base: usize) {
        if self.deref_receiver(id) { return; }
        let c = self.c;
        let pending = |base: &ExprId| matches!(c.drops.implicit.temps.get(base), Some((_, Temp::Pending)));
        let receiver = |e| matches!(c.expr_res.get(&e), Some(ExprRes::MethodCall { recv, .. }) if pending(recv));
        let guarded = receiver(id);
        // The outer call consumes the view. Keep its receiver guarded until then.
        if guarded && c.ty_of(id) == c.types.str_ { return; }
        let views = args.iter().any(|a| match c.program.arena.get_expr(a.value).0 {
            Expr::AddrOf(place) => pending(match c.program.arena.get_expr(*place).0 { Expr::Field { base, .. } => base, _ => place }),
            expr => c.ty_of(a.value) == c.types.str_ && (matches!(expr, Expr::FStr(_)) || receiver(a.value)),
        });
        if guarded && !views && !args.iter().any(|a| crate::check::implicit::borrowed_format(&c.program.arena, a.value).is_some()) {
            self.cleanups.truncate(base + 1);
        }
        if guarded || views || matches!(c.expr_res.get(&id), Some(ExprRes::PushFStr { .. })) {
            self.run_cleanups_from(base, true);
        } else { self.cleanups.truncate(base); }
    }

    // An optional field still points into the owner. Its close method may clear it.
    pub(super) fn finish_projection(&mut self, base: usize, mut val: Val, ty: TyId, field: bool) -> Val {
        if field && !self.terminated && matches!(val, Val::Addr(_)) {
            let off = self.alloc_slot_ty(ty);
            let dst = self.stack_addr(off);
            self.store_val(dst, val, ty);
            val = Val::Addr(dst);
        }
        self.run_cleanups_from(base, true);
        val
    }
    pub(super) fn bind_cond_var(&mut self, cond: ExprId, bind: Option<(&str, Option<TyId>)>, val: Val, val_ty: TyId) {
        let site = crate::check::implicit::Binding::Cond(cond);
        if let Some((bn, hint)) = bind && (bn != "_" || self.c.drops.implicit.by_site.contains_key(&site)) {
            let ty = hint.filter(|&t| t != self.c.types.error).unwrap_or(val_ty);
            let loc = self.bind_var_shadow(bn, ty);
            self.write_var(loc, val, val_ty);
            self.bind_drop(site, loc);
        }
    }

    pub(super) fn bind_drop(&mut self, site: Binding, loc: VarLoc) {
        let plans = &self.c.drops.implicit;
        let Some(&idx) = plans.by_site.get(&site) else { return };
        if let Some(fields) = plans.fields.get(&idx) {
            for &(_, child) in fields {
                if plans.owners[child].flag {
                    let r = self.const_u64(1);
                    self.drop_flags.insert(child, r);
                }
            }
        }
        let owner = plans.owners[idx];
        let Some(method) = owner.method else { return };
        let flag = owner.flag.then(|| {
            let r = self.const_u64(u64::from(owner.armed));
            self.drop_flags.insert(idx, r);
            r
        });
        if owner.exits & LIVE != 0 {
            self.cleanups.push(Cleanup::Close { var_loc: loc, is_ptr: false, method, flag });
        }
    }

    pub(super) fn store_after_drop(&mut self, sid: StmtId, addr: Local, mut val: Val, ty: TyId) {
        let site = Binding::Local(sid, 0);
        let plans = &self.c.drops.implicit;
        if let Some(&(idx, bits)) = plans.writes.get(&site) && plans.owners[idx].method.is_some() {
            if bits & LIVE != 0 && matches!(val, Val::Addr(_)) {
                let slot = self.alloc_slot_ty(ty);
                let tmp = self.stack_addr(slot);
                self.store_val(tmp, val, ty);
                val = Val::Addr(tmp);
            }
            self.drop_before_write(site, VarLoc::AddrRef(addr, ty));
        }
        self.store_val(addr, val, ty);
    }

    pub(super) fn drop_before_write(&mut self, site: Binding, loc: VarLoc) {
        let plans = &self.c.drops.implicit;
        let Some(&(idx, state)) = plans.writes.get(&site) else { return };
        let Some(method) = plans.owners[idx].method else { return };
        let flag = self.drop_flags.get(&idx).copied();
        if state & LIVE != 0 {
            self.run_drop(loc, false, method, if state == LIVE { None } else { flag });
        }
        if let Some(r) = flag { self.emit(Inst::Const(r, 1)); }
    }

    pub(super) fn apply_owner_changes(&mut self, id: ExprId, val: Val, err: Option<Local>) {
        if let Some(&(method, when)) = self.c.drops.implicit.temps.get(&id) {
            let ty = self.c.ty_of(id);
            let var_loc = match val {
                Val::Scalar(reg) => VarLoc::Reg(reg, ty),
                Val::Addr(addr) => VarLoc::AddrRef(addr, ty),
                Val::Void => unreachable!("temporary owner has no value"),
            };
            if matches!(when, Temp::Discard) {
                let ok = err.map(|r| { let zero = self.const_u64(0); self.bin(MBinOp::Eq, r, zero) });
                self.run_drop(var_loc, false, method, ok);
            } else {
                self.cleanups.push(Cleanup::Close { var_loc, is_ptr: false, method, flag: None });
            }
        }
        if self.drop_flags.is_empty() { return; }
        if let Some(changes) = self.c.drops.implicit.changes.get(&id) {
            for &(idx, live) in changes {
                if let Some(&r) = self.drop_flags.get(&idx) { self.emit(Inst::Const(r, u64::from(live))); }
            }
        }
    }

    pub(super) fn arm_mutation(&mut self, sid: StmtId) {
        if !self.terminated && !self.drop_flags.is_empty()
            && let Some(idx) = self.c.drops.implicit.mutations.get(&sid)
            && let Some(&r) = self.drop_flags.get(idx) {
            self.emit(Inst::Const(r, 1));
        }
    }

    pub(super) fn run_drop(&mut self, loc: VarLoc, is_ptr: bool, method: FnId, flag: Option<Local>) {
        let end = flag.map(|cond| {
            let (run, end) = (self.new_block(), self.new_block());
            self.branch(cond, run, end);
            self.switch_to(run);
            end
        });
        let recv = match loc {
            VarLoc::Reg(r, _) if is_ptr => r,
            VarLoc::Reg(r, ty) => {
                let slot = self.alloc_slot_ty(ty);
                let a = self.stack_addr(slot);
                self.store_scalar(a, r, ty);
                a
            }
            _ => {
                let a = self.var_addr(loc);
                if is_ptr { self.load_scalar(a, loc.ty(), false) } else { a }
            }
        };
        let err = fn_is_fallible(&self.c.fns[method.0 as usize]).then(|| self.new_local());
        self.emit(Inst::Call { dst: None, err, func: method, args: vec![recv] });
        if let Some(end) = end {
            self.jump(end);
            self.switch_to(end);
        }
    }

    pub(super) fn lower_unpack(&mut self, stmt: StmtId, names: &[String], value: ExprId) {
        let c = self.c;
        let Some(v) = self.lower_expr_ok(value) else { return };
        let Ty::Struct(sid) = *c.types.get(c.ty_of(value)) else { return };
        let fields = &c.types.structs[sid.0 as usize].fields;
        for (i, (nm, field)) in names.iter().zip(fields).enumerate() {
            if nm == "_" { continue; }
            let site = Binding::Local(stmt, i);
            let addr = self.field_addr(v.as_addr(), sid, i);
            let fv = self.read_addr(addr, field.ty);
            let loc = self.lookup_var(nm).unwrap_or_else(|| self.bind_var(nm, field.ty));
            self.drop_before_write(site, loc);
            self.write_var(loc, fv, field.ty);
            self.bind_drop(site, loc);
        }
        // Apply all named updates before closing discarded components in source order.
        for (i, (nm, field)) in names.iter().zip(fields).enumerate() {
            if nm == "_" { self.close_ignored(Binding::Local(stmt, i), v.as_addr(), field.offset, field.ty); }
        }
    }
}

impl Lowerer<'_> {
    pub(super) fn close_ignored(&mut self, site: Binding, addr: Local, offset: u64, ty: crate::types::TyId) {
        let plans = &self.c.drops.implicit;
        if let Some(&idx) = plans.by_site.get(&site) && let Some(method) = plans.owners[idx].method {
            let field = self.add_imm(addr, offset);
            self.run_drop(VarLoc::AddrRef(field, ty), false, method, None);
        }
    }

    pub(super) fn activate_payload(&mut self, key: crate::check::implicit::Arm, pat: &crate::ast::Pattern) {
        use crate::ast::Pattern;
        if let Some(idx) = self.c.drops.implicit.arm_moves.get(&key)
            && let Some(&flag) = self.drop_flags.get(idx) {
            self.emit(Inst::Const(flag, 0));
        }
        let p = match pat { Pattern::Or(ps) => ps.first().unwrap_or(pat), _ => pat };
        if let Pattern::Variant { binds, .. } = p {
            for (i, name) in binds.iter().enumerate() {
                if name != "_" && let Some(loc) = self.lookup_var(name) {
                    self.bind_drop(Binding::Payload(key, i), loc);
                }
            }
        }
    }
}
