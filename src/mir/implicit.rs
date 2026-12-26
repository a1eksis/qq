//! Emit the checker's cleanup plan. Only mixed control paths need a flag.
use crate::ast::{ExprId, StmtId};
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

    pub(super) fn finish_call(&mut self, id: ExprId, base: usize) {
        if self.deref_receiver(id) { return; }
        let mut w = base;
        for i in base..self.cleanups.len() {
            if !matches!(self.cleanups[i], Cleanup::Close { is_guard: true, .. }) {
                if w != i { self.cleanups[w] = self.cleanups[i].clone(); }
                w += 1;
            }
        }
        self.cleanups.truncate(w);
        let c = self.c;
        // Preserve a borrowed buffer through a getter, including a sliced field.
        if c.types.is_slice_like(c.ty_of(id)) && let Some(&ExprRes::MethodCall { mut recv, .. }) = c.expr_res.get(&id) {
            loop {
                if matches!(c.drops.implicit.temps.get(&recv), Some((_, Temp::Pending))) { return; }
                let base = match *c.program.arena.get_expr(recv).0 {
                    crate::ast::Expr::Field { base, .. } | crate::ast::Expr::Index { base, .. } => base,
                    _ => break,
                };
                recv = base;
            }
        }
        if self.cleanups.len() > base { self.run_cleanups_from(base, true); }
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
            self.cleanups.push(Cleanup::Close { var_loc: loc, is_ptr: false, method, flag, is_guard: false, is_stack_buf: false });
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
            self.run_drop(loc, false, method, if state == LIVE { None } else { flag }, false);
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
                self.run_drop(var_loc, false, method, ok, false);
            } else {
                self.cleanups.push(Cleanup::Close {
                    var_loc, is_ptr: false, method, flag: None,
                    is_guard: matches!(when, Temp::ArgGuard), is_stack_buf: false,
                });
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

    pub(super) fn run_drop(&mut self, loc: VarLoc, is_ptr: bool, method: FnId, flag: Option<Local>, is_stack_buf: bool) {
        let mut end = flag.map(|cond| {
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
        if is_stack_buf {
            debug_assert!(end.is_none());
            let ptr = self.load_scalar(recv, self.c.types.u64_, false);
            let one = self.const_u64(1);
            let odd = self.bin(MBinOp::And, ptr, one);
            let zero = self.const_u64(0);
            let spilled = self.bin(MBinOp::Eq, odd, zero);
            let (run, skip) = (self.new_block(), self.new_block());
            self.branch(spilled, run, skip);
            self.switch_to(run);
            end = Some(skip);
        }
        let err = fn_is_fallible(&self.c.fns[method.0 as usize]).then(|| self.new_local());
        self.emit(Inst::Call { dst: None, err, func: method, args: vec![recv] });
        if let Some(end) = end {
            self.jump(end);
            self.switch_to(end);
        }
    }

    pub(super) fn lower_unpack(&mut self, stmt: StmtId, names: &[String], value: ExprId, shadow: bool) {
        let c = self.c;
        let Some(v) = self.lower_expr_ok(value) else { return };
        let Ty::Struct(sid) = *c.types.get(c.ty_of(value)) else { return };
        let fields = &c.types.structs[sid.0 as usize].fields;
        for (i, (nm, field)) in names.iter().zip(fields).enumerate() {
            if nm == "_" { continue; }
            let site = Binding::Local(stmt, i);
            let addr = self.field_addr(v.as_addr(), sid, i);
            let fv = self.read_addr(addr, field.ty);
            let loc = if shadow { self.bind_var_shadow(nm, field.ty) } else { self.lookup_var(nm).unwrap_or_else(|| self.bind_var(nm, field.ty)) };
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
            self.run_drop(VarLoc::AddrRef(field, ty), false, method, None, false);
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
