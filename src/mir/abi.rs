use crate::ast::{Expr, ExprId, Stmt, StmtId};
use crate::check::{Builtin, ExprRes};
use crate::mir::lower::{Cleanup, Lowerer, Val, VarLoc};
use crate::mir::{BasicBlock, BlockId, Inst, Local, MBinOp, MUnOp, TRAP_ENS, TRAP_UNHANDLED_ERR, Term};
use crate::types::{Layout, MAX_TYPE_BYTES, Ty, TyId};
use std::collections::HashMap;

impl Lowerer<'_> {
    pub(super) fn new_local(&mut self) -> Local {
        let id = Local(self.locals);
        self.locals += 1;
        id
    }

    pub(super) fn new_block(&mut self) -> BlockId {
        let id = BlockId(self.blocks.len() as u32);
        self.blocks.push(BasicBlock { id, insts: Vec::new(), term: Term::Unreachable });
        id
    }

    pub(super) fn switch_to(&mut self, bb: BlockId) { self.cur = bb; self.terminated = false; }
    pub(super) fn emit(&mut self, inst: Inst) { if !self.terminated { self.blocks[self.cur.0 as usize].insts.push(inst); } }
    pub(super) fn terminate(&mut self, term: Term) { if !self.terminated { self.blocks[self.cur.0 as usize].term = term; self.terminated = true; } }
    pub(super) fn jump(&mut self, bb: BlockId) { self.terminate(Term::Jump(bb)); }
    pub(super) fn branch(&mut self, cond: Local, then_bb: BlockId, else_bb: BlockId) { self.terminate(Term::Branch { cond, then_bb, else_bb }); }
    pub(super) fn lower_expr_ok(&mut self, id: ExprId) -> Option<Val> { let v = self.lower_expr(id); (!self.terminated).then_some(v) }
    pub(super) fn lower_scalar_ok(&mut self, id: ExprId) -> Option<Local> { self.lower_expr_ok(id).map(Val::as_scalar) }
    pub(super) fn coerce_ok(&mut self, val: Val, from: TyId, to: TyId) -> Option<Val> { let v = self.coerce(val, from, to); (!self.terminated).then_some(v) }
    pub(super) fn lvalue_ok(&mut self, id: ExprId) -> Option<Local> { let a = self.lower_lvalue(id); (!self.terminated).then_some(a) }

    pub(super) fn arg_read_only(&self, id: ExprId) -> bool {
        match self.c.program.arena.get_expr(id).0 {
            Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Char(_) | Expr::Str(_) | Expr::None | Expr::Ident(_) | Expr::DotIdent(_) => true,
            Expr::Field { base: e, .. } | Expr::Deref(e) | Expr::AddrOf(e) | Expr::Unary { inner: e, .. } | Expr::Cast { inner: e, .. } => self.arg_read_only(*e),
            Expr::Binary { lhs, rhs, .. } | Expr::Index { base: lhs, idx: rhs, .. } => self.arg_read_only(*lhs) && self.arg_read_only(*rhs),
            _ => false,
        }
    }

    pub(super) fn arg_can_alias(&self, id: ExprId) -> bool {
        match self.c.program.arena.get_expr(id).0 {
            Expr::Str(_) | Expr::ArrayLit(_) | Expr::StructLit { .. } | Expr::FStr(_) | Expr::None | Expr::Lambda { .. } => false,
            Expr::Ident(_) | Expr::Field { .. } => !matches!(self.c.expr_res.get(&id), Some(ExprRes::ConstStr(_) | ExprRes::ConstArray(_))),
            Expr::Call { .. } => matches!(self.c.expr_res.get(&id), Some(ExprRes::Builtin(Builtin::Cast(_)))),
            _ => true,
        }
    }

    pub(super) fn alloc_slot(&mut self, size: u64, align: u64) -> u32 {
        let a = align.clamp(1, 16);
        let Some(off) = u64::from(self.frame_size).checked_add(a - 1).map(|v| v & !(a - 1)) else { self.frame_overflow = true; return 0; };
        let Some(end) = off.checked_add(size.max(1)) else { self.frame_overflow = true; return 0; };
        if end > MAX_TYPE_BYTES { self.frame_overflow = true; return 0; }
        self.frame_size = end as u32;
        off as u32
    }

    pub(super) fn alloc_slot_ty(&mut self, ty: TyId) -> u32 {
        let lay = self.c.types.layout(ty);
        self.alloc_slot(lay.size, lay.align)
    }

    pub(super) fn stack_addr(&mut self, off: u32) -> Local { let d = self.new_local(); self.emit(Inst::StackAddr(d, off)); d }
    pub(super) fn const_u64(&mut self, v: u64) -> Local { let d = self.new_local(); self.emit(Inst::Const(d, v)); d }
    pub(super) fn const_float(&mut self, f: f64, ty: TyId) -> Local {
        self.const_u64(if ty == self.c.types.f32_ { u64::from((f as f32).to_bits()) } else { f.to_bits() })
    }
    pub(super) fn copy_local(&mut self, src: Local) -> Local { let d = self.new_local(); self.emit(Inst::Copy(d, src)); d }
    pub(super) fn bin(&mut self, op: MBinOp, a: Local, b: Local) -> Local { let d = self.new_local(); self.emit(Inst::Bin { dst: d, op, a, b }); d }
    pub(super) fn un(&mut self, op: MUnOp, a: Local) -> Local { let d = self.new_local(); self.emit(Inst::Un { dst: d, op, a }); d }

    pub(super) fn add_imm(&mut self, base: Local, off: u64) -> Local {
        if off == 0 {
            base
        } else {
            let oc = self.const_u64(off);
            self.bin(MBinOp::Add, base, oc)
        }
    }

    pub(super) fn zero_slot_layout(&mut self, lay: Layout) -> Local {
        let slot = self.alloc_slot(lay.size, lay.align);
        let addr = self.stack_addr(slot);
        if lay.size > 0 {
            let lc = self.const_u64(lay.size);
            self.emit(Inst::MemZero { dst: addr, len: lc });
        }
        addr
    }

    pub(super) fn zero_slot(&mut self, ty: TyId) -> Local {
        self.zero_slot_layout(self.c.types.layout(ty))
    }

    pub(super) fn make_slice(&mut self, ptr: Local, len: Local) -> Local {
        let slot = self.alloc_slot(16, 8);
        let dst = self.stack_addr(slot);
        self.store_scalar(dst, ptr, self.c.types.u64_);
        let la = self.add_imm(dst, 8);
        self.store_scalar(la, len, self.c.types.u64_);
        dst
    }

    pub(super) fn box_iface(&mut self, data_ptr: Local, vt_idx: u32) -> Val {
        let vt = self.new_local();
        self.emit(Inst::GlobalDataAddr(vt, self.vt_offsets[vt_idx as usize]));
        Val::Addr(self.make_slice(data_ptr, vt))
    }

    pub(super) fn make_str_lit(&mut self, bytes: &[u8]) -> Local {
        let off = self.rodata.intern(bytes);
        let ptr = self.new_local();
        self.emit(Inst::GlobalAddr(ptr, off));
        let len = self.const_u64(bytes.len() as u64);
        self.make_slice(ptr, len)
    }

    pub(super) fn opt_tag_addr(&mut self, base: Local, inner: TyId) -> Local {
        self.add_imm(base, self.c.types.layout(inner).size)
    }

    pub(super) fn write_opt_some(&mut self, base: Local, val: Val, inner: TyId) {
        self.store_val(base, val, inner);
        let haddr = self.opt_tag_addr(base, inner);
        let one = self.const_u64(1);
        self.store_scalar(haddr, one, self.c.types.u8_);
    }

    pub(super) fn elem_addr(&mut self, ptr: Local, idx: Local, esz: u64) -> Local {
        match esz {
            0 => ptr,
            1 => self.bin(MBinOp::Add, ptr, idx),
            _ => {
                let sc = self.const_u64(esz);
                let off = self.bin(MBinOp::Mul, idx, sc);
                self.bin(MBinOp::Add, ptr, off)
            }
        }
    }

    pub(super) fn read_addr(&mut self, addr: Local, ty: TyId) -> Val {
        if ty == self.c.types.void || ty == self.c.types.error {
            Val::Void
        } else if self.c.types.layout(ty).size == 0 {
            Val::Addr(self.zero_slot(ty))
        } else if self.c.types.is_scalar(ty) {
            Val::Scalar(self.load_scalar(addr, ty, false))
        } else {
            Val::Addr(addr)
        }
    }

    pub(super) fn alloc_var_loc(&mut self, ty: TyId, addr_taken: bool) -> VarLoc {
        if self.c.types.is_scalar(ty) && !addr_taken {
            VarLoc::Reg(self.new_local(), ty)
        } else {
            VarLoc::Slot(self.alloc_slot_ty(ty), ty)
        }
    }

    pub(super) fn var_addr(&mut self, loc: VarLoc) -> Local {
        match loc {
            VarLoc::Slot(off, _) => self.stack_addr(off),
            VarLoc::AddrRef(p, _) | VarLoc::Reg(p, _) => p,
        }
    }

    pub(super) fn lookup_var(&self, name: &str) -> Option<VarLoc> {
        self.scopes.iter().rev().find_map(|s| s.get(name).copied())
    }

    pub(super) fn bind_var(&mut self, name: &str, ty: TyId) -> VarLoc {
        if let Some(existing) = self.scopes.last().and_then(|s| s.get(name).copied())
            && existing.ty() == ty
        {
            return existing;
        }
        self.bind_var_shadow(name, ty)
    }

    pub(super) fn bind_var_shadow(&mut self, name: &str, ty: TyId) -> VarLoc {
        let loc = self.alloc_var_loc(ty, self.addr_taken.contains(name));
        self.scopes.last_mut().unwrap().insert(name.to_string(), loc);
        loc
    }

    pub(super) fn read_var(&mut self, loc: VarLoc) -> Val {
        match loc {
            VarLoc::Reg(r, t) if t != self.c.types.void && t != self.c.types.error => Val::Scalar(self.copy_local(r)),
            VarLoc::Reg(..) => Val::Void,
            VarLoc::Slot(off, t) => {
                let a = self.stack_addr(off);
                self.read_addr(a, t)
            }
            VarLoc::AddrRef(ptr, t) => self.read_addr(ptr, t),
        }
    }

    pub(super) fn write_var(&mut self, loc: VarLoc, val: Val, val_ty: TyId) {
        if self.terminated {
            return;
        }
        let Some(coerced) = self.coerce_ok(val, val_ty, loc.ty()) else { return };
        match loc {
            VarLoc::Reg(r, t) if t != self.c.types.void && t != self.c.types.error => {
                self.emit(Inst::Copy(r, coerced.as_scalar()));
            }
            VarLoc::Reg(..) => {}
            VarLoc::Slot(off, t) => {
                let a = self.stack_addr(off);
                self.store_val(a, coerced, t);
            }
            VarLoc::AddrRef(ptr, t) => self.store_val(ptr, coerced, t),
        }
    }

    pub(super) fn zero_var(&mut self, loc: VarLoc) {
        let ty = loc.ty();
        if ty == self.c.types.void || ty == self.c.types.error {
            return;
        }
        if let VarLoc::Reg(r, _) = loc {
            let z = self.const_u64(0);
            self.emit(Inst::Copy(r, z));
        } else {
            let sz = self.c.types.layout(ty).size;
            if sz > 0 {
                let dst = self.var_addr(loc);
                let len = self.const_u64(sz);
                self.emit(Inst::MemZero { dst, len });
            }
        }
    }

    pub(super) fn scalar_bytes(&self, ty: TyId) -> u8 {
        match *self.c.types.get(ty) {
            Ty::Bool => 1,
            Ty::Int { bits, .. } | Ty::Float { bits } => bits / 8,
            Ty::Enum(_) => 4,
            Ty::Void | Ty::Error => 0,
            _ => 8,
        }
    }

    pub(super) fn load_scalar(&mut self, addr: Local, ty: TyId, volatile: bool) -> Local {
        let bytes = self.scalar_bytes(ty);
        if bytes == 0 {
            return self.const_u64(0);
        }
        let d = self.new_local();
        self.emit(Inst::Load { dst: d, addr, bytes, volatile });
        match (self.c.types.is_signed(ty), bytes) {
            (true, 1) => self.un(MUnOp::Sext8, d),
            (true, 2) => self.un(MUnOp::Sext16, d),
            (true, 4) => self.un(MUnOp::Sext32, d),
            _ => d,
        }
    }

    pub(super) fn store_scalar(&mut self, addr: Local, val: Local, ty: TyId) {
        let bytes = self.scalar_bytes(ty);
        if bytes != 0 {
            self.emit(Inst::Store { addr, val, bytes, volatile: false });
        }
    }

    pub(super) fn store_val(&mut self, addr: Local, val: Val, ty: TyId) {
        if ty == self.c.types.void || ty == self.c.types.error {
            return;
        }
        if self.c.types.is_scalar(ty) {
            self.store_scalar(addr, val.as_scalar(), ty);
        } else {
            let sz = self.c.types.layout(ty).size;
            let src = val.as_addr();
            if sz > 0 && addr != src {
                let len = self.const_u64(sz);
                self.emit(Inst::MemCopy { dst: addr, src, len });
            }
        }
    }

    pub(super) fn normalize_scalar(&mut self, val: Local, ty: TyId) -> Local {
        match *self.c.types.get(ty) {
            Ty::Bool => {
                let z = self.const_u64(0);
                self.bin(MBinOp::Ne, val, z)
            }
            Ty::Int { bits: 8, signed: false } => self.un(MUnOp::Zext8, val),
            Ty::Int { bits: 16, signed: false } => self.un(MUnOp::Zext16, val),
            Ty::Int { bits: 32, signed: false } | Ty::Enum(_) => self.un(MUnOp::Zext32, val),
            Ty::Int { bits: 8, signed: true } => self.un(MUnOp::Sext8, val),
            Ty::Int { bits: 16, signed: true } => self.un(MUnOp::Sext16, val),
            Ty::Int { bits: 32, signed: true } => self.un(MUnOp::Sext32, val),
            _ => val,
        }
    }

    pub(super) fn zero_val(&mut self, ty: TyId) -> Val {
        if ty == self.c.types.void || ty == self.c.types.error { Val::Void }
        else if self.c.types.is_scalar(ty) { Val::Scalar(self.const_u64(0)) }
        else { Val::Addr(self.zero_slot(ty)) }
    }

    pub(super) fn coerce(&mut self, val: Val, from: TyId, to: TyId) -> Val {
        let types = &self.c.types;
        if self.terminated || from == to || from == types.error || to == types.error { return val; }
        if to == types.void { return Val::Void; }
        if let Ty::Opt(to_inner) = *types.get(to) {
            let dst = self.zero_slot(to);
            // T -> ?T adds a present layer even when T is itself optional.
            let ci = self.coerce(val, from, to_inner);
            self.write_opt_some(dst, ci, to_inner);
            return Val::Addr(dst);
        }
        if let Some((_, is_ptr, _)) = self.c.vec_buf_elem(from) && types.is_slice_like(to) {
            let base = if is_ptr { val.as_scalar() } else { val.as_addr() };
            let ptr = self.load_scalar(base, types.u64_, false);
            let len_addr = self.add_imm(base, 8);
            let len = self.load_scalar(len_addr, types.u64_, false);
            return Val::Addr(self.make_slice(ptr, len));
        }
        if let Ty::Array { len, .. } = *types.get(from) && types.is_slice_like(to) {
            let lv = self.const_u64(len);
            return Val::Addr(self.make_slice(val.as_addr(), lv));
        }
        if types.is_slice_like(from) && types.is_slice_like(to) { return val; }
        if types.is_scalar(from) && types.is_scalar(to) {
            return if from == types.void { Val::Scalar(self.const_u64(0)) }
            else { Val::Scalar(self.coerce_scalar(val.as_scalar(), from, to)) };
        }
        val
    }

    fn coerce_scalar(&mut self, s: Local, from: TyId, to: TyId) -> Local {
        use MUnOp as U;
        let types = &self.c.types;
        match (types.get(from), types.get(to)) {
            (Ty::Float { bits: 32 }, Ty::Float { bits: 64 }) => self.un(U::F32ToF64, s),
            (Ty::Float { bits: 64 }, Ty::Float { bits: 32 }) => self.un(U::F64ToF32, s),
            (Ty::Int { signed: true, .. }, Ty::Float { bits: 64 }) => self.un(U::I64ToF64, s),
            (Ty::Int { signed: false, .. } | Ty::Bool | Ty::Enum(_), Ty::Float { bits: 64 }) => self.un(U::U64ToF64, s),
            (Ty::Int { signed: true, .. }, Ty::Float { bits: 32 }) => self.un(U::I64ToF32, s),
            (Ty::Int { signed: false, .. } | Ty::Bool | Ty::Enum(_), Ty::Float { bits: 32 }) => self.un(U::U64ToF32, s),
            (Ty::Float { bits: 64 }, Ty::Int { signed, .. }) => {
                let i = self.un(if *signed { U::F64ToI64 } else { U::F64ToU64 }, s);
                self.normalize_scalar(i, to)
            }
            (Ty::Float { bits: 32 }, Ty::Int { signed, .. }) => {
                let i = self.un(if *signed { U::F32ToI64 } else { U::F32ToU64 }, s);
                self.normalize_scalar(i, to)
            }
            (Ty::Float { bits }, Ty::Bool) => {
                let z = self.const_u64(0);
                self.bin(if *bits == 32 { MBinOp::FNe32 } else { MBinOp::FNe64 }, s, z)
            }
            _ => self.normalize_scalar(s, to),
        }
    }

    pub(super) fn emit_trap_if(&mut self, cond: Local, code: u32, on_true: bool) {
        let (ok_bb, fail_bb) = (self.new_block(), self.new_block());
        if on_true { self.branch(cond, fail_bb, ok_bb); } else { self.branch(cond, ok_bb, fail_bb); }
        self.switch_to(fail_bb);
        self.emit(Inst::Trap { code });
        self.terminate(Term::Unreachable);
        self.switch_to(ok_bb);
    }

    pub(super) fn emit_trap_if_zero(&mut self, cond: Local, code: u32) { self.emit_trap_if(cond, code, false); }

    pub(super) fn register_defer(&mut self, sid: StmtId) {
        // Later declarations can shadow these bindings. Keep their locations, not a copy of their values.
        self.cleanups.push(Cleanup::Defer(sid, self.scopes.len()));
        self.scopes.push(HashMap::new());
    }

    pub(super) fn finish_scope(&mut self, cleanup_depth: usize) {
        let depth = self.cleanups[cleanup_depth..].iter().find_map(|c| match c {
            Cleanup::Defer(_, depth) => Some(*depth),
            _ => None,
        }).unwrap_or(self.scopes.len());
        if !self.terminated {
            self.run_cleanups_from(cleanup_depth, true);
        } else {
            self.cleanups.truncate(cleanup_depth);
        }
        self.scopes.truncate(depth - 1);
    }

    fn drain_pending_to(&mut self, target_len: usize) {
        // Defers run newest first. Move each hidden scope aside only once per exit.
        let mut later = Vec::new();
        while self.pending_cleanups.len() > target_len && !self.terminated {
            match self.pending_cleanups.pop().unwrap() {
                Cleanup::Defer(sid, depth) => {
                    let Stmt::Defer(body) = self.c.program.arena.get_stmt(sid).0 else { unreachable!() };
                    later.extend(self.scopes.drain(depth..).rev());
                    self.lower_tail(body, crate::mir::lower::TailDest::None);
                }
                Cleanup::Close { var_loc, is_ptr, method, flag, is_stack_buf, .. } => self.run_drop(var_loc, is_ptr, method, flag, is_stack_buf),
            }
        }
        self.scopes.extend(later.into_iter().rev());
        self.pending_cleanups.truncate(target_len);
    }

    pub(super) fn run_cleanups_from(&mut self, start_depth: usize, pop: bool) {
        let orig_len = self.cleanups.len();
        if !self.terminated {
            if !self.in_cleanup && orig_len > start_depth {
                self.pending_cleanups.extend_from_slice(&self.cleanups[start_depth..]);
                (self.in_cleanup, self.cleanup_base, self.cleanup_end) = (true, start_depth, orig_len);
                self.drain_pending_to(0);
                (self.in_cleanup, self.cleanup_base, self.cleanup_end) = (false, 0, 0);
            } else if self.in_cleanup && start_depth >= self.cleanup_end && orig_len > start_depth {
                let target = self.pending_cleanups.len();
                let prev_end = std::mem::replace(&mut self.cleanup_end, orig_len);
                self.pending_cleanups.extend_from_slice(&self.cleanups[start_depth..]);
                self.drain_pending_to(target);
                self.cleanup_end = prev_end;
            } else if self.in_cleanup && start_depth < self.cleanup_end {
                let lo = start_depth.min(self.cleanup_base);
                let mut items = self.cleanups[lo..self.cleanup_base].to_vec();
                items.extend_from_slice(&self.pending_cleanups);
                items.extend_from_slice(&self.cleanups[self.cleanup_end..]);
                let prev_pending = std::mem::replace(&mut self.pending_cleanups, items);
                let (prev_base, prev_end) = (self.cleanup_base, self.cleanup_end);
                (self.cleanup_base, self.cleanup_end) = (lo, orig_len);
                self.drain_pending_to(0);
                (self.pending_cleanups, self.cleanup_base, self.cleanup_end) = (prev_pending, prev_base, prev_end);
            }
        }
        if pop {
            self.cleanups.truncate(start_depth);
        }
    }

    pub(super) fn emit_return_ok(&mut self, val: Option<Val>) {
        if self.terminated {
            return;
        }
        let ret_ty = self.sig.ret;
        let saved = (ret_ty != self.c.types.void && self.c.types.is_scalar(ret_ty)).then(|| {
            let v = val.unwrap_or_else(|| self.zero_val(ret_ty)).as_scalar();
            self.copy_local(v)
        });
        if let Some(sret) = self.sret_local {
            let v = val.unwrap_or_else(|| self.zero_val(ret_ty));
            self.store_val(sret, v, ret_ty);
        }
        if !(self.release && self.unchecked) && !self.ens.is_empty() && !self.in_cleanup {
            self.scopes.push(HashMap::new());
            if let Some(sc) = saved {
                let loc = self.alloc_var_loc(ret_ty, self.addr_taken.contains("ret"));
                self.write_var(loc, Val::Scalar(sc), ret_ty);
                self.scopes.last_mut().unwrap().insert("ret".into(), loc);
            } else if let Some(sret) = self.sret_local {
                self.scopes.last_mut().unwrap().insert("ret".into(), VarLoc::AddrRef(sret, ret_ty));
            }
            let ens = self.ens;
            for &e in ens {
                let cond = self.lower_cond(e);
                if self.terminated { break; }
                self.emit_trap_if_zero(cond, TRAP_ENS);
            }
            self.scopes.pop();
        }
        self.run_cleanups_from(0, false);
        if self.terminated { return; }
        let err = self.fallible.then(|| self.const_u64(0));
        self.terminate(Term::Return { val: saved, err });
    }

    pub(super) fn emit_return_err(&mut self, err_local: Local) {
        if self.terminated {
            return;
        }
        let saved_err = self.copy_local(err_local);
        self.run_cleanups_from(0, false);
        if self.terminated {
            return;
        }
        if self.fallible {
            let rv = (self.sig.ret != self.c.types.void && self.sret_local.is_none()).then(|| self.const_u64(0));
            self.terminate(Term::Return { val: rv, err: Some(saved_err) });
        } else {
            self.emit(Inst::Trap { code: TRAP_UNHANDLED_ERR });
            self.terminate(Term::Unreachable);
        }
    }
}
