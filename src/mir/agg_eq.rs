//! MIR lowering for structural equality on value structs, arrays and optional payloads.

use crate::ast::{BinOp, ExprId};
use crate::mir::lower::{Lowerer, Val};
use crate::mir::{BlockId, Inst, Local, MBinOp};
use crate::types::{Ty, TyId};

impl Lowerer<'_> {
    pub(super) fn lower_cmp(&mut self, op: BinOp, lhs: ExprId, rhs: ExprId, lt: TyId, rt: TyId) -> Option<Val> {
        if let Some(id) = self.c.program.arena.presence_operand(lhs, rhs) {
            let addr = self.lower_expr_ok(id)?.as_addr();
            let tag = self.opt_tag_addr(addr, self.c.types.unwrap_opt(lt)?);
            let has = self.load_scalar(tag, self.c.types.u8_, false);
            let zero = self.const_u64(0);
            return Some(Val::Scalar(self.bin(if op == BinOp::Eq { MBinOp::Eq } else { MBinOp::Ne }, has, zero)));
        }
        // A by-value left operand must survive a right operand that can replace its storage.
        let opt = self.c.types.opt_eq_ty(lt, rt);
        let left = self.lower_expr_ok(lhs)?;
        let lv = if let Some(ty) = opt && lt != ty {
            self.coerce_ok(left, lt, ty)?
        } else if matches!(left, Val::Addr(_)) && self.expr_may_mutate(rhs) {
            let slot = self.alloc_slot_ty(lt);
            let copy = self.stack_addr(slot);
            self.store_val(copy, left, lt);
            Val::Addr(copy)
        } else { left };
        let right = self.lower_expr_ok(rhs)?;
        let rv = self.coerce_ok(right, rt, opt.unwrap_or(rt))?;
        Some(Val::Scalar(self.emit_cmp(op, lv, opt.unwrap_or(lt), rv, opt.unwrap_or(rt))))
    }

    pub(super) fn emit_agg_eq(&mut self, op: BinOp, lv: Val, rv: Val, ty: TyId) -> Local {
        if self.c.types.layout(ty).size == 0 {
            return self.const_u64(u64::from(op == BinOp::Eq));
        }
        let (la, ra) = (lv.as_addr(), rv.as_addr());
        let (zero, one) = (self.const_u64(0), self.const_u64(1));
        let res = self.copy_local(zero);
        let (fail_bb, done_bb) = (self.new_block(), self.new_block());
        self.emit_agg_eq_addr(la, ra, ty, fail_bb);
        self.emit(Inst::Copy(res, one));
        self.jump(done_bb);
        self.switch_to(fail_bb);
        self.jump(done_bb);
        self.switch_to(done_bb);
        if op == BinOp::Ne { self.bin(MBinOp::Eq, res, zero) } else { res }
    }

    fn emit_agg_eq_addr(&mut self, la: Local, ra: Local, ty: TyId, fail_bb: BlockId) {
        if self.c.types.layout(ty).size == 0 { return; }
        match *self.c.types.get(ty) {
            Ty::Opt(inner) => {
                let (ta, tb) = (self.opt_tag_addr(la, inner), self.opt_tag_addr(ra, inner));
                let a = self.load_scalar(ta, self.c.types.u8_, false);
                let b = self.load_scalar(tb, self.c.types.u8_, false);
                let same = self.bin(MBinOp::Eq, a, b);
                let (matched, present, next) = (self.new_block(), self.new_block(), self.new_block());
                self.branch(same, matched, fail_bb);
                self.switch_to(matched);
                self.branch(a, present, next);
                self.switch_to(present);
                self.emit_val_eq_addr(la, ra, inner, fail_bb);
                self.jump(next);
                self.switch_to(next);
            }
            Ty::Struct(sid) => {
                let fields: Vec<(u64, TyId)> = self.c.types.structs[sid.0 as usize]
                    .fields.iter().map(|f| (f.offset, f.ty)).collect();
                for (off, fty) in fields {
                    if self.c.types.layout(fty).size == 0 { continue; }
                    let (fa, fb) = (self.add_imm(la, off), self.add_imm(ra, off));
                    self.emit_val_eq_addr(fa, fb, fty, fail_bb);
                }
            }
            Ty::Array { inner, len } => {
                let esz = self.c.types.layout(inner).size;
                if len == 0 || esz == 0 { return; }
                let (zero, one, lim) = (self.const_u64(0), self.const_u64(1), self.const_u64(len));
                let idx = self.copy_local(zero);
                let (head_bb, body_bb, next_bb) = (self.new_block(), self.new_block(), self.new_block());
                self.jump(head_bb);
                self.switch_to(head_bb);
                let more = self.bin(MBinOp::LtU, idx, lim);
                self.branch(more, body_bb, next_bb);
                self.switch_to(body_bb);
                let (ea, eb) = (self.elem_addr(la, idx, esz), self.elem_addr(ra, idx, esz));
                self.emit_val_eq_addr(ea, eb, inner, fail_bb);
                let ni = self.bin(MBinOp::Add, idx, one);
                self.emit(Inst::Copy(idx, ni));
                self.jump(head_bb);
                self.switch_to(next_bb);
            }
            _ => self.emit_val_eq_addr(la, ra, ty, fail_bb),
        }
    }

    fn emit_val_eq_addr(&mut self, la: Local, ra: Local, ty: TyId, fail_bb: BlockId) {
        if self.c.types.layout(ty).size == 0 { return; }
        if matches!(self.c.types.get(ty), Ty::Struct(_) | Ty::Array { .. } | Ty::Opt(_)) {
            self.emit_agg_eq_addr(la, ra, ty, fail_bb);
        } else if self.c.types.is_slice_like(ty) {
            let eq = self.emit_slice_eq(la, ra, 1);
            let ok_bb = self.new_block();
            self.branch(eq, ok_bb, fail_bb);
            self.switch_to(ok_bb);
        } else {
            let lv = Val::Scalar(self.load_scalar(la, ty, false));
            let rv = Val::Scalar(self.load_scalar(ra, ty, false));
            let eq = self.emit_cmp(BinOp::Eq, lv, ty, rv, ty);
            let ok_bb = self.new_block();
            self.branch(eq, ok_bb, fail_bb);
            self.switch_to(ok_bb);
        }
    }
}
