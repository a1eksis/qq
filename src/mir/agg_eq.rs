//! MIR lowering for structural equality on value structs and fixed-size arrays.

use crate::ast::BinOp;
use crate::mir::lower::{Lowerer, Val};
use crate::mir::{BlockId, Inst, Local, MBinOp};
use crate::types::{Ty, TyId};

impl Lowerer<'_> {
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
        if matches!(self.c.types.get(ty), Ty::Struct(_) | Ty::Array { .. }) {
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
