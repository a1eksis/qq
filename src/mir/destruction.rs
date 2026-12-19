//! Lower structural cleanup over the final byte layout, operating on the original storage.
use super::lower::Lowerer;
use super::{Inst, Local, MBinOp};
use crate::types::{Ty, TyId};

impl Lowerer<'_> {
    fn drop_at(&mut self, base: Local, offset: u64, ty: TyId) {
        if let Some(func) = self.c.drops.call(ty) {
            let addr = self.add_imm(base, offset);
            self.emit(Inst::Call { dst: None, err: None, func, args: vec![addr] });
        }
    }

    pub(super) fn lower_destructor(&mut self, base: Local, ty: TyId) {
        let types = &self.c.types;
        match *types.get(ty) {
            Ty::Struct(id) => {
                for field in types.structs[id.0 as usize].fields.iter().rev() {
                    self.drop_at(base, field.offset, field.ty);
                }
            }
            Ty::Enum(id) => {
                let tag = self.load_scalar(base, types.u32_, false);
                let done = self.new_block();
                for (i, variant) in types.enums[id.0 as usize].variants.iter().enumerate() {
                    if !variant.fields.iter().any(|f| self.c.drops.call(f.1).is_some()) { continue; }
                    let index = self.const_u64(i as u64);
                    let active = self.bin(MBinOp::Eq, tag, index);
                    let body = self.new_block();
                    let next = self.new_block();
                    self.branch(active, body, next);
                    self.switch_to(body);
                    for &(_, field, offset) in variant.fields.iter().rev() {
                        self.drop_at(base, offset, field);
                    }
                    self.jump(done);
                    self.switch_to(next);
                }
                self.jump(done);
                self.switch_to(done);
            }
            Ty::Opt(inner) => {
                let flag = self.opt_tag_addr(base, inner);
                let present = self.load_scalar(flag, types.u8_, false);
                let body = self.new_block();
                let done = self.new_block();
                self.branch(present, body, done);
                self.switch_to(body);
                self.drop_at(base, 0, inner);
                self.jump(done);
                self.switch_to(done);
            }
            Ty::Array { inner, len } => {
                // A count also works for zero-sized elements with observable destructors.
                let i = self.const_u64(len);
                let one = self.const_u64(1);
                let stride = self.const_u64(types.layout(inner).size);
                let body = self.new_block();
                let done = self.new_block();
                self.jump(body);
                self.switch_to(body);
                let prev = self.bin(MBinOp::Sub, i, one);
                self.emit(Inst::Copy(i, prev));
                let offset = self.bin(MBinOp::Mul, i, stride);
                let p = self.bin(MBinOp::Add, base, offset);
                self.drop_at(p, 0, inner);
                self.branch(i, body, done);
                self.switch_to(done);
            }
            _ => unreachable!("non-aggregate cleanup helper"),
        }
    }
}
