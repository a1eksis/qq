//! Resolve address chains without extending child expression lifetimes.
use crate::ast::{Expr, ExprId};
use crate::check::ExprRes;
use crate::mir::lower::{Lowerer, Val};
use crate::mir::{Inst, Local};
use crate::types::Ty;

impl Lowerer<'_> {
    pub(super) fn lower_lvalue(&mut self, id: ExprId) -> Local {
        let c = self.c;
        if let Some(res) = c.expr_res.get(&id) {
            match res {
                ExprRes::Local(name) => if let Some(loc) = self.lookup_var(name) { return self.var_addr(loc); },
                ExprRes::Capture(idx, false) => return self.capture_ptr(*idx),
                ExprRes::Global(gid) => {
                    let d = self.new_local();
                    self.emit(Inst::GlobalDataAddr(d, c.globals[gid.0 as usize].offset));
                    return d;
                }
                ExprRes::ConstArray(idx) => {
                    let d = self.new_local();
                    self.emit(Inst::GlobalAddr(d, self.ca_offsets[*idx as usize]));
                    return d;
                }
                ExprRes::SelfField(sid, idx) => return self.field_addr(self.self_local.expect("self in method"), *sid, *idx),
                ExprRes::WithField(wn, sid, idx) => {
                    if let Some(loc) = self.lookup_var(wn) {
                        let bp = self.struct_base_ptr(loc);
                        return self.field_addr(bp, *sid, *idx);
                    }
                }
                ExprRes::FieldAccess(sid, idx) => {
                    if let (Expr::Field { base, .. }, _) = c.program.arena.get_expr(id) {
                        let bp = self.lower_recv_ptr(*base);
                        return if self.terminated { self.const_u64(0) } else { self.field_addr(bp, *sid, *idx) };
                    }
                }
                _ => {}
            }
        }
        match c.program.arena.get_expr(id).0 {
            // A pending receiver owns its cleanup at the cast expression.
            Expr::Cast { inner, .. } if c.ty_of(id) == c.ty_of(*inner)
                && !c.drops.implicit.temps.contains_key(&id) => self.lower_lvalue(*inner),
            Expr::Deref(inner) => self.lower_scalar_ok(*inner).unwrap_or_else(|| self.const_u64(0)),
            Expr::Index { base, idx, .. } => {
                let bt = c.ty_of(*base);
                let esz = c.types.layout(self.index_elem_ty(bt)).size;
                // Walk only the address chain. Initializers and index operands
                // retain their ordinary projection cleanup boundaries.
                let bp = self.lower_recv_ptr(*base);
                let bv = if matches!(c.types.get(bt), Ty::Ptr { .. }) { Val::Scalar(bp) } else { Val::Addr(bp) };
                let (ptr, len) = self.slice_parts(bv, bt);
                let Some(iv) = self.lower_scalar_ok(*idx) else { return self.const_u64(0) };
                self.at(c.program.arena.get_expr(id).1, |l| l.emit_bounds_check(bt, iv, len));
                self.elem_addr(ptr, iv, esz)
            }
            _ => match self.lower_expr_ok(id) {
                Some(Val::Addr(a)) => a,
                Some(v @ Val::Scalar(_)) => { let ty = c.ty_of(id); let s = self.alloc_slot_ty(ty); let a = self.stack_addr(s); self.store_val(a, v, ty); a }
                _ => self.const_u64(0),
            },
        }
    }

    pub(super) fn lower_recv_ptr(&mut self, recv: ExprId) -> Local {
        if matches!(self.c.types.get(self.c.ty_of(recv)), Ty::Ptr { .. }) { self.lower_scalar_ok(recv).unwrap_or_else(|| self.const_u64(0)) }
        else { self.lower_lvalue(recv) }
    }
}
