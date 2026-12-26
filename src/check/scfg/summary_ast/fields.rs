//! Field-specific mutations and dependency edges in method summaries.
use super::*;
use super::super::summary::IntraEdge;

impl Walk<'_> {
    pub(super) fn finish_receiver(&mut self) {
        // A Cell changes its contents through shared references. Restrict this
        // exception to const validation so the loan solver still sees the write.
        if self.facts.const_validation && let Some((swap, _)) = cell_write(self.c, self.sig) {
            let shared = if swap { 3 } else { 1 };
            self.cur.mut_p &= !shared;
            self.cur.scalar_mut &= !shared;
        }
        // The adapter owns its environment separately. Each conversion checks
        // the concrete method before dispatch can hide the receiver's identity.
        if self.sig.recv.is_some_and(|sid| self.c.types.structs[sid.0 as usize].erased_signature.is_some()) {
            self.cur.ret_b &= !1;
            self.cur.ret_a &= !1;
            if self.facts.const_validation { self.cur.mut_p |= 1; }
        }
    }

    pub(super) fn receiver(&self) -> bool { self.sig.recv.is_some() || self.sig.recv_enum.is_some() }

    pub(super) fn receiver_ident(&self, id: ExprId) -> bool {
        matches!(self.c.expr_res.get(&id), Some(ExprRes::Local(name)) if name == "self")
            && self.receiver() && !self.locals.iter().any(|(name, ..)| name == "self")
    }

    fn self_field_root(&self, mut id: ExprId) -> Option<u32> {
        for _ in 0..12 {
            match self.c.program.arena.get_expr(id).0 {
                Expr::Ident(_) => return match self.c.expr_res.get(&id) {
                    Some(ExprRes::SelfField(_, i)) => Some(*i as u32), _ => None,
                },
                Expr::Field { base, .. } if self.receiver_ident(*base) => {
                    return match self.c.expr_res.get(&id) {
                        Some(ExprRes::FieldAccess(_, i) | ExprRes::SelfField(_, i)) => Some(*i as u32),
                        _ => None,
                    };
                }
                Expr::Field { base, .. } | Expr::Deref(base) | Expr::AddrOf(base)
                | Expr::Index { base, .. } | Expr::Slice { base, .. } | Expr::Try(base)
                | Expr::Cast { inner: base, .. } => id = *base,
                Expr::Call { callee, .. } => match self.c.program.arena.get_expr(*callee).0 {
                    Expr::Field { base, .. } => id = *base,
                    _ => return None,
                },
                _ => return None,
            }
        }
        None
    }

    pub(super) fn mark_self_mut(&mut self, id: ExprId) {
        self.cur.mut_self_fmask |= 1 << self.self_field_root(id).unwrap_or(63).min(63);
    }

    pub(super) fn mark_self_scalar(&mut self, id: ExprId) {
        self.cur.scalar_self_fmask |= 1 << self.self_field_root(id).unwrap_or(63).min(63);
    }

    pub(super) fn field_mask(&self, mut value: Mask, field: usize) -> Mask {
        if value.0 & 2 != 0 { value.4 = 1 << 63; }
        if value.0 & 1 == 0 { return value; }
        if value.2 & (1 << 63) != 0 {
            value.2 = 1 << field.min(63);
        }
        // A field value copies its descriptor or inline aggregate. Borrowing is separate.
        value.3 = 0;
        value
    }

    pub(super) fn anchor_receiver(&self, id: ExprId, mut value: Mask, pointer: bool) -> Mask {
        let storage = if pointer { self.receiver_pointer(id, 0) } else { self.receiver_address(id, 0) };
        // Unrecognized syntax cannot prove that storage is external to the receiver.
        if storage != Some(false) { value.3 |= value.2; }
        value
    }

    fn receiver_address(&self, id: ExprId, depth: u8) -> Option<bool> {
        if depth >= 32 { return None; }
        match self.c.program.arena.get_expr(id).0 {
            Expr::Field { base, .. } if matches!(self.c.types.get(self.c.ty_of(*base)), Ty::Ptr { .. }) => self.receiver_pointer(*base, depth + 1),
            Expr::Field { base, .. } => self.receiver_address(*base, depth + 1),
            Expr::Index { base, .. } if matches!(self.c.types.get(self.c.ty_of(*base)), Ty::Array { .. }) => self.receiver_address(*base, depth + 1),
            Expr::Index { base, .. } | Expr::Deref(base) => self.receiver_pointer(*base, depth + 1),
            Expr::Cast { inner, .. } if self.c.ty_of(id) == self.c.ty_of(*inner) => self.receiver_address(*inner, depth + 1),
            Expr::Ident(_) => Some(true),
            _ => None,
        }
    }

    fn receiver_pointer(&self, id: ExprId, depth: u8) -> Option<bool> {
        if depth >= 32 { return None; }
        match self.c.program.arena.get_expr(id).0 {
            Expr::Ident(_) => match self.c.expr_res.get(&id) {
                Some(ExprRes::Local(_)) if self.receiver_ident(id) => Some(true),
                Some(ExprRes::Local(name)) => {
                    let value = self.named(name);
                    if value.3 != 0 { Some(true) }
                    else if value.0 & 1 != 0 && value.2 & (1 << 63) != 0 { None }
                    else { Some(false) }
                }
                Some(ExprRes::SelfField(..)) => Some(false),
                _ => None,
            },
            Expr::AddrOf(base) => self.receiver_address(*base, depth + 1),
            Expr::Deref(base) => match self.c.program.arena.get_expr(*base).0 {
                Expr::AddrOf(inner) => self.receiver_pointer(*inner, depth + 1),
                _ => None,
            },
            Expr::Cast { inner, .. } if self.c.ty_of(id) == self.c.ty_of(*inner) => self.receiver_pointer(*inner, depth + 1),
            Expr::Slice { base, .. } if matches!(self.c.types.get(self.c.ty_of(*base)), Ty::Array { .. }) => self.receiver_address(*base, depth + 1),
            Expr::Slice { base, .. } | Expr::Try(base) => self.receiver_pointer(*base, depth + 1),
            Expr::Field { .. } | Expr::Index { .. } => Some(false),
            _ => None,
        }
    }

    pub(super) fn add_edges(&mut self, dst: Mask, src: Mask) {
        self.add_store_edges(dst, src, None, super::super::ir::SC_NO, None);
    }

    pub(super) fn scalar_metadata_receiver(&self, id: ExprId) -> bool {
        let sid = match self.c.program.arena.get_expr(id).0 {
            Expr::Field { base, .. } => {
                let ty = self.c.ty_of(*base);
                let ty = match *self.c.types.get(ty) { Ty::Ptr { inner, .. } => inner, _ => ty };
                let Ty::Struct(sid) = *self.c.types.get(ty) else { return false };
                sid
            }
            _ => match self.c.expr_res.get(&id) {
                Some(ExprRes::SelfField(sid, _)) => *sid,
                _ => return false,
            },
        };
        // A metadata write can invalidate a view before generic cleanup is instantiated.
        (!self.facts.non_owning_receiver(sid) || self.facts.declared_close[sid.0 as usize])
            && self.c.types.structs[sid.0 as usize].fields.iter()
                .any(|f| matches!(self.c.types.get(f.ty), Ty::Ptr { .. }))
    }
    pub(super) fn assign(&mut self, lhs: ExprId, rhs: ExprId) {
        let r = self.expr(rhs);
        let global = self.global_root(lhs) != 0;
        self.cur.glob_mut |= self.global_root(lhs);
        let res = self.c.expr_res.get(&lhs).cloned();
        if let Some(ExprRes::Local(name)) = res.clone() { self.bind(name, r, true); return; }
        let store_ty = self.view(rhs);
        if global && store_ty { self.mark(r, GLOBAL); }
        if matches!(res, Some(ExprRes::Global(..))) { return; }
        let l = self.expr(lhs);
        let lu = l.0 | l.1;
        let expr = self.c.program.arena.get_expr(lhs).0;
        let field = matches!(expr, Expr::Field { .. }) || matches!(res, Some(ExprRes::SelfField(..)));
        let view_field = field && matches!(self.c.types.get(self.c.ty_of(lhs)), Ty::Str | Ty::Bytes | Ty::Slice { .. } | Ty::Ptr { .. });
        let non_owning = view_field && match *expr {
            Expr::Field { base, .. } => {
                let ty = self.c.ty_of(base);
                let ty = match *self.c.types.get(ty) { Ty::Ptr { inner, .. } => inner, _ => ty };
                !self.facts.owns(ty)
            }
            _ => self.sig.recv.is_some_and(|sid| self.facts.non_owning_receiver(sid)),
        };
        let direct = matches!(res, Some(ExprRes::SelfField(..))) && matches!(expr, Expr::Ident(_))
            || matches!(expr, Expr::Field { base, .. } if self.receiver_ident(*base));
        let dst = (view_field && direct).then(|| self.self_field_root(lhs)).flatten();
        let src = dst.filter(|_| (r.0 | r.1) & 1 != 0).and_then(|_| self.self_field_root(rhs));
        if let Some((dst_fidx, src_fidx)) = dst.zip(src).filter(|(d, s)| d != s) {
            let edge = IntraEdge { fid: self.fid, dst_fidx, src_fidx, kind: if r.0 & 1 == 0 && r.1 & 1 != 0 { 3 } else { 0 } };
            if !self.sum.intra_edges.contains(&edge) { self.sum.intra_edges.push(edge); }
            self.mark_at(l, SCALAR, Some(lhs), true);
            if lu & 1 != 0 { self.mark_self_scalar(lhs); }
        } else if field && ((is_scalar(self.c, self.c.ty_of(lhs)) && !self.scalar_metadata_receiver(lhs)) || non_owning)
            || matches!(expr, Expr::Deref(_)) && matches!(self.c.types.get(self.c.ty_of(lhs)), Ty::Str | Ty::Bytes | Ty::Slice { .. } | Ty::Ptr { .. }) {
            self.mark_at(l, SCALAR, Some(lhs), true);
            if lu & 1 != 0 { self.mark_self_scalar(lhs); }
        } else {
            self.mark_at(l, MUTATE, Some(lhs), true);
            if lu & 1 != 0 { self.mark_self_mut(lhs); }
            if lu & 2 != 0 { self.mark_param0_mut(lhs); }
        }
        if store_ty && let Expr::Field { base, .. } = *expr
            && let Some(ExprRes::Local(name)) = self.c.expr_res.get(&base)
        {
            self.bind(name.clone(), r, false);
        }
        if store_ty { self.add_store_edges(l, r, Some(lhs), 0, Some((rhs, 0, false))); }
    }
}
