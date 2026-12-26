//! Field precision for the first explicit pointer parameter.
use super::*;

impl Walk<'_> {
    // A descriptor address may be cast back after integer arithmetic.
    // Scalar bindings still discard the payload.
    pub(super) fn cast_payload_type(&self, id: ExprId, inner: ExprId) -> TyId {
        let target = self.c.ty_of(id);
        let source = self.c.ty_of(inner);
        if target == self.c.types.u64_
            && let Ty::Ptr { inner, .. } = *self.c.types.get(source)
            && (self.facts.escape(inner) || self.facts.owns(inner)) { return source; }
        target
    }

    pub(super) fn param0_ident(&self, id: ExprId) -> bool {
        matches!(self.c.expr_res.get(&id), Some(ExprRes::Local(name))
            if self.sig.params.first().is_some_and(|p| p.0 == *name)
                && self.locals.iter().rev().find(|(n, ..)| n == name).is_some_and(|(_, _, param)| *param))
    }

    // A direct receiver call can forward bytes selected from the first parameter.
    pub(super) fn param0_strings(&self, id: ExprId, fields: u64) -> bool {
        if fields == 0 || fields >> 31 != 0 || !self.param0_ident(id) { return false; }
        let Some((sid, true)) = self.c.types.struct_id_of(self.c.ty_of(id)) else { return false };
        let record = &self.c.types.structs[sid.0 as usize];
        let mut bits = fields;
        while bits != 0 {
            let i = bits.trailing_zeros() as usize;
            if record.fields.get(i).is_none_or(|f| f.ty != self.c.types.str_) { return false; }
            bits &= bits - 1;
        }
        true
    }

    pub(super) fn mark_param0_mut(&mut self, mut id: ExprId) {
        for _ in 0..16 {
            if let Expr::Call { callee, .. } = self.c.program.arena.get_expr(id).0
                && let Expr::Field { base, .. } = self.c.program.arena.get_expr(*callee).0 {
                id = *base;
            } else { break; }
        }
        self.cur.mut_p0_fmask |= self.param0_fields(id).unwrap_or(1 << 63);
    }

    pub(super) fn param0_fields(&self, id: ExprId) -> Option<u64> {
        let (fields, len) = super::store::decode_path(self.store_path(id, 1))?;
        (len > 0 && self.inline_param0_path(id)).then(|| 1 << fields[0].min(63))
    }

    fn inline_param0_path(&self, mut id: ExprId) -> bool {
        for _ in 0..16 {
            match self.c.program.arena.get_expr(id).0 {
                Expr::Field { base, .. } => {
                    if matches!(self.c.types.get(self.c.ty_of(*base)), Ty::Ptr { .. }) { return self.param0_ident(*base); }
                    id = *base;
                }
                Expr::AddrOf(base) => id = *base,
                Expr::Cast { inner, .. } if self.c.ty_of(id) == self.c.ty_of(*inner) => id = *inner,
                _ => return false,
            }
        }
        false
    }

    pub(super) fn param0_address(&self, id: ExprId) -> u64 {
        let Expr::Field { base, .. } = self.c.program.arena.get_expr(id).0 else { return 1 << 63 };
        if !self.param0_ident(*base) || !matches!(self.c.types.get(self.c.ty_of(*base)), Ty::Ptr { .. }) { return 1 << 63; }
        match self.c.expr_res.get(&id) {
            Some(ExprRes::FieldAccess(_, field)) if *field < 63 => 1 << field,
            _ => 1 << 63,
        }
    }
}
