//! A pointer copied into a fresh record still denotes the same parameter.
use super::*;

fn atom(arena: &Arena, id: ExprId) -> bool {
    matches!(arena.get_expr(id).0, Expr::Ident(_) | Expr::Int(_) | Expr::Bool(_) | Expr::Char(_) | Expr::Str(_) | Expr::Float(_) | Expr::None)
}

fn path(arena: &Arena, mut id: ExprId) -> bool {
    while let Expr::Field { base, .. } = arena.get_expr(id).0 { id = *base; }
    atom(arena, id)
}

impl Checker<'_> {
    // Only use the immediately preceding literal when nothing can rebind its fields.
    pub(in super::super) fn immediate_record_use(&self, arena: &Arena, next: StmtId) -> bool {
        match arena.get_stmt(next).0 {
            Stmt::Assign { target, value, .. } => path(arena, *target) && path(arena, *value),
            Stmt::DeclVar { value: Some(v), .. } => path(arena, *v),
            Stmt::Return(Some(v)) | Stmt::Expr(v) => match arena.get_expr(*v).0 {
                Expr::Call { callee, args, .. } => matches!(self.expr_res.get(v), Some(ExprRes::MethodCall { .. } | ExprRes::Fn(_)))
                    && path(arena, *callee) && args.iter().all(|a| path(arena, a.value)),
                _ => path(arena, *v),
            },
            _ => false,
        }
    }

    fn record_literal(&self, arena: &Arena, base: ExprId, fl: &FlowCtx<'_>) -> Option<ExprId> {
        if matches!(arena.get_expr(base).0, Expr::StructLit { .. }) { return Some(base); }
        let def = fl.record?;
        let ExprRes::Local(key) = self.expr_res.get(&base)? else { return None };
        match arena.get_stmt(def).0 {
            Stmt::DeclVar { name, value, .. } if name == key => *value,
            Stmt::Assign { target, value, .. } if matches!(self.expr_res.get(target), Some(ExprRes::Local(n)) if n == key) => Some(*value),
            _ => None,
        }
    }

    fn pointer_argument(&self, arena: &Arena, lit: ExprId, slot: usize) -> Option<ExprId> {
        let Expr::StructLit { fields, .. } = arena.get_expr(lit).0 else { return None };
        let ty = self.expr_ty[lit.0 as usize];
        if ty == NO_TY { return None; }
        let Ty::Struct(sid) = self.types.get(ty) else { return None };
        let expected = &self.types.structs[sid.0 as usize].fields.get(slot)?.name;
        let mut arg = None;
        for (i, f) in fields.iter().enumerate() {
            if !atom(arena, f.value) { return None; }
            if f.name.as_ref().map_or(i == slot, |n| n == expected) { arg = Some(f.value); }
        }
        let a = arg?;
        (matches!(self.expr_res.get(&a), Some(ExprRes::Local(_))) && self.is_ty(a, |t| matches!(t, Ty::Ptr { .. }))).then_some(a)
    }

    pub(in super::super) fn projected_pointer(&self, arena: &Arena, id: ExprId, fl: &FlowCtx<'_>) -> Option<ExprId> {
        let Expr::Field { base, .. } = arena.get_expr(id).0 else { return None };
        let Some(&ExprRes::FieldAccess(_, slot)) = self.expr_res.get(&id) else { return None };
        if !self.is_ty(id, |t| matches!(t, Ty::Ptr { .. })) { return None; }
        self.pointer_argument(arena, self.record_literal(arena, *base, fl)?, slot)
    }

    fn indirect_arg(&self, arena: &Arena, lit: ExprId, id: ExprId) -> Option<ExprId> {
        let Expr::Field { base, .. } = arena.get_expr(id).0 else { return None };
        if !self.is_ty(*base, |t| matches!(t, Ty::Ptr { .. })) { return None; }
        self.pointer_argument(arena, lit, self.direct_self_slot(arena, *base)?)
    }

    // Keep a single write through self.a separate from a possible self.b source.
    pub(in super::super) fn setter_args(&self, arena: &Arena, recv: ExprId, f: FnId, n: usize, fl: &FlowCtx<'_>)
        -> Option<(ExprId, Option<ExprId>)>
    {
        let sig = &self.fns[f.0 as usize];
        if sig.recv.is_none() || n != sig.params.len() || n > 1 || sig.ret != self.types.void || sig.has_trust || sig.has_arena_trust { return None; }
        let Stmt::Assign { target, op: AssignOp::Set, value } = self.single_body(arena, f)? else { return None };
        let ty = self.expr_ty[target.0 as usize];
        if ty == NO_TY || ty != self.expr_ty[value.0 as usize] || !(self.types.is_slice_like(ty) || matches!(self.types.get(ty), Ty::Ptr { .. })) { return None; }
        let lit = self.record_literal(arena, recv, fl)?;
        let dst = self.indirect_arg(arena, lit, *target)?;
        if n == 0 { return Some((dst, Some(self.indirect_arg(arena, lit, *value)?))); }
        (matches!(self.expr_res.get(value), Some(ExprRes::Local(name)) if name == &sig.params[0].0) && sig.params[0].1 == ty).then_some((dst, None))
    }
}
