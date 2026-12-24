//! Const checks for assignments, aggregate values and call arguments.
use super::collect::Checker;
use super::fx::NO_TY;
use super::safety_util::contains_mut_ptr;
use super::validate_const::{ConstCtx, ConstFacts};
use super::*;

impl Checker<'_> {
    pub(super) fn const_check_write(&mut self, arena: &Arena, target: ExprId, facts: &ConstFacts, cx: &ConstCtx) {
        if cx.skip_checks || cx.fn_has_mem { return; }
        let base = match arena.get_expr(target).0 {
            Expr::Field { base, .. } | Expr::Index { base, .. } | Expr::Deref(base) => *base,
            _ => return,
        };
        if self.const_rooted(arena, base, facts, cx) {
            self.emit_e114(target, arena.get_expr(target).1, "cannot mutate through 'const' pointer or immutable target".into());
        }
    }

    pub(super) fn const_check_value(&mut self, arena: &Arena, id: ExprId, target_ty: Option<TyId>, facts: &ConstFacts, cx: &ConstCtx) {
        if cx.skip_checks || cx.fn_has_mem { return; }
        if let Some(tt) = target_ty && tt != NO_TY && !contains_mut_ptr(&self.types, tt, &mut Vec::new()) { return; }
        let ty = self.expr_ty[id.0 as usize];
        if ty == NO_TY || !contains_mut_ptr(&self.types, ty, &mut Vec::new()) { return; }
        match arena.get_expr(id).0 {
            Expr::Coalesce { lhs, rhs } => {
                self.const_check_value(arena, *lhs, target_ty, facts, cx);
                self.const_check_value(arena, *rhs, target_ty, facts, cx);
            }
            Expr::Try(inner) => self.const_check_value(arena, *inner, target_ty, facts, cx),
            Expr::Cast { inner, .. } => self.const_check_value(arena, *inner, Some(ty), facts, cx),
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                for body in [then_body.as_slice(), else_body.as_slice()].into_iter().chain(elifs.iter().map(|(_, _, body)| body.as_slice())) {
                    self.const_check_tail(arena, body, target_ty, facts, cx);
                }
            }
            Expr::MatchExpr { arms, .. } => for arm in arms {
                self.const_check_tail(arena, &arm.body, target_ty, facts, cx);
            },
            Expr::Catch { inner, arms, .. } => {
                self.const_check_value(arena, *inner, target_ty, facts, cx);
                for arm in arms { self.const_check_tail(arena, &arm.body, target_ty, facts, cx); }
            }
            _ if self.const_rooted(arena, id, facts, cx) => {
                let msg = if matches!(self.types.get(ty), Ty::Closure { .. }) {
                    "cannot use a closure from 'const' storage, use 'fn' for noncapturing callbacks"
                } else { "cannot copy mutable pointer or slice out of 'const' target" };
                self.emit_e114(id, arena.get_expr(id).1, msg.into());
            }
            _ => {}
        }
    }

    pub(super) fn const_check_tail(&mut self, arena: &Arena, body: &[StmtId], target_ty: Option<TyId>, facts: &ConstFacts, cx: &ConstCtx) {
        if let Some(&sid) = body.last() && let Stmt::Expr(id) = arena.get_stmt(sid).0 {
            self.const_check_value(arena, *id, target_ty, facts, cx);
        }
    }

    pub(super) fn const_check_match(&mut self, arena: &Arena, scrut: ExprId, bind_ty: TyId, facts: &ConstFacts, cx: &ConstCtx) {
        if cx.skip_checks || cx.fn_has_mem || bind_ty == NO_TY || !contains_mut_ptr(&self.types, bind_ty, &mut Vec::new()) { return; }
        if self.const_rooted(arena, scrut, facts, cx) {
            self.emit_e114(scrut, arena.get_expr(scrut).1, "cannot copy mutable pointer or slice out of 'const' target".into());
        } else { self.const_check_value(arena, scrut, None, facts, cx); }
    }

    pub(super) fn const_check_for(&mut self, arena: &Arena, iter: ExprId, elem_ty: TyId, span: Span, facts: &ConstFacts, cx: &ConstCtx) {
        if !cx.skip_checks && !cx.fn_has_mem && elem_ty != NO_TY && contains_mut_ptr(&self.types, elem_ty, &mut Vec::new())
            && self.const_rooted(arena, iter, facts, cx) {
            self.emit_e114(iter, span, "cannot iterate mutable pointers or slices out of 'const' target".into());
        }
    }

    pub(super) fn const_arg_target(&self, callee: ExprId, ai: usize, pi: usize, res: Option<&ExprRes>, facts: &ConstFacts) -> Option<TyId> {
        if let Some(ExprRes::Fn(fid) | ExprRes::MethodCall { func: fid, .. }) = res
            && facts.slot_readonly(*fid, pi + 1) { return None; }
        let ty = match res {
            Some(ExprRes::Fn(fid) | ExprRes::MethodCall { func: fid, .. }) => self.fns[fid.0 as usize].params.get(pi).map(|(_, t, _)| *t),
            Some(ExprRes::IfaceCall { iface, method, .. }) => self.types.ifaces[iface.0 as usize].methods[*method].params.get(pi).map(|(_, t)| *t),
            Some(ExprRes::EnumConstruct(eid, vi)) => self.types.enums[eid.0 as usize].variants[*vi as usize].fields.get(ai).map(|(_, t, _)| *t),
            _ => {
                let ct = self.expr_ty[callee.0 as usize];
                (ct != NO_TY).then(|| match self.types.get(ct) {
                    Ty::FnPtr { params, .. } | Ty::Closure { params, .. } => params.get(pi).copied(), _ => None,
                }).flatten()
            }
        };
        Some(ty.unwrap_or(NO_TY))
    }
}
