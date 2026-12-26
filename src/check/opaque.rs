use super::collect::Checker;
use super::fx::{FnCtx, FxMap};
use crate::ast::{Arena, Expr, ExprId, TypeExpr};
use crate::span::Span;
use crate::types::{Ty, TyId};

impl Checker<'_> {
    pub(super) fn form_type(&mut self, arena: &Arena, mi: usize, te: &TypeExpr, span: Span, subst: Option<&FxMap<String, TyId>>, report: bool) -> TyId {
        self.form_type_mode(arena, mi, te, span, subst, (report, false))
    }

    pub(super) fn resolve_type_impl(&mut self, arena: &Arena, mi: usize, te: &TypeExpr, span: Span, subst: Option<&FxMap<String, TyId>>, report: bool) -> TyId {
        self.resolve_type_mode(arena, mi, te, span, subst, (report, false))
    }

    pub(super) fn resolve_type_mode(&mut self, arena: &Arena, mi: usize, te: &TypeExpr, span: Span, subst: Option<&FxMap<String, TyId>>, mode: (bool, bool)) -> TyId {
        let ty = self.form_type_mode(arena, mi, te, span, subst, mode);
        if self.require_value_layout(ty, span, mode.0) { ty } else { self.types.error }
    }

    pub(super) fn resolve_type_args_ctx(&mut self, arena: &Arena, ctx: &FnCtx, args: &[TypeExpr], span: Span) -> Vec<TyId> {
        let subst = (!ctx.type_subst.is_empty()).then_some(&ctx.type_subst);
        args.iter().map(|te| self.form_type(arena, ctx.module, te, span, subst, ctx.report)).collect()
    }

    // Dereferences and tuple literals also spell types when every operand names a type.
    pub(super) fn compound_type_node(
        &mut self, arena: &Arena, id: ExprId, report: bool, resolve: impl Fn(&mut Self, ExprId) -> Option<TyId>,
    ) -> Option<TyId> {
        let (expr, span) = arena.get_expr(id);
        match expr {
            Expr::Deref(inner) => {
                let ty = resolve(self, *inner)?;
                Some(if ty == self.types.error { ty } else { self.types.ptr(false, ty) })
            }
            Expr::StructLit { ty: Some(TypeExpr::Tuple(marker)), fields } if marker.is_empty() && fields.len() > 1 => {
                let elems = fields.iter().map(|f| resolve(self, f.value)).collect::<Option<Vec<_>>>()?;
                let valid = elems.iter().all(|&ty| ty != self.types.error && self.require_value_layout(ty, span, report));
                Some(if valid { self.intern_tuple(&elems, span) } else { self.types.error })
            }
            _ => None,
        }
    }

    pub(super) fn require_value_layout(&mut self, ty: TyId, span: Span, report: bool) -> bool {
        let Ty::Struct(id) = *self.types.get(ty) else { return true };
        let s = &self.types.structs[id.0 as usize];
        if !s.opaque { return true; }
        if report {
            self.diags.error("E116", span, format!("opaque C record '{}' has no value layout", s.name));
        }
        false
    }
}
