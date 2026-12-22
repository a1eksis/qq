//! A moved environment must be self-contained at construction and reusable after each call.
use super::collect::Checker;
use super::fx::NO_TY;
use super::lambda::send_container_args;
use super::safety_state::{Dest, SCtx, State, VarId};
use super::safety_sum::SafetySummaries;
use super::*;

impl Checker<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn reserve_callback(&mut self, arena: &Arena, id: ExprId, dispatch: Option<&ExprRes>, args: &[CallArg],
                                   sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) {
        if let Some(ExprRes::MethodCall { recv, func }) = dispatch && self.is_owned_invoke(*func)
            && args.iter().any(|a| self.needs_index_reservation(arena, a.value, sum))
        {
            self.reserve_address(arena, *recv, *recv, sum, sc, st);
            sc.auto.callback = Some(id);
        }
    }

    // Check the whole capture set before the ordinary literal moves any source.
    // A view stays ineligible even if its backing owner is another capture.
    pub(super) fn check_owned_fields(&mut self, arena: &Arena, fields: &[LitField],
                                    sum: &SafetySummaries, sc: &mut SCtx, st: &mut State) -> bool {
        let mut seen = Vec::new();
        for field in fields {
            let id = field.value;
            let (expr, span) = arena.get_expr(id);
            let source = match expr {
                Expr::Ident(n) if self.is_local_expr(id) => sc.lookup(n),
                _ => None,
            };
            let Some(v) = source.filter(|&v| Some(v) != sc.self_vid) else {
                self.emit_e122(sc, span, "owned closure requires a direct local capture".into());
                return false;
            };
            if st.moved.contains(&v) || st.closed.contains(&v) || st.invalidated.contains_key(&v) {
                self.safety_expr(arena, id, sum, sc, st, Dest::Read);
                return false;
            }
            let ty = self.expr_ty[id.0 as usize];
            seen.clear();
            if self.ty_has_ar_expr(&sum.has_ar, id) || !self.capture_value(ty, &mut seen)
                || st.alias.contains(&v) || st.param_alias.contains(&v) || st.retained.contains(&v)
                || st.borrows.get(&v).is_some_and(|s| !s.is_empty())
                || st.arena_borrows.get(&v).is_some_and(|s| !s.is_empty())
                || st.glob_alias.get(&v).is_some_and(|s| !s.is_empty())
            {
                let msg = format!("owned closure cannot capture borrowed or arena-backed value '{}'", sc.name_of(v));
                self.emit_e122(sc, span, msg);
                return false;
            }
            // First-write masks protect individual replacement slots. They
            // cannot prove whole-record initialization for arbitrary sizes.
            if sum.is_owning_ty(&self.types, ty)
                && (st.live.get(&v) != Some(&implicit::LIVE) || st.is_path_deferred(v, "")
                    || st.raii.contains(&v) || self.partial_drop(st, v, "", ty)
                    || st.first.contains_key(&v))
            {
                let msg = format!("cannot capture '{}', initialize the owner at declaration and keep it live outside 'use' or 'defer'", sc.name_of(v));
                self.emit_e123(sc, id, span, msg);
                return false;
            }
        }
        true
    }

    // SDK buffers and ref-counted handles own their storage. Check their payloads
    // here and thread affinity separately at the transfer boundary.
    fn capture_value(&self, ty: TyId, seen: &mut Vec<TyId>) -> bool {
        if ty == NO_TY { return false; }
        if seen.contains(&ty) { return true; }
        seen.push(ty);
        match *self.types.get(ty) {
            Ty::Bool | Ty::Int { .. } | Ty::Float { .. } | Ty::FnPtr { .. } => true,
            Ty::Array { inner, .. } | Ty::Opt(inner) => self.capture_value(inner, seen),
            Ty::Struct(s) => {
                if self.types.structs[s.0 as usize].erased_signature.is_some() { return true; }
                if super::safety::thread::is_uninit_struct(&self.types, self.mod_meta(), s) { return false; }
                if let Some((_, _, elem)) = self.vec_buf_elem(ty) {
                    return self.capture_value(elem, seen);
                }
                if let Some(("Shared" | "SharedLock" | "OneShot", [elem])) = send_container_args(&self.types, self.mod_meta(), ty) {
                    return self.capture_value(*elem, seen);
                }
                self.types.structs[s.0 as usize].fields.iter().all(|f| self.capture_value(f.ty, seen))
            }
            Ty::Enum(e) => self.types.enums[e.0 as usize].variants.iter()
                .all(|v| v.fields.iter().all(|f| self.capture_value(f.1, seen))),
            _ => false,
        }
    }

    // close_vid already resolves direct closes, forwarded arguments and aliases.
    pub(super) fn close_captured_owner(&mut self, sc: &mut SCtx, v: VarId, id: ExprId, span: Span) -> bool {
        if sc.self_vid != Some(v) || !sc.auto.caller.is_some_and(|f| self.is_owned_invoke(f)) {
            return false;
        }
        self.emit_e123(sc, id, span, "cannot close a captured owner inside an owned closure".into());
        true
    }
}
