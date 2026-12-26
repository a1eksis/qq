use super::collect::Checker;
use super::fx::*;
use super::lambda::{is_std_pod, send_container_args};
use super::*;

pub(super) const FS_FORBID: Effects = Effects(Effects::ALLOC.0 | Effects::IO.0 | Effects::NET.0 | Effects::SYNC.0);

pub(super) type ModMeta<'a> = &'a [Module];

#[inline]
pub(super) fn std_short_name(m: ModMeta<'_>, mi: usize) -> Option<&str> {
    if !m[mi].is_std { return None; }
    let n = m[mi].name.as_str();
    Some(n.strip_prefix("std_").or_else(|| n.strip_prefix("std/")).unwrap_or(n))
}

#[inline]
pub(super) fn is_sync_mod(m: ModMeta<'_>, mi: usize) -> bool { std_short_name(m, mi) == Some("sync") }

pub(super) fn chan_elem_ty(types: &TypeArena, m: ModMeta<'_>, ty: TyId) -> Option<TyId> {
    send_container_args(types, m, ty).and_then(|(_, a)| (a.len() == 1).then_some(a[0]))
}

pub(super) fn is_escape_ty(types: &TypeArena, ty: TyId, seen: &mut Vec<TyId>) -> bool {
    if ty == NO_TY || seen.contains(&ty) { return false; }
    seen.push(ty);
    match *types.get(ty) {
        Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Str | Ty::Bytes | Ty::Iface(_) | Ty::Closure { .. } => true,
        Ty::Opt(i) | Ty::Array { inner: i, .. } => is_escape_ty(types, i, seen),
        Ty::Struct(sid) => types.erased_signature(ty).is_none() && types.structs[sid.0 as usize].fields.iter().any(|f| is_escape_ty(types, f.ty, seen)),
        Ty::Enum(eid) => types.enums[eid.0 as usize].variants.iter().any(|v| v.fields.iter().any(|(_, ft, _)| is_escape_ty(types, *ft, seen))),
        _ => false,
    }
}

pub(super) fn can_store_escape(types: &TypeArena, m: ModMeta<'_>, ty: TyId, seen: &mut Vec<TyId>) -> bool {
    if ty == NO_TY { return false; }
    let inner = match *types.get(ty) {
        Ty::Ptr { is_const: true, inner } | Ty::Slice { is_const: true, inner } => {
            if !super::safety::thread::has_interior_mut(types, m, inner, &mut Vec::new()) { return false; }
            inner
        }
        Ty::Ptr { inner, .. } => inner,
        _ => ty,
    };
    if let Some((_, _, et)) = vec_buf_elem_with(types, inner, |i| &m[i].name, |i| m[i].is_std) {
        return is_escape_ty(types, et, seen);
    }
    if let Some(et) = super::safety::thread::box_elem(types, m, inner) { return is_escape_ty(types, et, seen); }
    if let Some(et) = chan_elem_ty(types, m, inner) { return is_escape_ty(types, et, seen); }
    is_escape_ty(types, inner, seen)
}

pub(super) fn has_nonnull_default(types: &TypeArena, m: ModMeta<'_>, ty: TyId, seen: &mut Vec<TyId>) -> bool {
    if ty == NO_TY || seen.contains(&ty) { return false; }
    seen.push(ty);
    match *types.get(ty) {
        Ty::Ptr { .. } | Ty::Iface(_) | Ty::FnPtr { .. } | Ty::Closure { .. } => true,
        Ty::Array { inner, len } => len > 0 && has_nonnull_default(types, m, inner, seen),
        Ty::Struct(sid) => {
            if types.owned_invoke(sid).is_some() { return true; }
            if super::safety::thread::is_uninit_struct(types, m, sid) || vec_buf_elem_with(types, ty, |i| &m[i].name, |i| m[i].is_std).is_some() { return false; }
            types.structs[sid.0 as usize].fields.iter().any(|f| has_nonnull_default(types, m, f.ty, seen))
        }
        Ty::Enum(eid) => types.enums[eid.0 as usize].variants.first()
            .is_some_and(|v| v.fields.iter().any(|(_, ft, _)| has_nonnull_default(types, m, *ft, seen))),
        _ => false,
    }
}

pub(super) fn is_send_ty(types: &TypeArena, m: ModMeta<'_>, ty: TyId, seen: &mut Vec<TyId>) -> bool {
    if ty == NO_TY || seen.contains(&ty) { return true; }
    seen.push(ty);
    match *types.get(ty) {
        Ty::Ptr { .. } | Ty::Slice { .. } | Ty::Bytes | Ty::Iface(_) | Ty::Str | Ty::Closure { .. } => false,
        Ty::Opt(i) | Ty::Array { inner: i, .. } => is_send_ty(types, m, i, seen),
        Ty::Struct(sid) => {
            if let Some((_, _, et)) = vec_buf_elem_with(types, ty, |i| &m[i].name, |i| m[i].is_std) { return is_send_ty(types, m, et, seen); }
            if let Some(et) = super::safety::thread::box_elem(types, m, ty) { return is_send_ty(types, m, et, seen); }
            if let Some((_, args)) = send_container_args(types, m, ty) { return args.iter().all(|&et| is_send_ty(types, m, et, seen)); }
            let s = &types.structs[sid.0 as usize];
            // SDK module names can be disambiguated when a project also defines os.
            if s.name == "ThreadBound" && m[s.module].is_std { return false; }
            s.fields.iter().all(|f| is_send_ty(types, m, f.ty, seen))
        }
        Ty::Enum(eid) => types.enums[eid.0 as usize].variants.iter().all(|v| v.fields.iter().all(|(_, ft, _)| is_send_ty(types, m, *ft, seen))),
        _ => true,
    }
}

pub(super) fn peel_casts(arena: &Arena, mut id: ExprId) -> ExprId {
    while let Expr::Cast { inner, .. } = arena.get_expr(id).0 { id = *inner; }
    id
}

pub(super) fn target_first(arena: &Arena, indirect: Option<ExprId>) -> bool {
    indirect.is_some_and(|id| matches!(arena.get_expr(id).0, Expr::Index { .. } | Expr::Call { .. }))
}

pub(super) fn indirect_target(arena: &Arena, id: ExprId) -> Option<ExprId> {
    match arena.get_expr(id).0 {
        Expr::Index { .. } | Expr::Slice { .. } | Expr::Call { .. } => Some(id),
        Expr::Deref(p) => indirect_target(arena, *p).or(Some(id)),
        Expr::Field { base, .. } | Expr::Cast { inner: base, .. } | Expr::Try(base) => indirect_target(arena, *base),
        _ => None,
    }
}
#[inline]
fn or_tb(a: (bool, bool), b: (bool, bool)) -> (bool, bool) { (a.0 || b.0, a.1 || b.1) }

pub(super) fn stmts_trust_kind(arena: &Arena, stmts: &[StmtId]) -> (bool, bool) {
    stmts.iter().fold((false, false), |acc, &sid| or_tb(acc, match arena.get_stmt(sid).0 {
        Stmt::Trust { is_arena, body } => or_tb((true, *is_arena), stmts_trust_kind(arena, body)),
        Stmt::Defer(b) => stmts_trust_kind(arena, b),
        Stmt::While { cond, invs, body, .. } => invs.iter().fold(or_tb(expr_trust_kind(arena, *cond), stmts_trust_kind(arena, body)), |x, &e| or_tb(x, expr_trust_kind(arena, e))),
        Stmt::ForRange { start, end, filter, invs, body, .. } => {
            let bounds = or_tb(expr_trust_kind(arena, *start), expr_trust_kind(arena, *end));
            filter.iter().chain(invs).fold(or_tb(bounds, stmts_trust_kind(arena, body)), |a, &e| {
                or_tb(a, expr_trust_kind(arena, e))
            })
        }
        Stmt::ForIter { iter, filter, invs, body, .. } => filter.iter().chain(invs.iter()).fold(or_tb(expr_trust_kind(arena, *iter), stmts_trust_kind(arena, body)), |x, &e| or_tb(x, expr_trust_kind(arena, e))),
        Stmt::If { cond, then_body, elifs, else_body, .. } => {
            let mut r = or_tb(expr_trust_kind(arena, *cond), stmts_trust_kind(arena, then_body));
            for (_, c, b) in elifs { r = or_tb(r, or_tb(expr_trust_kind(arena, *c), stmts_trust_kind(arena, b))); }
            or_tb(r, stmts_trust_kind(arena, else_body))
        }
        Stmt::Match { scrut, arms } => arms.iter().fold(expr_trust_kind(arena, *scrut), |x, a| or_tb(x, stmts_trust_kind(arena, &a.body))),
        Stmt::Expr(e) | Stmt::With(e) | Stmt::IncDec { target: e, .. } | Stmt::UseBind { value: e, .. } | Stmt::Unpack { value: e, .. } => expr_trust_kind(arena, *e),
        Stmt::Assign { target, value, .. } => or_tb(expr_trust_kind(arena, *target), expr_trust_kind(arena, *value)),
        Stmt::DeclVar { value: Some(e), .. } | Stmt::Return(Some(e)) => expr_trust_kind(arena, *e),
        Stmt::Guard { cond, action } => or_tb(expr_trust_kind(arena, *cond), match action {
            GuardAction::Return(Some(e)) => expr_trust_kind(arena, *e), _ => (false, false),
        }),
        _ => (false, false),
    }))
}

fn expr_trust_kind(arena: &Arena, id: ExprId) -> (bool, bool) {
    match arena.get_expr(id).0 {
        Expr::Trust { is_arena, body } => or_tb((true, *is_arena), stmts_trust_kind(arena, body)),
        Expr::IfExpr { cond, then_body, elifs, else_body, .. } => {
            let mut r = or_tb(expr_trust_kind(arena, *cond), stmts_trust_kind(arena, then_body));
            for (_, c, b) in elifs { r = or_tb(r, or_tb(expr_trust_kind(arena, *c), stmts_trust_kind(arena, b))); }
            or_tb(r, stmts_trust_kind(arena, else_body))
        }
        Expr::MatchExpr { scrut, arms } => arms.iter().fold(expr_trust_kind(arena, *scrut), |x, a| or_tb(x, stmts_trust_kind(arena, &a.body))),
        Expr::Catch { inner, arms, .. } => arms.iter().fold(expr_trust_kind(arena, *inner), |x, a| or_tb(x, stmts_trust_kind(arena, &a.body))),
        Expr::Call { callee, args, .. } => args.iter().fold(expr_trust_kind(arena, *callee), |x, a| or_tb(x, expr_trust_kind(arena, a.value))),
        Expr::Unary { inner, .. } | Expr::Cast { inner, .. } | Expr::Try(inner) | Expr::AddrOf(inner) | Expr::Deref(inner) | Expr::Field { base: inner, .. } => expr_trust_kind(arena, *inner),
        Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } | Expr::Index { base: lhs, idx: rhs, .. } => or_tb(expr_trust_kind(arena, *lhs), expr_trust_kind(arena, *rhs)),
        Expr::Slice { base, start, end } => [*start, *end].into_iter().flatten().fold(expr_trust_kind(arena, *base), |x, e| or_tb(x, expr_trust_kind(arena, e))),
        Expr::FStr(ps) => ps.iter().fold((false, false), |x, p| if let FPart::Expr(e, _) = p { or_tb(x, expr_trust_kind(arena, *e)) } else { x }),
        Expr::ArrayLit(es) | Expr::ChainedCmp { vals: es, .. } => es.iter().fold((false, false), |x, &e| or_tb(x, expr_trust_kind(arena, e))),
        Expr::InList { val, items } => items.iter().fold(expr_trust_kind(arena, *val), |x, &e| or_tb(x, expr_trust_kind(arena, e))),
        Expr::StructLit { fields, .. } => fields.iter().fold((false, false), |x, f| or_tb(x, expr_trust_kind(arena, f.value))),
        _ => (false, false),
    }
}

pub(super) fn covers(p: &Pattern, value: Option<bool>) -> bool {
    match p {
        Pattern::Wild => true,
        Pattern::Bool(b) => Some(*b) == value,
        Pattern::Or(ps) => ps.iter().any(|p| covers(p, value)),
        _ => false,
    }
}

pub(super) fn match_is_exhaustive(types: &TypeArena, scrut_ty: TyId, arms: &[MatchArm]) -> bool {
    let has = |v| arms.iter().any(|a| covers(&a.pat, v));
    if scrut_ty == types.bool_ { return has(Some(false)) && has(Some(true)); }
    if has(None) { return true; }
    let Some((eid, _)) = types.enum_id_of(scrut_ty) else { return false };
    let en = &types.enums[eid.0 as usize];
    if en.variants.is_empty() { return true; }
    let mut hit = vec![false; en.variants.len()];
    fn mark(p: &Pattern, en: &EnumInfo, hit: &mut [bool]) {
        match p {
            Pattern::Variant { name, .. } => if let Some(i) = en.variant_index(name) { hit[i] = true; },
            Pattern::Or(ps) => for x in ps { mark(x, en, hit); },
            _ => {}
        }
    }
    for a in arms { mark(&a.pat, en, &mut hit); }
    hit.into_iter().all(|b| b)
}

pub(super) fn contains_mut_ptr(types: &TypeArena, ty: TyId, seen: &mut Vec<TyId>) -> bool {
    if ty == NO_TY || seen.contains(&ty) { return false; }
    seen.push(ty);
    match *types.get(ty) {
        Ty::Ptr { is_const: false, .. } | Ty::Iface(_) | Ty::Slice { is_const: false, .. } | Ty::Bytes | Ty::Closure { .. } => true,
        Ty::Opt(i) | Ty::Array { inner: i, .. } => contains_mut_ptr(types, i, seen),
        Ty::Struct(s) => types.structs[s.0 as usize].fields.iter().any(|f| contains_mut_ptr(types, f.ty, seen)),
        Ty::Enum(e) => types.enums[e.0 as usize].variants.iter().any(|v| v.fields.iter().any(|(_, ft, _)| contains_mut_ptr(types, *ft, seen))),
        _ => false,
    }
}

impl Checker<'_> {
    #[inline] pub(super) fn mod_meta(&self) -> ModMeta<'_> { self.modules }
    #[inline] pub(super) fn is_local_expr(&self, id: ExprId) -> bool { matches!(self.expr_res.get(&id), Some(ExprRes::Local(_))) }
    #[inline] pub(super) fn is_ty(&self, id: ExprId, f: impl FnOnce(&Ty) -> bool) -> bool { let t = self.expr_ty[id.0 as usize]; t != NO_TY && f(self.types.get(t)) }
    #[inline] pub(super) fn is_escape_expr_ty(&self, id: ExprId) -> bool { let t = self.expr_ty[id.0 as usize]; t != NO_TY && is_escape_ty(&self.types, t, &mut Vec::new()) }
    #[inline] pub(super) fn is_send_expr_ty(&self, id: ExprId) -> bool { let t = self.expr_ty[id.0 as usize]; t != NO_TY && is_send_ty(&self.types, self.mod_meta(), t, &mut Vec::new()) }
    #[inline] pub(super) fn check_nonnull_ty(&self, ty: TyId) -> bool { ty != self.types.void && ty != self.types.error && has_nonnull_default(&self.types, self.mod_meta(), ty, &mut Vec::new()) }

    pub(super) fn merge_inferred_ret(&mut self, ctx: &mut FnCtx, vt: TyId, last: Option<StmtId>, arena: &Arena, span: Span) {
        let (e, fl) = last.map_or((None, 0), |s| (
            match arena.get_stmt(s).0 { Stmt::Expr(e) => Some(*e), _ => None },
            self.block_arr_flags(arena, &[s]),
        ));
        self.merge_inferred_ret_ca(arena, ctx, vt, e, fl, span);
    }

    pub(super) fn merge_inferred_ret_expr(&mut self, arena: &Arena, ctx: &mut FnCtx, vt: TyId, eid: Option<ExprId>, span: Span) {
        self.merge_inferred_ret_ca(arena, ctx, vt, eid, 0, span);
    }

    fn merge_inferred_ret_ca(&mut self, arena: &Arena, ctx: &mut FnCtx, vt: TyId, eid: Option<ExprId>, fl: u8, span: Span) {
        ctx.inferred_ret_ca |= fl & 1 != 0 || eid.is_some_and(|e| self.const_arr_exprs.contains(&e));
        ctx.inferred_ret_pa |= fl & 2 != 0 || eid.is_some_and(|e| self.packed_arr_exprs.contains(&e));
        if let Some(prev) = ctx.inferred_ret {
            let u = self.unify_ty(prev, vt);
            let u_in = self.types.unwrap_opts(u);
            if ctx.report && ctx.inferred_ret_pa && self.types.is_slice_like(u_in) {
                self.diags.error("E116", span, "cannot slice unaligned packed struct field");
            } else if ctx.report && !ctx.in_trust && !ctx.declares_mem && ctx.inferred_ret_ca && matches!(self.types.get(u_in), Ty::Slice { is_const: false, .. } | Ty::Bytes) {
                self.diags.error("E114", span, "cannot coerce immutable 'const' array to mutable slice or 'bytes'");
            } else if prev != self.types.void && vt != self.types.void && !self.types.can_widen(vt, prev) && !self.types.can_widen(prev, vt) && ctx.report {
                if let Some(e) = eid { self.check_resolved_expr(arena, ctx, e, (vt, prev), span, None); }
                else { self.diags.error("E116", span, format!("incompatible return types '{}' and '{}'", self.types.display(prev), self.types.display(vt))); }
            }
            ctx.inferred_ret = Some(u);
        } else {
            ctx.inferred_ret = Some(vt);
        }
    }

    pub(super) fn stmts_diverge(&self, arena: &Arena, stmts: &[StmtId]) -> bool {
        self.block_exits(arena, stmts, false)
    }

    // In "x = opt else return", only the synthetic success arm supplies x.
    pub(super) fn guarded_input(&self, arena: &Arena, id: ExprId) -> Option<ExprId> {
        let Expr::IfExpr { cond_bind: Some(n), cond, then_body, elifs, else_body } = arena.get_expr(id).0 else { return None };
        let [sid] = then_body.as_slice() else { return None };
        let Stmt::Expr(value) = *arena.get_stmt(*sid).0 else { return None };
        (n == "$v" && elifs.is_empty() && matches!(self.expr_res.get(&value), Some(ExprRes::Local(name)) if name == n)
            && self.stmts_diverge(arena, else_body)).then_some(*cond)
    }

    // Only a tail value or an unconditional exit satisfies the block.
    pub(super) fn block_exits(&self, arena: &Arena, stmts: &[StmtId], value: bool) -> bool {
        stmts.iter().enumerate().rev().any(|(i, &sid)| {
            let tail = value && i + 1 == stmts.len();
            match arena.get_stmt(sid).0 {
                Stmt::Return(_) | Stmt::Fail(_) | Stmt::Break | Stmt::Continue => true,
                Stmt::While { .. } => self.forever_loops.contains(&sid),
                Stmt::Expr(e) => self.expr_exits(arena, *e, tail),
                Stmt::Assign { target, op: AssignOp::Set, value }
                    if matches!(arena.get_expr(*target).0, Expr::Ident(name) if name == "_") => self.expr_exits(arena, *value, false),
                Stmt::If { then_body, elifs, else_body, .. } => {
                    !else_body.is_empty() && self.block_exits(arena, then_body, tail)
                        && elifs.iter().all(|(_, _, b)| self.block_exits(arena, b, tail))
                        && self.block_exits(arena, else_body, tail)
                }
                Stmt::Match { scrut, arms } => {
                    let st = self.expr_ty[scrut.0 as usize];
                    st != NO_TY && match_is_exhaustive(&self.types, st, arms)
                        && arms.iter().all(|a| self.block_exits(arena, &a.body, tail))
                }
                Stmt::Trust { body, .. } => self.block_exits(arena, body, tail),
                _ => false,
            }
        })
    }

    pub(super) fn expr_exits(&self, arena: &Arena, id: ExprId, value: bool) -> bool {
        match arena.get_expr(id).0 {
            Expr::IfExpr { then_body, elifs, else_body, .. } => {
                !else_body.is_empty() && self.block_exits(arena, then_body, value)
                    && elifs.iter().all(|(_, _, b)| self.block_exits(arena, b, value))
                    && self.block_exits(arena, else_body, value)
            }
            Expr::MatchExpr { scrut, arms } => {
                let st = self.expr_ty[scrut.0 as usize];
                st != NO_TY && match_is_exhaustive(&self.types, st, arms)
                    && arms.iter().all(|a| self.block_exits(arena, &a.body, value))
            }
            Expr::Trust { body, .. } => self.block_exits(arena, body, value),
            Expr::Catch { inner, arms, .. } => self.expr_exits(arena, *inner, value)
                && arms.iter().all(|a| self.block_exits(arena, &a.body, value)),
            _ => {
                let ty = self.expr_ty[id.0 as usize];
                (value && ty != NO_TY && ty != self.types.void) || self.is_div_call(arena, id)
            }
        }
    }

    pub(super) fn is_div_call(&self, arena: &Arena, id: ExprId) -> bool {
        let is_af = || matches!(arena.get_expr(id).0, Expr::Call { args, .. } if args.len() == 1 && args[0].name.is_none() && matches!(arena.get_expr(args[0].value).0, Expr::Bool(false)));
        match self.expr_res.get(&id) {
            Some(ExprRes::Builtin(Builtin::Trap | Builtin::ComptimeError | Builtin::Rt(RuntimeFn::Exit))) => true,
            Some(ExprRes::Builtin(Builtin::Assert)) => is_af(),
            Some(_) => false,
            None if self.expr_res.is_empty() => matches!(arena.get_expr(id).0, Expr::Call { callee, .. } if match arena.get_expr(*callee).0 {
                Expr::Ident(s) if s == "trap" || s == "exit" || s == "comptime_error" => true,
                Expr::Ident(s) if s == "assert" => is_af(),
                _ => false,
            }),
            None => false,
        }
    }

    pub(super) fn block_arr_flags(&self, arena: &Arena, body: &[StmtId]) -> u8 {
        let Some(&last) = body.last() else { return 0 };
        match arena.get_stmt(last).0 {
            Stmt::Expr(e) => u8::from(self.const_arr_exprs.contains(e)) | (u8::from(self.packed_arr_exprs.contains(e)) << 1),
            Stmt::Trust { body: b, .. } => self.block_arr_flags(arena, b),
            Stmt::If { then_body, elifs, else_body, .. } =>
                self.block_arr_flags(arena, then_body) | self.block_arr_flags(arena, else_body)
                    | elifs.iter().fold(0, |a, (_, _, b)| a | self.block_arr_flags(arena, b)),
            Stmt::Match { arms, .. } => arms.iter().fold(0, |a, arm| a | self.block_arr_flags(arena, &arm.body)),
            _ => 0,
        }
    }

    pub(super) fn check_tail_compat(&mut self, arena: &Arena, ctx: &FnCtx, body: &[StmtId], from: TyId, to: TyId, span: Span) {
        if !ctx.report || from == self.types.error || to == self.types.error { return; }
        let (to_in, fl) = (self.types.unwrap_opts(to), self.block_arr_flags(arena, body));
        if self.types.is_slice_like(to_in) && fl & 2 != 0 {
            self.diags.error("E116", span, "cannot slice unaligned packed struct field");
            return;
        }
        if !ctx.in_trust && !ctx.declares_mem && matches!(self.types.get(to_in), Ty::Slice { is_const: false, .. } | Ty::Bytes) && fl & 1 != 0 {
            self.diags.error("E114", span, "cannot coerce immutable 'const' array to mutable slice or 'bytes'");
            return;
        }
        if let Some(&s) = body.last() && let Stmt::Expr(e) = arena.get_stmt(s).0 {
            self.check_resolved_expr(arena, ctx, *e, (from, to), arena.get_stmt(s).1, None);
        } else if !self.types.can_widen(from, to) && !self.is_owner_view(from, to) {
            self.diags.error("E116", span, self.type_mismatch(None, from, to, None));
        }
    }

    pub(super) fn is_foreign_std_invariant(&self, from_mod: usize, sid: StructId) -> bool {
        let si = &self.types.structs[sid.0 as usize];
        if si.module == from_mod || !self.modules[si.module].is_std || si.name.starts_with("__tup$") { return false; }
        let has_ptr = si.fields.iter().any(|f| matches!(self.types.get(f.ty), Ty::Ptr { .. }));
        let has_close = self.method_map.get(sid.0 as usize).and_then(|m| m.get("close")).is_some_and(|f| self.fns[f.0 as usize].params.is_empty());
        has_ptr || has_close || self.is_foreign_std_no_empty(from_mod, sid)
            || !is_std_pod(self.mod_meta(), si.module, &si.name)
    }

    pub(super) fn is_foreign_std_no_empty(&self, from_mod: usize, sid: StructId) -> bool {
        let si = &self.types.structs[sid.0 as usize];
        if si.module == from_mod { return false; }
        let base = si.generic_origin.as_ref().map_or(si.name.as_str(), |o| o.1.as_str());
        matches!(
            (std_short_name(self.mod_meta(), si.module), base),
            (Some("sync"), "Mutex" | "Cond" | "Thread" | "Barrier" | "RwLock" | "Semaphore" | "MutexGuard" | "RwReadGuard" | "RwWriteGuard" | "SemGuard" | "Pool")
            | (Some("par"), "Future" | "Scope" | "LockGuard" | "Locked" | "Shared" | "SharedLock" | "OneShot")
            | (Some("async"), "Waker") | (Some("net"), "TcpStream" | "TcpListener" | "UdpSocket" | "Poller")
            | (Some("fs"), "File") | (Some("http"), "Server") | (Some("h2"), "H2Conn") | (Some("cell"), "SyncCell") | (Some("box"), "Box")
        )
    }

    pub(super) fn ty_has_no_empty(&self, from_mod: usize, ty: TyId, seen: &mut Vec<TyId>) -> bool {
        if ty == NO_TY || ty == self.types.error || seen.contains(&ty) { return false; }
        seen.push(ty);
        match self.types.get(ty).clone() {
            Ty::Struct(sid) if super::safety::thread::is_uninit_struct(&self.types, self.mod_meta(), sid) => false,
            Ty::Struct(sid) => self.is_foreign_std_no_empty(from_mod, sid)
                || self.types.structs[sid.0 as usize].fields.iter().map(|f| f.ty).collect::<Vec<_>>().into_iter().any(|ft| self.ty_has_no_empty(from_mod, ft, seen)),
            Ty::Array { inner, len } if len > 0 => self.ty_has_no_empty(from_mod, inner, seen),
            Ty::Enum(eid) => self.types.enums[eid.0 as usize].variants.first().is_some_and(|v| v.fields.iter().map(|f| f.1).collect::<Vec<_>>().into_iter().any(|ft| self.ty_has_no_empty(from_mod, ft, seen))),
            _ => false,
        }
    }

    pub(super) fn struct_lit_needs_mem(&self, from_mod: usize, sid: StructId, fields: &[LitField]) -> bool {
        if (!fields.is_empty() && self.is_foreign_std_invariant(from_mod, sid)) || self.is_foreign_std_no_empty(from_mod, sid) { return true; }
        let si = &self.types.structs[sid.0 as usize];
        let mut seen = Vec::new();
        si.fields.iter().enumerate().any(|(k, f)| {
            !fields.iter().enumerate().any(|(i, lf)| lf.name.as_deref().map_or(i == k, |n| n == f.name)) && self.ty_has_no_empty(from_mod, f.ty, &mut seen)
        })
    }

    pub(super) fn check_std_field_write(&mut self, arena: &Arena, ctx: &mut FnCtx, target: ExprId) {
        self.check_std_assignment(arena, ctx, target, AssignOp::Set, None);
    }

    pub(super) fn check_std_assignment(&mut self, arena: &Arena, ctx: &mut FnCtx, target: ExprId, op: AssignOp, rhs: Option<ExprId>) {
        let (expr, span) = arena.get_expr(target);
        let (sid, name) = match expr {
            Expr::Field { base, name } => {
                let bt = self.expr_ty[base.0 as usize];
                if bt != NO_TY && let Some((sid, _)) = self.types.struct_id_of(bt) && self.is_foreign_std_invariant(ctx.module, sid) {
                    (sid, name)
                } else {
                    return self.check_std_field_write(arena, ctx, *base);
                }
            }
            Expr::Index { base, .. } | Expr::Deref(base) | Expr::Cast { inner: base, .. } => return self.check_std_field_write(arena, ctx, *base),
            Expr::Ident(n) if ctx.lookup(n).is_none() => {
                let Some(ImplicitField::WithField(_, sid, _)) = self.lookup_implicit_field(ctx, n) else { return };
                if !self.is_foreign_std_invariant(ctx.module, sid) { return; }
                (sid, n)
            }
            _ => return,
        };
        ctx.used_effects = ctx.used_effects.union(Effects::MEM);
        if !ctx.report || ctx.in_trust || ctx.in_probe || name != "len" { return; }
        let Some(fid) = ctx.fn_id else { return };
        if ctx.declares_mem && !self.fns[fid.0 as usize].is_private { return; }
        let si = &self.types.structs[sid.0 as usize];
        let base = si.generic_origin.as_ref().map_or(si.name.as_str(), |o| o.1.as_str());
        if matches!((std_short_name(self.mod_meta(), si.module), base), (Some("vec"), "Vec") | (Some("str"), "Buf")) {
            let hint = match op {
                AssignOp::Add => " (use .push() to append initialized data)",
                AssignOp::Sub => " (use .truncate() or .clear())",
                AssignOp::Set if rhs.is_some_and(|e| matches!(arena.get_expr(e).0, Expr::Int(0))) => " (use .clear())",
                _ => " (use .push() to grow or .truncate() to shrink)",
            };
            self.len_sites.entry(fid.0 as usize).or_insert((span, hint));
        }
    }

    /// Strict whitelist of safe casts; all other casts require `Effects::MEM`.
    pub(super) fn cast_needs_mem(&self, arena: &Arena, ctx: &FnCtx, inner: ExprId, from: TyId, to: TyId) -> bool {
        self.cast_needs_mem_flag(from, to, self.const_arr_exprs.contains(&inner) || self.is_const_lvalue(arena, ctx, inner))
    }

    pub(super) fn cast_needs_mem_flag(&self, from: TyId, to: TyId, is_c: bool) -> bool {
        if from == NO_TY || to == NO_TY || from == self.types.error || to == self.types.error || from == to { return false; }
        let u8t = self.types.u8_;
        let num = |t: &Ty| matches!(t, Ty::Int { .. } | Ty::Float { .. } | Ty::Bool);
        let plain_e = |t: &Ty| matches!(t, Ty::Enum(eid) if !self.types.enums[eid.0 as usize].is_tagged);
        let (ft, tt) = (self.types.get(from), self.types.get(to));
        if (num(ft) || plain_e(ft)) && num(tt) || self.is_owner_view(from, to) { return false; }
        let safe = match (ft, tt) {
            (Ty::Bytes | Ty::Str, Ty::Str) | (Ty::Ptr { .. }, Ty::Int { .. }) => true,
            (Ty::Slice { inner: e, .. } | Ty::Array { inner: e, .. }, Ty::Str) if *e == u8t => true,
            (Ty::Slice { is_const: false, inner: e } | Ty::Array { inner: e, .. }, Ty::Bytes) if *e == u8t && !is_c => true,
            (Ty::Bytes, Ty::Slice { inner: e, .. }) | (Ty::Str, Ty::Slice { inner: e, is_const: true }) if *e == u8t => true,
            (Ty::Slice { inner: a, .. } | Ty::Array { inner: a, .. }, Ty::Slice { inner: b, is_const }) if a == b && (*is_const || !is_c && self.types.can_widen(from, to)) => true,
            (Ty::Ptr { is_const: false, inner: a }, Ty::Ptr { is_const: true, inner: b }) if a == b => true,
            (_, Ty::Opt(i)) if *i == from => true,
            _ => false,
        };
        !safe
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn unify_arm(&mut self, arena: &Arena, ctx: &FnCtx, (res, res_ca, res_div): (TyId, u8, bool), et: TyId, body: &[StmtId], req_c: bool, strict_void: bool, span: Span) -> (TyId, u8, bool) {
        let e_fl = self.block_arr_flags(arena, body);
        let e_div = et == self.types.void && self.stmts_diverge(arena, body);
        // Once inference settles, an exiting arm cannot recover an invalid value.
        let keep_error = ctx.report && e_div;
        if (res == self.types.error && !keep_error) || (res == self.types.void && res_div) { return (et, res_ca | e_fl, e_div); }
        if et == self.types.error || e_div { return (res, res_ca | e_fl, false); }
        if res == self.types.void || et == self.types.void {
            let other = if res == self.types.void { et } else { res };
            if other != self.types.void && req_c && ctx.report && (strict_void || self.check_nonnull_ty(other)) {
                self.diags.error("E116", span, format!("incompatible branch types: expected '{}', got 'void'", self.types.display(other)));
            }
            return (if strict_void { other } else { self.types.void }, res_ca | e_fl, false);
        }
        let u = self.unify_ty(res, et);
        let u_in = self.types.unwrap_opts(u);
        let fl = res_ca | e_fl;
        if req_c && ctx.report && fl & 2 != 0 && self.types.is_slice_like(u_in) {
            self.diags.error("E116", span, "cannot slice unaligned packed struct field");
        } else if req_c && ctx.report && !ctx.in_trust && !ctx.declares_mem && fl & 1 != 0 && matches!(self.types.get(u_in), Ty::Slice { is_const: false, .. } | Ty::Bytes) {
            self.diags.error("E114", span, "cannot coerce immutable 'const' array to mutable slice or 'bytes'");
        } else if req_c && ctx.report && !self.types.can_widen(et, res) && !self.types.can_widen(res, et) {
            let sp = body.last().map_or(span, |&s| arena.get_stmt(s).1);
            self.check_tail_compat(arena, ctx, body, et, res, sp);
        }
        (u, fl, false)
    }

    pub(super) fn check_freestanding(&mut self) {
        if !self.freestanding { return; }
        for f in &self.fns {
            if self.drops.helpers.contains_key(&f.id) || self.erased.generated.contains(&f.id) { continue; }
            let eff = if f.is_test { f.inferred_effects } else { f.effective_effects() };
            let bad = Effects(eff.0 & FS_FORBID.0);
            if !bad.is_empty() {
                self.diags.error("E135", f.span, format!("function '{}' uses disallowed effect(s) '{}' in --freestanding mode", f.display_name(&self.types), bad.format()));
            }
            if self.fn_calls_extern.contains(&f.id) {
                self.diags.error("E135", f.span, format!("function '{}' calls 'extern' function, which is disallowed in --freestanding mode", f.display_name(&self.types)));
            }
        }
    }
}
