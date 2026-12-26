//! Choose the type of a numeric literal from the destination or its most specific peer.
mod bounds;

use super::collect::*;
use super::consts::{EvalRes, ExactInt, MODE_CMP};
use super::fx::*;
use super::*;

const UNWRAP_OPTIONAL: &str = "unwrap the optional with 'if x = opt:' or use '(opt ?? fallback)'";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Rank { Positive, Negative, IntExpr, Float, Fixed }

#[derive(Clone, Copy)]
enum UntypedConst { Int(ExactInt), Float }

impl ExactInt {
    pub(super) fn fits_float(self, single: bool) -> bool {
        // Trailing zeroes need no significand bits, even above 2^53.
        let precision = if single { f32::MANTISSA_DIGITS } else { f64::MANTISSA_DIGITS };
        !self.ovf && self.mag.leading_zeros() + self.mag.trailing_zeros() >= 64 - precision
    }
}

impl Checker<'_> {
    pub(super) fn check_bound(&mut self, arena: &Arena, ctx: &mut FnCtx, id: ExprId, what: &str) {
        let before = self.diags.items.len();
        let ty = self.check_expr(arena, ctx, id, Some(self.types.u64_));
        if ctx.report && ty != self.types.error && !self.types.is_int(ty) && self.diags.items.len() == before {
            self.diags.error("E116", arena.get_expr(id).1, format!("{what} must be an integer, got '{}'", self.types.display(ty)));
        }
    }

    pub(super) fn float_integer(&mut self, ctx: &FnCtx, id: ExprId, ex: ExactInt, ty: TyId, span: Span) -> TyId {
        if ctx.report {
            if !ex.fits_float(ty == self.types.f32_) {
                self.diags.error("E116", span, format!("integer not exactly representable as '{}'", self.types.display(ty)));
            }
            self.expr_res.insert(id, ExprRes::FloatConst(ex.to_i128() as f64));
        }
        ty
    }

    pub(super) fn check_literal(&mut self, ctx: &FnCtx, id: ExprId, v: u64, neg: bool, exp: Option<TyId>, span: Span) -> TyId {
        if let Some(t) = exp && self.types.is_float(t) {
            return self.float_integer(ctx, id, ExactInt::u64(v), t, span);
        }
        let t = exp.filter(|&t| self.types.is_int(t)).unwrap_or(if neg { self.types.i64_ } else { self.types.u64_ });
        if ctx.report { self.check_int_lit_range(v, neg, t, span); }
        t
    }

    fn check_int_lit_range(&mut self, v: u64, neg: bool, ty: TyId, span: Span) {
        let Ty::Int { bits, signed } = *self.types.get(ty) else { return };
        let lit = ExactInt { mag: v, neg, ovf: false };
        if !lit.fits(bits, signed) {
            let disp = if neg { format!("-{v}") } else { format!("{v}") };
            self.diags.error("E116", span, format!("integer literal {disp} out of range for '{}'", self.types.display(ty)));
        }
    }

    fn lookup_untyped_const<'a>(&self, arena: &'a Arena, ctx: &FnCtx, id: ExprId) -> Option<(usize, &'a str, UntypedConst)> {
        let lookup = |tmi: usize, n: &'a str| -> Option<(usize, &'a str, UntypedConst)> {
            if let Some(&ex) = self.const_untyped[tmi].get(n) { return Some((tmi, n, UntypedConst::Int(ex))); }
            self.const_untyped_float[tmi].contains(n).then_some((tmi, n, UntypedConst::Float))
        };
        match arena.get_expr(id).0 {
            Expr::Ident(n) => {
                if ctx.lookup(n).is_some() || ctx.lookup_capture(n).is_some()
                    || self.lookup_implicit_field(ctx, n).is_some() || self.global_map[ctx.module].contains_key(n) { return None; }
                if let Some(v) = lookup(ctx.module, n) { return Some(v); }
                if self.consts[ctx.module].contains_key(n) || self.const_array_map[ctx.module].contains_key(n) { return None; }
                let tmi = self.find_imported_mod_ro(ctx.module, n, Self::has_value).ok()??;
                (!self.global_map[tmi].contains_key(n)).then(|| lookup(tmi, n)).flatten()
            }
            Expr::Field { base, name } => {
                let (tmi, _) = self.as_mod_prefix(arena, ctx, *base, name)?;
                (!self.global_map[tmi].contains_key(name)).then(|| lookup(tmi, name)).flatten()
            }
            _ => None,
        }
    }

    fn lookup_untyped_expr<'a>(&self, arena: &'a Arena, ctx: &FnCtx, id: ExprId) -> Option<(usize, &'a str, ExactInt)> {
        match self.lookup_untyped_const(arena, ctx, id) {
            Some((tmi, n, UntypedConst::Int(ex))) => Some((tmi, n, ex)),
            _ => None,
        }
    }

    pub(super) fn try_neg_untyped(&mut self, arena: &Arena, ctx: &FnCtx, inner: ExprId, exp_in: Option<TyId>, mode: u8, span: Span) -> Option<TyId> {
        if exp_in.is_some_and(|t| !self.types.is_int(t)) { return None; }
        let (tmi, name, ex) = self.lookup_untyped_expr(arena, ctx, inner)?;
        self.check_privacy(ctx.module, tmi, name, arena.get_expr(inner).1, ctx.report);
        let nex = ex.neg();
        let def_ty = if nex.neg || ex.mag == 0 { self.types.i64_ } else { self.types.u64_ };
        let ty = self.resolve_exact_int(ctx, nex, def_ty, (exp_in, mode), span, name);
        self.expr_ty[inner.0 as usize] = ty;
        if ctx.report { self.expr_res.insert(inner, ExprRes::Const(ex.raw())); }
        Some(ty)
    }

    pub(super) fn rank(&self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> Rank { self.rank_depth(arena, ctx, id, 0) }

    fn rank_depth(&self, arena: &Arena, ctx: &FnCtx, id: ExprId, depth: u8) -> Rank {
        if depth > 32 { return Rank::Fixed; }
        let non_num = |e: ExprId| matches!(arena.get_expr(e).0, Expr::None | Expr::DotIdent(_));
        match arena.get_expr(id).0 {
            Expr::Int(_) | Expr::None | Expr::DotIdent(_) => Rank::Positive,
            Expr::Float(_) => Rank::Float,
            Expr::Unary { op: UnOp::Neg, inner } if !non_num(*inner) => match self.rank_depth(arena, ctx, *inner, depth + 1) {
                Rank::Positive => Rank::Negative,
                r => r,
            },
            Expr::Binary { op: BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div, lhs, rhs } if !non_num(*lhs) && !non_num(*rhs) => {
                let lr = self.rank_depth(arena, ctx, *lhs, depth + 1);
                if lr == Rank::Fixed { return Rank::Fixed; }
                let rr = self.rank_depth(arena, ctx, *rhs, depth + 1);
                if rr == Rank::Fixed { Rank::Fixed } else if lr == Rank::Float || rr == Rank::Float { Rank::Float } else { Rank::IntExpr }
            }
            Expr::IfExpr { cond_bind: None, then_body, elifs, else_body, .. }
                if !else_body.is_empty() && elifs.iter().all(|(b, _, _)| b.is_none()) =>
            {
                let mut has_fl = false;
                for body in [then_body.as_slice(), else_body.as_slice()].into_iter().chain(elifs.iter().map(|(_, _, b)| b.as_slice())) {
                    let [sid] = body else { return Rank::Fixed };
                    let Stmt::Expr(e) = arena.get_stmt(*sid).0 else { return Rank::Fixed };
                    if non_num(*e) { return Rank::Fixed; }
                    match self.rank_depth(arena, ctx, *e, depth + 1) {
                        Rank::Fixed => return Rank::Fixed, Rank::Float => has_fl = true, _ => {}
                    }
                }
                if has_fl { Rank::Float } else { Rank::IntExpr }
            }
            _ => match self.lookup_untyped_const(arena, ctx, id) {
                Some((_, _, UntypedConst::Float)) => Rank::Float,
                Some((_, _, UntypedConst::Int(e))) if e.neg => Rank::Negative,
                Some(_) => Rank::Positive,
                None => Rank::Fixed,
            },
        }
    }

    pub(super) fn comparison_int(&self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> Option<ExactInt> {
        let (lit, minus) = match arena.get_expr(id).0 {
            Expr::Unary { op: UnOp::Neg, inner } => (*inner, true),
            _ => (id, false),
        };
        let n = match arena.get_expr(lit).0 {
            Expr::Int(v) => ExactInt::u64(*v),
            _ => self.lookup_untyped_expr(arena, ctx, lit)?.2,
        };
        Some(if minus { n.neg() } else { n })
    }

    // A literal can widen beyond its peer in comparisons. In a chain, keep
    // small nonnegative values narrow enough to widen on either adjacent edge.
    fn cmp_goal(&self, arena: &Arena, ctx: &FnCtx, id: ExprId, ty: TyId, chain: bool) -> TyId {
        let Ty::Int { bits, signed } = *self.types.get(ty) else { return ty };
        if !chain && (bits == 64 || !matches!(arena.get_expr(id).0, Expr::Int(_) | Expr::Unary { .. })) { return ty; }
        let Some(n) = self.comparison_int(arena, ctx, id) else { return ty };
        if chain && n.fits(32, false) {
            let small = if n.mag <= 255 { self.types.u8_ } else if n.mag <= 65535 { self.types.u16_ } else { self.types.u32_ };
            if !signed || self.types.can_widen(small, ty) { return small; }
        }
        if n.fits(bits, signed) || !chain && !n.fits(64, signed || n.neg) { ty }
        else if n.neg || signed && n.fits(64, true) { self.types.i64_ }
        else { self.types.u64_ }
    }

    pub(super) fn check_comparisons(&mut self, arena: &Arena, ctx: &mut FnCtx, ids: impl Iterator<Item=ExprId> + Clone, member: bool) -> TyId {
        let Some(head) = ids.clone().next() else { return self.types.bool_ };
        let mut best = head;
        let mut rank = Rank::Positive;
        for id in ids.clone() {
            let r = self.rank(arena, ctx, id);
            if r > rank { rank = r; best = id; }
            if rank == Rank::Fixed { break; }
        }
        if member && rank == Rank::Negative { best = head; }
        // A generic list item still takes its hint from the tested value.
        let hint = (member && best != head && rank == Rank::Fixed).then(|| self.check_expr(arena, ctx, head, None));
        let anchor = (!member && rank <= Rank::Negative).then_some(if rank == Rank::Negative { self.types.i64_ } else { self.types.u64_ });
        let goal = anchor.map(|t| self.cmp_goal(arena, ctx, best, t, true)).or(hint);
        let peer = self.check_expr_inner(arena, ctx, best, goal, MODE_CMP);
        let mut optional = self.types.is_opt(peer) || hint.is_some_and(|t| self.types.is_opt(t));
        // A singleton takes its peer's context as in ==. A list must not narrow 300 in b,u to byte.
        let keep = hint.filter(|_| !(self.types.is_float(peer) || self.types.is_int(peer) && ids.clone().count() == 2));
        let skip = if keep.is_some() { head } else { best };
        let ty = keep.unwrap_or(peer);
        // An untyped head in 0..=INT64_MAX works with signed and unsigned list items.
        let both = member && (keep.is_some() || rank <= Rank::Negative) && self.types.is_int(ty)
            && self.comparison_int(arena, ctx, head).is_some_and(|n| !n.neg && n.fits(64, true));
        let mut previous = None;
        let mut byte_chain = false;
        for id in ids {
            let vt = if id == skip { ty } else if id == best { peer }
                else if both && self.rank(arena, ctx, id) <= Rank::Negative { self.check_expr(arena, ctx, id, None) }
                else {
                    let goal = (self.rank(arena, ctx, id) != Rank::IntExpr || self.types.is_float(ty))
                        .then(|| self.cmp_goal(arena, ctx, id, anchor.unwrap_or(ty), !member));
                    self.check_expr_inner(arena, ctx, id, goal, MODE_CMP)
                };
            let span = arena.get_expr(id).1;
            optional |= self.types.is_opt(vt);
            if !member {
                if let Some(p) = previous { self.check_cmp_signs(ctx, p, vt, span); }
                previous = Some(vt);
            } else if !both { self.check_cmp_signs(ctx, ty, vt, span); }
            if id != skip && !optional { byte_chain |= self.check_cmp_pair(ctx, ty, vt, span, member, false); }
        }
        if ctx.report && (optional || byte_chain) {
            let msg = if optional { "use separate '==' or '!=' comparisons for optionals" }
                else { "split chained byte comparisons with '&&'. Use 'str.cmp(a, b)' for ordering" };
            self.diags.error("E116", arena.get_expr(head).1, msg);
        }
        self.types.bool_
    }

    // Only binary equality and membership lower byte views to content comparisons.
    // Return true to report an unsupported byte chain once at its first operand.
    fn check_cmp_pair(&mut self, ctx: &FnCtx, a: TyId, b: TyId, span: Span, equality: bool, direct: bool) -> bool {
        if !ctx.report || a == self.types.error || b == self.types.error { return false; }
        let both_ptr = matches!(self.types.get(a), Ty::Ptr { .. }) && matches!(self.types.get(b), Ty::Ptr { .. });
        let (ab, bb) = if both_ptr { (false, false) } else { (self.is_str_buf_ty(a), self.is_str_buf_ty(b)) };
        let (av, bv) = (self.types.is_slice_like(a) || ab, self.types.is_slice_like(b) || bb);
        let msg = if !av && !bv {
            // Integer signs are checked on each adjacent pair. Aggregate addresses are never values to compare.
            if self.types.is_int(a) && self.types.is_int(b) { return false; }
            if self.types.is_float(a) || self.types.is_float(b) { self.check_float_pair(ctx, a, b, span); return false; }
            if !self.types.is_scalar(a) || !self.types.is_scalar(b) {
                if equality && direct && a == b && self.supports_agg_eq(a) { return false; }
                "cannot compare aggregates, compare fields or elements or match variants"
            } else if a == self.types.void || b == self.types.void || !(self.types.can_widen(a, b) || self.types.can_widen(b, a)) {
                "comparison requires compatible scalar values"
            } else { return false }
        } else if (!ab && av && self.types.elem_ty(a) != Some(self.types.u8_)) || (!bb && bv && self.types.elem_ty(b) != Some(self.types.u8_)) {
            "cannot compare non-byte slices, compare lengths and elements explicitly"
        } else if !av || !bv { "byte comparison requires 'str', 'bytes', '[]byte' or 'str.Buf' on both sides" }
        else if !equality && !direct { return true; }
        else if !equality { "to order byte views, compare 'str.cmp(a, b)' with 0" }
        else { return false };
        self.diags.error("E116", span, msg);
        false
    }

    // Shifts and pointer offsets keep the left type regardless of the count's width.
    pub(super) fn integer_rhs(&mut self, lt: TyId, rt: TyId, span: Span, report: bool, what: &str) -> TyId {
        if report && lt != self.types.error && rt != self.types.error && !self.types.is_float(lt) && !self.types.is_int(rt) {
            self.diags.error("E116", span, format!("{what} must be an integer, got '{}'", self.types.display(rt)));
        }
        lt
    }

    fn check_float_pair(&mut self, ctx: &FnCtx, a: TyId, b: TyId, span: Span) {
        if ctx.report && a != self.types.error && b != self.types.error && self.types.is_float(a) != self.types.is_float(b) {
            self.diags.error("E116", span, "both operands must be floating point");
        }
    }

    fn check_cmp_signs(&mut self, ctx: &FnCtx, lt: TyId, rt: TyId, span: Span) {
        if ctx.report && self.types.is_int(lt) && self.types.is_int(rt)
            && !self.types.can_widen(lt, rt) && !self.types.can_widen(rt, lt)
        {
            self.diags.error("E116", span, format!("cannot compare signed and unsigned integers '{}' and '{}'", self.types.display(lt), self.types.display(rt)));
        }
    }

    // Let more specific operand, pointer, float or mutation errors win.
    pub(super) fn check_operands(&mut self, ctx: &FnCtx, operands: &[TyId], span: Span, before: usize, logical: bool) -> bool {
        self.check_operand_types(ctx, operands, span, before, logical, false)
    }

    fn check_operand_types(&mut self, ctx: &FnCtx, operands: &[TyId], span: Span, before: usize, logical: bool, add: bool) -> bool {
        if !ctx.report || self.diags.items.len() != before || operands.contains(&self.types.error) { return true; }
        let valid = |&t: &TyId| match self.types.get(t) {
            Ty::Void => false,
            Ty::Bool | Ty::FnPtr { .. } => logical,
            Ty::Enum(_) if !logical => false,
            _ => self.types.is_scalar(t),
        };
        if operands.iter().all(valid) { return true; }
        let msg = if operands.iter().any(|&ty| self.types.is_opt(ty)) { UNWRAP_OPTIONAL }
            else if add && operands.iter().all(|&ty| self.is_byte_cmp_ty(ty)) {
                "'+' can't join byte views. Use 'f\"{a}{b}\"' for a str.Buf (uses alloc)"
            } else if logical { "logical operators require scalar operands" }
            else { "arithmetic and bitwise operators require numeric operands" };
        self.diags.error("E116", span, msg);
        false
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_binary(&mut self, arena: &Arena, ctx: &mut FnCtx, op: BinOp, lhs: ExprId, rhs: ExprId, exp_in: Option<TyId>, span: Span, peer: u8) -> TyId {
        if matches!(op, BinOp::Div | BinOp::Rem) { ctx.used_effects = ctx.used_effects.union(Effects::DIV); }
        let before = self.diags.items.len();
        if matches!(op, BinOp::LogAnd | BinOp::LogOr) {
            let (left, right) = (self.check_expr(arena, ctx, lhs, Some(self.types.bool_)), self.check_expr(arena, ctx, rhs, Some(self.types.bool_)));
            if left == self.types.error || right == self.types.error { return self.types.error; }
            self.check_operands(ctx, &[left, right], span, before, true);
            return self.types.bool_;
        }
        // A bounded result can fit a narrower destination than either input.
        let peer = if matches!(op, BinOp::And | BinOp::Shr | BinOp::Rem) { super::expr::MODE_PEER } else { peer };
        let is_cmp = op.is_cmp();
        let mut arith_exp = (!is_cmp).then_some(exp_in).flatten().filter(|&t| self.types.is_int(t) || self.types.is_float(t));
        let a = if arith_exp.is_none_or(|t| self.types.is_float(t)) { self.rank(arena, ctx, lhs) } else { Rank::Fixed };
        let b = if a == Rank::Fixed { a } else { self.rank(arena, ctx, rhs) };
        if is_cmp && a <= Rank::Negative && b <= Rank::Negative {
            let neg = |r, id| r == Rank::Negative && self.comparison_int(arena, ctx, id).is_some_and(|n| n.neg);
            arith_exp = Some(if neg(a, lhs) || neg(b, rhs) { self.types.i64_ } else { self.types.u64_ });
        }
        let right_first = a < b || (matches!(op, BinOp::Eq | BinOp::Ne)
            && agg_eq::contextual(arena, lhs, 0) && !agg_eq::contextual(arena, rhs, 0));
        let (first, second, sr) = if right_first { (rhs, lhs, a) } else { (lhs, rhs, b) };
        let ft = self.check_expr_inner(arena, ctx, first, arith_exp, peer);
        let sexp = if sr == Rank::IntExpr && right_first && !self.types.is_float(ft) && !self.types.is_opt(ft) { None }
            else { Some(if is_cmp { self.cmp_goal(arena, ctx, second, ft, false) } else { ft }) };
        let st = self.check_expr_inner(arena, ctx, second, sexp, MODE_CMP);
        let (lt, rt) = if right_first { (st, ft) } else { (ft, st) };
        if is_cmp && (self.types.is_opt(lt) || self.types.is_opt(rt)) {
            let literal = arena.presence_operand(lhs, rhs).is_some();
            if ctx.report && lt != self.types.error && rt != self.types.error {
                let equality = matches!(op, BinOp::Eq | BinOp::Ne);
                let compatible = if literal { lt == rt } else { self.supports_opt_eq(lt, rt) };
                if equality && compatible { return self.types.bool_; }
                let msg = if literal && lt != rt { "'none' requires an optional operand" }
                    else if literal { "test presence with '== none' or '!= none'" }
                    else if !equality { UNWRAP_OPTIONAL }
                    else { "optional equality requires the same comparable type or its exact payload, use '== none' or '!= none' for presence" };
                self.diags.error("E116", span, msg);
            }
            return self.types.bool_;
        }
        let (lp, rp) = (matches!(self.types.get(lt), Ty::Ptr { .. }), matches!(self.types.get(rt), Ty::Ptr { .. }));
        if !is_cmp && (lp || rp) {
            if matches!(op, BinOp::Add | BinOp::Sub) {
                ctx.used_effects = ctx.used_effects.union(Effects::MEM);
                if op == BinOp::Sub && lp && rp { return self.types.i64_; }
                if lp && self.types.is_int(rt) { return lt; }
                if op == BinOp::Add && rp && self.types.is_int(lt) { return rt; }
            }
            if ctx.report && lt != self.types.error && rt != self.types.error {
                let msg = match op {
                    BinOp::Add if lp && rp => "cannot add two pointers",
                    BinOp::Sub if !lp => "cannot subtract a pointer from a non-pointer",
                    BinOp::Add | BinOp::Sub => "pointer offset requires an integer",
                    _ => "invalid binary operator on pointer type",
                };
                self.diags.error("E116", span, msg);
            }
            return self.types.error;
        }
        if is_cmp { self.check_cmp_pair(ctx, lt, rt, span, matches!(op, BinOp::Eq | BinOp::Ne), true); }
        else { self.check_float_pair(ctx, lt, rt, span); }
        if ctx.report && matches!(op, BinOp::Rem | BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Shl | BinOp::Shr)
            && (self.types.is_float(lt) || self.types.is_float(rt)) {
            self.diags.error("E116", span, "invalid binary operator on float");
        }
        if is_cmp {
            self.check_cmp_signs(ctx, lt, rt, span);
            self.types.bool_
        } else if matches!(op, BinOp::Shl | BinOp::Shr) {
            if !self.check_operands(ctx, &[lt], span, before, false) { return self.types.error; }
            self.integer_rhs(lt, rt, span, ctx.report && self.diags.items.len() == before, "shift count")
        } else if matches!(op, BinOp::And | BinOp::Or | BinOp::Xor) && lt == self.types.bool_ && rt == self.types.bool_ {
            self.types.bool_
        } else if !self.check_operand_types(ctx, &[lt, rt], span, before, false, op == BinOp::Add) { self.types.error }
        else if self.types.can_widen(lt, rt) { rt } else { lt }
    }

    // Match the arithmetic precision of the checked expression at every node.
    pub(super) fn fold_float(&mut self, arena: &Arena, l: (ExprId, EvalRes), r: (ExprId, EvalRes),
                             op: BinOp, hint: Option<TyId>, report: bool) -> Option<EvalRes> {
        if matches!(op, BinOp::LogAnd | BinOp::LogOr) {
            let truthy = |(v, _, exact, _): EvalRes| match v {
                ConstVal::Int(v) => Some(v != 0 || exact.is_some_and(|n| n.mag != 0 || n.ovf)),
                ConstVal::Float(v) => Some(v != 0.0),
                ConstVal::Str(_) => None,
            };
            let (a, b) = (truthy(l.1)?, truthy(r.1)?);
            let value = if op == BinOp::LogAnd { a && b } else { a || b };
            return Some((ConstVal::Int(i128::from(value)), self.types.bool_, None, false));
        }
        let mut ty = None;
        for (_, (_, t, _, uf)) in [l, r] {
            if self.types.is_float(t) && !uf { ty = Some(ty.map_or(t, |prev| self.unify_ty(prev, t))); }
        }
        let is_uf = !op.is_cmp() && ty.is_none() && (l.1.2.is_some() || l.1.3) && (r.1.2.is_some() || r.1.3);
        let ty = ty.or(hint).unwrap_or(self.types.f64_);
        let mut operand = |(id, (cv, _, exact, _)): (ExprId, EvalRes)| {
            let single = ty == self.types.f32_;
            if !matches!(cv, ConstVal::Float(_)) && !exact.is_some_and(|n| n.fits_float(single)) {
                if report { self.diags.error("E116", arena.get_expr(id).1, "expected a float or an exactly representable integer"); }
                return None;
            }
            let ConstVal::Float(v) = self.cast_const(cv, ty) else { return None };
            Some(v)
        };
        let (a, b) = (operand(l)?, operand(r)?);
        if op.is_cmp() {
            let yes = match op {
                BinOp::Eq => a == b, BinOp::Ne => a != b, BinOp::Lt => a < b,
                BinOp::Le => a <= b, BinOp::Gt => a > b, BinOp::Ge => a >= b, _ => unreachable!(),
            };
            return Some((ConstVal::Int(i128::from(yes)), self.types.bool_, None, false));
        }
        let v = match op {
            BinOp::Add => a + b, BinOp::Sub => a - b, BinOp::Mul => a * b, BinOp::Div => a / b,
            _ => {
                if report { self.diags.error("E116", arena.get_expr(l.0).1, "invalid binary operator on float"); }
                return None;
            }
        };
        Some((self.cast_const(ConstVal::Float(v), ty), ty, None, is_uf))
    }

    pub(super) fn check_const_unary(&mut self, op: UnOp, ty: TyId, span: Span, report: bool) -> bool {
        let msg = match op {
            UnOp::Not if ty != self.types.str_ => return true,
            UnOp::Not => "logical operators require scalar operands",
            UnOp::Neg if self.types.is_int(ty) || self.types.is_float(ty) => return true,
            UnOp::BitNot if self.types.is_int(ty) => return true,
            UnOp::BitNot if self.types.is_float(ty) => "invalid bitwise operator on float",
            UnOp::Neg | UnOp::BitNot => "arithmetic and bitwise operators require numeric operands",
        };
        if report { self.diags.error("E116", span, msg); }
        false
    }

    pub(super) fn check_const_bin(&mut self, op: BinOp, lt: TyId, rt: TyId, span: Span, report: bool) -> bool {
        if matches!(op, BinOp::LogAnd | BinOp::LogOr) { return true; }
        if op.is_cmp() {
            if lt == rt || (self.types.is_int(lt) && self.types.is_int(rt)) { return true; }
            if report { self.diags.error("E116", span, "comparison requires compatible scalar values"); }
            return false;
        }
        if matches!(op, BinOp::Shl | BinOp::Shr) {
            if !self.types.is_int(lt) {
                if report { self.diags.error("E116", span, "arithmetic and bitwise operators require numeric operands"); }
                return false;
            }
            if !self.types.is_int(rt) { self.integer_rhs(lt, rt, span, report, "shift count"); return false; }
            return true;
        }
        if matches!(op, BinOp::And | BinOp::Or | BinOp::Xor) && lt == self.types.bool_ && rt == self.types.bool_ {
            return true;
        }
        if self.types.is_int(lt) && self.types.is_int(rt) { return true; }
        if report { self.diags.error("E116", span, "arithmetic and bitwise operators require numeric operands"); }
        false
    }

    pub(super) fn eval_const_bin(&self, op: BinOp, lv: ConstVal, rv: ConstVal, ty: TyId) -> Option<(ConstVal, TyId)> {
        match (lv, rv) {
            (ConstVal::Int(a), ConstVal::Int(b)) => {
                let v = match op {
                    BinOp::Add => a.wrapping_add(b), BinOp::Sub => a.wrapping_sub(b), BinOp::Mul => a.wrapping_mul(b),
                    BinOp::Div if b != 0 => a / b, BinOp::Rem if b != 0 => a % b,
                    BinOp::And => a & b, BinOp::Or => a | b, BinOp::Xor => a ^ b,
                    BinOp::Shl => a.wrapping_shl((b as u32) & 63), BinOp::Shr => a.wrapping_shr((b as u32) & 63),
                    BinOp::Eq => i128::from(a == b), BinOp::Ne => i128::from(a != b),
                    BinOp::Lt => i128::from(a < b), BinOp::Le => i128::from(a <= b),
                    BinOp::Gt => i128::from(a > b), BinOp::Ge => i128::from(a >= b),
                    BinOp::LogAnd => i128::from(a != 0 && b != 0), BinOp::LogOr => i128::from(a != 0 || b != 0),
                    _ => return None,
                };
                let t = if op.is_cmp() || matches!(op, BinOp::LogAnd | BinOp::LogOr) { self.types.bool_ }
                    else { ty };
                Some((self.cast_const(ConstVal::Int(v), t), t))
            }
            _ => None,
        }
    }
}
