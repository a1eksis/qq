//! Choose the type of a numeric literal from the destination or its most specific peer.
use super::collect::*;
use super::consts::{EvalRes, ExactInt, MODE_CMP};
use super::fx::*;
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Rank { Positive, Negative, Float, Fixed }

impl ExactInt {
    pub(super) fn fits_float(self, single: bool) -> bool {
        // Trailing zeroes need no significand bits, even above 2^53.
        let precision = if single { f32::MANTISSA_DIGITS } else { f64::MANTISSA_DIGITS };
        !self.ovf && self.mag.leading_zeros() + self.mag.trailing_zeros() >= 64 - precision
    }
}

impl Checker<'_> {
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
        let ok = if signed {
            let lim = 1u64 << (bits - 1);
            if neg { v <= lim } else { v < lim }
        } else {
            let max = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
            (!neg || v == 0) && v <= max
        };
        if !ok {
            let disp = if neg { format!("-{v}") } else { format!("{v}") };
            self.diags.error("E116", span, format!("integer literal {disp} out of range for '{}'", self.types.display(ty)));
        }
    }

    fn lookup_untyped_expr<'a>(&self, arena: &'a Arena, ctx: &FnCtx, id: ExprId) -> Option<(usize, &'a str, ExactInt)> {
        match arena.get_expr(id).0 {
            Expr::Ident(n) => {
                if ctx.lookup(n).is_some() || ctx.lookup_capture(n).is_some()
                    || self.lookup_implicit_field(ctx, n).is_some() || self.global_map[ctx.module].contains_key(n) { return None; }
                if let Some(&ex) = self.const_untyped[ctx.module].get(n) { return Some((ctx.module, n, ex)); }
                if self.consts[ctx.module].contains_key(n) || self.const_array_map[ctx.module].contains_key(n) { return None; }
                let tmi = self.find_imported_mod_ro(ctx.module, n, Self::has_value).ok()??;
                (!self.global_map[tmi].contains_key(n)).then(|| self.const_untyped[tmi].get(n).map(|&ex| (tmi, n.as_str(), ex))).flatten()
            }
            Expr::Field { base, name } => {
                let (tmi, _) = self.as_mod_prefix(arena, ctx, *base)?;
                (!self.global_map[tmi].contains_key(name)).then(|| self.const_untyped[tmi].get(name).map(|&ex| (tmi, name.as_str(), ex))).flatten()
            }
            _ => None,
        }
    }

    pub(super) fn try_neg_untyped(&mut self, arena: &Arena, ctx: &FnCtx, inner: ExprId, exp_in: Option<TyId>, mode: u8, span: Span) -> Option<TyId> {
        let (tmi, name, ex) = self.lookup_untyped_expr(arena, ctx, inner)?;
        let et = exp_in.filter(|&t| self.types.is_int(t) && (self.types.is_signed(t) || ex.neg))?;
        let name = name.to_string();
        self.check_privacy(ctx.module, tmi, &name, arena.get_expr(inner).1, ctx.report);
        let nex = ex.neg();
        let def_ty = if nex.neg || ex.mag == 0 { self.types.i64_ } else { self.types.u64_ };
        let ty = self.resolve_exact_int(ctx, nex, def_ty, (Some(et), mode), span, &name);
        self.expr_ty[inner.0 as usize] = ty;
        if ctx.report { self.expr_res.insert(inner, ExprRes::Const(ex.raw())); }
        Some(ty)
    }

    // Prove a bound only at the value's destination. Subexpressions keep their width.
    pub(super) fn fits_result(&self, arena: &Arena, id: ExprId, from: TyId, to: TyId) -> bool {
        let Expr::Binary { op, lhs, rhs } = *arena.get_expr(id).0 else { return false };
        let Ty::Int { bits, signed } = *self.types.get(to) else { return false };
        let Ty::Int { bits: width, signed: sign } = *self.types.get(from) else { return false };
        let positive = bits - u8::from(signed);
        let ty = |e: ExprId| self.expr_ty[e.0 as usize];
        if !self.types.is_int(ty(lhs)) || !self.types.is_int(ty(rhs)) { return false; }
        let bound = u64::MAX >> (64 - positive.min(width - u8::from(sign)));
        let number = |e: ExprId| {
            let n = match (arena.get_expr(e).0, self.expr_res.get(&e)) {
                (Expr::Char(c), _) => u64::from(*c),
                (Expr::Int(n), _) | (_, Some(ExprRes::Const(n) | ExprRes::TypeSize(n) | ExprRes::TypeAlign(n))) => *n,
                _ => return None,
            };
            let Ty::Int { bits, signed } = *self.types.get(ty(e)) else { return None };
            (n <= u64::MAX >> (64 - bits + u8::from(signed))).then_some(n)
        };
        match op {
            BinOp::And => [lhs, rhs].into_iter().any(|e| number(e).is_some_and(|n| n <= bound)),
            BinOp::Shr if !sign => number(rhs).is_some_and(|n| (n & 63) + u64::from(positive) >= u64::from(width)),
            BinOp::Rem if !sign && !self.types.is_signed(ty(lhs)) =>
                number(rhs).is_some_and(|n| n != 0 && n - 1 <= bound),
            _ => false,
        }
    }

    pub(super) fn rank(&self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> Rank {
        match arena.get_expr(id).0 {
            Expr::Int(_) | Expr::None | Expr::DotIdent(_) => Rank::Positive,
            Expr::Float(_) => Rank::Float,
            Expr::Unary { op: UnOp::Neg, inner } => match arena.get_expr(*inner).0 {
                Expr::Float(_) => Rank::Float,
                Expr::Int(_) => Rank::Negative,
                _ if self.lookup_untyped_expr(arena, ctx, *inner).is_some() => Rank::Negative,
                _ => Rank::Fixed,
            },
            _ => match self.lookup_untyped_expr(arena, ctx, id) {
                Some((_, _, e)) if e.neg => Rank::Negative,
                Some(_) => Rank::Positive,
                None => Rank::Fixed,
            },
        }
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
        // A generic list item still takes its hint from the tested value.
        let hint = (member && best != head).then(|| self.check_expr(arena, ctx, head, None));
        let mut ty = self.check_expr_inner(arena, ctx, best, hint, MODE_CMP);
        let mut optional = self.types.is_opt(ty) || hint.is_some_and(|t| self.types.is_opt(t));
        let use_head = hint.is_some() && !self.types.is_float(ty);
        if let Some(t) = hint && use_head {
            if !optional { self.check_float_pair(ctx, t, ty, arena.get_expr(best).1); }
            ty = t;
        }
        for id in ids {
            if id == best || (use_head && id == head) { continue; }
            let vt = self.check_expr_inner(arena, ctx, id, Some(ty), MODE_CMP);
            let span = arena.get_expr(id).1;
            optional |= self.types.is_opt(vt);
            if !member { self.check_cmp_signs(ctx, ty, vt, span); }
            if !optional { self.check_float_pair(ctx, ty, vt, span); }
        }
        if ctx.report && optional {
            self.diags.error("E116", arena.get_expr(head).1, "optional comparison requires '== none' or '!= none'");
        }
        self.types.bool_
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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_binary(&mut self, arena: &Arena, ctx: &mut FnCtx, op: BinOp, lhs: ExprId, rhs: ExprId, exp_in: Option<TyId>, span: Span, peer: u8) -> TyId {
        if matches!(op, BinOp::Div | BinOp::Rem) { ctx.used_effects = ctx.used_effects.union(Effects::DIV); }
        if matches!(op, BinOp::LogAnd | BinOp::LogOr) {
            self.check_expr(arena, ctx, lhs, Some(self.types.bool_));
            self.check_expr(arena, ctx, rhs, Some(self.types.bool_));
            return self.types.bool_;
        }
        // A bounded result can fit a narrower destination than either input.
        let peer = if matches!(op, BinOp::And | BinOp::Shr | BinOp::Rem) { super::expr::MODE_PEER } else { peer };
        let is_cmp = op.is_cmp();
        let arith_exp = (!is_cmp).then_some(exp_in).flatten().filter(|&t| self.types.is_int(t) || self.types.is_float(t));
        let (lt, rt) = if arith_exp.is_none_or(|t| self.types.is_float(t))
            && let rank = self.rank(arena, ctx, lhs)
            && rank != Rank::Fixed && rank < self.rank(arena, ctx, rhs)
        {
            let rt = self.check_expr_inner(arena, ctx, rhs, arith_exp, peer);
            (self.check_expr_inner(arena, ctx, lhs, Some(rt), MODE_CMP), rt)
        } else {
            let lt = self.check_expr_inner(arena, ctx, lhs, arith_exp, peer);
            (lt, self.check_expr_inner(arena, ctx, rhs, Some(lt), MODE_CMP))
        };
        if is_cmp && (self.types.is_opt(lt) || self.types.is_opt(rt)) {
            let literal = matches!(arena.get_expr(lhs).0, Expr::None) || matches!(arena.get_expr(rhs).0, Expr::None);
            if ctx.report && lt != self.types.error && rt != self.types.error && !(literal && lt == rt && matches!(op, BinOp::Eq | BinOp::Ne)) {
                let msg = if literal && lt != rt { "'none' requires an optional operand" }
                    else { "optional comparison requires '== none' or '!= none'" };
                self.diags.error("E116", span, msg);
            }
            return self.types.bool_;
        }
        let (lp, rp) = (matches!(self.types.get(lt), Ty::Ptr { .. }), matches!(self.types.get(rt), Ty::Ptr { .. }));
        if lp || rp {
            if matches!(op, BinOp::Add | BinOp::Sub) {
                if ctx.report && op == BinOp::Add && lp && rp { self.diags.error("E116", span, "cannot add two pointers"); }
                ctx.used_effects = ctx.used_effects.union(Effects::MEM);
            } else if ctx.report && matches!(op, BinOp::Mul | BinOp::Div | BinOp::Rem | BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Shl | BinOp::Shr) {
                self.diags.error("E116", span, "invalid binary operator on pointer type");
            }
        }
        self.check_float_pair(ctx, lt, rt, span);
        if ctx.report && matches!(op, BinOp::Rem | BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Shl | BinOp::Shr)
            && (self.types.is_float(lt) || self.types.is_float(rt)) {
            self.diags.error("E116", span, "invalid binary operator on float");
        }
        if is_cmp { self.check_cmp_signs(ctx, lt, rt, span); }
        if is_cmp { self.types.bool_ }
        else if matches!(op, BinOp::Shl | BinOp::Shr) || !self.types.can_widen(lt, rt) { lt }
        else { rt }
    }

    // Match the arithmetic precision of the checked expression at every node.
    pub(super) fn fold_float(&mut self, arena: &Arena, l: (ExprId, EvalRes), r: (ExprId, EvalRes),
                             op: BinOp, hint: Option<TyId>, report: bool) -> Option<EvalRes> {
        let mut ty = None;
        for (id, (_, t, _)) in [l, r] {
            if !self.types.is_float(t) { continue; }
            let literal = match arena.get_expr(id).0 {
                Expr::Float(_) => true,
                Expr::Unary { op: UnOp::Neg, inner } => matches!(arena.get_expr(*inner).0, Expr::Int(_) | Expr::Float(_)),
                _ => false,
            };
            if !literal { ty = Some(ty.map_or(t, |prev| self.unify_ty(prev, t))); }
        }
        let ty = ty.or(hint).unwrap_or(self.types.f64_);
        let mut operand = |(id, (cv, _, exact)): (ExprId, EvalRes)| {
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
            return Some((ConstVal::Int(i128::from(yes)), self.types.bool_, None));
        }
        let v = match op {
            BinOp::Add => a + b, BinOp::Sub => a - b, BinOp::Mul => a * b, BinOp::Div => a / b,
            _ => {
                if report { self.diags.error("E116", arena.get_expr(l.0).1, "invalid binary operator on float"); }
                return None;
            }
        };
        Some((self.cast_const(ConstVal::Float(v), ty), ty, None))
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
