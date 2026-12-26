use super::collect::Checker;
use super::fx::{ConstVal, FnCtx, NO_TY};
use super::*;

pub(super) const MODE_CMP: u8 = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct ExactInt { pub mag: u64, pub neg: bool, pub ovf: bool }

impl ExactInt {
    pub(super) const fn u64(v: u64) -> Self { Self { mag: v, neg: false, ovf: false } }
    pub(super) const fn neg(self) -> Self { Self { mag: self.mag, neg: self.mag != 0 && !self.neg, ovf: self.ovf } }
    pub(super) const fn raw(self) -> u64 { if self.neg { 0u64.wrapping_sub(self.mag) } else { self.mag } }
    pub(super) const fn to_i128(self) -> i128 { if self.neg { -(self.mag as i128) } else { self.mag as i128 } }
    pub(super) const fn fits(self, bits: u8, signed: bool) -> bool {
        if self.ovf { return false; }
        if signed { let lim = 1u64 << (bits - 1); if self.neg { self.mag <= lim } else { self.mag < lim } }
        else { (!self.neg || self.mag == 0) && (bits >= 64 || self.mag < (1u64 << bits)) }
    }
    fn from_i64(v: i64, ovf: bool) -> Self {
        if v < 0 { Self { mag: 0u64.wrapping_sub(v as u64), neg: true, ovf } } else { Self { mag: v as u64, neg: false, ovf } }
    }
    fn add(a: Self, b: Self) -> Self {
        if a.ovf || b.ovf { return Self { mag: 0, neg: false, ovf: true }; }
        if a.neg == b.neg { let (mag, ovf) = a.mag.overflowing_add(b.mag); Self { mag, neg: (mag != 0 || ovf) && a.neg, ovf } }
        else if a.mag == b.mag { Self::u64(0) }
        else if a.mag > b.mag { Self { mag: a.mag - b.mag, neg: a.neg, ovf: false } }
        else { Self { mag: b.mag - a.mag, neg: b.neg, ovf: false } }
    }
    fn mul(a: Self, b: Self) -> Self {
        if a.ovf || b.ovf { return Self { mag: 0, neg: false, ovf: true }; }
        if a.mag == 0 || b.mag == 0 { return Self::u64(0); }
        let p = u128::from(a.mag) * u128::from(b.mag);
        Self { mag: p as u64, neg: a.neg != b.neg, ovf: p > u128::from(u64::MAX) }
    }
    fn div_rem(a: Self, b: Self, rem: bool) -> Option<Self> {
        if b.mag == 0 && !b.ovf { return None; }
        if a.ovf || b.ovf { return Some(Self { mag: 0, neg: false, ovf: true }); }
        let mag = if rem { a.mag % b.mag } else { a.mag / b.mag };
        Some(Self { mag, neg: mag != 0 && if rem { a.neg } else { a.neg != b.neg }, ovf: false })
    }
    fn cmp_ord(a: Self, b: Self) -> std::cmp::Ordering {
        match (a.neg, b.neg) {
            (true, false) => std::cmp::Ordering::Less, (false, true) => std::cmp::Ordering::Greater,
            (true, true) => b.mag.cmp(&a.mag), (false, false) => a.mag.cmp(&b.mag),
        }
    }
    fn disp(self) -> String { if self.ovf { "overflow".into() } else if self.neg { format!("-{}", self.mag) } else { format!("{}", self.mag) } }
}

pub(super) type EvalRes = (ConstVal, TyId, Option<ExactInt>, bool);

impl Checker<'_> {
    pub(super) fn step_consts(&mut self, arena: &Arena, modules: &[Module], report: bool) -> bool {
        let mut changed = false;
        for (mi, m) in modules.iter().enumerate() {
            for (di, d) in m.decls.iter().enumerate() {
                if self.is_dup(mi, di) { continue; }
                if matches!(d, Decl::Const { .. }) {
                    changed |= if report { self.report_const(arena, mi, d) } else { self.step_const(arena, mi, d, false) };
                }
            }
        }
        changed
    }

    pub(super) fn step_const(&mut self, arena: &Arena, mi: usize, d: &Decl, report: bool) -> bool {
        let Decl::Const { name, ty, value, span, .. } = d else { return false };
        if let Some(te @ TypeExpr::Array { .. }) = ty { return self.step_const_array(arena, mi, name, te, *value, *span, report); }
        let prev_d = self.diags.items.len();
        let target = ty.as_ref().map(|t| self.resolve_type_impl(arena, mi, t, *span, None, report));
        if let Some((cv, inf_ty, exact, uf)) = self.eval_const_as(arena, mi, *value, report, target, None) {
            let has_ty = target.is_some();
            let cty = target.unwrap_or(inf_ty);
            if cty == self.types.error { return false; }
            if self.const_disallowed_ty(cty) {
                if report { self.diags.error("E116", *span, format!("constant '{name}' must have a scalar, str, or fieldless enum type")); }
                return false;
            }
            if has_ty && report { self.check_const_target(&format!("constant '{name}'"), cv, inf_ty, exact, uf, cty, *span); }
            let raw = if !has_ty && let Some(ex) = exact { ex.raw() } else {
                match self.cast_const(cv, cty) { ConstVal::Float(f) => f.to_bits(), ConstVal::Int(v) => v as u64, ConstVal::Str(i) => u64::from(i) }
            };
            let entry = (cty, raw, name.starts_with('_'));
            let (ex_val, is_uf) = ((!has_ty).then_some(exact).flatten(), !has_ty && uf);
            let changed = self.consts[mi].get(name) != Some(&entry)
                || self.const_untyped[mi].get(name).copied() != ex_val
                || self.const_untyped_float[mi].contains(name) != is_uf;
            if changed {
                self.consts[mi].insert(name.clone(), entry);
                if let Some(ex) = ex_val { self.const_untyped[mi].insert(name.clone(), ex); } else { self.const_untyped[mi].remove(name); }
                if is_uf { self.const_untyped_float[mi].insert(name.clone()); } else { self.const_untyped_float[mi].remove(name); }
            }
            return changed;
        } else if report && self.diags.items.len() == prev_d {
            let msg = if matches!(arena.get_expr(*value).0, Expr::ArrayLit(_)) { format!("const array '{name}' requires explicit type T[N] or T[_]") }
                else { format!("cannot evaluate constant '{name}' at compile time") };
            self.diags.error("E124", *span, msg);
        }
        false
    }

    fn const_disallowed_ty(&self, ty: TyId) -> bool {
        if ty == NO_TY { return true; }
        !match *self.types.get(ty) {
            Ty::Int { .. } | Ty::Float { .. } | Ty::Bool | Ty::Str => true,
            Ty::Enum(e) => !self.types.enums[e.0 as usize].is_tagged,
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn step_const_array(&mut self, arena: &Arena, mi: usize, name: &str, te: &TypeExpr, value: ExprId, span: Span, report: bool) -> bool {
        if !report && self.const_array_map[mi].contains_key(name) { return false; }
        let TypeExpr::Array { inner, len } = te else { return false };
        let inner_ty = self.resolve_type_impl(arena, mi, inner, span, None, report);
        if inner_ty == self.types.error { return false; }
        let kind = match *self.types.get(inner_ty) {
            Ty::Bool => (0u8, 1u8),
            Ty::Int { bits, .. } => (1, bits),
            Ty::Float { bits } => (2, bits),
            _ => {
                if report {
                    self.diags.error("E116", span, format!("const array element type must be a scalar, got '{}'", self.types.display(inner_ty)));
                }
                return false;
            }
        };
        let (ve, vspan) = arena.get_expr(value);
        let Expr::ArrayLit(elems) = ve else {
            if report { self.diags.error("E124", vspan, format!("const array '{name}' initializer must be an array literal")); }
            return false;
        };
        let n = if matches!(len, ArrayLen::Const(cn) if cn == "_") { elems.len() as u64 }
            else if let Some(n) = self.resolve_array_len(arena, mi, len, span, None, report) { n }
            else { return false };
        if elems.len() as u64 != n {
            if report { self.diags.error("E116", span, format!("const array '{name}' length mismatch: expected {n}, got {}", elems.len())); }
            return false;
        }
        let elay = self.types.layout(inner_ty);
        // Publish the length only after all dependencies resolve. Pack
        // element values once, with final sizes and alignments.
        let mut bytes = if report { Vec::with_capacity(elems.len() * elay.size as usize) } else { Vec::new() };
        for &el in elems {
            let (ee, esp) = arena.get_expr(el);
            if !report && matches!(ee, Expr::Int(_) | Expr::Bool(_) | Expr::Float(_) | Expr::Char(_)) { continue; }
            let ep = self.diags.items.len();
            let Some((cv, et, exact, uf)) = self.eval_const_as(arena, mi, el, report, Some(inner_ty), None) else {
                if report && self.diags.items.len() == ep {
                    self.diags.error("E124", esp, "const array element must be a compile-time constant");
                }
                return false;
            };
            if !report { continue; }
            if !self.check_const_target("const array element", cv, et, exact, uf, inner_ty, esp) { return false; }
            let cv = if kind.0 == 2 { self.cast_const(cv, inner_ty) } else { cv };
            if !self.pack_const_elem(&mut bytes, kind, inner_ty, cv, et, esp) { return false; }
        }
        let cty = self.types.array(inner_ty, n);
        let align = elay.align.max(1) as u32;
        if let Some(&idx) = self.const_array_map[mi].get(name) {
            let cur = &mut self.const_arrays[idx as usize];
            (cur.ty, cur.align, cur.bytes) = (cty, align, bytes);
            false
        } else {
            let idx = self.const_arrays.len() as u32;
            self.const_arrays.push(ConstArrayInfo {
                module: mi, name: name.to_string(), ty: cty, align, bytes, is_private: name.starts_with('_'),
            });
            self.const_array_map[mi].insert(name.to_string(), idx);
            true
        }
    }

    fn pack_const_elem(&mut self, bytes: &mut Vec<u8>, kind: (u8, u8), inner_ty: TyId, cv: ConstVal, et: TyId, sp: Span) -> bool {
        match (kind, cv) {
            ((0, _), ConstVal::Int(v)) if et == self.types.bool_ => bytes.push(u8::from(v != 0)),
            ((1, bits), ConstVal::Int(v)) if et != self.types.bool_ => match bits {
                8 => bytes.push(v as u8),
                16 => bytes.extend_from_slice(&(v as u16).to_le_bytes()),
                32 => bytes.extend_from_slice(&(v as u32).to_le_bytes()),
                _ => bytes.extend_from_slice(&(v as u64).to_le_bytes()),
            },
            ((2, bits), ConstVal::Float(f)) => match bits {
                32 => bytes.extend_from_slice(&(f as f32).to_le_bytes()),
                _ => bytes.extend_from_slice(&f.to_le_bytes()),
            },
            _ => {
                self.diags.error("E116", sp, format!("const array element type mismatch: expected '{}'", self.types.display(inner_ty)));
                return false;
            }
        }
        true
    }

    fn const_val_of(&self, ct: TyId, raw: u64) -> ConstVal {
        if ct == self.types.str_ { ConstVal::Str(raw as u32) }
        else if self.types.is_float(ct) { ConstVal::Float(f64::from_bits(raw)) }
        else if self.types.is_signed(ct) { ConstVal::Int((raw as i64) as i128) }
        else { ConstVal::Int(raw as i128) }
    }

    pub(super) fn cast_const(&self, cv: ConstVal, ty: TyId) -> ConstVal {
        use ConstVal::{Float, Int, Str};
        if matches!(cv, Str(_)) { return cv; }
        match *self.types.get(ty) {
            Ty::Bool => Int(i128::from(match cv { Int(v) => v != 0, Float(v) => v != 0.0, Str(_) => true })),
            Ty::Float { bits: 32 } => Float(f64::from(match cv { Int(v) => v as f32, Float(v) => v as f32, Str(_) => 0.0 })),
            Ty::Float { .. } => Float(match cv { Int(v) => v as f64, Float(v) => v, Str(_) => 0.0 }),
            Ty::Int { bits, signed } => {
                // Runtime float casts saturate to 64 bits before narrowing.
                let v = match cv { Int(v) => v, Float(f) if signed => f as i64 as i128, Float(f) => f as u64 as i128, Str(_) => 0 };
                let shift = 128 - bits;
                Int(if signed { v << shift >> shift } else { v & ((1i128 << bits) - 1) })
            }
            _ => cv,
        }
    }

    pub(super) fn eval_const(&mut self, arena: &Arena, mi: usize, id: ExprId, report: bool) -> Option<EvalRes> { self.eval_const_as(arena, mi, id, report, None, None) }

    pub(super) fn eval_const_as(&mut self, arena: &Arena, mi: usize, id: ExprId, report: bool, expected: Option<TyId>, subst: Option<&super::fx::FxMap<String, TyId>>) -> Option<EvalRes> {
        let float = expected.filter(|&t| self.types.is_float(t));
        let (e, span) = arena.get_expr(id);
        match e {
            Expr::Int(v) => Some((ConstVal::Int(*v as i128), self.types.u64_, Some(ExactInt::u64(*v)), false)),
            Expr::Float(f) => Some((ConstVal::Float(*f), self.types.f64_, None, true)),
            Expr::Bool(b) => Some((ConstVal::Int(i128::from(*b)), self.types.bool_, None, false)),
            Expr::Char(c) => Some((ConstVal::Int(*c as i128), self.types.u8_, None, false)),
            Expr::Str(b) => Some((ConstVal::Str(self.intern_const_str(b)), self.types.str_, None, false)),
            Expr::Ident(n) => {
                let (tmi, ct, raw) = self.lookup_const_mod(mi, n, span, report).ok()??;
                let ex = self.const_untyped[tmi].get(n).copied();
                Some((ex.map_or_else(|| self.const_val_of(ct, raw), |e| ConstVal::Int(e.to_i128())), ct, ex, self.const_untyped_float[tmi].contains(n)))
            }
            Expr::Field { base, name } => self.eval_const_field(arena, mi, *base, name, span, report, subst),
            Expr::Call { callee, type_args, args } if type_args.is_empty() && (args.len() == 1 || args.len() == 2) => {
                let (Expr::Ident(n), _) = arena.get_expr(*callee) else { return None };
                if args.len() == 1 && (n == "sizeof" || n == "alignof") && args[0].name.is_none() {
                    let ty = self.eval_const_type(arena, mi, args[0].value, report, subst).filter(|&ty| ty != self.types.error && self.require_value_layout(ty, span, report))?;
                    let l = self.types.layout(ty);
                    return Some((ConstVal::Int((if n == "sizeof" { l.size } else { l.align }) as i128), self.types.u64_, None, false));
                }
                if args.len() == 2 && n == "umulh" && args[0].name.is_none() && args[1].name.is_none() {
                    let (ConstVal::Int(a), at, _, _) = self.eval_const_as(arena, mi, args[0].value, report, None, subst)? else { return None };
                    let (ConstVal::Int(b), bt, _, _) = self.eval_const_as(arena, mi, args[1].value, report, None, subst)? else { return None };
                    if self.types.is_int(at) && !self.types.is_signed(at) && self.types.is_int(bt) && !self.types.is_signed(bt) {
                        let hi = ((u128::from(a as u64) * u128::from(b as u64)) >> 64) as u64;
                        return Some((ConstVal::Int(i128::from(hi)), self.types.u64_, None, false));
                    }
                }
                None
            }
            Expr::Cast { ty, inner } => {
                let (cv, it, _, _) = self.eval_const_as(arena, mi, *inner, report, None, subst)?;
                let tt = self.resolve_type_impl(arena, mi, ty, span, subst, report);
                if tt == self.types.error { return None; }
                if matches!(cv, ConstVal::Str(_)) || tt == self.types.str_ {
                    if it == self.types.str_ && tt == self.types.str_ { return Some((cv, tt, None, false)); }
                    if report { self.diags.error("E116", span, "cannot cast to or from 'str' in constant expression"); }
                    return None;
                }
                if self.const_disallowed_ty(tt) {
                    if report { self.diags.error("E116", span, "cannot cast to non-scalar type in constant expression"); }
                    return None;
                }
                Some((self.cast_const(cv, tt), tt, None, false))
            }
            Expr::Unary { op, inner } => {
                let (cv, ty, ex, uf) = self.eval_const_as(arena, mi, *inner, report, float, subst)?;
                if !self.check_const_unary(*op, ty, span, report) { return None; }
                if let (Some(t), UnOp::Neg, Some(e)) = (float, op, ex) && e.fits_float(t == self.types.f32_) {
                    return Some((ConstVal::Float(-(e.to_i128() as f64)), t, None, false));
                }
                match (op, cv, ex) {
                    (UnOp::Neg, ConstVal::Int(_), Some(e)) => {
                        let ne = e.neg();
                        let nt = if ne.neg || e.mag == 0 { self.types.i64_ } else { self.types.u64_ };
                        Some((ConstVal::Int(ne.to_i128()), nt, Some(ne), false))
                    }
                    (UnOp::Neg, ConstVal::Int(v), None) => Some((self.cast_const(ConstVal::Int(v.wrapping_neg()), ty), ty, None, false)),
                    (UnOp::Neg, ConstVal::Float(f), _) => Some((self.cast_const(ConstVal::Float(-f), ty), ty, None, uf)),
                    (UnOp::BitNot, ConstVal::Int(v), _) => Some((self.cast_const(ConstVal::Int(!v), ty), ty, None, false)),
                    (UnOp::Not, ConstVal::Int(v), _) => Some((ConstVal::Int(i128::from(v == 0)), self.types.bool_, None, false)),
                    (UnOp::Not, ConstVal::Float(v), _) => Some((ConstVal::Int(i128::from(v == 0.0)), self.types.bool_, None, false)),
                    _ => None,
                }
            }
            Expr::Binary { op, lhs, rhs } => {
                let hint = if op.is_cmp() || matches!(op, BinOp::LogAnd | BinOp::LogOr) { None } else { float };
                let left @ (lv, lt, le, _) = self.eval_const_as(arena, mi, *lhs, report, hint, subst)?;
                let right @ (rv, rt, re, _) = self.eval_const_as(arena, mi, *rhs, report, hint, subst)?;
                if matches!(lv, ConstVal::Str(_)) || matches!(rv, ConstVal::Str(_)) {
                    if let (ConstVal::Str(a), ConstVal::Str(b)) = (lv, rv) && matches!(op, BinOp::Eq | BinOp::Ne) {
                        return Some((ConstVal::Int(i128::from((a == b) == (*op == BinOp::Eq))), self.types.bool_, None, false));
                    }
                    return None;
                }
                if self.types.is_float(lt) || self.types.is_float(rt) || (hint.is_some() && le.is_some() && re.is_some()) {
                    return self.fold_float(arena, (*lhs, left), (*rhs, right), *op, hint, report);
                }
                if !self.check_const_bin(*op, lt, rt, span, report) { return None; }
                if let (Some(a), Some(b)) = (le, re) { return self.eval_exact_bin(*op, a, b, lt, rt, span, report); }
                let ty = if matches!(op, BinOp::Shl | BinOp::Shr) { lt }
                    else if le.is_some() { rt } else if re.is_some() { lt } else { self.unify_ty(lt, rt) };
                self.eval_const_bin(*op, lv, rv, ty).map(|(v, t)| (v, t, None, false))
            }
            _ => None,
        }
    }

    pub(super) fn lookup_const_mod(&mut self, mi: usize, name: &str, span: Span, report: bool) -> Result<Option<(usize, TyId, u64)>, ()> {
        if let Some(&(ct, raw, _)) = self.consts[mi].get(name) { return Ok(Some((mi, ct, raw))); }
        if let Some(tmi) = self.resolve_imported_mod(mi, name, span, report, Self::has_const)?
            && let Some(&(ct, raw, _)) = self.consts[tmi].get(name) { return Ok(Some((tmi, ct, raw))); }
        Ok(None)
    }

    fn eval_const_type(&mut self, arena: &Arena, mi: usize, id: ExprId, report: bool, subst: Option<&super::fx::FxMap<String, TyId>>) -> Option<TyId> {
        let (e, span) = arena.get_expr(id);
        match e {
            Expr::Ident(n) if subst.is_some_and(|s| s.contains_key(n)) => subst.and_then(|s| s.get(n).copied()),
            Expr::Ident(n) if !self.declared_value(mi, n) => self.resolve_unqual_type(mi, n, span, report).ok().flatten(),
            Expr::Field { base, name } => {
                let (Expr::Ident(m), _) = arena.get_expr(*base) else { return None };
                if self.declared_value(mi, m) { return None; }
                let tmi = self.lookup_member_mod(mi, m, name)?;
                if !self.check_privacy(mi, tmi, name, span, report) { return None; }
                self.resolve_local_type(tmi, name)
            }
            _ => self.compound_type_node(arena, id, report, |ck, child| ck.eval_const_type(arena, mi, child, report, subst)),
        }
    }

    pub(super) fn const_array_len(&self, mi: usize, name: &str) -> Option<EvalRes> {
        let &idx = self.const_array_map[mi].get(name)?;
        if let Ty::Array { len, .. } = *self.types.get(self.const_arrays[idx as usize].ty) {
            Some((ConstVal::Int(len as i128), self.types.u64_, None, false))
        } else { None }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_const_field(&mut self, arena: &Arena, mi: usize, base: ExprId, name: &str, span: Span, report: bool, subst: Option<&super::fx::FxMap<String, TyId>>) -> Option<EvalRes> {
        let site = if subst.is_some_and(|s| matches!(arena.get_expr(base).0, Expr::Ident(n) if s.contains_key(n))) { super::reflect::PropSite::Reflected } else { super::reflect::PropSite::Const };
        if super::reflect::is_any_type_prop(name) && let Some(ty) = self.eval_const_type(arena, mi, base, report, subst) && let Some((rty, cv)) = self.eval_type_prop(ty, name, site, (span, report)).ok()? {
            return Some((cv, rty, None, false));
        }
        if name == "len" && let Some((ConstVal::Str(idx), _, _, _)) = self.eval_const_as(arena, mi, base, false, None, subst) {
            return Some((ConstVal::Int(self.const_strs[idx as usize].len() as i128), self.types.u64_, None, false));
        }
        match arena.get_expr(base).0 {
            Expr::Ident(bn) => {
                if name == "len" {
                    if let Some(v) = self.const_array_len(mi, bn) { return Some(v); }
                    if let Ok(Some(tmi)) = self.find_imported_mod_ro(mi, bn, Self::has_const_array)
                        && let Some(v) = self.const_array_len(tmi, bn) { return Some(v); }
                }
                let eid_opt = self.enum_map[mi].get(bn).copied()
                    .or_else(|| self.resolve_imported_mod(mi, bn, span, report, Self::has_enum).ok().flatten().and_then(|tmi| self.enum_map[tmi].get(bn).copied()));
                if let Some(eid) = eid_opt && let Some(idx) = self.types.enums[eid.0 as usize].variant_index(name) {
                    if !self.types.enums[eid.0 as usize].variants[idx].fields.is_empty() {
                        if report { self.diags.error("E116", span, format!("payload enum variant '{name}' cannot be used in a constant expression")); }
                        return None;
                    }
                    return Some((ConstVal::Int(idx as i128), self.types.intern(Ty::Enum(eid)), None, false));
                }
                let tmi = self.lookup_member_mod(mi, bn, name)?;
                let &(ct, raw, _) = self.consts[tmi].get(name)?;
                if !self.check_privacy(mi, tmi, name, span, report) { return None; }
                let ex = self.const_untyped[tmi].get(name).copied();
                Some((ex.map_or_else(|| self.const_val_of(ct, raw), |e| ConstVal::Int(e.to_i128())), ct, ex, self.const_untyped_float[tmi].contains(name)))
            }
            Expr::Field { base: mb, name: en } => {
                let (Expr::Ident(m), _) = arena.get_expr(*mb) else { return None };
                let tmi = self.lookup_member_mod(mi, m, en)?;
                if !self.check_privacy(mi, tmi, en, span, report) { return None; }
                if name == "len" && let Some(v) = self.const_array_len(tmi, en) { return Some(v); }
                let &eid = self.enum_map[tmi].get(en)?;
                let idx = self.types.enums[eid.0 as usize].variant_index(name)?;
                if !self.types.enums[eid.0 as usize].variants[idx].fields.is_empty() {
                    if report { self.diags.error("E116", span, format!("payload enum variant '{name}' cannot be used in a constant expression")); }
                    return None;
                }
                Some((ConstVal::Int(idx as i128), self.types.intern(Ty::Enum(eid)), None, false))
            }
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_const_target(&mut self, label: &str, cv: ConstVal, inf_ty: TyId, exact: Option<ExactInt>, uf: bool, cty: TyId, span: Span) -> bool {
        let mis = |s: &Self| format!("{label} type mismatch: expected '{}', got '{}'", s.types.display(cty), s.types.display(inf_ty));
        match *self.types.get(cty) {
            Ty::Int { bits, signed } => {
                if matches!(cv, ConstVal::Float(_)) || !self.types.is_int(inf_ty) { self.diags.error("E116", span, mis(self)); return false; }
                if let Some(ex) = exact {
                    if !ex.fits(bits, signed) {
                        self.diags.error("E116", span, format!("{label} value {} out of range for '{}'", ex.disp(), self.types.display(cty)));
                        return false;
                    }
                } else if !self.types.can_widen(inf_ty, cty) { self.diags.error("E116", span, mis(self)); return false; }
            }
            Ty::Float { bits } if exact.is_some_and(|e| e.fits_float(bits == 32)) => {}
            Ty::Float { .. } if !matches!(cv, ConstVal::Float(_)) || (!uf && !self.types.can_widen(inf_ty, cty)) => { self.diags.error("E116", span, mis(self)); return false; }
            Ty::Bool if inf_ty != self.types.bool_ => { self.diags.error("E116", span, mis(self)); return false; }
            Ty::Str if inf_ty != self.types.str_ => { self.diags.error("E116", span, mis(self)); return false; }
            Ty::Enum(_) if inf_ty != cty => { self.diags.error("E116", span, mis(self)); return false; }
            _ => {}
        }
        true
    }

    fn exact_fits_ty(&self, ex: ExactInt, ty: TyId) -> bool {
        matches!(*self.types.get(ty), Ty::Int { bits, signed } if ex.fits(bits, signed))
    }

    pub(super) fn resolve_exact_int(&mut self, ctx: &FnCtx, ex: ExactInt, def_ty: TyId, exp: (Option<TyId>, u8), span: Span, label: &str) -> TyId {
        let (exp_in, mode) = exp;
        if let Some(et) = exp_in && let Ty::Int { bits, signed } = *self.types.get(et) {
            if ex.fits(bits, signed) { return et; }
            if mode & MODE_CMP != 0 {
                if self.types.can_widen(et, def_ty) && self.exact_fits_ty(ex, def_ty) { return def_ty; }
                if signed && ex.fits(64, true) { return self.types.i64_; }
            }
            if ctx.report { self.diags.error("E116", span, format!("integer constant '{label}' ({}) out of range for '{}'", ex.disp(), self.types.display(et))); }
            return et;
        }
        if ctx.report && !self.exact_fits_ty(ex, def_ty) {
            self.diags.error("E116", span, format!("integer constant '{label}' ({}) out of range for '{}'", ex.disp(), self.types.display(def_ty)));
        }
        def_ty
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_const_ref(&mut self, ctx: &FnCtx, id: ExprId, tmi: usize, name: &str, ct: TyId, cv: u64, exp: (Option<TyId>, u8), span: Span) -> TyId {
        self.check_privacy(ctx.module, tmi, name, span, ctx.report);
        if self.const_untyped_float[tmi].contains(name) {
            let ty = exp.0.filter(|&t| self.types.is_float(t)).unwrap_or(self.types.f64_);
            if ctx.report { self.expr_res.insert(id, ExprRes::FloatConst(f64::from_bits(cv))); }
            return ty;
        }
        if let Some(&ex) = self.const_untyped[tmi].get(name) {
            if let Some(ty) = exp.0.filter(|&t| self.types.is_float(t)) {
                return self.float_integer(ctx, id, ex, ty, span);
            }
            let ty = self.resolve_exact_int(ctx, ex, ct, exp, span, name);
            if ctx.report { self.expr_res.insert(id, ExprRes::Const(ex.raw())); }
            return ty;
        }
        if ctx.report { let r = self.const_res(ct, cv); self.expr_res.insert(id, r); }
        ct
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_exact_bin(&mut self, op: BinOp, a: ExactInt, b: ExactInt, lt: TyId, rt: TyId, span: Span, report: bool) -> Option<EvalRes> {
        if op.is_cmp() {
            if a.ovf || b.ovf {
                if report { self.diags.error("E116", span, "integer constant overflow in comparison"); }
                return None;
            }
            let ord = ExactInt::cmp_ord(a, b);
            let r = match op {
                BinOp::Eq => ord.is_eq(), BinOp::Ne => ord.is_ne(),
                BinOp::Lt => ord.is_lt(), BinOp::Le => ord.is_le(), BinOp::Gt => ord.is_gt(), BinOp::Ge => ord.is_ge(), _ => false,
            };
            return Some((ConstVal::Int(i128::from(r)), self.types.bool_, None, false));
        }
        if matches!(op, BinOp::LogAnd | BinOp::LogOr) {
            let (az, bz) = (a.mag != 0 || a.ovf, b.mag != 0 || b.ovf);
            return Some((ConstVal::Int(i128::from(if op == BinOp::LogAnd { az && bz } else { az || bz })), self.types.bool_, None, false));
        }
        if matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem) {
            let ex = match op {
                BinOp::Add => ExactInt::add(a, b), BinOp::Sub => ExactInt::add(a, b.neg()), BinOp::Mul => ExactInt::mul(a, b),
                _ => ExactInt::div_rem(a, b, op == BinOp::Rem)?,
            };
            let ty = if !ex.neg && lt != self.types.i64_ && rt != self.types.i64_ { self.types.u64_ } else { self.types.i64_ };
            return Some((ConstVal::Int(ex.to_i128()), ty, Some(ex), false));
        }
        if !a.neg && !b.neg && !a.ovf && !b.ovf && lt != self.types.i64_ && rt != self.types.i64_ {
            let (x, y) = (a.mag, b.mag);
            let r = match op {
                BinOp::And => x & y, BinOp::Or => x | y, BinOp::Xor => x ^ y,
                BinOp::Shl => x.wrapping_shl((y as u32) & 63), BinOp::Shr => x.wrapping_shr((y as u32) & 63),
                _ => return None,
            };
            return Some((ConstVal::Int(i128::from(r)), self.types.u64_, Some(ExactInt::u64(r)), false));
        }
        let ex = match op {
            BinOp::And => ExactInt::from_i64((a.raw() & b.raw()) as i64, a.ovf || b.ovf),
            BinOp::Or => ExactInt::from_i64((a.raw() | b.raw()) as i64, a.ovf || b.ovf),
            BinOp::Xor => ExactInt::from_i64((a.raw() ^ b.raw()) as i64, a.ovf || b.ovf),
            BinOp::Shl => ExactInt::from_i64((a.raw() as i64).wrapping_shl((b.raw() as u32) & 63), a.ovf || b.ovf),
            BinOp::Shr => ExactInt::from_i64((a.raw() as i64).wrapping_shr((b.raw() as u32) & 63), a.ovf || b.ovf),
            _ => return None,
        };
        Some((ConstVal::Int(ex.to_i128()), self.types.i64_, Some(ex), false))
    }
}
