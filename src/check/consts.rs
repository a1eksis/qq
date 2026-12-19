use super::collect::Checker;
use super::fx::{ConstVal, NO_TY};
use super::*;

impl Checker<'_> {
    pub(super) fn recompute_global_offsets(&mut self, report: bool) {
        let (mut off, limit) = (0u64, i32::MAX as u64);
        for g in &mut self.globals {
            let l = self.types.layout(g.ty);
            off = align_up(off, l.align.max(1));
            g.offset = off.min(limit) as u32;
            off = off.saturating_add(l.size);
            if off > limit {
                if report { self.diags.error("E117", g.span, format!("total globals size exceeds {} bytes at '{}'", i32::MAX, g.name)); }
                off = limit;
            }
        }
        self.globals_size = align_up(off, 16).min(limit & !15) as u32;
    }

    pub(super) fn step_consts(&mut self, arena: &Arena, modules: &[Module], report: bool) -> bool {
        let mut changed = false;
        for (mi, m) in modules.iter().enumerate() {
            for (di, d) in m.decls.iter().enumerate() {
                if self.is_dup(mi, di) { continue; }
                if matches!(d, Decl::Const { .. }) {
                    changed |= self.step_const(arena, mi, d, report);
                }
            }
        }
        changed
    }

    pub(super) fn step_const(&mut self, arena: &Arena, mi: usize, d: &Decl, report: bool) -> bool {
        let Decl::Const { name, ty, value, span, .. } = d else { return false };
        if let Some(te) = ty && matches!(te, TypeExpr::Array { .. }) {
            return self.step_const_array(arena, mi, name, te, *value, *span, report);
        }
        let prev_d = self.diags.items.len();
        if let Some((cv, inf_ty)) = self.eval_const(arena, mi, *value, report) {
            let cty = ty.as_ref().map_or(inf_ty, |t| self.resolve_type_impl(mi, t, *span, None, report));
            if cty == self.types.error { return false; }
            if self.const_disallowed_ty(cty) {
                if report { self.diags.error("E116", *span, format!("constant '{name}' must have a scalar or fieldless enum type")); }
                return false;
            }
            let raw = match self.cast_const(cv, cty) {
                ConstVal::Float(f) => f.to_bits(),
                ConstVal::Int(v) => v as u64,
            };
            let entry = (cty, raw, name.starts_with('_'));
            if self.consts[mi].get(name) != Some(&entry) {
                self.consts[mi].insert(name.clone(), entry);
                return true;
            }
        } else if report {
            if let Some(t) = ty { self.resolve_type_impl(mi, t, *span, None, true); }
            if self.diags.items.len() == prev_d {
                self.diags.error("E124", *span, format!("cannot evaluate constant '{name}' at compile time"));
            }
        }
        false
    }

    fn const_disallowed_ty(&self, ty: TyId) -> bool {
        if ty == NO_TY { return true; }
        !match *self.types.get(ty) {
            Ty::Int { .. } | Ty::Float { .. } | Ty::Bool => true,
            Ty::Enum(e) => !self.types.enums[e.0 as usize].is_tagged,
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn step_const_array(&mut self, arena: &Arena, mi: usize, name: &str, te: &TypeExpr, value: ExprId, span: Span, report: bool) -> bool {
        if !report && self.const_array_map[mi].contains_key(name) { return false; }
        let TypeExpr::Array { inner, len } = te else { return false };
        let inner_ty = self.resolve_type_impl(mi, inner, span, None, report);
        let (ve, vspan) = arena.get_expr(value);
        let Expr::ArrayLit(elems) = ve else {
            if report { self.diags.error("E124", vspan, format!("const array '{name}' initializer must be an array literal")); }
            return false;
        };
        let n = match len {
            ArrayLen::Lit(v) => *v,
            ArrayLen::Const(cn) if cn == "_" => elems.len() as u64,
            ArrayLen::Const(cn) => match self.lookup_const_val(mi, cn, span, report) {
                Ok(Some((_, raw, _))) => raw,
                Ok(None) => {
                    if report { self.diags.error("E108", span, format!("unknown array length constant '{cn}'")); }
                    return false;
                }
                Err(()) => return false,
            },
        };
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
            let Some((cv, et)) = self.eval_const(arena, mi, el, report) else {
                if report && self.diags.items.len() == ep {
                    self.diags.error("E124", esp, "const array element must be a compile-time constant");
                }
                return false;
            };
            if !report { continue; }
            match ee {
                Expr::Int(v) => self.check_int_lit_range(*v, false, inner_ty, esp),
                Expr::Unary { op: UnOp::Neg, inner: ui } => if let Expr::Int(v) = arena.get_expr(*ui).0 {
                    self.check_int_lit_range(*v, true, inner_ty, esp);
                },
                _ => {}
            }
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
        if self.types.is_float(ct) { ConstVal::Float(f64::from_bits(raw)) }
        else if self.types.is_signed(ct) { ConstVal::Int((raw as i64) as i128) }
        else { ConstVal::Int(raw as i128) }
    }

    fn cast_const(&self, cv: ConstVal, ty: TyId) -> ConstVal {
        use ConstVal::{Float, Int};
        match *self.types.get(ty) {
            Ty::Bool => Int(i128::from(match cv { Int(v) => v != 0, Float(v) => v != 0.0 })),
            Ty::Float { bits: 32 } => Float(f64::from(match cv { Int(v) => v as f32, Float(v) => v as f32 })),
            Ty::Float { .. } => Float(match cv { Int(v) => v as f64, Float(v) => v }),
            Ty::Int { bits, signed } => {
                // Runtime float casts saturate to 64 bits before narrowing.
                let v = match cv { Int(v) => v, Float(f) if signed => f as i64 as i128, Float(f) => f as u64 as i128 };
                let shift = 128 - bits;
                Int(if signed { v << shift >> shift } else { v & ((1i128 << bits) - 1) })
            }
            _ => cv,
        }
    }

    pub(super) fn eval_const(&mut self, arena: &Arena, mi: usize, id: ExprId, report: bool) -> Option<(ConstVal, TyId)> {
        let (e, span) = arena.get_expr(id);
        match e {
            Expr::Int(v) => Some((ConstVal::Int(*v as i128), self.types.u64_)),
            Expr::Float(f) => Some((ConstVal::Float(*f), self.types.f64_)),
            Expr::Bool(b) => Some((ConstVal::Int(i128::from(*b)), self.types.bool_)),
            Expr::Char(c) => Some((ConstVal::Int(*c as i128), self.types.u8_)),
            Expr::Ident(n) => {
                let (ct, raw, _) = self.lookup_const_val(mi, n, span, report).ok()??;
                Some((self.const_val_of(ct, raw), ct))
            }
            Expr::Field { base, name } => self.eval_const_field(arena, mi, *base, name, span, report),
            Expr::Call { callee, type_args, args } if type_args.is_empty() && (args.len() == 1 || args.len() == 2) => {
                let (Expr::Ident(n), _) = arena.get_expr(*callee) else { return None };
                if args.len() == 1 && (n == "sizeof" || n == "alignof") && args[0].name.is_none() {
                    let ty = self.eval_const_type(arena, mi, args[0].value, report)?;
                    let l = self.types.layout(ty);
                    return Some((ConstVal::Int((if n == "sizeof" { l.size } else { l.align }) as i128), self.types.u64_));
                }
                if args.len() == 2 && n == "umulh" && args[0].name.is_none() && args[1].name.is_none() {
                    let (ConstVal::Int(a), at) = self.eval_const(arena, mi, args[0].value, report)? else { return None };
                    let (ConstVal::Int(b), bt) = self.eval_const(arena, mi, args[1].value, report)? else { return None };
                    if self.types.is_int(at) && !self.types.is_signed(at) && self.types.is_int(bt) && !self.types.is_signed(bt) {
                        let hi = ((u128::from(a as u64) * u128::from(b as u64)) >> 64) as u64;
                        return Some((ConstVal::Int(i128::from(hi)), self.types.u64_));
                    }
                }
                None
            }
            Expr::Cast { ty, inner } => {
                let (cv, _) = self.eval_const(arena, mi, *inner, report)?;
                let tt = self.resolve_type_impl(mi, ty, span, None, report);
                if tt == self.types.error { return None; }
                if self.const_disallowed_ty(tt) {
                    if report { self.diags.error("E116", span, "cannot cast to non-scalar type in constant expression"); }
                    return None;
                }
                Some((self.cast_const(cv, tt), tt))
            }
            Expr::Unary { op, inner } => {
                let (cv, mut ty) = self.eval_const(arena, mi, *inner, report)?;
                let value = match (op, cv) {
                    (UnOp::Neg, ConstVal::Int(v)) => {
                        if matches!(arena.get_expr(*inner).0, Expr::Int(_)) { ty = self.types.i64_; }
                        ConstVal::Int(v.wrapping_neg())
                    }
                    (UnOp::Neg, ConstVal::Float(f)) => ConstVal::Float(-f),
                    (UnOp::BitNot, ConstVal::Int(v)) => ConstVal::Int(!v),
                    (UnOp::Not, ConstVal::Int(v)) => return Some((ConstVal::Int(i128::from(v == 0)), self.types.bool_)),
                    _ => return None,
                };
                Some((self.cast_const(value, ty), ty))
            }
            Expr::Binary { op, lhs, rhs } => {
                let (lv, lt) = self.eval_const(arena, mi, *lhs, report)?;
                let (rv, rt) = self.eval_const(arena, mi, *rhs, report)?;
                let ty = if matches!(op, BinOp::Shl | BinOp::Shr) || matches!(arena.get_expr(*rhs).0, Expr::Int(_)) { lt }
                    else if matches!(arena.get_expr(*lhs).0, Expr::Int(_)) { rt }
                    else { self.unify_ty(lt, rt) };
                self.eval_const_bin(*op, lv, rv, ty)
            }
            _ => None,
        }
    }

    fn eval_const_type(&mut self, arena: &Arena, mi: usize, id: ExprId, report: bool) -> Option<TyId> {
        let (e, span) = arena.get_expr(id);
        match e {
            Expr::Ident(n) => self.resolve_unqual_type(mi, n, span, report).ok().flatten(),
            Expr::Field { base, name } => {
                let (Expr::Ident(m), _) = arena.get_expr(*base) else { return None };
                let tmi = self.lookup_module(mi, m)?;
                if !self.check_privacy(mi, tmi, name, span, report) { return None; }
                self.resolve_local_type(tmi, name)
            }
            _ => None,
        }
    }

    fn const_array_len(&self, mi: usize, name: &str) -> Option<(ConstVal, TyId)> {
        let &idx = self.const_array_map[mi].get(name)?;
        if let Ty::Array { len, .. } = *self.types.get(self.const_arrays[idx as usize].ty) {
            Some((ConstVal::Int(len as i128), self.types.u64_))
        } else { None }
    }

    fn eval_const_field(&mut self, arena: &Arena, mi: usize, base: ExprId, name: &str, span: Span, report: bool) -> Option<(ConstVal, TyId)> {
        if (name == "size" || name == "align") && let Some(ty) = self.eval_const_type(arena, mi, base, report) {
            let l = self.types.layout(ty);
            return Some((ConstVal::Int((if name == "size" { l.size } else { l.align }) as i128), self.types.u64_));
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
                    return Some((ConstVal::Int(idx as i128), self.types.intern(Ty::Enum(eid))));
                }
                let tmi = self.lookup_module(mi, bn)?;
                let &(ct, raw, is_priv) = self.consts[tmi].get(name)?;
                if is_priv && !self.check_privacy(mi, tmi, name, span, report) { return None; }
                Some((self.const_val_of(ct, raw), ct))
            }
            Expr::Field { base: mb, name: en } => {
                let (Expr::Ident(m), _) = arena.get_expr(*mb) else { return None };
                let tmi = self.lookup_module(mi, m)?;
                if !self.check_privacy(mi, tmi, en, span, report) { return None; }
                if name == "len" && let Some(v) = self.const_array_len(tmi, en) { return Some(v); }
                let &eid = self.enum_map[tmi].get(en)?;
                let idx = self.types.enums[eid.0 as usize].variant_index(name)?;
                if !self.types.enums[eid.0 as usize].variants[idx].fields.is_empty() {
                    if report { self.diags.error("E116", span, format!("payload enum variant '{name}' cannot be used in a constant expression")); }
                    return None;
                }
                Some((ConstVal::Int(idx as i128), self.types.intern(Ty::Enum(eid))))
            }
            _ => None,
        }
    }

    pub(super) fn check_asm_u32_call(&mut self, ctx: &mut super::fx::FnCtx, call: &super::call::CallSite<'_>) -> TyId {
        ctx.used_effects = ctx.used_effects.union(Effects::MMIO);
        self.check_arity(ctx, "asm_u32", 1, call.args.len(), call.span);
        if let Some(a0) = call.args.first() {
            let sp = call.arena.get_expr(a0.value).1;
            let prev_d = self.diags.items.len();
            let at = self.check_expr(call.arena, ctx, a0.value, Some(self.types.u32_));
            self.check_compat_expr(ctx, a0.value, at, self.types.u32_, sp);
            let is_local = self.expr_uses_local_or_implicit(call.arena, ctx, a0.value);
            let mut word = 0u32;
            match (!is_local).then(|| self.eval_const(call.arena, ctx.module, a0.value, false)).flatten() {
                Some((ConstVal::Int(v), _)) if (0..=u32::MAX as i128).contains(&v) => word = v as u32,
                Some((ConstVal::Int(v), _)) if ctx.report && self.diags.items.len() == prev_d => {
                    self.diags.error("E116", sp, format!("asm_u32 instruction {v} out of range for 'word'"));
                }
                Some((ConstVal::Int(_), _)) => {}
                _ if ctx.report => self.diags.error("E124", sp, "asm_u32 argument must be a compile-time constant 'word'"),
                _ => {}
            }
            if ctx.report { self.expr_res.insert(call.id, ExprRes::Builtin(Builtin::AsmU32(word))); }
        }
        self.types.void
    }

    fn expr_uses_local_or_implicit(&self, arena: &Arena, ctx: &super::fx::FnCtx, id: ExprId) -> bool {
        match arena.get_expr(id).0 {
            Expr::Ident(n) => ctx.lookup(n).is_some() || self.lookup_implicit_field(ctx, n).is_some(),
            Expr::Unary { inner, .. } | Expr::Cast { inner, .. } | Expr::Try(inner)
            | Expr::AddrOf(inner) | Expr::Deref(inner) => self.expr_uses_local_or_implicit(arena, ctx, *inner),
            Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } => {
                self.expr_uses_local_or_implicit(arena, ctx, *lhs) || self.expr_uses_local_or_implicit(arena, ctx, *rhs)
            }
            Expr::Field { base, .. } => self.expr_uses_local_or_implicit(arena, ctx, *base),
            Expr::Call { args, .. } => args.iter().any(|a| self.expr_uses_local_or_implicit(arena, ctx, a.value)),
            _ => false,
        }
    }

    pub(super) fn check_extern_contracts(&mut self, arena: &mut Arena, ctx: &mut super::fx::FnCtx, report: bool) {
        for ei in 0..self.externs.len() {
            if self.externs[ei].reqs.is_empty() && self.externs[ei].ens.is_empty() { continue; }
            let reqs = std::mem::take(&mut self.externs[ei].reqs);
            let ens = std::mem::take(&mut self.externs[ei].ens);
            let (mi, ret) = (self.externs[ei].module, self.externs[ei].ret);
            ctx.reset(None, mi, None, report);
            for (pn, pt) in &self.externs[ei].params { ctx.define(pn, *pt); }
            for &r in &reqs { self.check_cond(arena, ctx, r, None, None); }
            if !ens.is_empty() && ret != self.types.void { ctx.define("ret", ret); }
            for &e in &ens { self.check_cond(arena, ctx, e, None, None); }
            (self.externs[ei].reqs, self.externs[ei].ens) = (reqs, ens);
            self.flush_pending_mono(arena);
        }
    }

    pub(super) fn check_global_init(&mut self, arena: &Arena, ctx: &mut super::fx::FnCtx, gi: usize, report: bool) -> bool {
        let Some(init) = self.globals[gi].init else { return false };
        let (mi, inferred, gty, sp) = (self.globals[gi].module, self.global_inferred[gi], self.globals[gi].ty, self.globals[gi].span);
        ctx.reset(None, mi, None, report);
        let vt = self.check_expr(arena, ctx, init, (!inferred).then_some(gty));
        if inferred {
            if vt != self.types.error && vt != self.types.void && vt != gty {
                self.globals[gi].ty = vt;
                return true;
            }
        } else {
            self.check_compat_expr(ctx, init, vt, gty, sp);
        }
        if report {
            let bad = Effects(ctx.used_effects.0 & Effects::ENFORCED.0);
            if !bad.is_empty() { self.diags.error("E105", sp, format!("global '{}' initializer performs disallowed effect(s): {}", self.globals[gi].name, bad.format())); }
            if self.freestanding && (ctx.called_extern || (ctx.used_effects.0 & super::safety_util::FS_FORBID.0) != 0) {
                self.diags.error("E135", sp, format!("global '{}' initializer is disallowed in --freestanding mode", self.globals[gi].name));
            }
        }
        false
    }

    fn eval_const_bin(&self, op: BinOp, lv: ConstVal, rv: ConstVal, ty: TyId) -> Option<(ConstVal, TyId)> {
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
            (ConstVal::Float(a), ConstVal::Float(b)) => Some(match op {
                BinOp::Add => (ConstVal::Float(a + b), self.types.f64_), BinOp::Sub => (ConstVal::Float(a - b), self.types.f64_),
                BinOp::Mul => (ConstVal::Float(a * b), self.types.f64_), BinOp::Div => (ConstVal::Float(a / b), self.types.f64_),
                BinOp::Eq => (ConstVal::Int(i128::from(a == b)), self.types.bool_), BinOp::Ne => (ConstVal::Int(i128::from(a != b)), self.types.bool_),
                BinOp::Lt => (ConstVal::Int(i128::from(a < b)), self.types.bool_), BinOp::Le => (ConstVal::Int(i128::from(a <= b)), self.types.bool_),
                BinOp::Gt => (ConstVal::Int(i128::from(a > b)), self.types.bool_), BinOp::Ge => (ConstVal::Int(i128::from(a >= b)), self.types.bool_),
                _ => return None,
            }),
            _ => None,
        }
    }
}
