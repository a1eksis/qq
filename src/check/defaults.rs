use super::collect::Checker;
use super::fx::*;
use super::sigs::fmt_type_expr;
use super::*;

pub(super) fn extract_param_defaults(f: &FnDecl) -> Vec<Option<ExprId>> {
    if f.params.iter().any(|p| p.default.is_some()) {
        f.params.iter().map(|p| p.default).collect()
    } else {
        Vec::new()
    }
}

// The template has no resolved names yet. The concrete pass checks each name.
fn type_parts(arena: &Arena, id: ExprId, leaf: &impl Fn(&Expr) -> bool) -> bool {
    match arena.get_expr(id).0 {
        Expr::Deref(inner) => type_parts(arena, *inner, leaf),
        Expr::StructLit { ty: Some(TypeExpr::Tuple(marker)), fields } if marker.is_empty() && fields.len() > 1 =>
            fields.iter().all(|f| type_parts(arena, f.value, leaf)),
        expr => leaf(expr),
    }
}

// Reject executable defaults even when the template is never instantiated.
fn const_template(arena: &Arena, id: ExprId) -> bool {
    match arena.get_expr(id).0 {
        Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Char(_) | Expr::Str(_) | Expr::None
        | Expr::DotIdent(_) | Expr::Ident(_) => true,
        Expr::Field { base, name } if super::reflect::is_any_type_prop(name)
            && matches!(arena.get_expr(*base).0, Expr::Deref(_) | Expr::StructLit { .. }) =>
            type_parts(arena, *base, &|e| match e {
                Expr::Ident(_) => true,
                Expr::Field { base, .. } | Expr::GenericRef { base, .. } => const_template(arena, *base),
                _ => false,
            }),
        Expr::Unary { inner, .. } | Expr::Cast { inner, .. } | Expr::Field { base: inner, .. }
        | Expr::GenericRef { base: inner, .. } => const_template(arena, *inner),
        Expr::Binary { lhs, rhs, .. } => const_template(arena, *lhs) && const_template(arena, *rhs),
        Expr::Call { callee, args, .. } if args.len() == 1 => {
            matches!(arena.get_expr(*callee).0, Expr::Ident(n) if n == "sizeof" || n == "alignof")
        }
        _ => false,
    }
}

impl Checker<'_> {
    pub(super) fn validate_fn_decl_defaults(&mut self, arena: &Arena, f: &FnDecl) {
        let template = !f.type_params.is_empty() || !f.recv_type_params.is_empty();
        let mut seen_default = false;
        for p in &f.params {
            if let Some(id) = p.default {
                if template && !const_template(arena, id) {
                    self.diags.error("E108", arena.get_expr(id).1, "default parameter value must be a compile-time constant");
                }
                seen_default = true;
            } else if seen_default {
                self.diags.error(
                    "E108",
                    p.span,
                    format!("parameter '{}' without default cannot follow parameter with default", p.name),
                );
            }
        }
    }

    pub(super) fn check_fn_defaults(&mut self, arena: &Arena, fi: usize, report: bool) {
        let (fid, mi) = (self.fns[fi].id, self.fns[fi].module);
        let n = self.fns[fi].defaults.len();
        let mut dctx = FnCtx::default();
        dctx.reset(None, mi, None, report);
        if let Some(s) = self.fn_type_subst.get(&fid) {
            dctx.type_subst.clone_from(s);
        }
        for pi in 0..n {
            let Some(def_id) = self.fns[fi].defaults[pi] else { continue };
            let pt = self.fns[fi].params[pi].1;
            let sp = arena.get_expr(def_id).1;
            dctx.used_effects = Effects::EMPTY;
            if !self.is_const_default_expr(arena, &dctx, def_id, pt) {
                if report {
                    self.diags.error("E108", sp, "default parameter value must be a compile-time constant");
                }
                continue;
            }
            let dt = self.check_expr(arena, &mut dctx, def_id, Some(pt));
            let null_ptr_default = matches!(arena.get_expr(def_id).0, Expr::Cast { inner, .. }
                if matches!(arena.get_expr(*inner).0, Expr::Int(0)))
                && matches!(self.types.get(pt), Ty::Ptr { .. })
                && (self.fns[fi].declared_effects.0 & Effects::MEM.0 != 0);
            let mut enforced = dctx.used_effects.0 & Effects::ENFORCED.0;
            if null_ptr_default { enforced &= !Effects::MEM.0; }
            if report && enforced != 0 {
                self.diags.error("E108", sp, "default parameter value must be a compile-time constant");
            } else {
                self.check_compat_expr(arena, &dctx, def_id, dt, pt, sp);
            }
        }
    }

    pub(super) fn check_fn_pos_arity(&mut self, fid: FnId, want: usize, got: usize, span: Span) {
        if got == want { return; }
        let s = &self.fns[fid.0 as usize];
        if got < want && (got..want).all(|i| s.default_of(i).is_some()) { return; }
        let label = s.display_name(&self.types);
        let min_req = (0..want).filter(|&i| s.default_of(i).is_none()).count();
        let msg = if got < want && min_req < want {
            format!("'{label}' expects at least {min_req} argument(s), got {got}")
        } else {
            format!("'{label}' expects {want} argument(s), got {got}")
        };
        self.diags.error("E111", span, msg);
    }

    pub(super) fn check_missing_fn_args(&mut self, fid: FnId, used: &[bool], span: Span) {
        let s = &self.fns[fid.0 as usize];
        for (i, &u) in used.iter().enumerate() {
            if !u && s.default_of(i).is_none() {
                let pname = super::FnSig::param_name(&s.params[i].0);
                let label = s.display_name(&self.types);
                self.diags.error("E111", span, format!("missing required argument '{pname}' in call to '{label}'"));
            }
        }
    }

    // A named constant array may supply its shape without being a by-value default.
    fn const_shape_value(&self, arena: &Arena, ctx: &FnCtx, id: ExprId) -> bool {
        self.is_const_default_expr(arena, ctx, id, NO_TY) || self.is_const_array_expr(arena, ctx, id)
    }

    fn is_const_default_expr(&self, arena: &Arena, ctx: &FnCtx, id: ExprId, exp_ty: TyId) -> bool {
        let mi = ctx.module;
        match arena.get_expr(id).0 {
            Expr::Int(_) | Expr::Float(_) | Expr::Bool(_) | Expr::Char(_) | Expr::Str(_) | Expr::None => true,
            Expr::Unary { op: UnOp::Neg | UnOp::Not | UnOp::BitNot, inner } => {
                self.is_const_default_expr(arena, ctx, *inner, exp_ty)
            }
            Expr::Binary { lhs, rhs, .. } => {
                self.is_const_default_expr(arena, ctx, *lhs, NO_TY)
                    && self.is_const_default_expr(arena, ctx, *rhs, NO_TY)
            }
            Expr::Cast { inner, .. } => self.is_const_default_expr(arena, ctx, *inner, NO_TY),
            Expr::Ident(n) => self.consts[mi].contains_key(n)
                || matches!(self.find_imported_mod_ro(mi, n, Self::has_const), Ok(Some(_))),
            Expr::DotIdent(vname) => {
                let exp_in = (exp_ty != NO_TY).then(|| self.types.unwrap_opts(exp_ty));
                self.resolve_dot_variant(mi, vname, exp_in)
                    .is_some_and(|(eid, vi)| self.types.enums[eid.0 as usize].variants[vi].fields.is_empty())
            }
            Expr::Field { base, name } => self.is_const_default_field(arena, ctx, *base, name),
            Expr::Call { callee, args, .. } if args.len() == 1 => {
                matches!(arena.get_expr(*callee).0, Expr::Ident(n) if n == "sizeof" || n == "alignof")
                    && (self.is_const_type_node(arena, mi, args[0].value, &ctx.type_subst)
                        || self.const_shape_value(arena, ctx, args[0].value))
            }
            _ => false,
        }
    }

    pub(super) fn is_const_type_node(&self, arena: &Arena, mi: usize, id: ExprId, subst: &FxMap<String, TyId>) -> bool {
        type_parts(arena, id, &|expr| match expr {
            Expr::Ident(n) => {
                subst.contains_key(n)
                    || self.types.scalar_by_name(n).is_some()
                    || self.has_type(mi, n)
                    || matches!(self.find_imported_mod_ro(mi, n, Self::has_type), Ok(Some(_)))
                    || self.resolve_prelude_mod(mi, n, Self::has_type).is_some()
            }
            Expr::Field { base, name } => {
                matches!(arena.get_expr(*base).0, Expr::Ident(m) if self.lookup_member_mod(mi, m, name).is_some_and(|tmi| self.has_type(tmi, name)))
            }
            Expr::GenericRef { base, .. } => match arena.get_expr(*base).0 {
                Expr::Ident(n) => {
                    self.has_generic_type(mi, n)
                        || matches!(self.find_imported_mod_ro(mi, n, Self::has_generic_type), Ok(Some(_)))
                        || self.resolve_prelude_mod(mi, n, Self::has_generic_type).is_some()
                }
                Expr::Field { base: mb, name } => {
                    matches!(arena.get_expr(*mb).0, Expr::Ident(m) if self.lookup_member_mod(mi, m, name).is_some_and(|tmi| self.has_generic_type(tmi, name)))
                }
                _ => false,
            },
            _ => false,
        })
    }

    fn enum_unit_variant(&self, eid: EnumId, name: &str) -> bool {
        self.types.enums[eid.0 as usize]
            .variant_index(name)
            .is_some_and(|vi| self.types.enums[eid.0 as usize].variants[vi].fields.is_empty())
    }

    fn is_const_default_field(&self, arena: &Arena, ctx: &FnCtx, base: ExprId, name: &str) -> bool {
        let mi = ctx.module;
        if super::reflect::is_any_type_prop(name) && self.is_const_type_node(arena, mi, base, &ctx.type_subst) {
            return true;
        }
        if matches!(name, "len" | "size" | "align") && self.const_shape_value(arena, ctx, base) {
            return true;
        }
        match arena.get_expr(base).0 {
            Expr::Ident(bn) => {
                if let Some(&eid) = self.enum_map[mi].get(bn) && self.enum_unit_variant(eid, name) {
                    return true;
                }
                if let Ok(Some(tmi)) = self.find_imported_mod_ro(mi, bn, Self::has_enum)
                    && let Some(&eid) = self.enum_map[tmi].get(bn)
                    && self.enum_unit_variant(eid, name)
                {
                    return true;
                }
                self.lookup_member_mod(mi, bn, name).is_some_and(|tmi| self.consts[tmi].contains_key(name))
            }
            Expr::Field { base: mb, name: en } => {
                let Expr::Ident(m) = arena.get_expr(*mb).0 else { return false };
                let Some(tmi) = self.lookup_member_mod(mi, m, en) else { return false };
                self.enum_map[tmi].get(en).is_some_and(|&eid| self.enum_unit_variant(eid, name))
            }
            Expr::GenericRef { base: gb, .. } => {
                let target = match arena.get_expr(*gb).0 {
                    Expr::Ident(en) => self.generic_enums[mi].get(en).or_else(|| {
                        self.find_imported_mod_ro(mi, en, Self::has_generic_enum)
                            .ok()
                            .flatten()
                            .and_then(|tmi| self.generic_enums[tmi].get(en))
                    }),
                    Expr::Field { base: mb, name: en } => match arena.get_expr(*mb).0 {
                        Expr::Ident(m) => self.lookup_member_mod(mi, m, en).and_then(|tmi| self.generic_enums[tmi].get(en)),
                        _ => None,
                    },
                    _ => None,
                };
                target.is_some_and(|ge| ge.variants.iter().any(|v| v.name == name && v.fields.is_empty()))
            }
            _ => false,
        }
    }
}

pub(super) fn fmt_default_expr(arena: &Arena, id: ExprId, sm: Option<&SourceMap>) -> String {
    let sp = arena.get_expr(id).1;
    if let Some(sm) = sm
        && let Some(f) = sm.files.get(sp.file.0 as usize)
        && let Some(txt) = f.src.get(sp.start as usize..(sp.end as usize).min(f.src.len()))
    {
        let t = txt.trim();
        if !t.is_empty() { return t.to_string(); }
    }
    fmt_const_expr_ast(arena, id)
}

// Match signature display in qq. Preserve valid UTF-8, escape other bytes individually.
fn fmt_literal(bytes: &[u8], quote: char) -> String {
    let mut s = String::with_capacity(bytes.len() + 2);
    s.push(quote);
    let text = std::str::from_utf8(bytes);
    let emit = |c: char| match c {
        '\n' => s.push_str("\\n"), '\r' => s.push_str("\\r"), '\t' => s.push_str("\\t"),
        c if c == quote || c == '\\' => { s.push('\\'); s.push(c); }
        ' '..='~' => s.push(c),
        c if !c.is_ascii() && text.is_ok() => s.push(c),
        _ => s.push_str(&format!("\\x{:02x}", c as u32)),
    };
    match text {
        Ok(v) => v.chars().for_each(emit),
        Err(_) => bytes.iter().copied().map(char::from).for_each(emit),
    }
    s.push(quote);
    s
}

pub(super) fn fmt_const_expr_ast(arena: &Arena, id: ExprId) -> String {
    let operand = |e| {
        let v = fmt_const_expr_ast(arena, e);
        if matches!(arena.get_expr(e).0, Expr::Binary { .. }) { format!("({v})") } else { v }
    };
    match arena.get_expr(id).0 {
        Expr::Int(v) => v.to_string(),
        Expr::Float(f) => format!("{f:?}"),
        Expr::Bool(b) => if *b { "true" } else { "false" }.into(),
        Expr::Char(c) => fmt_literal(&[*c], '\''),
        Expr::Str(bs) => fmt_literal(bs, '"'),
        Expr::None => "none".into(),
        Expr::Ident(n) => n.clone(),
        Expr::DotIdent(n) => format!(".{n}"),
        Expr::Field { base, name } => {
            let b = fmt_const_expr_ast(arena, *base);
            if matches!(arena.get_expr(*base).0, Expr::Deref(_)) { format!("({b}).{name}") } else { format!("{b}.{name}") }
        }
        Expr::Deref(inner) => format!("*{}", operand(*inner)),
        Expr::StructLit { ty: Some(TypeExpr::Tuple(marker)), fields } if marker.is_empty() && fields.len() > 1 => {
            let args = fields.iter().map(|f| fmt_const_expr_ast(arena, f.value)).collect::<Vec<_>>().join(", ");
            format!("({args})")
        }
        Expr::GenericRef { base, type_args } => {
            let args = type_args.iter().map(|t| fmt_type_expr(arena, t)).collect::<Vec<_>>().join(", ");
            format!("{}<{args}>", fmt_const_expr_ast(arena, *base))
        }
        Expr::Unary { op, inner } => {
            let p = match op { UnOp::Neg => "-", UnOp::Not => "!", UnOp::BitNot => "~" };
            let arg = operand(*inner);
            if p == "-" && arg.starts_with('-') { format!("-({arg})") } else { format!("{p}{arg}") }
        }
        Expr::Binary { op, lhs, rhs } => {
            let o = match op {
                BinOp::Add => "+", BinOp::Sub => "-", BinOp::Mul => "*", BinOp::Div => "/", BinOp::Rem => "%",
                BinOp::And => "&", BinOp::Or => "|", BinOp::Xor => "^", BinOp::Shl => "<<", BinOp::Shr => ">>",
                BinOp::Eq => "==", BinOp::Ne => "!=", BinOp::Lt => "<", BinOp::Le => "<=", BinOp::Gt => ">",
                BinOp::Ge => ">=", BinOp::LogAnd => "&&", BinOp::LogOr => "||",
            };
            format!("{} {o} {}", operand(*lhs), operand(*rhs))
        }
        Expr::Cast { ty, inner } => format!("({} as {})", operand(*inner), fmt_type_expr(arena, ty)),
        Expr::Call { callee, args, .. } => {
            let a = args.iter().map(|x| fmt_const_expr_ast(arena, x.value)).collect::<Vec<_>>().join(", ");
            format!("{}({a})", fmt_const_expr_ast(arena, *callee))
        }
        _ => "...".into(),
    }
}
