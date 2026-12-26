use super::collect::Checker;
use super::fx::{ConstVal, FxMap};
use super::*;

pub(super) fn parse_rf_ty(name: &str) -> Option<TyId> {
    name.strip_prefix("__rf$")?.parse::<u32>().ok().map(TyId)
}

pub(super) enum PropSite { Const, Concrete, Reflected }

impl PropSite {
    pub fn of(arena: &Arena, base: ExprId, subst: &FxMap<String, TyId>) -> Self {
        match arena.get_expr(base).0 {
            Expr::Ident(n) if subst.contains_key(n) || parse_rf_ty(n).is_some() => Self::Reflected,
            _ => Self::Concrete,
        }
    }
}

pub(crate) fn is_any_type_prop(prop: &str) -> bool {
    matches!(prop, "name" | "kind" | "field_count" | "variant_count" | "is_plain_enum" | "is_signed" | "is_pointer" |
        "is_int" | "is_float" | "size" | "align" | "has_close" | "type_id")
}

#[derive(Clone, Copy)]
pub(super) enum Member {
    Field { ty: TyId, offset: u64 },
    Variant { ty: TyId, fields: u64 },
}

#[derive(Clone)]
pub(super) struct FieldBind {
    pub var: String,
    pub idx_var: Option<String>,
    pub fname: String,
    pub member: Member,
    pub fidx: u64,
    pub scope_len: usize,
}

impl FieldBind {
    pub fn kind(&self) -> &'static str {
        match self.member { Member::Variant { .. } => "variant", Member::Field { .. } => "field" }
    }
}

#[derive(Clone)]
pub(super) enum CtVal {
    Bool(bool),
    Int(u64),
    Str(Vec<u8>),
}

pub(super) struct ExpCtx<'a> {
    pub mi: usize,
    pub subst: &'a FxMap<String, TyId>,
    pub scope: Vec<String>,
    pub fenv: Vec<FieldBind>,
    pub brk_flag: Option<String>,
    pub gen_id: u32,
    pub ce_shadowed: bool,
}

impl ExpCtx<'_> {
    fn prop_site(&self, arena: &Arena, base: ExprId) -> PropSite {
        if let Expr::Field { base: f, name } = arena.get_expr(base).0 && name == "type"
            && let Expr::Ident(s) = arena.get_expr(*f).0 && self.find_field(s).is_some() {
            return PropSite::Reflected;
        }
        PropSite::of(arena, base, self.subst)
    }
    pub fn in_scope(&self, name: &str) -> bool { self.scope.iter().any(|s| s == name) }
    pub fn find_field(&self, name: &str) -> Option<&FieldBind> {
        let fb = self.fenv.iter().rev().find(|b| b.var == name)?;
        (!self.scope[fb.scope_len..].iter().any(|s| s == name)).then_some(fb)
    }
    pub fn find_idx(&self, name: &str) -> Option<u64> {
        let fb = self.fenv.iter().rev().find(|b| b.idx_var.as_deref() == Some(name))?;
        (!self.scope[fb.scope_len..].iter().any(|s| s == name)).then_some(fb.fidx)
    }
    pub fn fresh(&mut self, pfx: &str) -> String { let id = self.gen_id; self.gen_id += 1; format!("{pfx}{id}") }
}

fn expr_mentions_reflect(arena: &Arena, id: ExprId, is_type: &impl Fn(ExprId) -> bool) -> bool {
    let expr = |e| expr_mentions_reflect(arena, e, is_type);
    let block = |b: &[StmtId]| stmts_need_reflect(arena, b, is_type);
    match arena.get_expr(id).0 {
        Expr::Field { base, name } => ((matches!(name.as_str(), "fields" | "variants") || is_any_type_prop(name)) && is_type(*base)) || expr(*base),
        Expr::Unary { inner, .. } | Expr::Deref(inner) | Expr::AddrOf(inner) | Expr::Cast { inner, .. } | Expr::Try(inner) => expr(*inner),
        Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } | Expr::Index { base: lhs, idx: rhs, .. } => expr(*lhs) || expr(*rhs),
        Expr::ChainedCmp { vals, .. } | Expr::ArrayLit(vals) => vals.iter().copied().any(expr),
        Expr::InList { val, items } => expr(*val) || items.iter().copied().any(expr),
        Expr::Call { callee, args, .. } => expr(*callee) || args.iter().any(|a| expr(a.value)),
        Expr::Slice { base, start, end } => expr(*base) || start.is_some_and(expr) || end.is_some_and(expr),
        Expr::StructLit { fields, .. } => fields.iter().any(|f| expr(f.value)),
        Expr::FStr(ps) => ps.iter().any(|p| matches!(p, FPart::Expr(e, _) if expr(*e))),
        Expr::IfExpr { cond, then_body, elifs, else_body, .. } => expr(*cond) || block(then_body)
            || elifs.iter().any(|(_, c, b)| expr(*c) || block(b)) || block(else_body),
        Expr::MatchExpr { scrut, arms } => expr(*scrut) || arms.iter().any(|a| block(&a.body)),
        Expr::Trust { body, .. } | Expr::Lambda { body, .. } => block(body),
        Expr::Catch { inner, arms, .. } => expr(*inner) || arms.iter().any(|a| block(&a.body)),
        Expr::GenericRef { base, .. } => expr(*base),
        _ => false,
    }
}

pub(super) fn stmts_need_reflect(arena: &Arena, stmts: &[StmtId], is_type: &impl Fn(ExprId) -> bool) -> bool {
    let expr = |e| expr_mentions_reflect(arena, e, is_type);
    let block = |b: &[StmtId]| stmts_need_reflect(arena, b, is_type);
    stmts.iter().any(|&sid| arena.fail_payloads.get(&sid).is_some_and(|&e| expr(e)) || match arena.get_stmt(sid).0 {
        Stmt::ForIter { iter, filter, body, .. } => expr(*iter) || filter.is_some_and(expr) || block(body),
        Stmt::If { cond, then_body, elifs, else_body, .. } => expr(*cond) || block(then_body)
            || elifs.iter().any(|(_, c, b)| expr(*c) || block(b)) || block(else_body),
        Stmt::Match { scrut, arms } => expr(*scrut) || arms.iter().any(|a| block(&a.body)),
        Stmt::While { cond, body, .. } => expr(*cond) || block(body),
        Stmt::ForRange { start, end, filter, body, .. } =>
            expr(*start) || expr(*end) || filter.is_some_and(expr) || block(body),
        Stmt::Defer(b) | Stmt::Trust { body: b, .. } => block(b),
        Stmt::Assign { target, value, .. } => expr(*target) || expr(*value),
        Stmt::DeclVar { value, .. } => value.is_some_and(expr),
        Stmt::Expr(e) | Stmt::With(e) | Stmt::UseBind { value: e, .. } | Stmt::Unpack { value: e, .. } | Stmt::IncDec { target: e, .. } => expr(*e),
        Stmt::Return(v) => v.is_some_and(expr),
        Stmt::Guard { cond, action } => expr(*cond) || matches!(action, GuardAction::Return(Some(e)) if expr(*e)),
        Stmt::Fail(_) | Stmt::Break | Stmt::Continue => false,
    })
}

fn expr_depth0_ctrl(arena: &Arena, id: ExprId) -> (bool, bool) {
    let (mut brk, mut cont) = (false, false);
    match arena.get_expr(id).0 {
        Expr::IfExpr { cond, then_body, elifs, else_body, .. } => {
            let (hb, hc) = expr_depth0_ctrl(arena, *cond); brk |= hb; cont |= hc;
            let (hb, hc) = depth0_ctrl(arena, then_body); brk |= hb; cont |= hc;
            for (_, c, b) in elifs {
                let (hb, hc) = expr_depth0_ctrl(arena, *c); brk |= hb; cont |= hc;
                let (hb, hc) = depth0_ctrl(arena, b); brk |= hb; cont |= hc;
            }
            let (hb, hc) = depth0_ctrl(arena, else_body); brk |= hb; cont |= hc;
        }
        Expr::MatchExpr { scrut, arms } => {
            let (hb, hc) = expr_depth0_ctrl(arena, *scrut); brk |= hb; cont |= hc;
            for a in arms { let (hb, hc) = depth0_ctrl(arena, &a.body); brk |= hb; cont |= hc; }
        }
        Expr::Catch { inner, arms, .. } => {
            let (hb, hc) = expr_depth0_ctrl(arena, *inner); brk |= hb; cont |= hc;
            for a in arms { let (hb, hc) = depth0_ctrl(arena, &a.body); brk |= hb; cont |= hc; }
        }
        Expr::Trust { body, .. } => { let (hb, hc) = depth0_ctrl(arena, body); brk |= hb; cont |= hc; }
        Expr::Unary { inner, .. } | Expr::Deref(inner) | Expr::AddrOf(inner) | Expr::Cast { inner, .. } | Expr::Try(inner) | Expr::Field { base: inner, .. } | Expr::GenericRef { base: inner, .. } => {
            return expr_depth0_ctrl(arena, *inner);
        }
        Expr::Binary { lhs, rhs, .. } | Expr::Coalesce { lhs, rhs } | Expr::Index { base: lhs, idx: rhs, .. } => {
            let (b1, c1) = expr_depth0_ctrl(arena, *lhs); let (b2, c2) = expr_depth0_ctrl(arena, *rhs);
            return (b1 | b2, c1 | c2);
        }
        Expr::Call { callee, args, .. } => {
            let (hb, hc) = expr_depth0_ctrl(arena, *callee); brk |= hb; cont |= hc;
            for a in args { let (hb, hc) = expr_depth0_ctrl(arena, a.value); brk |= hb; cont |= hc; }
        }
        Expr::ChainedCmp { vals, .. } | Expr::ArrayLit(vals) => for &e in vals { let (hb, hc) = expr_depth0_ctrl(arena, e); brk |= hb; cont |= hc; },
        Expr::InList { val, items } => {
            let (hb, hc) = expr_depth0_ctrl(arena, *val); brk |= hb; cont |= hc;
            for &e in items { let (hb, hc) = expr_depth0_ctrl(arena, e); brk |= hb; cont |= hc; }
        }
        Expr::Slice { base, start, end } => {
            for e in std::iter::once(*base).chain(*start).chain(*end) { let (hb, hc) = expr_depth0_ctrl(arena, e); brk |= hb; cont |= hc; }
        }
        Expr::StructLit { fields, .. } => for f in fields { let (hb, hc) = expr_depth0_ctrl(arena, f.value); brk |= hb; cont |= hc; },
        Expr::FStr(ps) => for p in ps { if let FPart::Expr(e, _) = p { let (hb, hc) = expr_depth0_ctrl(arena, *e); brk |= hb; cont |= hc; } },
        _ => {}
    }
    (brk, cont)
}

pub(super) fn depth0_ctrl(arena: &Arena, stmts: &[StmtId]) -> (bool, bool) {
    let (mut brk, mut cont) = (false, false);
    for &sid in stmts {
        match arena.get_stmt(sid).0 {
            Stmt::Break => brk = true,
            Stmt::Continue => cont = true,
            // A nested loop takes control only once its body starts.
            Stmt::ForRange { start, end, filter, .. } => {
                for &e in [start, end].into_iter().chain(filter) {
                    let (hb, hc) = expr_depth0_ctrl(arena, e);
                    brk |= hb;
                    cont |= hc;
                }
            }
            Stmt::ForIter { iter, filter, .. } => {
                for &e in std::iter::once(iter).chain(filter) {
                    let (hb, hc) = expr_depth0_ctrl(arena, e);
                    brk |= hb;
                    cont |= hc;
                }
            }
            Stmt::Guard { cond, action } => {
                let (hb, hc) = expr_depth0_ctrl(arena, *cond); brk |= hb; cont |= hc;
                match action {
                    GuardAction::Break => brk = true,
                    GuardAction::Continue => cont = true,
                    GuardAction::Return(Some(e)) => { let (hb, hc) = expr_depth0_ctrl(arena, *e); brk |= hb; cont |= hc; }
                    _ => {}
                }
            }
            Stmt::If { cond, then_body, elifs, else_body, .. } => {
                let (hb, hc) = expr_depth0_ctrl(arena, *cond); brk |= hb; cont |= hc;
                let (hb, hc) = depth0_ctrl(arena, then_body); brk |= hb; cont |= hc;
                for (_, c, b) in elifs {
                    let (hb, hc) = expr_depth0_ctrl(arena, *c); brk |= hb; cont |= hc;
                    let (hb, hc) = depth0_ctrl(arena, b); brk |= hb; cont |= hc;
                }
                let (hb, hc) = depth0_ctrl(arena, else_body); brk |= hb; cont |= hc;
            }
            Stmt::Match { scrut, arms } => {
                let (hb, hc) = expr_depth0_ctrl(arena, *scrut); brk |= hb; cont |= hc;
                for a in arms { let (hb, hc) = depth0_ctrl(arena, &a.body); brk |= hb; cont |= hc; }
            }
            Stmt::Trust { body, .. } => { let (hb, hc) = depth0_ctrl(arena, body); brk |= hb; cont |= hc; }
            Stmt::Assign { target, value, .. } => {
                let (b1, c1) = expr_depth0_ctrl(arena, *target); let (b2, c2) = expr_depth0_ctrl(arena, *value);
                brk |= b1 | b2; cont |= c1 | c2;
            }
            Stmt::While { cond: e, .. } | Stmt::DeclVar { value: Some(e), .. }
            | Stmt::Return(Some(e)) | Stmt::Expr(e) | Stmt::With(e) | Stmt::UseBind { value: e, .. }
            | Stmt::Unpack { value: e, .. } | Stmt::IncDec { target: e, .. } => {
                let (hb, hc) = expr_depth0_ctrl(arena, *e); brk |= hb; cont |= hc;
            }
            _ => {}
        }
    }
    (brk, cont)
}

impl Checker<'_> {
    pub(super) fn member_number(&self, fb: &FieldBind, name: &str) -> Option<u64> {
        match (name, fb.member) {
            ("index", _) => Some(fb.fidx),
            ("field_count", Member::Variant { fields, .. }) => Some(fields),
            ("offset", Member::Field { offset, .. }) => Some(offset),
            ("size", Member::Field { ty, .. }) => Some(self.types.layout(ty).size),
            ("align", Member::Field { ty, .. }) => Some(self.types.layout(ty).align),
            _ => None,
        }
    }

    pub(super) fn intern_const_str(&mut self, bytes: &[u8]) -> u32 {
        if let Some(&idx) = self.const_str_map.get(bytes) { return idx; }
        let idx = self.const_strs.len() as u32;
        let owned = bytes.to_vec();
        self.const_strs.push(owned.clone());
        self.const_str_map.insert(owned, idx);
        idx
    }

    pub(super) fn type_kind_str(&self, ty: TyId) -> &'static str {
        match *self.types.get(ty) {
            Ty::Int { signed: true, .. } => "int", Ty::Int { signed: false, .. } => "uint",
            Ty::Float { .. } => "float", Ty::Bool => "bool", Ty::Void => "void", Ty::Str => "str",
            Ty::Bytes => "bytes", Ty::Slice { .. } => "slice", Ty::Array { .. } => "array",
            Ty::Ptr { .. } => "ptr", Ty::Opt(_) => "opt",
            Ty::Struct(sid) if self.types.owned_invoke(sid).is_some() => "closure",
            Ty::Struct(sid) => if self.types.structs[sid.0 as usize].name.starts_with("__tup$") { "tuple" } else { "struct" },
            Ty::Enum(_) => "enum", Ty::Iface(_) => "iface", Ty::FnPtr { .. } => "fn",
            Ty::Closure { .. } => "closure", Ty::Error => "error",
        }
    }

    pub(super) fn eval_type_prop(&mut self, ty: TyId, prop: &str, site: PropSite, (span, report): (Span, bool)) -> Result<Option<(TyId, ConstVal)>, ()> {
        if ty == self.types.error { return Err(()); }
        if !matches!(site, PropSite::Reflected) && let Ty::Enum(eid) = *self.types.get(ty)
            && self.types.enums[eid.0 as usize].variant_index(prop).is_some() { return Ok(None); }
        if matches!(prop, "size" | "align" | "field_count") && !self.require_value_layout(ty, span, report) { return Err(()); }
        Ok(Some(match prop {
            "type_id" => (self.types.u64_, ConstVal::Int(i128::from(ty.0))),
            "size" => (self.types.u64_, ConstVal::Int(self.types.layout(ty).size as i128)),
            "align" => (self.types.u64_, ConstVal::Int(self.types.layout(ty).align as i128)),
            "has_close" if !matches!(site, PropSite::Const) => (self.types.bool_, ConstVal::Int(i128::from(self.has_close(ty)))),
            "name" => { let s = self.types.display(ty); let idx = self.intern_const_str(s.as_bytes()); (self.types.str_, ConstVal::Str(idx)) }
            "kind" => { let idx = self.intern_const_str(self.type_kind_str(ty).as_bytes()); (self.types.str_, ConstVal::Str(idx)) }
            "field_count" => (self.types.u64_, ConstVal::Int(match self.types.source_record(ty) {
                Some((sid, false)) => self.types.structs[sid.0 as usize].fields.len() as i128,
                _ => 0,
            })),
            "variant_count" => (self.types.u64_, ConstVal::Int(match *self.types.get(ty) { Ty::Enum(eid) => self.types.enums[eid.0 as usize].variants.len() as i128, _ => 0 })),
            "is_plain_enum" => (self.types.bool_, ConstVal::Int(i128::from(matches!(*self.types.get(ty), Ty::Enum(e) if !self.types.enums[e.0 as usize].is_tagged)))),
            "is_signed" => (self.types.bool_, ConstVal::Int(i128::from(matches!(*self.types.get(ty), Ty::Int { signed: true, .. })))),
            "is_pointer" => (self.types.bool_, ConstVal::Int(i128::from(matches!(*self.types.get(ty), Ty::Ptr { .. })))),
            "is_int" => (self.types.bool_, ConstVal::Int(i128::from(self.types.is_int(ty)))),
            "is_float" => (self.types.bool_, ConstVal::Int(i128::from(self.types.is_float(ty)))),
            _ => return Ok(None),
        }))
    }

    pub(super) fn rf_eval_type(&mut self, arena: &Arena, id: ExprId, ec: &ExpCtx, report: bool) -> Option<TyId> {
        let (e, span) = arena.get_expr(id);
        let bound = |n: &str| ec.in_scope(n) || ec.find_field(n).is_some() || ec.find_idx(n).is_some();
        match e {
            Expr::Ident(n) => {
                if let Some(ty) = parse_rf_ty(n) { return Some(ty); }
                if bound(n) { return None; }
                if let Some(&ty) = ec.subst.get(n) { return Some(ty); }
                if self.module_value(ec.mi, n) { return None; }
                self.resolve_unqual_type(ec.mi, n, span, false).ok().flatten()
            }
            Expr::Field { base, name } => {
                if name == "type" && let Expr::Ident(fv) = arena.get_expr(*base).0 && let Some(fb) = ec.find_field(fv)
                    && let Member::Field { ty, .. } = fb.member { return Some(ty); }
                let Expr::Ident(m) = arena.get_expr(*base).0 else { return None };
                if bound(m) || self.module_value(ec.mi, m) { return None; }
                let tmi = self.lookup_member_mod(ec.mi, m, name)?;
                if self.hidden(ec.mi, tmi, name) { return None; }
                self.lookup_user_type(tmi, name)
            }
            Expr::GenericRef { base, type_args } => {
                let (tmi, name) = match arena.get_expr(*base).0 {
                    Expr::Ident(n) if !bound(n) && !self.module_value(ec.mi, n) => {
                        let m = if self.has_generic_type(ec.mi, n) { ec.mi }
                        else if let Ok(Some(m)) = self.find_imported_mod_ro(ec.mi, n, Self::has_generic_type) { m }
                        else { self.resolve_prelude_mod(ec.mi, n, Self::has_generic_type)? };
                        (m, n.clone())
                    }
                    Expr::Field { base: mb, name } => {
                        let Expr::Ident(m) = arena.get_expr(*mb).0 else { return None };
                        if bound(m) || self.module_value(ec.mi, m) { return None; }
                        let tmi = self.lookup_member_mod(ec.mi, m, name)?;
                        if self.hidden(ec.mi, tmi, name) { return None; }
                        (tmi, name.clone())
                    }
                    _ => return None,
                };
                let rargs: Vec<TyId> = type_args.iter().map(|ta| {
                    let expanded = self.rf_expand_te(ta, ec);
                    self.form_type(arena, ec.mi, &expanded, span, Some(ec.subst), report)
                }).collect();
                if rargs.contains(&self.types.error) { return Some(self.types.error); }
                if self.generic_structs[tmi].contains_key(&name) {
                    self.instantiate_struct(arena, tmi, &name, &rargs, span, false).map(|s| self.types.intern(Ty::Struct(s)))
                } else if self.generic_enums[tmi].contains_key(&name) {
                    self.instantiate_enum(arena, tmi, &name, &rargs, span, false).map(|e| self.types.intern(Ty::Enum(e)))
                } else { None }
            }
            _ => self.compound_type_node(arena, id, report, |ck, child| ck.rf_eval_type(arena, child, ec, report)),
        }
    }

    pub(super) fn rf_eval_ct(&mut self, arena: &Arena, id: ExprId, ec: &ExpCtx) -> Option<(CtVal, bool)> {
        let (e, span) = (arena.get_expr(id).0.clone(), arena.get_expr(id).1);
        match e {
            Expr::Bool(b) => Some((CtVal::Bool(b), false)),
            Expr::Int(v) => Some((CtVal::Int(v), false)),
            Expr::Str(b) => Some((CtVal::Str(b), false)),
            Expr::Ident(n) => {
                if let Some(i) = ec.find_idx(&n) { return Some((CtVal::Int(i), true)); }
                if ec.in_scope(&n) || ec.find_field(&n).is_some() { return None; }
                let (ct, raw, _) = self.lookup_const_val(ec.mi, &n, span, false).ok()??;
                Some((self.rf_const_to_ct(ct, raw)?, false))
            }
            Expr::Field { base, name } => {
                if let Expr::Ident(fv) = arena.get_expr(base).0 && let Some(fb) = ec.find_field(fv) {
                    if name == "name" { return Some((CtVal::Str(fb.fname.as_bytes().to_vec()), true)); }
                    return self.member_number(fb, &name).map(|v| (CtVal::Int(v), true));
                }
                if is_any_type_prop(&name) && let Some(ty) = self.rf_eval_type(arena, base, ec, false)
                    && let Some((rty, cv)) = self.eval_type_prop(ty, &name, ec.prop_site(arena, base), (span, false)).ok()?
                {
                    let v = match cv {
                        ConstVal::Int(v) if rty == self.types.bool_ => CtVal::Bool(v != 0),
                        ConstVal::Int(v) => CtVal::Int(u64::try_from(v).ok()?),
                        ConstVal::Str(i) => CtVal::Str(self.const_strs[i as usize].clone()),
                        ConstVal::Float(_) => return None,
                    };
                    return Some((v, true));
                }
                if name == "len" && let Some((CtVal::Str(b), rf)) = self.rf_eval_ct(arena, base, ec) {
                    return Some((CtVal::Int(b.len() as u64), rf));
                }
                if let Expr::Ident(m) = arena.get_expr(base).0 && !ec.in_scope(m) && let Some(tmi) = self.lookup_member_mod(ec.mi, m, &name)
                    && let Some(&(ct, raw, _)) = self.consts[tmi].get(&name)
                {
                    if self.hidden(ec.mi, tmi, &name) { return None; }
                    return Some((self.rf_const_to_ct(ct, raw)?, false));
                }
                None
            }
            Expr::Unary { op: UnOp::Not, inner } => match self.rf_eval_ct(arena, inner, ec)? {
                (CtVal::Bool(b), rf) => Some((CtVal::Bool(!b), rf)),
                _ => None,
            },
            Expr::Binary { op, lhs, rhs } => {
                let (lv, lrf) = self.rf_eval_ct(arena, lhs, ec)?;
                if op == BinOp::LogAnd {
                    return match lv {
                        CtVal::Bool(false) => Some((CtVal::Bool(false), lrf)),
                        CtVal::Bool(true) => self.rf_eval_ct(arena, rhs, ec).map(|(rv, rrf)| (rv, lrf || rrf)),
                        _ => None,
                    };
                }
                if op == BinOp::LogOr {
                    return match lv {
                        CtVal::Bool(true) => Some((CtVal::Bool(true), lrf)),
                        CtVal::Bool(false) => self.rf_eval_ct(arena, rhs, ec).map(|(rv, rrf)| (rv, lrf || rrf)),
                        _ => None,
                    };
                }
                let (rv, rrf) = self.rf_eval_ct(arena, rhs, ec)?;
                let rf = lrf || rrf;
                match (lv, rv) {
                    (CtVal::Str(a), CtVal::Str(b)) => match op { BinOp::Eq => Some((CtVal::Bool(a == b), rf)), BinOp::Ne => Some((CtVal::Bool(a != b), rf)), _ => None },
                    (CtVal::Bool(a), CtVal::Bool(b)) => match op { BinOp::Eq => Some((CtVal::Bool(a == b), rf)), BinOp::Ne => Some((CtVal::Bool(a != b), rf)), _ => None },
                    (CtVal::Int(a), CtVal::Int(b)) => Some((match op {
                        BinOp::Eq => CtVal::Bool(a == b), BinOp::Ne => CtVal::Bool(a != b),
                        BinOp::Lt => CtVal::Bool(a < b), BinOp::Le => CtVal::Bool(a <= b),
                        BinOp::Gt => CtVal::Bool(a > b), BinOp::Ge => CtVal::Bool(a >= b),
                        BinOp::Add => CtVal::Int(a.checked_add(b)?), BinOp::Sub => CtVal::Int(a.checked_sub(b)?),
                        BinOp::Mul => CtVal::Int(a.checked_mul(b)?), _ => return None,
                    }, rf)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn rf_const_to_ct(&self, ct: TyId, raw: u64) -> Option<CtVal> {
        if ct == self.types.str_ { Some(CtVal::Str(self.const_strs.get(raw as usize)?.clone())) }
        else if ct == self.types.bool_ { Some(CtVal::Bool(raw != 0)) }
        else if ct == self.types.u64_ { Some(CtVal::Int(raw)) }
        else { None }
    }

    pub(super) fn rf_match_pat(&self, mi: usize, val: &CtVal, pat: &Pattern) -> Option<bool> {
        match pat {
            Pattern::Wild => Some(true),
            Pattern::Or(ps) => { for p in ps { if self.rf_match_pat(mi, val, p)? { return Some(true); } } Some(false) }
            Pattern::Str(b) => if let CtVal::Str(s) = val { Some(b == s) } else { None },
            Pattern::Bool(b) => if let CtVal::Bool(v) = val { Some(b == v) } else { None },
            Pattern::Int(n) => if let CtVal::Int(v) = val { Some(i128::from(*v) == *n) } else { None },
            Pattern::Char(c) => if let CtVal::Int(v) = val { Some(*v == u64::from(*c)) } else { None },
            Pattern::Range { lo, hi, inclusive } => if let CtVal::Int(v) = val { let iv = i128::from(*v); Some(if *inclusive { iv >= *lo && iv <= *hi } else { iv >= *lo && iv < *hi }) } else { None },
            Pattern::Variant { name, dot: false, binds } if binds.is_empty() => {
                let (ct, raw) = if let Some((m, cn)) = name.split_once('.') {
                    let tmi = self.lookup_member_mod(mi, m, cn)?;
                    let &(ct, raw, _) = self.consts[tmi].get(cn)?;
                    if self.hidden(mi, tmi, cn) { return None; }
                    (ct, raw)
                } else if let Some(&(ct, raw, _)) = self.consts[mi].get(name) { (ct, raw) }
                else { let tmi = self.find_imported_mod_ro(mi, name, Self::has_const).ok()??; let &(ct, raw, is_priv) = self.consts[tmi].get(name)?; if is_priv && tmi != mi { return None; } (ct, raw) };
                match (val, self.rf_const_to_ct(ct, raw)?) {
                    (CtVal::Str(a), CtVal::Str(b)) => Some(*a == b),
                    (CtVal::Int(a), CtVal::Int(b)) => Some(*a == b),
                    (CtVal::Bool(a), CtVal::Bool(b)) => Some(*a == b),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    pub(super) fn rf_expand_te(&self, te: &TypeExpr, ec: &ExpCtx) -> TypeExpr {
        match te {
            TypeExpr::Qual(m, n) if n == "type" && let Some(fb) = ec.find_field(m)
                && let Member::Field { ty, .. } = fb.member => TypeExpr::Named(format!("__rf${}", ty.0)),
            TypeExpr::Generic { module, name, args } => TypeExpr::Generic { module: module.clone(), name: name.clone(), args: args.iter().map(|a| self.rf_expand_te(a, ec)).collect() },
            TypeExpr::Ptr { is_const, inner } => TypeExpr::Ptr { is_const: *is_const, inner: Box::new(self.rf_expand_te(inner, ec)) },
            TypeExpr::Slice { is_const, inner } => TypeExpr::Slice { is_const: *is_const, inner: Box::new(self.rf_expand_te(inner, ec)) },
            TypeExpr::Array { inner, len } => TypeExpr::Array { inner: Box::new(self.rf_expand_te(inner, ec)), len: len.clone() },
            TypeExpr::Opt(inner) => TypeExpr::Opt(Box::new(self.rf_expand_te(inner, ec))),
            TypeExpr::FnPtr { params, ret } => TypeExpr::FnPtr { params: params.iter().map(|p| self.rf_expand_te(p, ec)).collect(), ret: ret.as_ref().map(|r| Box::new(self.rf_expand_te(r, ec))) },
            TypeExpr::Closure { params, ret, effects, owned } => TypeExpr::Closure { owned: *owned, params: params.iter().map(|p| self.rf_expand_te(p, ec)).collect(), ret: ret.as_ref().map(|r| Box::new(self.rf_expand_te(r, ec))), effects: effects.clone() },
            TypeExpr::Tuple(es) => TypeExpr::Tuple(es.iter().map(|e| self.rf_expand_te(e, ec)).collect()),
            _ => te.clone(),
        }
    }

    pub(super) fn comptime_err_shadowed(&self, fid: FnId, mi: usize, subst: &FxMap<String, TyId>) -> bool {
        const CE: &str = "comptime_error";
        if subst.contains_key(CE) || self.has_callable(mi, CE)
            || !matches!(self.find_imported_mod_ro(mi, CE, Self::has_callable), Ok(None)) { return true; }
        let f = &self.fns[fid.0 as usize];
        if let Some(sid) = f.recv {
            let s = &self.types.structs[sid.0 as usize];
            if s.fields.iter().any(|fl| fl.name == CE && (self.callable_field(fl.ty) || self.types.owned_invoke(sid).is_some()))
                || self.method_map[sid.0 as usize].contains_key(CE) { return true; }
            let (tm, tn) = s.generic_origin.as_ref().map_or((s.module, s.name.as_str()), |(m, n, _)| (*m, n.as_str()));
            if self.generic_methods.contains_key(&(tm, tn.to_string(), CE.to_string())) { return true; }
        }
        if let Some(eid) = f.recv_enum {
            if self.enum_method_map.contains_key(&(eid, CE.to_string())) { return true; }
            let e = &self.types.enums[eid.0 as usize];
            let (tm, tn) = e.generic_origin.as_ref().map_or((e.module, e.name.as_str()), |(m, n, _)| (*m, n.as_str()));
            if self.generic_methods.contains_key(&(tm, tn.to_string(), CE.to_string())) { return true; }
        }
        false
    }
}
