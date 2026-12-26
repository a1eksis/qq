//! A field access needs a peer file only when its base is not a bound value.
use crate::ast::{Arena, Decl, ErrSetExpr, Expr, ExprId, FieldDecl, FnDecl, Module, Param, StmtId, TypeExpr, visit::Visit};
use std::collections::{BTreeSet, HashMap, HashSet};

// Keep peer order deterministic and visit only expressions reachable from this module.
pub(super) fn collect<'a>(arena: &'a Arena, module: &'a Module) -> BTreeSet<&'a str> {
    let mut top_names = HashSet::new();
    let mut structs: HashMap<&'a str, &'a [FieldDecl]> = HashMap::new();
    for d in &module.decls {
        match d {
            Decl::Const { name, .. } | Decl::Global { name, .. } => { top_names.insert(name.as_str()); }
            Decl::Struct { name, fields, .. } => { structs.entry(name.as_str()).or_insert(fields.as_slice()); }
            _ => {}
        }
    }
    let mut w = Peers { arena, structs, top_names, refs: BTreeSet::new(), names: Vec::new(), fields: Vec::new(), in_const: false };
    w.declarations(module);
    for imp in &module.imports {
        let n = imp.path.rsplit('/').next().unwrap_or_default();
        w.refs.remove(n.strip_suffix(".qq").unwrap_or(n));
        if let Some(n) = &imp.alias { w.refs.remove(n.as_str()); }
    }
    w.refs
}

struct Peers<'a> {
    arena: &'a Arena,
    structs: HashMap<&'a str, &'a [FieldDecl]>,
    top_names: HashSet<&'a str>,
    refs: BTreeSet<&'a str>,
    names: Vec<&'a str>,
    fields: Vec<&'a str>,
    in_const: bool,
}

// Traverse declaration roots in both import discovery and dependency policy.
// Defaults are evaluated in module scope before parameters become visible.
pub(super) trait ModuleVisit<'a>: Visit<'a> {
    fn constant(&mut self, id: ExprId) { self.expr(id); }
    fn function(&mut self, f: &'a FnDecl);
    fn end_decl(&mut self);
    fn error_alias_refs(&mut self, _set: &'a ErrSetExpr) {}

    fn declarations(&mut self, module: &'a Module) {
        for d in &module.decls {
            match d {
                Decl::Const { value, ty, .. } => { self.maybe_ty(ty); self.constant(*value); }
                Decl::Global { value, ty, .. } => { self.maybe_ty(ty); if let Some(v) = value { self.expr(*v); } }
                Decl::Struct { fields, .. } => for f in fields { self.ty(&f.ty); },
                Decl::Enum { variants, .. } => for v in variants { for f in &v.fields { self.ty(&f.ty); } },
                Decl::Iface { methods, .. } => for m in methods { self.signature(&m.params, &m.ret); },
                Decl::ExternFn { params, ret, reqs, ens, .. } => {
                    self.signature(params, ret);
                    for p in params { self.bind_typed(&p.name, Some(&p.ty)); }
                    self.contracts(ret, reqs, ens, &[]);
                }
                Decl::Fn(f) => {
                    if let Some(set) = &f.err_set { self.error_set(set); }
                    self.signature(&f.params, &f.ret);
                    self.function(f);
                    for p in &f.params { self.bind_typed(&p.name, Some(&p.ty)); }
                    if f.recv.is_some() { self.bind("self"); }
                    self.contracts(&f.ret, &f.reqs, &f.ens, &f.body);
                }
                Decl::Test { body, .. } => self.block(body),
                Decl::ErrAlias { expr, .. } => self.error_set(expr),
            }
            self.locals().clear();
            self.end_decl();
        }
    }

    fn error_set(&mut self, set: &'a ErrSetExpr) {
        for (_, ty, _) in &set.payloads { self.ty(ty); }
        self.error_alias_refs(set);
    }

    fn signature(&mut self, params: &'a [Param], ret: &'a Option<TypeExpr>) {
        for p in params {
            self.ty(&p.ty);
            if let Some(e) = p.default { self.expr(e); }
        }
        self.maybe_ty(ret);
    }

    fn contracts(&mut self, ret: &Option<TypeExpr>, reqs: &[ExprId], ens: &[ExprId], body: &[StmtId]) {
        self.list(reqs);
        self.block(body);
        if !ens.is_empty() && !matches!(ret, None | Some(TypeExpr::Void)) { self.bind("ret"); }
        self.list(ens);
    }
}

pub(super) fn record_name(ty: &TypeExpr) -> Option<&str> {
    let ty = if let TypeExpr::Ptr { inner, .. } = ty { inner.as_ref() } else { ty };
    match ty {
        TypeExpr::Named(name) | TypeExpr::Generic { module: None, name, .. } => Some(name.as_str()),
        _ => None,
    }
}

pub(super) fn field_sources(f: &FnDecl) -> impl DoubleEndedIterator<Item = Option<&str>> {
    f.params.iter().filter(|p| p.use_fields).map(|p| record_name(&p.ty))
}

impl<'a> ModuleVisit<'a> for Peers<'a> {
    fn constant(&mut self, id: ExprId) {
        self.in_const = true;
        self.expr(id);
        self.in_const = false;
    }

    fn function(&mut self, f: &'a FnDecl) {
        if f.type_params.is_empty() && f.recv_type_params.is_empty() {
            for name in field_sources(f).flatten() { self.members(name); }
        }
        if let Some(name) = &f.recv { self.members(name); }
    }

    fn end_decl(&mut self) { self.fields.clear(); }

    fn error_alias_refs(&mut self, set: &'a ErrSetExpr) {
        for tag in set.add.iter().chain(&set.sub) {
            if let Some((module, _)) = tag.split_once('.') { self.refs.insert(module); }
        }
    }
}

impl<'a> Peers<'a> {
    fn prelude(&mut self, name: &'a str) {
        if matches!(name, "Vec" | "Buf") { self.refs.insert(name); }
    }

    fn type_arg(&mut self, id: ExprId) {
        if let Expr::Field { base, name } = self.arena.get_expr(id).0
            && name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
            && let Expr::Ident(n) = self.arena.get_expr(*base).0 {
            self.refs.insert(n);
        } else { self.expr(id); }
    }

    fn members(&mut self, ty: &str) {
        if let Some(fields) = self.structs.get(ty) {
            for f in *fields { self.fields.push(&f.name); }
        }
    }
}

impl<'a> Visit<'a> for Peers<'a> {
    fn arena(&self) -> &'a Arena { self.arena }
    fn locals(&mut self) -> &mut Vec<&'a str> { &mut self.names }

    fn qualified_pattern(&mut self, prefix: &'a str) { self.refs.insert(prefix); }

    fn assign(&mut self, name: &'a str) {
        if !self.fields.contains(&name) && !self.top_names.contains(name) { self.bind(name); }
    }

    fn expr(&mut self, id: ExprId) {
        let e = self.arena.get_expr(id).0;
        match e {
            Expr::Ident(n) => self.prelude(n),
            Expr::Field { base, name } => {
                if let Expr::Ident(n) = self.arena.get_expr(*base).0 {
                    if (self.in_const && name != "len") || (!self.top_names.contains(n.as_str()) && !self.names.contains(&n.as_str()) && !self.fields.contains(&n.as_str())) {
                        self.refs.insert(n);
                    }
                } else if crate::check::is_any_type_prop(name) || matches!(name.as_str(), "fields" | "variants") {
                    self.type_arg(*base);
                } else { self.expr(*base); }
            }
            Expr::FStr(_) => { self.refs.insert("str"); self.children(e); }
            Expr::Call { callee, args, type_args } if type_args.is_empty() && args.len() == 1
                && matches!(self.arena.get_expr(*callee).0, Expr::Ident(n) if matches!(n.as_str(), "sizeof" | "alignof")) => {
                self.type_arg(args[0].value);
            }
            Expr::Lambda { .. } => {
                // Closures capture named locals. An implicit receiver field is not a local.
                let fields = std::mem::take(&mut self.fields);
                self.children(e);
                self.fields = fields;
            }
            _ => self.children(e),
        }
    }

    fn ty(&mut self, t: &'a TypeExpr) {
        match t {
            TypeExpr::Qual(m, _) => { self.refs.insert(m); }
            TypeExpr::Generic { module, name, args } => {
                if let Some(m) = module { self.refs.insert(m); }
                else { self.prelude(name); }
                for a in args { self.ty(a); }
            }
            TypeExpr::Array { inner, len } => {
                self.ty(inner);
                match len {
                    crate::ast::ArrayLen::Prop(base, prop) if !matches!(prop.as_str(), "size" | "align" | "len") => { self.refs.insert(base); }
                    crate::ast::ArrayLen::Expr(eid) => {
                        let prev = std::mem::replace(&mut self.in_const, true);
                        self.expr(*eid);
                        self.in_const = prev;
                    }
                    _ => {}
                }
            }
            TypeExpr::Ptr { inner, .. } | TypeExpr::Slice { inner, .. } | TypeExpr::Opt(inner) => self.ty(inner),
            TypeExpr::FnPtr { params, ret } | TypeExpr::Closure { params, ret, .. } => {
                for p in params { self.ty(p); }
                if let Some(t) = ret { self.ty(t); }
            }
            TypeExpr::Tuple(ts) => for t in ts { self.ty(t); },
            TypeExpr::Named(n) => self.prelude(n),
            TypeExpr::Void => {}
        }
    }
}
