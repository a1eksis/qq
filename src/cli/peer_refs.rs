//! A field access needs a peer file only when its base is not a bound value.
use crate::ast::{Arena, Decl, Expr, ExprId, FieldDecl, Module, Param, StmtId, TypeExpr, visit::Visit};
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
    let mark = 0;
    for d in &module.decls {
        match d {
            Decl::Const { value, ty, .. } => {
                w.maybe_ty(ty);
                w.in_const = true;
                w.expr(*value);
                w.in_const = false;
            }
            Decl::Global { value, ty, .. } => { w.maybe_ty(ty); if let Some(v) = value { w.expr(*v); } }
            Decl::Struct { fields, .. } => for f in fields { w.ty(&f.ty); },
            Decl::Enum { variants, .. } => for v in variants { for f in &v.fields { w.ty(&f.ty); } },
            Decl::Iface { methods, .. } => for m in methods {
                w.signature(&m.params, &m.ret, false);
                w.names.truncate(mark);
            },
            Decl::ExternFn { params, ret, reqs, ens, .. } => {
                w.signature(params, ret, false);
                w.contracts(ret, reqs, ens, &[]);
            }
            Decl::Fn(f) => {
                if let Some(set) = &f.err_set { for (_, ty, _) in &set.payloads { w.ty(ty); } }
                w.signature(&f.params, &f.ret, f.type_params.is_empty() && f.recv_type_params.is_empty());
                if let Some(name) = &f.recv { w.bind("self"); w.members(name); }
                w.contracts(&f.ret, &f.reqs, &f.ens, &f.body);
            }
            Decl::Test { body, .. } => w.block(body),
            Decl::ErrAlias { expr, .. } => for (_, ty, _) in &expr.payloads { w.ty(ty); },
        }
        w.names.truncate(mark);
        w.fields.clear();
    }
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

impl<'a> Peers<'a> {
    fn signature(&mut self, params: &'a [Param], ret: &'a Option<TypeExpr>, use_fields: bool) {
        // Parameter defaults are checked outside the function's local scope.
        for p in params {
            self.ty(&p.ty);
            if let Some(e) = p.default { self.expr(e); }
        }
        self.maybe_ty(ret);
        for p in params {
            self.bind(&p.name);
            if use_fields && p.use_fields {
                let ty = if let TypeExpr::Ptr { inner, .. } = &p.ty { inner.as_ref() } else { &p.ty };
                if let TypeExpr::Named(name) | TypeExpr::Generic { module: None, name, .. } = ty { self.members(name); }
            }
        }
    }

    fn contracts(&mut self, ret: &Option<TypeExpr>, reqs: &[ExprId], ens: &[ExprId], body: &[StmtId]) {
        self.list(reqs);
        self.block(body);
        if !ens.is_empty() && !matches!(ret, None | Some(TypeExpr::Void)) { self.bind("ret"); }
        self.list(ens);
    }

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
