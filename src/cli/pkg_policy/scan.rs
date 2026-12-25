use super::callee_name;
use super::super::peer_refs::{ModuleVisit, field_sources, record_name};
use crate::ast::{Arena, Decl, Expr, ExprId, FieldDecl, FnDecl, Module, StmtId, TypeExpr, visit::Visit};
use crate::span::Span;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Binding { Free, Bound, Raw, External }

// Resolve only explicit syntax. The checker decides inferred types, implicit
// fields and overloaded indexing through generic or container pointers.
pub(super) struct Scope<'a> {
    arena: &'a Arena,
    decls: &'a Module,
    module: HashMap<&'a str, (Binding, Option<&'a str>)>,
    names: Vec<&'a str>,
    kinds: Vec<(Binding, Option<&'a str>)>,
    opened: Vec<&'a [FieldDecl]>,
    function: Option<&'a FnDecl>,
    fields: HashMap<&'a str, &'a [FieldDecl]>,
    methods: HashMap<&'a str, Vec<&'a str>>,
    lambda: Option<usize>,
    pub(super) sites: HashMap<ExprId, Binding>,
}

impl<'a> Scope<'a> {
    pub(super) fn new(arena: &'a Arena, decls: &'a Module) -> Self {
        Self { arena, decls, module: HashMap::new(), names: Vec::new(), kinds: Vec::new(), opened: Vec::new(),
               function: None, fields: HashMap::new(), methods: HashMap::new(), lambda: None, sites: HashMap::new() }
    }

    pub(super) fn collect(&mut self) {
        let module = self.decls;
        for decl in &module.decls {
            let (name, kind, record) = match decl {
                Decl::Fn(f) => {
                    if let Some(recv) = &f.recv {
                        self.methods.entry(recv).or_default().push(&f.name);
                        continue;
                    }
                    (&f.name, Binding::Bound, None)
                }
                Decl::Struct { name, fields, .. } => {
                    self.fields.insert(name, fields);
                    continue;
                }
                Decl::ExternFn { name, .. } => (name, Binding::External, None),
                Decl::Global { name, ty, value, .. } => {
                    let ty = ty.as_ref().or_else(|| value.and_then(|e| self.literal_type(e)));
                    (name, self.typed(ty), ty.and_then(record_name))
                }
                Decl::Const { name, ty, value, .. } => {
                    let ty = ty.as_ref().or_else(|| self.literal_type(*value));
                    (name, self.typed(ty), ty.and_then(record_name))
                }
                _ => continue,
            };
            self.module.insert(name, (kind, record));
        }
        self.declarations(module);
    }

    fn typed(&self, ty: Option<&TypeExpr>) -> Binding {
        let Some(TypeExpr::Ptr { inner, .. }) = ty else { return Binding::Bound };
        match inner.as_ref() {
            TypeExpr::Named(n) | TypeExpr::Qual(_, n) if n == "Buf" => Binding::Bound,
            TypeExpr::Generic { name, .. } if name == "Vec" => Binding::Bound,
            TypeExpr::Named(n) if self.function.is_some_and(|f| f.type_params.contains(n) || self.decls.receiver_params(f).contains(n)) => Binding::Bound,
            _ => Binding::Raw,
        }
    }

    fn lookup(&self, name: &str) -> Binding {
        if let Some(i) = self.names.iter().rposition(|n| *n == name) { return self.kinds[i].0; }
        for fields in self.opened.iter().rev() {
            if let Some(field) = fields.iter().find(|f| f.name == name) { return self.typed(Some(&field.ty)); }
        }
        if self.lambda.is_none() && let Some(f) = self.function {
            for source in field_sources(f).rev() {
                let Some(fields) = source.and_then(|n| self.fields.get(n)) else { return Binding::Bound };
                if let Some(field) = fields.iter().find(|field| field.name == name) { return self.typed(Some(&field.ty)); }
            }
            if let Some(recv) = f.recv.as_deref() {
                if let Some(field) = self.fields.get(recv).and_then(|fs| fs.iter().find(|field| field.name == name)) {
                    return self.typed(Some(&field.ty));
                }
                if self.methods.get(recv).is_some_and(|ms| ms.contains(&name)) { return Binding::Bound; }
            }
        }
        self.module.get(name).map_or(Binding::Free, |(kind, _)| *kind)
    }
}

impl<'a> ModuleVisit<'a> for Scope<'a> {
    fn function(&mut self, f: &'a FnDecl) {
        self.function = Some(f);
    }

    fn end_decl(&mut self) {
        self.function = None;
    }
}

impl<'a> Visit<'a> for Scope<'a> {
    fn arena(&self) -> &'a Arena { self.arena }
    fn locals(&mut self) -> &mut Vec<&'a str> { &mut self.names }

    fn bind_typed(&mut self, name: &'a str, ty: Option<&'a TypeExpr>) {
        if name == "_" { return; }
        // Visit restores the name stack on scope exit. Discard stale types before reusing a slot.
        self.kinds.truncate(self.names.len());
        self.kinds.push((self.typed(ty), ty.and_then(record_name)));
        self.names.push(name);
    }

    fn assign(&mut self, name: &'a str) { self.assign_typed(name, None); }

    fn assign_typed(&mut self, name: &'a str, ty: Option<&'a TypeExpr>) {
        if matches!(self.lookup(name), Binding::Free | Binding::External) { self.bind_typed(name, ty); }
    }

    fn block(&mut self, body: &[StmtId]) {
        let mark = self.opened.len();
        self.walk_block(body);
        self.opened.truncate(mark);
    }

    fn open_fields(&mut self, id: ExprId) {
        let id = match self.arena.get_expr(id).0 { Expr::AddrOf(e) => *e, _ => id };
        let record = match self.arena.get_expr(id).0 {
            Expr::Ident(n) if n == "self" => self.function.and_then(|f| f.recv.as_deref()),
            Expr::Ident(n) => match self.names.iter().rposition(|s| *s == n) {
                Some(i) => self.kinds[i].1,
                None => self.module.get(n.as_str()).and_then(|(_, record)| *record),
            },
            _ => self.literal_type(id).and_then(record_name),
        };
        if let Some(fields) = record.and_then(|n| self.fields.get(n)) { self.opened.push(fields); }
    }

    fn unpack(&mut self, name: &'a str) {
        // Tuple assignment updates this function's locals and shadows outer bindings.
        if !self.names[self.lambda.unwrap_or(0)..].contains(&name) { self.bind(name); }
    }

    fn expr(&mut self, id: ExprId) {
        let expr = self.arena.get_expr(id).0;
        if matches!(expr, Expr::Lambda { .. }) {
            let outer = self.lambda.replace(self.names.len());
            let fields = std::mem::take(&mut self.opened);
            self.children(expr);
            self.opened = fields;
            self.lambda = outer;
            return;
        }
        let kind = match expr {
            Expr::Call { callee, .. } => callee_name(self.arena, self.arena.get_expr(*callee).0)
                .map_or(Binding::Free, |(owner, name)| self.lookup(owner.unwrap_or(name))),
            Expr::Index { base, .. } | Expr::Slice { base, .. } => match self.arena.get_expr(*base).0 {
                Expr::Ident(n) => self.lookup(n),
                Expr::Cast { ty, .. } => self.typed(Some(ty)),
                _ => Binding::Free,
            },
            _ => Binding::Free,
        };
        if kind != Binding::Free { self.sites.insert(id, kind); }
        self.children(expr);
    }
}

pub(super) fn symbol_at(module: &Module, at: Span) -> String {
    for d in &module.decls {
        let (span, name, recv) = match d {
            Decl::Fn(f) => (f.span, &f.name, f.recv.as_deref()),
            Decl::Global { name, span, .. } | Decl::Const { name, span, .. }
            | Decl::Test { name, span, .. } | Decl::ExternFn { name, span, .. } => (*span, name, None),
            _ => continue,
        };
        if span.start <= at.start && at.start < span.end {
            return recv.map_or_else(|| name.clone(), |r| format!("{r}.{name}"));
        }
    }
    module.name.clone()
}
