//! Permissions granted by the application, evaluated independently for each mounted name.
use super::peer_refs::{ModuleVisit, field_sources, record_name};
use super::pkg_lock::Packages;
use super::project::Manifest;
use crate::ast::{Arena, Decl, Expr, ExprId, FieldDecl, FnDecl, ImportDecl, ImportItems, Module, Program, Stmt, StmtId, TypeExpr, visit::Visit};
use crate::check::{Builtin, Checked};
use crate::span::{DiagBag, FileId, SourceMap, Span};
use crate::types::Effects;
use crate::{lexer, parser};
use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

const TRUST: u8 = 1;
const MEM: u8 = 2;
const EXTERN: u8 = 4;
const ALL: u8 = TRUST | MEM | EXTERN;
const NAMES: [(u8, &str); 3] = [(TRUST, "trust"), (MEM, "mem"), (EXTERN, "extern")];

#[derive(Debug, Clone, Default)]
pub(super) struct UnsafePolicy(BTreeMap<String, u8>);

impl UnsafePolicy {
    pub fn insert(&mut self, name: String, caps: Vec<String>) -> Result<(), String> {
        if self.0.contains_key(&name) { return Err(format!("dup_allow_unsafe:{name}")); }
        if self.0.len() >= super::pkg_lock::MAX_PACKAGES { return Err("resolve_limit_packages".into()); }
        let mut mask = 0;
        for cap in caps {
            mask |= if cap == "all" {
                ALL
            } else {
                NAMES.iter().find(|(_, s)| *s == cap).ok_or_else(|| format!("bad_allow_unsafe_cap:{cap}"))?.0
            };
        }
        self.0.insert(name, mask);
        Ok(())
    }

    pub(super) fn allows_extern(&self, name: &str) -> bool {
        self.0.get(name).is_some_and(|caps| caps & EXTERN != 0)
    }

    fn rule(&self, name: &str) -> Rule {
        Rule { name: name.to_owned(), allow: self.0.get(name).copied().unwrap_or(0) }
    }
}

struct Rule {
    name: String,
    allow: u8,
}

struct Violation {
    bit: u8,
    span: Span,
    symbol: String,
}

impl Rule {
    fn message(&self, v: &Violation, file: &Path, line: usize) -> String {
        let name = &self.name;
        let cap = NAMES.iter().find(|(bit, _)| *bit == v.bit).unwrap().1;
        let grant = NAMES.iter().filter(|(b, _)| (self.allow | v.bit) & b != 0)
            .map(|(_, s)| format!("\"{s}\"")).collect::<Vec<_>>().join(", ");
        format!("unsafe_policy: dependency '{name}' uses disallowed capability '{cap}' in '{}' ({}:{line}). Add under [allow-unsafe] in qq.toml: {name} = [{grant}]", v.symbol, file.display())
    }

    fn report(&self, v: Violation, sm: &SourceMap, diags: &mut DiagBag) {
        let sf = sm.get(v.span.file);
        let path = Path::new(&sf.name);
        let file = path.file_name().map_or(path, Path::new);
        diags.error("E105", v.span, self.message(&v, file, sf.line_number(v.span.start)));
    }

    // Before type checking each parser arena contains contiguous ranges by source file.
    // Inspect syntax even in private templates, default arguments, tests and contracts.
    fn scan(&self, module: &Module, arena: &Arena, sdk: &mut Sdk) -> Option<Violation> {
        if self.allow == ALL { return None; }
        let needs = |cap| self.allow & cap == 0;
        let mem = |eff: &[String]| needs(MEM) && eff.iter().any(|name| name == "mem");
        for decl in &module.decls {
            let (bit, span, symbol) = match decl {
                Decl::ExternFn { name, span, .. } if needs(EXTERN) => (EXTERN, *span, name.clone()),
                Decl::ExternFn { name, effects, span, .. } if mem(effects) => (MEM, *span, name.clone()),
                Decl::Fn(f) if mem(&f.effects) => (MEM, f.span, symbol_at(module, f.span)),
                Decl::Iface { name, methods, .. } => {
                    let Some(m) = methods.iter().find(|m| mem(&m.effects)) else { continue };
                    (MEM, m.span, format!("{name}.{}", m.name))
                }
                _ => continue,
            };
            return Some(Violation { bit, span, symbol });
        }
        if !needs(TRUST) && !needs(MEM) { return None; }
        if needs(TRUST) {
            for (_, stmt, span) in nodes(&arena.stmts, module.file) {
                if matches!(stmt, Stmt::Trust { .. }) {
                    return Some(Violation { bit: TRUST, span, symbol: symbol_at(module, span) });
                }
            }
        }
        let mut scope = Scope::new(arena, module);
        if needs(MEM) { scope.collect(); }
        for (index, expr, span) in nodes(&arena.exprs, module.file) {
            let binding = || scope.sites.get(&ExprId(index as u32)).copied().unwrap_or(Binding::Free);
            let bit = match expr {
                Expr::Trust { .. } if needs(TRUST) => TRUST,
                Expr::Deref(_) if needs(MEM) => MEM,
                Expr::Index { .. } | Expr::Slice { .. } if binding() == Binding::Raw => MEM,
                Expr::Call { callee, .. } if needs(MEM)
                    && call_mem(module, arena, arena.get_expr(*callee).0, binding(), sdk) => MEM,
                _ => continue,
            };
            return Some(Violation { bit, span, symbol: symbol_at(module, span) });
        }
        None
    }

    fn check_unused(&self, path: &Path, src: &str, sdk: &mut Sdk) -> Result<(), String> {
        let mut arena = Arena::default();
        let mut diags = DiagBag::default();
        let file = FileId(0);
        let tokens = lexer::lex(file, src, &mut diags);
        let module = parser::parse_module(String::new(), file, &tokens, &mut arena, &mut diags);
        if diags.has_errors() { return Err(format!("parse_err:{}", path.display())); }
        if let Some(v) = self.scan(&module, &arena, sdk) {
            let line = 1 + src.as_bytes()[..v.span.start as usize].iter().filter(|&&b| b == b'\n').count();
            return Err(self.message(&v, path, line));
        }
        Ok(())
    }
}

fn nodes<T>(arena: &[(T, Span)], file: FileId) -> impl Iterator<Item = (usize, &T, Span)> {
    let start = arena.partition_point(|(_, span)| span.file < file);
    arena[start..].iter().take_while(move |(_, span)| span.file == file)
        .enumerate().map(move |(i, (n, s))| (start + i, n, *s))
}

// Imported callables take precedence over intrinsics. For an unused source,
// parse only the requested SDK module and never follow its imports.
struct Sdk<'a> {
    modules: &'a [Module],
    root: OnceCell<Option<PathBuf>>,
    parsed: HashMap<String, Option<HashMap<String, bool>>>,
}

impl Sdk<'_> {
    fn effects(module: &Module) -> HashMap<String, bool> {
        module.decls.iter().filter_map(|d| {
            let (name, effects) = match d {
                Decl::Fn(f) if f.recv.is_none() => (&f.name, &f.effects),
                Decl::ExternFn { name, .. } => return Some((name.clone(), true)),
                _ => return None,
            };
            Some((name.clone(), effects.iter().any(|e| e == "mem")))
        }).collect()
    }

    fn read(&self, stem: &str) -> Option<HashMap<String, bool>> {
        let root = self.root.get_or_init(super::project::find_trusted_std_dir).as_ref()?;
        let src = super::pkg_lock::metadata(&root.join(format!("{stem}.qq"))).ok()??;
        let mut arena = Arena::default();
        let mut diags = DiagBag::default();
        let tokens = lexer::lex(FileId(0), &src, &mut diags);
        let module = parser::parse_module(stem.to_owned(), FileId(0), &tokens, &mut arena, &mut diags);
        (!diags.has_errors()).then(|| Self::effects(&module))
    }

    // None means the import does not export this name. An unresolved import
    // can shadow a builtin, so leave that decision to the type checker.
    fn member(&mut self, imp: &ImportDecl, name: &str) -> Option<bool> {
        let Some(stem) = imp.path.strip_prefix("std/") else { return Some(false) };
        let stem = stem.strip_suffix(".qq").unwrap_or(stem);
        if !super::pkg_lock::valid_name(stem) { return Some(false); }
        if let Some(index) = imp.target && self.modules.get(index).is_none_or(|m| !m.is_std) { return Some(false); }
        if !self.parsed.contains_key(stem) {
            let members = match imp.target {
                Some(index) => Some(Self::effects(&self.modules[index])),
                None => self.read(stem),
            };
            self.parsed.insert(stem.to_owned(), members);
        }
        let Some(members) = &self.parsed[stem] else { return Some(false) };
        members.get(name).copied()
    }
}

fn callee_name<'a>(arena: &'a Arena, callee: &'a Expr) -> Option<(Option<&'a str>, &'a str)> {
    match callee {
        Expr::Ident(n) => Some((None, n)),
        Expr::Field { base, name } => match arena.get_expr(*base).0 {
            Expr::Ident(n) => Some((Some(n), name)),
            _ => None,
        },
        _ => None,
    }
}

fn call_mem(module: &Module, arena: &Arena, callee: &Expr, binding: Binding, sdk: &mut Sdk) -> bool {
    let Some((owner, name)) = callee_name(arena, callee) else { return false };
    if binding != Binding::Free { return owner.is_none() && binding == Binding::External; }
    let mut raw = owner.is_none() && Builtin::named_effects(name).0 & Effects::MEM.0 != 0;
    for imp in &module.imports {
        let matches = if let Some(prefix) = owner {
            let stem = imp.path.rsplit('/').next().unwrap_or_default();
            imp.alias.as_deref().unwrap_or_else(|| stem.strip_suffix(".qq").unwrap_or(stem)) == prefix
        } else {
            match &imp.items {
                ImportItems::None => false,
                ImportItems::List(items) => items.iter().any(|(n, _)| n == name),
                ImportItems::All => true,
            }
        };
        if !matches { continue; }
        match sdk.member(imp, name) {
            Some(true) => raw = true,
            Some(false) => return false,
            None if owner.is_some() || !matches!(imp.items, ImportItems::All) => return false,
            None => {}
        }
    }
    raw
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Binding { Free, Bound, Raw, External }

// Resolve only explicit syntax. The checker decides inferred types, implicit
// fields and overloaded indexing through generic or container pointers.
struct Scope<'a> {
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
    sites: HashMap<ExprId, Binding>,
}

impl<'a> Scope<'a> {
    fn new(arena: &'a Arena, decls: &'a Module) -> Self {
        Self { arena, decls, module: HashMap::new(), names: Vec::new(), kinds: Vec::new(), opened: Vec::new(),
               function: None, fields: HashMap::new(), methods: HashMap::new(), lambda: None, sites: HashMap::new() }
    }

    fn collect(&mut self) {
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

fn symbol_at(module: &Module, at: Span) -> String {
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

#[derive(Default)]
pub(super) struct Owners(BTreeMap<usize, Vec<Rule>>);

/// A locked tree can have several names. Each grant is checked even when the loader
/// has already interned the same canonical path for another import.
pub(super) fn inspect(prog: &Program, sm: &SourceMap, manifest: Option<&Manifest>, packages: &Packages,
                      seen: &HashMap<PathBuf, usize>, diags: &mut DiagBag) -> Owners {
    let mut owners = Owners::default();
    let Some(mf) = manifest else { return owners };
    if diags.has_errors() || (mf.deps.is_empty() && packages.mounted.is_empty()) { return owners; }
    let mut sdk = Sdk { modules: &prog.modules, root: OnceCell::new(), parsed: HashMap::new() };
    let mut local = Vec::new();
    for (name, src) in &mf.deps {
        if let Some(rel) = src.strip_prefix("path:")
            && let Ok(dir) = mf.root.join(rel).canonicalize()
        {
            local.push((dir, name));
        }
    }
    local.sort_by_key(|(dir, _)| std::cmp::Reverse(dir.as_os_str().len()));
    // Keep diagnostics in module order even when a CLI input used a relative spelling.
    let mut paths = vec![Path::new(""); prog.modules.len()];
    for (path, &i) in seen { paths[i] = path; }
    for (i, m) in prog.modules.iter().enumerate() {
        if m.is_std { continue; }
        let path = paths[i];
        let mut rules: Vec<_> = packages.owners(path).map(|n| mf.allow_unsafe.rule(n)).collect();
        if rules.is_empty()
            && let Some((root, _)) = local.iter().find(|(dir, _)| path.starts_with(dir))
        {
            for (_, n) in local.iter().filter(|(dir, _)| dir == root) {
                rules.push(mf.allow_unsafe.rule(n));
            }
        }
        for r in &rules {
            if let Some(v) = r.scan(m, &prog.arena, &mut sdk) {
                r.report(v, sm, diags);
                return owners;
            }
        }
        if !rules.is_empty() { owners.0.insert(i, rules); }
    }
    for name in packages.mounted.keys() {
        let rule = mf.allow_unsafe.rule(name);
        if rule.allow == ALL { continue; }
        let tree = packages.tree(name);
        for (path, src) in &tree.sources {
            if seen.get(path).is_none_or(|&i| prog.modules[i].is_std)
                && let Err(e) = rule.check_unused(path.strip_prefix(&tree.root).unwrap_or(path), src, &mut sdk)
            {
                diags.error("E105", Span::default(), format!("package integrity error for '{name}': {e}"));
                return owners;
            }
        }
    }
    owners
}

impl Owners {
    pub fn fingerprint(&self, h: &mut crate::sha256::Hasher) {
        h.update_u64(self.0.len() as u64);
        for (&module, rules) in &self.0 {
            h.update_u64(module as u64);
            h.update_u64(rules.len() as u64);
            for rule in rules {
                h.update_lp(rule.name.as_bytes());
                h.update(&[rule.allow]);
            }
        }
    }

    pub fn enforce(&self, checked: &Checked, sm: &SourceMap, diags: &mut DiagBag) {
        if self.0.is_empty() { return; }
        for f in &checked.fns {
            let Some(rules) = self.0.get(&f.module) else { continue };
            for r in rules {
                let bit = if (f.has_trust || f.has_arena_trust) && r.allow & TRUST == 0 {
                    TRUST
                } else if f.inferred_effects.0 & Effects::MEM.0 != 0 && r.allow & MEM == 0 {
                    MEM
                } else {
                    continue;
                };
                r.report(Violation { bit, span: f.span, symbol: f.display_name(&checked.types) }, sm, diags);
                return;
            }
        }
    }
}
