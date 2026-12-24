//! Permissions granted by the application, evaluated independently for each mounted name.
use super::pkg_lock::Packages;
use super::project::Manifest;
use crate::ast::{Arena, Decl, Expr, ImportItems, Module, Program, Stmt};
use crate::check::{Builtin, Checked};
use crate::span::{DiagBag, FileId, SourceMap, Span};
use crate::types::Effects;
use crate::{lexer, parser};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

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
    fn scan(&self, module: &Module, arena: &Arena) -> Option<Violation> {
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
        if needs(TRUST) {
            for (stmt, &span) in nodes(&arena.stmts, module.file) {
                if matches!(stmt, Stmt::Trust { .. }) {
                    return Some(Violation { bit: TRUST, span, symbol: symbol_at(module, span) });
                }
            }
        }
        for (expr, &span) in nodes(&arena.exprs, module.file) {
            let bit = match expr {
                Expr::Trust { .. } if needs(TRUST) => TRUST,
                Expr::Deref(_) if needs(MEM) => MEM,
                Expr::Call { callee, .. } if needs(MEM) => match arena.get_expr(*callee).0 {
                    Expr::Ident(n) if builtin_mem(module, arena, n, span) => MEM,
                    _ => continue,
                },
                _ => continue,
            };
            return Some(Violation { bit, span, symbol: symbol_at(module, span) });
        }
        None
    }

    fn check_unused(&self, path: &Path, src: &str) -> Result<(), String> {
        let mut arena = Arena::default();
        let mut diags = DiagBag::default();
        let file = FileId(0);
        let tokens = lexer::lex(file, src, &mut diags);
        let module = parser::parse_module(String::new(), file, &tokens, &mut arena, &mut diags);
        if diags.has_errors() { return Err(format!("parse_err:{}", path.display())); }
        if let Some(v) = self.scan(&module, &arena) {
            let line = 1 + src.as_bytes()[..v.span.start as usize].iter().filter(|&&b| b == b'\n').count();
            return Err(self.message(&v, path, line));
        }
        Ok(())
    }
}

fn nodes<T>(arena: &[(T, Span)], file: FileId) -> impl Iterator<Item = (&T, &Span)> {
    let start = arena.partition_point(|(_, span)| span.file < file);
    arena[start..].iter().take_while(move |(_, span)| span.file == file).map(|(n, s)| (n, s))
}

// Only flag unambiguous builtin calls before type checking. In particular a
// local callback, receiver method or imported item may have the same name.
fn builtin_mem(module: &Module, arena: &Arena, name: &str, at: Span) -> bool {
    if Builtin::named_effects(name).0 & Effects::MEM.0 == 0 { return false; }
    for imp in &module.imports {
        match &imp.items {
            ImportItems::All => return false,
            ImportItems::List(items) if items.iter().any(|(n, _)| n == name) => return false,
            _ => {}
        }
    }
    let mut start = 0;
    for d in &module.decls {
        match d {
            Decl::Fn(f) if f.recv.is_none() && f.name == name => return false,
            Decl::ExternFn { name: n, .. } if n == name => return false,
            Decl::Fn(f) if f.span.start <= at.start && at.start < f.span.end => {
                if f.recv.is_some() || f.params.iter().any(|p| p.name == name || p.use_fields) { return false; }
                start = f.span.start;
            }
            _ => {}
        }
    }
    for (stmt, span) in nodes(&arena.stmts, module.file) {
        if !(start..=at.start).contains(&span.start) { continue; }
        let shadow = match stmt {
            Stmt::Assign { target, .. } => matches!(arena.get_expr(*target).0, Expr::Ident(n) if n == name),
            Stmt::DeclVar { name: n, .. } | Stmt::UseBind { name: n, .. } | Stmt::ForRange { var: n, .. } => n == name,
            Stmt::ForIter { var, idx_var, .. } => var == name || idx_var.as_deref() == Some(name),
            Stmt::While { bind, .. } => bind.as_deref() == Some(name),
            Stmt::Unpack { names, .. } => names.iter().any(|n| n == name),
            _ => false,
        };
        if shadow { return false; }
    }
    !nodes(&arena.exprs, module.file).any(|(expr, span)| {
        (start..=at.start).contains(&span.start)
            && matches!(expr, Expr::Lambda { params, .. } if params.iter().any(|p| p.name == name))
    })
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
pub(super) fn inspect(prog: &Program, sm: &SourceMap, manifest: Option<&Manifest>, packages: &Packages, diags: &mut DiagBag) -> Owners {
    let mut owners = Owners::default();
    let Some(mf) = manifest else { return owners };
    if diags.has_errors() || (mf.deps.is_empty() && packages.mounted.is_empty()) { return owners; }
    let mut local = Vec::new();
    for (name, src) in &mf.deps {
        if let Some(rel) = src.strip_prefix("path:")
            && let Ok(dir) = mf.root.join(rel).canonicalize()
        {
            local.push((dir, name));
        }
    }
    local.sort_by_key(|(dir, _)| std::cmp::Reverse(dir.as_os_str().len()));
    let mut loaded = HashSet::new();
    for (i, m) in prog.modules.iter().enumerate() {
        if m.is_std { continue; }
        let Some(path) = &sm.get(m.file).path else { continue };
        let mut rules: Vec<_> = packages.owners(path).map(|n| mf.allow_unsafe.rule(n)).collect();
        if !rules.is_empty() {
            loaded.insert(path);
        } else if !local.is_empty() && let Ok(canon) = path.canonicalize()
            && let Some((root, _)) = local.iter().find(|(dir, _)| canon.starts_with(dir))
        {
            for (_, n) in local.iter().filter(|(dir, _)| dir == root) {
                rules.push(mf.allow_unsafe.rule(n));
            }
        }
        for r in &rules {
            if let Some(v) = r.scan(m, &prog.arena) {
                r.report(v, sm, diags);
                return owners;
            }
        }
        if !rules.is_empty() { owners.0.insert(i, rules); }
    }
    for name in &packages.mounted {
        let rule = mf.allow_unsafe.rule(name);
        if rule.allow == ALL { continue; }
        let tree = packages.tree(name);
        for (path, src) in &tree.sources {
            if !loaded.contains(path)
                && let Err(e) = rule.check_unused(path.strip_prefix(&tree.root).unwrap_or(path), src)
            {
                diags.error("E105", Span::default(), format!("package integrity error for '{name}': {e}"));
                return owners;
            }
        }
    }
    owners
}

impl Owners {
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
