//! Per-package grants for trust, raw memory, extern FFI, and MMIO.
use super::pkg_lock::Packages;
use super::project::Manifest;
use crate::ast::{Arena, Decl, Expr, ExprId, ImportDecl, ImportItems, Module, Program, Stmt};
use crate::check::{Builtin, Checked};
use crate::span::{DiagBag, FileId, SourceMap, Span};
use crate::types::Effects;

mod forward;
mod scan;
use crate::{lexer, parser};
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

const TRUST: u8 = 1;
const MEM: u8 = 2;
const EXTERN: u8 = 4;
const MMIO: u8 = 8;
const ALL: u8 = TRUST | MEM | EXTERN | MMIO;
const NAMES: [(u8, &str); 4] = [
    (TRUST, "trust"), (MEM, "mem"), (EXTERN, "extern"), (MMIO, "mmio"),
];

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
        let mmio = |eff: &[String]| needs(MMIO) && eff.iter().any(|name| name == "mmio");
        for decl in &module.decls {
            let (bit, span, symbol) = match decl {
                Decl::ExternFn { name, span, .. } if needs(EXTERN) => (EXTERN, *span, name.clone()),
                Decl::ExternFn { name, effects, span, .. } if mem(effects) => (MEM, *span, name.clone()),
                Decl::ExternFn { name, effects, span, .. } if mmio(effects) => (MMIO, *span, name.clone()),
                Decl::Fn(f) if mem(&f.effects) => (MEM, f.span, symbol_at(module, f.span)),
                Decl::Fn(f) if mmio(&f.effects) => (MMIO, f.span, symbol_at(module, f.span)),
                Decl::Iface { name, methods, .. } => {
                    if let Some(m) = methods.iter().find(|m| mem(&m.effects)) {
                        (MEM, m.span, format!("{name}.{}", m.name))
                    } else if let Some(m) = methods.iter().find(|m| mmio(&m.effects)) {
                        (MMIO, m.span, format!("{name}.{}", m.name))
                    } else {
                        continue;
                    }
                }
                _ => continue,
            };
            return Some(Violation { bit, span, symbol });
        }
        if !needs(TRUST) && !needs(MEM) && !needs(MMIO) { return None; }
        if needs(TRUST) {
            for (_, stmt, span) in nodes(&arena.stmts, module.file) {
                if matches!(stmt, Stmt::Trust { .. }) {
                    return Some(Violation { bit: TRUST, span, symbol: symbol_at(module, span) });
                }
            }
        }
        let mut scope = Scope::new(arena, module);
        if needs(MEM) || needs(MMIO) { scope.collect(); }
        for (index, expr, span) in nodes(&arena.exprs, module.file) {
            let binding = || scope.sites.get(&ExprId(index as u32)).copied().unwrap_or(Binding::Free);
            let bit = match expr {
                Expr::Trust { .. } if needs(TRUST) => TRUST,
                Expr::Deref(_) if needs(MEM) => MEM,
                Expr::Index { .. } | Expr::Slice { .. } if needs(MEM) && binding() == Binding::Raw => MEM,
                Expr::Call { callee, .. } if needs(MEM)
                    && call_effect(module, arena, arena.get_expr(*callee).0, binding(), MEM, sdk) => MEM,
                Expr::Call { callee, .. } if needs(MMIO)
                    && call_effect(module, arena, arena.get_expr(*callee).0, binding(), MMIO, sdk) => MMIO,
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
    forwarding: forward::Index<'a>,
    root: OnceCell<Option<PathBuf>>,
    parsed: HashMap<String, Option<HashMap<String, u8>>>,
}

impl Sdk<'_> {
    fn effects(module: &Module) -> HashMap<String, u8> {
        module.decls.iter().filter_map(|d| {
            let (name, effects, external) = match d {
                Decl::Fn(f) if f.recv.is_none() => (&f.name, &f.effects, false),
                Decl::ExternFn { name, effects, .. } => (name, effects, true),
                _ => return None,
            };
            let mut mask = if external { MEM } else { 0 };
            for effect in effects {
                mask |= match effect.as_str() {
                    "mem" => MEM,
                    "mmio" => MMIO,
                    _ => 0,
                };
            }
            Some((name.clone(), mask))
        }).collect()
    }

    fn read(&self, stem: &str) -> Option<HashMap<String, u8>> {
        let root = self.root.get_or_init(super::project::find_trusted_std_dir).as_ref()?;
        let src = super::pkg_lock::metadata(&root.join(format!("{stem}.qq"))).ok()??;
        let mut arena = Arena::default();
        let mut diags = DiagBag::default();
        let tokens = lexer::lex(FileId(0), &src, &mut diags);
        let module = parser::parse_module(stem.to_owned(), FileId(0), &tokens, &mut arena, &mut diags);
        (!diags.has_errors()).then(|| Self::effects(&module))
    }

    // None means the import does not export this name. An unresolved wildcard
    // import must not silence a builtin effect. Explicit or qualified imports
    // leave that decision to the type checker.
    fn member(&mut self, imp: Option<&ImportDecl>, path: &str, name: &str) -> Option<u8> {
        let unresolved = (!imp.is_some_and(|i| matches!(i.items, ImportItems::All))).then_some(0);
        let source;
        let imp = if let Some(i) = imp.filter(|_| path.starts_with("std/")) { i } else {
            source = self.forwarding.origin(self.modules, imp, path, name);
            let Some(target) = source.as_ref() else { return unresolved };
            target
        };
        let stem = imp.path.strip_prefix("std/")?;
        let stem = stem.strip_suffix(".qq").unwrap_or(stem);
        if !super::pkg_lock::valid_name(stem) { return unresolved; }
        if let Some(index) = imp.target && self.modules.get(index).is_none_or(|m| !m.is_std) { return unresolved; }
        if !self.parsed.contains_key(stem) {
            let members = match imp.target {
                Some(index) => Some(Self::effects(&self.modules[index])),
                None => self.read(stem),
            };
            self.parsed.insert(stem.to_owned(), members);
        }
        let Some(members) = &self.parsed[stem] else { return unresolved };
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

fn call_effect(
    module: &Module,
    arena: &Arena,
    callee: &Expr,
    binding: Binding,
    effect: u8,
    sdk: &mut Sdk,
) -> bool {
    let Some((owner, name)) = callee_name(arena, callee) else { return false };
    if binding != Binding::Free {
        return effect == MEM && owner.is_none() && binding == Binding::External;
    }
    let builtin_effect = match effect { MEM => Effects::MEM.0, MMIO => Effects::MMIO.0, _ => 0 };
    let mut raw = owner.is_none() && Builtin::named_effects(name).0 & builtin_effect != 0;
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
        match sdk.member(Some(imp), &imp.path, name) {
            Some(mask) if mask & effect != 0 => raw = true,
            Some(0) => return false,
            Some(_) => return false,
            None if owner.is_some() || !matches!(imp.items, ImportItems::All) => return false,
            None => {}
        }
    }
    if let Some(prefix) = owner && !raw {
        return sdk.member(None, prefix, name).is_some_and(|mask| mask & effect != 0);
    }
    raw
}

use scan::{Binding, Scope, symbol_at};

#[derive(Default)]
pub(super) struct Owners(BTreeMap<usize, Vec<Rule>>);

/// A locked tree can have several names. Each grant is checked even when the loader
/// has already interned the same canonical path for another import.
pub(super) fn inspect(prog: &Program, sm: &SourceMap, manifest: Option<&Manifest>, packages: &Packages,
                      seen: &HashMap<PathBuf, usize>, diags: &mut DiagBag) -> Owners {
    let mut owners = Owners::default();
    let Some(mf) = manifest else { return owners };
    if diags.has_errors() || (mf.deps.is_empty() && packages.mounted.is_empty()) { return owners; }
    let mut sdk = Sdk { modules: &prog.modules, forwarding: forward::Index::new(packages, mf), root: OnceCell::new(), parsed: HashMap::new() };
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
            if seen.get(path).is_some_and(|&i| !prog.modules[i].is_std) { continue; }
            sdk.forwarding.start(name, path);
            if let Err(e) = rule.check_unused(path.strip_prefix(&tree.root).unwrap_or(path), src, &mut sdk) {
                diags.error("E105", Span::default(), format!("package integrity error for '{name}': {e}"));
                return owners;
            }
        }
    }
    owners
}

impl Owners {
    pub fn package_names(&self) -> Vec<String> {
        self.0.values().flatten().map(|r| r.name.as_str()).collect::<BTreeSet<_>>()
            .into_iter().map(str::to_owned).collect()
    }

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
                } else if f.inferred_effects.0 & Effects::MMIO.0 != 0 && r.allow & MMIO == 0 {
                    MMIO
                } else {
                    continue;
                };
                r.report(Violation { bit, span: f.span, symbol: f.display_name(&checked.types) }, sm, diags);
                return;
            }
        }
    }
}
