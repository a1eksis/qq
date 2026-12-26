//! Follow only named public imports for the member being checked.
use super::{Arena, DiagBag, FileId, HashMap, ImportDecl, ImportItems, Manifest, Module, Packages, Path, PathBuf, lexer, parser};
use std::collections::HashSet;

#[derive(Clone, PartialEq, Eq, Hash)]
struct File {
    package: String,
    path: PathBuf,
}

pub(super) struct Index<'a> {
    loaded: &'a Packages,
    manifest: &'a Manifest,
    extra: Option<Packages>,
    current: Option<File>,
    files: HashMap<File, Vec<ImportDecl>>,
}

fn forwards(imp: &ImportDecl, name: &str) -> bool {
    imp.reexport && matches!(&imp.items, ImportItems::List(items) if items.iter().any(|(item, _)| item == name))
}

impl<'a> Index<'a> {
    pub(super) fn new(loaded: &'a Packages, manifest: &'a Manifest) -> Self {
        Self { loaded, manifest, extra: None, current: None, files: HashMap::new() }
    }

    pub(super) fn start(&mut self, package: &str, path: &Path) {
        self.current = Some(File { package: package.into(), path: path.to_owned() });
    }

    fn packages(&self, name: &str) -> &Packages {
        if self.loaded.mounted.contains_key(name) { self.loaded } else { self.extra.as_ref().unwrap() }
    }

    // Use the loader's checked sources and its precedence for package pins and peers.
    fn resolve(&mut self, file: &File, path: &str, implicit: bool) -> Option<File> {
        let owner = &file.package;
        let peer = |index: &Self| {
            let src = index.packages(owner).peer(owner, file.path.parent()?, path).ok()??;
            Some(File { package: owner.clone(), path: src.path })
        };
        if implicit && let Some(local) = peer(self) { return Some(local); }
        let (head, rest) = path.split_once('/').unwrap_or((path, ""));
        if head == owner || self.packages(owner).tree(owner).deps.contains_key(head) {
            let imported = if self.loaded.mounted.contains_key(head) {
                self.loaded.tree(head).imported_path(head, rest).ok()?
            } else {
                let graph = self.extra.get_or_insert_with(|| self.loaded.policy_view());
                graph.resolve(self.manifest, Some(owner), path, true, &[]).ok()?.map(|src| src.path)
            };
            if let Some(path) = imported { return Some(File { package: head.into(), path }); }
        }
        if implicit { None } else { peer(self) }
    }

    fn imports(&mut self, file: &File, name: &str) -> Vec<ImportDecl> {
        if !self.files.contains_key(file) {
            let tree = self.packages(&file.package).tree(&file.package);
            let Some(src) = tree.sources.get(&file.path) else { return vec![] };
            let mut diags = DiagBag::default();
            let tokens = lexer::lex(FileId(0), src, &mut diags);
            let module = parser::parse_module(String::new(), FileId(0), &tokens, &mut Arena::default(), &mut diags);
            let items = if diags.has_errors() { vec![] } else { module.imports.into_iter().filter(|i| i.reexport).collect() };
            self.files.insert(file.clone(), items);
        }
        self.files[file].iter().filter(|i| forwards(i, name)).cloned().collect()
    }

    pub(super) fn origin(&mut self, modules: &[Module], imp: Option<&ImportDecl>, path: &str, name: &str) -> Option<ImportDecl> {
        if name.starts_with('_') { return None; }
        // Unaliased peer calls use the same module order as declaration collection.
        let first = match imp {
            Some(i) => i.target,
            None if self.current.is_none() => modules.iter().rposition(|m| m.name == path),
            None => None,
        };
        if let Some(start) = first {
            // Bound modules already have authoritative targets, including editor overlays.
            if !modules.get(start)?.imports.iter().any(|i| forwards(i, name)) { return None; }
            let mut seen = HashSet::new();
            let mut todo = vec![start];
            while let Some(id) = todo.pop() {
                if !seen.insert(id) { continue; }
                for next in &modules.get(id)?.imports {
                    if !forwards(next, name) { continue; }
                    if next.path.starts_with("std/") { return Some(next.clone()); }
                    if let Some(target) = next.target { todo.push(target); }
                }
            }
        } else {
            let current = self.current.clone()?;
            let mut seen = HashSet::new();
            let mut todo = vec![self.resolve(&current, path, imp.is_none())?];
            while let Some(file) = todo.pop() {
                if !seen.insert(file.clone()) { continue; }
                for next in self.imports(&file, name) {
                    if next.path.starts_with("std/") { return Some(next); }
                    if let Some(peer) = self.resolve(&file, &next.path, false) { todo.push(peer); }
                }
            }
        }
        None
    }
}
