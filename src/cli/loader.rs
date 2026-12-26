use crate::ast::{Arena, Decl, ImportItems, Module, Program};
use crate::check::{self, CheckOpts, Checked};
use crate::cli::pkg_lock::{Packages, Source};
use crate::cli::project::{Manifest, find_std_dir, is_safe_rel_import, safe_join_file_cached, sdk_query_file};
use crate::interp::RunResult;
use crate::lexer;
use crate::mir::{self, MirProgram};
use crate::parser;
use crate::span::{DiagBag, SourceMap, json_esc};
use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use std::time::{Duration, Instant};

#[derive(Default, Clone, Copy)]
pub struct Timings {
    pub lex: Duration,
    pub parse: Duration,
    pub scan: Duration,
    pub check: Duration,
    pub mir_lower: Duration,
    pub mir_opt: Duration,
    pub verify: Duration,
    pub emit: Duration,
    pub link: Duration,
    pub traps_elided: usize,
}

impl Timings {
    pub fn print(&self, label: &str) {
        let (ms, tot) = (|d: Duration| d.as_secs_f64() * 1e3, self.total());
        eprintln!(
            "[timings:{label}] lex={:.2}ms parse={:.2}ms scan={:.2}ms check={:.2}ms lower={:.2}ms opt={:.2}ms verify={:.2}ms emit={:.2}ms link={:.2}ms total={:.2}ms",
            ms(self.lex), ms(self.parse), ms(self.scan), ms(self.check), ms(self.mir_lower), ms(self.mir_opt), ms(self.verify), ms(self.emit), ms(self.link), ms(tot),
        );
    }

    pub fn print_json(&self, label: &str) {
        let (ms, tot) = (|d: Duration| d.as_secs_f64() * 1e3, self.total());
        eprintln!(
            "{{\"timings\":\"{}\",\"lex_ms\":{:.3},\"parse_ms\":{:.3},\"scan_ms\":{:.3},\"check_ms\":{:.3},\"lower_ms\":{:.3},\"opt_ms\":{:.3},\"verify_ms\":{:.3},\"emit_ms\":{:.3},\"link_ms\":{:.3},\"total_ms\":{:.3},\"traps_elided\":{}}}",
            json_esc(label), ms(self.lex), ms(self.parse), ms(self.scan), ms(self.check), ms(self.mir_lower), ms(self.mir_opt), ms(self.verify), ms(self.emit), ms(self.link), ms(tot), self.traps_elided
        );
    }

    fn total(&self) -> Duration {
        self.lex + self.parse + self.scan + self.check + self.mir_lower + self.mir_opt + self.verify + self.emit + self.link
    }
}

pub fn resolve_input_files(files: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    if !files.is_empty() {
        return Ok(files.to_vec());
    }
    Ok(vec![entry_manifest()?.entry])
}

pub(super) fn entry_manifest() -> Result<Manifest, String> {
    let cwd = env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    if let Some(m) = Manifest::discover(&cwd)? {
        if m.entry.is_file() { return Ok(m); }
        return Err(format!("missing project entry: {}", m.entry.display()));
    }
    Err("missing input file(s) and no qq.toml found".into())
}

// Read-only queries share the SDK fallback of serve. Never redirect a repair or preview.
pub(super) fn query_inputs(mut files: Vec<PathBuf>, fix: bool) -> Result<(Vec<PathBuf>, Option<PathBuf>), String> {
    if files.is_empty() {
        let m = entry_manifest()?;
        return Ok((vec![m.entry], Some(m.src_dir)));
    }
    if fix { return Ok((files, None)); }
    let mut sdk = None;
    for path in &mut files {
        let Some(sub) = path.to_str().and_then(|s| s.strip_prefix("std/")) else { continue };
        if !is_safe_rel_import(sub) || sub.contains([':', '\r', '\n']) || Path::new(sub).components().count() > 64
            || !fs::symlink_metadata(&*path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) { continue; }
        if sdk.is_none() {
            let mf = env::current_dir().ok().and_then(|p| Manifest::discover(&p).ok().flatten());
            sdk = find_std_dir(mf.as_ref());
        }
        let Some(dir) = &sdk else { break };
        if !sub.ends_with(".qq") && let Some(p) = sdk_query_file(dir, &format!("{sub}.qq"))? {
            *path = p;
        } else if let Some(p) = sdk_query_file(dir, sub)? {
            *path = p;
        }
    }
    Ok((files, None))
}

fn mod_name_of(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("main")
        .to_string()
}

pub fn load_and_check(files: &[PathBuf]) -> Result<(SourceMap, Checked, DiagBag), (SourceMap, DiagBag)> {
    load_inner(files, CheckOpts::default(), None, None, &[], false, false)
}

pub fn load_and_check_opts_std(files: &[PathBuf], opts: CheckOpts, trusted_std: Option<&Path>) -> Result<(SourceMap, Checked, DiagBag), (SourceMap, DiagBag)> {
    load_inner(files, opts, trusted_std, None, &[], false, false)
}

pub(super) fn load_and_check_timed(files: &[PathBuf], opts: CheckOpts, timings: Option<&mut Timings>, edits: &[super::fix::Edit], json: bool, shadow: bool) -> Result<(SourceMap, Checked, DiagBag), (SourceMap, DiagBag)> {
    load_inner(files, opts, None, timings, edits, json, shadow)
}

// Invocation and input failures have no source span.
pub(super) fn input_error(sm: &mut SourceMap, diags: &mut DiagBag, msg: impl Into<String>) {
    let file = sm.add("<input>", None, String::new());
    diags.error("E001", crate::span::Span::new(file, 0, 0), msg);
}

fn load_inner(files: &[PathBuf], opts: CheckOpts, trusted_std: Option<&Path>, mut timings: Option<&mut Timings>, edits: &[super::fix::Edit], json: bool, shadow: bool) -> Result<(SourceMap, Checked, DiagBag), (SourceMap, DiagBag)> {
    let input = load_inputs(files, trusted_std, timings.as_deref_mut(), edits, json)?;
    check_inputs(input, opts, timings, shadow)
}

pub(super) struct Inputs {
    pub sm: SourceMap,
    pub prog: Program,
    pub diags: DiagBag,
    pub owners: super::pkg_policy::Owners,
    fallback: Vec<(crate::span::FileId, Option<&'static str>)>,
}

pub(super) fn load_inputs(files: &[PathBuf], trusted_std: Option<&Path>, timings: Option<&mut Timings>, edits: &[super::fix::Edit], json: bool) -> Result<Inputs, (SourceMap, DiagBag)> {
    load_inputs_for(files, trusted_std, timings, edits, json, false)
}

fn load_inputs_for(files: &[PathBuf], trusted_std: Option<&Path>, timings: Option<&mut Timings>, edits: &[super::fix::Edit], json: bool, include_dev: bool) -> Result<Inputs, (SourceMap, DiagBag)> {
    let fail = |mut sm: SourceMap, mut diags: DiagBag, msg: String| {
        if json {
            input_error(&mut sm, &mut diags, msg);
        } else {
            eprintln!("{msg}");
        }
        (sm, diags)
    };
    let mut sm = SourceMap::new();
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let mut modules: Vec<Module> = Vec::new();
    let mut seen_paths = HashMap::new();
    let mut origins: Vec<Origin> = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(_, Option<(usize, usize)>)> = VecDeque::with_capacity(files.len());
    for path in files {
        // Explicit roots follow the same regular-file rule as imports.
        if fs::symlink_metadata(path).is_ok_and(|m| !m.is_file()) {
            return Err(fail(sm, diags, format!("qqc: expected a regular file: {}", path.display())));
        }
        queue.push_back((Source::local(path.clone()), None));
    }

    let first_dir = files
        .first()
        .and_then(|p| p.parent())
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let mut manifest = match Manifest::nearest(&first_dir, None, true) {
        Ok(m) => m,
        Err(e) => return Err(fail(sm, diags, format!("qq: {e}"))),
    };
    if include_dev && let Some(mf) = manifest.as_mut() { mf.activate_dev(); }
    let trusted_dir = trusted_std.map(Path::to_path_buf).or_else(super::project::find_trusted_std_dir);
    let std_dir = trusted_std.map(Path::to_path_buf).or_else(|| find_std_dir(manifest.as_ref()));
    if let Some(ref s) = std_dir && let Err(msg) = super::project::check_sdk_version(s) {
        return Err(fail(sm, diags, msg));
    }
    let std_canon = trusted_dir.as_ref().and_then(|d| fs::canonicalize(d).ok());
    let mut search = super::imports::Search::new(files, manifest.as_ref(), std_dir.as_deref());

    let mut d_lex = Duration::ZERO;
    let mut d_parse = Duration::ZERO;
    let mut d_scan = Duration::ZERO;
    let mut fallback = Vec::new();
    // Roots precede imports in the queue, including duplicate input files.
    let mut roots_left = files.len();
    while let Some((Source { path, owner, entry }, from)) = queue.pop_front() {
        let literal = roots_left != 0;
        if literal { roots_left -= 1; }
        let canon = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        let is_std = owner.is_none() && std_canon.as_ref().is_some_and(|sd| canon.starts_with(sd));
        let sdk_path = search.sdk.as_ref().filter(|_| owner.is_none()).and_then(|sd| canon.strip_prefix(sd).ok());
        let in_sdk = sdk_path.is_some();
        // API hints need the canonical SDK path. Flat SDK files already have it as their filename.
        let sdk_name = if let Some(sub) = sdk_path && (json || is_std && path.file_name() != Some(sub.as_os_str())) {
            let mut name = String::from("std");
            for part in sub { name.push('/'); name.push_str(&part.to_string_lossy()); }
            Some(name)
        } else { None };
        let prelude = match sdk_path.and_then(Path::to_str) {
            Some("str.qq") => Some("std/str"),
            Some("vec.qq") => Some("std/vec"),
            _ => None,
        };
        let mi = *seen_paths.entry(canon).or_insert(modules.len());
        if let Some((source, slot)) = from {
            modules[source].imports[slot].target = Some(mi);
        }
        if mi != modules.len() {
            if origins[mi].owner != owner { origins[mi].ambiguous = true; }
            continue;
        }
        let mut mod_name = owner.as_ref().filter(|_| entry).cloned().unwrap_or_else(|| mod_name_of(&path));
        let mut suffix = mi;
        if seen_names.contains(&mod_name) {
            let parent = path.parent().and_then(Path::file_name).and_then(|s| s.to_str());
            let prefix = if is_std { "std" } else {
                parent.filter(|s| !s.starts_with(|c: char| c.is_ascii_digit())
                    && s.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())).unwrap_or("mod")
            };
            let base = format!("{prefix}_{mod_name}");
            mod_name.clone_from(&base);
            while seen_names.contains(&mod_name) {
                mod_name = format!("{base}_{suffix}");
                suffix += 1;
            }
        }
        // Reserve the numbered name before using the prelude key for semantic lookup.
        seen_names.insert(mod_name.clone());
        if suffix != mi && is_std && let Some(key) = prelude { mod_name = key.into(); }

        // Use the exact source bytes that participated in the package hash.
        let src = if let Some(name) = &owner {
            search.packages.tree(name).sources[&path].clone()
        } else if let Some(edit) = edits.iter().find(|e| e.path == path) {
            edit.after.clone()
        } else {
            match fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) => return Err(fail(sm, diags, format!("qqc: cannot read {}: {e}", path.display()))),
            }
        };

        let label = search.labels.source_name(&path, literal, json && !in_sdk && owner.is_none());
        if json && !in_sdk && label.starts_with("std/") { search.labels.local_std.push(sm.files.len()); }
        let fid = sm.add(label, Some(path.clone()), src);
        sm.files[fid.0 as usize].in_sdk = in_sdk;
        if in_sdk && trusted_dir.is_none() {
            let missing = match prelude {
                Some("std/vec") => Some("unknown generic type 'Vec'"),
                Some("std/str") => Some("unknown type 'Buf'"),
                _ => None,
            };
            fallback.push((fid, missing));
        }
        sm.files[fid.0 as usize].sdk_name = sdk_name;
        let tl = Instant::now();
        let toks = lexer::lex(fid, &sm.get(fid).src, &mut diags);
        d_lex += tl.elapsed();
        let tp = Instant::now();
        let mut m = parser::parse_module(mod_name, fid, &toks, &mut arena, &mut diags);
        m.is_std = is_std;
        d_parse += tp.elapsed();
        let ts = Instant::now();

        let cur_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        // 1. Explicit `import path [as alias]` declarations.
        let imports = if owner.is_none() && !in_sdk { m.imports.as_slice() } else { &[] };
        search.live_imports(imports.iter().map(|imp| imp.path.as_str()));
        for (ii, imp) in m.imports.iter_mut().enumerate() {
            match search.explicit(&imp.path, cur_dir, owner.as_deref(), in_sdk) {
                // An already parsed module binds directly and keeps its original scope.
                Ok(Some(found)) => match seen_paths.get(&found.path) {
                    Some(&target) => imp.target = Some(target),
                    None => queue.push_back((found, Some((mi, ii)))),
                },
                Ok(None) => {}
                Err(e) => return Err(fail(sm, diags, format!("qqc: import error for '{}': {e}", imp.path))),
            }
        }

        let refs = super::peer_refs::collect(&arena, &m);
        if let Some(ref sd) = std_dir {
            for (sym, file) in [("Vec", "vec.qq"), ("Buf", "str.qq")] {
                if refs.contains(sym) && !mod_shadows_prelude(&m, sym)
                    && let Ok(Some(p)) = safe_join_file_cached(sd, file, &mut search.canons)
                { queue.push_back((Source::local(p), None)); }
            }
        }
        for r in refs {
            if seen_names.contains(r) || r.as_bytes().first().is_some_and(u8::is_ascii_uppercase) { continue; }
            match search.peer(r, cur_dir, owner.as_deref(), in_sdk) {
                Ok(Some(p)) if !seen_paths.contains_key(&p.path) => queue.push_back((p, None)),
                Ok(_) => {}
                Err(e) => return Err(fail(sm, diags, e)),
            }
        }
        origins.push(Origin { owner, ambiguous: false });
        modules.push(m);
        d_scan += ts.elapsed();
    }

    // The SDK and a local std/ file can appear in either order.
    for i in search.labels.local_std {
        if sm.files.iter().any(|f| f.sdk_name.as_ref() == Some(&sm.files[i].name)) {
            sm.files[i].name.insert_str(0, "./");
        }
    }
    if modules.iter().any(|m| m.has_pkg) {
        assign_origins(&mut modules, &sm, std_canon.as_deref(), &origins, &search.packages);
    }
    sm.sdk_dir = std_canon;
    let prog = Program { arena, modules };
    // A recovered syntax tree can produce spurious type errors and conflicting edits.
    let owners = super::pkg_policy::inspect(&prog, &sm, manifest.as_ref(), &search.packages, &seen_paths, &mut diags);
    if let Some(t) = timings {
        t.lex = d_lex;
        t.parse = d_parse;
        t.scan = d_scan;
    }
    Ok(Inputs { sm, prog, diags, owners, fallback })
}

pub(super) fn check_inputs(input: Inputs, opts: CheckOpts, timings: Option<&mut Timings>, shadow: bool) -> Result<(SourceMap, Checked, DiagBag), (SourceMap, DiagBag)> {
    let Inputs { sm, prog, mut diags, fallback, owners } = input;
    let t_ck = Instant::now();
    let checked = (!diags.has_errors()).then(|| {
        let c = check::check_with_opts(prog, &sm, &mut diags, opts);
        owners.enforce(&c, &sm, &mut diags);
        super::test_hooks::check(&c, &sm, &mut diags);
        c
    });
    // A missing prelude can precede thousands of errors in the SDK itself.
    if checked.is_some() && !fallback.is_empty()
        && let Some(d) = diags.items.iter_mut().find(|d| d.level == crate::span::Level::Error
            && fallback.iter().any(|&(file, missing)| d.span.file == file
                || (d.code == "E102" && missing == Some(d.msg.as_str()))))
    {
        d.msg.push_str(" (SDK fallback in use. Set QQ_STD to the std directory of a trusted matching qq SDK.)");
    }
    if let Some(t) = timings { t.check = t_ck.elapsed(); }
    match checked {
        // Shadow and cutover reports retain typed inputs alongside diagnostics.
        Some(c) if shadow || opts.safety_cfg_cutover || !diags.has_errors() => Ok((sm, c, diags)),
        _ => Err((sm, diags)),
    }
}

struct Origin {
    owner: Option<String>,
    ambiguous: bool,
}

// Use physical directories, independently of the first CLI root and import spelling.
// A nested manifest masks its parent even for files outside its own source tree.
fn assign_origins(modules: &mut [Module], sm: &SourceMap, sdk: Option<&Path>, origins: &[Origin], packages: &Packages) {
    let mut dirs = HashMap::new();
    let mut groups = HashMap::new();
    for (i, m) in modules.iter_mut().enumerate() {
        let Some(dir) = sm.get(m.file).path.as_deref().and_then(Path::parent) else { continue };
        let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
        // Conflicting lock identities have no common package visibility.
        if origins[i].ambiguous { m.origin = 0; continue; }
        let owner = origins[i].owner.as_deref();
        let stop = owner.map(|name| packages.tree(name).root.as_path()).or(sdk.filter(|_| m.is_std));
        m.origin = *dirs.entry((m.is_std, owner, dir)).or_insert_with(|| {
            let Ok(dir) = fs::canonicalize(dir) else { return 0 };
            let root = match Manifest::nearest(&dir, stop, false) {
                Err(_) => return 0,
                Ok(Some(mf)) if dir.starts_with(&mf.src_dir) => mf.src_dir,
                Ok(Some(_)) => dir,
                Ok(None) => stop.map_or(dir, Path::to_owned),
            };
            *groups.entry((m.is_std, owner, root)).or_insert((i + 1) as u32)
        });
    }
}

fn mod_shadows_prelude(m: &Module, sym: &str) -> bool {
    m.decls.iter().any(|d| match d {
        Decl::Struct { name, .. } | Decl::Enum { name, .. } | Decl::Iface { name, .. }
        | Decl::Const { name, .. } | Decl::Global { name, .. } | Decl::ExternFn { name, .. }
        | Decl::ErrAlias { name, .. } => name == sym,
        Decl::Fn(f) => f.recv.is_none() && f.name == sym,
        Decl::Test { .. } => false,
    }) || m.imports.iter().any(|i| matches!(&i.items, ImportItems::List(ls) if ls.iter().any(|(n, _)| n == sym)))
}

#[derive(Clone, Copy, Default)]
pub struct CompileOpts<'a> {
    pub executable: bool,
    pub test_filter: Option<&'a str>,
    pub release: bool,
    pub unchecked: bool,
    pub opt: bool,
    pub debug: bool,
    pub warn_leaks: bool,
    pub freestanding: bool,
    pub stack_limit: Option<u64>,
}

pub fn compile_mir(files: &[PathBuf], co: CompileOpts<'_>, mut timings: Option<&mut Timings>) -> Result<(Checked, MirProgram, Vec<String>), i32> {
    let opts = CheckOpts { warn_leaks: co.warn_leaks, freestanding: co.freestanding, stack_limit: co.stack_limit, safety_cfg_cutover: false, library_mode: false };
    let input = load_inputs_for(files, None, timings.as_deref_mut(), &[], false, co.test_filter.is_some());
    let packages = if co.executable || co.test_filter.is_some() {
        input.as_ref().map(|loaded| loaded.owners.package_names()).unwrap_or_default()
    } else { Vec::new() };
    match input.and_then(|input| check_inputs(input, opts, timings.as_deref_mut(), false)) {
        Ok((sm, mut checked, diags)) => {
            if !diags.items.is_empty() { eprint!("{}", diags.render_human(&sm)); }
            let tl = Instant::now();
            let thread = co.test_filter.and_then(|filter| super::test_hooks::install(&mut checked, &sm, filter));
            let mut mir = match mir::try_lower_traced(&checked, co.release, co.unchecked, co.debug.then_some(&sm)) {
                Ok(m) => m,
                Err(e) => { eprintln!("qqc: {e}"); return Err(1); }
            };
            if let Some(fid) = thread { mir.fns[fid.0 as usize].name = mir::MirFn::TEST_THREAD.into(); }
            let dl = tl.elapsed();
            if co.executable && let Some(entry) = mir.main_fn {
                let f = &checked.fns[entry.0 as usize];
                let mut errors = DiagBag::default();
                if !f.params.is_empty() {
                    errors.error("E111", f.span, "main() takes no parameters, read arguments with os.argv");
                } else if f.ret != checked.types.void && !checked.types.is_int(f.ret) {
                    errors.error("E116", f.span, "main() must return void or an integer, use _=expr to discard a result");
                }
                if errors.has_errors() {
                    eprint!("{}", errors.render_human(&sm));
                    return Err(1);
                }
            }
            let to = Instant::now();
            if co.opt { mir::optimize(&mut mir); }
            if co.executable && let Some(entry) = mir.main_fn { mir.compact_globals(&checked, entry); }
            let do_ = to.elapsed();
            let tv = Instant::now();
            let elided = if co.opt && !co.unchecked { crate::verify::eliminate_proven_traps(&mut mir).0 } else { 0 };
            let dv = tv.elapsed();
            if let Some(t) = timings {
                t.mir_lower = dl;
                t.mir_opt = do_;
                t.verify = dv;
                t.traps_elided = elided;
            }
            Ok((checked, mir, packages))
        }
        Err((sm, diags)) => {
            eprint!("{}", diags.render_human(&sm));
            Err(1)
        }
    }
}

pub fn err_tag_name(mir: &MirProgram, tag: u32) -> &str {
    mir.err_tags.get(&tag).map_or("unknown", String::as_str)
}

pub fn finish_run(mir: &MirProgram, res: &RunResult, label: &str) -> i32 {
    use std::io::Write;
    if let Some(code) = res.trapped {
        let _ = writeln!(std::io::stderr().lock(),"qqc [{label}]: trapped with code 0x{code:02x}");
        return 1;
    }
    if res.err_tag != 0 {
        let _ = writeln!(std::io::stderr().lock(),
            "qqc [{label}]: returned error '{}' (0x{:08x})",
            err_tag_name(mir, res.err_tag),
            res.err_tag
        );
        return 1;
    }
    (res.value & 255) as i32
}
