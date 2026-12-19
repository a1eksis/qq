use crate::ast::{Arena, Decl, Expr, ImportItems, Module, Program, Stmt, TypeExpr};
use crate::check::{self, CheckOpts, Checked};
use crate::cli::project::{Manifest, ensure_no_locked_import, find_std_dir, is_safe_rel_import, safe_join_file};
use crate::interp::RunResult;
use crate::lexer;
use crate::mir::{self, MirProgram};
use crate::parser;
use crate::span::{DiagBag, SourceMap, json_esc};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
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
    let cwd = env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    if let Some(m) = Manifest::discover(&cwd)?
        && m.entry.is_file()
    {
        return Ok(vec![m.entry]);
    }
    Err("missing input file(s) and no qq.toml found".into())
}

fn mod_name_of(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("main")
        .to_string()
}

pub fn load_and_check(files: &[PathBuf]) -> Result<(SourceMap, Checked, DiagBag), (SourceMap, DiagBag)> {
    load_inner(files, CheckOpts::default(), None, None)
}

pub fn load_and_check_opts_std(files: &[PathBuf], opts: CheckOpts, trusted_std: Option<&Path>) -> Result<(SourceMap, Checked, DiagBag), (SourceMap, DiagBag)> {
    load_inner(files, opts, trusted_std, None)
}

pub fn load_and_check_timed(files: &[PathBuf], opts: CheckOpts, timings: Option<&mut Timings>) -> Result<(SourceMap, Checked, DiagBag), (SourceMap, DiagBag)> {
    load_inner(files, opts, None, timings)
}

fn load_inner(files: &[PathBuf], opts: CheckOpts, trusted_std: Option<&Path>, timings: Option<&mut Timings>) -> Result<(SourceMap, Checked, DiagBag), (SourceMap, DiagBag)> {
    let mut sm = SourceMap::new();
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let mut modules = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut queue = VecDeque::with_capacity(files.len());
    for path in files {
        // Explicit roots follow the same regular-file rule as imports.
        if fs::symlink_metadata(path).is_ok_and(|m| !m.is_file()) {
            eprintln!("qqc: expected a regular file: {}", path.display());
            return Err((sm, diags));
        }
        queue.push_back(path.clone());
    }

    let first_dir = files
        .first()
        .and_then(|p| p.parent())
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let manifest = match Manifest::discover(&first_dir) {
        Ok(m) => m,
        Err(e) => { eprintln!("qq: {e}"); return Err((sm, diags)); }
    };
    let root_canon = manifest.as_ref().and_then(|m| fs::canonicalize(&m.root).ok());
    let trusted_dir = trusted_std.map(Path::to_path_buf).or_else(super::project::find_trusted_std_dir);
    let std_dir = trusted_std.map(Path::to_path_buf).or_else(|| find_std_dir(manifest.as_ref()));
    let std_canon = trusted_dir.as_ref().and_then(|d| fs::canonicalize(d).ok());
    let std_search_canon = std_dir.as_ref().and_then(|d| fs::canonicalize(d).ok());

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    let mut push_dir = |d: PathBuf| {
        if !d.as_os_str().is_empty() && !search_dirs.contains(&d) {
            search_dirs.push(d);
        }
    };
    for p in files {
        if let Some(d) = p.parent() {
            push_dir(if d.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                d.to_path_buf()
            });
        }
    }
    if let Some(ref m) = manifest {
        if m.src_dir.is_dir() {
            push_dir(m.src_dir.clone());
        }
        push_dir(m.root.clone());
    }
    if let Some(ref s) = std_dir {
        push_dir(s.clone());
    }

    let mut dir_cache: HashMap<PathBuf, HashSet<String>> = HashMap::new();
    let has_qq = |cache: &mut HashMap<PathBuf, HashSet<String>>, dir: &Path, stem: &str| -> bool {
        if let Some(set) = cache.get(dir) {
            return set.contains(stem);
        }
        let mut set = HashSet::new();
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("qq")
                    && let Some(st) = p.file_stem().and_then(|s| s.to_str())
                {
                    set.insert(st.to_string());
                }
            }
        }
        let ok = set.contains(stem);
        cache.insert(dir.to_path_buf(), set);
        ok
    };

    let mut d_lex = Duration::ZERO;
    let mut d_parse = Duration::ZERO;
    let mut d_scan = Duration::ZERO;
    while let Some(path) = queue.pop_front() {
        let canon = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        let is_std = std_canon.as_ref().is_some_and(|sd| canon.starts_with(sd));
        if !seen_paths.insert(canon) {
            continue;
        }
        let mut mod_name = mod_name_of(&path);
        if seen_names.contains(&mod_name) {
            // Avoid silent collision when `a/util.qq` and `b/util.qq` are both loaded.
            let parent = path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("mod");
            mod_name = format!("{parent}_{mod_name}");
        }
        seen_names.insert(mod_name.clone());

        let src = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("qqc: cannot read {}: {e}", path.display());
                return Err((sm, diags));
            }
        };

        let fid = sm.add(path.display().to_string(), Some(path.clone()), src);
        let tl = Instant::now();
        let toks = lexer::lex(fid, &sm.get(fid).src, &mut diags);
        d_lex += tl.elapsed();
        let prev_e = arena.exprs.len();
        let prev_s = arena.stmts.len();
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
        for imp in &m.imports {
            match resolve_import_path(&imp.path, cur_dir, &search_dirs, root_canon.as_deref(), std_search_canon.as_deref()) {
                Ok(Some(found)) => queue.push_back(found),
                Ok(None) => {
                    if let Some(ref mf) = manifest
                        && !imp.path.starts_with("std/")
                        && let Err(e) = ensure_no_locked_import(&mf.root)
                    {
                        eprintln!("qqc: {e}");
                        return Err((sm, diags));
                    }
                }
                Err(e) => {
                    eprintln!("qqc: import error for '{}': {e}", imp.path);
                    return Err((sm, diags));
                }
            }
        }

        // 2. Deterministic zero-import peer & std scanning (BTreeSet avoids HashSet nondeterminism).
        let mut refs = BTreeSet::new();
        for (e, _) in &arena.exprs[prev_e..] {
            match e {
                Expr::Ident(n) if n == "Vec" || n == "Buf" => {
                    refs.insert(n.clone());
                }
                Expr::FStr(_) => { refs.insert("str".into()); }
                Expr::Field { base, .. } => {
                    if let (Expr::Ident(n), _) = arena.get_expr(*base) {
                        refs.insert(n.clone());
                    }
                }
                Expr::Cast { ty, .. } | Expr::StructLit { ty: Some(ty), .. } => {
                    collect_type_mods(ty, &mut refs);
                }
                Expr::Call { type_args, .. } | Expr::GenericRef { type_args, .. } => {
                    for ta in type_args {
                        collect_type_mods(ta, &mut refs);
                    }
                }
                Expr::Lambda { params, .. } => {
                    for lp in params {
                        if let Some(ref ty) = lp.ty {
                            collect_type_mods(ty, &mut refs);
                        }
                    }
                }
                _ => {}
            }
        }
        for (st, _) in &arena.stmts[prev_s..] {
            if let Stmt::DeclVar { ty, .. } = st {
                collect_type_mods(ty, &mut refs);
            }
        }
        for d in &m.decls {
            collect_decl_mods(d, &mut refs);
        }

        if let Some(ref sd) = std_dir {
            for (sym, mname, file) in [("Vec", "vec", "vec.qq"), ("Buf", "str", "str.qq")] {
                if refs.contains(sym) && m.name != mname && !mod_shadows_prelude(&m, sym)
                    && let Ok(Some(p)) = safe_join_file(sd, file)
                { queue.push_back(p); }
            }
        }
        for r in refs {
            if seen_names.contains(&r) || r.as_bytes().first().is_some_and(u8::is_ascii_uppercase) { continue; }
            let rel = format!("{r}.qq");
            if has_qq(&mut dir_cache, cur_dir, &r)
                && let Ok(Some(p)) = safe_join_file(cur_dir, &rel)
                && within_allowed(&p, root_canon.as_deref(), std_search_canon.as_deref())
            { queue.push_back(p); continue; }
            for dir in &search_dirs {
                if has_qq(&mut dir_cache, dir, &r)
                    && let Ok(Some(p)) = safe_join_file(dir, &rel)
                    && within_allowed(&p, root_canon.as_deref(), std_search_canon.as_deref())
                { queue.push_back(p); break; }
            }
        }
        modules.push(m);
        d_scan += ts.elapsed();
    }

    let t_ck = Instant::now();
    let prog = Program { arena, modules };
    let checked = check::check_with_opts(prog, &sm, &mut diags, opts);
    if let Some(t) = timings {
        t.lex = d_lex;
        t.parse = d_parse;
        t.scan = d_scan;
        t.check = t_ck.elapsed();
    }
    if diags.has_errors() {
        Err((sm, diags))
    } else {
        Ok((sm, checked, diags))
    }
}

fn within_allowed(pc: &Path, root_canon: Option<&Path>, std_canon: Option<&Path>) -> bool {
    if std_canon.is_some_and(|sd| pc.starts_with(sd)) { return true; }
    root_canon.is_none_or(|rc| pc.starts_with(rc))
}

fn resolve_import_path(imp: &str, cur_dir: &Path, search_dirs: &[PathBuf], root_canon: Option<&Path>, std_canon: Option<&Path>) -> Result<Option<PathBuf>, String> {
    if !is_safe_rel_import(imp) { return Err(format!("unsafe import path '{imp}'")); }
    let rel = if imp.ends_with(".qq") { imp.to_string() } else { format!("{imp}.qq") };
    let chk = |c: PathBuf| if within_allowed(&c, root_canon, std_canon) { Ok(Some(c)) } else { Err(format!("import escapes root: '{imp}'")) };
    if let Some(c) = safe_join_file(cur_dir, &rel)? { return chk(c); }
    let stripped = imp.strip_prefix("std/");
    for dir in search_dirs {
        if let Some(cand) = safe_join_file(dir, &rel)? { return chk(cand); }
        if let Some(s) = stripped && dir.file_name().and_then(|n| n.to_str()) == Some("std") {
            let srel = if s.ends_with(".qq") { s.to_string() } else { format!("{s}.qq") };
            if let Some(sc) = safe_join_file(dir, &srel)? { return chk(sc); }
        }
    }
    Ok(None)
}

fn collect_decl_mods(d: &Decl, out: &mut BTreeSet<String>) {
    match d {
        Decl::Const { ty: Some(t), .. } | Decl::Global { ty: Some(t), .. } => {
            collect_type_mods(t, out);
        }
        Decl::Struct { fields, .. } => {
            for f in fields {
                collect_type_mods(&f.ty, out);
            }
        }
        Decl::Enum { variants, .. } => {
            for v in variants {
                for f in &v.fields {
                    collect_type_mods(&f.ty, out);
                }
            }
        }
        Decl::Iface { methods, .. } => {
            for m in methods {
                for p in &m.params { collect_type_mods(&p.ty, out); }
                if let Some(rt) = &m.ret { collect_type_mods(rt, out); }
            }
        }
        Decl::ExternFn { params, ret, .. } => {
            for p in params {
                collect_type_mods(&p.ty, out);
            }
            if let Some(rt) = ret {
                collect_type_mods(rt, out);
            }
        }
        Decl::Fn(f) => {
            for p in &f.params {
                collect_type_mods(&p.ty, out);
            }
            if let Some(ref rt) = f.ret {
                collect_type_mods(rt, out);
            }
        }
        _ => {}
    }
}

fn collect_type_mods(ty: &TypeExpr, out: &mut BTreeSet<String>) {
    match ty {
        TypeExpr::Qual(m, _) => {
            out.insert(m.clone());
        }
        TypeExpr::Generic { module, name, args } => {
            if let Some(m) = module {
                out.insert(m.clone());
            } else if name == "Vec" || name == "Buf" {
                out.insert(name.clone());
            }
            for a in args {
                collect_type_mods(a, out);
            }
        }
        TypeExpr::Ptr { inner, .. }
        | TypeExpr::Slice(inner)
        | TypeExpr::Array { inner, .. }
        | TypeExpr::Opt(inner) => collect_type_mods(inner, out),
        TypeExpr::FnPtr { params, ret } | TypeExpr::Closure { params, ret, .. } => {
            for p in params {
                collect_type_mods(p, out);
            }
            if let Some(rt) = ret {
                collect_type_mods(rt, out);
            }
        }
        TypeExpr::Tuple(elems) => {
            for e in elems {
                collect_type_mods(e, out);
            }
        }
        TypeExpr::Named(n) if n == "Vec" || n == "Buf" => { out.insert(n.clone()); }
        TypeExpr::Named(_) | TypeExpr::Void => {}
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
pub struct CompileOpts {
    pub release: bool,
    pub unchecked: bool,
    pub opt: bool,
    pub warn_leaks: bool,
    pub freestanding: bool,
    pub stack_limit: Option<u64>,
}

pub fn compile_mir(files: &[PathBuf], co: CompileOpts, mut timings: Option<&mut Timings>) -> Result<(Checked, MirProgram), i32> {
    match load_and_check_timed(files, CheckOpts { warn_leaks: co.warn_leaks, freestanding: co.freestanding, stack_limit: co.stack_limit }, timings.as_deref_mut()) {
        Ok((sm, checked, diags)) => {
            if !diags.items.is_empty() { eprint!("{}", diags.render_human(&sm)); }
            let tl = Instant::now();
            let mut mir = match mir::try_lower_opts(&checked, co.release, co.unchecked) {
                Ok(m) => m,
                Err(e) => { eprintln!("qqc: {e}"); return Err(1); }
            };
            let dl = tl.elapsed();
            let to = Instant::now();
            if co.opt { mir::optimize(&mut mir); }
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
            Ok((checked, mir))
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

pub fn finish_run(mir: &MirProgram, res: &RunResult, label: &str, returns_val: bool) -> i32 {
    if let Some(code) = res.trapped {
        eprintln!("qqc [{label}]: trapped with code 0x{code:02x}");
        return 1;
    }
    if res.err_tag != 0 {
        eprintln!(
            "qqc [{label}]: returned error '{}' (0x{:08x})",
            err_tag_name(mir, res.err_tag),
            res.err_tag
        );
        return 1;
    }
    if returns_val {
        (res.value & 255) as i32
    } else {
        0
    }
}
