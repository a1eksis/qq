use super::*;
use crate::ast::{Arena, Program};
use crate::span::{DiagBag, SourceMap};

pub(super) fn findings(source: &str) -> Vec<Diag> {
    findings_with(source, "")
}

fn findings_with(source: &str, extra: &str) -> Vec<Diag> {
    findings_in(source, extra, "mem")
}

fn findings_in(source: &str, extra: &str, module_name: &str) -> Vec<Diag> {
    let standard = concat!("struct Arena: data byte[4],used uint\n",
        "Arena.take() str: trust arena { data[:] as str }\n",
        "Arena.reset(): used=0\nArena.rewind(n uint): used=n\n");
    let standard = format!("{standard}{extra}").replace("Arena", if module_name == "pool" { "Pool" } else { "Arena" });
    let mut sm = SourceMap::new();
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let mut modules = Vec::new();
    for (name, text) in [("arena_reset", source), (module_name, standard.as_str())] {
        let file = sm.add(format!("{name}.qq"), None, text.into());
        let tokens = crate::lexer::lex(file, text, &mut diags);
        let mut module = crate::parser::parse_module(name.into(), file, &tokens, &mut arena, &mut diags);
        module.is_std = name == module_name;
        module.origin = 1 + u32::from(module.is_std);
        for import in &mut module.imports { import.target = Some(1); }
        modules.push(module);
    }
    let c = crate::check::check(Program { arena, modules }, &sm, &mut diags);
    assert!(diags.items.iter().all(|d| d.code.starts_with("E12") || d.code.starts_with("E13")), "{}", diags.render_json(&sm));
    let facts = Facts::new(&c);
    let sum = super::super::super::summary::build_summaries(&c, &sm, &facts);
    let sig = c.fns.iter().find(|f| f.name == "f").unwrap();
    let body = &c.fn_bodies.iter().find(|(fid, ..)| *fid == sig.id).unwrap().4;
    let cfg = super::super::super::lower_fn(&c, &sm, &facts, sig, body);
    assert!(!cfg.failed);
    solve_cfg(&c, &cfg, &sum, &facts).diags
}

#[test]
fn projected_owner_return_drops_only_proven_sibling_loans() {
    let mut cfg = Scfg::new(0);
    let record = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_LOCAL, root: 0, ..ScfgPlace::default() });
    let owner = cfg.project(record, ScfgProjection { kind: SC_PROJ_FIELD, value: 0, origin_expr: SC_NO });
    let sibling = cfg.project(record, ScfgProjection { kind: SC_PROJ_FIELD, value: 1, origin_expr: SC_NO });
    let returned = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_TEMP, root: 0, ..ScfgPlace::default() });
    let local = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_LOCAL, root: 1, ..ScfgPlace::default() });
    let (root, sibling, returned, local) = (root_key(&cfg, record), place_key(&cfg, sibling),
        place_key(&cfg, returned), place_key(&cfg, local));
    let sibling_loan = Dep { target: local, kind: 1, address: true, ..Dep::default() };

    let mut st = State::default();
    let _ = add_dep(&mut st, Dep { place: root, ..sibling_loan });
    let _ = add_dep(&mut st, Dep { place: sibling, ..sibling_loan });
    copy_backing(&cfg, &mut st, returned, owner, 0);
    assert!(!st.deps.iter().any(|d| d.place == returned && d.target == local));

    let mut uncertain = State::default();
    let _ = add_dep(&mut uncertain, Dep { place: root, conditional: true, ..sibling_loan });
    let _ = add_dep(&mut uncertain, Dep { place: sibling, conditional: true, ..sibling_loan });
    copy_backing(&cfg, &mut uncertain, returned, owner, 0);
    assert!(uncertain.deps.iter().any(|d| d.place == returned && d.target == local));

    let mut saturated = State { saturated: true, ..State::default() };
    let _ = add_dep(&mut saturated, Dep { place: root, ..sibling_loan });
    let _ = add_dep(&mut saturated, Dep { place: sibling, ..sibling_loan });
    copy_backing(&cfg, &mut saturated, returned, owner, 0);
    assert!(saturated.deps.iter().any(|d| d.place == returned && d.target == local));
}

#[test]
fn scalar_arena_reset_invalidates_allocations_and_preserves_descriptor_addresses() {
    let declarations = "import std/mem\nstruct Row: text str\npack(s str) Row: Row{s}\n";
    for reset in ["a.reset()", "a.rewind(0)", "p.reset()", "p.rewind(0)"] {
        let source = format!("{declarations}f() uint:\n a mem.Arena\n p=&a\n v=a.take()\n r=pack(v)\n {reset}\n r.text.len\n");
        let out = findings(&source);
        let finding = out.iter().find(|d| d.kind == DIAG_VIEW_MUT).unwrap_or_else(|| panic!("{source}\n{out:?}"));
        assert_eq!((finding.primary.line, finding.primary.col, finding.origin.line, finding.origin.col,
            finding.invalidation.line, finding.invalidation.col), (10, 2, 7, 4, 9, 2), "{out:?}");
        let pointer = format!("{declarations}f() uint:\n a mem.Arena\n p=&a\n v=a.take()\n {reset}\n p.used\n");
        assert!(findings(&pointer).is_empty(), "{pointer}");
    }
    let source = format!("{declarations}f() uint {{ a mem.Arena; v=a.take(); r=pack(v); r.text.len }}\n");
    assert!(findings(&source).is_empty(), "{source}");
}

#[test]
fn implicit_self_reset_invalidates_its_arena_allocations() {
    for reset in ["reset()", "rewind(0)"] {
        let extra = format!("Arena.f() uint:\n v=take()\n {reset}\n v.len\n");
        let out = findings_with("import std/mem\n", &extra);
        let finding = out.iter().find(|d| d.kind == DIAG_VIEW_MUT).unwrap_or_else(|| panic!("{extra}\n{out:?}"));
        assert_eq!((finding.primary.line, finding.primary.col, finding.origin.line, finding.origin.col,
            finding.invalidation.line, finding.invalidation.col), (8, 2, 6, 4, 7, 2), "{out:?}");
    }
}

#[test]
fn pool_reset_and_rewind_invalidate_only_allocation_loans() {
    for reset in ["p.reset()", "p.rewind(0)"] {
        let source = format!("import std/pool\nf() uint {{ a pool.Pool; p=&a; v=a.take(); {reset}; v.len }}\n");
        assert!(findings_in(&source, "", "pool").iter().any(|d| d.kind == DIAG_VIEW_MUT), "{source}");
        let source = format!("import std/pool\nf() uint {{ a pool.Pool; p=&a; v=a.take(); {reset}; p.used }}\n");
        assert!(findings_in(&source, "", "pool").is_empty(), "{source}");
    }
}

#[test]
fn scalar_cursor_and_unrelated_reset_names_keep_external_views_live() {
    let declarations = "struct Cursor: text str,pos uint\nCursor.view() str: text\nCursor.reset(): pos=0\nCursor.rewind(n uint): pos=n\n";
    for reset in ["c.reset()", "c.rewind(0)", "p.reset()", "p.rewind(0)"] {
        let source = format!("{declarations}f(input str) str {{ c=Cursor{{input 0}}; p=&c; v=c.view(); {reset}; v }}\n");
        assert!(super::tests::findings(&source).is_empty(), "{source}");
    }
    for name in ["reset", "rewind"] {
        let source = format!("import std/mem\n{name}(): _=0\nf() uint {{ a mem.Arena; v=a.take(); {name}(); v.len }}\n");
        assert!(findings(&source).is_empty(), "{source}");
    }
}
