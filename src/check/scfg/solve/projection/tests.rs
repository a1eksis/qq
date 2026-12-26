use super::*;
use crate::ast::{Arena, Program};
use crate::span::{DiagBag, SourceMap, Span};

#[test]
fn with_field_address_tracks_the_pointer_target_field() {
    let mut c = crate::check::check(Program { arena: Arena::default(), modules: vec![] },
        &SourceMap::new(), &mut DiagBag::default());
    let field = c.program.arena.expr(Expr::Ident("data".into()), Span::default());
    c.expr_res.insert(field, ExprRes::WithField("p".into(), crate::types::StructId(0), 1));
    let addr = c.program.arena.expr(Expr::AddrOf(field), Span::default());
    let mut cfg = Scfg::new(0);
    let pointer = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_LOCAL, root: 0, ..ScfgPlace::default() });
    let projected = cfg.project(pointer, ScfgProjection { kind: SC_PROJ_FIELD, value: 1, origin_expr: field.0 });
    let result = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_TEMP, root: 0, ..ScfgPlace::default() });
    let target = root_key(&cfg, pointer) + 1;
    let mut st = State::default();
    let _ = add_dep(&mut st, Dep { place: place_key(&cfg, pointer), target, kind: 2, address: true, ..Dep::default() });
    let mut operation = op(SC_BORROW).data(result, pointer, projected).flag(true);
    operation.origin_expr = addr.0;
    borrow(&c, &cfg, &mut st, &Summary::default(), operation, false, &mut vec![]);
    assert!(st.deps.iter().any(|d| d.place == place_key(&cfg, result) && d.target == compose_field(target, 1)));
}

#[test]
fn reborrowed_temporary_keeps_its_arena_backing() {
    let c = crate::check::check(Program { arena: Arena::default(), modules: vec![] },
        &SourceMap::new(), &mut DiagBag::default());
    let mut cfg = Scfg::new(0);
    let source = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_TEMP, root: 0, ..ScfgPlace::default() });
    let result = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_TEMP, root: 1, ..ScfgPlace::default() });
    let arena = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_LOCAL, root: 0, ..ScfgPlace::default() });
    let (source_key, result_key, arena_key) =
        (place_key(&cfg, source), place_key(&cfg, result), place_key(&cfg, arena));
    let origin = ScfgSpan { line: 4, ..ScfgSpan::default() };
    let invalidation = ScfgSpan { line: 8, ..ScfgSpan::default() };
    let read = ScfgSpan { line: 9, ..ScfgSpan::default() };
    let mut st = State::default();
    let _ = add_dep(&mut st, Dep { place: source_key, target: arena_key, origin, kind: 3, ..Dep::default() });
    borrow(&c, &cfg, &mut st, &Summary::default(),
        op(SC_BORROW).data(result, source, source), false, &mut vec![]);
    assert!(st.deps.iter().any(|d| d.place == result_key && d.target == arena_key && d.origin == origin && d.kind == 3));
    st.inval(arena_key, invalidation, true);
    let mut out = vec![];
    check_read(&cfg, &st, result, read, true, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].kind, DIAG_VIEW_MUT);
    assert_eq!((out[0].primary.line, out[0].origin.line, out[0].invalidation.line), (9, 4, 8));
}

#[test]
fn unknown_index_close_uses_all_stored_pointer_targets() {
    let c = crate::check::check(Program { arena: Arena::default(), modules: vec![] },
        &SourceMap::new(), &mut DiagBag::default());
    let mut cfg = Scfg::new(0);
    let array = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_LOCAL, root: 0, ..ScfgPlace::default() });
    let indexed = cfg.project(array, ScfgProjection { kind: SC_PROJ_INDEX, value: SC_NO, origin_expr: SC_NO });
    let root = root_key(&cfg, array);
    let mut st = State::default();
    for index in 0..2 {
        let _ = add_dep(&mut st, Dep { place: compose_field(root, index), target: root + index + 1, ..Dep::default() });
    }
    close(&c, &cfg, &mut st, &Facts::new(&c), 0, op(SC_CLOSE).data(SC_NO, SC_NO, indexed), false, &mut vec![]);
    assert!(event(&st.closed, root + 1).is_some());
    assert!(event(&st.closed, root + 2).is_some());
}

#[test]
fn indexed_temporary_addresses_resolve_the_typed_pointer_prefix() {
    let decl = "struct Cell: data uint[2]\nstruct Holder: pad uint,p *Cell\nstruct Outer: h Holder\n";
    let pair = "struct Cell: left,right uint[2]\nstruct Holder: pad uint,p *Cell\n";
    let cases = [
        (format!("{decl}f(input *Cell) *uint: &Holder{{0,input}}.p.data[0]\n"), 0),
        (format!("{decl}f(input *Cell) *uint: &Outer{{Holder{{0,input}}}}.h.p.data[0]\n"), 0),
        ("struct Holder: data []uint\nf(input []uint) *uint: &Holder{input}.data[0]\n".into(), 0),
        (format!("{pair}f(input *Cell) uint {{ q=&Holder{{0,input}}.p.left[0]; input.right=[3,4]; *q }}\n"), 0),
        (format!("{pair}f(input *Cell) uint {{ q=&Holder{{0,input}}.p.left[0]; input.left=[3,4]; *q }}\n"), DIAG_VIEW_MUT),
        (format!("{decl}f() *uint {{ c=Cell{{[1,2]}}; &Holder{{0,&c}}.p.data[0] }}\n"), DIAG_ESCAPE),
        (format!("{decl}f() *uint: &Cell{{[1,2]}}.data[0]\n"), DIAG_ESCAPE),
        ("struct Owner: data uint[2]\nOwner.close(): _=data[0]\nmake() Owner: Owner{[1,2]}\nf() *uint: &make().data[0]\n".into(), DIAG_ESCAPE),
    ];
    for (source, expected) in cases {
        let mut sm = SourceMap::new();
        let file = sm.add("indexed_address.qq", None, source.clone());
        let mut diags = DiagBag::default();
        let mut arena = Arena::default();
        let tokens = crate::lexer::lex(file, &source, &mut diags);
        let module = crate::parser::parse_module("indexed_address".into(), file, &tokens, &mut arena, &mut diags);
        let c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
        assert!(diags.items.iter().all(|d| d.code.starts_with("E12") || d.code.starts_with("E13")), "{}", diags.render_json(&sm));
        let facts = Facts::new(&c);
        let sum = super::super::super::summary::build_summaries(&c, &sm, &facts);
        let sig = c.fns.iter().find(|f| f.name == "f").unwrap();
        let body = &c.fn_bodies.iter().find(|(fid, ..)| *fid == sig.id).unwrap().4;
        let cfg = super::super::super::lower_fn(&c, &sm, &facts, sig, body);
        assert!(!cfg.failed, "{source}");
        let result = solve_cfg(&c, &cfg, &sum, &facts);
        if expected != 0 { assert!(result.diags.iter().any(|d| d.kind == expected), "{source}\n{:?}", result.diags); }
        else { assert!(result.diags.is_empty(), "{source}\n{:?}", result.diags); }
    }
}
fn findings(source: &str, function: &str) -> Vec<Diag> {
    let mut sm = SourceMap::new();
    let file = sm.add("with_cleanup.qq", None, source.into());
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let tokens = crate::lexer::lex(file, source, &mut diags);
    let module = crate::parser::parse_module("with_cleanup".into(), file, &tokens, &mut arena, &mut diags);
    let c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
    assert!(diags.items.iter().all(|d| d.code.starts_with("E12") || d.code.starts_with("E13")), "{}", diags.render_json(&sm));
    let facts = Facts::new(&c);
    let sum = super::super::super::summary::build_summaries(&c, &sm, &facts);
    let sig = c.fns.iter().find(|f| f.name == function).unwrap();
    let body = &c.fn_bodies.iter().find(|(fid, ..)| *fid == sig.id).unwrap().4;
    let cfg = super::super::super::lower_fn(&c, &sm, &facts, sig, body);
    assert!(!cfg.failed, "{source}");
    solve_cfg(&c, &cfg, &sum, &facts).diags
}

#[test]
fn with_pointer_cleanup_keeps_disjoint_fields_live() {
    let decl = "struct Leaf: n uint,seen *uint\nLeaf.close(): *seen+=n\nstruct Pair: left,right Leaf\nstruct Duo: first,second Pair\n";
    for body in [
        "with x; with &first; left.close(); right.n+x.second.left.n",
        "with &x.first; left.close(); if true { with &x.second; right.close(); left.close() }; right.close(); 0",
    ] {
        let source = format!("{decl}f(x *Duo) uint {{ {body} }}\n");
        let ds = findings(&source, "f");
        assert!(ds.is_empty(), "{source}\n{ds:?}");
    }
    let source = format!("{decl}f(early bool) uint {{ a=0; b=0; c=0; d=0; x=Pair{{Leaf{{1,&a}},Leaf{{2,&b}}}}; with &x; if early: right.close(); right=Leaf{{3,&c}}; left.close(); left=Leaf{{4,&d}}; left.n+right.n }}\n");
    let ds = findings(&source, "f");
    assert!(ds.is_empty(), "{source}\n{ds:?}");
}

#[test]
fn with_pointer_cleanup_retains_closed_field_diagnostics() {
    let decl = "struct Leaf: n uint\nLeaf.close(): n=0\nstruct Pair: left,right Leaf\nstruct Duo: first,second Pair\n";
    for (body, expected) in [
        ("with x; left.close(); x.left.close(); 0", DIAG_DBL_CLOSE),
        ("with x; left.close(); left.n", DIAG_CLOSED),
    ] {
        let source = format!("{decl}f(x *Pair) uint {{ {body} }}\n");
        let ds = findings(&source, "f");
        assert!(ds.iter().any(|d| d.kind == expected), "{source}\n{ds:?}");
    }
    let source = format!("{decl}f(x *Duo) uint {{ with &x.first; if true {{ with &x.second; left.close() }}; x.second.left.n }}\n");
    let ds = findings(&source, "f");
    assert!(ds.iter().any(|d| matches!(d.kind, DIAG_CLOSED | DIAG_VIEW_CLOSED)), "{source}\n{ds:?}");
}
