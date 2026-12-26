use super::*;
use crate::ast::{Arena, Program, Stmt};
use crate::span::{DiagBag, SourceMap, Span};

#[test]
fn call_alias_follows_aggregate_descendants_at_both_hops() {
    let mut c = crate::check::check(Program { arena: Arena::default(), modules: vec![] },
        &SourceMap::new(), &mut DiagBag::default());
    let ty = c.types.intern(Ty::Ptr { inner: c.types.u8_, is_const: false });
    let callee = c.program.arena.expr(Expr::Ident("f".into()), Span::default());
    let mut cfg = Scfg::new(0);
    let mut args = vec![];
    for i in 0..2 {
        let id = c.program.arena.expr(Expr::Ident(format!("a{i}")), Span::default());
        c.expr_res.insert(id, ExprRes::Global(crate::types::GlobalId(i)));
        c.expr_ty.insert(id, ty);
        args.push(crate::ast::CallArg { name: None, value: id });
        let place = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_GLOBAL, root: i, ..ScfgPlace::default() });
        cfg.values.push(place);
    }
    let eid = c.program.arena.expr(Expr::Call { callee, args, type_args: vec![] }, Span::default());
    let root = (SC_ROOT_GLOBAL as u64) << 56;
    let mut st = State::default();
    let _ = add_dep(&mut st, Dep { place: compose_field(root, 0), target: root + 2, kind: 1, ..Dep::default() });
    let _ = add_dep(&mut st, Dep { place: compose_field(root + 2, 0), target: root + 1, kind: 1, ..Dep::default() });
    let mut operation = op(SC_CALL).targets(2, 0);
    operation.origin_expr = eid.0; operation.aux = 0;
    let facts = Facts::new(&c);
    assert!(check_alias(&c, &cfg, &st, &facts, &Summary::default(), operation, Default::default()));
    st.deps[1].place = compose_field(root + 3, 0);
    assert!(!check_alias(&c, &cfg, &st, &facts, &Summary::default(), operation, Default::default()));
}

#[test]
fn embedded_trust_statements_contribute_nested_mutations() {
    let mut c = crate::check::check(Program { arena: Arena::default(), modules: vec![] },
        &SourceMap::new(), &mut DiagBag::default());
    let target = c.program.arena.expr(Expr::Ident("g".into()), Span::default());
    c.expr_res.insert(target, ExprRes::Global(crate::types::GlobalId(0)));
    let stmt = c.program.arena.stmt(Stmt::IncDec { target, inc: true }, Span::default());
    let body = c.program.arena.expr(Expr::Trust { is_arena: false, body: vec![stmt] }, Span::default());
    let mut out = vec![];
    nested_mutations(&c, &Scfg::new(0), &State::default(), &Summary::default(), body, &mut out, 0);
    assert_eq!(out, vec![(SC_ROOT_GLOBAL as u64) << 56]);
}

fn with_call(source: &str, inspect: impl FnOnce(&Checked, &Scfg, &Facts, &Summary, ScfgOp)) {
    let mut sm = SourceMap::new();
    let file = sm.add("alias.qq", None, source.into());
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let tokens = crate::lexer::lex(file, source, &mut diags);
    let module = crate::parser::parse_module("alias".into(), file, &tokens, &mut arena, &mut diags);
    let c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
    assert!(diags.items.iter().all(|d| d.code.starts_with("E12") || d.code.starts_with("E13")), "{}", diags.render_json(&sm));
    let facts = Facts::new(&c);
    let sum = super::super::super::summary::build_summaries(&c, &sm, &facts);
    let sig = c.fns.iter().find(|f| f.name == "f").unwrap();
    let body = &c.fn_bodies.iter().find(|(fid, ..)| *fid == sig.id).unwrap().4;
    let cfg = super::super::super::lower_fn(&c, &sm, &facts, sig, body);
    assert!(!cfg.failed);
    let operation = *cfg.ops.iter().find(|op| op.kind == SC_CALL && op.subkind == 0).unwrap();
    inspect(&c, &cfg, &facts, &sum, operation);
}

#[test]
fn dynamic_split_accepts_scalar_field_leaves_and_rejects_view_fields() {
    for (ty, expected) in [("uint", true), ("[]uint", false)] {
        let source = format!("struct Options: gain {ty}\nblend(x,y []uint,k {ty}): x[0]=y[0]\nf(a []uint,m uint,opt Options) {{ l=a[..m]; r=a[m..]; blend(k=opt.gain,y=r,x=l) }}\n");
        with_call(&source, |c, _, facts, sum, op| {
            let id = ExprId(op.origin_expr);
            let Expr::Call { callee, .. } = *c.program.arena.get_expr(id).0 else { unreachable!() };
            assert!(split_contract(c, sum, id, callee, call_summary(c, sum, id.0)));
            assert_eq!(dynamic_split_ok(c, facts, id, false), expected, "{source}");
        });
    }
}

#[test]
fn copied_string_slots_keep_backing_alias_dependencies() {
    with_call("copy(x []str,y str): x[0]=y\nf(s []str): copy(s,s[0])\n", |c, cfg, facts, sum, op| {
        let mut st = State::default();
        assert!(!check_alias(c, cfg, &st, facts, sum, op, call_summary(c, sum, op.origin_expr)));
        let first = actual_args(c, op.origin_expr).next().unwrap().expr;
        let source = cfg.values[op.aux as usize + 1];
        let _ = add_dep(&mut st, Dep { place: place_key(cfg, source), target: expr_key(c, cfg, first, 0), ..Dep::default() });
        assert!(check_alias(c, cfg, &st, facts, sum, op, call_summary(c, sum, op.origin_expr)));
    });
}

#[test]
fn copied_vector_elements_retain_their_own_access_mode() {
    let source = concat!(
        "import std/vec\nstruct Row: key const *uint, fields vec.Vec<*uint>\n",
        "Row.first() const *uint: key\n",
        "copy(h *Row) Row uses alloc: Row{h.first(),vec.from<*uint>(h.fields[..])}\n",
        "apart(h,t *Row) Row uses alloc: Row{h.first(),vec.from<*uint>(t.fields[..])}\n",
        "struct Words: key str, fields vec.Vec<str>\nWords.first() str: key\n",
        "Words.edit() str { fields[0]=\"new\"; key }\n",
        "read(h *Words) Words uses alloc: Words{h.first(),vec.from<str>(h.fields[..])}\n",
        "update(h *Words) Words uses alloc: Words{h.edit(),vec.from<str>(h.fields[..])}\n");
    let mut sm = SourceMap::new();
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let mut modules = Vec::new();
    let mut paths = vec![String::from("alias")];
    while let Some(path) = paths.get(modules.len()).cloned() {
        let name = path.rsplit('/').next().unwrap();
        let file = format!("{path}.qq");
        let src = if modules.is_empty() { source.into() } else { std::fs::read_to_string(&file).unwrap() };
        let fid = sm.add(file, None, src);
        let tokens = crate::lexer::lex(fid, &sm.get(fid).src, &mut diags);
        let mut m = crate::parser::parse_module(name.into(), fid, &tokens, &mut arena, &mut diags);
        m.is_std = !modules.is_empty();
        m.origin = 1 + u32::from(m.is_std);
        for imp in &mut m.imports {
            assert!(imp.path.starts_with("std/"));
            if !paths.contains(&imp.path) { paths.push(imp.path.clone()); }
            imp.target = paths.iter().position(|p| *p == imp.path);
        }
        modules.push(m);
    }
    let c = crate::check::check(Program { arena, modules }, &sm, &mut diags);
    assert!(diags.items.iter().all(|d| d.code == "E132"), "{}", diags.render_json(&sm));
    let facts = Facts::new(&c);
    let sum = super::super::super::summary::build_summaries(&c, &sm, &facts);
    for (name, expected) in [("copy", Some((4, 30))), ("apart", None), ("read", None), ("update", Some((10, 36)))] {
        let sig = c.fns.iter().find(|f| f.module == 0 && f.name == name).unwrap();
        let cfg = super::super::super::lower_fn(&c, &sm, &facts, sig, &c.fn_bodies[sig.id.0 as usize].4);
        assert!(!cfg.failed);
        let out = solve_cfg(&c, &cfg, &sum, &facts).diags;
        let alias = out.iter().find(|d| d.kind == DIAG_ALIAS_MUT);
        assert_eq!(alias.map(|d| (d.primary.line, d.primary.col)), expected, "{name} {out:?}");
        if expected.is_none() { assert!(out.is_empty(), "{name} {out:?}"); }
    }
}

#[test]
fn copied_plain_values_do_not_reserve_their_source_storage() {
    for source in [
        "struct Item: x uint\nstep(p *uint) uint { *p+=1; *p }\nread(a Item,n uint) uint: a.x+n\nf() uint { a=Item{2}; read(a,step(&a.x)) }\n",
        "step(p *uint) uint { *p+=1; *p }\nread(a uint[2],n uint) uint: a[0]+n\nf() uint { a=[2,3]; read(a,step(&a[0])) }\n",
        "struct Item: x uint\nstruct Pair: first Item, second uint\nstep(p *uint) uint { *p+=1; *p }\nf() Pair { a=Item{2}; Pair{a,step(&a.x)} }\n",
        "struct Pair: first uint[2], second uint\nstep(p *uint) uint { *p+=1; *p }\nf() Pair { a=[2,3]; Pair{a,step(&a[0])} }\n",
    ] {
        with_call(source, |c, cfg, facts, sum, _| {
            let out = solve_cfg(c, cfg, sum, facts);
            assert!(out.converged && !out.widened);
            assert!(out.diags.is_empty(), "{source}\n{:?}", out.diags);
        });
    }
}

#[test]
fn copied_plain_value_exemption_keeps_coerced_and_embedded_views() {
    for source in [
        "change(a *uint[2]) uint { (*a)[0]=7; 1 }\nread(a []uint,n uint) uint: a[0]+n\nf() uint { a=[2,3]; read(a,change(&a)) }\n",
        "struct View: data []uint\nchange(a *uint[2]) uint { (*a)[0]=7; 1 }\nread(a View,n uint) uint: a.data[0]+n\nf() uint { a=[2,3]; read(View{a},change(&a)) }\n",
        "struct View: data []uint, n uint\nchange(a *uint[2]) uint { (*a)[0]=7; 1 }\nf() View { a=[2,3]; View{a,change(&a)} }\n",
        "change(a *uint[2]) uint { (*a)[0]=7; 1 }\nf(cb fn([]uint,uint) uint) uint { a=[2,3]; cb(a,change(&a)) }\n",
        "enum Value: Pair([]uint,uint)\nchange(a *uint[2]) uint { (*a)[0]=7; 1 }\nf() { a=[2,3]; _=Value.Pair(a,change(&a)) }\n",
        "enum Value: Pair(data: []uint,n: uint)\nchange(a *uint[2]) uint { (*a)[0]=7; 1 }\nf() { a=[2,3]; _=Value.Pair(n=change(&a),data=a) }\n",
        "enum Value<T>: Pair(T,uint)\nchange(a *uint[2]) uint { (*a)[0]=7; 1 }\nf() { a=[2,3]; _=Value<[]uint>.Pair(a,change(&a)) }\n",
        "enum Value: Pair(?[]uint,uint)\nchange(a *uint[2]) uint { (*a)[0]=7; 1 }\nf() { a=[2,3]; _=Value.Pair(a,change(&a)) }\n",
    ] {
        with_call(source, |c, cfg, facts, sum, _| {
            let out = solve_cfg(c, cfg, sum, facts);
            assert!(out.converged && !out.widened);
            assert!(out.diags.iter().any(|d| d.kind == DIAG_ALIAS_MUT), "{source}\n{:?}", out.diags);
        });
    }
}

#[test]
fn ordinary_ptr_fields_follow_typed_projections_and_indexed_addresses() {
    let write = "write(a *uint,b const *uint): *a=*b\n";
    for field in ["ptr", "selected"] {
        let decl = format!("struct R: {field} uint,other uint\n{write}");
        for (param, left, right, aliases) in [
            ("R", format!("r.{field}"), "r.other".to_string(), false),
            ("R", format!("r.{field}"), format!("r.{field}"), true),
            ("R[2]", format!("r[0].{field}"), format!("r[1].{field}"), false),
            ("R[2]", format!("r[0].{field}"), format!("r[0].{field}"), true),
        ] {
            let source = format!("{decl}f(r {param}) {{ write(&{left},&{right}) }}\n");
            with_call(&source, |c, cfg, facts, sum, _| {
                let out = solve_cfg(c, cfg, sum, facts).diags;
                assert_eq!(out.iter().any(|d| d.kind == DIAG_ALIAS_MUT), aliases, "{source}\n{out:?}");
            });
        }
        let source = format!("struct R: {field} *uint,other *uint\n{write}f() {{ a=1; b=2; c=3; r=[R{{&a,&b}},R{{&a,&c}}]; write(r[0].{field},r[1].{field}) }}\n");
        with_call(&source, |c, cfg, facts, sum, op| {
            let out = solve_cfg(c, cfg, sum, facts).diags;
            assert!(out.iter().any(|d| d.kind == DIAG_ALIAS_MUT && d.primary == op.span), "{source}\n{out:?}");
        });
    }
}

#[test]
fn slot_addresses_track_descriptor_writes_between_operands() {
    let decl = concat!(
        "write(a *uint,k uint,b const *uint): *a=*b+k\n",
        "struct R: data []uint,other []uint\n",
        "shift(p *[]uint) uint { *p=(*p)[1..]; 0 }\n",
        "relay(p *[]uint) uint: shift(p)\n",
        "pass(p *[]uint) *[]uint: p\n",
        "R.advance() uint { data=data[1..]; 0 }\n",
        "R.skip() uint { other=other[1..]; 0 }\n",
        "read(p const *[]uint) uint: (*p).len\n");
    for (pointer, middle, aliases) in [
        ("&r.data", "shift(q)", true),
        ("&r.other", "shift(q)", false),
        ("&r.data", "read(q)", false),
        ("&r.data", "relay(q)", true),
        ("&r.data", "shift(pass(q))", true),
        ("&r.other", "shift(pass(q))", false),
        ("&r", "shift(&q.data)", true),
        ("&r", "shift(&(*q).other)", false),
        ("&r", "q.advance()", true),
        ("&r", "q.skip()", true),
    ] {
        let source = format!("{decl}f():\n a=[1,2,3]\n b=[4,5,6]\n r=R{{a[:],b[:]}}\n q={pointer}\n write(&r.data[1],{middle},&r.data[0])\n");
        with_call(&source, |c, cfg, facts, sum, _| {
            let op = cfg.ops.iter().rev().find(|op| op.kind == SC_CALL && op.subkind == 0).unwrap();
            let out = solve_cfg(c, cfg, sum, facts);
            assert!(out.converged && !out.widened);
            assert_eq!(out.diags.iter().any(|d| d.kind == DIAG_ALIAS_MUT && d.primary == op.span), aliases, "{source}\n{:?}", out.diags);
        });
    }
}

#[test]
fn nested_descriptor_replacement_and_element_mutation_have_different_targets() {
    let decl = concat!(
        "struct R: data []uint,other []uint\n",
        "read(p *uint,k uint): *p=k\n",
        "change(p *[]uint) uint { (*p)[0]=0; 0 }\n",
        "shift(p *[]uint) uint { *p=(*p)[1..]; 0 }\n");
    for (effect, aliases) in [
        ("change(&r.data)", true), ("change(q)", true), ("change(&r.other)", false),
        ("shift(&r.data)", false), ("shift(q)", false),
    ] {
        let source = format!("{decl}f():\n a=[1,2]\n b=[3,4]\n r=R{{a[:],b[:]}}\n q=&r.data\n read(&a[0],{effect})\n");
        with_call(&source, |c, cfg, facts, sum, _| {
            let out = solve_cfg(c, cfg, sum, facts);
            assert_eq!(out.diags.iter().any(|d| d.kind == DIAG_ALIAS_MUT), aliases, "{source}\n{:?}", out.diags);
        });
    }
}

#[test]
fn implicit_receiver_keeps_nested_pointer_field_aliases() {
    let source = concat!(
        "struct Box: value uint\n",
        "struct Record: box Box,other *Box\n",
        "Box.put(n uint): value=n\n",
        "Record.issue() uint { box.value++; box.value }\n",
        "f(r *Record) { r.other.put(r.issue()) }\n",
    );
    with_call(source, |c, cfg, facts, sum, _| {
        let out = solve_cfg(c, cfg, sum, facts);
        assert!(out.diags.iter().any(|d| d.kind == DIAG_ALIAS_MUT), "{:?}", out.diags);
    });
}

#[test]
fn scalar_only_implicit_receiver_masks_remain_field_sensitive() {
    let source = concat!(
        "struct R: n uint,m uint\n",
        "R.issue() uint { n++; n }\n",
        "write(p *uint,v uint): *p=v\n",
        "R.f() { write(&m,issue()) }\n",
    );
    with_call(source, |c, cfg, facts, sum, _| {
        let out = solve_cfg(c, cfg, sum, facts);
        assert!(out.converged && !out.widened);
        assert!(out.diags.is_empty(), "{:?}", out.diags);
    });
}

#[test]
fn distinct_pointer_slots_do_not_prove_pointees_disjoint() {
    let source = concat!(
        "struct S: p *uint\n",
        "struct R: selected S\n",
        "write(a **uint,b **uint):\n",
        " *(*a)=1\n",
        " *(*b)=2\n",
        "f(r R[2]) { write(&r[0].selected.p,&r[1].selected.p) }\n",
    );
    with_call(source, |c, cfg, facts, sum, _| {
        let out = solve_cfg(c, cfg, sum, facts);
        assert!(out.converged && !out.widened);
        assert!(out.diags.iter().any(|d| d.kind == DIAG_ALIAS_MUT), "{out:?}");
    });
}

#[test]
fn distinct_indexed_aggregate_addresses_do_not_conflict() {
    let source = concat!(
        "struct Header: kind byte, opt ?byte, tail byte\n",
        "stride<T>(p,q *T) uint: (q as uint)-(p as uint)\n",
        "f(h Header[2]) { stride(&h[0],&h[1]) }\n",
    );
    with_call(source, |c, cfg, facts, sum, _| {
        let out = solve_cfg(c, cfg, sum, facts);
        assert!(out.converged && !out.widened);
        assert!(out.diags.is_empty(), "{out:?}");
    });
}

#[test]
fn scalar_slot_replacement_is_distinct_from_nested_pointee_writes() {
    for (helper, body, expected) in [
        ("clear", "*a=0 as *uint; *b=0 as *uint", false),
        ("deep", "*(*a)=1; *(*b)=2", true),
    ] {
        let source = format!(
            "struct R: p *uint\n{helper}(a,b **uint) uses mem {{ {body} }}\nf(r R[2]) uses mem {{ {helper}(&r[0].p,&r[1].p) }}\n"
        );
        with_call(&source, |c, cfg, facts, sum, op| {
            let out = solve_cfg(c, cfg, sum, facts).diags;
            let alias = out.iter().any(|d| d.kind == DIAG_ALIAS_MUT && d.primary == op.span);
            assert_eq!(alias, expected, "{helper}: {out:?}");
        });
    }
}
