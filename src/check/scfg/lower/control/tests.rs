use super::*;
use crate::ast::{Arena, Program};
use crate::span::DiagBag;

fn lower_source(src: &str) -> Scfg {
    let mut sm = SourceMap::new();
    let file = sm.add("test.qq", None, src.into());
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let tokens = crate::lexer::lex(file, src, &mut diags);
    let module = crate::parser::parse_module("test".into(), file, &tokens, &mut arena, &mut diags);
    let c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
    assert!(!diags.has_errors(), "{}", diags.render_json(&sm));
    let sig = c.fns.iter().find(|f| f.name == "f").unwrap();
    let (_, _, _, _, body) = c.fn_bodies.iter().find(|(id, ..)| *id == sig.id).unwrap();
    let facts = Facts::new(&c);
    let cfg = lower_fn(&c, &sm, &facts, sig, body);
    assert!(!cfg.failed);
    cfg
}

#[test]
fn final_elif_preserves_continuation() {
    let cfg = lower_source("f(a,b bool) uint:\n if a: return 1\n elif b: return 2\n return 3\n");
    let returns: Vec<_> = cfg.ops.iter().filter(|op| op.kind == SC_EXIT && op.subkind == SC_RETURN)
        .map(|op| op.span.line).collect();
    assert_eq!(returns, [2, 3, 4]);
}

#[test]
fn aggregate_initialization_consumes_owned_temporaries() {
    let cfg = lower_source(concat!("struct Owner: n uint\nOwner.close(): _=n\n",
        "struct Pair: a Owner, b Owner\nf() { use p=Pair{Owner{1},Owner{2}} }\n"));
    let drops: Vec<_> = cfg.ops.iter().filter(|op| op.kind == SC_DROP).collect();
    assert_eq!(drops.len(), 1);
    assert_eq!(drops[0].subkind, 0);
    assert_eq!(cfg.places[drops[0].place as usize].root_kind, SC_ROOT_LOCAL);
}

#[test]
fn match_drops_only_owned_parts_of_the_selected_arm() {
    let cfg = lower_source(concat!(
        "struct Leaf: n uint\nLeaf.close(): _=n\n",
        "enum E: Pair(Leaf,Leaf), One(Leaf), Empty\n",
        "make() E: E.Pair(Leaf{1},Leaf{2})\n",
        "f():\n match make():\n  One(x) | Pair(_,x): _=x.n\n  _: return\n"));
    let drops: Vec<_> = cfg.ops.iter().filter(|o| o.kind == SC_DROP).map(|o| {
        let p = cfg.places[o.place as usize];
        let field = (p.projection_len > 0).then(|| cfg.projections[p.projection_start as usize].value);
        (o.span.line, p.root_kind, field)
    }).collect();
    assert_eq!(drops, [
        (7, SC_ROOT_TEMP, Some(0)), (7, SC_ROOT_LOCAL, None), (8, SC_ROOT_TEMP, None),
    ]);
    let value = cfg.ops.iter().find(|o| o.kind == SC_CALL && o.span.line == 6).unwrap().dst;
    assert!(cfg.ops.iter().filter(|o| o.kind == SC_DROP && o.subkind == 2)
        .all(|o| cfg.places[o.place as usize].root == cfg.places[value as usize].root));
}

#[test]
fn unpack_reuses_existing_local_places() {
    let cfg = lower_source("f() uint:\n x=1\n y=2\n x,y=(3,4)\n x+y\n");
    let roots = |line| cfg.ops.iter().filter(|op| op.span.line == line && op.place != SC_NO)
        .map(|op| { let p = cfg.places[op.place as usize]; (p.root_kind, p.root) }).collect::<Vec<_>>();
    let declared: Vec<_> = roots(2).into_iter().chain(roots(3)).collect();
    assert_eq!(declared.len(), 2);
    assert_eq!(roots(4), declared);
}

#[test]
fn unpack_reuses_parameter_place() {
    for name in ["x", "self"] {
        let cfg = lower_source(&format!("f({name} uint) uint:\n {name},y=(2,3)\n {name}+y\n"));
        let assigned: Vec<_> = cfg.ops.iter().filter(|op| op.kind == SC_MOVE && op.subkind == 1)
            .map(|op| { let p = cfg.places[op.dst as usize]; (p.root_kind, p.root) }).collect();
        assert_eq!(assigned, [(SC_ROOT_PARAM, 1), (SC_ROOT_LOCAL, 1)]);
    }
}

#[test]
fn receiver_shadow_unpacks_into_existing_local() {
    let cfg = lower_source("struct R: n uint\nR.f() uint:\n self uint=2\n value uint=3\n self,value=(4,5)\n self+value\n");
    let assigned: Vec<_> = cfg.ops.iter().filter(|op| op.kind == SC_MOVE && op.subkind == 1)
        .map(|op| { let p = cfg.places[op.dst as usize]; (p.root_kind, p.root) }).collect();
    assert_eq!(assigned, [(SC_ROOT_LOCAL, 0), (SC_ROOT_LOCAL, 1)]);
}

#[test]
fn lambda_records_each_local_and_parameter_capture() {
    let cfg = lower_source("gate(keep Fn() uint) uint: keep()\nf(p uint) uint:\n x=1\n gate(|| x+p)\n");
    let captures: Vec<_> = cfg.ops.iter().filter(|op| op.kind == SC_BORROW && op.subkind == 3).collect();
    let roots: Vec<_> = captures.iter().map(|op| {
        let place = cfg.places[op.place as usize];
        (place.root_kind, place.root)
    }).collect();
    assert_eq!(roots, [(SC_ROOT_LOCAL, 1), (SC_ROOT_PARAM, 1)]);
    assert_eq!(captures[0].dst, captures[1].dst);
    assert_eq!(captures[0].origin_expr, captures[1].origin_expr);
}
