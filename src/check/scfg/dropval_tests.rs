use super::*;
use crate::ast::{Arena, Program};
use crate::span::DiagBag;

#[test]
fn no_cleanup_drop_preserves_storage_and_evaluates_arguments() {
    let source = concat!(
        "struct Owner: n uint\nOwner.close(): _=n\n",
        "struct Empty: cells Owner[0]\n",
        "noop(p *uint): drop_val(p)\nempty(p *Empty): drop_val(p)\n",
        "touch(p *uint) *uint { *p+=1; p }\n",
        "effect(p *uint): drop_val(touch(p))\n",
        "finish(p *Owner): drop_val(p)\n",
        "scalar() uint { n uint=37; drop_val(&n); drop_val(&n); n }\n",
        "wrapped() uint { n uint=37; noop(&n); effect(&n); n }\n",
        "zero() { x Empty; drop_val(&x); empty(&x); _=x }\n",
        "closed() uint { x=Owner{1}; drop_val(&x); x.n }\n",
        "closed_helper() uint { x=Owner{1}; finish(&x); x.n }\n",
    );
    let mut sm = SourceMap::new();
    let file = sm.add("dropval.qq", None, source.into());
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let tokens = crate::lexer::lex(file, source, &mut diags);
    let module = crate::parser::parse_module("dropval".into(), file, &tokens, &mut arena, &mut diags);
    let c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
    assert!(diags.items.iter().all(|d| d.code.starts_with("E12") || d.code.starts_with("E13")), "{}", diags.render_json(&sm));
    let facts = Facts::new(&c);
    let sum = summary::build_summaries(&c, &sm, &facts);
    for (name, closes) in [("noop", false), ("empty", false), ("effect", false), ("finish", true)] {
        let sig = c.fns.iter().find(|f| f.name == name).unwrap();
        assert_eq!(sum.fns[sig.id.0 as usize].close_p & 2 != 0, closes, "{name}");
        if name == "effect" { assert_ne!(sum.fns[sig.id.0 as usize].mut_p & 2, 0); }
    }
    for (name, closed) in [("scalar", false), ("wrapped", false), ("zero", false), ("closed", true), ("closed_helper", true)] {
        let sig = c.fns.iter().find(|f| f.name == name).unwrap();
        let body = &c.fn_bodies.iter().find(|body| body.0 == sig.id).unwrap().4;
        let cfg = lower_fn(&c, &sm, &facts, sig, body);
        assert!(!cfg.failed, "{name}");
        let out = solve::solve_cfg(&c, &cfg, &sum, &facts);
        assert!(out.converged && !out.widened, "{name}");
        if closed { assert!(out.diags.iter().any(|d| d.kind == solve::DIAG_CLOSED), "{name} {:?}", out.diags); }
        else { assert!(out.diags.is_empty(), "{name} {:?}", out.diags); }
    }
}
