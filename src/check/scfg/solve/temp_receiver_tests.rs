use super::*;
use crate::ast::{Arena, Program};
use crate::span::{DiagBag, SourceMap};

#[test]
fn temporary_mutating_receivers_require_codegen_cleanup_without_rejecting_named_or_independent_calls() {
    let source = concat!(
        "struct Own: n uint\nOwn.close(): _=0\n",
        "Own.next() Own { n=0; Own{} }\n",
        "Own.generic<T>() Own { n=0; Own{} }\nOwn.end(): close()\n",
        "struct Target: p ?*uint\nOwn.send(dst *Target,p *uint): dst.p=p\n",
        "Own.bump() uint { n++; n }\nOwn.touch(): n=1\n",
        "Own.get() uint: n\nOwn.fresh() Own: Own{}\n",
        "temporary() Own: Own{}.next()\n",
        "generic_temporary() Own: Own{}.generic<uint>()\nclose_temporary(): Own{}.end()\n",
        "store_temporary() { x uint=1; dst=Target{}; Own{}.send(&dst,&x) }\n",
        "bound() Own { x=Own{}; x.next() }\n",
        "borrowed(p *Own) Own: p.next()\n",
        "readonly() uint: Own{}.get()\nreadonly_owner() Own: Own{}.fresh()\n",
        "scalar() uint: Own{}.bump()\nvoid_result(): Own{}.touch()\n",
        "trusted() Own uses mem: trust { Own{}.next() }\n",
    );
    let mut sm = SourceMap::new();
    let file = sm.add("temp_receiver.qq", None, source.into());
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let tokens = crate::lexer::lex(file, source, &mut diags);
    let module = crate::parser::parse_module("temp_receiver".into(), file, &tokens, &mut arena, &mut diags);
    let c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
    assert_eq!(diags.items.iter().map(|d| d.code).collect::<Vec<_>>(), ["E123"; 4], "{}", diags.render_json(&sm));
    let facts = Facts::new(&c);
    let sum = super::super::summary::build_summaries(&c, &sm, &facts);
    for (name, rejects) in [("temporary", true), ("generic_temporary", true), ("close_temporary", true), ("store_temporary", true), ("bound", false), ("borrowed", false), ("readonly", false), ("readonly_owner", false), ("scalar", false), ("void_result", false), ("trusted", false)] {
        let sig = c.fns.iter().find(|f| f.name == name).unwrap();
        let body = &c.fn_bodies.iter().find(|b| b.0 == sig.id).unwrap().4;
        let cfg = super::super::lower_fn(&c, &sm, &facts, sig, body);
        let out = solve_cfg(&c, &cfg, &sum, &facts);
        assert!(!cfg.failed && out.converged && !out.widened, "{name}");
        if rejects {
            assert_eq!(out.diags.len(), 1, "{name} {:?}", out.diags);
            assert_eq!(out.diags[0].kind, DIAG_TEMP_RECEIVER, "{name} {:?}", out.diags);
            assert_eq!(diag_code(out.diags[0].kind), "E123");
            assert_eq!(diag_msg(out.diags[0].kind), "bind the temporary receiver before calling a mutating method");
        } else { assert!(out.diags.is_empty(), "{name} {:?}", out.diags); }
    }
}
