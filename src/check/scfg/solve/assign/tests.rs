use super::*;
use crate::ast::{Arena, Program};
use crate::span::{DiagBag, SourceMap};

fn findings(body: &str, erase_origin: bool) -> Vec<Diag> {
    let source = format!("struct Leaf: n uint\nLeaf.close(): _=n\nstruct Holder: p *Leaf\nstruct Outer: h Holder\nstruct Indirect: link *Holder\nstruct Numbers: data uint[2]\nNumbers.close(): _=data[0]\nf(t,u *Leaf,b bool,other *Holder,outer *Indirect,count uint) {{ {body} }}\n");
    source_findings(&source, erase_origin)
}

fn source_findings(source: &str, erase_origin: bool) -> Vec<Diag> {
    let mut sm = SourceMap::new();
    let file = sm.add("assign.qq", None, source.into());
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let tokens = crate::lexer::lex(file, source, &mut diags);
    let module = crate::parser::parse_module("assign".into(), file, &tokens, &mut arena, &mut diags);
    let c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
    assert!(diags.items.iter().all(|d| d.code.starts_with("E12") || d.code.starts_with("E13")), "{}", diags.render_json(&sm));
    let facts = Facts::new(&c);
    let sum = super::super::super::summary::build_summaries(&c, &sm, &facts);
    let sig = c.fns.iter().find(|f| f.name == "f").unwrap();
    let body = &c.fn_bodies.iter().find(|(fid, ..)| *fid == sig.id).unwrap().4;
    let mut cfg = super::super::super::lower_fn(&c, &sm, &facts, sig, body);
    if erase_origin { for op in &mut cfg.ops { if op.kind == SC_ASSIGN { op.origin_expr = SC_NO; } } }
    solve_cfg(&c, &cfg, &sum, &facts).diags
}

#[test]
fn projected_replacement_keeps_pointer_slots_and_pointees_distinct() {
    for body in [
        "h=Holder{t}; h.p=u; h.p.close(); _=t.n",
        "h=Holder{t}; with &h; p=u; h.p.close(); _=t.n",
        "h=Holder{t}; q=&h; with q; p=u; h.p.close(); _=t.n",
        "h=Holder{t}; q=&h; with q; p.n=4; _=t.n",
        "dst=Numbers{[1,2]}; src=Numbers{[3,4]}; q=&dst; q.data=src.data; src.close(); _=dst.data[0]",
        "n=Outer{Holder{t}}; q=&n.h; q.p=u; n.h.p.close(); _=t.n",
        "n=Outer{Holder{t}}; n.h=Holder{u}; n.h.p.close(); _=t.n",
        "n=Holder{t}; box=Indirect{&n}; box.link.p=u; n.p.close(); _=t.n",
        "n=Holder{t}; if b { other=&n } else { other=&n }; other.p=u; n.p.close(); _=t.n",
    ] { assert!(findings(body, false).is_empty(), "{body}"); }
    for body in [
        "h=Holder{t}; h.p=u; h.p.close(); _=u.n",
        "h=Holder{t}; with &h; p=u; h.p.close(); _=u.n",
        "h=Holder{t}; q=&h; with q; p=u; h.p.close(); _=u.n",
        "h=Holder{t}; h.p.close(); h.p.close()",
        "n=Holder{t}; if b { other=&n }; other.p=u; n.p.close(); _=t.n",
        "n=Holder{t}; while b { other=&n }; other.p=u; n.p.close(); _=t.n",
        "n=Holder{t}; box=Indirect{&n}; if b { outer=&box }; outer.link.p=u; n.p.close(); _=t.n",
    ] { assert!(!findings(body, false).is_empty(), "{body}"); }
    assert!(findings("leaf=Leaf{1}; q=&leaf; q.n=count; _=leaf.n", true).is_empty());
}

#[test]
fn copied_pointer_elements_preserve_iteration_state_after_scalar_writes() {
    for source in [
        "f(s []*uint): for p in s: *p=1\n",
        "f(s []*uint,t []uint) { for p in s { for i in t { *p=i } }; s[0]=s[1] }\n",
        "f(s []*uint): for p in s { q=p; *q=1 }\n",
        "f(p *uint): for q in [p]: *q=1\n",
        concat!("write(p *uint): *p=2\nread(p const *uint) uint: *p\n",
            "f(i uint,p *uint) { vals=[i]; for i,x in vals { tmp=x; write(&tmp); _=read(&i); ",
            "if true { i uint=1; i++ }; x uint=x; write(&x) }; for q in [p] { *q=1 }; i++ }\n"),
    ] { assert!(source_findings(source, false).is_empty(), "{source}"); }
}

#[test]
fn scalar_writes_keep_actual_storage_and_explicit_loan_invalidation() {
    for source in [
        "f() uint { n=0; p=&n; n=1; *p }\n",
        "f() uint { n=0; p=&n; q=&n; *p=1; *q }\n",
        "f() uint { a=[1,2]; v=a[:]; q=&a[0]; *q=1; v[0] }\n",
        "f() uint { a=[1,2]; v=a[:]; for q in [&a[0]] { *q=1 }; v[0] }\n",
        "f(s []*uint) uint { p=s[0]; q=&*p; *p=1; *q }\n",
        "f(s []*uint,b bool) uint { p=s[0]; q=p; if b { q=&*p }; *p=1; *q }\n",
        "f(s,t []*uint,b bool): for p in s { if b { s=t }; *p=1 }\n",
        "struct C: n uint\nf(c *C) uint { q=&c.n; c.n=1; *q }\n",
        "struct C: n uint\nf(s []*C) uint { q=&s[0].n; for p in s { p.n=1 }; *q }\n",
        "f(s []*uint) uint { a=[1,2]; v=a[:]; s=[&a[0]]; for p in s { *p=1 }; v[0] }\n",
        "f(s []*uint) uint { a=[1,2]; v=a[:]; s[0]=&a[0]; for p in s { *p=1 }; v[0] }\n",
    ] {
        let out = source_findings(source, false);
        assert!(out.iter().any(|d| d.kind == DIAG_VIEW_MUT), "{source}\n{out:?}");
    }
}
