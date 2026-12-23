use super::*;
use crate::ast::{Arena, Program};
use crate::span::{DiagBag, SourceMap};

pub(super) fn findings(source: &str) -> Vec<Diag> {
    let mut sm = SourceMap::new();
    let file = sm.add("test.qq", None, source.into());
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let tokens = crate::lexer::lex(file, source, &mut diags);
    let module = crate::parser::parse_module("test".into(), file, &tokens, &mut arena, &mut diags);
    let c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
    assert!(diags.items.iter().all(|d| d.code.starts_with("E12") || d.code.starts_with("E13")), "{}", diags.render_json(&sm));
    let facts = Facts::new(&c);
    let sums = super::super::super::summary::build_summaries(&c, &sm, &facts);
    let sig = c.fns.iter().find(|f| f.name == "f").unwrap();
    let body = &c.fn_bodies.iter().find(|(fid, ..)| *fid == sig.id).unwrap().4;
    let cfg = super::super::super::lower_fn(&c, &sm, &facts, sig, body);
    assert!(!cfg.failed);
    solve_cfg(&c, &cfg, &sums, &facts).diags
}

#[test]
fn pointer_receiver_effects_reach_backing_fields() {
    for receiver in ["s", "p"] {
        let source = format!(concat!(
            "struct Owner: data uint[2]\nOwner.close(): _=data[0]\nOwner.view() []uint: data[:]\n",
            "struct S: a Owner, b Owner\nS.grow_a(): a.close()\n",
            "f() uint:\n s S\n p=&s\n v=s.a.view()\n {}.grow_a()\n v[0]\n"), receiver);
        assert!(findings(&source).iter().any(|d| matches!(d.kind, DIAG_VIEW_MUT | DIAG_VIEW_CLOSED)), "{receiver}");
    }
    let sibling = concat!(
        "struct Owner: data uint[2]\nOwner.close(): _=data[0]\nOwner.view() []uint: data[:]\n",
        "struct S: a Owner, b Owner\nS.grow_a(): a.close()\n",
        "f() uint:\n s S\n p=&s\n v=s.b.view()\n p.grow_a()\n v[0]\n");
    assert!(!findings(sibling).iter().any(|d| matches!(d.kind, DIAG_VIEW_MUT | DIAG_VIEW_CLOSED)));
}

#[test]
fn conditional_field_bindings_retain_each_possible_source() {
    let declarations = concat!(
        "struct Owner: data uint[2]\nOwner.close(): _=data[0]\n",
        "struct Pair: a Owner, b Owner, view []uint\n");
    for mutation in ["a", "b"] {
        let source = format!("{declarations}Pair.bind(flag bool): trust {{ if flag {{ view=a.data[:] }} else {{ view=b.data[:] }} }}\nf(flag bool) uint {{ s Pair; s.bind(flag); s.{mutation}.close(); s.view[0] }}\n");
        assert!(findings(&source).iter().any(|d| matches!(d.kind, DIAG_VIEW_MUT | DIAG_VIEW_CLOSED)), "{mutation}");
    }
    let conditional = format!("{declarations}Pair.bind(flag bool): trust {{ if flag {{ view=b.data[:] }} }}\nf(flag bool) uint {{ s Pair; trust {{ s.view=s.a.data[:] }}; s.bind(flag); s.a.close(); s.view[0] }}\n");
    assert!(findings(&conditional).iter().any(|d| matches!(d.kind, DIAG_VIEW_MUT | DIAG_VIEW_CLOSED)));
}

#[test]
fn field_mutation_preserves_the_active_receiver_pointer() {
    let source = concat!(
        "struct Owner: data uint[2]\nOwner.rewrite(): data=[0,0]\n",
        "struct S: a Owner, b Owner\nS.rewrite_a(): a.rewrite()\n",
        "f() { s S; p=&s; p.rewrite_a(); p.rewrite_a() }\n");
    assert!(findings(source).is_empty());
}

#[test]
fn nested_field_mutation_reaches_views_through_projected_receivers() {
    let source = concat!(
        "struct Owner: data uint[2]\nOwner.close(): _=data[0]\n",
        "struct S: a Owner, b Owner\nS.close_a(): a.close()\n",
        "struct Outer: inner S\n",
        "f() uint { o Outer; p=&o; v=o.inner.a.data[:]; p.inner.close_a(); v[0] }\n");
    assert!(findings(source).iter().any(|d| matches!(d.kind, DIAG_VIEW_MUT | DIAG_VIEW_CLOSED)));
}

#[test]
fn scalar_field_address_keeps_its_local_record_origin() {
    for (ret, value) in [("*uint", "&n"), ("*Row", "self")] {
        let source = format!("struct Row: n uint\nRow.ptr() {ret}: {value}\nf() {ret} {{ r=Row{{1}}; r.ptr() }}\n");
        assert!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE), "{ret}");
    }
}

#[test]
fn explicit_self_keeps_receiver_storage_escape_checks() {
    for receiver in ["", "self."] {
        let source = format!("struct Slot: values []uint\nSlot.keep(v []uint): values=v\nSlot.f() {{ a uint[2]; {receiver}keep(a[:]) }}\nf() {{ s Slot; s.f() }}\n");
        assert!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE), "{receiver}");
    }
}

#[test]
fn mixed_arena_returns_retain_ordinary_mutation_origins() {
    let declarations = concat!(
        "struct Pool: data uint[2]\nPool.view() []uint: data[:]\n",
        "Pool.take() []uint: trust arena { data[:] }\n",
        "Pool.pick(flag bool) []uint: if flag { view() } else { take() }\n");
    let source = format!("{declarations}f(flag bool) uint {{ p Pool; v=p.pick(flag); p.data=[0,0]; v[0] }}\n");
    assert!(findings(&source).iter().any(|d| matches!(d.kind, DIAG_VIEW_MUT | DIAG_VIEW_CLOSED)));
}

#[test]
fn coerced_array_returns_keep_local_origins() {
    let declarations = "struct Reader: data []uint\nnew(data []uint) Reader: Reader{data}\nReader.get() []uint: data\n";
    let local = format!("{declarations}f() []uint {{ a uint[2]; r=new(a); r.get() }}\n");
    assert!(findings(&local).iter().any(|d| d.kind == DIAG_ESCAPE));
    let external = format!("{declarations}f(input []uint) []uint {{ r=new(input); r.get() }}\n");
    assert!(findings(&external).is_empty());
}

#[test]
fn inline_value_copies_keep_only_embedded_views() {
    let source = concat!("struct Row: label str,data uint[2]\n",
        "f() Row { a=[1,2]; r=Row{\"id\",a}; a[0]=3; r }\n");
    assert!(findings(source).is_empty());
    let source = concat!("struct Cell: view []uint\nstruct Row: data Cell[1]\n",
        "f() Row { a=[1,2]; views=[Cell{a[:]}]; Row{views} }\n");
    assert!(findings(source).iter().any(|d| d.kind == DIAG_ESCAPE));
    for (ty, value, escapes) in [("uint[2]", "a", false), ("[]uint", "a[:]", true)] {
        let source = format!("copy(out *{ty},v {ty}): *out=v\nf(out *{ty}) {{ a=[1,2]; copy(out,{value}) }}\n");
        assert_eq!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE), escapes, "{source}");
    }
}

#[test]
fn owned_transfers_keep_embedded_borrow_origins() {
    let declarations = "struct Bag: view []uint\nBag.close(): _=view.len\n";
    for body in ["Bag{a[:]}", "b=Bag{a[:]}; b"] {
        let source = format!("{declarations}f() Bag {{ a=[1,2]; {body} }}\n");
        assert!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE), "{source}");
    }
    for body in ["*out=Bag{a[:]}", "b=Bag{a[:]}; *out=b", "b Bag; b.view=a[:]; *out=b"] {
        let source = format!("{declarations}f(out *Bag) {{ a=[1,2]; {body} }}\n");
        assert!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE), "{source}");
    }
    for body in ["Bag{input}", "b=Bag{input}; b"] {
        let source = format!("{declarations}f(input []uint) Bag {{ {body} }}\n");
        assert!(findings(&source).is_empty(), "{source}");
    }
    assert!(findings(&format!("{declarations}f() Bag {{ b Bag; b }}\n")).is_empty());
    for (value, escapes) in [("a[:]", true), ("input", false)] {
        let source = format!("{declarations}struct Bundle: b Bag\nf(input []uint,out *Bundle) {{ a=[1,2]; p Bundle; p.b=Bag{{{value}}}; *out=p }}\n");
        assert_eq!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE), escapes, "{source}");
    }
    let heap = concat!("struct Heap: ptr *byte\n",
        "make() Heap uses alloc: trust { Heap{alloc(1)} }\n",
        "Heap.close() uses alloc mem: trust { free(ptr) }\n");
    let stale = format!("{heap}f() byte uses alloc mem {{ b=make(); p=b.ptr; b.close(); *p }}\n");
    let result = findings(&stale);
    assert!(result.iter().any(|d| matches!(d.kind, DIAG_VIEW_CLOSED | DIAG_VIEW_MUT)), "{result:?}");
    let owned = format!("{heap}f() Heap uses alloc {{ b=make(); b }}\n");
    assert!(findings(&owned).is_empty());
}

#[test]
fn owned_returns_copy_scalar_storage_and_keep_borrowed_storage() {
    for returned in ["", "return "] {
        for (ty, value) in [("uint", "1"), ("uint[2]", "[1,2]")] {
            let source = format!("struct Frame: data {ty}\nFrame.close(): _=data\nstruct Row: data {ty}\nRow.frame() Frame: {returned}Frame{{data}}\nf() Frame {{ r=Row{{{value}}}; r.frame() }}\n");
            assert!(findings(&source).is_empty(), "{source}");
        }
        let source = format!("struct Frame: data []uint\nFrame.close(): _=data.len\nstruct Row: data uint[2]\nRow.frame() Frame: {returned}Frame{{data[:]}}\nf() Frame {{ r Row; r.frame() }}\n");
        assert!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE), "{source}");
        let source = format!("struct Frame: n uint\nFrame.close(): _=n\nstruct Row: data []uint\nRow.frame() Frame: {returned}Frame{{data.len}}\nf() Frame {{ a uint[2]; r=Row{{a[:]}}; r.frame() }}\n");
        assert!(findings(&source).is_empty(), "{source}");
        let source = format!("struct Vector: ptr *byte, cap uint\nVector.close(): _=cap\nnew(n uint) Vector uses alloc: trust {{ Vector{{alloc(n),n}} }}\nstruct Count: n uint\nCount.make() Vector uses alloc: {returned}new(n)\nf() Vector uses alloc {{ c=Count{{2}}; c.make() }}\n");
        assert!(findings(&source).is_empty(), "{source}");
    }
}

#[test]
fn named_aggregate_fields_keep_declaration_indices() {
    let declarations = "struct R: n uint\nR.close(): _=n\nstruct Pair: a,b *R\n";
    for init in ["Pair{u,t}", "Pair{a=u b=t}", "Pair{b=t a=u}"] {
        let live = format!("{declarations}f(t,u *R) uint {{ p={init}; p.a.close(); t.n }}\n");
        assert!(findings(&live).is_empty(), "{live}");
        let closed = format!("{declarations}f(t,u *R) uint {{ p={init}; p.a.close(); u.n }}\n");
        assert!(findings(&closed).iter().any(|d| matches!(d.kind, DIAG_CLOSED | DIAG_VIEW_CLOSED | DIAG_VIEW_MUT)), "{closed}");
    }
}

#[test]
fn known_function_targets_preserve_loop_retirement() {
    let declarations = "mut saved []uint=[]\nignore(v []uint): _=v.len\nkeep(v []uint) uses state: saved=v\n";
    for (body, escapes) in [("other=keep; cb=ignore; cb(a[:])", false),
        ("cb=ignore; for i..2 { cb(a[:]); cb=keep }", true)] {
        let source = format!("{declarations}f() uses state {{ a uint[2]; {body} }}\n");
        assert_eq!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE), escapes);
    }
}

#[test]
fn retained_stores_through_const_parameters_escape() {
    let decls = concat!("struct Slot: value []uint\n",
        "keep(dst const *Slot,v []uint) uses mem: (dst as *Slot).value=v\n");
    for dst in ["dst", "alias"] {
        let source = format!("{decls}f(dst const *Slot) uses mem {{ a uint[2]; alias=dst; keep({dst},a[:]) }}\n");
        assert!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE), "{dst}");
    }
    let external = format!("{decls}f(dst const *Slot,input []uint) uses mem {{ keep(dst,input) }}\n");
    assert!(!findings(&external).iter().any(|d| d.kind == DIAG_ESCAPE));
    let local = format!("{decls}f() uses mem {{ a uint[2]; dst Slot; keep(&dst,a[:]) }}\n");
    assert!(!findings(&local).iter().any(|d| d.kind == DIAG_ESCAPE));
}

#[test]
fn scalar_writes_invalidate_existing_address_borrows() {
    for write in ["y=3", "y+=1", "y++"] {
        let source = format!("f() uint {{ y=2; p=&y; {write}; *p }}\n");
        assert!(findings(&source).iter().any(|d| d.kind == DIAG_VIEW_MUT), "{write}");
        let snapshot = format!("f() uint {{ y=2; p=&y; n=*p; {write}; n }}\n");
        assert!(findings(&snapshot).is_empty(), "{write}");
    }
}

#[test]
fn retaining_outparam_preserves_pointer_origin() {
    let decls = concat!("struct Owner: data uint[2]\nOwner.close(): _=data[0]\n",
        "set(p *[]uint,s []uint): *p=s\n");
    let source = format!("{decls}f() uint {{ o Owner; s []uint=[]; p=&s; set(p,o.data[:]); o.close(); (*p)[0] }}\n");
    assert!(findings(&source).iter().any(|d| matches!(d.kind, DIAG_VIEW_MUT | DIAG_VIEW_CLOSED)));
    let source = concat!("struct Owner: text str\nOwner.close(): _=text.len\nOwner.view() str: text\n",
        "set(p *str,s str): *p=s\nf() uint { o=Owner{\"a\"}; s=\"\"; p=&s; set(p,o.view()); o.close(); (*p).len }\n");
    assert!(findings(source).iter().any(|d| matches!(d.kind, DIAG_VIEW_MUT | DIAG_VIEW_CLOSED)));
}

#[test]
fn indirect_summaries_keep_parameter_types() {
    let declarations = concat!("struct Owner: data uint[2]\nOwner.close(): _=data[0]\n",
        "finish(o *Owner): o.close()\nseed() fn(*Owner): finish\n");
    let source = format!("{declarations}f(cb fn(const *Owner),o const *Owner) uint {{ cb(o); o.data[0] }}\n");
    assert!(!findings(&source).iter().any(|d| matches!(d.kind, DIAG_CLOSED | DIAG_VIEW_CLOSED | DIAG_VIEW_MUT)));
    let source = format!("{declarations}f(cb fn(*Owner),o *Owner) uint {{ cb(o); o.data[0] }}\n");
    assert!(findings(&source).iter().any(|d| matches!(d.kind, DIAG_CLOSED | DIAG_VIEW_CLOSED | DIAG_VIEW_MUT)));
    let source = "head(a const []uint) uint: a[0]\nseed() fn([]uint) uint: head\nf(read fn([]uint) uint) uint { a=[1,2]; read(a) }\n";
    assert!(findings(source).is_empty());
}

#[test]
fn pointer_identity_survives_descendant_mutation() {
    let decls = "struct Doc: data uint[2]\nstruct Scan: doc Doc\n";
    for (setup, receiver) in [("", "s *Scan"), ("local Scan; s=&local;", "unused uint")] {
        let fresh = format!("{decls}f({receiver}) uint {{ {setup} q=s; s.doc.data=[1,2]; q.doc.data[0] }}\n");
        assert!(findings(&fresh).is_empty(), "{fresh}");
        let stale = format!("{decls}f({receiver}) uint {{ {setup} q=s; v=q.doc.data[:]; s.doc.data=[1,2]; v[0] }}\n");
        assert!(findings(&stale).iter().any(|d| d.kind == DIAG_VIEW_MUT), "{stale}");
    }
    let indexed = format!("{decls}f() uint {{ rows Scan[2]; q=&rows[0]; rows[0]=Scan{{Doc{{[1,2]}}}}; q.doc.data[0] }}\n");
    assert!(findings(&indexed).iter().any(|d| d.kind == DIAG_VIEW_MUT));
    let replaced = format!("{decls}f() uint {{ s Scan; q=&s; s=Scan{{Doc{{[1,2]}}}}; q.doc.data[0] }}\n");
    assert!(findings(&replaced).iter().any(|d| d.kind == DIAG_VIEW_MUT));
    for (ty, value, read) in [("[]uint", "s.doc.data[:]", "v[0]"), ("*uint", "&s.doc.data[0]", "*v")] {
        let returned = format!("{decls}view(s *Scan) {ty}: {value}\nf(s *Scan) uint {{ q=s; v=view(q); s.doc.data=[1,2]; {read} }}\n");
        assert!(findings(&returned).iter().any(|d| d.kind == DIAG_VIEW_MUT), "{returned}");
    }
}

#[test]
fn nested_addresses_and_retaining_calls_keep_content_origins() {
    let decls = "struct Doc: data uint[2]\nstruct Scan: doc Doc\n";
    for body in ["q=&s.doc.data; v=(*q)[:]; local.doc.data=[1,2]; v[0]",
        "q=&s.doc.data; v=local.doc.data[:]; *q=[1,2]; v[0]"] {
        let source = format!("{decls}f() uint {{ local Scan; s=&local; {body} }}\n");
        assert!(findings(&source).iter().any(|d| d.kind == DIAG_VIEW_MUT), "{source}");
    }
    let source = format!("{decls}set(dst *[]uint,src *Scan): *dst=src.doc.data[:]\nf(s *Scan) uint {{ q=s; v []uint=[]; set(&v,q); s.doc.data=[1,2]; v[0] }}\n");
    assert!(findings(&source).iter().any(|d| d.kind == DIAG_VIEW_MUT));
    for (ty, value, write) in [("*Scan", "s", "q.doc.data=[1,2]"), ("*uint[2]", "&s.doc.data", "*q=[1,2]")] {
        let source = format!("{decls}get(s *Scan) {ty}: {value}\nf() uint {{ local Scan; q=get(&local); v=local.doc.data[:]; {write}; v[0] }}\n");
        assert!(findings(&source).iter().any(|d| d.kind == DIAG_VIEW_MUT), "{source}");
    }
}

#[test]
fn returning_an_owner_view_reports_a_single_lifetime_event() {
    let source = concat!(
        "struct Owner: data uint[2]\nOwner.close(): data[0]=0\n",
        "struct Owners: items Owner[1]\n",
        "f() []uint { use o=Owners{[Owner{[1,2]}]}; o.items[0].data[:] }\n");
    let out = findings(source);
    assert!(out.iter().any(|d| d.kind == DIAG_ESCAPE), "{out:?}");
    assert!(out.iter().any(|d| d.kind == DIAG_VIEW_CLOSED), "{out:?}");
    assert!(!out.iter().any(|d| d.kind == DIAG_VIEW_MUT), "{out:?}");
}
