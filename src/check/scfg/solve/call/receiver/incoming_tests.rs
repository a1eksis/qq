use super::*;
use super::super::tests::findings;

const BUFFER: &str = concat!(
    "struct Buffer: data uint[2]\n",
    "Buffer.view() []uint: data[:]\n",
    "Buffer.write() uses mem: trust { memcpy(&data[0],&data[1],8) }\n",
    "write(p *Buffer) uses mem: p.write()\n");

#[test]
fn wildcard_receiver_mutation_reaches_incoming_pointee_views() {
    let generic = concat!(
        "struct Buffer<T>: data T[2]\n",
        "Buffer<T>.view() []T: data[:]\n",
        "Buffer<T>.write() uses mem: trust { memcpy(&data[0],&data[1],8) }\n");
    for (declarations, ty) in [(BUFFER, "Buffer"), (generic, "Buffer<uint>")] {
        for (params, setup, borrow) in [
            (format!("p *{ty}"), "", "p.view()"),
            (format!("p *{ty},cb fn(const *{ty}) []uint"), "", "cb(p)"),
            (format!("p *{ty}"), "q=p\n ", "q.view()"),
        ] {
            let source = format!("{declarations}f({params}) uint uses mem:\n {setup}v={borrow}\n p.write()\n v.len\n");
            let out = findings(&source);
            assert!(out.iter().any(|d| d.kind == DIAG_VIEW_MUT && d.primary.line as usize == source.lines().count()), "{source}\n{out:?}");
        }
    }
}

#[test]
fn wildcard_receiver_mutation_preserves_pointer_and_exact_root_addresses() {
    for (body, result) in [
        ("q=p; p.write(); q.data[0]", "uint"),
        ("q=&p; p.write(); (*q).data[0]", "uint"),
        ("q=p; p.write(); q==p", "bool"),
        ("q=&p; p.write(); *q==p", "bool"),
        ("p.write(); p.write(); p.data[0]", "uint"),
        ("q=p; p.write(); q.view().len", "uint"),
        ("v=p.view(); _=p.view(); v.len", "uint"),
        ("v=p.view(); _=read(p); v.len", "uint"),
    ] {
        let source = format!("{BUFFER}read(p const *Buffer) uint: p.data[0]\nf(p *Buffer) {result} uses mem {{ {body} }}\n");
        assert!(findings(&source).is_empty(), "{source}");
    }
}

#[test]
fn wildcard_receiver_mutation_keeps_helpers_and_local_escape_checks() {
    let source = format!("{BUFFER}f(p *Buffer,cb fn(const *Buffer) []uint) uint uses mem {{ v=cb(p); write(p); v.len }}\n");
    assert!(findings(&source).iter().any(|d| d.kind == DIAG_VIEW_MUT));
    let source = format!("{BUFFER}f() []uint {{ p Buffer; p.view() }}\n");
    assert!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE));
}

#[test]
fn precise_receiver_effects_keep_disjoint_fields() {
    let declarations = concat!(
        "struct Pair: left,right uint[2]\n",
        "Pair.view() []uint: right[:]\n",
        "Pair.write(): left=[3,4]\n");
    let source = format!("{declarations}f(p *Pair) uint {{ v=p.view(); p.write(); v.len }}\n");
    assert!(findings(&source).is_empty(), "{source}");
}

#[test]
fn wide_receiver_records_separate_content_views_from_pointer_identity() {
    let fields = (0..33).map(|i| format!("n{i}")).collect::<Vec<_>>().join(",");
    let declarations = format!("struct Wide: {fields} uint\nWide.write() uses mem: trust {{ memcpy(&n0,&n1,8) }}\nWide.view() *uint: &n32\n");
    let source = format!("{declarations}f(p *Wide) uint uses mem {{ q=p; p.write(); q.n0 }}\n");
    assert!(findings(&source).is_empty(), "{source}");
    let source = format!("{declarations}f(p *Wide) uint uses mem {{ v=p.view(); p.write(); *v }}\n");
    assert!(findings(&source).iter().any(|d| d.kind == DIAG_VIEW_MUT), "{source}");
}

#[test]
fn rebound_pointer_roots_follow_current_selectors() {
    let declarations = format!("{BUFFER}replace(p **Buffer,q *Buffer) uses mem: *p=q\n");
    for body in [
        "v=p.view(); replace(&p,q); p.write(); v.len",
        "p=q; p.write(); p.data[0]",
        "replace(&p,q); p.write(); p.data[0]",
    ] {
        let source = format!("{declarations}f(p,q *Buffer) uint uses mem {{ {body} }}\n");
        let out = findings(&source);
        assert!(out.is_empty(), "{source}\n{out:?}");
    }
    let source = format!("{declarations}f(p,q *Buffer) uint uses mem {{ p=q; alias=p; v=alias.view(); p.write(); v.len }}\n");
    assert!(findings(&source).iter().any(|d| d.kind == DIAG_VIEW_MUT), "{source}");
}

#[test]
fn mutating_call_returns_fresh_views_and_invalidates_older_copies() {
    let declarations = format!("{BUFFER}Buffer.refresh() []uint uses mem {{ write(); data[:] }}\n");
    let source = format!("{declarations}f(p *Buffer) uint uses mem {{ fresh=p.refresh(); fresh.len }}\n");
    let out = findings(&source);
    assert!(out.is_empty(), "{source}\n{out:?}");
    for setup in ["old=p.view()", "first=p.view()\n old=first"] {
        let source = format!("{declarations}f(p *Buffer) uint uses mem:\n {setup}\n fresh=p.refresh()\n _=fresh.len\n old.len\n");
        let out = findings(&source);
        let last = source.lines().count() as u32;
        assert!(out.iter().any(|d| d.kind == DIAG_VIEW_MUT && d.primary.line == last && d.invalidation.line == last - 2), "{source}\n{out:?}");
        assert!(!out.iter().any(|d| d.primary.line == last - 1), "{source}\n{out:?}");
    }
}
