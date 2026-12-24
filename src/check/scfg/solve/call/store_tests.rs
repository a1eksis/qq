use super::*;

fn setter() -> (Checked, ExprId, u32, ScfgOp, StoreEdge) {
    let (c, pointer, caller) = super::tests::checked(concat!(
        "struct Box: value,spare *uint\nset(p *Box,v *uint): p.value=v\n",
        "f(p *Box,v *uint): set(p,v)\n"));
    let fid = c.fns.iter().find(|f| f.name == "set").unwrap().id.0;
    let origin_expr = c.program.arena.exprs.iter().enumerate().find_map(|(i, _)|
        (direct_call_id(&c, i as u32) == Some(fid)).then_some(i as u32)).unwrap();
    let call = ScfgOp { origin_expr, ..op(SC_CALL) };
    let edge = StoreEdge { fid, dst_slot: 1, src_slot: 2, dst_path: 1, src_path: 0, ..StoreEdge::default() };
    (c, pointer, caller, call, edge)
}

#[test]
fn replacement_requires_one_fresh_unconditional_address() {
    let (c, pointer, caller, call, edge) = setter();
    assert!(unconditional_setter(&c, edge, call));
    for wrong in [StoreEdge { dst_path: 2, ..edge }, StoreEdge { dst_slot: 2, ..edge },
        StoreEdge { src_slot: 1, ..edge }, StoreEdge { src_path: 1, ..edge }] {
        assert!(!unconditional_setter(&c, wrong, call));
    }
    for (conditional, generation, competing, replace) in [
        (false, 0, false, true), (true, 0, false, false),
        (false, 1, false, false), (false, 0, true, false),
    ] {
        let mut cfg = Scfg::new(caller);
        let p = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_TEMP, root: 1, ..ScfgPlace::default() });
        let v = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_TEMP, root: 2, ..ScfgPlace::default() });
        let object = (SC_ROOT_LOCAL as u64) << 56;
        let previous = object | 1;
        let next = object | 2;
        let spare = object | 3;
        let field = compose_field(object, 0);
        let sibling = compose_field(object, 1);
        let mut st = State::default();
        let _ = add_dep(&mut st, Dep { place: place_key(&cfg, p), target: object,
            kind: 1, address: true, conditional, generation, ..Dep::default() });
        if competing {
            let _ = add_dep(&mut st, Dep { place: place_key(&cfg, p), target: spare,
                kind: 1, address: true, ..Dep::default() });
        }
        for (place, target) in [(field, previous), (sibling, spare), (place_key(&cfg, v), next)] {
            let _ = add_dep(&mut st, Dep { place, target, kind: 1, address: true, ..Dep::default() });
        }
        let old = st.deps.clone();
        let content = source(&c, &cfg, &old, v, None, 0, call.span);
        assert!(install(&c, &cfg, &mut st, &old, edge, call, p, Some(pointer), &content));
        assert_eq!(st.deps.iter().any(|d| d.place == field && d.target == previous), !replace);
        assert!(st.deps.iter().any(|d| d.place == field && d.target == next));
        assert!(st.deps.iter().any(|d| d.place == sibling && d.target == spare));
        assert!(st.deps.iter().any(|d| d.place == place_key(&cfg, p) && d.target == object));
        // Reinstalling a source captured from the destination must preserve its pre-store content.
        let before = st.deps.clone();
        let content = Content { key: field, deps: source_deps(&before, field).copied().collect(), selected: true };
        assert!(install(&c, &cfg, &mut st, &before, edge, call, p, Some(pointer), &content));
        for d in content.deps { assert!(st.deps.iter().any(|v| v.place == field && v.target == d.target)); }
    }
}

#[test]
fn helper_replacement_matches_direct_stores_and_preserves_conditional_origins() {
    use super::super::tests::findings;
    let declarations = concat!(
        "struct Leaf: n uint\nLeaf.close(): n=0\nstruct Link: p *Leaf\n",
        "set(h *Link,p *Leaf): h.p=p\n",
        "maybe(h *Link,p *Leaf,b bool): if b { h.p=p }\n");
    for call in ["set(&h,u)", "q=&h; set(q,u)", "cb=set; cb(&h,u)"] {
        let source = format!("{declarations}f(t,u *Leaf,b bool) uint {{ h=Link{{t}}; {call}; h.p.close(); t.n }}\n");
        assert!(findings(&source).is_empty(), "{source}");
    }
    for (call, read) in [("set(&h,u)", "u.n"), ("set(&h,h.p)", "t.n"),
        ("maybe(&h,u,b)", "t.n"), ("maybe(&h,u,b)", "u.n")] {
        let source = format!("{declarations}f(t,u *Leaf,b bool) uint {{ h=Link{{t}}; {call}; h.p.close(); {read} }}\n");
        assert!(!findings(&source).is_empty(), "{source}");
    }
}

#[test]
fn replacement_checks_the_address_at_every_pointer_prefix() {
    let (c, pointer, caller) = super::tests::checked(concat!(
        "struct Box: value *uint\nstruct Outer: child *Box\n",
        "set(p *Outer,v *uint): p.child.value=v\nf(p *Outer,v *uint): set(p,v)\n"));
    let fid = c.fns.iter().find(|f| f.name == "set").unwrap().id.0;
    let origin_expr = c.program.arena.exprs.iter().enumerate().find_map(|(i, _)|
        (direct_call_id(&c, i as u32) == Some(fid)).then_some(i as u32)).unwrap();
    let call = ScfgOp { origin_expr, ..op(SC_CALL) };
    let edge = StoreEdge { fid, dst_slot: 1, src_slot: 2, dst_path: 32, src_path: 0, ..StoreEdge::default() };
    assert!(unconditional_setter(&c, edge, call));
    for (conditional, generation, replace) in [(false, 0, true), (true, 0, false), (false, 1, false)] {
        let mut cfg = Scfg::new(caller);
        let p = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_TEMP, root: 1, ..ScfgPlace::default() });
        let outer = (SC_ROOT_LOCAL as u64) << 56;
        let inner = outer | 1;
        let previous = outer | 2;
        let next = outer | 3;
        let field = compose_field(inner, 0);
        let mut st = State::default();
        let _ = add_dep(&mut st, Dep { place: place_key(&cfg, p), target: outer, kind: 1, address: true, ..Dep::default() });
        let _ = add_dep(&mut st, Dep { place: compose_field(outer, 0), target: inner,
            kind: 1, address: true, conditional, generation, ..Dep::default() });
        let _ = add_dep(&mut st, Dep { place: field, target: previous, ..Dep::default() });
        let old = st.deps.clone();
        let content = Content { key: next, deps: Vec::new(), selected: false };
        assert!(install(&c, &cfg, &mut st, &old, edge, call, p, Some(pointer), &content));
        assert_eq!(st.deps.iter().any(|d| d.place == field && d.target == previous), !replace);
        assert!(st.deps.iter().any(|d| d.place == field && d.target == next));
    }
}
