use super::*;
use super::arena_tests::findings;

#[test]
fn arena_reset_span_ignores_earlier_mutation_of_another_field() {
    let source = "import std/mem\nstruct C: arena mem.Arena,data uint[1]\nf() uint:\n c C\n w=c.data[:]\n c.data[0]=1\n v=c.arena.take()\n c.arena.reset()\n v.len\n";
    let out = findings(source);
    let finding = out.iter().find(|d| d.primary.line == 9 && d.kind == DIAG_VIEW_MUT)
        .unwrap_or_else(|| panic!("{out:?}"));
    assert_eq!((finding.origin.line, finding.invalidation.line, finding.invalidation.col), (7, 8, 2), "{out:?}");
}

#[test]
fn sequential_resets_preserve_each_allocation_first_invalidation() {
    let source = "import std/mem\nf() uint:\n a mem.Arena\n old=a.take()\n a.reset()\n fresh=a.take()\n a.rewind(0)\n _=old.len\n fresh.len\n";
    let out = findings(source);
    for (line, origin, reset) in [(8, 4, 5), (9, 6, 7)] {
        let finding = out.iter().find(|d| d.primary.line == line && d.kind == DIAG_VIEW_MUT)
            .unwrap_or_else(|| panic!("{out:?}"));
        assert_eq!((finding.origin.line, finding.invalidation.line), (origin, reset), "{out:?}");
    }
}

#[test]
fn unrelated_arenas_preserve_allocations_in_disjoint_roots_and_fields() {
    for body in [
        "a mem.Arena; b mem.Arena; v=a.take(); b.reset(); v.len",
        "c C; v=c.a.take(); c.b.reset(); v.len",
    ] {
        let source = format!("import std/mem\nstruct C: a mem.Arena,b mem.Arena\nf() uint {{ {body} }}\n");
        assert!(findings(&source).is_empty(), "{source}");
    }
}

#[test]
fn branch_join_keeps_first_reset_in_either_branch_order() {
    for arms in ["if flag { a.reset() } else {}", "if flag {} else { a.reset() }"] {
        let source = format!("import std/mem\nf(flag bool) uint:\n a mem.Arena\n v=a.take()\n {arms}\n a.rewind(0)\n v.len\n");
        let out = findings(&source);
        let finding = out.iter().find(|d| d.primary.line == 7 && d.kind == DIAG_VIEW_MUT)
            .unwrap_or_else(|| panic!("{source}\n{out:?}"));
        assert_eq!((finding.origin.line, finding.invalidation.line), (4, 5), "{source}\n{out:?}");
    }
}

fn span(line: u32) -> ScfgSpan { ScfgSpan { line, col: 2, ..ScfgSpan::default() } }

#[test]
fn direct_and_descendant_reads_share_reset_references_and_legacy_fallbacks() {
    let mut cfg = Scfg::new(0);
    let root = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_LOCAL, root: 0, ..ScfgPlace::default() });
    let field = cfg.project(root, ScfgProjection { kind: SC_PROJ_FIELD, value: 0, ..ScfgProjection::default() });
    let key = place_key(&cfg, field);
    let target = root_key(&cfg, root) + 1;
    let mut reset = op(SC_CALL);
    reset.span = span(8);
    cfg.record(reset);
    for (reset_op, root_event, expected) in [(1, true, 8), (0, true, 3), (2, true, 3), (0, false, 10), (2, false, 10)] {
        let mut st = State::default();
        let _ = add_dep(&mut st, Dep { place: key, target, kind: 3, generation: 1, reset_op, origin: span(5), ..Dep::default() });
        if root_event { let _ = add_event(&mut st.inval, root_only(target), span(3)); }
        let mut direct = Vec::new();
        check_read(&cfg, &st, field, span(10), true, &mut direct);
        let mut descendant = Vec::new();
        check_descendant_read(&cfg, &st, root_key(&cfg, root), span(10), true, &mut descendant);
        assert_eq!(direct, descendant);
        assert_eq!(direct.len(), 1);
        assert_eq!((direct[0].origin.line, direct[0].invalidation.line), (5, expected));
    }
}

#[test]
fn copying_and_joining_keep_the_invalid_generation_reset_reference() {
    let root = (SC_ROOT_LOCAL as u64) << 56;
    let valid = Dep { place: root, target: root + 1, kind: 3, ..Dep::default() };
    let invalid = Dep { generation: 1, reset_op: 7, ..valid };
    for reverse in [false, true] {
        let mut st = State { reached: true, deps: vec![if reverse { invalid } else { valid }], ..State::default() };
        let other = State { reached: true, deps: vec![if reverse { valid } else { invalid }], ..State::default() };
        st.join(&other);
        assert_eq!(st.deps[0].reset_op, 7);
        st.copy_deps(root + 2, root);
        assert_eq!(st.deps.iter().find(|d| d.place == root + 2).unwrap().reset_op, 7);
    }
    for reference in [0, 7] {
        let mut dep = Dep { reset_op: reference, ..invalid };
        assert!(!join::merge_dep(&mut dep, Dep { reset_op: 9, ..invalid }));
        assert_eq!(dep.reset_op, reference);
    }
    assert_eq!(valid.reset_from(invalid), 7);
    assert_eq!(invalid.reset_from(valid), 7);
    assert_eq!(invalid.reset_from(Dep { reset_op: 9, ..invalid }), 7);
}
