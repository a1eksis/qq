use super::*;
use crate::ast::{Arena, Program};
use crate::span::{DiagBag, SourceMap};

#[test]
fn projected_read_follows_pointer_fallback_without_sibling_views() {
    let mut cfg = Scfg::new(0);
    let root = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_LOCAL, root: 0, ..ScfgPlace::default() });
    let field = cfg.project(root, ScfgProjection { kind: SC_PROJ_FIELD, value: 1, origin_expr: SC_NO });
    let rk = root_key(&cfg, root);
    let mut st = State::default();
    let _ = add_dep(&mut st, Dep { place: rk, target: rk + 1, generation: 1, ..Dep::default() });
    let mut out = vec![];
    check_read(&cfg, &st, field, ScfgSpan::default(), true, &mut out);
    assert!(out.is_empty());
    st.deps[0].kind = 1;
    check_read(&cfg, &st, field, ScfgSpan::default(), true, &mut out);
    assert_eq!(out[0].kind, DIAG_VIEW_MUT);
}

#[test]
fn local_copy_retains_str_field_dependencies() {
    let mut c = crate::check::check(Program { arena: Arena::default(), modules: vec![] },
        &SourceMap::new(), &mut DiagBag::default());
    let expr = c.program.arena.expr(Expr::Str(vec![]), crate::span::Span::default());
    c.expr_ty.insert(expr, c.types.str_);
    let facts = Facts::new(&c);
    let mut cfg = Scfg::new(0);
    let src = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_TEMP, root: 0, ..ScfgPlace::default() });
    let dst = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_LOCAL, root: 0, ..ScfgPlace::default() });
    let owner = root_key(&cfg, dst) + 1;
    let mut st = State::default();
    let _ = add_dep(&mut st, Dep { place: place_key(&cfg, src), target: owner, ..Dep::default() });
    let mut operation = op(SC_COPY).sub(1).data(dst, src, SC_NO);
    operation.origin_expr = expr.0;
    transfer(&c, &cfg, &mut st, &Summary::default(), operation, SC_NO, &facts, false, &mut vec![]);
    assert!(st.deps.iter().any(|d| d.place == place_key(&cfg, dst) && d.target == owner));
}

#[test]
fn fresh_capture_refreshes_only_its_dependency() {
    let c = crate::check::check(Program { arena: Arena::default(), modules: vec![] },
        &SourceMap::new(), &mut DiagBag::default());
    let facts = Facts::new(&c);
    let mut cfg = Scfg::new(0);
    let lambda = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_TEMP, root: 0, ..ScfgPlace::default() });
    let saved = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_TEMP, root: 1, ..ScfgPlace::default() });
    let a = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_LOCAL, root: 0, ..ScfgPlace::default() });
    let b = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_LOCAL, root: 1, ..ScfgPlace::default() });
    let (lk, sk, ak, bk) = (place_key(&cfg, lambda), place_key(&cfg, saved), place_key(&cfg, a), place_key(&cfg, b));
    let mut st = State::default();
    for target in [ak, bk] {
        let _ = add_dep(&mut st, Dep { place: lk, target, generation: 1, reset_op: 7, ..Dep::default() });
    }
    st.copy_deps(sk, lk);
    let mut out = vec![];
    for (i, target) in [a, b].into_iter().enumerate() {
        transfer(&c, &cfg, &mut st, &Summary::default(), op(SC_BORROW).sub(3).data(lambda, target, target), SC_NO, &facts, false, &mut out);
        assert_eq!(st.deps.iter().find(|d| d.place == lk && d.target == ak).unwrap().generation, 0);
        assert_eq!(st.deps.iter().find(|d| d.place == lk && d.target == bk).unwrap().generation, u8::from(i == 0));
        assert_eq!(st.deps.iter().find(|d| d.place == lk && d.target == ak).unwrap().reset_op, 0);
        assert_eq!(st.deps.iter().find(|d| d.place == lk && d.target == bk).unwrap().reset_op, if i == 0 { 7 } else { 0 });
        assert!(st.deps.iter().filter(|d| d.place == sk).all(|d| d.generation == 1 && d.reset_op == 7));
    }
    st.inval(ak, ScfgSpan::default(), true);
    check_read(&cfg, &st, lambda, ScfgSpan::default(), true, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].kind, DIAG_VIEW_MUT);
}
