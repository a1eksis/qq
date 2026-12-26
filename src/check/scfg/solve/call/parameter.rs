//! Apply direct parameter field effects without invalidating siblings.
use super::*;

// The first parameter has a field summary. For a later argument prove the entire
// helper consists of one scalar vector push before retaining sibling loans.
pub(super) fn pushed_field(c: &Checked, eid: u32, param: usize) -> u64 {
    let Some(ExprRes::Fn(fid)) = super::super::super::summary::resolved_call(c, eid) else { return 0 };
    let sig = &c.fns[fid.0 as usize];
    let Some((id, _, reqs, ensures, body)) = c.fn_bodies.get(fid.0 as usize) else { return 0 };
    let [stmt] = body.as_slice() else { return 0 };
    if id != fid || sig.recv.is_some() || sig.recv_enum.is_some() || !reqs.is_empty() || !ensures.is_empty()
        || sig.params.len() > 62 || param >= sig.params.len() || sig.fallible || !sig.errs.is_empty() { return 0; }
    let scalar = |ty| matches!(c.types.get(ty), Ty::Int { .. } | Ty::Float { .. } | Ty::Bool);
    for (i, &(_, ty, _)) in sig.params.iter().enumerate() {
        if sig.default_of(i).is_some() || (i != param && ty != c.types.str_ && !scalar(ty)) { return 0; }
    }
    let expr = |e| c.program.arena.get_expr(e).0;
    let crate::ast::Stmt::Expr(call) = c.program.arena.get_stmt(*stmt).0 else { return 0 };
    let Expr::Call { callee, args, .. } = expr(*call) else { return 0 };
    let Expr::Field { base: field, ref name } = *expr(*callee) else { return 0 };
    let Expr::Field { base, .. } = *expr(field) else { return 0 };
    let Some(ExprRes::FieldAccess(_, i)) = c.expr_res.get(&field) else { return 0 };
    let Some((sid, false, elem)) = c.vec_buf_elem(c.ty_of(field)) else { return 0 };
    let Some(method) = direct_call_id(c, call.0) else { return 0 };
    let push = &c.fns[method as usize];
    if *i >= 31 || name != "push" || !scalar(elem) || push.recv != Some(sid) || push.module != c.types.structs[sid.0 as usize].module
        || !matches!(c.types.get(c.ty_of(base)), Ty::Ptr { is_const: false, .. })
        || !matches!(c.expr_res.get(&base), Some(ExprRes::Local(n)) if *n == sig.params[param].0) { return 0; }
    let [arg] = args.as_slice() else { return 0 };
    let simple = |e| matches!(expr(e), Expr::Ident(_)) && matches!(c.expr_res.get(&e), Some(ExprRes::Local(_)));
    match *expr(arg.value) {
        Expr::Int(_) => 1 << i,
        Expr::Field { base, .. } if simple(base) && matches!(c.expr_res.get(&arg.value), Some(ExprRes::SliceLen)) => 1 << i,
        _ if simple(arg.value) && scalar(c.ty_of(arg.value)) => 1 << i,
        _ => 0,
    }
}

// The argument copy can carry only retained string fields. The helper
// still writes the incoming record, even when that copy has no root edge.
pub(super) fn retained_write(c: &Checked, cfg: &Scfg, st: &mut State, src: u32, expression: ExprId, fields: u64, span: ScfgSpan) -> bool {
    let key = expr_key(c, cfg, expression, 0);
    if root_kind(key) != SC_ROOT_PARAM || root_only(key) != key { return false; }
    let slot = place_key(cfg, src);
    let mut seen = false;
    for &d in st.source_deps(slot).filter(|d| d.physical()) {
        if !retained_param(c, cfg, slot, key, expression.0, d) { return false; }
        seen = true;
    }
    if !seen || !copy::incoming_parameter(c, cfg, st, expression, key) { return false; }
    if fields == 0 || fields & (1 << 63) != 0 {
        st.inval_except(key, key, span, false);
    } else {
        for i in 0..63 {
            if fields & (1 << i) != 0 { st.inval_except(compose_field(key, i), key, span, false); }
        }
    }
    true
}

pub(super) fn precise(c: &Checked, cfg: &Scfg, st: &State, src: u32, expression: ExprId) -> bool {
    let key = place_key(cfg, src);
    if key == u64::MAX || !matches!(c.types.get(c.ty_of(expression)), Ty::Ptr { .. }) { return false; }
    let actual = expr_key(c, cfg, expression, 0);
    let mut seen = false;
    for d in st.source_deps(key).filter(|d| d.physical()) {
        seen = true;
        if d.generation != 0 || d.target & (1 << 52) != 0 { return false; }
        if d.address { continue; }
        let parameter = d.kind == 0 && d.target == actual && root_only(actual) == actual
            && root_kind(actual) == SC_ROOT_PARAM
            && matches!(c.program.arena.get_expr(expression).0, Expr::Ident(_));
        // A default parameter dependency names its initial pointer value.
        let assigned = parameter && cfg.ops.iter().any(|op| {
            matches!(op.kind, SC_ASSIGN | SC_COPY | SC_MOVE | SC_BORROW)
                && cfg.places.get(op.dst as usize).is_some_and(|p| p.projection_len == 0)
                && place_key(cfg, op.dst) == actual
        });
        if !parameter || assigned { return false; }
    }
    seen
}

// Literal fields also contribute to the whole record. A call result can
// carry unprojected backing even when a sibling later copies the same loan.
fn sibling_backing(cfg: &Scfg, st: &State, field: u64) -> bool {
    let root = root_only(field);
    if root_kind(root) != SC_ROOT_LOCAL || field & (1 << 52) != 0 { return false; }
    let mut found = false;
    for &d in &st.deps {
        if root_only(d.place) != root { continue; }
        if d.place != root {
            if overlap(d.place, field) { return false; }
            continue;
        }
        if d.generation != 0 || d.conditional || !st.deps.iter().any(|p| p.place != root && root_only(p.place) == root
            && *p == Dep { place: p.place, ..d }) { return false; }
        found = true;
    }
    if !found { return false; }
    let mut writes = cfg.ops.iter().enumerate().filter(|(_, op)| place_key(cfg, op.dst) == root);
    let Some((i, bind)) = writes.next() else { return false };
    if i == 0 || bind.kind != SC_ASSIGN || writes.next().is_some() { return false; }
    let value = cfg.ops[i - 1];
    value.kind == SC_ASSIGN && value.dst == bind.src && value.src == SC_NO && value.target != 0
}

pub(super) fn returned(cfg: &Scfg, st: &mut State, dst: u64, src: u32, fields: u64, kind: u8, span: ScfgSpan) {
    let key = place_key(cfg, src);
    let deps: Vec<_> = st.source_deps(key).copied().filter(|d| d.physical()).collect();
    for i in 0..63 {
        if fields & (1 << i) == 0 { continue; }
        if deps.is_empty() && root_kind(key) != SC_ROOT_TEMP {
            let _ = add_dep(st, Dep { place: dst, target: compose_field(key, i), origin: span, kind, ..Dep::default() });
        }
        for d in &deps {
            let field = compose_field(d.target, i);
            if d.address && kind == 0 && !sibling_backing(cfg, st, field) {
                projection::copy_elements(st, dst, field, false);
            }
            let _ = add_dep(st, Dep { place: dst, target: field, origin: span, kind, address: false, ..*d });
        }
    }
}

pub(super) fn mutated(cfg: &Scfg, st: &mut State, src: u32, fields: u64, span: ScfgSpan, shared: bool, active: u64) {
    let key = place_key(cfg, src);
    let deps: Vec<_> = st.source_deps(key).copied().filter(|d| d.physical()).collect();
    // A projected address can compete with aliases of the same field.
    // A root pointer still identifies its record after a field write.
    for d in deps.iter().filter(|d| !shared && d.address && field_tag(d.target) != 0) {
        let mut hit = false;
        for alias in &mut st.deps {
            if alias.place != key && alias.place != active && alias.place != root_only(active)
                && alias.target == d.target && alias.address && alias.physical() {
                alias.invalidate(st.current_op);
                hit = true;
            }
        }
        if hit { let _ = add_event(&mut st.inval, root_only(d.target), span); }
    }
    for i in 0..63 {
        if fields & (1 << i) == 0 { continue; }
        if root_kind(key) != SC_ROOT_TEMP { st.inval(compose_field(key, i), span, false); }
        for d in &deps { st.inval_except(compose_field(d.target, i), key, span, false); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::tests::findings;

    #[test]
    fn aggregate_returns_preserve_the_selected_parameter_field() {
        let declarations = concat!(
            "struct Buffer: data uint[2]\nBuffer.change(): data=[3,4]\n",
            "Buffer.view() const []uint: data[:]\nstruct Pair: left,right Buffer\n",
            "struct Owner: n uint\nOwner.close(): _=n\n",
            "struct Result: text const []uint,owned Owner\n",
            "take(p const *Pair) Result: Result{p.left.view(),Owner{1}}\n",
            "relay(p const *Pair) Result: take(p)\n");
        for getter in ["take", "relay"] {
            for (field, invalid) in [("left", true), ("right", false)] {
                let source = format!("{declarations}f(p *Pair) uint {{ r={getter}(p); p.{field}.change(); r.text.len }}\n");
                let out = findings(&source);
                assert_eq!(out.iter().any(|d| d.kind == DIAG_VIEW_MUT), invalid, "{source}\n{out:?}");
            }
        }
        let pointer_fields = declarations.replace("left,right Buffer", "left,right *Buffer");
        let source = format!("{pointer_fields}f(p *Pair) uint {{ r=take(p); p.right.change(); r.text.len }}\n");
        assert!(findings(&source).iter().any(|d| d.kind == DIAG_VIEW_MUT), "{source}");
        let borrowed_fields = concat!(
            "struct Pair: left []uint,right []uint\nstruct Owner: n uint\nOwner.close(): _=n\n",
            "struct Result: text []uint,owned Owner\n",
            "take(p *Pair) Result: Result{p.left,Owner{1}}\n",
            "f(p *Pair) uint { r=take(p); p.right[0]=2; r.text.len }\n");
        assert!(findings(borrowed_fields).iter().any(|d| d.kind == DIAG_VIEW_MUT));
    }

    #[test]
    fn projected_argument_mutation_keeps_the_active_pointer_and_invalidates_competing_aliases() {
        let decl = concat!(
            "struct Buffer: len uint,data uint[2]\nBuffer.push(x uint): data=[x,x]\n",
            "struct Item: bytes,ids Buffer\nstruct Pack: l,r Item\nItem.close(): ids.len=0\n",
            "mutate(i *Item): i.ids.push(3)\nf(top *Pack,b bool):\n");
        for (binding, read, stale) in [
            ("y=if b: &top.l else: &top.r", "y.ids.len", true),
            ("if b { y=&top.l }", "y.ids.len", true),
            ("y=&top.l", "y.ids.len", true),
            ("y=x", "y.ids.len", true),
            ("y=&top.r", "y.ids.len", false),
            ("y=&top.r", "y.bytes.len", false),
            ("y=if b: &top.l else: &top.r", "x.ids.len", false),
            ("y=&top.l", "x.ids.len", false),
        ] {
            let source = format!("{decl} x=&top.l; y=&top.r; {binding}; mutate(x); _={read}\n");
            let ds = findings(&source);
            assert_eq!(ds.iter().any(|d| d.kind == DIAG_VIEW_MUT), stale, "{source}\n{ds:?}");
            if binding.starts_with("y=if") && stale {
                let d = ds.iter().find(|d| d.kind == DIAG_VIEW_MUT).unwrap();
                assert_eq!((d.primary.col, d.origin.col, d.invalidation.col), (64, 30, 51));
            }
        }
    }

    #[test]
    fn descendant_writes_keep_root_pointer_identity_and_disjoint_projected_fields() {
        let decl = concat!("struct Item: first,second uint[2]\nstruct Pack: l,r Item\n",
            "struct Outer: a,b Pack\nstruct Handle: p *Item\nmutate(i *Item): i.first=[3,4]\n");
        for (params, body) in [
            ("p *Item", "q=p; mutate(p); q.first[0]"),
            ("", "a Item; p=&a; q=p; mutate(p); q.first[0]"),
            ("p *Pack", "v=p.l.second[:]; mutate(&p.l); v[0]"),
            ("p *Pack", "v=p.r.first[:]; mutate(&p.l); v[0]"),
            ("p *Pack", "v=&p.l.second; mutate(&p.l); (*v)[0]"),
            ("p *Outer", "v=&p.a.r; mutate(&p.a.l); v.first[0]"),
            ("p *Outer", "v=&p.b.l; mutate(&p.a.l); v.first[0]"),
            ("p *Pack", "h=Handle{&p.l}; mutate(h.p); h.p.first[0]"),
        ] {
            let source = format!("{decl}f({params}) uint {{ {body} }}\n");
            let ds = findings(&source);
            assert!(ds.is_empty(), "{source}\n{ds:?}");
        }
        for (ty, body) in [
            ("Pack", "v=p.l.first[:]; mutate(&p.l); v[0]"),
            ("Pack", "v=&p.l.first; mutate(&p.l); (*v)[0]"),
            ("Outer", "v=&p.a.l; mutate(&p.a.l); v.first[0]"),
        ] {
            let source = format!("{decl}f(p *{ty}) uint {{ {body} }}\n");
            let ds = findings(&source);
            assert!(ds.iter().any(|d| d.kind == DIAG_VIEW_MUT), "{source}\n{ds:?}");
        }
    }

    #[test]
    fn first_parameter_field_effects_keep_siblings_and_alias_returns() {
        let decl = "struct Part: data uint[2]\nPart.overwrite(): data=[3,4]\nPart.view() []uint: data[:]\nstruct Pair: left,right Part\nwrite(p *Pair): p.left.overwrite()\nrelay(p *Pair): write(p)\nget(p *Pair) *Part: &p.right\nalias(p *Pair) *Part { q=&p.right; q }\n";
        for call in ["write(&p)", "relay(&p)"] {
            for field in ["left", "right"] {
                let source = format!("{decl}f() uint {{ p Pair; v=p.{field}.view(); {call}; v[0] }}\n");
                let ds = findings(&source);
                assert_eq!(ds.iter().any(|d| d.kind == DIAG_VIEW_MUT), field == "left", "{source}\n{ds:?}");
            }
        }
        for helper in ["get", "alias"] {
            let source = format!("{decl}f() uint {{ p Pair; q={helper}(&p); v=q.view(); p.left.overwrite(); v[0] }}\n");
            assert!(findings(&source).is_empty(), "{source}");
            let source = format!("{decl}f() uint {{ p Pair; q={helper}(&p); v=q.view(); p.right.overwrite(); v[0] }}\n");
            assert!(findings(&source).iter().any(|d| d.kind == DIAG_VIEW_MUT), "{source}");
        }
    }

    #[test]
    fn closing_pointer_arguments_keeps_non_owning_referents_live() {
        let decl = "struct Part: n uint\nPart.close(): n=0\nstruct Pair: borrowed *Part,owned Part\nPair.close(): owned.close()\nfinish(p *Pair): p.close()\n";
        let source = format!("{decl}f() uint {{ a=Part{{1}}; p=Pair{{&a Part{{2}}}}; finish(&p); a.n }}\n");
        assert!(findings(&source).is_empty(), "{source}");
        let source = format!("{decl}f() uint {{ a=Part{{1}}; p=Pair{{&a Part{{2}}}}; finish(&p); p.owned.n }}\n");
        assert!(!findings(&source).is_empty(), "{source}");
    }

    #[test]
    fn indexed_parameter_effects_fall_back_before_composing_relative_fields() {
        let decl = concat!(
            "struct Part: data uint[2]\nPart.view() []uint: data[:]\n",
            "struct Pair: left,right Part\nget(p *Pair) *Part: &p.right\n",
            "write(p *Part): p.data=[3,4]\n");
        for (binding, argument, target) in [
            ("a=Pair{}", "&a", "&a.right"),
            ("a=[Pair{}]", "&a[0]", "&a[0].right"),
        ] {
            let source = format!("{decl}f() uint {{ {binding}; q=get({argument}); v=q.view(); write({target}); v[0] }}\n");
            let out = findings(&source);
            assert!(out.iter().any(|d| d.kind == DIAG_VIEW_MUT), "{source}\n{out:?}");
        }
        for (ret, body) in [
            ("*Part", "a=[Pair{}]; get(&a[0])"),
            ("[]uint", "a=[Pair{}]; q=get(&a[0]); q.view()"),
        ] {
            let source = format!("{decl}f() {ret} {{ {body} }}\n");
            assert!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE), "{source}");
        }
    }

    #[test]
    fn plain_external_pointer_parameters_keep_sibling_precision() {
        let decl = concat!(
            "struct Part: data uint[2]\nPart.view() []uint: data[:]\n",
            "struct Pair: left,right Part\nwrite(p *Pair): p.left.data=[3,4]\n",
            "get(p *Pair) *Part: &p.right\n");
        for (field, mutates) in [("left", true), ("right", false)] {
            let source = format!("{decl}f(p *Pair) uint {{ v=p.{field}.view(); write(p); v[0] }}\n");
            let out = findings(&source);
            assert_eq!(out.iter().any(|d| d.kind == DIAG_VIEW_MUT), mutates, "{source}\n{out:?}");
        }
        let source = format!("{decl}f(p *Pair) uint {{ q=get(p); v=q.view(); write(p); v[0] }}\n");
        let out = findings(&source);
        assert!(out.is_empty(), "{source}\n{out:?}");
    }
}
