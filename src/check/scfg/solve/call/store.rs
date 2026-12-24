//! Install retained content through pre-store typed destination aliases.
use super::*;
use super::super::super::summary_ast::store::decode_path;
use super::super::super::summary::StoreEdge;

fn pointees(old: &[Dep], key: u64, projected: bool) -> Option<(Vec<u64>, bool)> {
    let root = root_only(key);
    let exact = key != root && old.iter().any(|d| d.place == key && d.physical());
    let mut targets = Vec::new();
    let (mut count, mut definite) = (0, true);
    for d in old {
        if !d.physical() || (d.place != key && (exact || d.place != root)) { continue; }
        count += 1;
        definite &= d.place == key && d.address && d.generation == 0 && !d.conditional
            && matches!(d.kind, 1 | 2) && d.target != key && d.target & (1 << 52) == 0;
        if projected && (!d.address || !matches!(d.kind, 1 | 2)) { return None; }
        if !matches!(d.kind, 1 | 2) { continue; }
        let target = if d.place == key { d.target } else {
            copy_dep_place(key, d.target, root).unwrap_or(d.target | (1 << 52))
        };
        // Indexed addresses describe containing storage, without an exact element path.
        if projected && target & (1 << 52) != 0 { return None; }
        if target != key && !targets.contains(&target) { targets.push(target); }
    }
    if targets.is_empty() {
        if projected && local_temp(key) { return None; }
        targets.push(key);
    }
    Some((targets, count == 1 && definite))
}

fn targets(c: &Checked, cfg: &Scfg, old: &[Dep], dst: u32, expression: Option<ExprId>, path: u32) -> Option<(Vec<u64>, crate::types::TyId, bool)> {
    let (fields, len) = decode_path(path)?;
    let mut ty = expression.map(|id| c.ty_of(id)).or_else(|| {
        let sid = c.fns.get(cfg.fn_id as usize)?.recv?;
        c.types.tys.iter().enumerate().find_map(|(i, ty)|
            matches!(ty, Ty::Struct(s) if *s == sid).then_some(crate::types::TyId(i as u32)))
    })?;
    let key = place_key(cfg, dst);
    if key == u64::MAX || (len != 0 && key & (1 << 52) != 0) { return None; }
    let mut keys = vec![key];
    let (mut definite, mut dereferenced) = (true, false);
    for i in 0..len.max(1) {
        if let Ty::Ptr { inner, .. } = *c.types.get(ty) {
            let mut resolved = Vec::new();
            dereferenced = true;
            for key in keys {
                let (pointees, exact) = pointees(old, key, i < len)?;
                definite &= exact;
                for target in pointees { if !resolved.contains(&target) { resolved.push(target); } }
            }
            keys = resolved; ty = inner;
        }
        let Some(&field) = fields.get(i).filter(|_| i < len) else { break };
        let Ty::Struct(sid) = *c.types.get(ty) else { return None };
        ty = c.types.structs.get(sid.0 as usize)?.fields.get(field as usize)?.ty;
        for key in &mut keys { *key = compose_field(*key, u64::from(field)); }
    }
    definite &= dereferenced && keys.len() == 1 && keys[0] & (1 << 52) == 0;
    Some((keys, ty, definite))
}

// A summary store is definite only when the resolved body proves the exact replacement.
fn unconditional_setter(c: &Checked, edge: StoreEdge, op: ScfgOp) -> bool {
    use crate::ast::{AssignOp, Stmt};
    if edge.dst_slot == 0 || edge.src_slot == 0 || edge.src_path != 0 || edge.borrow_src
        || direct_call_id(c, op.origin_expr) != Some(edge.fid) { return false; }
    let Some(sig) = c.fns.get(edge.fid as usize) else { return false };
    if sig.params.len() > 63 || sig.fallible || !sig.errs.is_empty() || sig.has_trust || sig.has_arena_trust { return false; }
    let Some((id, _, reqs, ensures, body)) = c.fn_bodies.get(edge.fid as usize) else { return false };
    if id.0 != edge.fid || !reqs.is_empty() || !ensures.is_empty() { return false; }
    let [stmt] = body.as_slice() else { return false };
    let Stmt::Assign { target, op: AssignOp::Set, value } = c.program.arena.get_stmt(*stmt).0 else { return false };
    let parameter = |id, slot: u8| {
        matches!(c.program.arena.get_expr(id).0, Expr::Ident(_))
            && matches!(c.expr_res.get(&id), Some(ExprRes::Local(name))
                if sig.params.get(usize::from(slot) - 1).is_some_and(|p| p.0 == *name))
    };
    if !parameter(*value, edge.src_slot) { return false; }
    let Some((fields, len)) = decode_path(edge.dst_path) else { return false };
    let mut root = *target;
    for field in fields[..len].iter().rev() {
        let Expr::Field { base, .. } = c.program.arena.get_expr(root).0 else { return false };
        if !matches!(c.expr_res.get(&root), Some(ExprRes::FieldAccess(_, index)) if *index as u32 == *field) { return false; }
        root = *base;
    }
    if let Expr::Deref(inner) = c.program.arena.get_expr(root).0 { root = *inner; }
    else if len == 0 { return false; }
    parameter(root, edge.dst_slot)
}

pub(super) struct Content {
    pub key: u64,
    pub deps: Vec<Dep>,
    pub selected: bool,
}

impl Content {
    pub(super) fn propagate(&self, st: &mut State, dst: u64, span: ScfgSpan) {
        if self.deps.is_empty() && !self.selected && root_kind(self.key) != SC_ROOT_TEMP {
            let _ = add_dep(st, Dep { place: dst, target: self.key, origin: span, ..Dep::default() });
        } else {
            for d in &self.deps { let _ = add_dep(st, Dep { place: dst, address: false, ..*d }); }
        }
    }
}

pub(super) fn source(c: &Checked, cfg: &Scfg, old: &[Dep], src: u32, expression: Option<ExprId>, path: u32, span: ScfgSpan) -> Content {
    let key = place_key(cfg, src);
    let mut content = Content { key, deps: source_deps(old, key).copied().collect(), selected: false };
    if path == 0 || path == SC_NO { return content; }
    let Some((keys, ty, _)) = targets(c, cfg, old, src, expression, path) else { return content };
    // Only copied leaf descriptors have no embedded aggregate storage to retain.
    if !matches!(c.types.get(ty), Ty::Ptr { .. } | Ty::Str | Ty::Bytes | Ty::Slice { .. }) { return content; }
    let mut deps = Vec::new();
    for target in keys {
        let start = deps.len();
        for d in source_deps(old, target) {
            let place = copy_dep_place(d.place, key, target).unwrap_or(key);
            deps.push(Dep { place, ..*d });
        }
        if start == deps.len() && !local_temp(target) {
            deps.push(Dep { place: key, target, origin: span, ..Dep::default() });
        }
    }
    content.deps = deps;
    content.selected = true;
    content
}

pub(super) fn sibling(c: &Checked, cfg: &Scfg, st: &mut State, edge: StoreEdge, op: ScfgOp, slot: u32, expr: Option<ExprId>) {
    let Some((destinations, _, _)) = targets(c, cfg, &st.deps, slot, expr, edge.dst_path) else { return };
    let content = if edge.borrow_src {
        let Some((sources, _, _)) = targets(c, cfg, &st.deps, slot, expr, edge.src_path) else { return };
        let key = place_key(cfg, slot);
        let deps = sources.into_iter().map(|target| Dep { place: key, target, origin: op.span, ..Dep::default() }).collect();
        Content { key, deps, selected: true }
    } else {
        let content = source(c, cfg, &st.deps, slot, expr, edge.src_path, op.span);
        if !content.selected { return; }
        content
    };
    for dst in destinations { content.propagate(st, dst, op.span); }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn install(c: &Checked, cfg: &Scfg, st: &mut State, old: &[Dep], edge: StoreEdge,
        op: ScfgOp, dst: u32, expression: Option<ExprId>, source: &Content) -> bool {
    let Some((targets, _, definite)) = targets(c, cfg, old, dst, expression, edge.dst_path) else { return false };
    let replace = definite && unconditional_setter(c, edge, op);
    for target in targets {
        if replace { st.clear_deps(target); }
        if source.deps.is_empty() && !source.selected && root_kind(source.key) != SC_ROOT_TEMP {
            let _ = add_dep(st, Dep { place: target, target: source.key, origin: op.span, ..Dep::default() });
        } else {
            for d in &source.deps {
                let place = copy_dep_place(d.place, target, source.key).unwrap_or(target);
                let _ = add_dep(st, Dep { place, address: false, ..*d });
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{Arena, Program};
    use crate::span::{DiagBag, SourceMap};

    pub(super) fn checked(source: &str) -> (Checked, ExprId, u32) {
        let mut sm = SourceMap::new();
        let file = sm.add("store.qq", None, source.into());
        let mut diags = DiagBag::default();
        let mut arena = Arena::default();
        let tokens = crate::lexer::lex(file, source, &mut diags);
        let module = crate::parser::parse_module("store".into(), file, &tokens, &mut arena, &mut diags);
        let mut c = crate::check::check(Program { arena, modules: vec![module] }, &sm, &mut diags);
        assert!(!diags.has_errors(), "{}", diags.render_json(&sm));
        let sig = c.fns.iter().find(|f| f.name == "f").unwrap();
        let (fid, pointer_ty) = (sig.id.0, sig.params[0].1);
        let pointer = c.program.arena.expr(Expr::Ident("p".into()), crate::span::Span::default());
        c.expr_ty.insert(pointer, pointer_ty);
        (c, pointer, fid)
    }

    #[test]
    fn retained_field_stores_keep_alias_identity_and_sibling_precision() {
        let source = "struct Pair: left,right str\nf(p *Pair,v str) {}\n";
        let (c, pointer, fid) = checked(source);
        let mut cfg = Scfg::new(fid);
        let mut root = |kind, id| cfg.add_place(ScfgPlace { root_kind: kind, root: id, ..ScfgPlace::default() });
        let a = root(SC_ROOT_LOCAL, 1);
        let b = root(SC_ROOT_LOCAL, 2);
        let owner = root(SC_ROOT_LOCAL, 3);
        let p = root(SC_ROOT_TEMP, 1);
        let v = root(SC_ROOT_TEMP, 2);
        let mut st = State::default();
        for target in [a, b] {
            let _ = add_dep(&mut st, Dep { place: place_key(&cfg, p), target: place_key(&cfg, target),
                address: true, conditional: true, kind: 1, ..Dep::default() });
        }
        let _ = add_dep(&mut st, Dep { place: place_key(&cfg, v), target: place_key(&cfg, owner), ..Dep::default() });
        let before = st.deps.clone();
        let edge = StoreEdge { fid, dst_slot: 1, src_slot: 2, dst_path: 1, src_path: 0, ..StoreEdge::default() };
        let source = super::source(&c, &cfg, &before, v, None, 0, ScfgSpan::default());
        assert!(install(&c, &cfg, &mut st, &before, edge, op(SC_CALL), p, Some(pointer), &source));
        assert_eq!(st.deps.iter().filter(|d| d.place == place_key(&cfg, p)).count(), 2);
        for target in [a, b] {
            let key = place_key(&cfg, target);
            assert!(st.deps.iter().any(|d| d.place == compose_field(key, 0) && d.target == place_key(&cfg, owner)));
            assert!(!st.deps.iter().any(|d| d.place == key || d.place == compose_field(key, 1)));
        }
        st.inval(place_key(&cfg, owner), ScfgSpan::default(), false);
        assert!(st.deps.iter().filter(|d| d.place == place_key(&cfg, p)).all(|d| d.address && d.generation == 0));
        let left = cfg.project(a, ScfgProjection { kind: SC_PROJ_FIELD, value: 0, origin_expr: SC_NO });
        let right = cfg.project(a, ScfgProjection { kind: SC_PROJ_FIELD, value: 1, origin_expr: SC_NO });
        let mut out = Vec::new();
        check_read(&cfg, &st, right, ScfgSpan::default(), true, &mut out);
        assert!(out.is_empty());
        check_read(&cfg, &st, left, ScfgSpan::default(), true, &mut out);
        assert!(out.iter().any(|d| d.kind == DIAG_VIEW_MUT));
    }

    #[test]
    fn pointer_field_stores_leave_existing_pointee_storage_unchanged() {
        let (c, expression, fid) = checked("struct Box: value *uint\nf(p *Box,v *uint) {}\n");
        let mut cfg = Scfg::new(fid);
        let mut root = |kind, id| cfg.add_place(ScfgPlace { root_kind: kind, root: id, ..ScfgPlace::default() });
        let p = root(SC_ROOT_TEMP, 1); let v = root(SC_ROOT_TEMP, 2);
        let object = root(SC_ROOT_LOCAL, 1); let before = root(SC_ROOT_LOCAL, 2); let after = root(SC_ROOT_LOCAL, 3);
        let key = compose_field(place_key(&cfg, object), 0);
        let mut st = State::default();
        for (place, target) in [(place_key(&cfg, p), place_key(&cfg, object)),
            (key, place_key(&cfg, before)), (place_key(&cfg, v), place_key(&cfg, after))] {
            let _ = add_dep(&mut st, Dep { place, target, address: true, kind: 1, ..Dep::default() });
        }
        let old = st.deps.clone();
        let edge = StoreEdge { fid, dst_slot: 1, src_slot: 2, dst_path: 1, src_path: 0, ..StoreEdge::default() };
        let source = super::source(&c, &cfg, &old, v, None, 0, ScfgSpan::default());
        assert!(install(&c, &cfg, &mut st, &old, edge, op(SC_CALL), p, Some(expression), &source));
        assert!(st.deps.iter().any(|d| d.place == key && d.target == place_key(&cfg, after)));
        assert!(st.deps.iter().any(|d| d.place == key && d.target == place_key(&cfg, before)));
        assert!(!st.deps.iter().any(|d| d.place == place_key(&cfg, before)));
    }

    #[test]
    fn indexed_stores_retain_container_content_without_retaining_scalar_copies() {
        use super::super::tests::findings;
        let decl = concat!(
            "struct Owner: data uint[2]\nOwner.close(): _=data[0]\n",
            "Owner.view() []uint: data[:]\nOwner.mutate(): data=[3,4]\n",
            "struct Slot: text []uint,spare []uint,n uint\nsave(d *Slot,v []uint): d.text=v\n");
        for destination in ["save(&a[0],b.view())", "p=&a[0]; save(p,b.view())"] {
            let source = format!("{decl}f() uint {{ a=[Slot{{}}]; use b=Owner{{[1,2]}}; {destination}; b.mutate(); a[0].text.len }}\n");
            assert!(findings(&source).iter().any(|d| d.kind == DIAG_VIEW_MUT), "{source}");
        }
        for body in [
            "a=[Slot{}]; use b=Owner{[1,2]}; save(&a[0],b.view()); n=a[0].text.len; b.mutate(); n",
            "a=Slot{}; use b=Owner{[1,2]}; save(&a,b.view()); b.mutate(); a.spare.len",
        ] {
            let source = format!("{decl}f() uint {{ {body} }}\n");
            assert!(findings(&source).is_empty(), "{source}");
        }
    }

    #[test]
    fn retained_field_copies_select_backing_without_retaining_the_local_wrapper() {
        use super::super::tests::findings;
        let decl = concat!(
            "struct View: label,src str,pos uint\n",
            "copy(v const *View,out *str): *out=v.src\n",
            "relay(v const *View,out *str): copy(v,out)\n");
        for helper in ["copy", "relay"] {
            for body in ["v=View{src=data}", "v=View{src=\"static\"}"] {
                let source = format!("{decl}f(data str,out *str) {{ {body}; {helper}(&v,out) }}\n");
                assert!(findings(&source).is_empty(), "{source}");
            }
        }
        let borrowed = concat!(
            "struct View: data []uint\ncopy(v *View,out *[]uint): *out=v.data\n",
            "f(out *[]uint) { a=[1,2]; v=View{a[:]}; copy(&v,out) }\n");
        assert!(findings(borrowed).iter().any(|d| d.kind == DIAG_ESCAPE));
        let pointer = concat!(
            "struct View: p *uint\ncopy(v *View,out **uint): *out=v.p\n",
            "f(out **uint) { n=1; v=View{&n}; copy(&v,out) }\n");
        assert!(findings(pointer).iter().any(|d| d.kind == DIAG_ESCAPE));
        let slot = concat!(
            "struct View: text str\ncopy(v *View,out **str): *out=&v.text\n",
            "f(out **str) { v=View{\"static\"}; copy(&v,out) }\n");
        assert!(findings(slot).iter().any(|d| d.kind == DIAG_ESCAPE));
    }

    #[test]
    fn mixed_exact_and_unknown_aliases_keep_conservative_store_content() {
        let (c, expression, fid) = checked("struct View: text str\nf(p *View,v str) {}\n");
        let mut cfg = Scfg::new(fid);
        let p = cfg.add_place(ScfgPlace { root_kind: SC_ROOT_TEMP, root: 0, ..ScfgPlace::default() });
        let key = place_key(&cfg, p);
        let wrapper = (SC_ROOT_LOCAL as u64) << 56;
        let mut st = State::default();
        let _ = add_dep(&mut st, Dep { place: key, target: wrapper, kind: 1, address: true, ..Dep::default() });
        assert!(source(&c, &cfg, &st.deps, p, Some(expression), 1, ScfgSpan::default()).selected);
        let _ = add_dep(&mut st, Dep { place: key, target: wrapper + 1, ..Dep::default() });
        assert!(targets(&c, &cfg, &st.deps, p, Some(expression), 1).is_none());
        let content = source(&c, &cfg, &st.deps, p, Some(expression), 1, ScfgSpan::default());
        assert!(!content.selected);
        assert_eq!(content.deps.len(), 2);
    }
}

#[cfg(test)]
mod same_slot {
    use super::*;
    use super::super::tests::findings;

    #[test]
    fn retained_views_cross_sibling_pointers_without_borrowing_unrelated_fields() {
        let decl = concat!(
            "struct Buffer: data uint[2]\nBuffer.close(): _=data[0]\n",
            "Buffer.view() []uint: data[:]\nBuffer.change(): data=[2,3]\n",
            "struct Context: text []uint,tag uint\nstruct State: ctx *Context,buf Buffer\n",
            "State.save(): ctx.text=buf.view()\nsave(s *State): s.ctx.text=s.buf.view()\n",
            "relay(s *State): save(s)\n");
        for call in ["s.save()", "save(&s)", "relay(&s)", "cb fn(*State)=save; cb(&s)"] {
            for (read, invalid) in [("c.text.len", true), ("c.tag", false)] {
                let source = format!("{decl}f() uint {{ c Context; use s=State{{&c Buffer{{[1,2]}}}}; {call}; s.buf.change(); {read} }}\n");
                let out = findings(&source);
                assert_eq!(out.iter().any(|d| d.kind == DIAG_VIEW_MUT), invalid, "{source}\n{out:?}");
            }
        }
    }

    #[test]
    fn copied_sibling_descriptors_retain_backing_and_field_addresses_retain_storage() {
        let decl = concat!(
            "struct Context: text []uint\nstruct Pair: left,right *Context\n",
            "Pair.copy(): left.text=right.text\ncopy(p Pair): p.left.text=p.right.text\n");
        for call in ["p.copy()", "copy(p)", "Pair{&a,&b}.copy()"] {
            for input in ["data[:]", "input"] {
                let source = format!("{decl}f(input []uint) []uint {{ data=[1,2]; a Context; b=Context{{{input}}}; p=Pair{{&a,&b}}; {call}; a.text }}\n");
                let out = findings(&source);
                assert_eq!(out.iter().any(|d| d.kind == DIAG_ESCAPE), input == "data[:]", "{source}\n{out:?}");
            }
        }
        let decl = concat!(
            "struct Context: p ?const *uint\nstruct State: ctx *Context,x uint\n",
            "State.save(): ctx.p=&x\nsave(s *State): s.ctx.p=&s.x\n");
        for call in ["s.save()", "save(&s)"] {
            let source = format!("{decl}f() Context {{ c Context; s=State{{&c 42}}; {call}; c }}\n");
            assert!(findings(&source).iter().any(|d| d.kind == DIAG_ESCAPE), "{source}");
        }
    }
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod setter_tests;
