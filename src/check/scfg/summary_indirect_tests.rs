use super::*;
use crate::ast::{Arena, Program};
use crate::span::DiagBag;

fn checked(source: &str) -> (Checked, SourceMap) {
    checked_with_ffi_errors(source, 0)
}

fn checked_with_ffi_errors(source: &str, count: usize) -> (Checked, SourceMap) {
    let mut sm = SourceMap::new();
    let mut diags = DiagBag::default();
    let mut arena = Arena::default();
    let mut modules = Vec::new();
    let mut paths = vec![String::from("indirect")];
    while let Some(path) = paths.get(modules.len()).cloned() {
        let file = format!("{path}.qq");
        let src = if modules.is_empty() { source.into() } else { std::fs::read_to_string(&file).unwrap() };
        let fid = sm.add(file, None, src);
        let tokens = crate::lexer::lex(fid, &sm.get(fid).src, &mut diags);
        let mut m = crate::parser::parse_module(path.rsplit('/').next().unwrap().into(), fid, &tokens, &mut arena, &mut diags);
        m.is_std = !modules.is_empty();
        m.origin = 1 + u32::from(m.is_std);
        for imp in &mut m.imports {
            assert!(imp.path.starts_with("std/"));
            if !paths.contains(&imp.path) { paths.push(imp.path.clone()); }
            imp.target = paths.iter().position(|p| *p == imp.path);
        }
        modules.push(m);
    }
    let c = crate::check::check(Program { arena, modules }, &sm, &mut diags);
    let other: Vec<_> = diags.items.iter().filter(|d| !d.code.starts_with("E12") && !d.code.starts_with("E13")).collect();
    assert_eq!(other.len(), count, "{}", diags.render_json(&sm));
    assert!(other.iter().all(|d| d.code == "E116" && d.msg.ends_with("is not FFI-safe")));
    (c, sm)
}

#[test]
fn unknown_const_callbacks_preserve_views_without_losing_mutable_handles() {
    let (c, sm) = checked(concat!(
        "import std/str\nimport std/cell\n",
        "read_buf(p const *str.Buf,cb fn(const *str.Buf)) uint { v=p.as_str(); cb(p); v.len }\n",
        "write_buf(p *str.Buf,cb fn(*str.Buf)) uint { v=p.as_str(); cb(p); v.len }\n",
        "read_slice(p []uint,cb fn(const []uint)) uint { v=p[:]; cb(p); v[0] }\n",
        "write_slice(p []uint,cb fn([]uint)) uint { v=p[:]; cb(p); v[0] }\n",
        "read_owners(p []str.Buf,cb fn(const []str.Buf)) uint { v=p[0].as_str(); cb(p); v.len }\n",
        "write_owners(p []str.Buf,cb fn([]str.Buf)) uint { v=p[0].as_str(); cb(p); v.len }\n",
        "retained(p const *str.Buf,cb fn(const *str.Buf) str) str: cb(p)\n",
        "const_cell(p const *cell.Cell<uint>,cb fn(const *cell.Cell<uint>)): cb(p)\n",
        "const_cells(p const []cell.Cell<uint>,cb fn(const []cell.Cell<uint>)): cb(p)\n",
        "struct Link: p *uint\n",
        "const_record(p const *Link,cb fn(const *Link)): cb(p)\n",
        "const_pointers(p const []*uint,cb fn(const []*uint)): cb(p)\n",
        "const_views(p const [][]uint,cb fn(const [][]uint)): cb(p)\n",
        "value_record(p Link,cb fn(Link)): cb(p)\n",
        "value_buf(p str.Buf,cb fn(str.Buf)): cb(p)\n",
    ));
    let facts = super::super::Facts::new(&c);
    let sum = build_summaries(&c, &sm, &facts);
    for (name, mutable) in [("read_buf", false), ("write_buf", true),
        ("read_slice", false), ("write_slice", true), ("const_cell", true),
        ("read_owners", false), ("write_owners", true),
        ("const_cells", true), ("const_record", true), ("const_pointers", true),
        ("const_views", true), ("value_record", true), ("value_buf", true), ("retained", false)]
    {
        let f = c.fns.iter().find(|f| f.module == 0 && f.name == name).unwrap();
        let indirect = sum.fnptr[f.params[1].1.0 as usize];
        assert_eq!(indirect.mut_p & 2 != 0, mutable, "{name} {indirect:?}");
        assert_eq!(FnSummary { mut_p: u64::MAX, ..indirect }, FnSummary { glob_mut: 0, ..top() }, "{name}");
        if name == "retained" { assert_ne!(sum.fns[f.id.0 as usize].ret_b & 2, 0); }
        if matches!(name, "read_buf" | "write_buf" | "read_slice") {
            let body = &c.fn_bodies.iter().find(|(fid, ..)| *fid == f.id).unwrap().4;
            let cfg = super::super::lower_fn(&c, &sm, &facts, f, body);
            assert!(!cfg.failed, "{name}");
            let out = super::super::solve::solve_cfg(&c, &cfg, &sum, &facts).diags;
            let invalidates = name == "write_buf";
            assert_eq!(out.iter().any(|d| d.kind == super::super::solve::DIAG_VIEW_MUT), invalidates, "{name} {out:?}");
            if !invalidates { assert!(out.is_empty(), "{name} {out:?}"); }
        }
    }
}

#[test]
fn unknown_const_callback_slots_preserve_overflow_aliasing() {
    let (mut c, _) = checked("");
    let ro = c.types.ptr(true, c.types.u64_);
    let rw = c.types.ptr(false, c.types.u64_);
    for len in [1, 63, 64, 65] {
        let mut params = vec![ro; len];
        if len > 63 { params[len - 1] = rw; }
        let out = unknown_fnptr_summary(&c, &params);
        let mut expected = u64::MAX;
        for slot in 1..=len.min(if len > 63 { 62 } else { 63 }) { expected &= !(1 << slot); }
        assert_eq!(out.mut_p, expected, "{len}");
        let overflow = len >= 63;
        assert_eq!(FnSummary { mut_p: u64::MAX, ..out }, FnSummary { glob_mut: 0, ret_all: overflow, glob_all: overflow, ..top() });
    }
}

#[test]
fn known_indirect_targets_keep_their_precise_summaries() {
    let (c, sm) = checked(concat!(
        "read(p const []uint) uint: p[0]\nwrite(p []uint) uint { p[0]=1; p[0] }\n",
        "call_read(p const []uint) uint { cb=read; cb(p) }\n",
        "call_write(p []uint) uint { cb=write; cb(p) }\n",
        "struct Owner: p *uint\nOwner.close(): *p=1\n",
        "finish(p *Owner): p.close()\ncall_finish(p *Owner) { cb=finish; cb(p) }\n",
    ));
    let sum = build_summaries(&c, &sm, &super::super::Facts::new(&c));
    for name in ["read", "write", "finish"] {
        let f = c.fns.iter().find(|f| f.name == name).unwrap();
        let ty = c.types.tys.iter().position(|t| matches!(t, Ty::FnPtr { params, ret }
            if params == &vec![f.params[0].1] && *ret == f.ret)).unwrap();
        let mut expected = sum.fns[f.id.0 as usize];
        if name == "write" {
            let read = c.fns.iter().find(|f| f.name == "read").unwrap();
            merge(&mut expected, sum.fns[read.id.0 as usize]);
        }
        assert_eq!(sum.fnptr[ty], expected, "{name}");
        if name == "finish" { assert_ne!(expected.close_p, 0); }
    }
}

#[test]
fn cached_leaf_scans_preserve_late_cleanup_mutations() {
    let (mut c, sm) = checked(concat!(
        "mut touched=0\nstruct Leaf: n uint\nstruct Outer: leaf Leaf\n",
        "finish(p *Leaf) uses state: p.close()\n",
        "Leaf.close() uses state: mark()\nmark() uses state: touched=1\n",
        "cleanup(p *Outer) uses state: drop_val(p)\nempty(): _=0\n",
    ));
    let finish = c.fns.iter().find(|f| f.name == "finish").unwrap().id;
    let empty = c.fns.iter().find(|f| f.name == "empty").unwrap().id;
    let mut duplicate = c.fn_bodies.iter().find(|body| body.0 == empty).unwrap().clone();
    // The later body must not clear the earlier call marker for finish.
    duplicate.0 = finish;
    c.fn_bodies.push(duplicate);
    let sum = build_summaries(&c, &sm, &super::super::Facts::new(&c));
    let helper = c.drops.helpers.iter().find_map(|(&fid, &ty)| match *c.types.get(ty) {
        Ty::Struct(sid) if c.types.structs[sid.0 as usize].name == "Outer" => Some(fid),
        _ => None,
    }).expect("Outer cleanup helper");
    let cleanup = c.fns.iter().find(|f| f.name == "cleanup").unwrap().id;
    for fid in [finish, helper, cleanup] {
        assert_ne!(sum.fns[fid.0 as usize].glob_mut, 0, "{}", c.fns[fid.0 as usize].name);
    }
}

#[test]
fn unknown_extern_and_open_iface_summaries_enforce_tier1_bounds() {
    // Retain the conservative Cell and Buf summary checks even for rejected externs.
    let (c, sm) = checked_with_ffi_errors(concat!(
        "import std/str\nimport std/cell\n",
        "extern \"c_mut\" c_mut(p *str.Buf) uses mem\n",
        "extern \"c_peek\" c_peek(p const *str.Buf) uint uses mem\n",
        "extern \"c_view\" c_view(p const *str.Buf) str uses mem\n",
        "extern \"c_cell\" c_cell(p const *cell.Cell<uint>) uses mem\n",
        "iface OpenRead:\n peek(p const *str.Buf) uint\n peek_view(p const *str.Buf) str\n",
        "use_ext(b *str.Buf, cc const *cell.Cell<uint>, r OpenRead) uint uses mem {\n",
        " c_mut(b); _=c_peek(b); v=c_view(b); c_cell(cc); r.peek(b) + v.len\n",
        "}\n",
    ), 4);
    let sum = build_summaries(&c, &sm, &super::super::Facts::new(&c));
    let ext = |name: &str| unknown_extern_summary(&c, c.externs.iter().find(|e| e.name == name).unwrap().id);
    assert_ne!(ext("c_mut").mut_p & 2, 0);
    assert_eq!(ext("c_mut").ret_b, 0);
    assert_ne!(ext("c_mut").glob_p & 2, 0);
    assert_eq!(ext("c_mut").glob_mut, u64::MAX);
    assert_eq!(ext("c_peek").mut_p & 2, 0);
    assert_eq!(ext("c_peek").ret_b, 0);
    assert_ne!(ext("c_view").ret_b & 2, 0);
    assert_eq!(ext("c_view").mut_p & 2, 0);
    assert_ne!(ext("c_cell").mut_p & 2, 0);
    let iid = c.types.ifaces.iter().position(|i| i.name == "OpenRead").unwrap();
    let iface_sum = unknown_iface_summary(&c, iid, 0);
    assert_eq!(iface_sum.mut_p & 2, 0);
    assert_ne!(iface_sum.mut_p & 1, 0);
    assert_eq!(iface_sum.glob_p, 0);
    assert_eq!(iface_sum.ret_b, 0);
    assert_ne!(unknown_iface_summary(&c, iid, 1).ret_b & 2, 0);
    assert!(!sum.iface_has[iid][0]);
}

#[test]
fn multi_target_fnptr_joins_store_edges() {
    let (c, sm) = checked(concat!(
        "import std/str\nstruct Slot: text str\n",
        "noop(d *Slot, v str): _=v.len\n",
        "save(d *Slot, v str): d.text=v\n",
        "run(flag bool) uint uses alloc {\n",
        " s=Slot{\"a\"}; use b=str.buf_from(\"hello\")\n",
        " cb fn(*Slot, str)=noop; if flag: cb=save\n",
        " cb(&s, b.as_str()); b.push(\"x\"); s.text.len\n",
        "}\n",
    ));
    let facts = super::super::Facts::new(&c);
    let sum = build_summaries(&c, &sm, &facts);
    let f = c.fns.iter().find(|f| f.name == "run").unwrap();
    let body = &c.fn_bodies.iter().find(|(fid, ..)| *fid == f.id).unwrap().4;
    let cfg = super::super::lower_fn(&c, &sm, &facts, f, body);
    let diags = super::super::solve::solve_cfg(&c, &cfg, &sum, &facts).diags;
    assert!(diags.iter().any(|d| d.kind == super::super::solve::DIAG_VIEW_MUT), "{diags:?}");
}

#[test]
fn summary_fixed_point_propagates_mutation_past_six_calls() {
    let mut source = String::from("import std/str\n");
    for i in 0..9 {
        source.push_str(&format!("hop{i}(p *str.Buf) uses alloc {{ hop{}(p) }}\n", i + 1));
    }
    source.push_str("hop9(p *str.Buf) uses alloc { p.push(\"x\") }\n");
    let (c, sm) = checked(&source);
    let sum = build_summaries(&c, &sm, &super::super::Facts::new(&c));
    let entry = c.fns.iter().find(|f| f.module == 0 && f.name == "hop0").unwrap();
    assert!(sum.converged);
    assert_ne!(sum.fns[entry.id.0 as usize].mut_p & 2, 0);
}

#[test]
fn library_mode_keeps_interface_dispatch_open_with_main() {
    let (mut c, sm) = checked(concat!(
        "import std/str\n",
        "iface Worker: touch(p *str.Buf) uint\n",
        "struct Reader: n uint\n",
        "Reader.touch(p *str.Buf) uint: p.len + n\n",
        "check(w Worker, p *str.Buf) uint:\n v=p.as_str()\n _=w.touch(p)\n v.len\n",
        "main() int: 0\n",
    ));
    let facts = super::super::Facts::new(&c);
    let closed = build_summaries(&c, &sm, &facts);
    assert!(!closed.open_world);
    assert_eq!(closed.iface[0][0].mut_p & 2, 0);

    c.library_mode = true;
    let open = build_summaries(&c, &sm, &facts);
    assert!(open.open_world);
    assert_ne!(open.iface[0][0].mut_p & 2, 0);
}

#[test]
fn library_mode_keeps_boxed_interface_receivers_concrete() {
    let (mut c, sm) = checked(concat!(
        "import std/str\n",
        "iface Worker: touch(p *str.Buf) uint\n",
        "struct Reader: n uint\n",
        "Reader.touch(p *str.Buf) uint: p.len + n\n",
        "check_boxed(p *str.Buf) uint:\n reader=Reader{1}\n v=p.as_str()\n _=(&reader as Worker).touch(p)\n v.len\n",
        "main() int: 0\n",
    ));
    c.library_mode = true;
    let sum = build_summaries(&c, &sm, &super::super::Facts::new(&c));
    let call = c.expr_res.iter().find_map(|(eid, res)| {
        matches!(res, ExprRes::IfaceCall { .. }).then_some(eid.0)
    }).expect("boxed interface method call");
    let target = boxed_iface_target(&c, call).expect("concrete boxed receiver target");
    let actual = call_summary(&c, &sum, call);
    assert_eq!(actual, sum.fns[target.0 as usize]);
    assert_eq!(actual.mut_p & 2, 0);
}

#[test]
fn fnptr_parameters_are_marked_invoked() {
    let (c, sm) = checked("invoke(p *byte, f fn(*byte)): f(p)\n");
    let sum = build_summaries(&c, &sm, &super::super::Facts::new(&c));
    let invoke = c.fns.iter().find(|f| f.name == "invoke").unwrap();
    assert!(matches!(c.types.get(invoke.params[1].1), Ty::FnPtr { .. }));
    assert_ne!(sum.fns[invoke.id.0 as usize].invoke_p & (1 << 2), 0);
}

#[test]
fn callback_invocation_arguments_compose_through_wrappers() {
    let (c, sm) = checked(concat!(
        "_run_cb(p *byte, f Fn(*byte)): f(p)\n",
        "_wrap(p *byte, f Fn(*byte)): _run_cb(p,f)\n",
    ));
    let sum = build_summaries(&c, &sm, &super::super::Facts::new(&c));
    let wrap = c.fns.iter().find(|f| f.name == "_wrap").unwrap();
    assert_eq!(sum.invoke_args[wrap.id.0 as usize], [InvokeArg {
        callback_slot: 2, callback_path: 0, callback_arg: 1, source_slot: 1, source_path: 0,
    }]);
}

#[test]
fn callback_capture_store_keeps_the_wrapped_argument_origin() {
    let (c, sm) = checked(concat!(
        "_run_cb(p *byte, f Fn(*byte)): f(p)\n",
        "_make_ptr(out **byte):\n arr byte[64]\n _run_cb(&arr[0], |q| { *out = q })\n",
    ));
    let facts = super::super::Facts::new(&c);
    let sum = build_summaries(&c, &sm, &facts);
    let make = c.fns.iter().find(|f| f.name == "_make_ptr").unwrap();
    let body = &c.fn_bodies.iter().find(|(fid, ..)| *fid == make.id).unwrap().4;
    let cfg = super::super::lower_fn(&c, &sm, &facts, make, body);
    let result = super::super::solve::solve_cfg(&c, &cfg, &sum, &facts);
    assert!(result.diags.iter().any(|d| d.kind == super::super::solve::DIAG_ESCAPE),
        "invoke={:?} stores={:?} diagnostics={:?}", sum.invoke_args, sum.stores, result.diags);
}

#[test]
fn shared_lock_callback_capture_is_invalidated_when_closed() {
    let (c, sm) = checked(concat!(
        "import std/par\n",
        "main() uses alloc sync:\n",
        " sl=par.shared_lock(77 as uint)\n",
        " dummy uint=0\n escaped *uint=&dummy\n",
        " sl.mutate(|p| { escaped=p })\n",
        " sl.close()\n *escaped=99\n",
    ));
    let facts = super::super::Facts::new(&c);
    let sum = build_summaries(&c, &sm, &facts);
    let mut methods = Vec::new();
    for f in &c.fns {
        if f.name.contains("mutate") {
            methods.push((f.name.as_str(), f.id.0, sum.invoke_args[f.id.0 as usize].clone()));
        }
    }
    let main = c.fns.iter().find(|f| f.module == 0 && f.name == "main").unwrap();
    let body = &c.fn_bodies.iter().find(|(fid, ..)| *fid == main.id).unwrap().4;
    let cfg = super::super::lower_fn(&c, &sm, &facts, main, body);
    let result = super::super::solve::solve_cfg(&c, &cfg, &sum, &facts);
    assert!(result.diags.iter().any(|d| d.kind == super::super::solve::DIAG_VIEW_CLOSED),
        "methods={methods:?} invokes={:?} stores={:?} findings={:?}", sum.invoke_args, sum.stores, result.diags);
}

#[test]
fn shared_lock_with_view_return_has_receiver_borrow_summary() {
    let (c, sm) = checked(concat!(
        "import std/par\nimport std/str\n",
        "main() uses alloc sync:\n",
        " b=str.buf_from(\"x\")\n sl=par.shared_lock(b)\n",
        " view=sl.with(|p| p.as_str())\n _=view.len\n",
    ));
    let facts = super::super::Facts::new(&c);
    let sum = build_summaries(&c, &sm, &facts);
    let mut rows = Vec::new();
    for f in &c.fns {
        if f.name.contains("with") {
            let recv = f.recv.map(|sid| (&c.types.structs[sid.0 as usize].name, c.program.modules[c.types.structs[sid.0 as usize].module].name.as_str()));
            rows.push((f.name.as_str(), recv, f.ret, sum.fns[f.id.0 as usize]));
        }
    }
    assert!(rows.iter().any(|(name, recv, ret, summary)| name.starts_with("with$")
        && recv.is_some_and(|(name, module)| name.starts_with("SharedLock$") && module == "par")
        && facts.escape(*ret) && summary.ret_b & 1 != 0), "{rows:?}");
}

#[test]
fn summary_budget_widens_and_solver_emits_nothing() {
    let (c, sm) = checked(concat!(
        "import std/str\n",
        "f() uint uses alloc { b=str.buf_from(\"x\"); v=b.as_str(); b.push(\"y\"); v.len }\n",
    ));
    let facts = super::super::Facts::new(&c);
    let sum = build_summaries_impl::<true>(&c, &facts, 0);
    assert!(!sum.converged);
    assert!(sum.fns.iter().all(|s| s.ret_b == u64::MAX && s.ret_a == u64::MAX
        && s.mut_p == u64::MAX && s.scalar_mut == u64::MAX && s.close_p == u64::MAX
        && s.reset_p == u64::MAX && s.glob_p == u64::MAX && s.glob_mut == u64::MAX
        && s.mut_self_fmask == u64::MAX && s.mut_p0_fmask == u64::MAX
        && s.ret_p0_fmask == u64::MAX && s.scalar_self_fmask == u64::MAX
        && s.ret_self_fmask == u64::MAX && s.ret_self_anchor == u64::MAX
        && s.ret_all && s.glob_all));
    let sig = c.fns.iter().find(|f| f.module == 0 && f.name == "f").unwrap();
    let body = &c.fn_bodies.iter().find(|(fid, ..)| *fid == sig.id).unwrap().4;
    let cfg = super::super::lower_fn(&c, &sm, &facts, sig, body);
    let result = super::super::solve::solve_cfg(&c, &cfg, &sum, &facts);
    assert!(result.widened && !result.converged);
    assert!(result.diags.is_empty());
}
