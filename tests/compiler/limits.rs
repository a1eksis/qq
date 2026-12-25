use crate::common::{TempDir, assert_error, check_dir_json, check_src_json, compile_src};
use qq::check::CheckOpts;
use qq::verify;
use std::process::Command;

#[test]
fn freestanding_effects() {
    let dir = TempDir::with_std();
    let fs_opts = CheckOpts { freestanding: true, ..Default::default() };

    dir.rejects("fnv_io", "say() uses io: puts(\"hi\")\nf():\n p = say\n p()\n", "E105");
    dir.rejects("gi_eff", "mut G = alloc(8)\n", "E105");
    let (_, j) = check_dir_json(&dir, &dir.write("gi_fs.qq", "mut G = alloc(8)\n"), fs_opts);
    assert!(j.contains("E135"), "gi_fs: {j}");
    dir.rejects("wfd_m", "f(p const *byte) uses io: _ = write_fd(1, p, 0)\n", "E105");
    dir.rejects("rfd_m", "f(p *byte) uses io: _ = read_fd(0, p, 0)\n", "E105");
    dir.rejects("mu_m", "f() uses alloc sync: _ = mutex_new()\n", "E105");
    dir.rejects("ts_m", "w(x uint): _ = x\nf() uses sync: _ = thread_spawn(w, 0)\n", "E105");
    dir.accepts("slp_ok", "f() uses sync: sleep_ns(0)\ng() uint uses io: cpu_count()\n");
    let (ok_ext, j_ext) = check_dir_json(&dir, &dir.write("ext_fs.qq", "extern cf()\nf() uses mem: cf()\n"), fs_opts);
    assert!(!ok_ext && j_ext.contains("E135"), "ext_fs: {j_ext}");
}

#[test]
fn aggregate_sizes() {
    // 1 GiB size caps
    assert_error("f():\n a byte[2147483648]\n _ = a\n", "E117");
    assert_error("f():\n a uint[536870912]\n _ = a\n", "E117");
    assert_error("struct Big:\n a byte[805306368]\n b byte[805306368]\n", "E117");
    assert_error("f():\n a byte[805306368]\n b byte[805306368]\n _ = a[0] + b[0]\n", "E117");
}

#[test]
fn memory_aliases_and_assembly() {
    // verifier unknown-length memzero aliases subsequent slots (so bounds check on stack-stored `i[0]` is NOT elided)
    let (_, _, mut p_m1) = compile_src(
        "f(n uint) uint uses mem:\n a uint[2]\n i uint[1]\n b uint[2]\n i[0] = 0\n memzero(&a[0], n)\n b[i[0]]\n",
    )
    .unwrap();
    let (_, b_el, _) = verify::eliminate_proven_traps(&mut p_m1);
    assert_eq!(b_el, 0, "unknown-length memzero must alias subsequent slot i");

    // recursive asm_u32 local check
    assert_error("const X word = 0x10\nf(X word) uses mmio: asm_u32(X + 1)\n", "E124");
}

#[test]
fn stack_accounting() {
    let sl = |n| CheckOpts { stack_limit: Some(n), ..Default::default() };
    assert!(
        check_src_json(
            "struct R: x uint\nR.close(): r(1)\nr(n uint): r(n)\nmain():\n s = R{x=1}\n use p = &s\n _ = p\n",
            sl(4096)
        )
        .contains("E136")
    );
    assert!(
        check_src_json("big() uint { b byte[1024]; b[0] as uint }\nmut G = big()\nmain() uint: 0\n", sl(256))
            .contains("E136")
    );
    assert!(
        check_src_json(
            "big() bool { b byte[1024]; b[0] == 0 }\nf(x uint) uint req big(): x\nmain() uint: f(1)\n",
            sl(256)
        )
        .contains("E136")
    );
    assert!(
        check_src_json(
            "big() bool { b byte[1024]; b[0] == 0 }\nf(x uint) uint ens big(): x\nmain() uint: f(1)\n",
            sl(256)
        )
        .contains("E136")
    );
    assert!(
        check_src_json("struct Big: d byte[1024]\nmk() Big { b Big; b }\nmain(): _ = mk()\n", sl(1500))
            .contains("E136")
    );
    assert!(
        check_src_json(
            "struct Big: d byte[512]\ntake(b Big) uint: b.d[0] as uint\nmain() uint { b Big; take(b) }\n",
            sl(700)
        )
        .contains("E136")
    );
}

#[test]
fn cpu_count_effect() {
    let dir = TempDir::with_std();
    // cpu_count requires io (rejected under --freestanding)
    dir.rejects("io", "f() uint: cpu_count()\n", "E105");
    let fs = CheckOpts { freestanding: true, ..Default::default() };
    let (fok, fj) = check_dir_json(&dir, &dir.write("m3_fs.qq", "f() uint uses io: cpu_count()\n"), fs);
    assert!(!fok && fj.contains("E135"), "m3_fs: {fj}");
}

#[test]
fn return_and_slice_temporaries() {
    // --stack-limit counts sret for <= 16B non-scalar returns
    let sl = |n| CheckOpts { stack_limit: Some(n), ..Default::default() };
    let sm = "struct Pair: a uint, b uint\nmk() Pair { Pair{a=1 b=2} }\nmain():\n _ = mk()\n _ = mk()\n _ = mk()\n _ = mk()\n";
    assert!(
        check_src_json(sm, sl(128)).contains("E136"),
        "expected E136 for <=16B srets: {}",
        check_src_json(sm, sl(128))
    );

    // --stack-limit counts str/slice temps (16B each) & non-scalar IfExpr
    let st = "main():\n _ = \"a\"\n _ = \"b\"\n _ = \"c\"\n _ = \"d\"\n _ = \"e\"\n _ = \"f\"\n";
    assert!(check_src_json(st, sl(64)).contains("E136"), "expected E136 for str temps");
    let si = "struct Big: d byte[512]\nmain(c bool):\n a Big\n _ = if c { a } else { a }\n";
    assert!(check_src_json(si, sl(800)).contains("E136"), "expected E136 for non-scalar IfExpr temp");
}

#[test]
fn parser_nesting() {
    // Parser nesting-depth cap (MAX_NEST = 512) rejects D=2048 cleanly with E020
    let deep_if = format!("main() uint: {}1{}\n", "if true { ".repeat(2048), " } else { 0 }".repeat(2048));
    assert!(check_src_json(&deep_if, CheckOpts::default()).contains("E020"), "deep if must emit E020");
    let deep_par = format!("main() uint: {}1{}\n", "(".repeat(2048), ")".repeat(2048));
    assert!(check_src_json(&deep_par, CheckOpts::default()).contains("E020"), "deep parens must emit E020");
    let deep_un = format!("main() int: {}1\n", "- ".repeat(2048));
    assert!(check_src_json(&deep_un, CheckOpts::default()).contains("E020"), "deep unary must emit E020");
    let deep_ty = format!("f(x {}uint): _ = x\n", "? ".repeat(2048));
    assert!(check_src_json(&deep_ty, CheckOpts::default()).contains("E020"), "deep type must emit E020");
}

#[test]
fn optional_temporaries() {
    // stack-limit counts Opt coercion & `none` temp
    let st_a = "struct B: d byte[4096]\nmain() byte:\n a = B{}\n o ?B = none\n x = o ?? a\n x.d[0]\n";
    let opt22 = CheckOpts { stack_limit: Some(22000), ..Default::default() };
    assert!(check_src_json(st_a, opt22).contains("E136"), "coalesce none temp must exceed 22000");
    let st_b = "struct B: d byte[4096]\n_f(o ?B): _ = o\nmain():\n a = B{}\n _f(a); _f(a); _f(a)\n";
    let opt18 = CheckOpts { stack_limit: Some(18000), ..Default::default() };
    assert!(check_src_json(st_b, opt18).contains("E136"), "3x opt arg coerce must exceed 18000");
}

#[test]
fn polymorphic_recursion() {
    for (tag, src) in [
        ("direct_fn", "f<T>(x T) T: f<*T>(&x)\ng(): _ = f<uint>(1)\n"),
        ("inferred_fn", "f<T>(x T) T: f(&x)\ng(): _ = f(1)\n"),
        ("mutual_fn", "a<T>(x T) T: b<*T>(&x)\nb<T>(x T) T: a<*T>(&x)\ng(): _ = a<uint>(1)\n"),
        ("struct_rec", "struct S<T>: p ?*S<*T>\ng():\n s ?*S<uint> = none\n _ = s\n"),
        ("enum_rec", "enum E<T>: A(?*E<*T>), B\ng():\n e ?*E<uint> = none\n _ = e\n"),
        (
            "method_rec",
            "struct Box<T>: v T\nBox<T>.go<U>(x U): go<*U>(&x)\ng():\n b = Box<uint>{v=1}\n b.go<uint>(1)\n",
        ),
        ("pair_exp", "struct P<A, B>: a A, b B\nf<T>(x T): f<P<T, T>>(P<T, T>{a=x b=x})\ng(): f<uint>(1)\n"),
    ] {
        let t0 = std::time::Instant::now();
        let j = check_src_json(src, CheckOpts::default());
        let dt = t0.elapsed();
        assert!(j.contains("E020") && j.contains("monomorphization depth limit"), "{tag}: expected E020, got {j}");
        assert!(dt.as_millis() < 250, "{tag}: too slow ({dt:?})");
    }
    assert!(
        check_src_json(
            "f<T>(n uint, x T) T: if n == 0: x else: f<T>(n - 1, x)\ng() uint: f<uint>(5, 1)\n",
            CheckOpts::default()
        )
        .is_empty()
    );
}

#[test]
fn generic_specialization_names_use_compact_fingerprints() {
    let long = "A".repeat(4200);
    let arg = format!(
        "struct {long}: value byte\nidentity<T>(x T) T: x\nmain():\n v={long}{{value=1}}\n _=identity<{long}>(v)\n"
    );
    assert!(check_src_json(&arg, CheckOpts::default()).is_empty());

    let base = format!("struct {long}<T>: value T\ntake(v {long}<byte>): _=v\n");
    assert!(check_src_json(&base, CheckOpts::default()).is_empty());
    let enum_base = format!("enum {long}<T>: Empty, Item(T)\ntake(v {long}<byte>): _=v\n");
    assert!(check_src_json(&enum_base, CheckOpts::default()).is_empty());

    let fn_name = "F".repeat(4200);
    let long_fn = format!("{fn_name}<T>(x T) T: x\nmain(): _={fn_name}<uint>(1)\n");
    assert!(check_src_json(&long_fn, CheckOpts::default()).is_empty());

    let nested = format!(
        "struct Leaf: value byte\nstruct Wrap<T>: value T\n{fn_name}<T>(x T) T: x\nmain():\n w=Wrap<Leaf>{{Leaf{{value=1}}}}\n _={fn_name}<Wrap<Leaf>>(w)\n _={fn_name}<(uint,str)>((1,\"x\"))\n"
    );
    assert!(check_src_json(&nested, CheckOpts::default()).is_empty());
}

#[test]
fn loop_effects_and_pattern_stack() {
    // stmts_trust_kind scans loop cond/invs
    let (sm, chk, _) = compile_src("f() uint:\n i = 0\n while trust { i < 2 }:\n  i++\n i\n").unwrap();
    let _ = sm;
    assert!(chk.fns.iter().any(|f| f.name == "f" && f.has_trust), "L1: loop cond trust must set has_trust");

    // Pattern::Or stack sizing
    let l2 =
        "struct B: d byte[4096]\nenum E: A(B), C(B), D\nmain(e E):\n match e:\n  A(x) | C(x): _ = x.d[0]\n  D: _ = 0\n";
    assert!(check_src_json(l2, CheckOpts { stack_limit: Some(2048), ..Default::default() }).contains("E136"));
}

#[test]
fn cli_stack_limit() {
    // qqc run --stack-limit supported
    let dir = TempDir::new("stack");
    let f = dir.write("big.qq", "main() byte:\n b byte[2048]\n b[0]\n");
    let o = Command::new(env!("CARGO_BIN_EXE_qq")).args(["run", "--stack-limit", "128"]).arg(&f).output().unwrap();
    let msg = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert!(!o.status.success() && msg.contains("E136"), "run --stack-limit: {msg}");
}

#[test]
fn inference_settles_before_cleanup_and_effects() {
    let owners = "\
mut count=0
struct Leaf: n uint
Leaf.close() uses state: count+=n
struct Box: item Leaf
";
    let mut chain = String::new();
    for i in 0..32 { chain.push_str(&format!("mk{i}(): mk{}()\n", i + 1)); }
    chain.push_str("mk32(): Box{Leaf{1}}\n");
    for body in ["use x=mk0()", "x=mk0(); drop_val(&x)"] {
        assert_error(&format!("{owners}bad() {{ {body} }}\n{chain}"), "E105");
    }
    let main = "\
mut g=mk0()
run() uses state:
 use x=mk0()
 drop_val(&g)
 z=mk0()
 drop_val(&z)
main() uint uses state { run(); count }
";
    let moved = main.replace("drop_val(&g)", "use y=g");
    assert_error(&format!("{owners}{moved}{chain}"), "E123");
    let (_, _, prog) = compile_src(&format!("{owners}{main}{chain}")).unwrap();
    crate::common::run_all_backends("infer_cleanup", &prog, 3, None);
}

#[test]
fn inference_propagates_errors_and_late_generic_results() {
    let mut errs = String::from("bad() !other: f0()?\n");
    let mut vals = String::from("f() uint: id(f0())\nid<T>(x T): x\n");
    for i in 0..256 {
        errs.push_str(&format!("!f{i}(): f{}()?\n", i + 1));
        vals.push_str(&format!("f{i}(): f{}()\n", i + 1));
    }
    errs.push_str("!f256(): fail late\n");
    vals.push_str("f256(): 1\n");
    assert_error(&errs, "E104");
    assert!(check_src_json(&vals, CheckOpts::default()).is_empty());
}

#[test]
fn inference_stable_and_growing_cycles() {
    let stable = "\
f(n uint): g(n)
g(n uint):
 if n==0: return 0
 f(n-1)
main() uint: f(3)
";
    assert!(check_src_json(stable, CheckOpts::default()).is_empty());
    for src in ["f(): [f()]\n", "f(): (1,g())\ng(): f()\n", "mut g=f()\nf(): [g]\n"] {
        let msg = check_src_json(src, CheckOpts::default());
        assert!(msg.contains("E116") && msg.contains("did not converge"), "{src}: {msg}");
    }
}

#[test]
fn forward_calls_wait_for_generic_arguments() {
    let source = "\
struct Item: n uint
main() uint: get(pick(make(),3))
make(): Item{17}
pick<T>(x T,n uint):
 if n==0: return x
 pick(x,n-1)
get<T>(x T): x.n
";
    let (_, checked, prog) = compile_src(source).unwrap();
    assert_eq!(checked.fns.len(), 4, "a provisional argument must not instantiate a second body");
    crate::common::run_all_backends("forward_generic", &prog, 17, None);
}

#[test]
fn void_arguments_are_rechecked_even_in_uncalled_functions() {
    let defs = "\
empty(): _=0
id<T>(x T) T: x
struct Item: n uint
Item.call<T>(x T) T: x
enum E: Unit
E.call<T>(x T) T: x
enum Wrap<T>: Box(T)
";
    for expr in [
        "id(empty())", "id<void>(empty())", "id<uint>(empty())",
        "Item{0}.call(empty())", "E.Unit.call(empty())", "Wrap.Box(empty())",
    ] {
        assert_error(&format!("{defs}unused(): _={expr}\nmain(): _=0\n"), "E116");
    }
    let invalid = "empty() uses io: puts(\"\")\nid<T>(x T) T: x\nunused(): id(empty())\n";
    let msg = check_src_json(invalid, CheckOpts::default());
    assert!(msg.contains("E116") && msg.contains("E105"), "{msg}");
    let callback = "run<T>(f fn() T): f()\nempty(): _=0\nmain(): run(empty)\n";
    assert!(check_src_json(callback, CheckOpts::default()).is_empty());
}

#[test]
fn inference_preserves_projections_and_contextual_literals() {
    let calls = "\
struct Item: n uint
struct Pair: x Item
main() uint:
 a=get(pair().x)
 b=get(arr()[0])
 c=first(arr()[..])
 d=field((make(),1))
 e=read(&make())
 a+b+c+d+e
pair(): Pair{make()}
arr(): [make()]
make(): Item{7}
get<T>(x T): x.n
first<T>(x []T): x[0].n
field<T>(x T): x.0.n
read<T>(x *T): x.n
";
    let (_, _, prog) = compile_src(calls).unwrap();
    crate::common::run_all_backends("generic_projection", &prog, 35, None);

    // A missing enum context during the initial probe must not defer choose.
    let main = "f() uint: choose(17,.Red)\nchoose<T>(x T,c colors.Color): x\n";
    crate::common::compile_mods_opts(
        &[("main", main), ("colors", "enum Color: Red, Blue\n")], CheckOpts::default(), false, false,
    ).unwrap();
}

#[test]
fn tuple_type_inference_requires_matching_arity() {
    for (source, mismatch) in [
        (
            "first<T>(x (T,uint)) T:\n a,_=x\n a\nmain():\n _=first((1 as byte,2,3))\n",
            "type mismatch: expected '(uint, uint)', got '(byte, uint, uint)'",
        ),
        (
            "first<T>(x (T,uint,uint)) T:\n a,_,_=x\n a\nmain():\n _=first((1 as byte,2))\n",
            "type mismatch: expected '(uint, uint, uint)', got '(byte, uint)'",
        ),
    ] {
        let msg = check_src_json(source, CheckOpts::default());
        assert!(msg.contains(mismatch), "{msg}");
    }
}

#[test]
fn globals_wait_for_inferred_initializers() {
    let source = "\
mut g=make()
struct Item: n uint
get<T>(x T): x.n
make(): f(3)
f(n uint): g2(n)
g2(n uint):
 if n==0: return Item{17}
 f(n-1)
main() uint uses state: get(g)
";
    let (_, _, prog) = compile_src(source).unwrap();
    crate::common::run_all_backends("generic_global", &prog, 17, None);
    for expr in ["empty()", "[empty()]", "(empty(),1)"] {
        assert_error(&format!("mut g={expr}\nempty(): _=0\n"), "E116");
    }
}

#[test]
fn explicit_roots_wait_for_specialization() {
    let prefix = "mut g uint=_id(make())\nmake(): 17\n";
    for body in ["_id<T>(v T) uint { puts(\"io\"); v }\n",
                 "_id<T>(v T) uint: _io(v)\n_io(x uint) uint { puts(\"io\"); x }\n"] {
        assert_error(&format!("{prefix}{body}"), "E105");
    }
    let code = "extern c() req ok(id(make()))\nmake(): 17\nid<T>(x T): x\nok<T>(x T): x==17\n";
    assert!(check_src_json(code, CheckOpts::default()).is_empty());
}

#[test]
fn generic_global_reads_use_declared_order_and_final_types() {
    let defs = "struct Item: n uint\nmake(): Item{17}\nget<T>(x T): x.n\n";
    let a = "mut a uint=trust { get(b) }\n";
    let b = "mut b=make()\n";
    for order in [format!("{a}{b}"), format!("{b}{a}")] {
        let src = format!("{defs}{order}main() uint uses state: a\n");
        let msg = check_src_json(&src, CheckOpts::default());
        assert!(msg.contains("E105") && msg.contains("state"), "{msg}");
    }
    let ok = format!("{defs}{b}main() uint uses state: get(b)\n");
    let (_, _, prog) = compile_src(&ok).unwrap();
    crate::common::run_all_backends("global_final_ty", &prog, 17, None);
}

#[test]
fn callback_results_wait_for_their_producer() {
    let defs = "\
struct Item: n uint
empty(): _=0
make(): build(empty)
build<T>(f fn() T) { _=f(); Item{17} }
read<T>(f fn() T): f().n
apply<T>(f Fn(uint) T): f(1).n
";
    let body = "\
main() uint:
 p=make
 n=16
 read(p)+read(|| make())+apply(|x| make())+apply(|x| Item{n+x})
";
    for (name, src) in [("cb_front", format!("{body}{defs}")), ("cb_back", format!("{defs}{body}"))] {
        let (_, _, prog) = compile_src(&src).unwrap();
        crate::common::run_all_backends(name, &prog, 68, None);
    }
    assert_error(&format!("{defs}main(): _=read(empty)\n"), "E109");
}

#[test]
fn wide_local_shadow_and_capture() {
    let mut src = String::from("wide(flag bool) uint:\n");
    for i in 0..132 { src.push_str(&format!(" x{i}={i}\n")); }
    src.push_str(" total=0\n if flag:\n  x3 bool=true\n  if x3: total=x127\n");
    src.push_str(" read Fn(uint) uint=|n| n+x3+x127\n");
    for i in 0..132 { src.push_str(&format!(" total+=x{i}\n")); }
    src.push_str(" read(total)\nmain() uint: wide(true)+wide(false)\n");
    let (_, _, prog) = compile_src(&src).unwrap();
    let out = qq::interp::run(&prog, prog.main_fn.unwrap());
    assert_eq!(out.trapped, None);
    assert_eq!(out.value, 132 * 131 + 2 * (3 + 127) + 127);
    assert_error(&src.replace(" read(total)", " if flag: hidden=1\n hidden"), "E108");
}
