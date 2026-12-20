use crate::common::{TempDir, assert_error, check_dir_json, check_src_json, compile_src, run_all_backends};
use qq::check::CheckOpts;
use qq::interp;

#[test]
fn branch_types_and_constant_arrays() {
    let dir = TempDir::with_std();
    dir.rejects("if_m", "f(c bool):\n x = 1\n _ = if c { &x } else { 0xdeadbeef }\n", "E116");
    dir.rejects("qq_m", "f(o ?*uint): _ = o ?? 0xdeadbeef\n", "E116");
    let mt_p = dir.write("mt_m.qq", "f(n uint):\n x = 1\n _ = match n:\n  1: &x\n  _: 1\n");
    let (mt_ok, mt_j) = check_dir_json(&dir, &mt_p, CheckOpts::default());
    assert!(!mt_ok && mt_j.contains("E116") && !mt_j.contains("E017"), "mt_m: {mt_j}");
    dir.rejects("ir_m", "_f(c bool):\n x = 1\n if c: return &x\n 0xdeadbeef\n", "E116");

    // foreign std struct lit with ptr fields
    dir.rejects("buf_forge", "import std/str\nf():\n b = 0 as byte\n _ = str.Buf{ptr=&b len=100 cap=100}\n", "E105");
    dir.rejects("vec_forge", "import std/vec\nf():\n x = 0\n _ = vec.Vec<uint>{ptr=&x len=10 cap=10}\n", "E105");
    dir.accepts(
        "vec_empty",
        "import std/vec\nimport std/str\nf() uses alloc:\n v = vec.Vec<uint>{}\n b = str.Buf{}\n _ = v.len + b.len\n",
    );

    // const array immutability
    dir.rejects("ca_b", "const K byte[4] = [1, 2, 3, 4]\nf():\n s bytes = K\n _ = s\n", "E114");
    let table = "const K word[4] = [1, 2, 3, 4]\nf():\n s = K[0..4]\n";
    dir.accepts("ca_s", &format!("{table} _ = s[0]\n"));
    dir.rejects("ca_write", &format!("{table} s[0]=0\n"), "E114");
    dir.accepts(
        "ca_str",
        "const K byte[4] = [65, 66, 67, 68]\nf():\n a str = K\n b str = K[0..4]\n _ = a.len + b.len\n",
    );
    dir.accepts("ca_mem", "const K word[4] = [1, 2, 3, 4]\nf() uses mem: _ = K[0..4]\n");
}

#[test]
fn integer_ranges_and_pointer_dereference() {
    let dir = TempDir::with_std();
    assert_error("f(u uint, i int) bool: u < i\n", "E116");

    assert_error("f():\n x int = 9223372036854775808\n _ = x\n", "E116");
    assert_error("f():\n x int = -9223372036854775809\n _ = x\n", "E116");
    assert_error("f():\n u uint = -1\n _ = u\n", "E116");
    dir.accepts("lit64_ok", "f():\n a = 9223372036854775808 as int\n b = -1 as uint\n c int = -9223372036854775808\n _ = a\n _ = b + (c as uint)\n");

    assert_error("f():\n x = 1\n _ = *x\n", "E116");
}

#[test]
fn catch_and_constant_array_coercions() {
    let dir = TempDir::with_mutex();
    let fh = "fall(p *uint) *uint !bad:\n if false: fail bad\n p\nfall_u() uint !bad:\n if false: fail bad\n 1\n";
    dir.rejects("mis", &format!("{fh}f(p *uint) *uint: fall(p) !_: 0xdead\n"), "E116");
    dir.rejects("void", &format!("{fh}f(p *uint) *uint: fall(p) !_: _ = 1\n"), "E116");
    dir.rejects("ca", "const K byte[4] = [1, 2, 3, 4]\ng(b bytes) bytes !e: b\nf(b bytes) bytes: g(b) !_: K\n", "E114");
    dir.accepts("disc", &format!("{fh}f() bool:\n ok = true\n _ = fall_u() !_: ok = false\n ok\n"));
    dir.accepts("div", &format!("{fh}f(p *uint, q *uint) *uint: fall(p) !_: return q\n"));
    dir.accepts("ok", &format!("{fh}f(p *uint, q *uint) *uint: fall(p) !_: q\n"));
}

#[test]
fn inferred_returns_and_generic_layout() {
    let dir = TempDir::with_mutex();
    // Inferred-return non-null & void-arm unification
    dir.rejects("inf", "_bad(c bool, p *uint):\n if c: return p\n", "E116");
    dir.rejects("va", "f(c bool, p *uint) *uint:\n y = 0\n _ = y\n if c { p } else { y = 1 }\n", "E116");
    dir.accepts("div", "f(c bool, p *uint, q *uint) *uint: if c { p } else { return q }\n");

    // Generic layout E117 keyed by instantiated id
    dir.rejects("gen", "struct Wrap<T>: v T\nstruct Bad: w Wrap<Bad>\nf():\n a = Wrap<uint>{v=1}\n _ = a\n", "E117");
}

#[test]
fn constant_array_views_and_references() {
    let dir = TempDir::with_mutex();
    // const array -> mutable bytes via if/array/tail
    dir.rejects("if", "const K byte[4] = [1, 2, 3, 4]\nf(c bool, b bytes) bytes: if c { b } else { K }\n", "E114");
    dir.rejects("a1", "const K byte[4] = [1, 2, 3, 4]\nf(b bytes): _ = [K, b]\n", "E114");
    dir.rejects("a2", "const K byte[4] = [1, 2, 3, 4]\nf(b bytes): _ = [b, K]\n", "E114");
    dir.rejects("tl", "const K byte[4] = [1, 2, 3, 4]\nf(c bool) bytes:\n if c: K else: K\n", "E114");
    dir.accepts("ok", "const K byte[4] = [1, 2, 3, 4]\nf(c bool) str:\n if c: K else: K\n");

    // const Opt/ref types, uncalled method, bare extern
    dir.rejects("opt", "const P ?*uint = 0\n", "E116");
    dir.rejects("fop", "const F ?fn() = 0\n", "E116");
    dir.rejects("mth", "struct S: x uint\nS.m() uint: x\nf(s S): _ = s.m\n", "E116");
    dir.rejects("ext", "extern cf()\nf() uses mem: _ = cf\n", "E116");
}

#[test]
fn string_and_optional_coercions() {
    let dir = TempDir::with_handles();
    // Expr::Str must not adopt `bytes` outside trust/uses mem
    dir.rejects("decl", "f():\n b bytes = \"abc\"\n _ = b\n", "E116");
    dir.rejects("arg", "g(b bytes): _ = b\nf(): g(\"abc\")\n", "E116");
    dir.accepts("mem", "f() uses mem:\n b bytes = \"abc\"\n _ = b\n");

    // Multi-layer `? ?[]byte` const array rejection
    dir.rejects("opt2", "const K byte[4] = [1, 2, 3, 4]\nf():\n x ? ?[]byte = K\n _ = x\n", "E114");

    // Inferred-return const array merged with bytes
    dir.rejects("kb", "const K byte[4] = [1, 2, 3, 4]\n_f(c bool, b bytes):\n if c: return K\n return b\n", "E114");
    dir.rejects("bk", "const K byte[4] = [1, 2, 3, 4]\n_f(c bool, b bytes):\n if c: return b\n return K\n", "E114");
    dir.rejects("tail", "const K byte[4] = [1, 2, 3, 4]\n_f(c bool, b bytes):\n if c: return b\n K\n", "E114");
    dir.accepts("str", "const K byte[4] = [65, 66, 67, 68]\n_f(c bool):\n if c: return K\n \"hi\"\n");
}

#[test]
fn discarded_and_nested_catch() {
    // Discarded & nested Expr::Catch (non-scalar value, void arm) compiles and runs cleanly
    let (_, _, pc) = compile_src(
        "\
type E = e1|e2
struct Big: a uint, b uint, c uint
g(k uint) Big !E:
 if k == 1: fail e1
 if k == 2: fail e2
 Big{a=1 b=2 c=3}
main() uint:
 y = 0
 _ = (g(1) catch { e1: y = 10 }) catch { e2: y = 20 }
 z = 0
 _ = (g(2) catch { e1: z = 10 }) catch { e2: z = 20 }
 y + z
",
    )
    .unwrap();
    assert_eq!(interp::run_opts(&pc, pc.main_fn.unwrap(), &[], true).value, 30);
}

#[test]
fn enum_casts() {
    let dir = TempDir::with_handles();
    // int -> fieldless Enum requires MEM; Enum -> int and Enum -> Enum stay safe
    dir.rejects("ic", "enum C: a, b\nf(): _ = 99 as C\n", "E105");
    dir.rejects("cc2", "enum A: x\nenum B: y\nf(): _ = A.x as B\n", "E105");
    dir.accepts("ok", "enum C: a, b\nf() uint:\n c = C.a as C\n (c as uint)\n");
}

#[test]
fn constant_evaluation_and_generic_signatures() {
    let dir = TempDir::with_handles();
    // Scalar const rejects non-scalar & payload enum variants
    dir.rejects("st", "struct S: x uint\nconst X S = 0\n", "E116");
    dir.rejects("cs", "struct S: x uint\nconst X = 0 as S\n", "E116");
    dir.rejects("te", "enum E: a, b(uint)\nconst X = E.b\n", "E116");
    dir.rejects("tu", "enum E: a, b(uint)\nconst X = E.a\n", "E116");
    dir.accepts("fe", "enum C: a, b\nconst X = C.b\n");

    // eval_const unknown cast emits E102
    dir.rejects("unk", "const X = 1 as UnknownType\n", "E102");

    // Generic fn sig errors keyed by instantiated FnId
    let j11 = check_src_json("g<T>(a T[200000000]): _ = a\nf():\n b byte[200000000]\n g(b)\n", CheckOpts::default());
    assert!(j11.is_empty(), "g<byte> should pass: {j11}");
    let j11b = check_src_json(
        "g<T>(x T) uses mem:\n _ = x\n a T[200000000]\n _ = a\nh<T>(a T[200000000]): _ = a\nf():\n b byte[200000000]\n h(b)\n u uint[1]\n _ = u\n h<uint>(0 as uint[200000000])\n",
        CheckOpts::default(),
    );
    assert!(j11b.contains("E117"), "h<uint> should emit E117: {j11b}");
}

#[test]
fn try_and_catch_discard() {
    // Expr::Try discard propagates into inner Expr::Catch (no 0x20 trap)
    let (_, _, pt) = compile_src(
        "\
type E = e1|e2
struct Big: a uint, b uint, c uint
g(k uint) Big !E:
 if k == 1: fail e1
 if k == 2: fail e2
 Big{a=1 b=2 c=3}
run(k uint) uint !E:
 y = 0
 _ = (g(k) catch { e1: y = 10 })?
 y + 5
main() uint:
 _ = g(1) catch { e2: return 0 }
 a = run(1) !_: 99
 b = run(2) !_: 20
 c = run(0) !_: 99
 a * 100 + b * 10 + c
",
    )
    .unwrap();
    run_all_backends("a5_try_discard", &pt, 15 * 100 + 20 * 10 + 5, None);
}
