use crate::common::{TempDir, compile_src, run_all_backends};

#[test]
fn operations_and_casts() {
    let dir = TempDir::with_std();
    for (n, e) in [
        ("and", "p & 1"),
        ("or", "p | 1"),
        ("xor", "p ^ 1"),
        ("shl", "p << 1"),
        ("shr", "p >> 1"),
        ("mul", "p * 2"),
        ("div", "p / 2"),
        ("rem", "p % 2"),
        ("neg", "-p"),
        ("not", "~p"),
    ] {
        dir.rejects(&format!("p_{n}.qq"), &format!("f(p *uint) uses mem: _ = {e}\n"), "E116");
    }
    dir.rejects("p_oreq", "f(p *uint) uses mem: p |= 1\n", "E116");
    dir.rejects("p_muleq", "f(p *uint) uses mem: p *= 2\n", "E116");
    dir.rejects("p_add", "f(p *uint): _ = p + 1\n", "E105");
    dir.rejects("p_inc", "f(p *uint): p++\n", "E105");
    dir.accepts("p_cmp", "f(p *uint, q *uint) bool: p == q || p < q\n");

    dir.rejects("cp1", "const P = 0xdeadbeef as *uint\n", "E116");
    dir.rejects("cp2", "const P *uint = 0xdeadbeef\n", "E116");
    dir.rejects("cp3", "const F = 0x1000 as fn()\n", "E116");

    // non-ptr -> ptr / mismatched fn ptr cast requires mem
    dir.rejects("cb", "f(): _ = true as *uint\n", "E105");
    dir.rejects("cf", "f(): _ = 1.5 as *uint\n", "E105");
    dir.rejects("ce", "enum E: a\nf(): _ = E.a as *uint\n", "E105");
    dir.rejects("cfp", "g() { x = 1; _ = x }\nf() { p = g; _ = p as *uint }\n", "E105");
    dir.rejects("cfp2", "f() { _ = 0x1000 as fn() }\n", "E105");
    dir.rejects("cfp3", "g(x uint) { _ = x }\nf() { p = g; _ = p as fn(str) }\n", "E105");
}

#[test]
fn non_null_function_pointers() {
    let dir = TempDir::with_std();
    // FnPtr nonnull, missing return, globals
    dir.rejects("fn_uninit", "f():\n g fn()\n _ = g\n", "E133");
    dir.rejects("ret_miss", "bad() *uint:\n x = 1\n _ = x\n", "E116");
    dir.rejects("ret_if", "bad(c bool, p *uint) *uint:\n if c: p\n", "E116");
    dir.rejects("ret_m", "enum E:\n a\n b\nbad(e E, p *uint) *uint:\n match e:\n  .a: p\n", "E116");
    dir.accepts("ret_mok", "enum E:\n a\n b\ngood(e E, p *uint) *uint:\n match e:\n  .a: p\n  .b: p\n");
    dir.rejects("glob_u", "mut G *uint\n", "E133");
    dir.rejects("glob_c", "import std/sync\nmut G sync.Chan<*uint>\n", "E134");
}

#[test]
fn safe_casts() {
    let dir = TempDir::with_std();
    // Whitelist safe `as` casts & `bytes(...)`
    dir.rejects("null_ptr", "f(): _ = 0 as *int\n", "E105");
    dir.rejects("sb", "f(s str): _ = s as bytes\n", "E105");
    dir.rejects("kb", "const K byte[4] = [1, 2, 3, 4]\nf(): _ = K as bytes\n", "E105");
    dir.rejects("bs", "f(s str): _ = bytes(s)\n", "E105");
    dir.rejects("bk", "const K byte[4] = [1, 2, 3, 4]\nf(): _ = bytes(K)\n", "E105");
    dir.rejects("sl", "f():\n a byte[1] = [1]\n _ = a as []uint\n", "E105");
    dir.rejects("op", "f(): _ = 0 as ?*uint\n", "E105");
    dir.rejects("os", "struct S: x uint\nf(): _ = 0 as S\n", "E105");
    dir.rejects("ob", "f(): _ = 0 as bytes\n", "E105");
    dir.accepts("ok", "const K byte[4] = [65, 66, 67, 68]\nf(b bytes):\n x = 1\n _ = K[0..4] as str\n _ = b as str\n _ = (&x) as uint\n _ = (&x) as const *uint\n _ = (&x) as ?*uint\n");
}

#[test]
fn constant_receivers_and_slices() {
    let dir = TempDir::with_std();
    // mutating/closing method call on const *S rejected with E114; read-only allowed
    dir.rejects("mut", "struct S: x uint\nS.set(v uint): x = v\nf(p const *S): p.set(9)\n", "E114");
    dir.rejects("close", "import std/vec\nf(p const *vec.Vec<uint>) uses alloc: p.close()\n", "E114");
    dir.accepts("ro", "struct S: x uint\nS.get() uint: x\nf(p const *S) uint: p.get()\n");
    dir.accepts("trust", "struct S: x uint\nS.set(v uint): x = v\nf(p const *S): trust { p.set(9) }\n");

    // Coalesce and Slice propagate const_arr_exprs
    dir.rejects("qq", "const K byte[4] = [1, 2, 3, 4]\nf(o ?byte[4]):\n b bytes = o ?? K\n _ = b\n", "E114");
    let mixed = "const K byte[4] = [1, 2, 3, 4]\nf(c bool, a byte[4]):\n";
    dir.accepts("sl", &format!("{mixed} s = (if c: K else: a)[0..2]\n _ = s[0]\n"));
    dir.rejects("sl_mut", &format!("{mixed} s bytes = (if c: K else: a)[0..2]\n _ = s\n"), "E114");
    dir.rejects("sl_write", &format!("{mixed} s = (if c: K else: a)[0..2]\n s[0]=9\n"), "E114");
}

#[test]
fn packed_fields() {
    let dir = TempDir::with_std();
    // taking address of packed struct field with align > 1 requires MEM
    dir.rejects("packed", "packed struct P: a byte, b uint\nf(p *P): _ = &p.b\n", "E105");
    dir.accepts("align1", "packed struct P: a byte, b uint\nf(p *P): _ = &p.a\n");
    dir.accepts("trust", "packed struct P: a byte, b uint\nf(p *P): trust { _ = &p.b }\n");
}

#[test]
fn arithmetic_and_slice_aliases() {
    let dir = TempDir::with_std();
    // reject ptr + ptr and ptr += ptr; allow ptr += int (byte offset) under uses mem
    dir.rejects("add", "f(p *byte, q *byte) uses mem: _ = p + q\n", "E116");
    dir.rejects("adda", "f(p *byte, q *byte) uses mem: p += q\n", "E116");
    let (_, _, hp) = compile_src("main() uint uses mem:\n a byte[4] = [10, 20, 30, 40]\n p = &a[0]\n p += 2\n v = *p as uint\n p -= 1\n v * 100 + (*p as uint)\n").unwrap();
    run_all_backends("r5_h6_ptr_addsub", &hp, 3020, None);

    // aliasing []T / bytes args rejected with E132
    dir.rejects("sl", "import std/vec\ng(a []uint, b []uint): _ = a.len + b.len\nf() uses alloc:\n use v = vec.new<uint>()\n g(v.as_slice(), v.as_slice())\n", "E132");
    dir.rejects(
        "by",
        "g(a bytes, b bytes): _ = a.len + b.len\nf():\n a byte[4] = [1, 2, 3, 4]\n s bytes = a\n g(s, s)\n",
        "E132",
    );
}
