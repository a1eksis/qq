mod common;

use common::{TempDir, check_dir_json, check_src_json, compile_src, write_trust_std};
use qq::backend::c11;
use qq::check::CheckOpts;
use qq::interp;
use qq::verify;

fn err(dir: &TempDir, name: &str, body: &str, code: &str) {
    let p = dir.write(name, body);
    let (ok, json) = check_dir_json(dir, &p, CheckOpts::default());
    assert!(!ok && json.contains(code), "{name}: expected {code}, ok={ok} json={json}");
}

fn ok(dir: &TempDir, name: &str, body: &str) {
    let p = dir.write(name, body);
    let (pass, json) = check_dir_json(dir, &p, CheckOpts::default());
    assert!(pass, "{name} failed: {json}");
}

#[test]
fn c1_c2_c3_c4_forgery_rodata_nonnull_index() {
    let dir = TempDir::new("c1_c4");
    write_trust_std(&dir);

    // C1.1 ptr ops
    for (n, e) in [
        ("and", "p & 1"), ("or", "p | 1"), ("xor", "p ^ 1"), ("shl", "p << 1"), ("shr", "p >> 1"),
        ("mul", "p * 2"), ("div", "p / 2"), ("rem", "p % 2"), ("neg", "-p"), ("not", "~p"),
    ] {
        err(&dir, &format!("p_{n}.qq"), &format!("f(p *uint) uses mem: _ = {e}\n"), "E116");
    }
    err(&dir, "p_oreq.qq", "f(p *uint) uses mem: p |= 1\n", "E116");
    err(&dir, "p_muleq.qq", "f(p *uint) uses mem: p *= 2\n", "E116");
    err(&dir, "p_add.qq", "f(p *uint): _ = p + 1\n", "E105");
    err(&dir, "p_inc.qq", "f(p *uint): p++\n", "E105");
    ok(&dir, "p_cmp.qq", "f(p *uint, q *uint) bool: p == q || p < q\n");

    // C1.2 const ptr cast
    err(&dir, "cp1.qq", "const P = 0xdeadbeef as *uint\n", "E116");
    err(&dir, "cp2.qq", "const P *uint = 0xdeadbeef\n", "E116");
    err(&dir, "cp3.qq", "const F = 0x1000 as fn()\n", "E116");

    // C1.3 non-ptr -> ptr / mismatched fn ptr cast requires mem
    err(&dir, "cb.qq", "f(): _ = true as *uint\n", "E105");
    err(&dir, "cf.qq", "f(): _ = 1.5 as *uint\n", "E105");
    err(&dir, "ce.qq", "enum E: a\nf(): _ = E.a as *uint\n", "E105");
    err(&dir, "cfp.qq", "g() { x = 1; _ = x }\nf() { p = g; _ = p as *uint }\n", "E105");
    err(&dir, "cfp2.qq", "f() { _ = 0x1000 as fn() }\n", "E105");
    err(&dir, "cfp3.qq", "g(x uint) { _ = x }\nf() { p = g; _ = p as fn(str) }\n", "E105");

    // C1.4 arm compatibility
    err(&dir, "if_m.qq", "f(c bool):\n x = 1\n _ = if c { &x } else { 0xdeadbeef }\n", "E116");
    err(&dir, "qq_m.qq", "f(o ?*uint): _ = o ?? 0xdeadbeef\n", "E116");
    let mt_p = dir.write("mt_m.qq", "f(n uint):\n x = 1\n _ = match n:\n  1: &x\n  _: 1\n");
    let (mt_ok, mt_j) = check_dir_json(&dir, &mt_p, CheckOpts::default());
    assert!(!mt_ok && mt_j.contains("E116") && !mt_j.contains("E017"), "mt_m: {mt_j}");
    err(&dir, "ir_m.qq", "_f(c bool):\n x = 1\n if c: return &x\n 0xdeadbeef\n", "E116");

    // C1.5 foreign std struct lit with ptr fields
    err(&dir, "buf_forge.qq", "import std/str\nf():\n b = 0 as byte\n _ = str.Buf{ptr=&b len=100 cap=100}\n", "E105");
    err(&dir, "vec_forge.qq", "import std/vec\nf():\n x = 0\n _ = vec.Vec<uint>{ptr=&x len=10 cap=10}\n", "E105");
    ok(&dir, "vec_empty.qq", "import std/vec\nimport std/str\nf():\n v = vec.Vec<uint>{}\n b = str.Buf{}\n _ = v.len + b.len\n");

    // C2 const array immutability
    err(&dir, "ca_b.qq", "const K byte[4] = [1, 2, 3, 4]\nf():\n s bytes = K\n _ = s\n", "E114");
    err(&dir, "ca_s.qq", "const K word[4] = [1, 2, 3, 4]\nf(): _ = K[0..4]\n", "E114");
    ok(&dir, "ca_str.qq", "const K byte[4] = [65, 66, 67, 68]\nf():\n a str = K\n b str = K[0..4]\n _ = a.len + b.len\n");
    ok(&dir, "ca_mem.qq", "const K word[4] = [1, 2, 3, 4]\nf() uses mem: _ = K[0..4]\n");

    // C3 FnPtr nonnull, missing return, globals
    err(&dir, "fn_uninit.qq", "f():\n g fn()\n _ = g\n", "E133");
    err(&dir, "ret_miss.qq", "bad() *uint:\n x = 1\n _ = x\n", "E116");
    err(&dir, "ret_if.qq", "bad(c bool, p *uint) *uint:\n if c: p\n", "E116");
    err(&dir, "ret_m.qq", "enum E:\n a\n b\nbad(e E, p *uint) *uint:\n match e:\n  .a: p\n", "E116");
    ok(&dir, "ret_mok.qq", "enum E:\n a\n b\ngood(e E, p *uint) *uint:\n match e:\n  .a: p\n  .b: p\n");
    err(&dir, "glob_u.qq", "mut G *uint\n", "E133");
    err(&dir, "glob_c.qq", "import std/sync\nmut G sync.Chan<*uint>\n", "E134");

    // C4 v[0] = grow(&v) and v[shrink(&v)]
    let vh = "import std/vec\ngrow(v *vec.Vec<uint>) uint uses alloc { v.push(9); 1 }\nshrink(v *vec.Vec<uint>) uint uses alloc { v.push(1); 0 }\n";
    err(&dir, "idx_set.qq", &format!("{vh}f() uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n v[0] = grow(&v)\n"), "E132");
    err(&dir, "idx_add.qq", &format!("{vh}f() uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n v[0] += grow(&v)\n"), "E132");
    err(&dir, "idx_arg.qq", &format!("{vh}f() uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n _ = v[shrink(&v)]\n"), "E132");
}

#[test]
fn c5_c6_c7_c8_escape_uaf_borrow_alias() {
    let dir = TempDir::new("c5_c8");
    write_trust_std(&dir);

    // C5 escapes
    err(&dir, "tmp_s.qq", "struct S: x uint\nf() *S: &S{x=1}\n", "E122");
    err(&dir, "tmp_a.qq", "f() *uint: &[1, 2][0]\n", "E122");
    err(&dir, "arr_sl.qq", "f() []uint: [1, 2]\n", "E122");
    err(&dir, "arr_sl2.qq", "f() []uint:\n s []uint = [1, 2]\n s\n", "E122");
    ok(&dir, "arr_val.qq", "f() uint[2]: [1, 2]\n");
    err(&dir, "fp_esc.qq", "id(p *uint) *uint: p\nf() *uint:\n x = 1\n fp = id\n fp(&x)\n", "E122");
    err(&dir, "if_esc.qq", "iface I:\n id(p *uint) *uint\nstruct S: k uint\nS.id(p *uint) *uint: p\nf(i I) *uint:\n x = 1\n i.id(&x)\n", "E122");
    err(&dir, "ref_m.qq", "struct S: x uint\nS.rx() *uint: &x\nf() *uint:\n s = S{x=1}\n s.rx()\n", "E122");
    err(&dir, "pa.qq", "f(out **uint):\n p = out\n x = 1\n *p = &x\n", "E122");
    err(&dir, "with_o.qq", "struct H: p *uint\nf(out *H):\n x = 1\n with out\n p = &x\n", "E122");
    err(&dir, "with_l.qq", "struct S: x uint\nf() *uint:\n s = S{x=1}\n with s\n &x\n", "E122");
    err(&dir, "sg.qq", "mut G ?*uint\nsave(p *uint) uses mem: G = p\nf() uses mem:\n x = 1\n save(&x)\n", "E122");
    err(&dir, "catch_e.qq", "g() uint!e: fail e\nf(d *uint) *uint:\n x = 1\n p = d\n _ = g() catch { _: if true { p = &x; 0 } else { 0 } }\n p\n", "E122");
    err(&dir, "def_st.qq", "sv(out **uint, p *uint):\n defer { *out = p }\nf(out **uint):\n x = 1\n sv(out, &x)\n", "E122");

    // C6 UAF / double-close / shadowing
    err(&dir, "mv_fld.qq", "import std/vec\nstruct W: v Vec<uint>\nf(w *W) uses alloc:\n x = w.v\n x.close()\n", "E123");
    err(&dir, "cl_fld.qq", "import std/vec\nstruct W: v Vec<uint>\nf() uses alloc:\n w = W{v=vec.new<uint>()}\n w.v.close()\n w.v.close()\n", "E123");
    err(&dir, "cl_ptr.qq", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n p = &v\n p.close()\n v.close()\n", "E123");
    err(&dir, "cl_hlp.qq", "import std/vec\nkill(v *vec.Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n v = vec.new<uint>()\n kill(&v)\n kill(&v)\n", "E123");
    err(&dir, "opt_mv.qq", "import std/vec\nf(o ?vec.Vec<uint>) uses alloc:\n if v = o: v.close()\n if v2 = o: v2.close()\n", "E123");
    err(&dir, "for_mv.qq", "import std/vec\nf(a vec.Vec<uint>[2]):\n for x in a: _ = x.len\n", "E123");
    err(&dir, "shad.qq", "import std/vec\nf(c bool) uses alloc:\n v = vec.new<uint>()\n v.close()\n if c:\n  v uint = 1\n  _ = v\n v.push(1)\n", "E123");
    err(&dir, "def_if.qq", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n defer:\n  if true: v.close()\n v.close()\n", "E123");
    err(&dir, "use_re.qq", "import std/vec\nf() uses alloc:\n use v = vec.new<uint>()\n v = vec.new<uint>()\n", "E123");
    err(&dir, "cat_cl.qq", "import std/vec\ng() uint!e: fail e\nf() uses alloc:\n v = vec.new<uint>()\n _ = g() catch { _: if true { v.close(); 0 } else { 0 } }\n v.push(1)\n", "E123");

    // C7 borrow invalidation & explicit trust arena
    err(&dir, "lp3.qq", "import std/vec\nf() uint uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n a = v.as_slice()\n b = a\n s = a\n acc = 0\n for i..4:\n  acc += b.len\n  b = a\n  a = s\n  s = v.as_slice()\n  v.push(i)\n acc\n", "E130");
    err(&dir, "pv_push.qq", "import std/vec\nstruct S: v Vec<uint>\nf() uint uses alloc:\n s = S{v=vec.new<uint>()}\n s.v.push(1)\n p = &s\n sl = s.v.as_slice()\n p.v.push(2)\n n = sl[0]\n s.v.close()\n n\n", "E130");
    err(&dir, "pa_push.qq", "import std/vec\npo(v *vec.Vec<uint>) uses alloc: v.push(2)\nf() uint uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n p = &v\n sl = v.as_slice()\n po(p)\n sl[0]\n", "E130");
    err(&dir, "cont_own.qq", "import std/vec\nimport std/str\nf() uint uses alloc:\n use v = vec.new<str>()\n use b = str.buf_new()\n b.push(\"a\")\n v.push(b.as_str())\n b.push(\"bcdefghij\")\n v[0].len\n", "E130");
    let plain_pool = "\
struct P: buf *byte, used uint
pnew() P uses alloc: trust { P{buf=alloc(32) used=0} }
P.take(n uint) []byte uses alloc:
 trust:
  out = buf[used..used + n]
  used += n
  out
P.close() uses alloc:
 trust:
  if (buf as uint) != 0 { free(buf); buf = 0 as *byte }
f() uint uses alloc:
 use sp = pnew()
 a = sp.take(2)
 b = sp.take(2)
 a.len + b.len
";
    err(&dir, "plain_tr.qq", plain_pool, "E130");
    let (_, chk, _) = compile_src(&plain_pool.replace("trust:\n  out", "trust arena:\n  out").replace("use sp = pnew()", "sp = pnew()").replace("a.len + b.len", "r = a.len + b.len\n sp.close()\n r")).expect("arena sig");
    assert!(chk.format_sigs().contains("[trust arena]"), "{}", chk.format_sigs());
    assert!(chk.format_sigs_json().contains("\"arena\":true"), "{}", chk.format_sigs_json());

    // C8 aliasing XOR mutability
    let sw = "swap(a *uint, b *uint) { t = *a; *a = *b; *b = t }\n";
    err(&dir, "al_sf.qq", &format!("{sw}struct S: a uint\nS.bad(): swap(&a, &a)\n"), "E132");
    err(&dir, "al_g.qq", &format!("{sw}mut G = 1\nf() uses mem: swap(&G, &G)\n"), "E132");
    err(&dir, "al_w.qq", &format!("{sw}struct S: a uint\nf():\n s = S{{a=1}}\n with s\n swap(&a, &a)\n"), "E132");
    err(&dir, "al_dr.qq", &format!("{sw}f():\n x = 1\n p = &x\n swap(&*p, &x)\n"), "E132");
    err(&dir, "al_fp.qq", &format!("{sw}f():\n x = 1\n fp = swap\n fp(&x, &x)\n"), "E132");
    err(&dir, "al_ag.qq", "struct W: p *uint\ng(a W, b W): _ = *a.p + *b.p\nf():\n x = 1\n g(W{p=&x}, W{p=&x})\n", "E132");
    err(&dir, "al_pl.qq", "f() uses net mem:\n fd = 0 as int\n ev = 1\n _ = poll_fds(&fd, &ev, &ev, 1, 0 as int)\n", "E132");
    ok(&dir, "disj_ptr.qq", "g(a *byte, b const *byte) uses mem: _ = a[0] + b[0]\nstruct S: h byte[4], b byte[4]\nS.ok() uses mem: g(h.ptr, b.ptr)\n");
    err(&dir, "same_ptr.qq", "g(a *byte, b const *byte) uses mem: _ = a[0] + b[0]\nstruct S: h byte[4], b byte[4]\nS.bad() uses mem: g(h.ptr, h.ptr)\n", "E132");
    ok(&dir, "byval_cl.qq", "import std/vec\ndrop_v(v vec.Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n v = vec.new<uint>()\n drop_v(v)\n");
    ok(&dir, "grow_fld.qq", "struct M: p *byte, c uint\nM.grow() uses alloc mem:\n oc = p\n np = alloc(16)\n if c > 0: free(oc)\n p = np; c = 16\nf() uses alloc mem:\n m = M{p=alloc(8) c=8}\n m.grow()\n _ = m.c\n free(m.p)\n");

    // Nested-Call sibling aliasing
    let nh = "bump(p *uint) uint { *p += 1; 1 }\nbumpb(p *byte) uint { *p += 1; 1 }\npeek(p const *uint) uint: *p\ntake(p *uint, n uint): *p += n\ntakec(p const *uint, n uint): _ = *p + n\ntakev(a uint, b uint): _ = a + b\n";
    err(&dir, "nc_x.qq", &format!("{nh}f() {{ x = 1; take(&x, bump(&x)) }}\n"), "E132");
    err(&dir, "nc_xc.qq", &format!("{nh}f() {{ x = 1; takec(&x, bump(&x)) }}\n"), "E132");
    err(&dir, "nc_bin.qq", &format!("{nh}f() {{ x = 1; take(&x, bump(&x) + 1) }}\n"), "E132");
    err(&dir, "nc_rfd.qq", &format!("{nh}f() uses io mem {{ b byte[4]; _ = read_fd(0, &b[0], bumpb(&b[0])) }}\n"), "E132");
    err(&dir, "nc_sr.qq", &format!("{nh}f() uses io mem {{ b byte[4]; _ = sys_random(&b[0], bumpb(&b[0])) }}\n"), "E132");
    err(&dir, "nc_v.qq", &format!("{nh}import std/vec\npi(v *vec.Vec<uint>) uint uses alloc {{ v.push(1); 1 }}\ntv(v *vec.Vec<uint>, n uint): _ = v.len + n\nf() uses alloc {{ use v = vec.new<uint>(); tv(&v, pi(&v)) }}\n"), "E132");
    err(&dir, "nc_vi.qq", &format!("{nh}import std/vec\npi(v *vec.Vec<uint>) uint uses alloc {{ v.push(1); 1 }}\nf() uses alloc {{ use v = vec.new<uint>(); v.push(7); takev(v[0], pi(&v)) }}\n"), "E132");
    err(&dir, "nc_sl.qq", &format!("{nh}import std/vec\npi(v *vec.Vec<uint>) uint uses alloc {{ v.push(1); 1 }}\nts(s []uint, n uint): _ = s.len + n\nf() uses alloc {{ use v = vec.new<uint>(); v.push(7); s = v.as_slice(); ts(s, pi(&v)) }}\n"), "E132");
    ok(&dir, "nc_ok_disj.qq", &format!("{nh}f() {{ a = 1; b = 2; take(&a, bump(&b)) }}\n"));
    ok(&dir, "nc_ok_peek.qq", &format!("{nh}f() {{ s = 1; take(&s, peek(&s)) }}\n"));
    ok(&dir, "nc_ok_peek2.qq", &format!("{nh}tp(n uint, p *uint): *p += n\nf() {{ s = 1; tp(peek(&s), &s) }}\n"));
    ok(&dir, "nc_ok_vlen.qq", "import std/vec\ntv(n uint, v *vec.Vec<uint>): _ = n + v.len\nf() uses alloc { use v = vec.new<uint>(); v.push(1); tv(v.len, &v); v.push(v[0]) }\n");
    ok(&dir, "nc_ok_roptr.qq", &format!("{nh}ro(p *uint) uint: *p\nf() {{ s = 1; take(&s, ro(&s)) }}\n"));
    err(&dir, "nc_wr_w.qq", &format!("{nh}struct W: p *uint\nww(w W) uint {{ *w.p += 1; 1 }}\nf() {{ x = 1; take(&x, ww(W{{p=&x}})) }}\n"), "E132");
}

#[test]
fn c9_c10_h1_h5_m1_m7_regressions() {
    let dir = TempDir::new("c9_m7");
    write_trust_std(&dir);
    let fs_opts = CheckOpts { freestanding: true, ..Default::default() };

    // C9 effects & freestanding
    err(&dir, "fnv_io.qq", "say() uses io: puts(\"hi\")\nf():\n p = say\n p()\n", "E105");
    err(&dir, "gi_eff.qq", "mut G = alloc(8)\n", "E105");
    let (_, j) = check_dir_json(&dir, &dir.write("gi_fs.qq", "mut G = alloc(8)\n"), fs_opts);
    assert!(j.contains("E135"), "gi_fs: {j}");
    err(&dir, "wfd_m.qq", "f(p const *byte) uses io: _ = write_fd(1, p, 0)\n", "E105");
    err(&dir, "rfd_m.qq", "f(p *byte) uses io: _ = read_fd(0, p, 0)\n", "E105");
    err(&dir, "mu_m.qq", "f() uses alloc sync: _ = mutex_new()\n", "E105");
    err(&dir, "ts_m.qq", "w(x uint): _ = x\nf() uses sync: _ = thread_spawn(w, 0)\n", "E105");
    ok(&dir, "slp_ok.qq", "f() uses sync: sleep_ns(0)\ng() uint uses io: cpu_count()\n");
    let (ok_ext, j_ext) = check_dir_json(&dir, &dir.write("ext_fs.qq", "extern cf()\nf() uses mem: cf()\n"), fs_opts);
    assert!(!ok_ext && j_ext.contains("E135"), "ext_fs: {j_ext}");

    // C10 1 GiB size caps
    assert!(check_src_json("f():\n a byte[2147483648]\n _ = a\n", CheckOpts::default()).contains("E117"));
    assert!(check_src_json("f():\n a uint[536870912]\n _ = a\n", CheckOpts::default()).contains("E117"));
    assert!(check_src_json("struct Big:\n a byte[805306368]\n b byte[805306368]\n", CheckOpts::default()).contains("E117"));
    assert!(check_src_json("f():\n a byte[805306368]\n b byte[805306368]\n _ = a[0] + b[0]\n", CheckOpts::default()).contains("E117"));

    // H1 std spoofing blocked
    let sp_dir = TempDir::new("spoof");
    sp_dir.write("vec.qq", "struct Vec<T>: ptr *T, len uint\n");
    let sp_m = sp_dir.write("main.qq", "import vec\nf(v vec.Vec<uint>) uint: v[0]\n");
    let (sp_ok, _) = check_dir_json(&sp_dir, &sp_m, CheckOpts::default());
    assert!(!sp_ok, "spoofed user vec.qq must not get Vec direct indexing");

    // H2 malicious qq.toml rejected
    let evil = TempDir::new("evil_root");
    evil.write("evil_std/evil_mod.qq", "struct Evil: x uint\n");
    evil.write("proj/qq.toml", "std = \"../evil_std\"\n");
    let pm = evil.write("proj/main.qq", "import std/evil_mod\nf(e evil_mod.Evil) uint: e.x\n");
    let (ev_ok, _) = check_dir_json(&evil, &pm, CheckOpts::default());
    assert!(!ev_ok, "escaping std = '../evil_std' must be rejected");

    // H3 C11 realloc no QQ_MALLOC, M5 poll clamp & MSG_NOSIGNAL
    let (_, _, p_c) = compile_src("main() uses alloc mem io net:\n p = alloc(8)\n q = realloc(p, 16)\n _ = write_fd(1, q, 0)\n fd = 0 as int\n ev = 1\n re = 0\n _ = poll_fds(&fd, &ev, &re, 1, 5000000000 as int)\n free(q)\n").unwrap();
    let cs = c11::emit_c(&p_c, p_c.main_fn, false);
    assert!(cs.contains("static inline uint8_t *qq_realloc("), "realloc must not have QQ_MALLOC");
    assert!(cs.contains("2147483647LL"), "poll_fds must clamp timeout");
    assert!(cs.contains("MSG_NOSIGNAL"), "write_fd must have MSG_NOSIGNAL fallback");

    // H4 interp hardening
    let (_, _, p_rec) = compile_src("a(n uint) uint: if n == 0: 0 else: 1 + b(n - 1)\nb(n uint) uint: if n == 0: 0 else: (a(n - 1) ^ 3)\nmain() uint: a(2000)\n").unwrap();
    assert_eq!(interp::run(&p_rec, p_rec.main_fn.unwrap()).trapped, Some(0x21));
    let (_, _, p_os) = compile_src("main() uses io: _ = getenv(\"HOME\")\n").unwrap();
    assert_eq!(interp::run(&p_os, p_os.main_fn.unwrap()).trapped, Some(0x24));
    let (_, _, p_ro) = compile_src("main() uses mem:\n s = \"hello\"\n p = s.ptr as *byte\n p[0] = 65\n").unwrap();
    assert_eq!(interp::run(&p_ro, p_ro.main_fn.unwrap()).trapped, Some(0x20));
    let (_, _, p_nf) = compile_src("main() uses mem:\n f = 0 as fn()\n f()\n").unwrap();
    assert_eq!(interp::run(&p_nf, p_nf.main_fn.unwrap()).trapped, Some(0x23));
    let (_, _, p_sl) = compile_src("main() uses sync: sleep_ns(20000000000)\n").unwrap();
    assert_eq!(interp::run_opts(&p_sl, p_sl.main_fn.unwrap(), &[], true).trapped, Some(0x22));

    // H5 recursive Chan Send
    err(&dir, "ch_p.qq", "import std/sync\nf(c *sync.Chan<*int>): _ = c\n", "E134");
    err(&dir, "ch_o.qq", "import std/sync\nf(c ?sync.Chan<*int>): _ = c\n", "E134");
    err(&dir, "ch_s.qq", "import std/sync\nstruct W: c sync.Chan<*int>\nf(w W): _ = w\n", "E134");

    // M1 verifier unknown-length memzero aliases subsequent slots (so bounds check on stack-stored `i[0]` is NOT elided)
    let (_, _, mut p_m1) = compile_src("f(n uint) uint uses mem:\n a uint[2]\n i uint[1]\n b uint[2]\n i[0] = 0\n memzero(&a[0], n)\n b[i[0]]\n").unwrap();
    let (_, b_el, _) = verify::eliminate_proven_traps(&mut p_m1);
    assert_eq!(b_el, 0, "unknown-length memzero must alias subsequent slot i");

    // M2 recursive asm_u32 local check
    assert!(check_src_json("const X word = 0x10\nf(X word) uses mmio: asm_u32(X + 1)\n", CheckOpts::default()).contains("E124"));

    // M3 WASM sys_random n > u32::MAX is delegated to bin/qq; interp traps OOB.
    let (_, _, p_sr) = compile_src("main() int uses mem io:\n b byte[4]\n sys_random(&b[0], 4294967297)\n").unwrap();
    assert_eq!(interp::run_opts(&p_sr, p_sr.main_fn.unwrap(), &[], true).trapped, Some(0x20));

    // M4 mixed-sign cmp
    assert!(check_src_json("f(u uint, i int) bool: u < i\n", CheckOpts::default()).contains("E116"));

    // M6 64-bit literal range
    assert!(check_src_json("f():\n x int = 9223372036854775808\n _ = x\n", CheckOpts::default()).contains("E116"));
    assert!(check_src_json("f():\n x int = -9223372036854775809\n _ = x\n", CheckOpts::default()).contains("E116"));
    assert!(check_src_json("f():\n u uint = -1\n _ = u\n", CheckOpts::default()).contains("E116"));
    ok(&dir, "lit64_ok.qq", "f():\n a = 9223372036854775808 as int\n b = -1 as uint\n c int = -9223372036854775808\n _ = a\n _ = b + (c as uint)\n");

    // M7 deref non-pointer
    assert!(check_src_json("f():\n x = 1\n _ = *x\n", CheckOpts::default()).contains("E116"));
}
