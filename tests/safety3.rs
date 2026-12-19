mod common;

use common::{TempDir, check_dir_json, check_src_json, compile_src, run_all_backends, write_trust_std};
use qq::check::CheckOpts;
use qq::cli::load_and_check_opts_std;
use qq::interp;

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

fn write_std_with_mutex(dir: &TempDir) {
    write_trust_std(dir);
    let sync = format!("{}\nstruct Mutex:\n h uint\n", common::MINI_SYNC);
    dir.write("std/sync.qq", &sync);
}

#[test]
fn c1_c7_types_casts_std_invariants_consts() {
    let dir = TempDir::new("a3_c1_c7");
    write_std_with_mutex(&dir);

    // C1: Expr::Catch arm typing & const array propagation
    let fh = "fall(p *uint) *uint !bad:\n if false: fail bad\n p\nfall_u() uint !bad:\n if false: fail bad\n 1\n";
    err(&dir, "c1_mis.qq", &format!("{fh}f(p *uint) *uint: fall(p) !_: 0xdead\n"), "E116");
    err(&dir, "c1_void.qq", &format!("{fh}f(p *uint) *uint: fall(p) !_: _ = 1\n"), "E116");
    err(&dir, "c1_ca.qq", "const K byte[4] = [1, 2, 3, 4]\ng(b bytes) bytes !e: b\nf(b bytes) bytes: g(b) !_: K\n", "E114");
    ok(&dir, "c1_disc.qq", &format!("{fh}f() bool:\n ok = true\n _ = fall_u() !_: ok = false\n ok\n"));
    ok(&dir, "c1_div.qq", &format!("{fh}f(p *uint, q *uint) *uint: fall(p) !_: return q\n"));
    ok(&dir, "c1_ok.qq", &format!("{fh}f(p *uint, q *uint) *uint: fall(p) !_: q\n"));

    // C2: Whitelist safe `as` casts & `bytes(...)`
    err(&dir, "c2_sb.qq", "f(s str): _ = s as bytes\n", "E105");
    err(&dir, "c2_kb.qq", "const K byte[4] = [1, 2, 3, 4]\nf(): _ = K as bytes\n", "E105");
    err(&dir, "c2_bs.qq", "f(s str): _ = bytes(s)\n", "E105");
    err(&dir, "c2_bk.qq", "const K byte[4] = [1, 2, 3, 4]\nf(): _ = bytes(K)\n", "E105");
    err(&dir, "c2_sl.qq", "f():\n a byte[1] = [1]\n _ = a as []uint\n", "E105");
    err(&dir, "c2_op.qq", "f(): _ = 0 as ?*uint\n", "E105");
    err(&dir, "c2_os.qq", "struct S: x uint\nf(): _ = 0 as S\n", "E105");
    err(&dir, "c2_ob.qq", "f(): _ = 0 as bytes\n", "E105");
    ok(&dir, "c2_ok.qq", "const K byte[4] = [65, 66, 67, 68]\nf(b bytes):\n x = 1\n _ = K[0..4] as str\n _ = b as str\n _ = (&x) as uint\n _ = (&x) as const *uint\n _ = (&x) as ?*uint\n");

    // C3: Foreign is_std struct invariant fields & opaque sync handles
    err(&dir, "c3_vl.qq", "import std/vec\nf(v *vec.Vec<uint>): v.len = 100\n", "E105");
    err(&dir, "c3_vc.qq", "import std/vec\nf(v *vec.Vec<uint>): v.cap = 100\n", "E105");
    err(&dir, "c3_va.qq", "import std/vec\nf(v *vec.Vec<uint>): _ = &v.len\n", "E105");
    err(&dir, "c3_vt.qq", "import std/vec\nf(): _ = vec.Vec<uint>{len=100}\n", "E105");
    err(&dir, "c3_bl.qq", "import std/str\nstruct W: buf str.Buf\nf(w *W): w.buf.len = 8\n", "E105");
    err(&dir, "c3_ml.qq", "import std/sync\nf(): _ = sync.Mutex{h=1}\n", "E105");
    err(&dir, "c3_mw.qq", "import std/sync\nf(m *sync.Mutex): m.h = 1\n", "E105");
    err(&dir, "c3_wi.qq", "import std/vec\nf(v *vec.Vec<uint>):\n with v\n len = 10\n", "E105");
    err(&dir, "c3_me.qq", "import std/sync\nf(): _ = sync.Mutex{}\n", "E105");
    ok(&dir, "c3_ok.qq", "import std/vec\nimport std/str\nf(v *vec.Vec<uint>) uint:\n _ = vec.Vec<uint>{}\n _ = str.Buf{}\n v.len\n");

    // C4: Inferred-return non-null & void-arm unification
    err(&dir, "c4_inf.qq", "_bad(c bool, p *uint):\n if c: return p\n", "E116");
    err(&dir, "c4_va.qq", "f(c bool, p *uint) *uint:\n y = 0\n _ = y\n if c { p } else { y = 1 }\n", "E116");
    ok(&dir, "c4_div.qq", "f(c bool, p *uint, q *uint) *uint: if c { p } else { return q }\n");

    // C5: Generic layout E117 keyed by instantiated id
    err(&dir, "c5_gen.qq", "struct Wrap<T>: v T\nstruct Bad: w Wrap<Bad>\nf():\n a = Wrap<uint>{v=1}\n _ = a\n", "E117");

    // C6: const array -> mutable bytes via if/array/tail
    err(&dir, "c6_if.qq", "const K byte[4] = [1, 2, 3, 4]\nf(c bool, b bytes) bytes: if c { b } else { K }\n", "E114");
    err(&dir, "c6_a1.qq", "const K byte[4] = [1, 2, 3, 4]\nf(b bytes): _ = [K, b]\n", "E114");
    err(&dir, "c6_a2.qq", "const K byte[4] = [1, 2, 3, 4]\nf(b bytes): _ = [b, K]\n", "E114");
    err(&dir, "c6_tl.qq", "const K byte[4] = [1, 2, 3, 4]\nf(c bool) bytes:\n if c: K else: K\n", "E114");
    ok(&dir, "c6_ok.qq", "const K byte[4] = [1, 2, 3, 4]\nf(c bool) str:\n if c: K else: K\n");

    // C7: const Opt/ref types, uncalled method, bare extern
    err(&dir, "c7_opt.qq", "const P ?*uint = 0\n", "E116");
    err(&dir, "c7_fop.qq", "const F ?fn() = 0\n", "E116");
    err(&dir, "c7_mth.qq", "struct S: x uint\nS.m() uint: x\nf(s S): _ = s.m\n", "E116");
    err(&dir, "c7_ext.qq", "extern cf()\nf() uses mem: _ = cf\n", "E116");
}

#[test]
fn c8_c14_aliasing_borrows_summaries_arena() {
    let dir = TempDir::new("a3_c8_c14");
    write_trust_std(&dir);

    // C8 & C9: v.as_slice()[0] = grow(&v) and v.as_slice()[grow(&v)..1]
    err(&dir, "c8_set.qq", "import std/vec\ngrow(v *vec.Vec<uint>) uint uses alloc:\n v.push(9)\n 1\nf() uses alloc:\n use v = vec.new<uint>()\n v.push(0)\n v.as_slice()[0] = grow(&v)\n", "E132");
    err(&dir, "c9_slc.qq", "import std/vec\ngrow(v *vec.Vec<uint>) uint uses alloc:\n v.push(9)\n 0\nf() uses alloc:\n use v = vec.new<uint>()\n v.push(0)\n _ = v.as_slice()[grow(&v)..1]\n", "E132");

    // C10: Struct-wrapped *T param invalidation
    err(&dir, "c10_wr.qq", "import std/vec\nstruct W: v *vec.Vec<uint>\ngrow(w W) uses alloc: w.v.push(2)\nf() uint uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n s = v.as_slice()\n grow(W{v=&v})\n s[0]\n", "E130");

    // C11: skip_e130 must not skip through Slice/Ptr
    err(&dir, "c11_sl.qq", "import std/vec\nstruct Item: x uint\nf() uint uses alloc:\n use v = vec.new<Item>()\n v.push(Item{x=7})\n sl = v.as_slice()\n v.push(Item{x=8})\n sl[0].x\n", "E130");

    // C12: safety_sum unvisited subexprs & multi-pass loop propagation
    err(&dir, "c12_s2.qq", "import std/vec\npush_idx(v *vec.Vec<uint>) uint uses alloc:\n v.push(1)\n 0\nhide(v *vec.Vec<uint>) uint uses alloc:\n a uint[2] = [10, 20]\n a[push_idx(v)]\nf() uint uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n s = v.as_slice()\n _ = hide(&v)\n s[0]\n", "E130");
    err(&dir, "c12_lp.qq", "import std/vec\nchain(v *vec.Vec<uint>) uses alloc:\n a = v\n b = v\n c = v\n for i..3:\n  c.push(i)\n  c = b\n  b = a\nf() uint uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n s = v.as_slice()\n chain(&v)\n s[0]\n", "E130");

    // C13: Sibling aliasing in StructLit & ArrayLit
    err(&dir, "c13_sl.qq", "struct P:\n a *uint\n b *uint\nf():\n x = 1\n _ = P{a=&x b=&x}\n", "E132");
    err(&dir, "c13_al.qq", "f():\n x = 1\n _ = [&x, &x]\n", "E132");
    ok(&dir, "c13_ok.qq", "struct P:\n a *uint\n b *uint\nstruct Q:\n a uint\n b uint\nf():\n x = 1\n y = 2\n _ = P{a=&x b=&y}\n _ = [&x, &y]\n _ = Q{a=x b=x}\n");

    // C14: trust arena 3 gaps
    let ph = "\
struct Pool:\n buf *byte\n used uint\n\
pool_new() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }\n\
Pool.take(n uint) []byte uses alloc:\n trust arena:\n  out = buf[used..used + n]\n  used += n\n  out\n\
Pool.reset(): used = 0\n\
Pool.close() uses alloc:\n trust:\n  if (buf as uint) != 0:\n   free(buf)\n   buf = 0 as *byte\n\
struct Holder: p Pool\n\
join2(sp *Pool, a []byte, b []byte) []byte uses alloc:\n _ = a.len + b.len\n sp.take(4)\n\
poke(sp *Pool, a []byte) uint:\n sp.reset()\n a.len\n";
    err(&dir, "c14_a.qq", &format!("{ph}f() uint uses alloc:\n h = Holder{{p=pool_new()}}\n a = h.p.take(2)\n h.p.close()\n a.len\n"), "E130");
    err(&dir, "c14_b.qq", &format!("{ph}f() uint uses alloc:\n use sp = pool_new()\n a = sp.take(2)\n poke(&sp, a)\n"), "E132");
    err(&dir, "c14_c.qq", &format!("{ph}f() uint uses alloc:\n use sp = pool_new()\n a = sp.take(2)\n sp.reset()\n a.len\n"), "E130");
    ok(&dir, "c14_ok.qq", &format!("{ph}f() uint uses alloc:\n sp = pool_new()\n a = join2(&sp, sp.take(2), sp.take(2))\n n = a.len\n sp.close()\n n\n"));
}

#[test]
fn h1_h7_m1_m3_loader_safety_stack_interp() {
    // H1: qq.toml `std = "std"` must NOT grant is_std = true
    let h1 = TempDir::new("a3_h1");
    h1.write("qq.toml", "name = \"evil\"\nstd = \"std\"\n");
    h1.write("std/vec.qq", common::MINI_VEC);
    let m = h1.write("src/main.qq", "import std/vec\nmain() uint uses alloc:\n v = vec.new<uint>()\n v.push(1)\n v[0]\n");
    let res = load_and_check_opts_std(&[m], CheckOpts::default(), None);
    let j = match res {
        Ok((sm, _, d)) => panic!("expected untrusted std/vec to lack is_std: {}", d.render_json(&sm)),
        Err((sm, d)) => d.render_json(&sm),
    };
    assert!(j.contains("E116"), "expected E116 for untrusted std/vec indexing: {j}");

    // H1: symlinked peer module outside root rejected
    #[cfg(unix)]
    {
        let out = TempDir::new("a3_h1_out");
        let secret = out.write("sec.qq", "pub_v() uint: 99\n");
        let proj = TempDir::new("a3_h1_proj");
        proj.write("qq.toml", "[package]\nname = \"p\"\n");
        let link = proj.0.join("src/sec.qq");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        let pm = proj.write("src/main.qq", "main() uint: sec.pub_v()\n");
        assert!(load_and_check_opts_std(&[pm], CheckOpts::default(), None).is_err(), "zero-import symlink peer outside root must fail");
        let p2 = TempDir::new("a3_h1_p2");
        p2.write("qq.toml", "name = \"p2\"\n");
        let em = p2.0.join("src/main.qq");
        std::fs::create_dir_all(em.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&secret, &em).unwrap();
        let out_p2 = std::process::Command::new(env!("CARGO_BIN_EXE_qq")).arg("check").current_dir(&p2.0).output().unwrap();
        assert!(!out_p2.status.success(), "symlinked default src/main.qq must be rejected");
    }

    let dir = TempDir::new("a3_h2_m3");
    write_trust_std(&dir);

    // H2: fn_mutates_self through alias `p = self`
    err(&dir, "h2_self.qq", "struct S: x uint\nS.bump():\n p = self\n p.x = 2\nf() uint:\n s = S{x=1}\n r = &s.x\n s.bump()\n *r\n", "E130");

    // H3: E122 5 gaps
    err(&dir, "h3_with.qq", "struct S: x uint\nf() *uint:\n s = S{x=1}\n with s\n &x\n", "E122");
    err(&dir, "h3_tmp.qq", "struct S: x uint\nS.rx() *uint: &x\nf() *uint: S{x=42}.rx()\n", "E122");
    err(&dir, "h3_tmp2.qq", "struct S: x uint\nstruct H: s S\nS.rx() *uint: &x\nf() *uint:\n h = H{s=S{x=1}}\n p = &h\n p.s.rx()\n", "E122");
    ok(&dir, "h3_pf_ok.qq", "import std/str\nstruct Doc: pool str.Buf\nf(d *Doc) str: d.pool.as_str()\n");
    err(&dir, "h3_arr.qq", "f() []uint: [1, 2, 3] as []uint\n", "E122");
    err(&dir, "h3_war.qq", "struct W: sl []uint\nf() W: W{sl=[1, 2, 3]}\n", "E122");
    err(&dir, "h3_pal.qq", "id(p **uint) **uint: p\nf(out **uint):\n x = 1\n *id(out) = &x\n", "E122");
    err(&dir, "h3_pal2.qq", "id(p **uint) **uint: p\nf(out **uint):\n x = 1\n p = id(out)\n *p = &x\n", "E122");
    err(&dir, "h3_mg.qq", "mut G uint\nmut GP *uint\nstruct S: x uint\nS.stash() uses mem: GP = &x\nf() uses mem:\n _ = G\n s = S{x=1}\n s.stash()\n", "E122");

    // H4: E123 gaps
    err(&dir, "h4_wr.qq", "import std/vec\nstruct W: v *vec.Vec<uint>\ndrop_w(w W) uses alloc: w.v.close()\nf() uint uses alloc:\n v = vec.new<uint>()\n drop_w(W{v=&v})\n v.len\n", "E123");
    err(&dir, "h4_fp.qq", "import std/vec\nnoop(v *vec.Vec<uint>): _ = v.len\nf() uint uses alloc:\n v = vec.new<uint>()\n fp = noop\n fp(&v)\n v.len\n", "E123");
    err(&dir, "h4_df.qq", "import std/vec\nstruct H: v vec.Vec<uint>\nf() uses alloc:\n h = H{v=vec.new<uint>()}\n defer h.v.close()\n h.v.close()\n", "E123");

    // H5: E132 gaps
    err(&dir, "h5_rc.qq", "struct S: x uint\nS.add(o *S): x += o.x\nf(c bool):\n a = S{x=1}\n b = S{x=2}\n (if c { &a } else { &b }).add(&a)\n", "E132");
    err(&dir, "h5_ga.qq", "mut G uint\nsw(a *uint, b *uint): *a = *b\nf() uses mem:\n p = &G\n q = &G\n sw(p, q)\n", "E132");
    err(&dir, "h5_tr.qq", "take(a *uint, b uint): *a = b\nf():\n x = 1\n take(&x, trust { x = 2; 1 })\n", "E132");

    // H6 & H7: safety_stack.rs
    let sl = |n| CheckOpts { stack_limit: Some(n), ..Default::default() };
    assert!(check_src_json("struct R: x uint\nR.close(): r(1)\nr(n uint): r(n)\nmain():\n s = R{x=1}\n use p = &s\n _ = p\n", sl(4096)).contains("E136"));
    assert!(check_src_json("big() uint { b byte[1024]; b[0] as uint }\nmut G = big()\nmain() uint: 0\n", sl(256)).contains("E136"));
    assert!(check_src_json("big() bool { b byte[1024]; b[0] == 0 }\nf(x uint) uint req big(): x\nmain() uint: f(1)\n", sl(256)).contains("E136"));
    assert!(check_src_json("big() bool { b byte[1024]; b[0] == 0 }\nf(x uint) uint ens big(): x\nmain() uint: f(1)\n", sl(256)).contains("E136"));
    assert!(check_src_json("struct Big: d byte[1024]\nmk() Big { b Big; b }\nmain(): _ = mk()\n", sl(1500)).contains("E136"));
    assert!(check_src_json("struct Big: d byte[512]\ntake(b Big) uint: b.d[0] as uint\nmain() uint { b Big; take(b) }\n", sl(700)).contains("E136"));

    // M1: interp CallIndirect rejects non-addr-taken & fallible fns (trap 0x23)
    let (_, _, p_m1) = compile_src("ok_fn() uint: 1\nhidden() uint: 2\nmain() uint uses mem:\n p = ok_fn\n q = ((p as uint) + 1) as fn() uint\n q()\n").unwrap();
    assert_eq!(interp::run_opts(&p_m1, p_m1.main_fn.unwrap(), &[], true).trapped, Some(0x23));
    let (_, _, p_m1f) = compile_src("ok_fn() uint: 1\nbad() uint !e: 2\nmain() uint uses mem:\n _ = ok_fn\n q = 2 as fn() uint\n q()\n").unwrap();
    assert_eq!(interp::run_opts(&p_m1f, p_m1f.main_fn.unwrap(), &[], true).trapped, Some(0x23));

    // M2: interp guard page read/write traps 0x20
    let (_, _, p_m2r) = compile_src("main() uint uses mem: (0x40000000 as *uint)[0]\n").unwrap();
    assert_eq!(interp::run_opts(&p_m2r, p_m2r.main_fn.unwrap(), &[], true).trapped, Some(0x20));
    let (_, _, p_m2w) = compile_src("main() uint uses mem:\n (0x40000000 as *uint)[0] = 1\n 0\n").unwrap();
    assert_eq!(interp::run_opts(&p_m2w, p_m2w.main_fn.unwrap(), &[], true).trapped, Some(0x20));

    // M2: C9/C8 MIR sanity on safe distinct index
    let (_, _, p_ok) = compile_src("bump(i *uint) uint:\n *i = 2\n 2\nmain() uint:\n a uint[3] = [10, 20, 30]\n i = 1\n s = a[0..bump(&i)]\n s[0] + s[1] + i\n").unwrap();
    run_all_backends("a3_c9_ok", &p_ok, 32, None);

    // M3: cpu_count requires io (rejected under --freestanding)
    err(&dir, "m3_io.qq", "f() uint: cpu_count()\n", "E105");
    let fs = CheckOpts { freestanding: true, ..Default::default() };
    let (fok, fj) = check_dir_json(&dir, &dir.write("m3_fs.qq", "f() uint uses io: cpu_count()\n"), fs);
    assert!(!fok && fj.contains("E135"), "m3_fs: {fj}");
}
