mod common;

use common::{TempDir, check_dir_json, check_src_json, compile_src, run_all_backends, write_trust_std};
use qq::check::CheckOpts;
use qq::cli::load_and_check_opts_std;
use qq::interp;
use std::process::Command;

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

fn write_ext_std(dir: &TempDir) {
    write_trust_std(dir);
    let sync = format!("{}\nstruct Mutex:\n h uint\nstruct Cond:\n h uint\nstruct Thread:\n h uint\nstruct WaitGroup:\n n uint\nstruct Atomic:\n v uint\nstruct SpinLock:\n state uint\n", common::MINI_SYNC);
    dir.write("std/sync.qq", &sync);
    dir.write("std/net.qq", "struct TcpStream:\n fd int\nstruct TcpListener:\n fd int\nstruct UdpSocket:\n fd int\nstruct Poller:\n fd int\n");
    dir.write("std/http.qq", "import std/str\nstruct Req:\n method str\n path str\n raw str.Buf\nstruct Resp:\n status uint\n raw str.Buf\n");
}

#[test]
fn review_1_to_11_str_opt_catch_enum_std_const_mono() {
    let dir = TempDir::new("a4_1_11");
    write_ext_std(&dir);

    // #1: Expr::Str must not adopt `bytes` outside trust/uses mem
    err(&dir, "s1_decl.qq", "f():\n b bytes = \"abc\"\n _ = b\n", "E116");
    err(&dir, "s1_arg.qq", "g(b bytes): _ = b\nf(): g(\"abc\")\n", "E116");
    ok(&dir, "s1_mem.qq", "f() uses mem:\n b bytes = \"abc\"\n _ = b\n");

    // #2: Multi-layer `? ?[]byte` const array rejection
    err(&dir, "s2_opt2.qq", "const K byte[4] = [1, 2, 3, 4]\nf():\n x ? ?[]byte = K\n _ = x\n", "E114");

    // #3: Inferred-return const array merged with bytes
    err(&dir, "s3_kb.qq", "const K byte[4] = [1, 2, 3, 4]\n_f(c bool, b bytes):\n if c: return K\n return b\n", "E114");
    err(&dir, "s3_bk.qq", "const K byte[4] = [1, 2, 3, 4]\n_f(c bool, b bytes):\n if c: return b\n return K\n", "E114");
    err(&dir, "s3_tail.qq", "const K byte[4] = [1, 2, 3, 4]\n_f(c bool, b bytes):\n if c: return b\n K\n", "E114");
    ok(&dir, "s3_str.qq", "const K byte[4] = [65, 66, 67, 68]\n_f(c bool):\n if c: return K\n \"hi\"\n");

    // #4 & #5: Discarded & nested Expr::Catch (non-scalar value, void arm) compiles and runs cleanly
    let (_, _, pc) = compile_src("\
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
").unwrap();
    assert_eq!(interp::run_opts(&pc, pc.main_fn.unwrap(), &[], true).value, 30);

    // #6: int -> fieldless Enum requires MEM; Enum -> int and Enum -> Enum stay safe
    err(&dir, "s6_ic.qq", "enum C: a, b\nf(): _ = 99 as C\n", "E105");
    err(&dir, "s6_cc2.qq", "enum A: x\nenum B: y\nf(): _ = A.x as B\n", "E105");
    ok(&dir, "s6_ok.qq", "enum C: a, b\nf() uint:\n c = C.a as C\n (c as uint)\n");

    // #7: Additional foreign std invariant structs (sync + net)
    err(&dir, "s7_wg.qq", "import std/sync\nf(w *sync.WaitGroup): w.n = 1\n", "E105");
    err(&dir, "s7_at.qq", "import std/sync\nf(a *sync.Atomic): a.v = 1\n", "E105");
    err(&dir, "s7_sl.qq", "import std/sync\nf(s *sync.SpinLock): s.state = 1\n", "E105");
    err(&dir, "s7_ts.qq", "import std/net\nf(t *net.TcpStream): t.fd = 1\n", "E105");
    err(&dir, "s7_tl.qq", "import std/net\nf(t *net.TcpListener): t.fd = 1\n", "E105");
    err(&dir, "s7_pl.qq", "import std/net\nf(p *net.Poller): p.fd = 1\n", "E105");

    // #8: Empty literals for sync.{Mutex, Cond, Thread} require MEM
    err(&dir, "s8_m.qq", "import std/sync\nf(): _ = sync.Mutex{}\n", "E105");
    err(&dir, "s8_c.qq", "import std/sync\nf(): _ = sync.Cond{}\n", "E105");
    err(&dir, "s8_t.qq", "import std/sync\nf(): _ = sync.Thread{}\n", "E105");

    // #9: Scalar const rejects non-scalar & payload enum variants
    err(&dir, "s9_st.qq", "struct S: x uint\nconst X S = 0\n", "E116");
    err(&dir, "s9_cs.qq", "struct S: x uint\nconst X = 0 as S\n", "E116");
    err(&dir, "s9_te.qq", "enum E: a, b(uint)\nconst X = E.b\n", "E116");
    err(&dir, "s9_tu.qq", "enum E: a, b(uint)\nconst X = E.a\n", "E116");
    ok(&dir, "s9_fe.qq", "enum C: a, b\nconst X = C.b\n");

    // #10: eval_const unknown cast emits E102
    err(&dir, "s10_unk.qq", "const X = 1 as UnknownType\n", "E102");

    // #11: Generic fn sig errors keyed by instantiated FnId
    let j11 = check_src_json("g<T>(a T[200000000]): _ = a\nf():\n b byte[200000000]\n g(b)\n", CheckOpts::default());
    assert!(j11.is_empty(), "g<byte> should pass: {j11}");
    let j11b = check_src_json("g<T>(x T) uses mem:\n _ = x\n a T[200000000]\n _ = a\nh<T>(a T[200000000]): _ = a\nf():\n b byte[200000000]\n h(b)\n u uint[1]\n _ = u\n h<uint>(0 as uint[200000000])\n", CheckOpts::default());
    assert!(j11b.contains("E117"), "h<uint> should emit E117: {j11b}");
}

#[test]
fn review_12_to_19_safety_and_stack() {
    let dir = TempDir::new("a4_12_19");
    write_trust_std(&dir);

    // #12: Deref/call assign aliasing `*_gp(&v) = _grow(&v)`
    err(&dir, "s12_dp.qq", "\
import std/vec
gp(v *vec.Vec<uint>) *uint: &v[0]
grow(v *vec.Vec<uint>) uint uses alloc:
 v.push(9)
 1
f() uses alloc:
 use v = vec.new<uint>()
 v.push(0)
 *gp(&v) = grow(&v)
", "E132");

    // #13: contains_mut_ptr includes Ty::Iface
    err(&dir, "s13_if.qq", "\
iface I: go()
struct S: x uint
S.go(): x = 2
struct W: i I
run(w W): w.i.go()
f(out *S) uint:
 r = &out.x
 run(W{i=out})
 *r
", "E130");

    // #14: skip_e130 still visits Index.idx
    err(&dir, "s14_idx.qq", "\
import std/vec
struct Item: x uint
struct Outer: arr Item[2]
kill(v *vec.Vec<uint>) uint uses alloc:
 v.close()
 0
f() uint uses alloc:
 v = vec.new<uint>()
 o = Outer{arr=[Item{x=1}, Item{x=2}]}
 r = o.arr[kill(&v)].x
 _ = r
 v.len
", "E123");

    // #15: Local struct field store, UseBind on *S, sub-struct close
    err(&dir, "s15_sf.qq", "struct B: p *uint\nf() *uint:\n x = 1\n b = B{p=&x}\n _ = b\n &x\n", "E122");
    err(&dir, "s15_s2.qq", "\
struct Box: p *uint
wrap(a *uint, dummy *uint) *uint:
 b = Box{p=dummy}
 b.p = a
 b.p
f() *uint:
 x = 1
 y = 2
 _ = y
 wrap(&x, &y)
", "E122");
    err(&dir, "s15_use.qq", "\
import std/vec
f() uses alloc:
 v = vec.new<uint>()
 if true:
  use p = &v
  _ = p
 v.close()
", "E123");
    err(&dir, "s15_use_sum.qq", "\
import std/vec
drop_it(v *vec.Vec<uint>) uses alloc:
 use p = v
 _ = p
f() uses alloc:
 v = vec.new<uint>()
 drop_it(&v)
 v.close()
", "E123");
    err(&dir, "s15_sub.qq", "\
import std/vec
struct W: v vec.Vec<uint>
k(w *W) uses alloc: w.v.close()
f() uses alloc:
 w = W{v=vec.new<uint>()}
 k(&w)
 w.v.close()
", "E123");
    err(&dir, "s15_ig.qq", "iface S: put(p *uint) uses mem\nh(s S, p *uint) uses mem: s.put(p)\nf(s S) uses mem:\n x = 1\n h(s, &x)\n", "E122");
    err(&dir, "s15_fp.qq", "h(g fn(*uint), p *uint): g(p)\nf(g fn(*uint)):\n x = 1\n h(g, &x)\n", "E122");
    ok(&dir, "s15_ip.qq", "iface A: add(x uint) uint\nstruct C: b uint\nC.add(x uint) uint: b + x\napply(a A, x uint) uint: a.add(x)\nf() uint:\n c = C{b=1}\n apply(&c, 2)\n");

    // #16: Sibling aliasing through Cast (`?*uint`) & EnumConstruct
    err(&dir, "s16_opt.qq", "struct P: a ?*uint, b ?*uint\nf():\n x = 1\n _ = P{a=(&x as ?*uint) b=(&x as ?*uint)}\n", "E132");
    err(&dir, "s16_arr.qq", "f():\n x = 1\n _ = [(&x as ?*uint), (&x as ?*uint)]\n", "E132");
    ok(&dir, "s16_ro.qq", "struct P: a const *uint, b const *uint\nf():\n x = 1\n _ = P{a=(&x as const *uint) b=(&x as const *uint)}\n");
    err(&dir, "s16_en.qq", "enum E: pair(*uint, *uint)\nf():\n x = 1\n _ = E.pair(&x, &x)\n", "E132");

    // #17: trust arena `&s[0]` propagation & non-arena mutation inside `bad_take`
    let ph = "\
struct Pool:\n buf *byte\n used uint\n\
pnew() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }\n\
Pool.take(n uint) []byte uses alloc:\n trust arena:\n  out = buf[used..used + n]\n  used += n\n  out\n\
Pool.reset(): used = 0\n\
Pool.bad_take(n uint) []byte uses alloc:\n reset()\n take(n)\n\
Pool.close() uses alloc:\n trust:\n  if (buf as uint) != 0:\n   free(buf)\n   buf = 0 as *byte\n";
    err(&dir, "s17_ref.qq", &format!("{ph}f() byte uses alloc:\n use sp = pnew()\n s = sp.take(4)\n q = &s[0]\n sp.reset()\n *q\n"), "E130");
    err(&dir, "s17_refc.qq", &format!("{ph}f() byte uses alloc:\n sp = pnew()\n s = sp.take(4)\n q = &s[0]\n sp.close()\n *q\n"), "E130");
    err(&dir, "s17_bad.qq", &format!("{ph}f() uint uses alloc:\n use sp = pnew()\n a = sp.take(4)\n _ = sp.bad_take(4)\n a.len\n"), "E130");

    // #18: --stack-limit counts sret for <= 16B non-scalar returns
    let sl = |n| CheckOpts { stack_limit: Some(n), ..Default::default() };
    let sm = "struct Pair: a uint, b uint\nmk() Pair { Pair{a=1 b=2} }\nmain():\n _ = mk()\n _ = mk()\n _ = mk()\n _ = mk()\n";
    assert!(check_src_json(sm, sl(128)).contains("E136"), "expected E136 for <=16B srets: {}", check_src_json(sm, sl(128)));

    // #19: --stack-limit counts str/slice temps (16B each) & non-scalar IfExpr
    let st = "main():\n _ = \"a\"\n _ = \"b\"\n _ = \"c\"\n _ = \"d\"\n _ = \"e\"\n _ = \"f\"\n";
    assert!(check_src_json(st, sl(64)).contains("E136"), "expected E136 for str temps");
    let si = "struct Big: d byte[512]\nmain(c bool):\n a Big\n _ = if c { a } else { a }\n";
    assert!(check_src_json(si, sl(800)).contains("E136"), "expected E136 for non-scalar IfExpr temp");
}

#[test]
fn review_20_to_26_cli_interp_and_parser_depth() {
    // #20 & #22: symlinked qq.toml and escaping qq.toml report errors (non-zero)
    #[cfg(unix)]
    {
        let out = TempDir::new("a4_out");
        let real_toml = out.write("qq.toml", "name = \"ext\"\n");
        let p_sym = TempDir::new("a4_sym_toml");
        std::os::unix::fs::symlink(&real_toml, p_sym.0.join("qq.toml")).unwrap();
        let mf = p_sym.write("src/main.qq", "main(): _ = 0\n");
        assert!(load_and_check_opts_std(&[mf], CheckOpts::default(), None).is_err(), "symlinked qq.toml must error");

        let p_esc = TempDir::new("a4_esc_toml");
        p_esc.write("qq.toml", "name = \"esc\"\nentry = \"../evil.qq\"\n");
        let ef = p_esc.write("src/main.qq", "main(): _ = 0\n");
        assert!(load_and_check_opts_std(&[ef], CheckOpts::default(), None).is_err(), "escaping qq.toml entry must error");

        // #23: delegate_selfhost must NOT execute ./bin/qq from cwd
        let p_cwd = TempDir::new("a4_cwd_bin");
        let evil = p_cwd.write("bin/qq", "#!/bin/sh\necho PWNED\nexit 42\n");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&evil, std::fs::Permissions::from_mode(0o755)).unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_qq")).arg("fmt").arg("--help").current_dir(&p_cwd.0).output().unwrap();
        assert_ne!(o.status.code(), Some(42), "must not execute cwd/bin/qq: {}", String::from_utf8_lossy(&o.stdout));
    }

    // #24: rt_run_proc caps infinite stdout (`yes`) and traps 0x22
    #[cfg(unix)]
    {
        let (_, _, py) = compile_src("main() int uses io mem:\n a = \"yes\"\n ps uint[1] = [a.ptr as uint]\n ls uint[1] = [a.len]\n run_proc(&ps[0], &ls[0], 1)\n").unwrap();
        let r = interp::run_opts(&py, py.main_fn.unwrap(), &[], true);
        assert_eq!(r.trapped, Some(0x22), "expected 0x22 trap on yes, got {r:?}");
    }

    // #25: CallIndirect rejects has_sret mismatch (fn() Big vs fn(uint)) even when addr-taken
    let (_, _, ps) = compile_src("\
struct Big: a uint, b uint, c uint
mk() Big: Big{a=1 b=2 c=3}
main() uint uses mem:
 p = mk
 q = (p as uint) as fn(uint)
 q(0)
 0
").unwrap();
    assert_eq!(interp::run_opts(&ps, ps.main_fn.unwrap(), &[], true).trapped, Some(0x23));

    // #26: Parser nesting-depth cap (MAX_NEST = 512) rejects D=2048 cleanly with E020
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
fn convergence_spot_checks_and_arena_precision() {
    let dir = TempDir::new("a5_conv");
    write_ext_std(&dir);

    // #4: Expr::Try discard propagates into inner Expr::Catch (no 0x20 trap)
    let (_, _, pt) = compile_src("\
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
 a = run(1) !_: 99
 b = run(2) !_: 20
 c = run(0) !_: 99
 a * 100 + b * 10 + c
").unwrap();
    run_all_backends("a5_try_discard", &pt, 15 * 100 + 20 * 10 + 5, None);

    // #13: invalidate_target expands local Iface & struct-wrapped *T
    err(&dir, "i13_iface.qq", "import std/vec\nstruct Box: v vec.Vec<uint>\niface Pusher:\n bump()\n uses alloc\nBox.bump() uses alloc: v.push(1)\n_run(p Pusher) uses alloc: p.bump()\nf() uses alloc:\n b = Box{v=vec.new<uint>()}\n b.v.push(7)\n p Pusher = &b\n r = &b.v[0]\n _run(p)\n _ = *r\n b.v.close()\n", "E130");
    err(&dir, "i13_wrap.qq", "import std/vec\nstruct Box: v vec.Vec<uint>\nstruct W: p *Box\n_run(w W) uses alloc: w.p.v.push(1)\nf() uses alloc:\n b = Box{v=vec.new<uint>()}\n b.v.push(7)\n w = W{p=&b}\n r = &b.v[0]\n _run(w)\n _ = *r\n b.v.close()\n", "E130");
    err(&dir, "i13_param_iface.qq", "import std/vec\niface Pusher:\n go() uses alloc\nstruct B: v vec.Vec<uint>\nB.go() uses alloc: v.push(2)\nstruct W: p Pusher\nrun_w(w W) uses alloc: w.p.go()\nf2(b *B) uint uses alloc:\n w = W{p=b}\n r = &b.v[0]\n run_w(w)\n *r\n", "E130");

    // #7: http.Req / http.Resp foreign std invariant write requires MEM
    err(&dir, "i7_req.qq", "import std/http\nimport std/str\nf(r *http.Req): r.raw = str.buf_new()\n", "E105");
    err(&dir, "i7_resp.qq", "import std/http\nf(r *http.Resp): r.status = 200\n", "E105");
    ok(&dir, "i7_req_ok.qq", "import std/http\nf(r *http.Req) str: r.path\n");

    // #8: uninit DeclVar & empty net.*{} require MEM (allowed in trust)
    for (n, decl) in [("u_m", "m sync.Mutex\n _ = m"), ("u_ts", "s net.TcpStream\n _ = s"), ("u_tl", "l net.TcpListener\n _ = l"), ("u_us", "u net.UdpSocket\n _ = u"), ("u_pl", "p net.Poller\n _ = p"), ("e_ts", "_ = net.TcpStream{}"), ("e_tl", "_ = net.TcpListener{}"), ("e_us", "_ = net.UdpSocket{}"), ("e_pl", "_ = net.Poller{}")] {
        err(&dir, &format!("i8_{n}.qq"), &format!("import std/sync\nimport std/net\nf():\n {decl}\n"), "E105");
    }
    ok(&dir, "i8_trust.qq", "import std/net\nimport std/sync\nf():\n trust:\n  m sync.Mutex\n  s = net.TcpStream{}\n  _ = m; _ = s\n");

    // #19: stack-limit counts Opt coercion & `none` temp
    let st_a = "struct B: d byte[4096]\nmain() byte:\n a = B{}\n o ?B = none\n x = o ?? a\n x.d[0]\n";
    let opt22 = CheckOpts { stack_limit: Some(22000), ..Default::default() };
    assert!(check_src_json(st_a, opt22).contains("E136"), "coalesce none temp must exceed 22000");
    let st_b = "struct B: d byte[4096]\n_f(o ?B): _ = o\nmain():\n a = B{}\n _f(a); _f(a); _f(a)\n";
    let opt18 = CheckOpts { stack_limit: Some(18000), ..Default::default() };
    assert!(check_src_json(st_b, opt18).contains("E136"), "3x opt arg coerce must exceed 18000");

    // #6: lower_assign_qq evaluates pure-RHS target only once
    let (_, _, pq) = compile_src("\
mut g_cnt uint = 0
mut g_slot ?uint = none
_idx() *?uint uses mem:
 g_cnt++
 &g_slot
main() uint uses mem:
 *_idx() ??= 42
 *_idx() ??= 99
 v = g_slot ?? 0
 g_cnt * 100 + v
").unwrap();
    run_all_backends("a5_qq_once", &pq, 242, None);

    // #7: UseBind on non-closing *uint compiles cleanly
    ok(&dir, "i7_use_ptr.qq", "f() uint:\n x = 7\n if true:\n  use p = &x\n  _ = p\n x\n");

    // arena_mut precision & adversarial Pool cases
    let pool_hdr = "\
import std/vec
struct Pool:
 chunks vec.Vec<*byte>
 cur *byte
 used uint
struct Ctx:
 sp Pool
 n uint
pool_new() Pool:
 trust { Pool{chunks=vec.new<*byte>() cur=0 as *byte used=0} }
Pool.take(k uint) str uses alloc:
 trust arena:
  p = alloc(k + 1)
  chunks.push(p)
  cur = p
  used += k
  cur[0..k] as str
Pool.reset() uses alloc:
 for i..chunks.len:
  p = chunks[i]; trust { free(p) }
 trust { chunks.len = 0 }
 used = 0
Pool.close() uses alloc:
 reset()
 chunks.close()
bump_n(c *Ctx): c.n++
use_both(c *Ctx, s str) uint:
 c.n += s.len
 c.n
reset_p(a *Pool) uses alloc: a.reset()
take_both(s str, a *Pool) uint uses alloc:
 n = s.len
 a.reset()
 n
";
    ok(&dir, "ar_sib.qq", &format!("{pool_hdr}f() uint uses alloc:\n c = Ctx{{sp=pool_new() n=0}}\n s = c.sp.take(2)\n bump_n(&c)\n r = use_both(&c, s)\n c.sp.close()\n r\n"));
    err(&dir, "ar_reset.qq", &format!("{pool_hdr}f() uint uses alloc:\n a = pool_new()\n s = a.take(2)\n a.reset()\n r = s.len\n a.close()\n r\n"), "E130");
    err(&dir, "ar_clear.qq", &format!("{pool_hdr}f() uint uses alloc mem:\n a = pool_new()\n s = a.take(2)\n a.chunks.len = 0\n r = s.len\n a.close()\n r\n"), "E130");
    err(&dir, "ar_helper.qq", &format!("{pool_hdr}f() uint uses alloc:\n a = pool_new()\n s = a.take(2)\n reset_p(&a)\n r = s.len\n a.close()\n r\n"), "E130");
    err(&dir, "ar_field_ptr.qq", &format!("{pool_hdr}f() uint uses alloc:\n a = pool_new()\n s = a.take(2)\n p = &a.used\n *p = 0\n r = s.len\n a.close()\n r\n"), "E130");
    err(&dir, "ar_both.qq", &format!("{pool_hdr}f() uint uses alloc:\n a = pool_new()\n s = a.take(2)\n r = take_both(s, &a)\n a.close()\n r\n"), "E132");
    err(&dir, "ar_fnptr.qq", &format!("{pool_hdr}f() uint uses alloc:\n a = pool_new()\n s = a.take(2)\n fp = reset_p\n fp(&a)\n r = s.len\n a.close()\n r\n"), "E130");

    // Close-then-overwrite & partial-path close & free
    ok(&dir, "cl_deref.qq", "import std/vec\nf(e *vec.Vec<uint>) uint uses alloc:\n e.close()\n *e = vec.new<uint>()\n e.len\n");
    ok(&dir, "cl_field.qq", "import std/vec\nstruct H: v vec.Vec<uint>\nf(h *H) uint uses alloc:\n h.v.close()\n h.v = vec.new<uint>()\n h.v.len\n");
    ok(&dir, "cl_memcpy.qq", "import std/vec\nf(dst *vec.Vec<uint>, src *vec.Vec<uint>) uses alloc:\n dst.close()\n trust { memcpy(dst as *byte, src as const *byte, 24) }\n _ = dst.len\n");
    err(&dir, "cl_free.qq", "f() uses alloc mem:\n p = alloc(8)\n free(p)\n *p = 1 as byte\n", "E123");
    err(&dir, "cl_part.qq", "import std/vec\n_maybe(e *vec.Vec<uint>, c bool) uses alloc:\n if c:\n  e.close()\n  return\n e.close()\n *e = vec.new<uint>()\nf(c bool) uint uses alloc:\n v = vec.new<uint>()\n _maybe(&v, c)\n v.len\n", "E123");
    err(&dir, "cl_addr_flow.qq", "import std/vec\n_first(v *vec.Vec<uint>) *uint: &v[0]\nf() uint uses alloc:\n v = vec.new<uint>()\n v.push(1)\n r = _first(&v)\n v.push(2)\n x = *r\n v.close()\n x\n", "E130");
    err(&dir, "cl_sub_meth.qq", "struct Sub: x uint\nSub.rx() *uint: &x\nstruct Out: s Sub\n_get(o *Out) *uint: o.s.rx()\nf() uint:\n o = Out{s=Sub{x=1}}\n r = _get(&o)\n o.s.x = 2\n *r\n", "E130");
    ok(&dir, "cl_vec_str.qq", "import std/vec\nf(s str) uint uses alloc:\n v = vec.new<str>()\n r = &s\n v.push(s)\n v.push(\"b\")\n x = (*r).len\n v.close()\n x\n");
}

#[test]
fn poly_recursion_mono_limit_e020() {
    for (tag, src) in [
        ("direct_fn", "f<T>(x T) T: f<*T>(&x)\ng(): _ = f<uint>(1)\n"),
        ("inferred_fn", "f<T>(x T) T: f(&x)\ng(): _ = f(1)\n"),
        ("mutual_fn", "a<T>(x T) T: b<*T>(&x)\nb<T>(x T) T: a<*T>(&x)\ng(): _ = a<uint>(1)\n"),
        ("struct_rec", "struct S<T>: p ?*S<*T>\ng():\n s ?*S<uint> = none\n _ = s\n"),
        ("enum_rec", "enum E<T>: A(?*E<*T>), B\ng():\n e ?*E<uint> = none\n _ = e\n"),
        ("method_rec", "struct Box<T>: v T\nBox<T>.go<U>(x U): go<*U>(&x)\ng():\n b = Box<uint>{v=1}\n b.go<uint>(1)\n"),
        ("pair_exp", "struct P<A, B>: a A, b B\nf<T>(x T): f<P<T, T>>(P<T, T>{a=x b=x})\ng(): f<uint>(1)\n"),
    ] {
        let t0 = std::time::Instant::now();
        let j = check_src_json(src, CheckOpts::default());
        let dt = t0.elapsed();
        assert!(j.contains("E020") && j.contains("monomorphization depth limit"), "{tag}: expected E020, got {j}");
        assert!(dt.as_millis() < 250, "{tag}: too slow ({dt:?})");
    }
    assert!(check_src_json("f<T>(n uint, x T) T: if n == 0: x else: f<T>(n - 1, x)\ng() uint: f<uint>(5, 1)\n", CheckOpts::default()).is_empty());
}
