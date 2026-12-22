use crate::common::{self, TempDir, check_dir_json};
use qq::check::CheckOpts;

#[test]
fn close_and_shadowing() {
    let dir = TempDir::with_std();
    // UAF / double-close / shadowing
    dir.rejects("mv_fld", "import std/vec\nstruct W: v Vec<uint>\nf(w *W) uses alloc:\n x = w.v\n x.close()\n", "E123");
    dir.rejects("cl_fld", "import std/vec\nstruct W: v Vec<uint>\nf() uses alloc:\n w = W{v=vec.new<uint>()}\n w.v.close()\n w.v.close()\n", "E123");
    dir.rejects(
        "cl_ptr",
        "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n p = &v\n p.close()\n v.close()\n",
        "E123",
    );
    dir.rejects("cl_hlp", "import std/vec\nkill(v *vec.Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n v = vec.new<uint>()\n kill(&v)\n kill(&v)\n", "E123");
    dir.rejects(
        "opt_mv",
        "import std/vec\nf(o ?vec.Vec<uint>) uses alloc:\n if v = o: v.close()\n if v2 = o: v2.close()\n",
        "E123",
    );
    dir.rejects("for_mv", "import std/vec\nf(a vec.Vec<uint>[2]):\n for x in a: _ = x.len\n", "E123");
    dir.rejects("shad", "import std/vec\nf(c bool) uses alloc:\n v = vec.new<uint>()\n v.close()\n if c:\n  v uint = 1\n  _ = v\n v.push(1)\n", "E123");
    dir.rejects(
        "def_if",
        "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n defer:\n  if true: v.close()\n v.close()\n",
        "E123",
    );
    dir.rejects("use_re", "import std/vec\nf() uses alloc:\n use v = vec.new<uint>()\n v = vec.new<uint>()\n", "E123");
    dir.rejects("cat_cl", "import std/vec\ng() uint!e: fail e\nf() uses alloc:\n v = vec.new<uint>()\n _ = g() catch { _: if true { v.close(); 0 } else { 0 } }\n v.push(1)\n", "E123");
}

#[test]
fn recursive_channel_elements() {
    let dir = TempDir::with_std();
    // recursive Chan Send
    dir.rejects("ch_p", "import std/sync\nf(c *sync.Chan<*int>): _ = c\n", "E134");
    dir.rejects("ch_o", "import std/sync\nf(c ?sync.Chan<*int>): _ = c\n", "E134");
    dir.rejects("ch_s", "import std/sync\nstruct W: c sync.Chan<*int>\nf(w W): _ = w\n", "E134");
}

#[test]
fn foreign_fields() {
    let dir = TempDir::with_std();
    // Foreign is_std struct invariant fields & opaque sync handles
    dir.rejects("vl", "import std/vec\nf(v *vec.Vec<uint>): v.len = 100\n", "E105");
    dir.rejects("vc", "import std/vec\nf(v *vec.Vec<uint>): v.cap = 100\n", "E105");
    dir.rejects("va", "import std/vec\nf(v *vec.Vec<uint>): _ = &v.len\n", "E105");
    dir.rejects("vt", "import std/vec\nf() uses alloc: _ = vec.Vec<uint>{len=100}\n", "E105");
    dir.rejects("bl", "import std/str\nstruct W: buf str.Buf\nf(w *W): w.buf.len = 8\n", "E105");
    dir.rejects("ml", "import std/sync\nf(): _ = sync.Mutex{h=1}\n", "E105");
    dir.rejects("mw", "import std/sync\nf(m *sync.Mutex): m.h = 1\n", "E105");
    dir.rejects("wi", "import std/vec\nf(v *vec.Vec<uint>):\n with v\n len = 10\n", "E105");
    dir.accepts(
        "ok",
        "import std/vec\nimport std/str\nf(v *vec.Vec<uint>) uint uses alloc:\n _ = vec.Vec<uint>{}\n _ = str.Buf{}\n v.len\n",
    );
}

#[test]
fn close_and_alias() {
    let dir = TempDir::with_std();
    dir.rejects("wr", "import std/vec\nstruct W: v *vec.Vec<uint>\ndrop_w(w W) uses alloc: w.v.close()\nf() uint uses alloc:\n v = vec.new<uint>()\n drop_w(W{v=&v})\n v.len\n", "E123");
    dir.accepts("fp", "import std/vec\nnoop(v *vec.Vec<uint>): _ = v.len\nf() uint uses alloc:\n v = vec.new<uint>()\n fp = noop\n fp(&v)\n v.len\n");
    dir.rejects(
        "unknown_fp",
        "import std/vec\nf(fp fn(*vec.Vec<uint>)) uint uses alloc:\n v=vec.new<uint>()\n fp(&v)\n v.len\n",
        "E123",
    );
    dir.rejects("df", "import std/vec\nstruct H: v vec.Vec<uint>\nf() uses alloc:\n h = H{v=vec.new<uint>()}\n defer h.v.close()\n h.v.close()\n", "E123");

    dir.rejects("rc", "struct S: x uint\nS.add(o *S): x += o.x\nf(c bool):\n a = S{x=1}\n b = S{x=2}\n (if c { &a } else { &b }).add(&a)\n", "E132");
    dir.rejects(
        "ga",
        "mut G uint\nsw(a *uint, b *uint): *a = *b\nf() uses state:\n p = &G\n q = &G\n sw(p, q)\n",
        "E132",
    );
    dir.rejects("tr", "take(a *uint, b uint): *a = b\nf():\n x = 1\n take(&x, trust { x = 2; 1 })\n", "E132");
}

#[test]
fn synchronization_and_network_handles() {
    let dir = TempDir::with_handles("struct WaitGroup: n uint\nstruct Atomic: v uint\nstruct SpinLock: state uint\n");
    // Additional foreign std invariant structs (sync + net)
    dir.rejects("wg", "import std/sync\nf(w *sync.WaitGroup): w.n = 1\n", "E105");
    dir.rejects("at", "import std/sync\nf(a *sync.Atomic): a.v = 1\n", "E105");
    dir.rejects("sl", "import std/sync\nf(s *sync.SpinLock): s.state = 1\n", "E105");
    dir.rejects("ts", "import std/net\nf(t *net.TcpStream): t.fd = 1\n", "E105");
    dir.rejects("tl", "import std/net\nf(t *net.TcpListener): t.fd = 1\n", "E105");
    dir.rejects("pl", "import std/net\nf(p *net.Poller): p.fd = 1\n", "E105");

    // Empty literals for sync.{Mutex, Cond, Thread} require MEM
    dir.rejects("m", "import std/sync\nf(): _ = sync.Mutex{}\n", "E105");
    dir.rejects("c", "import std/sync\nf(): _ = sync.Cond{}\n", "E105");
    dir.rejects("t", "import std/sync\nf(): _ = sync.Thread{}\n", "E105");
}

#[test]
fn local_and_nested_closes() {
    let dir = TempDir::with_std();
    // Local struct field store, UseBind on *S, sub-struct close
    dir.rejects("sf", "struct B: p *uint\nf() *uint:\n x = 1\n b = B{p=&x}\n _ = b\n &x\n", "E122");
    dir.rejects(
        "s2",
        "\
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
",
        "E122",
    );
    dir.rejects(
        "use",
        "\
import std/vec
f() uses alloc:
 v = vec.new<uint>()
 if true:
  use p = &v
  _ = p
 v.close()
",
        "E123",
    );
    dir.rejects(
        "use_sum",
        "\
import std/vec
drop_it(v *vec.Vec<uint>) uses alloc:
 use p = v
 _ = p
f() uses alloc:
 v = vec.new<uint>()
 drop_it(&v)
 v.close()
",
        "E123",
    );
    dir.rejects(
        "sub",
        "\
import std/vec
struct W: v vec.Vec<uint>
k(w *W) uses alloc: w.v.close()
f() uses alloc:
 w = W{v=vec.new<uint>()}
 k(&w)
 w.v.close()
",
        "E123",
    );
    dir.rejects(
        "ig",
        "iface S: put(p *uint) uses mem\nh(s S, p *uint) uses mem: s.put(p)\nf(s S) uses mem:\n x = 1\n h(s, &x)\n",
        "E122",
    );
    dir.rejects(
        "ig_state",
        "iface S: put(p *uint) uses state\nh(s S, p *uint) uses state: s.put(p)\nf(s S) uses state:\n x = 1\n h(s, &x)\n",
        "E122",
    );
    dir.rejects("fp", "h(g fn(*uint), p *uint): g(p)\nf(g fn(*uint)):\n x = 1\n h(g, &x)\n", "E122");
    dir.accepts("ip", "iface A: add(x uint) uint\nstruct C: b uint\nC.add(x uint) uint: b + x\napply(a A, x uint) uint: a.add(x)\nf() uint:\n c = C{b=1}\n apply(&c, 2)\n");

    // Sibling aliasing through Cast (`?*uint`) & EnumConstruct
    dir.rejects(
        "opt",
        "struct P: a ?*uint, b ?*uint\nf():\n x = 1\n _ = P{a=(&x as ?*uint) b=(&x as ?*uint)}\n",
        "E132",
    );
    dir.rejects("arr", "f():\n x = 1\n _ = [(&x as ?*uint), (&x as ?*uint)]\n", "E132");
    dir.accepts(
        "ro",
        "struct P: a const *uint, b const *uint\nf():\n x = 1\n _ = P{a=(&x as const *uint) b=(&x as const *uint)}\n",
    );
    dir.rejects("en", "enum E: pair(*uint, *uint)\nf():\n x = 1\n _ = E.pair(&x, &x)\n", "E132");
}

#[test]
fn http_and_network_handles() {
    let dir = TempDir::with_handles("");
    dir.write("std/http.qq", "import std/str\nstruct Req: method str, path str, raw str.Buf\nstruct Resp: status uint, raw str.Buf\n");
    // http.Req / http.Resp foreign std invariant write requires MEM
    dir.rejects("req", "import std/http\nimport std/str\nf(r *http.Req): r.raw = str.buf_new()\n", "E105");
    dir.rejects("resp", "import std/http\nf(r *http.Resp): r.status = 200\n", "E105");
    dir.accepts("req_ok", "import std/http\nf(r *http.Req) str: r.path\n");

    // uninit DeclVar & empty net.*{} require MEM (allowed in trust)
    for (n, decl) in [
        ("u_m", "m sync.Mutex\n _ = m"),
        ("u_ts", "s net.TcpStream\n _ = s"),
        ("u_tl", "l net.TcpListener\n _ = l"),
        ("u_us", "u net.UdpSocket\n _ = u"),
        ("u_pl", "p net.Poller\n _ = p"),
        ("e_ts", "_ = net.TcpStream{}"),
        ("e_tl", "_ = net.TcpListener{}"),
        ("e_us", "_ = net.UdpSocket{}"),
        ("e_pl", "_ = net.Poller{}"),
    ] {
        dir.rejects(&format!("i8_{n}.qq"), &format!("import std/sync\nimport std/net\nf():\n {decl}\n"), "E105");
    }
    dir.accepts(
        "trust",
        "import std/net\nimport std/sync\nf():\n trust:\n  m sync.Mutex\n  s = net.TcpStream{}\n  _ = m; _ = s\n",
    );
}

#[test]
fn non_owning_use() {
    let dir = TempDir::with_std();
    // UseBind on non-closing *uint compiles cleanly
    dir.accepts("use_ptr", "f() uint:\n x = 7\n if true:\n  use p = &x\n  _ = p\n x\n");
}

#[test]
fn conditional_closes() {
    let dir = TempDir::with_std();
    // Close-then-overwrite & partial-path close & free
    dir.accepts(
        "cl_deref",
        "import std/vec\nf(e *vec.Vec<uint>) uint uses alloc:\n e.close()\n *e = vec.new<uint>()\n e.len\n",
    );
    dir.accepts("cl_field", "import std/vec\nstruct H: v vec.Vec<uint>\nf(h *H) uint uses alloc:\n h.v.close()\n h.v = vec.new<uint>()\n h.v.len\n");
    dir.accepts("cl_memcpy", "import std/vec\nf(dst *vec.Vec<uint>, src *vec.Vec<uint>) uses alloc:\n dst.close()\n trust { memcpy(dst as *byte, src as const *byte, 24) }\n _ = dst.len\n");
    dir.rejects("cl_free", "f() uses alloc mem:\n p = alloc(8)\n free(p)\n *p = 1 as byte\n", "E123");
    dir.rejects("cl_part", "import std/vec\n_maybe(e *vec.Vec<uint>, c bool) uses alloc:\n if c:\n  e.close()\n  return\n e.close()\n *e = vec.new<uint>()\nf(c bool) uint uses alloc:\n v = vec.new<uint>()\n _maybe(&v, c)\n v.len\n", "E123");
    dir.rejects("cl_addr_flow", "import std/vec\n_first(v *vec.Vec<uint>) *uint: &v[0]\nf() uint uses alloc:\n v = vec.new<uint>()\n v.push(1)\n r = _first(&v)\n v.push(2)\n x = *r\n v.close()\n x\n", "E130");
    dir.rejects("cl_sub_meth", "struct Sub: x uint\nSub.rx() *uint: &x\nstruct Out: s Sub\n_get(o *Out) *uint: o.s.rx()\nf() uint:\n o = Out{s=Sub{x=1}}\n r = _get(&o)\n o.s.x = 2\n *r\n", "E130");
    dir.accepts("cl_vec_str", "import std/vec\nf(s str) uint uses alloc:\n v = vec.new<str>()\n r = &s\n v.push(s)\n v.push(\"b\")\n x = (*r).len\n v.close()\n x\n");
}

const NESTED_WAIT_GROUP: &str = "Mutex.lock() uses sync: _ = h\nstruct WaitGroup: mu Mutex, cv Cond, n uint\n";

#[test]
fn foreign_fields_and_methods() {
    let dir = TempDir::with_handles(NESTED_WAIT_GROUP);
    dir.write("std/regex.qq", "import std/vec\nstruct Regex: ops vec.Vec<uint>\n");
    dir.write("std/http.qq", "import std/str\nimport std/vec\nstruct Resp: status uint, raw str.Buf, headers vec.Vec<str>\n");
    // regex.Regex is a foreign std invariant struct
    dir.rejects("re_lit", "import std/regex\nimport std/vec\nf(): _ = regex.Regex{ops=vec.new<uint>()}\n", "E105");
    dir.rejects("re_mut", "import std/regex\nf(r *regex.Regex): r.ops.len = 9\n", "E105");

    // method call on field of foreign std invariant struct: mutating/mut-ret/handle-effect -> E105, read-only -> ok
    dir.rejects("hdr", "import std/http\nf(r *http.Resp) uses alloc: r.headers.push(\"x\")\n", "E105");
    dir.rejects("hdr_sl", "import std/http\nf(r *http.Resp) []str: r.headers.as_slice()\n", "E105");
    dir.rejects("hdr_cl", "import std/http\nf(r *http.Resp) uses alloc: r.raw.close()\n", "E105");
    dir.rejects("wg", "import std/sync\nf(wg *sync.WaitGroup) uses sync: wg.mu.lock()\n", "E105");
    dir.accepts("ro_std_field", "import std/http\nf(r const *http.Resp) str: r.raw.as_str()\n");
    dir.accepts("buf_ok", "import std/str\nstruct Wrap: b str.Buf\nf() uses alloc:\n b = str.buf_new(); b.push(\"a\"); b.close()\n w = Wrap{b=str.buf_new()}; w.b.push(\"b\"); drop_val(&w)\n");
}

#[test]
fn invalidation_location() {
    let src = "f(flag bool):\n x=1\n y=2\n p=if flag: &x else: &y\n if flag:\n  x=3\n else:\n  y=4\n x=5\n _=*p\n";
    let json = common::check_src_json(src, CheckOpts::default());
    assert!(json.contains(r#""code":"E130","file":"test.qq","line":10,"col":5"#), "{json}");
    assert!(json.contains("use of 'p' invalidated by mutation of 'x'"), "{json}");
    assert!(json.contains(r#""mutation":{"file":"test.qq","line":6,"col":3}"#), "{json}");
    assert!(json.contains(r#""binding":{"file":"test.qq","line":4,"col":2}"#), "{json}");
}

#[test]
fn deferred_cleanup() {
    let dir = TempDir::with_std();
    // defer executed LIFO at block exit / return / tail return / break / continue
    dir.rejects(
        "ret_tail",
        "import std/vec\nbad(v *vec.Vec<uint>) []uint uses alloc:\n s = v.as_slice()\n defer: v.close()\n s\n",
        "E130",
    );
    dir.rejects(
        "ret_exp",
        "import std/vec\nbad(v *vec.Vec<uint>) []uint uses alloc:\n s = v.as_slice()\n defer: v.close()\n return s\n",
        "E130",
    );
    dir.rejects(
        "ret_ptr",
        "import std/vec\nbad(v *vec.Vec<uint>) *vec.Vec<uint> uses alloc:\n defer: v.close()\n v\n",
        "E123",
    );
    dir.rejects(
        "ret_push",
        "import std/vec\nbad(v *vec.Vec<uint>) []uint uses alloc:\n defer: v.push(1)\n v.as_slice()\n",
        "E130",
    );
    dir.accepts(
        "ret_len",
        "import std/vec\ngood(v *vec.Vec<uint>) uint uses alloc:\n s = v.as_slice()\n defer: v.close()\n s.len\n",
    );
    dir.rejects(
        "blk_close",
        "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n if true:\n  defer: v.close()\n v.close()\n",
        "E123",
    );
    dir.accepts("blk_ret_ok", "import std/vec\nf(c bool) uses alloc:\n v = vec.new<uint>()\n if c:\n  defer: v.close()\n  return\n v.close()\n");
    dir.rejects(
        "use_after",
        "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n defer: v.push(1)\n v.close()\n",
        "E123",
    );
    dir.rejects("drop_fn", "import std/vec\ndrop_v(v *vec.Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n v = vec.new<uint>()\n defer: drop_v(&v)\n v.close()\n", "E123");
    dir.rejects(
        "lifo",
        "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n defer: _ = v.len\n defer: v.close()\n",
        "E123",
    );
    dir.rejects("arena", "struct A: p *byte\nmk() A uses alloc: trust { A{p=alloc(16)} }\nA.dup() str uses alloc: trust arena { p[0..4] as str }\nA.close() uses alloc: trust { free(p) }\nf() byte uses alloc:\n a = mk()\n s = a.dup()\n if true:\n  defer: a.close()\n s[0]\n", "E130");
    dir.rejects("brk", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  defer: v.close()\n  break\n v.close()\n", "E123");
    dir.rejects(
        "cont",
        "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  defer: v.close()\n  continue\n",
        "E123",
    );
    dir.accepts("loop_local_ok", "import std/vec\nf() uses alloc:\n for i..2:\n  _ = i\n  v = vec.new<uint>()\n  defer: v.close()\n  if i == 0: continue\n");

    // leak warning: defer drop_v suppresses E131
    let p_lk = dir.write("c3_leak_ok.qq", "import std/vec\ndrop_v(v *vec.Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n v = vec.new<uint>()\n defer: drop_v(&v)\n");
    let (lp, lj) = check_dir_json(&dir, &p_lk, CheckOpts { warn_leaks: true, ..Default::default() });
    assert!(lp && !lj.contains("E131"), "defer drop_v should suppress E131: {lj}");
}

#[test]
fn omitted_fields() {
    let dir = TempDir::with_handles(NESTED_WAIT_GROUP);
    dir.write("std/async.qq", "import std/net\nstruct Runtime: poller net.Poller\n");
    // recursive no_empty on struct literals (omitted fields) & uninitialized globals
    for (n, src) in [
        ("c4_w.qq", "import std/net\nstruct W: ln net.TcpListener\nf(): _ = W{}\n"),
        ("c4_part.qq", "import std/net\nstruct W: x uint, ln net.TcpListener\nf(): _ = W{x=1}\n"),
        ("c4_nest.qq", "import std/net\nstruct W: ln net.TcpListener\nstruct W2: w W\nf(): _ = W2{}\n"),
        ("c4_arr.qq", "import std/sync\nstruct W: ms sync.Mutex[2]\nf(): _ = W{}\n"),
        ("c4_enum.qq", "import std/net\nenum E: A(net.TcpListener), B\nstruct W: e E\nf(): _ = W{}\n"),
        ("c4_wg.qq", "import std/sync\nf(): _ = sync.WaitGroup{}\n"),
        ("c4_rt.qq", "import std/async\nf(): _ = async.Runtime{}\n"),
        ("c4_gw.qq", "import std/net\nstruct W: ln net.TcpListener\nmut g W = W{}\nf(): _ = 0\n"),
        ("c4_gum.qq", "import std/sync\nmut g sync.Mutex\nf(): _ = 0\n"),
        ("c4_gul.qq", "import std/net\nmut g net.TcpListener\nf(): _ = 0\n"),
        ("c4_guw.qq", "import std/net\nstruct W: ln net.TcpListener\nmut g W\nf(): _ = 0\n"),
    ] {
        dir.rejects(n, src, "E105");
    }
    dir.accepts(
        "given_ok",
        "import std/net\nstruct W: x uint, ln net.TcpListener\nf(ln net.TcpListener): _ = W{x=1 ln=ln}\n",
    );
}

#[test]
fn use_captures_target() {
    let dir = TempDir::with_std();
    // use p = q snapshots target at entry & runs on break/continue
    dir.rejects("snap", "import std/vec\nf() uses alloc:\n v1 = vec.new<uint>()\n v2 = vec.new<uint>()\n q = &v1\n if true:\n  use p = q\n  _ = p\n  q = &v2\n _ = v2.len\n v1.close()\n v2.close()\n", "E123");
    dir.accepts("snap_ok", "import std/vec\nf() uses alloc:\n v1 = vec.new<uint>()\n v2 = vec.new<uint>()\n q = &v1\n if true:\n  use p = q\n  _ = p\n  q = &v2\n _ = v2.len\n v2.close()\n");
    dir.rejects("brk", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  use p = &v\n  _ = p\n  break\n v.close()\n", "E123");
    dir.rejects("cont", "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  use p = &v\n  _ = p\n  continue\n", "E123");
    dir.rejects("guard_brk", "import std/vec\nf(c bool) uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  use p = &v\n  _ = p\n  c else break\n v.close()\n", "E123");
}

#[test]
fn deferred_control_flow() {
    let dir = TempDir::with_std();
    // return and escaping break/continue inside defer rejected with E116; inner loop break allowed
    dir.rejects("ret", "f():\n defer: return\n", "E116");
    dir.rejects("brk", "f():\n for i..2:\n  _ = i\n  defer: break\n", "E116");
    dir.rejects("gbrk", "f(c bool):\n for i..2:\n  _ = i\n  defer: c else break\n", "E116");
    dir.accepts("inner", "f():\n defer:\n  for i..2:\n   if i == 1: break\n");
}

#[test]
fn handle_fields_and_methods() {
    let dir = TempDir::with_handles("struct Barrier: mu Mutex, n uint\nstruct Once: state uint\n");
    dir.write("std/fs.qq", "import std/vec\nstruct File:\n fd int\nstruct DirList:\n raw str\n names vec.Vec<str>\n");
    dir.write("std/http.qq", "import std/net\nstruct Server:\n ln net.TcpListener\n");

    // Invariant (non-empty lit & field write) -> E105
    for (name, src) in [
        ("fs_lit.qq", "import std/fs\nf(): _ = fs.File{fd=3}\n"),
        ("fs_mut.qq", "import std/fs\nf(x *fs.File): x.fd = 4\n"),
        ("fs_emp.qq", "import std/fs\nf(): _ = fs.File{}\n"),
        ("fs_un.qq", "import std/fs\nf(): x fs.File\n"),
        ("fs_dl_lit.qq", "import std/fs\nimport std/vec\nf() uses alloc: _ = fs.DirList{raw=\"a\" names=vec.new<str>()}\n"),
        ("fs_dl_mut.qq", "import std/fs\nf(d *fs.DirList): d.raw = \"b\"\n"),
        ("http_mut.qq", "import std/http\nimport std/net\nf(s *http.Server, l net.TcpListener): s.ln = l\n"),
        ("http_emp.qq", "import std/http\nf(): _ = http.Server{}\n"),
        ("http_un.qq", "import std/http\nf(): s http.Server\n"),
        ("bar_mut.qq", "import std/sync\nf(b *sync.Barrier): b.n = 2\n"),
        ("bar_emp.qq", "import std/sync\nf(): _ = sync.Barrier{}\n"),
        ("bar_un.qq", "import std/sync\nf(): b sync.Barrier\n"),
        ("once_lit.qq", "import std/sync\nf(): _ = sync.Once{state=1}\n"),
        ("once_mut.qq", "import std/sync\nf(o *sync.Once): o.state = 1\n"),
    ] {
        dir.rejects(name, src, "E105");
    }
    dir.accepts("once_emp_ok", "import std/sync\nf(): _ = sync.Once{}\n");
    dir.accepts("fs_dl_emp_ok", "import std/fs\nf() uses alloc: _ = fs.DirList{}\n");

    // Struct field / method name collision -> E116
    for (name, src) in [
        ("col_plain.qq", "struct A: pos uint\nA.pos(i uint): _ = i\n"),
        ("col_gen_s.qq", "struct G<T>: pos T\nG<T>.pos(): _ = 0\n"),
        ("col_gen_m.qq", "struct A: pos uint\nA.pos<T>(x T): _ = x\n"),
    ] {
        dir.rejects(name, src, "E116");
    }
    dir.accepts("col_ok", "struct A: pos uint\nA.get_pos() uint: pos\n");
}

#[test]
fn standard_library_value_types() {
    let dir = TempDir::with_std();
    dir.write("std/crypto.qq", "struct Sha256: n uint\n");
    dir.write("std/json.qq", "struct Parser: src str, pos uint\n");
    dir.write("std/time.qq", "struct Dur: ns uint\nstruct DateTime: off_sec int\n");
    dir.write("std/http.qq", "struct Header: name_off, name_len uint\n");
    dir.write("std/h2.qq", "struct H2Conn: fd int\nstruct Setting: id, val uint\n");

    for (name, src) in [
        ("sha_lit.qq", "import std/crypto\nf(): _ = crypto.Sha256{n=99}\n"),
        ("sha_mut.qq", "import std/crypto\nf(s *crypto.Sha256): s.n = 99\n"),
        ("json_lit.qq", "import std/json\nf(): _ = json.Parser{src=\"a\" pos=99}\n"),
        ("json_mut.qq", "import std/json\nf(p *json.Parser): p.pos = 99\n"),
        ("h2_emp.qq", "import std/h2\nf(): _ = h2.H2Conn{}\n"),
        ("h2_un.qq", "import std/h2\nf(): c h2.H2Conn\n"),
    ] {
        dir.rejects(name, src, "E105");
    }
    dir.accepts("pod_ok", "import std/time\nimport std/http\nimport std/h2\nf() uint:\n d = time.Dur{ns=5}\n d.ns = 6\n t = time.DateTime{}\n t.off_sec = -3600\n h = http.Header{name_off=1 name_len=2}\n s = h2.Setting{id=3 val=4}\n d.ns + h.name_off + s.val\n");
}
