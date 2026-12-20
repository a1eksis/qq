use crate::common::{TempDir, compile_src};

#[test]
fn index_evaluation_order() {
    let dir = TempDir::with_std();
    // v[0] = grow(&v) and v[shrink(&v)]
    let vh = "import std/vec\ngrow(v *vec.Vec<uint>) uint uses alloc { v.push(9); 1 }\nshrink(v *vec.Vec<uint>) uint uses alloc { v.push(1); 0 }\n";
    dir.rejects(
        "idx_set",
        &format!("{vh}f() uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n v[0] = grow(&v)\n"),
        "E132",
    );
    dir.rejects(
        "idx_add",
        &format!("{vh}f() uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n v[0] += grow(&v)\n"),
        "E132",
    );
    dir.rejects(
        "idx_arg",
        &format!("{vh}f() uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n _ = v[shrink(&v)]\n"),
        "E132",
    );
}

#[test]
fn escaping_temporaries() {
    let dir = TempDir::with_std();
    dir.rejects("tmp_s", "struct S: x uint\nf() *S: &S{x=1}\n", "E122");
    dir.rejects("tmp_a", "f() *uint: &[1, 2][0]\n", "E122");
    dir.rejects("arr_sl", "f() []uint: [1, 2]\n", "E122");
    dir.rejects("arr_sl2", "f() []uint:\n s []uint = [1, 2]\n s\n", "E122");
    dir.accepts("arr_val", "f() uint[2]: [1, 2]\n");
    dir.rejects("fp_esc", "id(p *uint) *uint: p\nf() *uint:\n x = 1\n fp = id\n fp(&x)\n", "E122");
    dir.rejects(
        "if_esc",
        "iface I:\n id(p *uint) *uint\nstruct S: k uint\nS.id(p *uint) *uint: p\nf(i I) *uint:\n x = 1\n i.id(&x)\n",
        "E122",
    );
    dir.rejects("ref_m", "struct S: x uint\nS.rx() *uint: &x\nf() *uint:\n s = S{x=1}\n s.rx()\n", "E122");
    dir.rejects("pa", "f(out **uint):\n p = out\n x = 1\n *p = &x\n", "E122");
    dir.rejects("with_o", "struct H: p *uint\nf(out *H):\n x = 1\n with out\n p = &x\n", "E122");
    dir.rejects("with_l", "struct S: x uint\nf() *uint:\n s = S{x=1}\n with s\n &x\n", "E122");
    dir.rejects("sg", "mut G ?*uint\nsave(p *uint) uses mem: G = p\nf() uses mem:\n x = 1\n save(&x)\n", "E122");
    dir.rejects("catch_e", "g() uint!e: fail e\nf(d *uint) *uint:\n x = 1\n p = d\n _ = g() catch { _: if true { p = &x; 0 } else { 0 } }\n p\n", "E122");
    dir.rejects(
        "def_st",
        "sv(out **uint, p *uint):\n defer { *out = p }\nf(out **uint):\n x = 1\n sv(out, &x)\n",
        "E122",
    );
}

#[test]
fn loop_and_arena_invalidation() {
    let dir = TempDir::with_std();
    // borrow invalidation & explicit trust arena
    dir.rejects("lp3", "import std/vec\nf() uint uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n a = v.as_slice()\n b = a\n s = a\n acc = 0\n for i..4:\n  acc += b.len\n  b = a\n  a = s\n  s = v.as_slice()\n  v.push(i)\n acc\n", "E130");
    dir.rejects("pv_push", "import std/vec\nstruct S: v Vec<uint>\nf() uint uses alloc:\n s = S{v=vec.new<uint>()}\n s.v.push(1)\n p = &s\n sl = s.v.as_slice()\n p.v.push(2)\n n = sl[0]\n s.v.close()\n n\n", "E130");
    dir.rejects("pa_push", "import std/vec\npo(v *vec.Vec<uint>) uses alloc: v.push(2)\nf() uint uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n p = &v\n sl = v.as_slice()\n po(p)\n sl[0]\n", "E130");
    dir.rejects("cont_own", "import std/vec\nimport std/str\nf() uint uses alloc:\n use v = vec.new<str>()\n use b = str.buf_new()\n b.push(\"a\")\n v.push(b.as_str())\n b.push(\"bcdefghij\")\n v[0].len\n", "E130");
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
    dir.rejects("plain_tr", plain_pool, "E130");
    let (_, chk, _) = compile_src(
        &plain_pool
            .replace("trust:\n  out", "trust arena:\n  out")
            .replace("use sp = pnew()", "sp = pnew()")
            .replace("a.len + b.len", "r = a.len + b.len\n sp.close()\n r"),
    )
    .expect("arena sig");
    assert!(chk.format_sigs().contains("[trust arena]"), "{}", chk.format_sigs());
    assert!(chk.format_sigs_json().contains("\"arena\":true"), "{}", chk.format_sigs_json());
}

#[test]
fn mutable_arguments() {
    let dir = TempDir::with_std();
    let sw = "swap(a *uint, b *uint) { t = *a; *a = *b; *b = t }\n";
    dir.rejects("al_sf", &format!("{sw}struct S: a uint\nS.bad(): swap(&a, &a)\n"), "E132");
    dir.rejects("al_g", &format!("{sw}mut G = 1\nf() uses mem: swap(&G, &G)\n"), "E132");
    dir.rejects("al_w", &format!("{sw}struct S: a uint\nf():\n s = S{{a=1}}\n with s\n swap(&a, &a)\n"), "E132");
    dir.rejects("al_dr", &format!("{sw}f():\n x = 1\n p = &x\n swap(&*p, &x)\n"), "E132");
    dir.rejects("al_fp", &format!("{sw}f():\n x = 1\n fp = swap\n fp(&x, &x)\n"), "E132");
    dir.rejects(
        "al_ag",
        "struct W: p *uint\ng(a W, b W): _ = *a.p + *b.p\nf():\n x = 1\n g(W{p=&x}, W{p=&x})\n",
        "E132",
    );
    dir.rejects(
        "al_pl",
        "f() uses net mem:\n fd = 0 as int\n ev = 1\n _ = poll_fds(&fd, &ev, &ev, 1, 0 as int)\n",
        "E132",
    );
    dir.accepts("disj_ptr", "g(a *byte, b const *byte) uses mem: _ = a[0] + b[0]\nstruct S: h byte[4], b byte[4]\nS.ok() uses mem: g(h.ptr, b.ptr)\n");
    dir.rejects("same_ptr", "g(a *byte, b const *byte) uses mem: _ = a[0] + b[0]\nstruct S: h byte[4], b byte[4]\nS.bad() uses mem: g(h.ptr, h.ptr)\n", "E132");
    dir.accepts("byval_cl", "import std/vec\ndrop_v(v vec.Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n v = vec.new<uint>()\n drop_v(v)\n");
    dir.accepts("grow_fld", "struct M: p *byte, c uint\nM.grow() uses alloc mem:\n oc = p\n np = alloc(16)\n if c > 0: free(oc)\n p = np; c = 16\nf() uses alloc mem:\n m = M{p=alloc(8) c=8}\n m.grow()\n _ = m.c\n free(m.p)\n");
}

#[test]
fn nested_calls() {
    let dir = TempDir::with_std();
    let nh = "bump(p *uint) uint { *p += 1; 1 }\nbumpb(p *byte) uint { *p += 1; 1 }\npeek(p const *uint) uint: *p\ntake(p *uint, n uint): *p += n\ntakec(p const *uint, n uint): _ = *p + n\ntakev(a uint, b uint): _ = a + b\n";
    dir.rejects("nc_x", &format!("{nh}f() {{ x = 1; take(&x, bump(&x)) }}\n"), "E132");
    dir.rejects("nc_xc", &format!("{nh}f() {{ x = 1; takec(&x, bump(&x)) }}\n"), "E132");
    dir.rejects("nc_bin", &format!("{nh}f() {{ x = 1; take(&x, bump(&x) + 1) }}\n"), "E132");
    dir.rejects(
        "nc_rfd",
        &format!("{nh}f() uses io mem {{ b byte[4]; _ = read_fd(0, &b[0], bumpb(&b[0])) }}\n"),
        "E132",
    );
    dir.rejects(
        "nc_sr",
        &format!("{nh}f() uses io mem {{ b byte[4]; _ = sys_random(&b[0], bumpb(&b[0])) }}\n"),
        "E132",
    );
    dir.rejects("nc_v", &format!("{nh}import std/vec\npi(v *vec.Vec<uint>) uint uses alloc {{ v.push(1); 1 }}\ntv(v *vec.Vec<uint>, n uint): _ = v.len + n\nf() uses alloc {{ use v = vec.new<uint>(); tv(&v, pi(&v)) }}\n"), "E132");
    dir.rejects("nc_vi", &format!("{nh}import std/vec\npi(v *vec.Vec<uint>) uint uses alloc {{ v.push(1); 1 }}\nf() uses alloc {{ use v = vec.new<uint>(); v.push(7); takev(v[0], pi(&v)) }}\n"), "E132");
    dir.rejects("nc_sl", &format!("{nh}import std/vec\npi(v *vec.Vec<uint>) uint uses alloc {{ v.push(1); 1 }}\nts(s []uint, n uint): _ = s.len + n\nf() uses alloc {{ use v = vec.new<uint>(); v.push(7); s = v.as_slice(); ts(s, pi(&v)) }}\n"), "E132");
    dir.accepts("nc_ok_disj", &format!("{nh}f() {{ a = 1; b = 2; take(&a, bump(&b)) }}\n"));
    dir.accepts("nc_ok_peek", &format!("{nh}f() {{ s = 1; take(&s, peek(&s)) }}\n"));
    dir.accepts("nc_ok_peek2", &format!("{nh}tp(n uint, p *uint): *p += n\nf() {{ s = 1; tp(peek(&s), &s) }}\n"));
    dir.accepts("nc_ok_vlen", "import std/vec\ntv(n uint, v *vec.Vec<uint>): _ = n + v.len\nf() uses alloc { use v = vec.new<uint>(); v.push(1); tv(v.len, &v); v.push(v[0]) }\n");
    dir.accepts("nc_ok_roptr", &format!("{nh}ro(p *uint) uint: *p\nf() {{ s = 1; take(&s, ro(&s)) }}\n"));
    dir.rejects(
        "nc_wr_w",
        &format!("{nh}struct W: p *uint\nww(w W) uint {{ *w.p += 1; 1 }}\nf() {{ x = 1; take(&x, ww(W{{p=&x}})) }}\n"),
        "E132",
    );
}

#[test]
fn slice_and_field_invalidation() {
    let dir = TempDir::with_std();
    // v.as_slice()[0] = grow(&v) and v.as_slice()[grow(&v)..1]
    dir.rejects("set", "import std/vec\ngrow(v *vec.Vec<uint>) uint uses alloc:\n v.push(9)\n 1\nf() uses alloc:\n use v = vec.new<uint>()\n v.push(0)\n v.as_slice()[0] = grow(&v)\n", "E132");
    dir.rejects("slc", "import std/vec\ngrow(v *vec.Vec<uint>) uint uses alloc:\n v.push(9)\n 0\nf() uses alloc:\n use v = vec.new<uint>()\n v.push(0)\n _ = v.as_slice()[grow(&v)..1]\n", "E132");

    // Struct-wrapped *T param invalidation
    dir.rejects("wr", "import std/vec\nstruct W: v *vec.Vec<uint>\ngrow(w W) uses alloc: w.v.push(2)\nf() uint uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n s = v.as_slice()\n grow(W{v=&v})\n s[0]\n", "E130");

    // skip_e130 must not skip through Slice/Ptr
    dir.rejects("sl", "import std/vec\nstruct Item: x uint\nf() uint uses alloc:\n use v = vec.new<Item>()\n v.push(Item{x=7})\n sl = v.as_slice()\n v.push(Item{x=8})\n sl[0].x\n", "E130");
}

#[test]
fn loop_summaries_and_sibling_fields() {
    let dir = TempDir::with_std();
    // safety_sum unvisited subexprs & multi-pass loop propagation
    dir.rejects("s2", "import std/vec\npush_idx(v *vec.Vec<uint>) uint uses alloc:\n v.push(1)\n 0\nhide(v *vec.Vec<uint>) uint uses alloc:\n a uint[2] = [10, 20]\n a[push_idx(v)]\nf() uint uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n s = v.as_slice()\n _ = hide(&v)\n s[0]\n", "E130");
    dir.rejects("lp", "import std/vec\nchain(v *vec.Vec<uint>) uses alloc:\n a = v\n b = v\n c = v\n for i..3:\n  c.push(i)\n  c = b\n  b = a\nf() uint uses alloc:\n use v = vec.new<uint>()\n v.push(1)\n s = v.as_slice()\n chain(&v)\n s[0]\n", "E130");

    // Sibling aliasing in StructLit & ArrayLit
    dir.rejects("sl", "struct P:\n a *uint\n b *uint\nf():\n x = 1\n _ = P{a=&x b=&x}\n", "E132");
    dir.rejects("al", "f():\n x = 1\n _ = [&x, &x]\n", "E132");
    dir.accepts("ok", "struct P:\n a *uint\n b *uint\nstruct Q:\n a uint\n b uint\nf():\n x = 1\n y = 2\n _ = P{a=&x b=&y}\n _ = [&x, &y]\n _ = Q{a=x b=x}\n");
}

#[test]
fn implicit_self_and_escape() {
    let dir = TempDir::with_std();
    // fn_mutates_self through alias `p = self`
    dir.rejects(
        "self",
        "struct S: x uint\nS.bump():\n p = self\n p.x = 2\nf() uint:\n s = S{x=1}\n r = &s.x\n s.bump()\n *r\n",
        "E130",
    );

    dir.rejects("with", "struct S: x uint\nf() *uint:\n s = S{x=1}\n with s\n &x\n", "E122");
    dir.rejects("tmp", "struct S: x uint\nS.rx() *uint: &x\nf() *uint: S{x=42}.rx()\n", "E122");
    dir.rejects(
        "tmp2",
        "struct S: x uint\nstruct H: s S\nS.rx() *uint: &x\nf() *uint:\n h = H{s=S{x=1}}\n p = &h\n p.s.rx()\n",
        "E122",
    );
    dir.accepts("pf_ok", "import std/str\nstruct Doc: pool str.Buf\nf(d *Doc) str: d.pool.as_str()\n");
    dir.rejects("arr", "f() []uint: [1, 2, 3] as []uint\n", "E122");
    dir.rejects("war", "struct W: sl []uint\nf() W: W{sl=[1, 2, 3]}\n", "E122");
    dir.rejects("pal", "id(p **uint) **uint: p\nf(out **uint):\n x = 1\n *id(out) = &x\n", "E122");
    dir.rejects("pal2", "id(p **uint) **uint: p\nf(out **uint):\n x = 1\n p = id(out)\n *p = &x\n", "E122");
    dir.rejects("mg", "mut G uint\nmut GP *uint\nstruct S: x uint\nS.stash() uses mem: GP = &x\nf() uses mem:\n _ = G\n s = S{x=1}\n s.stash()\n", "E122");
}

#[test]
fn dereference_and_interface_aliases() {
    let dir = TempDir::with_std();
    // Deref/call assign aliasing `*_gp(&v) = _grow(&v)`
    dir.rejects(
        "dp",
        "\
import std/vec
gp(v *vec.Vec<uint>) *uint: &v[0]
grow(v *vec.Vec<uint>) uint uses alloc:
 v.push(9)
 1
f() uses alloc:
 use v = vec.new<uint>()
 v.push(0)
 *gp(&v) = grow(&v)
",
        "E132",
    );

    // contains_mut_ptr includes Ty::Iface
    dir.rejects(
        "if",
        "\
iface I: go()
struct S: x uint
S.go(): x = 2
struct W: i I
run(w W): w.i.go()
f(out *S) uint:
 r = &out.x
 run(W{i=out})
 *r
",
        "E130",
    );

    // skip_e130 still visits Index.idx
    dir.rejects(
        "idx",
        "\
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
",
        "E123",
    );
}

#[test]
fn interface_and_wrapped_pointers() {
    let dir = TempDir::with_handles();
    // invalidate_target expands local Iface & struct-wrapped *T
    dir.rejects("iface", "import std/vec\nstruct Box: v vec.Vec<uint>\niface Pusher:\n bump()\n uses alloc\nBox.bump() uses alloc: v.push(1)\n_run(p Pusher) uses alloc: p.bump()\nf() uses alloc:\n b = Box{v=vec.new<uint>()}\n b.v.push(7)\n p Pusher = &b\n r = &b.v[0]\n _run(p)\n _ = *r\n b.v.close()\n", "E130");
    dir.rejects("wrap", "import std/vec\nstruct Box: v vec.Vec<uint>\nstruct W: p *Box\n_run(w W) uses alloc: w.p.v.push(1)\nf() uses alloc:\n b = Box{v=vec.new<uint>()}\n b.v.push(7)\n w = W{p=&b}\n r = &b.v[0]\n _run(w)\n _ = *r\n b.v.close()\n", "E130");
    dir.rejects("param_iface", "import std/vec\niface Pusher:\n go() uses alloc\nstruct B: v vec.Vec<uint>\nB.go() uses alloc: v.push(2)\nstruct W: p Pusher\nrun_w(w W) uses alloc: w.p.go()\nf2(b *B) uint uses alloc:\n w = W{p=b}\n r = &b.v[0]\n run_w(w)\n *r\n", "E130");
}

#[test]
fn parameter_alias_bindings() {
    let dir = TempDir::with_resources();
    // is_param_alias_expr on if/elif/match/while/for bindings
    dir.rejects("if", "f(out ?**uint):\n x = 1\n if p = out: *p = &x\n", "E122");
    dir.rejects("elif", "f(c bool, out ?**uint):\n x = 1\n if c: _ = 0\n elif p = out: *p = &x\n", "E122");
    dir.rejects("match", "enum E: P(**uint), N\nf(e E):\n x = 1\n match e:\n  P(p): *p = &x\n  N: _ = 0\n", "E122");
    dir.rejects("while", "f(out ?**uint):\n x = 1\n while out as p:\n  *p = &x\n  break\n", "E122");
    dir.rejects("for", "f(ps []**uint):\n x = 1\n for p in ps: *p = &x\n", "E122");
}

#[test]
fn indirect_ownership() {
    let dir = TempDir::with_resources();
    // direct_mask expansion, IfaceCall closed-world union, FnPtr recursive owning wrapper
    dir.rejects("dm_if", "import std/vec\ndrop2(c bool, a *vec.Vec<uint>, b *vec.Vec<uint>) uses alloc: (if c: a else: b).close()\nf(c bool) uses alloc:\n a = vec.new<uint>(); b = vec.new<uint>()\n drop2(c, &a, &b)\n b.close()\n", "E123");
    dir.rejects("dm_wrap", "import std/vec\nstruct W: p *vec.Vec<uint>\ndrop_w(w *W) uses alloc: w.p.close()\ndrop_v(v *vec.Vec<uint>) uses alloc:\n w = W{p=v}\n drop_w(&w)\nf() uses alloc:\n v = vec.new<uint>()\n drop_v(&v)\n v.close()\n", "E123");
    dir.rejects("iface_close", "import std/vec\niface D: act(v *vec.Vec<uint>) uses alloc\nstruct S: x uint\nS.act(v *vec.Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n s = S{x=0}\n d D = &s\n v = vec.new<uint>()\n d.act(&v)\n v.close()\n", "E123");
    dir.accepts("iface_safe", "import std/vec\niface W: write(v *vec.Vec<uint>) uses alloc\nstruct S: x uint\nS.write(v *vec.Vec<uint>) uses alloc: v.push(x)\nf() uses alloc:\n s = S{x=1}\n w W = &s\n v = vec.new<uint>()\n w.write(&v)\n v.close()\n");
    dir.rejects("fnptr_wrap", "import std/vec\nstruct W: p *vec.Vec<uint>\nkill(w W) uses alloc: w.p.close()\nf() uses alloc:\n v = vec.new<uint>()\n fp = kill\n w = W{p=&v}\n fp(w)\n v.close()\n", "E123");
}

#[test]
fn indirect_escapes() {
    let dir = TempDir::with_resources();
    // E122 global escape for local &x passed to IfaceCall and FnPtr
    dir.rejects("iface", "mut G ?*uint = none\niface S: put(p *uint) uses mem\nstruct H: x uint\nH.put(p *uint) uses mem: G = p\nf() uses mem:\n h = H{x=0}; s S = &h; x = 1\n s.put(&x)\n", "E122");
    dir.rejects(
        "fnptr",
        "mut G ?*uint = none\nstash(p *uint) uses mem: G = p\nf() uses mem:\n fp = stash; x = 1\n fp(&x)\n",
        "E122",
    );
    dir.rejects("fnptr_open", "f(fp fn(*uint)):\n x = 1\n fp(&x)\n", "E122");
}

#[test]
fn high_arity_parameters() {
    let dir = TempDir::with_std();
    // 10-arg fn: reading a9 does NOT taint a0 (no false E122); storing a9 into *a0 DOES emit E122.
    dir.accepts("r10", "\
r10(a0 **uint, a1, a2, a3, a4, a5, a6, a7, a8 uint, a9 const *uint) uint: **a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + *a9
caller(out **uint) uint:
 x = 7
 r10(out, 1, 2, 3, 4, 5, 6, 7, 8, &x)
");
    dir.rejects(
        "s10",
        "\
s10(a0 **uint, a1, a2, a3, a4, a5, a6, a7, a8 uint, a9 *uint):
 _ = a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8
 *a0 = a9
caller(out **uint):
 x = 7
 s10(out, 1, 2, 3, 4, 5, 6, 7, 8, &x)
",
        "E122",
    );
}

#[test]
fn scalar_and_borrowed_fields() {
    let dir = TempDir::with_std();
    // Non-escaping scalar field read on invalidated by-value struct passes; escaping field / ptr / closed still fail.
    let info_hdr = "\
import std/vec
struct Info:
 ret uint
 name str
";
    dir.accepts(
        "scalar_ok",
        &format!(
            "{info_hdr}\
f() uint uses alloc:
 use v = vec.new<Info>()
 v.push(Info{{ret=1 name=\"a\"}})
 x = v.as_slice()[0]
 v.push(Info{{ret=2 name=\"b\"}})
 x.ret
"
        ),
    );
    dir.rejects(
        "esc_field_bad",
        &format!(
            "{info_hdr}\
f() uint uses alloc:
 use v = vec.new<Info>()
 v.push(Info{{ret=1 name=\"a\"}})
 x = v.as_slice()[0]
 v.push(Info{{ret=2 name=\"b\"}})
 x.name.len
"
        ),
        "E130",
    );
    dir.rejects(
        "ptr_field_bad",
        &format!(
            "{info_hdr}\
f() uint uses alloc:
 use v = vec.new<Info>()
 v.push(Info{{ret=1 name=\"a\"}})
 p = &v[0]
 v.push(Info{{ret=2 name=\"b\"}})
 p.ret
"
        ),
        "E130",
    );
    dir.rejects(
        "closed_field_bad",
        "\
struct Own:
 ret uint
Own.close():
 _ = ret
f() uint:
 o = Own{ret=1}
 o.close()
 o.ret
",
        "E123",
    );
}

#[test]
fn summaries_follow_late_direct_and_indirect_calls() {
    let dir = TempDir::with_std();
    dir.rejects(
        "late_return",
        "\
first(x *uint) *uint: second(x)
second(x *uint) *uint: third(x)
third(x *uint) *uint: x
f() *uint:
 n=1
 first(&n)
",
        "E122",
    );
    let call = "\
mut saved const *uint=trust { 0 as const *uint }
call(p const *uint,cb Fn(const *uint) bool uses mem) bool uses mem: cb(p)
forward(p const *uint) bool uses mem: call(p,|x| remember(x))
remember(x const *uint) bool uses mem { saved=x; true }
f() uses mem:
 x=7
 _=forward(&x)
";
    dir.rejects("late_store", call, "E122");
    dir.accepts("late_read", &call.replace("saved=x; true", "true"));
    let pointer = "\
mut saved const *uint=trust { 0 as const *uint }
invoke(cb fn(const *uint) bool,p const *uint) bool: cb(p)
forward(p const *uint) bool: invoke(remember,p)
remember(x const *uint) bool { trust { saved=x }; true }
f():
 x=7
 _=forward(&x)
";
    dir.rejects("late_fn_store", pointer, "E122");
    dir.accepts("late_fn_read", &pointer.replace("trust { saved=x }; ", ""));
}
