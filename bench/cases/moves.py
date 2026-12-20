from . import Case

deep_types = "".join(f"struct S{i}: item S{i+1}\n" for i in range(70))
deep_field = "x" + ".item" * 70 + ".value"
CASES = [
    Case(
        "t05_double_close", "temporal", "check", "err:E123",
        """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 v.close()
 v.close()
""",
        selfhost_strict=True,
    ),
    Case(
        "t06_use_after_close", "temporal", "check", "err:E123",
        """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 v.close()
 v.push(1)
""",
        selfhost_strict=True,
    ),
    Case(
        "t07_maybe_closed_branch", "temporal", "check", "err:E123",
        """import std/vec
f(c bool) uses alloc:
 v = vec.new<uint>()
 if c: v.close()
 v.push(1)
""",
        selfhost_strict=True,
    ),
    Case(
        "t08_affine_move", "temporal", "check", "err:E123",
        """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 w = v
 _ = w
 v.push(1)
""",
        selfhost_strict=True,
    ),
    Case(
        "t09_move_out_of_index", "temporal", "check", "err:E123",
        """import std/vec
f(vv vec.Vec<vec.Vec<uint>>) uses alloc:
 w = vv[0]
 _ = w
""",
        selfhost_strict=True,
    ),
    Case(
        "t10_loop_close", "temporal", "check", "err:E123",
        """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 for _i..2:
  v.close()
""",
        selfhost_strict=True,
    ),
    Case(
        "t11_use_manual_close", "temporal", "check", "err:E123",
        """import std/vec
f() uses alloc:
 use v = vec.new<uint>()
 v.close()
""",
        selfhost_strict=True,
    ),
    Case(
        "c6_close_paths_err", "temporal", "check", "err:E123",
        """import std/vec
struct W: v Vec<uint>
f1(w *W) uses alloc:
 x = w.v
 x.close()
f2() uses alloc:
 w = W{v=vec.new<uint>()}
 w.v.close()
 w.v.push(1)
f3() uses alloc:
 v = vec.new<uint>()
 p = &v
 p.close()
 v.push(1)
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "c6_interproc_for_close_err", "temporal", "check", "err:E123",
        """import std/vec
drop_it(v *vec.Vec<uint>) uses alloc: v.close()
f1() uses alloc:
 v = vec.new<uint>()
 drop_it(&v)
 v.push(1)
f2(a vec.Vec<uint>[2]) uses alloc:
 for x in a: _ = x.len
""",
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "a3_h4_close_gaps_err", "temporal", "check", "err:E123",
        """import std/vec
id(p *vec.Vec<uint>) *vec.Vec<uint>: p
cl(p *vec.Vec<uint>) uses alloc: p.close()
struct S: h vec.Vec<uint>
f1() uses alloc:
 h = vec.new<uint>()
 id(&h).close()
 h.close()
f2() uses alloc:
 h = vec.new<uint>()
 f = cl
 f(&h)
 h.close()
f3() uses alloc:
 s = S{h=vec.new<uint>()}
 defer: s.h.close()
 s.h.close()
f4() uses alloc:
 h = vec.new<uint>()
 p = &h
 defer: p.close()
 h.close()
""",
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "a4_17_use_bind_ptr_err", "temporal", "check", "err:E123",
        """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 if true:
  use x = &v
  _ = x
 v.push(2)
""",
        selfhost_strict=True,
    ),
    Case(
        "a4_18b_sum_subclose_err", "temporal", "check", "err:E123",
        """import std/vec
struct W: v vec.Vec<uint>
k(w *W) uses alloc: w.v.close()
f() uses alloc:
 w = W{v=vec.new<uint>()}
 k(&w)
 w.v.push(2)
""",
        selfhost_strict=True,
    ),
    Case(
        "a5_c7_dm_if_err", "temporal", "check", "err:E123",
        "import std/vec\ndrop2(c bool, a *vec.Vec<uint>, b *vec.Vec<uint>) uses alloc: (if c: a else: b).close()\nf(c bool) uses alloc:\n a = vec.new<uint>(); b = vec.new<uint>()\n drop2(c, &a, &b)\n b.close()\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c7_iface_close_err", "temporal", "check", "err:E123",
        "import std/vec\niface D: act(v *vec.Vec<uint>) uses alloc\nstruct S: x uint\nS.act(v *vec.Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n s = S{x=0}; d D = &s; v = vec.new<uint>()\n d.act(&v); v.close()\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c7_fnptr_wrap_err", "temporal", "check", "err:E123",
        "import std/vec\nstruct W: p *vec.Vec<uint>\nkill(w W) uses alloc: w.p.close()\nf() uses alloc:\n v = vec.new<uint>(); fp = kill; w = W{p=&v}\n fp(w); v.close()\n",
        selfhost_strict=True,
    ),
    Case(
        "w03_tuple_move_owning_e123_err", "temporal", "check", "err:E123",
        """import std/str
f() uint uses alloc:
 b = str.buf_new(); b.push("a")
 t = (b, 1)
 _ = b.len
 t.0.close()
 t.1
""",
        selfhost_strict=True,
    ),
    Case(
        "w04_tuple_unpack_double_close_e123_err", "temporal", "check", "err:E123",
        """import std/str
mk() (str.Buf, uint) uses alloc: (str.buf_new(), 7)
f() uint uses alloc:
 a, n = mk()
 a.close()
 a.close()
 n
""",
        selfhost_strict=True,
    ),
    Case(
        "w16_drop_val_double_close_e123_err", "temporal", "check", "err:E123",
        """import std/str
f() uses alloc:
 b = str.buf_new()
 drop_val(&b)
 b.close()
""",
        selfhost_strict=True,
    ),
    Case(
        "w17_drop_val_uaf_e123_err", "temporal", "check", "err:E123",
        """import std/str
f() uint uses alloc:
 b = str.buf_new()
 drop_val(&b)
 b.len
""",
        selfhost_strict=True,
    ),
    Case(
        "w18_drop_val_via_alias_uaf_e123_err", "temporal", "check", "err:E123",
        """import std/str
f() uses alloc:
 b = str.buf_new()
 p = &b
 drop_val(p)
 b.push("x")
""",
        selfhost_strict=True,
    ),
    Case(
        "w23_fstr_uaf_arg_e123_err", "temporal", "check", "err:E123",
        """import std/str
bad() str.Buf uses alloc:
 b = str.buf_new(); b.push("hi"); b.close()
 f"x={b}"
""",
        selfhost_strict=True,
    ),
    Case(
        "w30_clos_capture_closed_e123_err", "temporal", "check", "err:E123",
        """import std/str
apply(f Fn() uint) uint: f()
bad() uint uses alloc:
 b = str.buf_new(); b.push("a"); b.close()
 apply(|| b.len)
""",
        must_contain=("closure captures closed/freed variable 'b'",), selfhost_strict=True,
    ),
    Case(
        "w31_clos_capture_moved_e123_err", "temporal", "check", "err:E123",
        """import std/str
apply(f Fn() uint) uint: f()
bad() uint uses alloc:
 b = str.buf_new(); b.push("a")
 use c = b
 apply(|| b.len)
""",
        must_contain=("closure captures moved owning value 'b'",), selfhost_strict=True,
    ),
    Case(
        "w48_vec_for_move_owning_e123_err", "temporal", "check", "err:E123",
        """import std/vec
f(vv *vec.Vec<vec.Vec<uint>>) uses alloc:
 for x in vv:
  _ = x
""",
        selfhost_strict=True,
    ),
    Case(
        "w52_drop_val_direct_param_e123_err", "temporal", "check", "err:E123",
        """import std/vec
kill(p *vec.Vec<uint>) uses alloc: trust { drop_val(p) }
f() uses alloc:
 use v = vec.new<uint>()
 kill(&v)
""",
        selfhost_strict=True,
    ),
    Case("capture_field_chain", "temporal", "check", "err:E123",
         "import std/str\nstruct Link: next *Link, text str.Buf\nf(h *Link) uses alloc:\n"
         " c Fn() void uses alloc = || { h" + ".next"*64 + ".text.close() }\n c()\n",
         must_contain=("cannot close captured variable 'h'",), selfhost_strict=True),
    Case(
        "w61_clos_close_capture_e123_err", "temporal", "check", "err:E123",
        """import std/str
f() uses alloc:
 b = str.buf_new()
 c Fn() void uses alloc = || { b.close() }
 c()
""",
        must_contain=("cannot close captured variable 'b'",), selfhost_strict=True,
    ),
    Case(
        "w62_clos_move_capture_e123_err", "temporal", "check", "err:E123",
        """import std/str
f() uses alloc:
 use b = str.buf_new()
 c Fn() str.Buf = || { b }
 use b2 = c()
 _ = b2.len
""",
        must_contain=("cannot move captured owning variable 'b'",), selfhost_strict=True,
    ),
    Case(
        "w74_drop_val_self_double_e123_err", "temporal", "check", "err:E123",
        """import std/str
struct Box: b str.Buf
Box.close() uses alloc: b.close()
Box.destroy() uses alloc: trust { drop_val(self) }
f() uses alloc:
 x = Box{b=str.buf_new()}
 x.destroy()
 x.destroy()
""",
        selfhost_strict=True,
    ),
    Case(
        "w103_guard_move", "temporal", "check", "err:E123",
        """import std/str
f(o ?str.Buf) uses alloc { use b=o else return; use c=o else return }
""", selfhost_strict=True,
    ),
    Case(
        "w105_match_move", "temporal", "check", "err:E123",
        """import std/str
enum E: B(str.Buf), N
f(e E) uses alloc:
 match e { E.B(b): b.close(), E.N: return }
 _=e
""", selfhost_strict=True,
    ),
    Case(
        "w125_index_effect", "temporal", "check", "err:E123",
        """import std/vec
import std/str
struct Row: n uint
struct Config: rows vec.Vec<Row>
finish(b *str.Buf) uint uses alloc { b.close(); 0 }
get(c *Config,b *str.Buf) uint uses alloc panic: c.rows[finish(b)].n
f(c *Config) uses alloc panic:
 b=str.buf_new()
 _=get(c,&b)
 _=b.len
""", selfhost_strict=True,
    ),
    Case(
        "w122_deep_double_close", "temporal", "check", "err:E123",
        "import std/vec\n" + deep_types + f"""struct S70: value vec.Vec<uint>[16]
f(x S0) uses alloc:
 {deep_field}[13].close()
 {deep_field}[13].close()
""", must_contain=("double-close", ".value[13]"), selfhost_strict=True,
    ),
    Case(
        "w121_deep_owner_move", "temporal", "check", "err:E123",
        "import std/vec\n"
        + "".join(f"struct S{i}: item S{i+1}\n" for i in range(80))
        + """struct S80: inner vec.Vec<uint>
f(x S0) uses alloc:
 y=x
 _=y
 _=x
""", must_contain=("moved",), selfhost_strict=True,
    ),
    Case(
        "w121_deep_enum_move", "temporal", "check", "err:E123",
        "import std/vec\n"
        + "".join(f"enum E{i}: More(E{i+1}), End\n" for i in range(40))
        + """enum E40: Item(vec.Vec<uint>), End
f(x E0) uses alloc:
 y=x
 _=y
 _=x
""", must_contain=("moved",), selfhost_strict=True,
    ),
    Case(
        "w106_match_borrowed_owner", "temporal", "check", "err:E123",
        """import std/str
enum E: V(str.Buf), N
close(e *E) uses alloc: match e { E.V(x): x.close(), _: return }
drop(e E) uses alloc: match &e { .V(x): drop_val(&x), _: return }
cleanup(e *E) uses alloc: match e { V(x): use y=x, _: return }
move(e *E) str.Buf uses alloc: match e { E.V(x): x, _: str.buf_new() }
alias(e *E,flag bool) uses alloc:
 q=e
 match q:
  E.V(x):
   if flag:
    p=&x
    p.reserve(4096)
  _: return
""", min_count=5, selfhost_strict=True,
    ),
    Case(
        "w106_match_deferred_owner", "temporal", "check", "err:E123",
        """import std/str
enum E: V(str.Buf), N
deferred(e *E) uses alloc:
 match e:
  E.V(x): defer x.close()
  _: return
captured(e *E) uses alloc:
 match e:
  E.V(x):
   c Fn() void uses alloc = || { x.reserve(64) }
   c()
  _: return
guarded(e *E) uses alloc:
 match e:
  E.V(x):
   o ?str.Buf=x
   use y=o else return
  _: return
""", min_count=3, selfhost_strict=True,
    ),
    Case(
        "w106_match_borrowed_pointer", "temporal", "check", "err:E123",
        """import std/str
enum E: V(*str.Buf), N
direct(e E) uses alloc:
 match e { E.V(x): x.close(), _: return }
 match e { E.V(x): x.close(), _: return }
indirect(e *E) uses alloc:
 q=e
 match q { E.V(x): use v=x, _: return }
 match e { E.V(x): x.close(), _: return }
explicit(e *E) uses alloc:
 match *e { V(x): x.close(), _: return }
 match *e { V(x): x.close(), _: return }
wrapped(b *str.Buf) uses alloc:
 e=E.V(b)
 match e { E.V(x): x.close(), _: return }
 b.close()
""", min_count=4, allow_extra=("E130",), selfhost_strict=True,
    ),
    Case(
        "w106_match_destructor_summary", "temporal", "check", "err:E123",
        """import std/str
enum E: V(*str.Buf), N
cleanup(e *E) uses alloc: match e { E.V(x): use y=x, _: return }
drop(e E) uses alloc: match e { E.V(x): drop_val(x), _: return }
a() uses alloc:
 b=str.repeat("a",1)
 e=E.V(&b)
 cleanup(&e)
 b.close()
b() uses alloc:
 buf=str.repeat("b",1)
 e=E.V(&buf)
 drop(e)
 buf.close()
""", min_count=2, selfhost_strict=True,
    ),
    Case(
        "w107_alternative_owner", "temporal", "check", "err:E123",
        """import std/str
enum E: A(str.Buf), B(str.Buf), End
f(e *E) uses alloc: match e { .A(x) | E.B(x): x.close(), _: return }
""", selfhost_strict=True,
    ),
    Case(
        "global_owner_move", "temporal", "check", "err:E123",
        """struct Leaf: n uint
Leaf.close() {}
mut G Leaf
mut H=trust { G }
mut I=trust { if true: G as Leaf else: Leaf{2} }
relay<T>(x T) T: x
take(x Leaf) {}
call() uses mem: take(G)
forward() uses mem: _=relay(G)
retg() Leaf uses mem: G
discard() uses mem: _=G
""", min_count=6, selfhost_strict=True,
    ),
    Case(
        "global_owner_bind", "temporal", "check", "err:E123",
        """struct Leaf: n uint
Leaf.close() {}
enum E: A(Leaf), B
mut M E
mut O ?Leaf
arm() uses mem: match M { A(x): x.close(), B: {} }
cond() uses mem: if x=O: x.close()
loop() uses mem: while O as x: x.close()
""", min_count=3, selfhost_strict=True,
    ),
    Case(
        "global_owner_borrow", "temporal", "check", "pass",
        """struct Leaf: n uint
Leaf.close() {}
mut G Leaf
mut H=trust { G.n }
read(x *Leaf) uint: x.n
f() uses mem { G.n=3; _=read(&G); _=G.n; G.close() }
""", selfhost_strict=True,
    ),
]
