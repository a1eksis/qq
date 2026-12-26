from . import ALL_RT_INTERP_PROFILES, Case

CASES = [
    Case(
        "t12_nll_vec_inval", "temporal", "check", "err:E130",
        """import std/vec
f() uses alloc io:
 v = vec.new<uint>()
 s = v.as_slice()
 v.push(1)
 print_u(s[0])
""",
        selfhost_strict=True,
    ),
    Case(
        "t13_nll_dead_borrow_ok", "temporal", "check", "pass",
        """import std/vec
f() uses alloc io:
 v = vec.new<uint>()
 s = v.as_slice()
 print_u(s.len)
 v.push(1)
""",
    ),
    Case(
        "t14_iter_inval", "temporal", "check", "err:E130",
        """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 for x in v.as_slice():
  v.push(x)
""",
        selfhost_strict=True,
    ),
    Case(
        "t15_trim_inval", "temporal", "check", "err:E130",
        """import std/str
f() uses alloc mem io:
 b = str.buf_new()
 s = str.trim(b.as_str())
 b.push("x")
 puts(s)
""",
        selfhost_strict=True,
    ),
    Case(
        "c7_plain_trust_borrow_err", "temporal", "check", "err:E130",
        """struct P: buf *byte, used uint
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
""",
        selfhost_strict=True,
    ),
    Case(
        "c7_indirect_ptr_borrow_err", "temporal", "check", "err:E130",
        """import std/vec
po(v *vec.Vec<uint>) uses alloc: v.push(2)
iface I:
 go(v *vec.Vec<uint>) uses alloc
f1() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 fp = po
 sl = v.as_slice()
 fp(&v)
 sl[0]
f2(i I, v *vec.Vec<uint>) uint uses alloc:
 sl = v.as_slice()
 i.go(v)
 sl[0]
f3() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 p = &v
 sl = v.as_slice()
 po(p)
 sl[0]
""",
        allow_extra=("E123",),
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "a3_c10_wrapped_param_err", "temporal", "check", "err:E130",
        """import std/vec
struct W: v *vec.Vec<uint>
grow(w W) uses alloc: w.v.push(2)
f() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 sl = v.as_slice()
 grow(W{v=&v})
 sl[0]
""",
        selfhost_strict=True,
    ),
    Case(
        "a3_c11_field_through_ref_err", "temporal", "check", "err:E130",
        """import std/vec
struct Inn: x uint
struct Out: inn Inn
f1() uint uses alloc:
 use v = vec.new<Inn>()
 v.push(Inn{x=7})
 sl = v.as_slice()
 v.push(Inn{x=8})
 sl[0].x
f2() uint uses alloc:
 use v = vec.new<Out>()
 v.push(Out{inn=Inn{x=7}})
 p = &v.as_slice()[0]
 v.push(Out{inn=Inn{x=8}})
 p.inn.x
""",
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "a3_c12_sum_subexpr_loop_err", "temporal", "check", "err:E130",
        """import std/vec
push_idx(v *vec.Vec<uint>) uint uses alloc:
 v.push(1)
 0
push_ok(v *vec.Vec<uint>) bool uses alloc:
 v.push(1)
 true
push_sl(v *vec.Vec<uint>) []uint uses alloc:
 v.push(1)
 v.as_slice()
h_idx(v *vec.Vec<uint>) uint uses alloc:
 a uint[2] = [10, 20]
 a[push_idx(v)]
h_guard(v *vec.Vec<uint>) uint uses alloc:
 push_ok(v) else return 0
 1
h_fld(v *vec.Vec<uint>) uint uses alloc: push_sl(v).len
h_swap(v *vec.Vec<uint>) uses alloc:
 a = v
 b = v
 c = v
 for i..3:
  c.push(i)
  c = b
  b = a
f1() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 s = v.as_slice()
 _ = h_idx(&v)
 s[0]
f2() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 s = v.as_slice()
 _ = h_guard(&v)
 s[0]
f3() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 s = v.as_slice()
 _ = h_fld(&v)
 s[0]
f4() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 s = v.as_slice()
 h_swap(&v)
 s[0]
""",
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "a3_h2_self_alias_mut_err", "temporal", "check", "err:E130",
        """import std/vec
struct S: v Vec<uint>
S.sneaky() uses alloc:
 p = self
 p.v.push(99)
f() uint uses alloc:
 s = S{v=vec.new<uint>()}
 s.v.push(1)
 sl = s.v.as_slice()
 s.sneaky()
 n = sl[0]
 drop_val(&s)
 n
""",
        selfhost_strict=True,
    ),
    Case(
        "a4_13_iface_local_inval_err", "temporal", "check", "err:E130",
        """import std/vec
iface Pusher: go() uses alloc
struct B: v vec.Vec<uint>
B.go() uses alloc: v.push(2)
struct W: p Pusher
run_p(p Pusher) uses alloc: p.go()
run_w(w W) uses alloc: w.p.go()
f1(b *B) uint uses alloc:
 p Pusher = b
 r = &b.v[0]
 run_p(p)
 *r
f2(b *B) uint uses alloc:
 w = W{p=b}
 r = &b.v[0]
 run_w(w)
 *r
""",
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "a4_14_skip_e130_idx_err", "temporal", "check", "err:E130",
        """import std/vec
struct Item: x uint
struct Outer: arr Item[2]
kill(v *vec.Vec<uint>) uint uses alloc:
 v.close()
 0
f() uint uses alloc:
 v = vec.new<uint>()
 v.push(1)
 r = &v[0]
 o = Outer{arr=[Item{x=1}, Item{x=2}]}
 _ = o.arr[kill(&v)].x
 n = *r
 v.close()
 n
""",
        allow_extra=("E123",),
        selfhost_strict=True,
    ),
    Case(
        "a4_15_sum_loop_ret_sat_err", "temporal", "check", "err:E130",
        """import std/vec
shift(a *uint, d *uint) *uint:
 p1 = a; p2 = d; p3 = d; p4 = d; p5 = d; p6 = d; p7 = d; p8 = d; p9 = d; p10 = d
 for i..12:
  p10 = p9; p9 = p8; p8 = p7; p7 = p6; p6 = p5; p5 = p4; p4 = p3; p3 = p2; p2 = p1
 p10
f(v *vec.Vec<uint>, d *uint) uint uses alloc:
 q = shift(&v[0], d)
 v.push(2)
 *q
""",
        selfhost_strict=True,
    ),
    Case(
        "w02_tuple_unpack_borrow_e130_err", "temporal", "check", "err:E130",
        """import std/vec
f() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 p, n = (&v[0], v.len)
 v.push(2)
 *p + n
""",
        selfhost_strict=True,
    ),
    Case(
        "unpack_component_owners", "temporal", "run", "pass",
        """import std/vec
main() uses alloc panic:
 a=vec.new<uint>(); a.push(1)
 b=vec.new<uint>(); b.push(2)
 x,n=(&a[0],a.len)
 p,q=(&a[0],&b[0])
 assert(*x==*p)
 p,q=(q,p)
 assert(*q==1)
 a.push(3)
 assert(n==1 && *p==2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[
        Case("unpack_" + label, "temporal", "check", result,
             """import std/vec
f() uint uses alloc:
 a=vec.new<uint>(); a.push(1)
 b=vec.new<uint>(); b.push(2)
 """ + body + "\n", selfhost_strict=True)
        for label, result, body in (
            ("replace_first", "err:E130", "a,p=(vec.new<uint>(),&a[0])\n *p"),
            ("replace_last", "err:E130", "p,a=(&a[0],vec.new<uint>())\n *p"),
            ("old_view", "err:E130", "r=&a[0]\n a,p=(vec.new<uint>(),r)\n *p"),
            ("swapped", "err:E130", "p=&a[0]; q=&b[0]\n p,q=(q,p)\n a.push(3)\n *q"),
            ("same", "err:E132", "p,q=(&a[0],&a[0])\n *p+*q"),
            ("slices", "pass", "p,q=(a.as_slice(),b.as_slice())\n a.push(3)\n q[0]"),
            ("bound", "pass", "pair=(&a[0],a.len)\n p,n=pair\n a.push(3)\n n"),
            ("old_count", "pass", "n=0\n p,n=(&a[0],a.len)\n a.push(3)\n n"),
        )
    ],
    Case(
        "w41_vec_slice_inval_e130_err", "temporal", "check", "err:E130",
        """import std/vec
f() uses alloc io:
 use v = vec.new<uint>()
 v.push(1); v.push(2)
 sl = v[0..2]
 v.push(3)
 print_u(sl[0])
""",
        selfhost_strict=True,
    ),
    Case(
        "w42_buf_slice_inval_e130_err", "temporal", "check", "err:E130",
        """import std/str
f() uses alloc io:
 use b = str.buf_new()
 b.push("hi")
 s str = b[0..2]
 b.push("!")
 puts(s)
""",
        selfhost_strict=True,
    ),
    Case(
        "w43_vec_for_iter_mut_e130_err", "temporal", "check", "err:E130",
        """import std/vec
f() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 for x in v:
  v.push(x)
""",
        selfhost_strict=True,
    ),
    Case(
        "w44_buf_for_iter_mut_e130_err", "temporal", "check", "err:E130",
        """import std/str
f() uses alloc:
 use b = str.buf_new()
 b.push("ab")
 for c in b:
  b.push_byte(c)
""",
        selfhost_strict=True,
    ),
    Case(
        "w47_vec_slice_return_param_ok", "temporal", "check", "pass",
        """import std/vec
f(v *vec.Vec<uint>) []uint: v[0..1]
""",
        selfhost_strict=True,
    ),
    Case(
        "w71_for_iter_ptr_struct_field_e130_err", "temporal", "check", "err:E130",
        """import std/vec
struct Holder: v vec.Vec<uint>
bad(h *Holder) uses alloc:
 for x in h.v:
  h.v.push(x)
""",
        selfhost_strict=True,
    ),
    Case(
        "w72_for_iter_self_field_e130_err", "temporal", "check", "err:E130",
        """import std/vec
struct Holder: v vec.Vec<uint>
Holder.bad() uses alloc:
 for x in v:
  v.push(x)
""",
        selfhost_strict=True,
    ),
    Case(
        "w73_for_iter_deref_param_e130_err", "temporal", "check", "err:E130",
        """import std/vec
bad(p *vec.Vec<uint>) uses alloc:
 for x in *p:
  p.push(x)
""",
        selfhost_strict=True,
    ),
    Case(
        "w86_push_fstr_invalidates_borrow", "temporal", "check", "err:E130",
        """import std/str
f() uint uses alloc:
 use b = str.buf_new()
 b.push("abc")
 s = b.as_str()
 b.push(f"x={s}")
 s.len
""",
        selfhost_strict=True,
    ),
]

CASES += [
    Case("vec_" + method + "_" + name, "temporal", "check", expected,
         """import std/vec
peek(v *vec.Vec<uint>) uint uses alloc:
 p=v.""" + method + "(0)" + (" else return 4" if method == "at" else "") + """
 """ + action + """
 *p
""", selfhost_strict=True)
    for method, name, action, expected in (
        ("at", "read", "_=v.len", "pass"),
        ("at", "const", "*p=3", "err:E114"),
        ("at", "growth", "v.push(9)", "err:E130"),
        ("at", "reserve", "v.reserve(10)", "err:E130"),
        ("at", "pop", "_=v.pop()", "err:E130"),
        ("at", "retain", "v.retain(|x| *x==0)", "err:E130"),
        ("ref", "const", "*p=3", "err:E114"),
        ("ref", "growth", "v.push(9)", "err:E130"),
        ("ref_mut", "pop", "_=v.pop()", "err:E130"),
    )
]

CASES += [
    Case("vec_ref_owner", "temporal", "run", "pass",
         """import std/vec
mut counter uint
struct Mark: n uint
Mark.close() uses state: counter+=n
struct Unit {}
Unit.close() uses state: counter+=1

main() uses alloc panic state:
 v=vec.new<Mark>()
 v.push(Mark{3})
 assert(v.ref(0).n==3)
 p=v.ref_mut(0)
 p.n+=4
 assert(v.ref(0).n==7 && counter==0)
 v.close()
 assert(counter==7)
 empty=vec.new<Unit>()
 empty.push(Unit{})
 assert((empty.ref(0) as uint)!=0 && (empty.ref_mut(0) as uint)!=0)
 empty.close()
 assert(counter==8)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("vec_ref_mut_const_receiver", "temporal", "check", "err:E114",
         """import std/vec
bad(v const *vec.Vec<uint>) *uint: v.ref_mut(0)
""", selfhost_strict=True),
]

CASES += [
    Case("vec_retained_" + name, "temporal", "check", expected,
         """import std/vec
struct Row: n uint
struct Table: rows vec.Vec<Row>
struct Holder: p *Table
grow(v *vec.Vec<Holder>) uses alloc panic: v[0].p.rows.reserve(32)
""" + code + "\n", selfhost_strict=True)
    for name, expected, code in (
        ("empty", "pass", """get(t *Table,i uint) *Row uses alloc panic:
 defer { use v=vec.new<Holder>(); v.reserve(2) }
 &t.rows[i]"""),
        ("mixed", "pass", """store(t *Table) uses alloc:
 use side=Table{vec.new<Row>()}
 use v=vec.new<Holder>()
 v.push(Holder{t})
 v.push(Holder{&side})"""),
        ("moved", "pass", """store(t *Table) uses alloc:
 use side=Table{vec.new<Row>()}
 v=vec.new<Holder>()
 v.push(Holder{t})
 u=v
 u.push(Holder{&side})"""),
        ("unrelated", "pass", """get(t *Table,i uint) uint uses alloc panic:
 r=&t.rows[i]
 use side=Table{vec.new<Row>()}
 use v=vec.new<Holder>()
 v.push(Holder{&side})
 grow(&v)
 r.n"""),
        ("direct", "err:E130", """get(t *Table,i uint) uint uses alloc panic:
 r=&t.rows[i]
 use v=vec.new<Holder>()
 v.push(Holder{t})
 v[0].p.rows.reserve(32)
 r.n"""),
        ("alias", "err:E130", """get(t *Table,i uint) uint uses alloc panic:
 use v=vec.new<Holder>()
 p=&v
 p.push(Holder{t})
 r=&t.rows[i]
 grow(&v)
 r.n"""),
        ("assigned", "err:E130", """get(t *Table,i uint,b bool) uint uses alloc panic:
 r=&t.rows[i]
 use side=Table{vec.new<Row>()}
 use v=vec.new<Holder>()
 v.push(Holder{&side})
 if b: v[0]=Holder{t}
 grow(&v)
 r.n"""),
        ("param", "err:E130", """get(v vec.Vec<Holder>,t,u *Table,i uint,b bool) uint uses alloc panic:
 r=if b: &t.rows[i] else: &u.rows[i]
 grow(&v)
 r.n"""),
        ("cleanup", "err:E130", """Holder.close() uses alloc: p.rows.reserve(32)
get(t *Table,i uint) *Row uses alloc panic:
 v=vec.new<Holder>()
 v.push(Holder{t})
 &t.rows[i]"""),
    )
]

CASES += [
    Case("field_call_" + name, "temporal", "check", expected,
         """import std/str
import std/vec
struct Doc: text str.Buf
struct Holder: p *Doc
Doc.grow() uses alloc:text.push("!")
grow(p *Doc) uses alloc:p.grow()
inspect(s,t *Doc) uint uses alloc panic:
 q=s; v=s.text.as_str()
 """ + call + "\n v.len\n", selfhost_strict=True)
    for name, call, expected in (
        ("helper", "grow(q)", "err:E130"), ("method", "q.grow()", "err:E130"),
        ("rebound", "q=t; grow(q)", "pass"),
        ("stored", 'use h=vec.new<Holder>(); p=&h; p.push(Holder{s}); h[0].p.grow()', "err:E130"),
    )
]
