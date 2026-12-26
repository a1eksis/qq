from . import ALL_RT_INTERP_PROFILES, Case
from .fields import deep_field, deep_types

CASES = [
    Case("array_result_escape", "temporal", "check", "err:E122", """one() byte[3] { a byte[3]; a }
pick() (byte[3],uint): (one(),3)
relay(s str) str: s
direct() str: one()
stored() str { a str=""; a=pick().0; a }
optional() ?str { a ?str=one(); a }
sliced() const []byte: pick().0[..]
forward() str: relay(one())
""", min_count=5, selfhost_strict=True),
    Case("array_result_copy", "temporal", "check", "pass", """struct Row: data byte[3], label str
one() byte[3] { a byte[3]; a }
copy() byte[3]: one()
row(s str) Row: Row{one(),s}
borrow(r const *Row) str: r.data
enum Block: Inline(byte[3]), View(str)
block() Block: Block.Inline(one())
run(g fn(byte[3]) str) str: g(one())
read(s str) uint: s.len
local() uint { a str=one(); a.len+read(one()) }
""", selfhost_strict=True),
    Case("array_views_copy", "temporal", "run", "pass", """import std/vec
import std/str
struct Row: labels str[2]
pair(s str) str[2]: [s,"end"]
copy(a str[2]) str[2]: a
save(p *Row,a str[2]) { b str[2]=a; *p=Row{b} }
main() uses alloc:
 b=str.buf_from("start")
 a=pair(b.as_str())
 r=Row{copy(a)}
 save(&r,[a[1],a[0]])
 v=vec.new<str[2]>()
 v.push(r.labels)
 assert(v[0][0]=="end"&&v[0][1]=="start")
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("array_views_invalidation", "temporal", "check", "err:E130", """import std/vec
import std/str
copy(a str[1]) str[1]: a
f() uses alloc:
 b=str.buf_from("x")
 a=[b.as_str()]
 v=vec.new<str[1]>()
 v.push(copy(a))
 b.push("y")
 _=v[0]
""", must_not_contain_re="E122", selfhost_strict=True),
    Case("array_views_storage", "temporal", "check", "err:E122", """import std/str
slice(xs str[1]) const []str: xs
temporary() str[1]: [[65 as byte,66 as byte]]
save(p *str[1],xs str[1],cond bool) uses alloc:
 b=str.buf_from("x")
 if cond: xs[0]=b.as_str()
 *p=xs
""", min_count=3, selfhost_strict=True),
    Case("array_views_projected", "temporal", "check", "err:E122", """struct Row: data byte[3]
struct View: s str
field(p *Row) View: View{p.data}
keep() View { r=Row{}; field(&r) }
row() str[1] { a byte[3][2]; [a[0]] }
ptr() str[1] { a byte[3]; p=&a; [*p] }
rows() str[1] { a byte[3][2]; p=a[..]; [p[0][..]] }
""", min_count=4, selfhost_strict=True),
    *[
        Case("array_views_" + name, "temporal", "check", "err:E130",
             f"""read(p *byte[3][2]) str[1]: [{expr}]
f() byte:
 a byte[3][2]
 b=read(&a)
 a[0][1]=7
 b[0][0]
""", must_not_contain_re="E122", selfhost_strict=True)
        for name, expr in (("implicit", "(*p)[0]"), ("cast", "(*p)[0] as str"), ("slice", "(*p)[0][..]"))
    ],
    Case("array_views_return", "temporal", "check", "err:E130", """import std/vec
view(x []byte[3]) str[1]: [x[0]]
f() uses alloc:
 v=vec.new<byte[3]>()
 v.push([1,2,3])
 borrowed=view(v[..])
 v[0][0]=9
 _=borrowed[0][0]
""", must_not_contain_re="E122", selfhost_strict=True),
    Case("array_views_cast_local", "temporal", "check", "err:E130", """f() byte:
 ba byte[4] = [10, 20, 30, 40]
 cb = ba as const []byte
 ba[0] = 0x7f
 cb[0]
""", must_not_contain_re="E122", selfhost_strict=True),
    Case("array_views_alias", "temporal", "check", "err:E132", """use_both(s str[1],p *byte): *p=s[0][0]
shared() { x byte[3]; a str[2]=[x,x]; _=a }
conflict() { x byte[3]; use_both([x],&x[0]) }
mutable() { x byte[3]; a bytes[2]=[x,x as bytes]; _=a }
""", min_count=2, selfhost_strict=True),
    *[
        Case("receiver_format_cursor_" + name, "temporal", "check", expected,
             f"""struct Cursor: src str
Cursor.size() uint: {body}
read(s str) ?uint {{ c=Cursor{{s}}; c.size() }}
f() ?uint uses alloc: read(f"v={{1}}")
""", selfhost_strict=True)
        for name, body, expected in (("safe", "src.len", "pass"), ("opaque", "trust { src.len }", "err:E122"))
    ],
    Case(
        "t01_ret_local_ref", "temporal", "check", "err:E122",
        """f() *int:
 x = 1 as int
 return &x
""",
        must_contain=("return the value itself",), selfhost_strict=True,
    ),
    Case(
        "t02_ret_local_arr_slice", "temporal", "check", "err:E122",
        """f() []byte:
 a byte[4]
 return a[0..2]
""",
        must_contain=("return the array by value",), selfhost_strict=True,
    ),
    Case(
        "t03_store_local_out_param", "temporal", "check", "err:E122",
        """f(out **int):
 x = 1 as int
 *out = &x
""",
        must_contain=("through a parameter", "copy the value or borrow from the caller"), selfhost_strict=True,
    ),
    *[
        Case("receiver_address_" + field, "temporal", "check", expected,
             f"""import std/str
struct Cell: n uint
Cell.at<T>(key T) *uint: &self.n
Cell.slot() *uint: &self.n
iface Ref: slot() *uint
struct Data: cell Cell, body Buf
struct Pair: owned Data, linked *Data
probe(src *Data, text *str, item **uint) uses alloc:
 p=Pair{{Data{{Cell{{1}},str.buf_new()}},src}}
 *text=(&p.{field}.body).as_str()
 *item=(&p.{field}.cell).at<uint>(0)
 *item=(&p.{field}.cell).at(0)
 *item=(&p.{field}.cell as Ref).slot()
""", min_count=4, selfhost_strict=True)
        for field, expected in (("owned", "err:E122"), ("linked", "pass"))
    ],
    Case(
        "t04_push_local_into_vec", "temporal", "check", "err:E122",
        """import std/vec
f(v *vec.Vec<*int>) uses alloc:
 x = 1 as int
 v.push(&x)
""",
        selfhost_strict=True,
    ),
    Case(
        "c5_ret_temp_escape_err", "temporal", "check", "err:E122",
        """struct S: x uint
f1() *S: &S{x=1}
f2() *uint: &[1, 2][0]
f3() []uint: [1, 2]
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "c5_indirect_escape_err", "temporal", "check", "err:E122",
        """id(p *uint) *uint: p
iface I:
 id(p *uint) *uint
f1() *uint:
 x = 1
 fp = id
 fp(&x)
f2(i I) *uint:
 x = 1
 i.id(&x)
""",
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "c5_global_escape_err", "temporal", "check", "err:E122",
        """mut G ?*uint
save(p *uint) uses state: G = p
f1() uses state:
 x = 1
 G = &x
f2() uses state:
 x = 1
 save(&x)
""",
        min_count=2, must_contain=("cannot store a local reference in a global", "copy the value or borrow global data"),
        selfhost_strict=True,
    ),
    Case(
        "c5_catch_loop_escape_err", "temporal", "check", "err:E122",
        """g() uint!e: fail e
f1(d *uint) *uint:
 x = 1
 p = d
 _ = g() catch { _: if true { p = &x; 0 } else { 0 } }
 p
f2(d *uint) *uint:
 p = d
 for i..2:
  x = i
  if i == 1: p = &x
 p
""",
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "a3_h3_escape_gaps_err", "temporal", "check", "err:E122",
        """struct S: x uint
S.get() *uint: &x
mut GP ?*uint
S.leak() uses state: GP = &x
struct W: sl []uint
id(p **uint) **uint: p
f1() *uint:
 s = S{x=1}
 with &s
 &x
f2() *uint: S{x=42}.get()
f3() W: W{sl=[1, 2, 3]}
f4(out **uint):
 x = 1
 p = id(out)
 *p = &x
f5() uses state:
 s = S{x=1}
 s.leak()
""",
        min_count=5,
        selfhost_strict=True,
    ),
    Case(
        "a4_16_sum_local_field_store_err", "temporal", "check", "err:E122",
        """struct S: p ?*uint
wrap(a *uint) S:
 s = S{p=none}
 s.p = a
 return s
f() S:
 x = 1
 wrap(&x)
""",
        selfhost_strict=True,
    ),
    Case(
        "a4_18_sum_iface_glob_err", "temporal", "check", "err:E122",
        """iface S: put(p *uint) uses mem
h1(s S, p *uint) uses mem: s.put(p)
h2(g fn(*uint), p *uint): g(p)
f1(s S) uses mem:
 x = 1
 h1(s, &x)
f2(g fn(*uint)):
 x = 1
 h2(g, &x)
""",
        min_count=2,
        must_contain=("call may store a local reference in a global", "pass a value or borrow global data"),
        selfhost_strict=True,
    ),
    Case(
        "a5_c5_if_bind_err", "temporal", "check", "err:E122",
        "f(out ?**uint):\n x = 1\n if p = out: *p = &x\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c5_elif_bind_err", "temporal", "check", "err:E122",
        "f(c bool, out ?**uint):\n x = 1\n if c: _ = 0\n elif p = out: *p = &x\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c5_match_bind_err", "temporal", "check", "err:E122",
        "enum E: P(**uint), N\nf(e E):\n x = 1\n match e:\n  P(p): *p = &x\n  N: _ = 0\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c5_for_bind_err", "temporal", "check", "err:E122",
        "f(ps []**uint):\n x = 1\n for p in ps: *p = &x\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_h4_fnptr_escape_err", "temporal", "check", "err:E122",
        "f(fp fn(*uint)):\n x = 1\n fp(&x)\n",
        selfhost_strict=True,
    ),
    Case(
        "p07_par_lockguard_escape_err", "temporal", "check", "err:E122",
        """import std/par
f() *uint uses alloc sync:
 use lk = par.locked<uint>(10)
 use g = lk.lock()
 g.as_mut()
""",
        selfhost_strict=True,
    ),
    Case(
        "p14_lambda_safety_e122_err", "temporal", "check", "err:E122",
        """apply(f fn(uint) *uint, x uint) *uint: (f)(x)
f() *uint: apply(|x| { y = x; &y }, 1)
""",
        selfhost_strict=True,
    ),
    Case(
        "w01_tuple_ret_local_ref_err", "temporal", "check", "err:E122",
        """f() (uint, *uint):
 x = 10
 (x, &x)
""",
        selfhost_strict=True,
    ),
    Case(
        "w09_opt_try_dangling_ret_e122_err", "temporal", "check", "err:E122",
        """get(x uint) ?uint: if x > 0: x else: none
bad() ?*uint:
 v = get(1)?
 &v
""",
        selfhost_strict=True,
    ),
    Case(
        "w14_enum_method_ret_local_e122_err", "temporal", "check", "err:E122",
        """enum E: A(v uint)
E.bad() *uint:
 x = 1
 &x
""",
        selfhost_strict=True,
    ),
    Case(
        "w26_clos_escape_ret_e122_err", "temporal", "check", "err:E122",
        """bad() Fn(uint) uint:
 x = 42
 |y| x + y
""",
        must_contain=("use a 'move' closure with OwnedFn",), selfhost_strict=True,
    ),
    Case(
        "w27_clos_escape_local_var_e122_err", "temporal", "check", "err:E122",
        """bad() Fn(uint) uint:
 x = 42
 f Fn(uint) uint = |y| x + y
 f
""",
        selfhost_strict=True,
    ),
    Case(
        "w28_clos_escape_global_e122_err", "temporal", "check", "err:E122",
        """mut g ?Fn(uint) uint = none
bad() uses state:
 x = 42
 g = |y| x + y
""",
        selfhost_strict=True,
    ),
    Case(
        "w29_clos_escape_out_param_e122_err", "temporal", "check", "err:E122",
        """bad(out *Fn(uint) uint):
 x = 42
 *out = |y| x + y
""",
        selfhost_strict=True,
    ),
    Case(
        "w45_vec_slice_return_local_e122_err", "temporal", "check", "err:E122",
        """import std/vec
f() []uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 v[0..1]
""",
        must_contain=("return the buffer",), selfhost_strict=True,
    ),
    Case(
        "w46_buf_slice_return_local_e122_err", "temporal", "check", "err:E122",
        """import std/str
f() str uses alloc:
 use b = str.buf_new()
 b.push("ab")
 b[0..2]
""",
        selfhost_strict=True,
    ),
    Case(
        "w49_clos_global_store_find_by_e122_err", "temporal", "check", "err:E122",
        """import std/vec
struct Box: n uint
mut G const *Box = trust { 0 as const *Box }
f() uses alloc state:
 use v = vec.new<Box>()
 v.push(Box{n=42})
 _ = v.find_by(|p| { G = p; false })
""",
        allow_extra=("E105",),
        selfhost_strict=True,
    ),
    Case(
        "w50_clos_global_store_direct_e122_err", "temporal", "check", "err:E122",
        """mut G const *uint = trust { 0 as const *uint }
call_it(p const *uint, cb Fn(const *uint) bool uses state) bool uses state: cb(p)
f() uses state:
 x = 7
 _ = call_it(&x, |p| { G = p; false })
""",
        selfhost_strict=True,
    ),
    Case(
        "w67_clos_ret_dangling_ptr_e122_err", "temporal", "check", "err:E122",
        """bad() *uint:
 x = 42
 f Fn() *uint = || { &x }
 f()
""",
        selfhost_strict=True,
    ),
    Case(
        "w69_clos_store_local_cap_e122_err", "temporal", "check", "err:E122",
        """f():
 x0 = 0
 leaked = &x0
 c Fn() void = || { y = 99; leaked = &y }
 c()
""",
        selfhost_strict=True,
    ),
    Case(
        "w70_clos_store_param_cap_e122_err", "temporal", "check", "err:E122",
        """apply(cb Fn(*uint) void):
 x = 42
 cb(&x)
f():
 x0 = 0
 leaked = &x0
 apply(|p *uint| { leaked = p })
""",
        selfhost_strict=True,
    ),
    Case(
        "w75_vec_slice_defer_glob_e122_err", "temporal", "check", "err:E122",
        """import std/vec
mut G_SL []uint
bad(v *vec.Vec<uint>) uses alloc state:
 defer { v.close() }
 G_SL = v[0..v.len]
""",
        selfhost_strict=True,
    ),
    Case(
        "w76_vec_slice_temp_ret_e122_err", "temporal", "check", "err:E122",
        """import std/vec
mk() vec.Vec<uint> uses alloc { v = vec.new<uint>(); v.push(1); v }
bad() []uint uses alloc: mk()[0..1]
""",
        selfhost_strict=True,
    ),
    Case(
        "w105_match_alias", "temporal", "check", "err:E122",
        """enum E: P(**uint), N
f(e *E):
 x=1
 match e { E.P(p): *p=&x, E.N: _=0 }
""", selfhost_strict=True,
    ),
    Case(
        "w122_deep_field_escape", "temporal", "check", "err:E122",
        deep_types + f"""struct S70: value *uint
f(x *S0):
 a=1
 {deep_field}=&a
""", selfhost_strict=True,
    ),
    Case(
        "w107_alternative_alias", "temporal", "check", "err:E122",
        """enum E: A(**uint), B(**uint), End
f(e *E):
 x=1
 match e { E.A(p) | B(p): *p=&x, _: return }
""", selfhost_strict=True,
    ),
    Case(
        "web_input_borrow_ends_at_callback", "temporal", "check", "err:E122",
        """import std/web
mut held str
save(text str) uses state: held=text
main() uses io state: web.on_text(web.body(),save)
""",
        selfhost_strict=True, expected_file="std/web.qq",
    ),
]

# Slot zero belongs to the receiver. Exercise both ends of the store matrix, including bit 63.
for width in (16, 63):
    padding = "".join(f"a{i}," for i in range(width - 3)) + "z uint"
    values = ",".join(map(str, range(width - 2)))
    for dst_last in (False, True):
        params = f"v *uint,{padding},out *Row" if dst_last else f"out *Row,{padding},v *uint"
        args = f"x,{values},out" if dst_last else f"out,{values},x"
        for action, body, want in (("read", "_=v", "pass"), ("store", "out.p=v", "err:E122")):
            CASES.append(Case(
                f"wide_{action}_{width}_{'last' if dst_last else 'first'}", "temporal", "check", want,
                f"""struct Row: p *uint
take({params}): {body}
relay(out *Row,x *uint): take({args})
probe(out *Row) {{ x=1; relay(out,&x) }}
""", selfhost_strict=True,
            ))

for width in (16, 63, 64):
    pad = "".join(f"n{i} uint," for i in range(width - 1))
    args = "0," * (width - 1)
    middle = "".join(f"n{i} uint," for i in range(width - 2))
    for kind, ref, expected in (("copy", "", "pass"), ("ptr", "*", "err:E114")):
        CASES.append(Case(
            f"wide_{kind}_{width}", "temporal", "check", expected,
            f"""struct S: text str
S.set(v str): text=v
S.forward({pad}x {ref}S): x.set(text)
probe(s const *S,x {ref}S): s.forward({args}x)
""", selfhost_strict=True,
        ))
    CASES.append(Case(
        f"wide_global_{width}", "temporal", "check", "err:E122",
        f"""struct Row: p ?*uint
mut saved Row
take(v *uint,{middle}out *Row): out.p=v
relay(v *uint) uses state: take(v,{args[2:]}&saved)
probe() uses state {{ x=1; relay(&x) }}
""", selfhost_strict=True,
    ))

_WRAP_OUT = "struct Out: p **uint\nstore_it(o Out,x *uint): *(o.p)=x\n"
_WRAP_REPLACE = _WRAP_OUT + """read() uint:
 old=0
 p=&old
 out=Out{&p}
 put=store_it
 first=1
 n=2
 put(out,&first)
 put(out,&n)
 """
_WRAP_TUP = "store_t(o (**uint,uint),x *uint): *(o.0)=x\n"
_WRAP_BOX = """struct Box: n uint
struct Out: p **uint
Box.stash(out **uint): *out=&n
Box.stash_w(o Out): *(o.p)=&n
"""
_WRAP_VIEW = "struct Out: p *Slot\nstore_v(o Out,s str): o.p.text=s"


def _stored_view(name, body, decl=_WRAP_VIEW, params=""):
    src = f"""import std/str
struct Slot: text str
{decl}
f({params}) uint uses alloc:
 slot=Slot{{"s"}}
 use b=str.buf_new(); b.push("one")
 {body}
 b.push("two")
 slot.text.len
"""
    return Case(name, "temporal", "check", "err:E130", src, selfhost_strict=True,
                must_contain=("invalidated by mutation of 'b'",))


CASES.extend([
    Case("wrapper_store_struct_direct", "temporal", "check", "err:E122",
         _WRAP_OUT + "sneaky(out **uint) { x=3405691582; store_it(Out{p=out},&x) }\n", selfhost_strict=True),
    Case("wrapper_store_struct_fnptr", "temporal", "check", "err:E122",
         _WRAP_OUT + "sneaky(out **uint) { x=3405691582; fp=store_it; fp(Out{p=out},&x) }\n", selfhost_strict=True),
    Case("wrapper_store_struct_local", "temporal", "check", "err:E122",
         _WRAP_OUT + "sneaky(out **uint) { x=3405691582; o=Out{p=out}; store_it(o,&x) }\n", selfhost_strict=True),
    Case("wrapper_replace_previous", "temporal", "check", "pass",
         _WRAP_REPLACE + "first=3\n *p\n", selfhost_strict=True),
    Case("wrapper_replace_current", "temporal", "check", "err:E130",
         _WRAP_REPLACE + "n=3\n *p\n", selfhost_strict=True,
         must_contain=("use of 'p' invalidated by mutation of 'n'",)),
    Case("wrapper_store_tuple_lit", "temporal", "check", "err:E122",
         _WRAP_TUP + "sneaky(out **uint) { x=1; store_t((out,1),&x) }\n", selfhost_strict=True),
    Case("wrapper_store_tuple_local", "temporal", "check", "err:E122",
         _WRAP_TUP + "sneaky(out **uint) { x=1; t=(out,1); store_t(t,&x) }\n", selfhost_strict=True),
    Case("wrapper_store_recv_plain", "temporal", "check", "err:E122",
         _WRAP_BOX + "sneaky(out **uint) { b=Box{42}; b.stash(out) }\n", selfhost_strict=True),
    Case("wrapper_store_recv_wrapper", "temporal", "check", "err:E122",
         _WRAP_BOX + "sneaky(out **uint) { b=Box{42}; b.stash_w(Out{p=out}) }\n", selfhost_strict=True),
    Case("wrapper_store_recv_val_param", "temporal", "check", "err:E122",
         _WRAP_BOX + "sneaky(b Box,out **uint): b.stash(out)\n", selfhost_strict=True),
    Case("wrapper_store_recv_view_param_ok", "temporal", "check", "pass",
         "struct View: s str\nView.stash(out *str): *out=s\nok_view(v View,out *str): v.stash(out)\n", selfhost_strict=True),
    Case("wrapper_store_recv_ptr_param_ok", "temporal", "check", "pass",
         _WRAP_BOX + "ok_stash(b *Box,out **uint): b.stash(out)\n", selfhost_strict=True),
    Case("wrapper_store_recv_wrapper_param_ok", "temporal", "check", "pass",
         _WRAP_BOX + "ok_stash_w(b *Box,out **uint): b.stash_w(Out{p=out})\n", selfhost_strict=True),
    Case("wrapper_store_iface_recv_stash", "temporal", "check", "err:E122",
         """struct Box: n uint
iface Stasher: stash(out **uint)
Box.stash(out **uint): *out=&n
sneaky(out **uint):
 b=Box{42}
 s Stasher=&b
 s.stash(out)
""", selfhost_strict=True),
    _stored_view("wrapper_store_view_lit", "store_v(Out{p=&slot},b.as_str())"),
    _stored_view("wrapper_store_view_local", "o=Out{p=&slot}\n store_v(o,b.as_str())"),
    _stored_view("wrapper_store_view_mixed",
                 "use aux=str.buf_new()\n m=Mixed{buf=&aux,p=&slot}\n store_m(m,b.as_str())",
                 "struct Mixed: buf *Buf, p *Slot\nstore_m(m Mixed,s str): m.p.text=s"),
    _stored_view("wrapper_store_view_indirect_fnptr",
                 "cb fn(Out,str)=noop_v\n if flag: cb=store_v\n cb(Out{p=&slot},b.as_str())",
                 _WRAP_VIEW + "\nnoop_v(o Out,s str): _=o.p.text.len+s.len", params="flag bool"),
    _stored_view("wrapper_store_view_method_recv", "o=Out{p=&slot}\n o.put(b.as_str())",
                 _WRAP_VIEW + "\nOut.put(s str): p.text=s"),
    Case("wrapper_store_view_peek_ok", "temporal", "check", "pass",
         """import std/str
struct Slot: text str
struct Out: p *Slot
peek_v(o Out,s str): _=o.p.text.len+s.len
f() uint uses alloc:
 slot=Slot{"s"}
 use b=str.buf_new(); b.push("one")
 peek_v(Out{p=&slot},b.as_str())
 b.push("two")
 slot.text.len
""", selfhost_strict=True),
    Case("wrapper_store_view_label_ok", "temporal", "check", "pass",
         """import std/str
struct Slot: text str
struct Out: p *Slot, label str
store_v(o Out,s str): o.p.text=s
f() uint uses alloc:
 slot=Slot{"s"}
 use b1=str.buf_new(); b1.push("lbl")
 use b2=str.buf_new(); b2.push("one")
 o=Out{p=&slot,label=b1.as_str()}
 store_v(o,b2.as_str())
 b2.push("two")
 b1.as_str().len
""", selfhost_strict=True),
    Case("temp_array_escape", "temporal", "check", "err:E122",
         """struct Wrap: a uint[2]
mut g = ""
ret_lit(x uint) []uint: [x,x+1][..]
out_lit(out *[]uint,x uint): *out=[x,x+1][..]
glob_lit(c byte) uses state: g=[c,c,c,c][..] as str
store_slice(out *[]uint,s []uint): *out=s
call_lit(out *[]uint,x uint): store_slice(out,[x,x+1])
field_lit(x uint) []uint: Wrap{a=[x,x+1]}.a[..]
if_lit(x uint) []uint: (if x>0: [x,x+1] else: [0,0])[..]
""", min_count=6, selfhost_strict=True),
    Case("loop_var_pointer_escape", "temporal", "check", "err:E122",
         """for_iter_esc(arr []uint) uint:
 p ?const *uint=none
 for x in arr:
  if x==10: p=&x
 if p as q: return *q
 0
for_range_esc() uint:
 p ?const *uint=none
 for i..3: p=&i
 if p as q: return *q
 0
for_body_break_esc() uint:
 p ?*uint=none
 for i..3:
  y=i+1
  p=&y
  break
 if p as q: return *q
 0
""", min_count=3, selfhost_strict=True),
    Case("loop_var_pointer_ok", "temporal", "check", "pass",
         """elem_addr_ok(arr []uint) uint:
 p ?const *uint=none
 for i..arr.len:
  if arr[i]==10: p=&arr[i]
 if p as q: return *q
 0
local_use_ok(arr []uint) uint:
 sum=0
 for x in arr:
  q=&x
  sum+=*q
 sum
iter_view_ok(xs []str) str:
 best=""
 for s in xs:
  if s.len>best.len: best=s
 best
""", selfhost_strict=True),
    Case("with_copy_stack_escape", "temporal", "check", "err:E122",
         """struct Leaf: x int, buf byte[4], grid byte[4][2], q const *int, s const []byte
struct Wrap: leaf Leaf
struct ArrWrap: items Leaf[2]
struct Out: p const *byte, s const []byte
Leaf.view() const []byte: buf[..]
make_leaf() Leaf: Leaf{x=1, buf=[1,2,3,4], grid=[[1,2,3,4],[5,6,7,8]], q=trust { 0 as const *int }, s="ok"}
mut G Leaf = Leaf{x=1, buf=[1,2,3,4], grid=[[1,2,3,4],[5,6,7,8]], q=trust { 0 as const *int }, s="ok"}
deref_addr(p const *Leaf) const *int { with *p; &x }
deref_slice(p const *Leaf) const []byte { with *p; buf[..] }
deref_coerce(p const *Leaf) const []byte { with *p; buf }
deref_cast(p const *Leaf) const []byte { with *p; buf as const []byte }
deref_ptr(p const *Leaf) const *byte uses mem { with *p; buf.ptr }
field_addr(p const *Wrap) const *int { with p.leaf; &x }
field_slice(p const *Wrap) const []byte { with p.leaf; buf[..] }
deref_field_addr(p const *Wrap) const *int { with (*p).leaf; &x }
deref_field_coerce(p const *Wrap) const []byte { with (*p).leaf; buf }
call_addr() const *int { with make_leaf(); &x }
call_slice() const []byte { with make_leaf(); buf[..] }
glob_addr() const *int uses state { with G; &x }
glob_coerce() const []byte uses state { with G; buf }
idx_addr(arr const []Leaf) const *int { with arr[0]; &x }
idx_slice(arr const []Leaf) const []byte { with arr[0]; buf[..] }
nested_leaf_addr(p const *Wrap) const *int { with *p; with leaf; &x }
nested_leaf_slice(p const *Wrap) const []byte { with *p; with leaf; buf[..] }
nested_field_ptr(p const *Wrap) const *byte uses mem { with *p; leaf.buf.ptr }
nested_grid_ptr(p const *Wrap) const *byte uses mem { with *p; leaf.grid[0].ptr }
nested_arr_ptr(p const *ArrWrap) const *byte uses mem { with *p; items[0].buf.ptr }
nested_method_view(p const *Wrap) const []byte { with *p; leaf.view() }
nested_out_ptr(p const *Wrap, o *Out) uses mem { with *p; o.p = leaf.buf.ptr }
nested_out_slice(p const *Wrap, o *Out) { with *p; o.s = leaf.buf }
local_val_esc() const *int { a int = 7; l = Leaf{x=1, buf=[1,2,3,4], grid=[[1,2,3,4],[5,6,7,8]], q=&a, s="ok"}; with l; q }
""", min_count=24, selfhost_strict=True),
    Case("with_copy_stack_escape_ok", "temporal", "check", "pass",
         """struct Leaf: x int, buf byte[4], grid byte[4][2], q const *int, s const []byte
struct Wrap: leaf Leaf
struct PtrWrap: ptr const *Leaf
struct StrLeaf: labels str[2]
Leaf.view() const []byte: buf[..]
mut G Leaf = Leaf{x=1, buf=[1,2,3,4], grid=[[1,2,3,4],[5,6,7,8]], q=trust { 0 as const *int }, s="ok"}
copied_ptr(p const *Leaf) const *int { with *p; q }
copied_slice(p const *Leaf) const []byte { with *p; s }
nested_copied_ptr(p const *Wrap) const *int { with *p; leaf.q }
nested_copied_slice(p const *Wrap) const []byte { with *p; leaf.s }
copied_slice_ptr(p const *Wrap) const *byte uses mem { with *p; leaf.s.ptr }
copied_ptr_field_addr(p const *PtrWrap) const *int { with *p; &ptr.x }
copied_ptr_field_view(p const *PtrWrap) const []byte { with *p; ptr.view() }
ptr_with_addr(p const *Leaf) const *int { with p; &x }
ptr_with_slice(p const *Leaf) const []byte { with p; buf[..] }
ptr_with_view(p const *Wrap) const []byte { with p; leaf.view() }
ret_arr_copy(p const *Leaf) byte[4] { with *p; buf }
ret_nested_arr_copy(p const *Wrap) byte[4] { with *p; leaf.buf }
ret_nested_grid_copy(p const *Wrap) byte[4] { with *p; leaf.grid[0] }
copied_str_elem(p const *StrLeaf) str { with *p; labels[0] }
copied_str_arr(p const *StrLeaf) str[2] { with *p; a = labels; a }
glob_ptr_addr() const *int uses state { with &G; &x }
glob_copy_field() const []byte uses state { with G; s }
""", selfhost_strict=True),
    Case("own_param_out_escape_err", "temporal", "check", "err:E122",
         """import std/str
import std/vec
struct Dst: s str
struct Pack: b str.Buf
struct SlDst: xs []uint
struct PtrDst: p *uint
save_str(d *Dst, b str.Buf) uses alloc: d.s = b.as_str()
save_coerce(d *Dst, p Pack) uses alloc: d.s = p.b
save_slice(d *SlDst, v vec.Vec<uint>) uses alloc: d.xs = v[..]
save_elem_addr(d *PtrDst, v vec.Vec<uint>) uses alloc: d.p = &v[0]
""", min_count=4, selfhost_strict=True),
    Case("own_param_iter_escape_err", "temporal", "check", "err:E122",
         """import std/cli
import std/fs
import std/owned_map
struct Dst: s str
save_dir(d *Dst, dl fs.DirList) uses alloc:
 for name, _ in dl.iter(): d.s = name
save_lines(d *Dst, ls fs.Lines) uses alloc:
 for line in ls.iter(): d.s = line
save_cli(d *Dst, a cli.Args) uses alloc:
 for v in a.values("k"): d.s = v
save_omap_iter(d *Dst, m owned_map.OwnedStrMap<uint>) uses alloc:
 for k, _ in m.iter(): d.s = k
save_omap_key(d *Dst, m owned_map.OwnedStrMap<uint>) uses alloc:
 d.s = m.key_at(0)
""", min_count=5, selfhost_strict=True),
    Case("own_param_global_escape_err", "temporal", "check", "err:E122",
         """import std/str
struct Pack: b str.Buf
mut g str = ""
set_g(s str) uses state: g = s
save_glob(b str.Buf) uses alloc state: g = b.as_str()
save_glob_call(b str.Buf) uses alloc state: set_g(b.as_str())
save_glob_pack(p Pack) uses alloc state: g = p.b.as_str()
""", min_count=3, selfhost_strict=True),
    Case("own_param_callable_escape_err", "temporal", "check", "err:E122",
         """import std/str
struct Dst: s str
struct Saver: tag uint
iface ISaver: put(d *Dst, b str.Buf) uses alloc
save_impl(d *Dst, b str.Buf) uses alloc: d.s = b.as_str()
Saver.put(d *Dst, b str.Buf) uses alloc: d.s = b.as_str()
call_clos(f Fn(*Dst, str.Buf) uses alloc, d *Dst, b str.Buf) uses alloc: f(d, b)
call_raw(f fn(*Dst, str.Buf), d *Dst, b str.Buf) uses alloc: f(d, b)
call_iface(s ISaver, d *Dst, b str.Buf) uses alloc: s.put(d, b)
call_open_view(f Fn(*Dst, str), d *Dst, b str.Buf) uses alloc: f(d, b.as_str())
call_open_coerce(f Fn(*Dst, str), d *Dst, b str.Buf) uses alloc: f(d, b)
call_open_addr(f Fn(*Dst, *str.Buf), d *Dst, b str.Buf) uses alloc: f(d, &b)
clos_env_escape(d *Dst) uses alloc:
 b = str.buf_from("env")
 c Fn(*Dst) = |out| { out.s = b.as_str() }
 c(d)
""", min_count=6, selfhost_strict=True),
    Case("own_param_self_and_wrap_escape_err", "temporal", "check", "err:E122",
         """import std/str
struct Dst: s str
struct Save: s str
Save.put(b str.Buf) uses alloc: s = b.as_str()
struct Wrap: b str.Buf, dst *Dst
Wrap.save(): dst.s = b.as_str()
wrap_self_store(w Wrap) uses alloc: w.save()
wrap_ext_local(w Wrap) uses alloc:
 loc = str.buf_from("loc")
 w.dst.s = loc.as_str()
""", min_count=3, selfhost_strict=True),
    Case("own_param_method_escape_err", "temporal", "check", "err:E122",
         """import std/str
struct Dst: s str
struct Pack: b str.Buf
Pack.save(d *Dst): d.s = b.as_str()
Pack.get() str: b.as_str()
struct Runner: tag uint
Runner.run(p Pack) str uses alloc: p.get()
consume_and_save(p Pack, d *Dst) uses alloc: p.save(d)
method_param_get(p Pack) str uses alloc: p.get()
""", min_count=3, selfhost_strict=True),
    Case("own_param_trusted_pack_hardened_err", "temporal", "check", "err:E122",
         """import std/str
consume(b str.Buf) uint uses alloc: b.len
swap_out(b str.Buf) str.Buf uses alloc: str.buf_from("fresh")
struct BadPtr: p *str.Buf, raw str.Buf
struct WrapPtr: p *str.Buf
struct BadNested: w WrapPtr, raw str.Buf
struct BadOpt: p ?*str.Buf, raw str.Buf
struct BadClos: f Fn() uint, raw str.Buf
struct HasArr: arr byte[4], b str.Buf
struct BadArr: s []byte, p HasArr
struct BadPiggy: t str, s []int, raw str.Buf
struct BadConsume: text str, n uint
struct BadSwap: text str, raw str.Buf
struct BadTwo: a str, b str, raw str.Buf, n uint
mut g_bad BadConsume = BadConsume{text="", n=0}
close_buf(b *str.Buf) uint uses alloc { b.close(); 1 }
bad_ptr(raw str.Buf) BadPtr { p = &raw; trust { BadPtr{p raw} } }
bad_nested(raw str.Buf) BadNested { p = &raw; trust { BadNested{WrapPtr{p} raw} } }
bad_opt(raw str.Buf) BadOpt { p ?*str.Buf = &raw; trust { BadOpt{p raw} } }
bad_clos(raw str.Buf) BadClos { f Fn() uint = || raw.len; trust { BadClos{f raw} } }
bad_arr(p HasArr) BadArr { s = p.arr[..]; trust { BadArr{s p} } }
bad_piggy(raw str.Buf) BadPiggy { t = raw.as_str(); trust { BadPiggy{t [1, 2, 3] raw} } }
bad_consume_ret(raw str.Buf) BadConsume uses alloc { s = raw.as_str(); trust { BadConsume{text=s, n=consume(raw)} } }
bad_consume_out(out *BadConsume, raw str.Buf) uses alloc { s = raw.as_str(); *out = trust { BadConsume{text=s, n=consume(raw)} } }
bad_consume_glob(raw str.Buf) uses alloc state { s = raw.as_str(); g_bad = trust { BadConsume{text=s, n=consume(raw)} } }
bad_swap_ret(raw str.Buf) BadSwap uses alloc { s = raw.as_str(); trust { BadSwap{text=s, raw=swap_out(raw)} } }
bad_swap_out(out *BadSwap, raw str.Buf) uses alloc { s = raw.as_str(); drop_val(out); *out = trust { BadSwap{text=s, raw=swap_out(raw)} } }
bad_two_consume(raw, side str.Buf) BadTwo uses alloc { a = raw.as_str(); b = side.as_str(); trust { BadTwo{a=a, b=b, raw=raw, n=consume(side)} } }
bad_two_close(raw, side str.Buf) BadTwo uses alloc { a = raw.as_str(); b = side.as_str(); trust { BadTwo{a=a, b=b, raw=raw, n=close_buf(&side)} } }
""", min_count=13, selfhost_strict=True),
    Case("own_param_move_and_borrow_ok", "temporal", "check", "pass",
         """import std/str
import std/vec
struct Dst: s str
struct DstBuf: b str.Buf
struct Holder: b str.Buf
struct Pack: b str.Buf
Pack.save(d *Dst): d.s = b.as_str()
Pack.get() str: b.as_str()
move_out(d *DstBuf, b str.Buf) uses alloc:
 drop_val(d)
 *d = DstBuf{b=b}
Holder.take_buf(b str.Buf) uses alloc:
 drop_val(&self.b)
 self.b = b
ret_buf(b str.Buf) str.Buf uses alloc: b
move_impl(d *DstBuf, b str.Buf) uses alloc:
 drop_val(d)
 *d = DstBuf{b=b}
call_move(f Fn(*DstBuf, str.Buf) uses alloc, d *DstBuf, b str.Buf) uses alloc: f(d, b)
borrow_mut_ptr(d *Dst, b *str.Buf): d.s = b.as_str()
borrow_const_ptr(d *Dst, b const *str.Buf): d.s = b.as_str()
borrow_pack_ptr(p *Pack, d *Dst) str:
 p.save(d)
 p.get()
vec_str_elem_ok(d *Dst, v vec.Vec<str>) str uses alloc:
 s = v.get(0)
 d.s = s
 s
""", selfhost_strict=True),
])
