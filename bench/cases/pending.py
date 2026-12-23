"""An earlier operand owns its result until the enclosing call or literal succeeds."""
from . import ALL_RT_INTERP_PROFILES, Case
from .implicit import _check, _run

_GATE = """gate(ok bool) uint!bad uses state { record(3); ok else bad; 5 }
relay<T>(x T) T: x
fresh() Leaf: Leaf{1}
maybe(ok bool) Leaf!bad { ok else bad; Leaf{1} }
opt(ok bool) ?Leaf: if ok: Leaf{1} else: none
send(x Leaf,n uint) uses state: record(n)
send2(a,b Leaf,n uint) uses state: record(n)
"""

_STORAGE_FIELDS = """import std/vec
import std/str
make(n uint) Vec<uint> uses alloc { v=vec.with_cap<uint>(3); v.push(n); v }
build() Buf uses alloc { b=str.buf_new(); b.push("ok"); b.push_byte('!'); return b }
label(i uint) Buf uses alloc { b=str.buf_new(); b.push("prefix-"); b.push_u64(i); b }
idx(ok bool) uint!bad { ok else bad; 0 }
send(v Vec<uint>,n uint) uses alloc: assert(v[0]==n)
probe(ok bool)!bad uses alloc: send(make(1),make(8).len+idx(ok)?)
mut closes=0
struct Payload: data Buf, ids Vec<uint>
struct Reply: code uint, p Payload
Reply.close() uses alloc state { closes++; code=0; drop_val(&p) }
number(n uint=sizeof(half)) uint: n
buffer(n uint) Buf uses alloc: str.buf_with_cap(n)
reply(n uint) Reply!bad uses alloc { n>0 else bad; Reply{n,Payload{buffer(n),make(n)}} }
read(n uint) uint!bad uses alloc state: reply(n)?.code
main() uses alloc state:
 assert((read(0) !bad: 0)==0&&closes==0)
 assert((read(3) !bad: 0)==3&&closes==1)
 assert(Reply{number(),Payload{build(),vec.new<uint>()}}.code==2&&closes==2)
 assert(make(7).cap==3&&build().len==3&&str.buf_with_cap(5).cap==5)
 hits=0
 for i in 0..12 if label(i).len>8: hits++
 assert(hits==2)
 named=make(4)
 assert(named.len==1&&named.cap==3)
 named.push(9)
 assert(named[0]==4&&named[1]==9)
 probe(false) !bad: _=0
 probe(true) !bad: assert(false)
"""


_PAIR = """struct Pair: a,b Leaf
pair() Pair: Pair{Leaf{1},Leaf{2}}
make(n uint) Leaf uses state { record(7); Leaf{n} }
"""


def _trials(label, rows, extra="", group="pending"):
    # Each trace covers failure then success. Count catches a close of zeroed storage.
    fns, main = [_GATE, extra], ["main() uses state:"]
    for i, (body, trace) in enumerate(rows):
        fns.append(f"trial{i}(ok bool)!bad uses state:\n {body}\n")
        main.extend((" trace=0; count=0", f" trial{i}(false) !bad: record(8)",
                     f" trial{i}(true) !bad: record(8)",
                     f" assert(trace=={trace}&&count=={len(str(trace))})"))
    return _run(group + "_" + label, "".join(fns) + "\n".join(main) + "\n")


CASES = [
    _trials("field_join", [
        ("p=pair()\n if ok: p.a.close()\n p.a=make(p.b.n+1)", 71231723),
        ("p=pair()\n if ok: p.a.close() else: p.b.close()\n p.a=make(3)\n p.b=make(4)", 271743177243),
        ("p=pair()\n if ok { q=&p.a; drop_val(q) }\n p.a=make(3)\n if !ok: p.a.close()\n p.a=make(4)", 713724177324),
        ("p=pair()\n if ok { q=&p.a; defer q.close() }\n p.a=make(3)\n if !ok: drop_val(&p)", 71231723),
        ("p=pair()\n q=&p.a\n if ok { use item=q }\n p.a=make(3)", 71231723),
        ("p=pair()\n ok else return\n if ok: p.a.close()\n p.a=make(3)", 211723),
        ("p=pair()\n for i..2 { p.a=make(i+3); if ok: p.a.close() }\n p.a=make(5)", 7173742571374725),
    ], _PAIR, group="replace"),
    _check("field_ambiguous_close", _PAIR + """f(b bool) uses state:
 p=pair()
 q=if b: &p.a else: &p.b
 q.close()
 p.a=Leaf{3}
 p.b=Leaf{4}
""", "err:E123"),
    _check("field_partial_close", _PAIR + """struct Box: p Pair
f(b bool) uses state:
 x=Box{pair()}
 if b: drop_val(&x.p) else: x.p.a.close()
 x.p=pair()
""", "err:E123"),
    _check("field_early_exit", _PAIR + """f(b bool) uses state:
 p=pair()
 if b: p.a.close()
 b else return
 p.a=Leaf{3}
""", "err:E123"),
    *[
        _check("field_replace_" + label, _PAIR + """f(b bool) uses state:
 p=pair()
 if b: p.a.close()
""" + f" {write}\n", "err:E123")
        for label, write in [("parent", "p=pair()"), ("unpack", "p,q=(pair(),pair())")]
    ],
    _trials("call", [
        ("send(Leaf{1},gate(ok)?)", 318351),
        ("send(fresh(),gate(ok)?)", 318351),
        ("send(maybe(true)?,gate(ok)?)", 318351),
        ("send(maybe(ok)?,gate(ok)?)", 8351),
        ("send(relay(Leaf{1}),gate(ok)?)", 318351),
        ("defer record(9)\n send(fresh(),gate(ok)?)", 31983519),
    ]),
    _trials("order", [
        ("send2(Leaf{1},Leaf{2},gate(ok)?)", 32183521),
        ("send2(b=Leaf{2},a=Leaf{1},n=gate(ok)?)", 31283521),
        ("send(x=Leaf{1},n=gate(ok)?)", 318351),
        ("send(n=gate(ok)?,x=Leaf{1})", 38351),
    ]),
    _trials("move", [
        ("x=Leaf{1}\n send(x,gate(ok)?)", 318351),
        ("x=Leaf{1}\n send(relay(x),gate(ok)?)", 318351),
        ("x=Leaf{1}\n send(if ok: x else: Leaf{2},gate(ok)?)", 3218351),
        ("x=Leaf{1}\n send(if ok: Leaf{2} else: x,gate(ok)?)", 3183521),
        ("x=Leaf{9}\n send2(Leaf{1},x,gate(ok)?)", 31983591),
    ]),
    _trials("tuple_update", [
        # The underscore separates the failure trace from success. Both writes precede discards.
        ("x ?Leaf=Leaf{1}\n _,x,x,_=(Leaf{2},Leaf{4},Leaf{gate(ok)?},Leaf{6})\n record(7)",
         34218_3142675),
        # A plain x keeps its lexical guard until commit. relay(x) transfers ownership earlier.
        ("x=Leaf{1}\n y=Leaf{6}\n x,z,y=(Leaf{4},x,Leaf{gate(ok)?})\n record(7)",
         34618_367154),
        ("x=Leaf{1}\n y=Leaf{6}\n x,z,y=(Leaf{4},relay(x),Leaf{gate(ok)?})\n record(7)",
         31468_367154),
    ]),
    _trials("borrow_field", [
        ("n=peek(&Leaf{2}.n,gate(ok)?)\n record(n)", 328_327),
        ("n=peek(&fresh().n,gate(ok)?)\n record(n)", 318_316),
        ("x=Leaf{2}\n n=peek(&x.n,gate(ok)?)\n record(n)", 328_372),
        ("n=read_item(&Leaf{2},gate(ok)?)\n record(n)", 328_327),
        ("n=read_item(&fresh(),5)\n record(n)", 16_16),
        ("finish(&Leaf{2})", 22),
    ], """peek(p const *uint,n uint) uint: *p+n
read_item(p const *Leaf,n uint) uint: p.n+n
finish(p *Leaf) uses state: p.close()
"""),
    _run("pending_borrow_identity", """mut seen=0
struct Item: n uint
Item.close() uses state { seen=(&n) as uint; record(n) }
read_addr(p const *Item) uint: (&p.n) as uint
read_field(p const *uint) uint: p as uint
make() Item: Item{3}
main() uses state:
 a=read_addr(&Item{2})
 assert(a!=0&&a==seen&&trace==2&&count==1)
 b=read_addr(&make())
 assert(b!=0&&b==seen&&trace==23&&count==2)
 c=read_field(&Item{4}.n)
 assert(c!=0&&c==seen&&trace==234&&count==3)
"""),
    _trials("partial", [
        ("x=Pair{Leaf{1},gate(ok)?}\n record(x.n)", 318351),
        ("x=E.Pair(Leaf{1},gate(ok)?)\n record(5)", 318351),
        ("x Leaf[2]=[Leaf{1},Leaf{gate(ok)?}]\n record(7)", 3183751),
        ("x=Outer{Leaf{1},Pair{Leaf{2},gate(ok)?}}\n record(x.y.n)", 32183521),
    ], """struct Pair: x Leaf, n uint
struct Outer: x Leaf, y Pair
enum E: Empty, Pair(Leaf,uint)
"""),
    _trials("aggregate", [
        ("arr([Leaf{1},Leaf{2}],gate(ok)?)", 32183521),
        ("tag(E.B(Leaf{1}),gate(ok)?)", 318351),
        ("opt_send(opt(ok),gate(ok)?)", 38351),
        ("opt_send(opt(true),gate(ok)?)", 318351),
        ("nested(Inner{Leaf{1}},gate(ok)?)", 318351),
        ("x=Outer{Inner{Leaf{1}},gate(ok)?}\n record(x.n)", 318351),
    ], """struct Inner: x Leaf
struct Outer: x Inner, n uint
enum E: A, B(Leaf)
arr(x Leaf[2],n uint) uses state: record(n)
tag(x E,n uint) uses state: record(n)
opt_send(x ?Leaf,n uint) uses state: record(n)
nested(x Inner,n uint) uses state: record(n)
"""),
    _trials("branch", [
        ("send(if ok: Leaf{1} else: Leaf{2},gate(ok)?)", 328351),
        ("send(match if ok: 1 else: 0 { 1: Leaf{1}, _: Leaf{2} },gate(ok)?)", 328351),
        ("send(maybe(ok) !bad: Leaf{2},gate(ok)?)", 328351),
        ("send(opt(ok) ?? Leaf{2},gate(ok)?)", 328351),
        ("send(trust { Leaf{1} },gate(ok)?)", 318351),
    ]),
    _trials("exit", [
        ("send(Leaf{1},if ok: 5 else: return)", 151),
        ("send(Leaf{1},if ok: 5 else: fail bad)", 1851),
        ("send(Leaf{1},if ok { 5 } else { a=Leaf{2}; defer record(3); return })", 32151),
        ("send(Leaf{1},gate(ok) !bad: return)", 31351),
        ("send(Leaf{1},gate(ok) !bad: 4)", 341351),
        ("send(Leaf{1},trust { for i..3: if i==1: break\n  gate(ok)? })", 318351),
    ]),
    _trials("dispatch", [
        ("forward(Leaf{1},gate(true)?,ok)?", 3518351),
        ("send(Leaf{1},other(Leaf{2},gate(ok)?)?)", 32183251),
        ("send(Leaf{1},early(Leaf{2},ok)?)", 218251),
    ], """forward(x Leaf,n uint,ok bool)!bad uses state { record(n); ok else bad }
other(x Leaf,n uint) uint!bad uses state: n
early(x Leaf,ok bool) uint!bad uses state { ok else bad; 5 }
"""),
    _run("pending_opt", """gate(ok bool) ?uint uses state { record(3); if ok: 5 else: none }
send(x Leaf,n uint) uses state: record(n)
f(ok bool) ?uint uses state:
 send(Leaf{1},gate(ok)?)
 6
main() uses state:
 assert((f(false) ?? 8)==8&&trace==31)
 assert((f(true) ?? 8)==6&&trace==31351&&count==5)
"""),
    _run("pending_loop", """send(x Leaf,n uint) uses state: record(n)
f() uses state:
 for i..5:
  send(Leaf{1},if i==0: continue elif i==2: break else: 5)
main() uses state:
 f()
 assert(trace==1511&&count==4)
"""),
    _check("pending_no_exit", """id(x uint) uint: x
keep(x Leaf,n uint) Leaf: x
a() Leaf: keep(Leaf{1},id(4))
b(ok bool) Leaf: keep(Leaf{1},if ok: 4 else: 5)
c() Leaf: keep(Leaf{1},trust { for i..3 { if i==1: break }; 5 })
d() Leaf: keep(Leaf{1},trust { x=1; x+1 })
""", "pass"),
    _check("pending_effect", """gate(ok bool) uint!bad { ok else bad; 4 }
relay(x Leaf,n uint) Leaf: x
f(ok bool) Leaf!bad: relay(Leaf{1},gate(ok)?)
""", "err:E105"),
    _check("pending_field_effect", """struct Pair: x Leaf, n uint
gate(ok bool) uint!bad { ok else bad; 5 }
f(ok bool) Pair!bad: Pair{Leaf{1},gate(ok)?}
""", "err:E105"),
    Case("m3b_pending_buffer", "temporal", "run", "pass", """import std/str
mut trace=0
struct Blob: b str.Buf
Blob.close() uses alloc state:
 assert(b.as_str()=="abcdabcd")
 b.close()
 trace=trace*10+1
make_buffer() Blob uses alloc: Blob{str.repeat("abcd",2)}
read_header(ok bool) uint!bad { ok else bad; 8 }
send(body Blob,n uint) uses alloc state:
 assert(body.b.len==n)
 trace=trace*10+2
f(ok bool)!bad uses alloc state:
 send(make_buffer(),read_header(ok)?)
main() uses alloc state:
 f(false) !bad: trace=trace*10+3
 assert(trace==13)
 f(true) !bad: assert(false)
 assert(trace==1321)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("m3b_return_selected", "temporal", "run", "pass", """import std/str
struct Packet: data str.Buf, n uint
pick(b bool) str.Buf uses alloc:
 x=str.repeat("x",2)
 y=str.repeat("y",2)
 if b: x else: y
optional(b bool) ?str.Buf uses alloc: if b: pick(true) else: none
fallback(b bool) str.Buf uses alloc:
 y=pick(false)
 optional(b) ?? y
packet(b bool) Packet uses alloc:
 x=pick(true)
 y=pick(false)
 return match b { true: Packet{x,1}, false: Packet{y,2} }
main() uses alloc:
 for i..2:
  b=i==0
  s=if b: "xx" else: "yy"
  a=fallback(b)
  p=packet(b)
  assert(a.as_str()==s&&p.data.as_str()==s&&p.n==i+1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("m3b_return_selected_view", "temporal", "check", "err:E122", """import std/str
struct Packet: data str.Buf, text str
f(ok bool) Packet uses alloc:
 x=str.repeat("x",2)
 y=str.repeat("y",2)
 if ok: Packet{x,""} else: Packet{y,x.as_str()}
""", selfhost_strict=True),
    Case("m3b_return_selected_defer", "temporal", "check", "err:E123", """import std/str
f(ok bool) str.Buf uses alloc:
 x=str.repeat("x",2)
 defer x.close()
 if ok: x else: str.repeat("y",2)
""", selfhost_strict=True),
    Case("m3b_pending_index_exit", "temporal", "run", "pass", """import std/vec
idx(ok bool) uint!bad { ok else bad; 0 }
opt(ok bool) ?uint: if ok: 0 else: none
read(ok bool) uint!bad uses alloc:
 v=vec.new<uint>()
 v.push(5)
 v[idx(ok)?]
checked(ok bool) ?uint uses alloc:
 use v=vec.new<uint>()
 v.push(6)
 v?[opt(ok)?]
main() uses alloc:
 assert((read(false) !bad: 7)==7 && (read(true) !bad: 0)==5)
 assert((checked(false) ?? 8)==8 && (checked(true) ?? 0)==6)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("m3b_pending_index_mutation", "temporal", "check", "err:E132", """import std/vec
idx(ok bool) uint!bad { ok else bad; 0 }
grow(v *vec.Vec<uint>) uint uses alloc { v.push(7); 0 }
read(ok bool) uint!bad uses alloc:
 v=vec.new<uint>()
 v.push(5)
 v[idx(ok)?+grow(&v)]
""", selfhost_strict=True),
    Case("m3b_index_siblings", "temporal", "run", "pass", """import std/vec
import std/str
struct Pair: rows,other Vec<uint>
Pair.update(): rows[0]=self.other.pop() ?? 0
append(b *Buf) uint uses alloc { b.push("y"); 0 }
struct Text: a,b Buf
main() uses alloc:
 s=Pair{vec.new<uint>(),vec.new<uint>()}
 s.rows.push(3)
 s.other.push(0); s.other.push(7); s.other.push(9)
 s.rows[0]=s.other.pop() ?? 0
 assert(s.rows[0]==9)
 s.update()
 assert(s.rows[s.other.pop() ?? 1]==7 && s.other.len==0)
 s.other.push(0)
 assert((s.rows?[s.other.pop() ?? 1] ?? 2)==7)
 t=Text{str.buf_new(),str.buf_new()}
 t.a.push("x")
 assert(t.a[append(&t.b)]=='x' && t.b.len==1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    *(Case("m3b_index_sibling_" + name, "temporal", "check", "err:E132", """import std/vec
struct Pair: rows Vec<uint>, other """ + ty + "\n" + body + "\n", selfhost_strict=True)
      for name, ty, body in (
        ("same", "Vec<uint>", "Pair.update(): rows[0]=self.rows.pop() ?? 0"),
        ("outer", "Vec<uint>", "Pair.update(): rows[0]=other[rows.pop() ?? 0]"),
        ("pointer", "*Vec<uint>", "Pair.update(): rows[0]=other.pop() ?? 0"),
        ("alias", "Vec<uint>", "update(s Pair) uses alloc { p=&s.rows; s.rows[0]=p.pop() ?? 0 }"),
        ("views", "Vec<str>", "Pair.read(): _=other[rows.pop() ?? 0]"),
        ("record", "Vec<Row>", "struct Row: n uint\nPair.update(): other[0].n=rows.pop() ?? 0"),
    )),
    Case("m3b_index_function_exit", "temporal", "run", "pass", """import std/vec
idx(ok bool) uint!bad { ok else bad; 0 }
opt(ok bool) ?uint: if ok: 5 else: none
grow(v *vec.Vec<uint>) uint uses alloc { v.push(7); 0 }
read(ok bool,mode uint) uint!bad uses alloc:
 v=vec.new<uint>()
 v.push(5)
 if mode==0: return v[if ok: 0 else: return 3]
 if mode==1: return v[if ok: 0 else: fail bad]
 if mode==2: return v[trust { ok else bad; 0 }]
 if mode==3: return v[idx(ok) !bad: return 4]
 if mode==4: return v[match ok { true: 0, false: return 6 }]
 if mode==5: return v?[trust { ok else return 7; 0 }] ?? 8
 if mode==6:
  v[0]=opt(ok) else return 9
  return v[0]
 if mode==7: return v[trust { while !ok { defer v.push(7); return 2 }; 0 }]
 use w=vec.new<uint>()
 w.push(8)
 v[if ok: 0 else: return w[grow(&v)]]
main() uses alloc:
 expect uint[9]=[3,1,1,4,6,7,9,2,8]
 for n in 0..9:
  assert((read(false,n) !bad: 1)==expect[n])
  assert((read(true,n) !bad: 0)==5)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    # Indices begun inside an exit and those resumed on the normal path are still active.
    *(Case("m3b_index_" + name, "temporal", "check", "err:E132", """import std/vec
grow(v *vec.Vec<uint>) uint uses alloc { v.push(7); 0 }
read(ok bool) uint uses alloc:
 v=vec.new<uint>()
 v.push(5)
 p=&v
 v[""" + index + "]\n", selfhost_strict=True) for name, index in (
        ("after_exit", "(if ok: 0 else: return v[0])+grow(p)"),
        ("return_value", "if ok: 0 else: return v[grow(p)]"),
        ("return_break", "trust { for i in 0..2 { return if ok { _=grow(p); break } else: i }; 0 }"),
        ("return_continue", "trust { for i in 0..2 { return if ok { defer p.push(i); continue } else: i }; 0 }"),
        ("exit_defer", "if ok: 0 else { defer { _=v[grow(p)] }; return 3 }"),
    )),
    Case("m3b_index_scope_defer", "temporal", "check", "err:E132", """import std/vec
read(v *vec.Vec<uint>) uint uses alloc:
 v[trust { defer v.push(1); 0 }]
""", selfhost_strict=True),
    Case("m3b_index_return_view", "temporal", "check", "err:E130", """import std/vec
read(v *vec.Vec<uint>,ok bool) []uint uses alloc:
 s=v.as_slice()
 _=v[if ok: 0 else { defer v.push(8); return s }]
 s
""", selfhost_strict=True),
    Case("m3b_pending_index_temp", "temporal", "run", "pass", """import std/vec
make(n uint) vec.Vec<uint> uses alloc:
 v=vec.new<uint>()
 v.push(n)
 v
idx(ok bool) uint!bad { ok else bad; 0 }
send(x vec.Vec<uint>,n uint) uses alloc: assert(x[0]==n)
probe(ok bool)!bad uses alloc:
 send(make(5),make(5)[idx(ok)?])
 assert((make(8)?[0] ?? 0)==8)
 assert((make(9)?[1] ?? 7)==7)
main() uses alloc:
 probe(false) !bad: _=0
 probe(true) !bad: assert(false)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("m3b_pending_index_fresh", "temporal", "check", "pass", """import std/vec
make() vec.Vec<uint> uses alloc { v=vec.with_cap<uint>(1); v.push(3); v }
read() uint uses alloc: make()[0]
""", check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b", selfhost_strict=True),
    Case("m3b_pending_index_alias", "temporal", "check", "warn:E131", """import std/vec
copy(p *vec.Vec<uint>) vec.Vec<uint>: trust { load(p) }
read(p *vec.Vec<uint>) uint: copy(p)[0]
""", check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("m3b_pending_index_effect", "temporal", "check", "err:E105", """import std/vec
read() ?uint: vec.new<uint>()?[0]
""", selfhost_strict=True),
    Case("m3b_pending_index_view", "temporal", "check", "warn:E131", """import std/vec
make() vec.Vec<str> uses alloc { v=vec.new<str>(); v.push("text"); v }
read() str uses alloc: make()[0]
""", check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("m3b_pending_index_early_copy", "temporal", "check", "warn:E131", """import std/vec
make(src *vec.Vec<uint>,ok bool) vec.Vec<uint> uses alloc:
 v=vec.new<uint>()
 v.push(if ok: 1 else: return trust { load(src) })
 v
read(src *vec.Vec<uint>) uint uses alloc: make(src,false)[0]
""", check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("m3b_pending_storage_fields", "temporal", "run", "pass", _STORAGE_FIELDS,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("m3b_pending_storage_fresh", "temporal", "check", "pass", _STORAGE_FIELDS,
         check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b", selfhost_strict=True),
    Case("m3b_pending_storage_effect", "temporal", "check", "err:E105", """import std/vec
read() uint: vec.new<uint>().len
""", selfhost_strict=True),
    Case("m3b_pending_storage_nested_effect", "temporal", "check", "err:E105", """import std/vec
struct Reply: code uint, data Vec<uint>
read() uint: Reply{3,vec.new<uint>()}.code
""", selfhost_strict=True),
    Case("m3b_pending_storage_default_effect", "temporal", "check", "err:E105", """import std/str
struct Reply: code uint, data Buf
buffer(n uint=sizeof(uint)) Buf: str.buf_new()
read() uint: Reply{1,buffer()}.code
""", selfhost_strict=True),
    Case("m3b_pending_storage_nested_exit", "temporal", "check", "warn:E131", """import std/str
struct Reply: code uint, data Buf
make(src *Reply,ok bool) Reply uses alloc:
 Reply{3,str.buf_with_cap(if ok: 1 else: return trust {load(src)})}
read(src *Reply,ok bool) uint uses alloc: make(src,ok).code
""", check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("m3b_pending_storage_scalar_exit", "temporal", "check", "warn:E131", """import std/str
struct Reply: code uint, data Buf
number(x uint) uint: x
make(src *Reply,ok bool) Reply uses alloc:
 Reply{number(if ok: 1 else: return trust {load(src)}),str.buf_new()}
read(src *Reply,ok bool) uint uses alloc: make(src,ok).code
""", check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("m3b_pending_storage_callee_exit", "temporal", "check", "warn:E131", """import std/str
struct Reply: code uint, data Buf
select(n uint) Fn() uint: || 3
make(p *Reply,ok bool) Reply: Reply{select(if ok: 1 else: return trust {load(p)})(),str.buf_new()}
read(p *Reply,ok bool) uint uses alloc: make(p,ok).code
""", check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("m3b_pending_storage_receiver", "temporal", "check", "warn:E131", """import std/str
struct Maker: n uint
struct Reply: code uint, data Buf
Maker.build() Buf uses alloc { b=str.buf_with_cap(n); b }
Maker.read() uint uses alloc: Reply{1,build()}.code
""", check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("m3b_pending_storage_alias", "temporal", "check", "warn:E131", """import std/str
copy(p *Buf) Buf: trust { load(p) }
read(p *Buf) uint: copy(p).len
""", check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("m3b_pending_storage_forward", "temporal", "check", "warn:E131", """import std/str
append(b Buf) Buf uses alloc { b.push_u64(1); b }
read(b Buf) uint uses alloc: append(b).len
""", check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("m3b_pending_storage_early_copy", "temporal", "check", "warn:E131", """import std/vec
make(src *Vec<uint>,ok bool) Vec<uint> uses alloc:
 v=vec.new<uint>()
 v.push(if ok: 1 else: return trust { load(src) })
 v
read(src *Vec<uint>,ok bool) uint uses alloc: make(src,ok).cap
""", check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("m3b_optional_projection", "temporal", "run", "pass", """mut closes=0
struct Envelope: pad byte, item ?uint, small ?byte, inner ? ?uint
Envelope.close() uses state { closes++; item=none; small=none; inner=none }
full() Envelope: Envelope{1,42,7,42}
empty() Envelope: Envelope{0,none,none,none}
fallible(ok bool) Envelope!bad { ok else bad; Envelope{1,42,7,42} }
read(ok bool) ?uint!bad uses state: fallible(ok)?.item
main() uses state panic:
 assert(full().item!=none && none==empty().item)
 assert(closes==2)
 if none!=full().small: assert(closes==3)
 x=full().item
 assert(closes==4 && (x ?? 0)==42)
 inner=full().inner else trap()
 assert((inner ?? 0)==42 && closes==5)
 assert((read(true) !bad: none)!=none)
 assert((read(false) !bad: none)==none && closes==6)
 named=full()
 assert(named.item!=none && closes==6)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("format_argument_order", "temporal", "run", "pass", """mut log=0
record(n uint) uint uses state { log=log*10+n; n }
pair(a,b str) bool uses state { _=record(4); a=="a2"&&b=="b1" }
gate(ok bool) uint!bad uses state { _=record(6); ok else bad; 5 }
show(s str,n uint) uint uses state { _=record(7); assert(s=="x5"&&n==5); s.len }
trial(ok bool)!bad uses state alloc: assert(show(f"x{record(5)}",gate(ok)?)==2)
main() uses io state alloc:
 assert(pair(b=f"b{record(1)}",a=f"a{record(2)}"))
 trial(false) !bad: _=record(8)
 trial(true) !bad: assert(false)
 assert(log==124568567)
 puts(f"{log}")
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("format_argument_nested", "temporal", "run", "pass", """mut log=0
record(n uint) uint uses state { log=log*10+n; n }
inner(s str) f64 uses state { assert(s=="y2"); _=record(3); 3.5 }
gate(ok bool) uint!bad uses state { _=record(4); ok else bad; 5 }
outer(s str,x f64,n uint) uses state { assert(s=="x1"&&x==3.5&&n==5); _=record(6) }
trial(ok bool)!bad uses state alloc:
 outer(f"x{record(1)}",inner(f"y{record(2)}"),gate(ok)?)
main() uses state alloc:
 trial(false) !bad: _=record(8)
 trial(true) !bad: assert(false)
 assert(log==1234812346)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("format_argument_arity", "temporal", "check", "err:E111", """main() uses io alloc: puts(f"{1}", 2)
""", must_not_contain_re=r"\bE116\b", selfhost_strict=True),
    Case("format_argument_web", "temporal", "check", "pass", """import std/web
label(h uint) uses io alloc:
 e=web.by_id("v")
 web.set_text(e,f"{h}%")
 web.set_attr(e,f"data-{h}",f"{h}")
 web.set_style(e,"height",f"{h}px")
 web.fill_text(web.canvas_ctx(e,64,64),f"{h}",0.0,0.0,0)
""", check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("format_argument_external", "temporal", "check", "err:E122", """extern "web_set_text" _show(id,p,n word) uses io
show(s str) uses io: trust { _show(1,(s.ptr as uint) as word,s.len as word) }
main() uses io alloc: show(f"value {1}")
""", selfhost_strict=True),
    Case("format_argument_forwarded", "temporal", "check", "err:E122", """count(s str) uint uses mem: s.len
measure(s str) uint uses mem: count(s)
main() uses mem alloc: _=measure(f"value {1}")
""", selfhost_strict=True),
    Case("format_argument_retained", "temporal", "check", "err:E122", """mut saved=""
save(s str) uses state: saved=s
relay(s str) uses state: save(s)
main() uses state alloc: relay(f"value {1}")
""", selfhost_strict=True),
    Case("format_argument_owner", "temporal", "run", "pass", """main() uses io alloc { b=f"{1}"; assert(b=="1"); puts(b) }
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
]
