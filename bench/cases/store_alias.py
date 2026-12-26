"""A pointee's own borrows must survive a copy without becoming write targets."""

from . import ALL_RT_INTERP_PROFILES, Case


def _store(name, bind, refers_to_a, pointer="p"):
    code = f"""struct Node: data str, next ?*Node
f(flag bool,n uint) uint uses alloc:
 a=Node{{data="a"}}
 c=Node{{data="c" next=&a}}
 b=str.buf_new()
 b.push("before")
 {bind}
 {pointer}.data=b.as_str()
 b.push("after")
 a.data.len
"""
    return Case("store_alias_" + name, "temporal", "check",
                "err:E130" if refers_to_a else "pass", code, selfhost_strict=True,
                must_contain=("invalidated by mutation of 'b'",) if refers_to_a else ())


_CTX = """struct Ctx: text str
read(ctx *Ctx): _=ctx.text.len
"""

_PROJECTION = """struct Slot: text str
struct Pair: left,right *Slot
save(d *Slot,v str): d.text=v
f() uint uses alloc:
 s=Slot{"left"}
 t=Slot{"right"}
 p=Pair{left=&s right=&t}
 use b=str.buf_new()
 b.push("one")
 save(p.left,b.as_str())
 b.push("two")
"""

CASES = [
    Case("store_alias_implicit_receiver", "temporal", "check", "err:E130",
         """struct R: n uint
R.read(other R) uint:
 saved *uint = &other.n
 mine=&n
 *slot()=1
 *saved+*mine
R.slot() *uint: &n
""", must_contain=("use of 'mine' invalidated by mutation of 'self'",),
         must_not_contain_re="use of 'saved' invalidated", selfhost_strict=True),
    Case("store_alias_scalar_offset", "temporal", "run", "pass",
         """import std/str
put(p *byte) uses mem: *p='Q'
paint(n uint) uses alloc:
 b=str.repeat("x",5)
 trust:
  p=b.ptr
  put(p+n)
  p[0]='!'
  q=p+4
  put(q-1)
  q[0]='.'
 assert(b.as_str()=="!xQQ.")
copy_value(x,y uint) uint:
 dst=x
 trust { memcpy(&dst as *byte,&y as const *byte,8) }
 x*10+dst
main() uses alloc:
 paint(2)
 assert(copy_value(3,7)==37)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    *[
        Case("store_alias_offset_" + name, "temporal", "check", "err:E132",
             """import std/str
grow(b *str.Buf) uint uses alloc { b.reserve(65536); 1 }
put(p *byte) uses mem: *p='Q'
paint() uses alloc:
 b=str.repeat("x",16)
 trust:
  p=b.ptr
  """ + expr + "\n", selfhost_strict=True)
        for name, expr in (
            ("add", "_=p+grow(&b)"),
            ("sub", "q=p+4; _=q-grow(&b)"),
            ("call", "put(p+grow(&b))"),
        )
    ],
    Case("store_alias_offset_growth", "temporal", "check", "err:E130",
         """import std/str
put(p *byte) uses mem: *p='Q'
paint() uses alloc:
 b=str.repeat("x",5)
 trust:
  p=b.ptr
  put(p+1)
  b.push("more")
  p[0]='!'
""", selfhost_strict=True, must_contain=("invalidated by mutation of 'b'",)),
    _store("join", "p=if flag: &a else: &c", True),
    _store("join_copy", "q=if flag: &c else: &a\n p=q", True),
    _store("conditional", "p=&c\n if flag: p=&a", True),
    _store("loop", "p=&a\n for i..n: p=&c", True),
    _store("exact", "p=&c", False),
    _store("replaced", "p=&a\n p=&c", False),
    _store("copied", "q=&c\n p=q", False),
    *(_store("block_" + x, f"p=if flag {{ z=&{x}; z }} else: &c", x == "a") for x in "ac"),
    *(_store("match_" + x, f"p=match flag {{ true: &c; false: &{x} }}", x == "a") for x in "ac"),
    *(_store("twice_" + x, f"p=if flag: &c else: &{x}\n q=&p", x == "a", "(*q)") for x in "ac"),
    Case("store_alias_defer_literal", "temporal", "check", "pass", _CTX + """struct Sema: label str
struct Holder: ctx *Ctx
Sema.close(): _=label.len
save(dst *Ctx,sm *Sema): dst.text=sm.label
f():
 ctx=Ctx{""}
 defer read(&ctx)
 h=Holder{&ctx}
 sm=Sema{"ok"}
 save(h.ctx,&sm)
""", selfhost_strict=True),
    Case("store_alias_defer_owned", "temporal", "check", "err:E130", _CTX + """struct Sema: buf str.Buf
struct Holder: ctx *Ctx
Sema.close() uses alloc: buf.close()
save(dst *Ctx,sm *Sema): dst.text=sm.buf.as_str()
f() uses alloc:
 ctx=Ctx{""}
 defer read(&ctx)
 h=Holder{&ctx}
 sm=Sema{str.buf_new()}
 sm.buf.push("ok")
 save(h.ctx,&sm)
""", selfhost_strict=True, must_contain=("invalidated by mutation of 'sm'",)),
    Case("store_alias_project_sibling", "temporal", "check", "pass",
         _PROJECTION + " t.text.len\n", selfhost_strict=True),
    Case("store_alias_project_target", "temporal", "check", "err:E130",
         _PROJECTION + " s.text.len\n", selfhost_strict=True,
         must_contain=("invalidated by mutation of 'b'",)),
]


def _outparam(name, decl, body, expected="err:E130"):
    return Case("store_alias_outparam_" + name, "temporal", "check", expected,
                decl + "\nmain() uses alloc io:\n " + body.replace("\n", "\n ") + "\n",
                selfhost_strict=True)


_SET_STR = "set(p *str,s str): *p=s"
_BUF = 'b=str.repeat("A",32)\ns=""\n'
_READ = "b.close()\nputs(s)"
_WRAPPER = "struct Slot: text str\nstruct Out: p *Slot\nset(o *Out,s str): o.p.text=s"
_WRAP_BODY = 'b=str.repeat("A",32)\nv=Slot{}\no=Out{p=&v}\n'

CASES.extend([
    _outparam("str", _SET_STR, _BUF + "p=&s\nset(p,b.as_str())\n" + _READ),
    *[
        _outparam("computed_" + name, "first(a,b *str) *str: a\n"
                  f"set(p,q *str,k bool,s str): *{dst}=s",
                  _BUF + 't=""\nset(&s,&t,false,b.as_str())\n' + _READ, expected)
        for name, dst, expected in (
            ("call", "first(p,q)", "err:E130"),
            ("sibling", "first(q,p)", "pass"),
            ("branch", "(if k: q else: p)", "err:E130"),
            ("trust", "trust { slot=p; slot }", "err:E130"),
        )
    ],
    _outparam("computed_index", "rows(a []str) []str: a\nset(a []str,s str): rows(a)[0]=s",
              'b=str.repeat("x",32)\nv=[""]\nset(v[..],b.as_str())\nb.close()\nputs(v[0])'),
    Case("store_alias_computed_inc", "temporal", "check", "err:E114",
         """struct Box: n uint
slot(p *uint) *uint: p
Box.bump(): *slot(&n)++
f(b const *Box): b.bump()
""", must_contain=("mutating method 'bump'",), selfhost_strict=True),
    _outparam("call_order", """place(n *uint,tmp *str,v str) *uint { *tmp=v; n }
save(dst *str,v str) uint { *dst=v; 1 }
forward(dst *str,v str):
 n=0
 tmp=""
 *place(&n,&tmp,v)=save(dst,tmp)""", _BUF + "forward(&s,b.as_str())\n" + _READ),
    _outparam("bytes", "set(p *bytes,s bytes): *p=s",
              'b=str.repeat("A",32)\ns bytes\np=&s\nset(p,b[..])\nb.close()\ns[0]=90'),
    _outparam("slice", "set(p *[]uint,s []uint): *p=s",
              "b=vec.zeros<uint>(4)\ns []uint\np=&s\nset(p,b[..])\nb.close()\ns[0]=42"),
    _outparam("chain", _SET_STR, _BUF + "p=&s\nq=p\nset(q,b.as_str())\n" + _READ),
    _outparam("field_address", "struct Slot: text str\n" + _SET_STR,
              'b=str.repeat("A",32)\nv=Slot{}\np=&v.text\nset(p,b.as_str())\nb.close()\nputs(v.text)'),
    _outparam("field_value", "struct Out: p *str\n" + _SET_STR,
              _BUF + "o=Out{p=&s}\np=o.p\nset(p,b.as_str())\n" + _READ),
    _outparam("array", _SET_STR, _BUF + "a=[&s]\np=a[0]\nset(p,b.as_str())\n" + _READ),
    _outparam("index_actual", _SET_STR, _BUF + "a=[&s]\nset(a[0],b.as_str())\n" + _READ),
    _outparam("vector", _SET_STR,
              _BUF + "a=vec.new<*str>()\na.push(&s)\np=a[0]\nset(p,b.as_str())\n" + _READ),
    _outparam("deref", _SET_STR, _BUF + "p=&s\nq=&p\nr=*q\nset(r,b.as_str())\n" + _READ),
    _outparam("deref_actual", _SET_STR, _BUF + "p=&s\nq=&p\nset(*q,b.as_str())\n" + _READ),
    _outparam("deref_destination", "set(p **str,s str): *(*p)=s",
              _BUF + "p=&s\nq=&p\nset(q,b.as_str())\n" + _READ),
    _outparam("join", _SET_STR,
              _BUF + 't=""\np=if arg(1)=="s": &s else: &t\nset(p,b.as_str())\n' + _READ),
    _outparam("rebind", _SET_STR,
              _BUF + 't=""\np=&s\nset(p,b.as_str())\np=&t\n' + _READ),
    _outparam("wrapper", _WRAPPER,
              _WRAP_BODY + "set(&o,b.as_str())\ns=v.text\n" + _READ),
    _outparam("wrapper_alias", _WRAPPER,
              _WRAP_BODY + "p=&o\nset(p,b.as_str())\ns=v.text\n" + _READ),
    _outparam("wrapper_callback", _WRAPPER,
              _WRAP_BODY + "cb=set\np=&o\ncb(p,b.as_str())\ns=v.text\n" + _READ),
    _outparam("wrapper_nested", "struct Slot: text str\nstruct Out: p *Slot\n"
              "struct Outer: p *Out\nset(o *Outer,s str): o.p.p.text=s",
              _WRAP_BODY + "outer=Outer{p=&o}\np=&outer\nset(p,b.as_str())\ns=v.text\n" + _READ),
    _outparam("serde", "import std/serde",
              'b=str.repeat("\\\"AAAAAAAA\\\"",1)\ns=""\np=&s\n'
              "serde.from_json_into(b.as_str(),p) !_ : return\n" + _READ),
    _outparam("inline_control", _SET_STR, _BUF + "set(&s,b.as_str())\n" + _READ),
    _outparam("pointer_control", _SET_STR,
              _BUF + "p=&s\nset(p,b.as_str())\nb.close()\nputs(*p)"),
    _outparam("live", _SET_STR,
              _BUF + "p=&s\nset(p,b.as_str())\nputs(s)\nb.close()", "pass"),
    _outparam("payload_not_target", _SET_STR,
              'a=str.repeat("A",32)\nb=str.repeat("B",32)\ns=a.as_str()\np=&s\n'
              "set(p,b.as_str())\nb.close()\nputs(a.as_str())", "pass"),
    _outparam("unrelated", _SET_STR,
              _BUF + 't="static"\np=&s\nset(p,b.as_str())\nb.close()\nputs(t)', "pass"),
    _outparam("wrapper_payload_not_target", _WRAPPER,
              'a=str.repeat("A",32)\nb=str.repeat("B",32)\nv=Slot{text=a.as_str()}\no=Out{p=&v}\np=&o\n'
              "set(p,b.as_str())\nb.close()\nputs(a.as_str())", "pass"),
    _outparam("read_only", "peek(p *str,s str): _=(*p).len+s.len",
              _BUF + "p=&s\npeek(p,b.as_str())\n" + _READ, "pass"),
    Case("store_alias_implicit_global", "temporal", "check", "err:E132",
         """struct Row: n uint
mut total=Row{1}
Row.read() uint uses state { total.n++; n }
f() uint uses state: total.read()
g() uint uses state { p=&total; p.read() }
""", min_count=2, must_contain=("'total'",), selfhost_strict=True),
    Case("store_alias_implicit_capture", "temporal", "check", "err:E132",
         """mut total uint
f() uses alloc state:
 p=&total
 inc=|| { *p=4; total++ }
 inc()
""", must_contain=("'total'",), selfhost_strict=True),
    Case("store_alias_implicit_sibling", "temporal", "check", "pass",
         """struct Row: n uint
mut first=Row{1}
mut second=Row{2}
Row.read() uint uses state { first.n++; n }
f() uint uses alloc state:
 p=&second
 inc=|| { p.n++; first.n++ }
 inc()
 second.read()
""", selfhost_strict=True),
    Case("store_alias_same_global_mut_err", "temporal", "check", "err:E132",
         """mut total=1
counter() *uint uses state { &total }
reset() uint uses state { total=4; 3 }
main() uses state:
 *counter()+=reset()
""", selfhost_strict=True,
         must_contain=("cannot mutate 'total' while its address is needed for indexing or assignment",)),
    Case("store_alias_global_vec_mut_err", "temporal", "check", "err:E132",
         """import std/vec
mut G=vec.new<uint>()
slot() *uint uses state { &G[0] }
bump() uint uses alloc state { G.push(9); 3 }
main() uses alloc state:
 G.push(1)
 *slot()+=bump()
""", selfhost_strict=True,
         must_contain=("cannot mutate 'G' while its address is needed for indexing or assignment",)),
    # Equal signatures do not make a reader inherit a sibling's global writes.
    Case("closure_nested_global_reader", "temporal", "check", "pass",
         """mut count uint
run() uses state:
 outer=|| { p=&count; read=|| { _=*p }; read() }
 outer()
""", selfhost_strict=True),
    Case("closure_global_copy_before_write", "temporal", "check", "pass",
         """mut count uint
run() uses state:
 p=&count
 read=|| { _=*p }
 write=|| { count++ }
 alias=read
 alias()
 write()
""", selfhost_strict=True),
    Case("closure_global_rebound_write", "temporal", "check", "err:E130",
         """mut count uint
run(b bool) uses state:
 p=&count
 f Fn() uses state=|| { _=count }
 if b { f=|| { count++ } }
 f()
 _=*p
""", selfhost_strict=True),
    Case("closure_direct_self_alias_err", "temporal", "check", "err:E132",
         """import std/vec
main() uses alloc:
 use v=vec.new<uint>()
 v.push(1)
 f=|s const []uint| { v.push(2); _=s.len }
 f(v[..])
""", selfhost_strict=True),
    Case("closure_iife_self_alias_err", "temporal", "check", "err:E132",
         """import std/vec
main() uses alloc:
 use v=vec.new<uint>()
 v.push(1)
 (|s const []uint| { v.push(2); _=s.len })(v[..])
""", selfhost_strict=True),
    Case("closure_nested_mut_alias_err", "temporal", "check", "err:E132",
         """import std/vec
pair(s const []uint, n uint): _=s.len+n
main() uses alloc:
 use v=vec.new<uint>()
 v.push(1)
 f=|x uint| { v.push(x); v.len }
 pair(v[..], f(9))
""", selfhost_strict=True),
    Case("glob_transitive_mut_err", "temporal", "check", "err:E130",
         """import std/str
mut G = str.buf_new()
bump() uses alloc state: G.push("!")
relay() uses alloc state: bump()
main() uses alloc state:
 G.push("hi")
 s = G.as_str()
 relay()
 _ = s.len
""", selfhost_strict=True),
    Case("glob_call_alias_err", "temporal", "check", "err:E132",
         """import std/str
mut G = str.buf_new()
touch(s str) uses alloc state { G.push("!"); _ = s.len }
main() uses alloc state:
 G.push("hi")
 touch(G.as_str())
""", selfhost_strict=True),
    Case("glob_seq_nested_ok", "temporal", "check", "pass",
         """import std/str
mut G = str.buf_new()
bump(x uint) uint uses alloc state { G.push("!"); x + 1 }
main() uses alloc state:
 _ = bump(bump(1))
""", selfhost_strict=True),
    Case("glob_to_glob_escape_err", "temporal", "check", "err:E122",
         """import std/str
mut G1 = str.buf_new()
mut G2 str = ""
main() uses alloc state:
 G1.push("hi")
 G2 = G1.as_str()
""", selfhost_strict=True),
    Case("strmap_key_grow_err", "temporal", "check", "err:E130",
         """import std/map
import std/str
main() uses alloc:
 use m = map.str_new()
 use k = str.buf_from("abc")
 m.set(k.as_str(), 1)
 k.push("def")
 _ = m.get("abc")
""", selfhost_strict=True),
    Case("strmap_arena_append_ok", "temporal", "check", "pass",
         """import std/map
import std/mem
main() uses alloc:
 use a = mem.arena_new(256)
 use m = map.str_new()
 m.set(a.dup("k1") ?? "", 1)
 m.set(a.dup("k2") ?? "", 2)
 _ = m.get("k1")
""", selfhost_strict=True),
    Case("strmap_arena_reset_err", "temporal", "check", "err:E130",
         """import std/map
import std/mem
main() uses alloc:
 use a = mem.arena_new(256)
 use m = map.str_new()
 m.set(a.dup("k1") ?? "", 1)
 a.reset()
 _ = m.get("k1")
""", selfhost_strict=True),
    Case("struct_const_ptr_field_ok", "temporal", "check", "pass",
         """import std/str
struct Ctx { buf str.Buf }
struct Acc { ctx const *Ctx, s str }
f(ctx *Ctx) uint:
 a = Acc{=ctx s=ctx.buf.as_str()}
 a.s.len
main() uses alloc:
 use c = Ctx{buf=str.buf_from("hi")}
 _ = f(&c)
""", selfhost_strict=True),
    Case("struct_mut_ptr_field_err", "temporal", "check", "err:E132",
         """import std/str
struct Ctx { buf str.Buf }
struct Acc { ctx *Ctx, s str }
f(ctx *Ctx) uint:
 a = Acc{=ctx s=ctx.buf.as_str()}
 a.s.len
main() uses alloc:
 use c = Ctx{buf=str.buf_from("hi")}
 _ = f(&c)
""", selfhost_strict=True),
    Case("const_ptr_transitive_vec_err", "temporal", "check", "err:E132",
         """import std/vec
struct View: p const *uint, tag uint
struct Outer: w const *View
bad2(pp const *const *uint, v *vec.Vec<uint>) uint uses alloc { v.push(2); **pp }
bad3(ppp const *const *const *uint, v *vec.Vec<uint>) uint uses alloc { v.push(2); ***ppp }
badv(w const *View, v *vec.Vec<uint>) uint uses alloc { v.push(2); *w.p }
bado(o const *Outer, v *vec.Vec<uint>) uint uses alloc { v.push(2); *o.w.p }
View.bad(v *vec.Vec<uint>) uint uses alloc { v.push(2); *p }
f1() uses alloc:
 use v = vec.new<uint>(); v.push(1)
 p const *uint = &v[0]
 _ = bad2(&p, &v)
f2() uses alloc:
 use v = vec.new<uint>(); v.push(1)
 p const *uint = &v[0]; pp const *const *uint = &p
 _ = bad3(&pp, &v)
f3() uses alloc:
 use v = vec.new<uint>(); v.push(1)
 w = View{p=&v[0] tag=1}
 _ = badv(&w, &v)
f4() uses alloc:
 use v = vec.new<uint>(); v.push(1)
 w = View{p=&v[0] tag=1}; o = Outer{w=&w}
 _ = bado(&o, &v)
f5() uses alloc:
 use v = vec.new<uint>(); v.push(1)
 w = View{p=&v[0] tag=1}
 _ = bad2(&w.p, &v)
f6() uses alloc:
 use v = vec.new<uint>(); v.push(1)
 w = View{p=&v[0] tag=1}; wp const *View = &w
 _ = badv(&(*wp), &v)
f7() uses alloc:
 use v = vec.new<uint>(); v.push(1)
 w = View{p=&v[0] tag=1}; wp const *View = &w
 _ = wp.bad(&v)
""", min_count=7, selfhost_strict=True),
    Case("const_ptr_transitive_global_err", "temporal", "check", "err:E132",
         """import std/str
mut G uint = 1
mut GB = str.buf_new()
struct View: p const *uint
struct SView: s str
bad_g(w const *View, g *uint) uint { *g = 2; *w.p }
bad_gs(w const *View) uint uses state { G = 2; *w.p }
bad_b(w const *SView) uint uses alloc state { GB.push("!"); w.s.len }
f1() uses state:
 w = View{p=&G}
 _ = bad_g(&w, &G)
f2() uses state:
 arr = [View{p=&G}]; s const []View = arr
 _ = bad_g(&s[0], &G)
f3() uses state:
 w = View{p=&G}
 _ = bad_gs(&w)
f4() uses alloc state:
 GB.push("hi")
 arr = [SView{s=GB.as_str()}]; s const []SView = arr
 _ = bad_b(&s[0])
""", min_count=4, selfhost_strict=True),
    Case("mut_ptr_wrap_transitive_err", "temporal", "check", "err:E132",
         """import std/vec
struct Wrap: p *uint
struct Ctx: v vec.Vec<uint>
struct Holder: ctx *Ctx
bump2(w *Wrap, x const *uint) uint { *w.p = 2; *x }
bump1(w *Wrap) uint { *w.p = 2; 1 }
read_x(x const *uint, n uint) uint: *x + n
boom(dst *Ctx, h *Holder) uint uses alloc { p = &dst.v[0]; h.ctx.v.push(99); *p }
f1():
 x = 1; w = Wrap{p=&x}
 _ = bump2(&w, &x)
f2():
 x = 1; w = Wrap{p=&x}
 _ = read_x(&x, bump1(&w))
f3() uses alloc:
 use c = Ctx{v=vec.new<uint>()}; c.v.push(1)
 h = Holder{ctx=&c}
 _ = boom(h.ctx, &h)
""", min_count=3, selfhost_strict=True),
    Case("const_ptr_transitive_disjoint_ok", "temporal", "check", "pass",
         """import std/vec
mut G uint = 1
struct View: p const *uint, tag uint
struct Wrap: p *uint
ok_mut_view(w *View, v const *vec.Vec<uint>) uint { w.tag = 2; v.len }
ok_tag(t const *uint, v *vec.Vec<uint>) uint uses alloc { v.push(2); *t }
ok_const_wrap(w const *Wrap, x const *uint) uint: *w.p + *x
ok_glob(w const *View, g const *uint) uint: *w.p + *g
bump_tag(w *View) uint { w.tag = 2; 1 }
read_v(v const *vec.Vec<uint>, n uint) uint: v.len + n
main() uses alloc state:
 use v = vec.new<uint>(); v.push(1)
 w = View{p=&v[0] tag=1}
 _ = ok_mut_view(&w, &v)
 _ = read_v(&v, bump_tag(&w))
 _ = ok_tag(&w.tag, &v)
 x = 1; wr = Wrap{p=&x}
 _ = ok_const_wrap(&wr, &x)
 gw = View{p=&G tag=0}
 _ = ok_glob(&gw, &G)
""", selfhost_strict=True),
    Case("self_store_inline_buf_err", "temporal", "check", "err:E130",
         """import std/str
struct Ctx: text str
struct Sema: ctx *Ctx, buf str.Buf
f1() uses alloc:
 ctx = Ctx{text=""}
 use sm = Sema{ctx=&ctx buf=str.buf_new()}
 sm.buf.push("hello")
 sm.ctx.text = sm.buf.as_str()
 sm.buf.push("world_grow_capacity_12345678901234567890")
 _ = ctx.text
f2() uses alloc:
 ctx = Ctx{text=""}
 if true:
  use sm = Sema{ctx=&ctx buf=str.buf_new()}
  sm.buf.push("hello")
  sm.ctx.text = sm.buf.as_str()
 _ = ctx.text
""", min_count=2, selfhost_strict=True),
    Case("self_store_inline_addr_err", "temporal", "check", "err:E122",
         """struct Ctx: p ?const *uint
struct Sema: ctx *Ctx, x uint
f_param(ctx *Ctx):
 sm = Sema{=ctx x=1}
 sm.ctx.p = &sm.x
f_ret() Ctx:
 ctx = Ctx{p=none}
 sm = Sema{ctx=&ctx x=1}
 sm.ctx.p = &sm.x
 ctx
""", min_count=2, selfhost_strict=True),
    Case("self_store_call_buf_err", "temporal", "check", "err:E130",
         """import std/str
iface Saver: save()
struct Ctx: text str
struct Sema: ctx *Ctx, buf str.Buf
struct Pair: left, right *Ctx
Sema.save(): ctx.text = buf.as_str()
Pair.copy(): left.text = right.text
save_fn(sm *Sema): sm.ctx.text = sm.buf.as_str()
save_multi(sm *Sema, n uint): if n > 0: sm.ctx.text = sm.buf.as_str()
copy_val(p Pair): p.left.text = p.right.text
f_method() uses alloc:
 ctx = Ctx{text=""}
 use sm = Sema{ctx=&ctx buf=str.buf_new()}
 sm.buf.push("hello")
 sm.save()
 sm.buf.push("world_grow_capacity_12345678901234567890")
 _ = ctx.text
f_pair() uses alloc:
 use b = str.buf_from("hello")
 a = Ctx{text=""}; c = Ctx{text=b.as_str()}
 p = Pair{left=&a right=&c}
 p.copy()
 b.push("world_grow_capacity_12345678901234567890")
 _ = a.text
f_lit() uses alloc:
 use b = str.buf_from("hello")
 a = Ctx{text=""}; c = Ctx{text=b.as_str()}
 Pair{left=&a right=&c}.copy()
 b.push("world_grow_capacity_12345678901234567890")
 _ = a.text
f_fn() uses alloc:
 ctx = Ctx{text=""}
 use sm = Sema{ctx=&ctx buf=str.buf_new()}
 sm.buf.push("hello")
 save_fn(&sm)
 sm.buf.push("world_grow_capacity_12345678901234567890")
 _ = ctx.text
f_multi() uses alloc:
 ctx = Ctx{text=""}
 use sm = Sema{ctx=&ctx buf=str.buf_new()}
 sm.buf.push("hello")
 save_multi(&sm, 1)
 sm.buf.push("world_grow_capacity_12345678901234567890")
 _ = ctx.text
f_val() uses alloc:
 use b = str.buf_from("hello")
 a = Ctx{text=""}; c = Ctx{text=b.as_str()}
 copy_val(Pair{left=&a right=&c})
 b.push("world_grow_capacity_12345678901234567890")
 _ = a.text
f_iface() uses alloc:
 ctx = Ctx{text=""}
 use sm = Sema{ctx=&ctx buf=str.buf_new()}
 sm.buf.push("hello")
 s Saver = &sm
 s.save()
 sm.buf.push("world_grow_capacity_12345678901234567890")
 _ = ctx.text
f_fnptr() uses alloc:
 ctx = Ctx{text=""}
 use sm = Sema{ctx=&ctx buf=str.buf_new()}
 sm.buf.push("hello")
 cb fn(*Sema) = save_fn
 cb(&sm)
 sm.buf.push("world_grow_capacity_12345678901234567890")
 _ = ctx.text
""", min_count=8, selfhost_strict=True),
    Case("self_store_call_addr_err", "temporal", "check", "err:E122",
         """iface Saver: save()
struct Ctx: p ?const *uint
struct Sema: ctx *Ctx, x uint
Sema.save(): ctx.p = &x
save_fn(sm *Sema): sm.ctx.p = &sm.x
f_method_ret() Ctx:
 ctx = Ctx{p=none}
 sm = Sema{ctx=&ctx x=42}
 sm.save()
 ctx
f_method_param(ctx *Ctx):
 sm = Sema{=ctx x=42}
 sm.save()
f_fn_ret() Ctx:
 ctx = Ctx{p=none}
 sm = Sema{ctx=&ctx x=42}
 save_fn(&sm)
 ctx
f_fn_param(ctx *Ctx):
 sm = Sema{=ctx x=42}
 save_fn(&sm)
f_iface_ret() Ctx:
 ctx = Ctx{p=none}
 sm = Sema{ctx=&ctx x=42}
 s Saver = &sm
 s.save()
 ctx
f_fnptr_ret() Ctx:
 ctx = Ctx{p=none}
 sm = Sema{ctx=&ctx x=42}
 cb fn(*Sema) = save_fn
 cb(&sm)
 ctx
""", min_count=6, selfhost_strict=True),
    Case("self_store_loop_escape_err", "temporal", "check", "err:E122",
         """struct Ctx: p ?const *uint
struct Sema: ctx *Ctx, x uint
Sema.save(): ctx.p = &x
save_fn(sm *Sema): sm.ctx.p = &sm.x
f_inline():
 ctx = Ctx{p=none}
 for i..2:
  sm = Sema{ctx=&ctx x=i}
  sm.ctx.p = &sm.x
  break
 _ = ctx.p
f_method():
 ctx = Ctx{p=none}
 for i..2:
  sm = Sema{ctx=&ctx x=i}
  sm.save()
  break
 _ = ctx.p
f_fn():
 ctx = Ctx{p=none}
 for i..2:
  sm = Sema{ctx=&ctx x=i}
  save_fn(&sm)
  break
 _ = ctx.p
""", min_count=3, selfhost_strict=True),
    Case("self_store_disjoint_ok", "temporal", "check", "pass",
         """import std/str
struct Ctx: text str, tag uint
struct Sema: ctx *Ctx, a str, buf str.Buf
Sema.save(): ctx.text = buf.as_str()
Sema.cache(): a = buf.as_str()
main() uses alloc:
 ctx = Ctx{text="" tag=1}
 use sm = Sema{ctx=&ctx a="" buf=str.buf_new()}
 sm.buf.push("hello")
 sm.save()
 _ = ctx.text.len
 sm.buf.push("world_grow_capacity_12345678901234567890")
 sm.cache()
 sm.buf.push("more")
 _ = ctx.tag
""", selfhost_strict=True),
])
