"""Reference-bearing loads retain their origins. Scalar copies stay independent."""

from . import ALL_RT_INTERP_PROFILES, Case
from .destruction import _TRACE


def _check(name, src, expected="pass", **checks):
    return Case("projection_" + name, "temporal", "check", expected, src + "\n",
                selfhost_strict=True, **checks)


_BUF = """import std/str
f() uint uses alloc:
 b=str.buf_new()
 b.push("abc")
 s=b.as_str()
 p=&s
 t=*p
 """


_PAIR = """import std/str
struct Pair: left,right str.Buf
f(t *Pair) uint uses alloc:
 s=t.left.as_str()
 p=&s
 r=*p
 t."""


_TEMP_VIEW = 'str.repeat("a",32).as_str()'
_TEMP_VEC = """import std/vec
mk() vec.Vec<uint> uses alloc:
 v=vec.new<uint>()
 v.push(42)
 v
sample() uses alloc panic:
 """


_HOLDER = _TRACE + """struct Row: cells byte[2]
struct Holder: row Row, tag uint
Holder.close() uses state: record(tag)
make(n uint) Holder: Holder{row=Row{cells=[0,1]} tag=n}
maybe(ok bool) Holder!bad { ok else bad; Holder{row=Row{cells=[3,4]} tag=6} }
"""

_LENGTH = _HOLDER + """pack() Leaf[2]: [Leaf{4},Leaf{5}]
width(ok bool) uint!bad uses state: maybe(ok)?.row.cells.len
read() uses state:
 keep=make(1)
 assert(make(2).row.cells.len==2 && trace==2)
 assert(keep.row.cells.len==2 && trace==2)
 assert(pack().len==2 && trace==254)
 assert([Leaf{7},Leaf{8}].len==2 && trace==25487)
 n=width(true) !bad { assert(false); return }
 assert(n==2 && trace==254876)
 _=width(false) !bad: record(9)
 assert(trace==2548769 && count==7)
main() uses state:
 read()
 assert(trace==25487691 && count==8)
"""

_CHOICE = _HOLDER + """read(b,ok bool) uint!bad uses state:
 keep=make(1)
 assert((if b { match ok { true: make(2), false: make(7) } } else: keep).row.cells.len==2)
 assert((match b { true: keep, false: if ok: make(3) else: make(8) }).row.cells.len==2)
 assert((if b { tmp=make(4); tmp } else: keep).row.cells.len==2)
 assert(keep.tag==1)
 (if b: maybe(ok)? elif ok: keep else: make(5)).row.cells.len
main() uses state:
 n=read(true,true) !bad { assert(false); return }
 assert(n==2 && trace==2461)
 m=read(false,true) !bad { assert(false); return }
 assert(m==2 && trace==246131)
 p=read(false,false) !bad { assert(false); return }
 assert(p==2 && trace==246131851)
 _=read(true,false) !bad: record(9)
 assert(trace==2461318517419 && count==13)
"""

_TRANSFER = _TRACE + """struct Item: code uint,cells byte[2]
Item.close() uses state: record(code)
struct Wrap: item Item
pass<T>(x T) T: x
wrap(x Item) Wrap: Wrap{x}
make(cells byte[2]) Item: Item{code=4 cells}
read() uses state:
 keep=Item{code=1}
 a=Item{code=2}
 b=Item{code=3}
 assert(pass(a).cells.len==2 && trace==2)
 assert(wrap(b).item.cells.len==2 && trace==23)
 assert(make(keep.cells).cells.len==2 && trace==234)
 assert(keep.cells.len==2 && count==3)
main() uses state:
 read()
 assert(trace==2341 && count==4)
"""


_VIEW = _TRACE + """struct Text: data str.Buf, done Leaf
Text.view() str uses state:
 if done.n==4: record(1)
 data.as_str()
make(s str,d uint) Text uses alloc: Text{path.join("x",s),Leaf{d}}
later(k uint) uint!bad uses state { record(3); k!=2 else bad; k }
consume(a,b str,k uint) uint!bad:
 assert(a=="x/y" && b=="x/z")
 k==0 else bad
 a.len+b.len
read(k uint) uint!bad uses alloc state:
 n=consume(make("y",4).view(),make("z",5).view(),later(k)?)?
 record(6)
 n
compare(k uint)!bad uses alloc state:
 if make("y",4).view()!=make("z",later(k)?).view(): record(6)
optional(ok bool) ?str!bad uses state { record(2); ok else bad; "x/y" }
compare_optional(ok bool) bool!bad uses alloc state:
 make("y",4).view()==optional(ok)?
main() uses alloc state:
 n=read(0) !bad: 0
 assert(n==6 && trace==13546)
 trace=0
 _=read(1) !bad: record(9)
 assert(trace==13549)
 trace=0
 _=read(2) !bad: record(8)
 assert(trace==13548 && count==15)
 trace=0
 same=make("y",4).view()==make("y",5).view()
 assert(same && trace==154)
 compare(5) !bad: assert(false)
 assert(trace==15413546)
 compare(2) !bad: record(8)
 assert(trace==154135461348 && count==27)
 trace=0
 assert((optional(true) !bad: none)==make("y",4).view() && trace==214)
 assert((compare_optional(true) !bad: false) && trace==214124)
 _=compare_optional(false) !bad: record(8)
 assert(trace==2141241248)
 absent ?str=none
 assert(absent!=make("y",4).view() && trace==214124124814)
"""


# Probing a generic argument must not count the same write twice.
_WRITE = """struct Writer: fd uint, last str
same<T>(x,y T) bool: x==y
Writer.emit(s str) bool uses io:
 same(trust { write_fd(fd,s.ptr,s.len) },s.len as int)
send(w *Writer,n uint) uses alloc io: _=w.emit(f"n={n}")
"""


_SLICE_PACK = """import std/str
mut trace=0
struct Pack: s str.Buf, tag uint
Pack.close() uses state alloc { trace=trace*10+tag; s.close() }
make(n uint) Pack uses alloc: Pack{str.buf_from("abcd"),n}
"""


_SLICE_READ = _SLICE_PACK + """bound(n uint) uint!bad uses state:
 assert(trace==0)
 n!=0 else bad
 n
read(n uint)!bad uses alloc state: _=make(7).s[..][1..bound(n)?][bound(n-1)?]
width(s const []byte) uint: s.len
main() uses alloc state:
 named=make(9)
 assert(named.s[..].len==4 && trace==0)
 assert(make(1).s[..][1..3].len==2 && trace==1)
 assert(make(2).s[1..][0]=='b' && trace==12)
 _=make(3).s[0..1]
 assert(trace==123)
 assert((make(4).s[..]?[5] ?? 1)==1 && trace==1234)
 assert((make(5).s[1..]?[1] ?? 0)=='c' && trace==12345)
 _=false && make(6).s[..].len==4
 assert(trace==12345)
 for i..2:
  trace=0
  read(i) !bad: assert(trace==7)
  assert(trace==7)
 assert(named.s[0]=='a' && trace==7)
 assert(width(make(1).s[..])==4 && trace==71)
 assert("abc"==make(2).s.as_str()[..3] && trace==712)
 assert((make(3).s[..][1..] in make(4).s[..1], make(5).s[1..], make(6).s[..]))
 assert(trace==712453)
"""


_SLICE_CLOSE = _SLICE_PACK + """stop() uint!bad: fail bad
run() void!bad uses alloc state:
 p=&trace
 """


_SLICE_RETAIN = """echo(s const []byte) const []byte: s
bind(cb fn(const []byte) const []byte) uses alloc:
 s=echo(str.buf_from("abc")[1..])
 t=cb(str.buf_from("xyz")[..2])
 _=s.len+t.len
run() uses alloc: bind(echo)"""


_SLICE_CMP = """import std/vec
import std/str
mut seen=0
text(n uint) str uses state { seen=seen*10+n; "abc" }
letter(n uint) byte uses state { seen=seen*10+n; 97 }
bound(stop,n uint) uint!bad uses state:
 seen=seen*10+n
 stop!=n else bad
 1
trial(stop uint)!bad uses alloc state:
 assert(str.buf_from(text(1))[..bound(stop,2)?]==vec.from([letter(3)])[..bound(stop,4)?])
main() uses alloc state:
 for i..3:
  seen=0
  failed=false
  trial(i*2) !bad: failed=true
  assert(failed==(i!=0))
  if i==1: assert(seen==12)
  else: assert(seen==1234)
 seen=0
 assert(str.buf_from(text(1))==str.buf_from(text(2)).as_str())
 assert(seen==12)
 seen=0
 assert(str.buf_from(text(1)).as_str()==str.buf_from(text(2))[..])
 assert(seen==12)
 seen=0
 assert(str.buf_from(text(1))[..][..1]!=str.buf_from(text(2)).as_str())
 assert(seen==12)
"""


_SLICE_ARG = """import std/vec
mut g=0
struct Leaf: n uint
Leaf.close() uses state: g+=1
pass(v vec.Vec<Leaf>) vec.Vec<Leaf>: v
read(s const []Leaf,n uint) uint: s[0].n+n
decline() uint!bad: fail bad
write(s const []Leaf,out **uint) uses state: *out=&g
run(v vec.Vec<Leaf>) void!bad uses alloc state:
 p=&g
 """


_DEFAULT_VIEW = _TRACE + """struct Text: data str.Buf, done Leaf
Text.view(lo uint=1,hi uint=3) str: data.as_str()[lo..hi]
make(ok bool) Text!bad uses alloc { ok else bad; Text{path.join("x","y"),Leaf{4}} }
struct Font: unit uint
Font.width(s str,scale uint=1) uint: s.len*unit*scale
read(ok bool) uint!bad uses alloc state:
 f=Font{3}
 f.width(make(ok)?.view())
main() uses alloc state:
 n=read(true) !bad: 0
 assert(n==6 && trace==4 && count==1)
 n=read(false) !bad: 7
 assert(n==7 && count==1)
"""


_FORMATTED_HIT = _TRACE + """struct Hit: leaf Leaf, key str
gate(ok bool) uint!bad uses state { record(7); ok else bad; 1 }
lookup(s,key str,n uint,ok bool) Hit!bad { ok else bad; Hit{Leaf{s.len+n},key} }
run(a,b bool)!bad uses alloc state:
 defer record(4)
 h=lookup(key="tag" s=f"v{2}" n=gate(a)? ok=b)?
 assert(h.key=="tag" && h.leaf.n==3)
 defer record(2)
main() uses alloc state:
 run(true,true) !bad: assert(false)
 assert(trace==7234 && count==4)
 trace=0
 run(false,true) !bad: record(1)
 assert(trace==741)
 trace=0
 run(true,false) !bad: record(1)
 assert(trace==741 && count==10)
"""

_FORMAT_VIEW = """import std/str
""" + _TRACE + """struct Text: data str.Buf, done Leaf
Text.view() str: data.as_str()
make(ok bool,n uint) Text!bad uses alloc { ok else bad; Text{str.repeat("x",3),Leaf{n}} }
gate(ok bool) uint!bad uses state { record(2); ok else bad; 7 }
render(first,last bool)!bad uses alloc state:
 b=f"{make(first,1)?.view()}:{gate(last)?}"
 b.push(f"{make(true,3)?.view()}")
 keep=make(true,4)?
 b.push(f"/{keep.view()}")
 assert(b.as_str()=="xxx:7xxx/xxx" && keep.view()=="xxx")
main() uses alloc state:
 render(false,true) !bad: record(9)
 render(true,false) !bad: record(8)
 render(true,true) !bad: assert(false)
 assert(trace==91281234 && count==8)
"""

_LABEL = """struct Label: text str
Label.mark(key,v str) Label { text=key; Label{key} }
f(x *Label) Label uses alloc: x.mark("tag",f"value={1}")
"""


# Three leading slots and two arrays give 64 or 65 locals before the implicit drop flag.
def _frame(padding):
    return (f"frame{padding}(early bool) uint uses state:\n owner=Leaf{{4}}\n s str=\"x\"\n"
            + "".join(f" p{i}={i}\n" for i in range(padding))
            + """ if early { x=[65 as byte]; s=x; owner.close() }
 else { y=[66 as byte]; s=y }
 record(7)
 s[0] as uint
""")


CASES = [
    Case("projection_frame_boundary", "temporal", "run", "pass",
         _TRACE + _frame(59) + _frame(60) + """main() uses state:
 assert(frame59(true)==65 && frame59(false)==66)
 assert(frame60(true)==65 && frame60(false)==66)
 assert(trace==47744774 && count==8)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("projection_formatted_hit", "temporal", "run", "pass", _FORMATTED_HIT,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("projection_format_view", "temporal", "run", "pass", _FORMAT_VIEW,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("projection_format_view_warning", "temporal", "check", "pass", """import std/str
sample() uses alloc:
 b=f"{str.repeat("X",80).as_str()}"
 b.push(f"{str.repeat("Y",80).as_str()}")
 assert(b.len==160)
""", check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b", selfhost_strict=True),
    _check("format_file", """import std/fs
read(n uint) fs.File!open uses alloc io: fs.open(f"p{n}.qq")?
load(n uint) str.Buf!open|read uses alloc io: fs.read_buf(f"p{n}.qq")?"""),
    _check("format_other", _LABEL),
    _check("format_store", _LABEL.replace("text=key", "text=v"), "err:E116"),
    _check("format_return", _LABEL.replace("Label{key}", "Label{v}"), "err:E116"),
    Case("projection_view_default", "temporal", "run", "pass", _DEFAULT_VIEW,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("projection_view_default_warning", "temporal", "check", "pass", _DEFAULT_VIEW,
         check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b", selfhost_strict=True),
    Case("projection_view_explicit", "temporal", "check", "warn:E131", _DEFAULT_VIEW.replace("?.view()", "?.view(1)"),
         check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("projection_slice_read", "temporal", "run", "pass", _SLICE_READ,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _check("slice_read_clean", _SLICE_READ, check_flags=("--warn-leaks",),
           must_not_contain_re=r"\bE131\b"),
    *[_check("slice_" + name, _SLICE_CLOSE + body, "err:E130",
             must_contain=("invalidated by mutation of 'trace'",))
      for name, body in (
          ("compare_close", '_="abc"==make(1).s.as_str()[..3]\n _=*p'),
          ("compare_exit", 'defer: _=*p\n _=make(1).s[..]=="abc"[..stop()?]\n p=&trace'),
          ("item_close", '_=("abc" in "ab",make(1).s[..])\n _=*p'),
          ("subject_exit", 'defer: _=*p\n _=(make(1).s[..] in "a","abc"[..stop()?])\n p=&trace'),
      )],
    _check("slice_later_item", _SLICE_CLOSE + 'defer: _=*p\n _=("a" in "b"[..stop()?],make(1).s[..])\n p=&trace'),
    _check("slice_read_close", _SLICE_ARG + "_=pass(v)[..].len\n _=*p", "err:E130",
           must_contain=("invalidated by mutation of 'g'",)),
    _check("slice_field_address", _SLICE_ARG + "q=&pass(v).as_slice()[..][0].n\n _=*q", "err:E122",
           must_contain=("bind the owner first",)),
    _check("slice_discard_close", _SLICE_ARG + "_=pass(v)[..][..]\n _=*p", "err:E130",
           must_contain=("invalidated by mutation of 'g'",)),
    Case("projection_slice_get_field", "temporal", "run", "pass", """import std/vec
mut g=0
struct Leaf: n uint
Leaf.close() uses state:
 g=g*10+n
 n=9
mk() vec.Vec<Leaf> uses alloc:
 v=vec.new<Leaf>()
 v.push(Leaf{1})
 v
main() uses alloc state:
 assert(mk()[..][0].n==1 && g==1)
 assert(mk().as_slice()[..][0].n==1 && g==11)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("projection_slice_defer", "temporal", "run", "pass", """import std/vec
mut g=0
struct Leaf: n uint
Leaf.close() uses state: g=g*10+n
mk() vec.Vec<Leaf> uses alloc state:
 v=vec.new<Leaf>()
 v.push(Leaf{1})
 v
read(s const []Leaf) uses state:
 assert(g==3 && s[0].n==1)
 g=g*10+2
work() uses state alloc:
 defer read(mk().as_slice()[..])
 assert(g==0)
 g=3
main() uses state alloc:
 work()
 assert(g==321)
 g=0
 assert(mk()[..][0].n==1 && g==1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("projection_slice_arg", "temporal", "run", "pass",
         "import std/vec\n" + _TRACE + """pass(v vec.Vec<Leaf>,stop uint) vec.Vec<Leaf>!bad uses alloc state:
 stop!=3 else bad
 v
read(n uint,s const []Leaf) uint uses state:
 assert(count==0)
 s[0].n+n
step(stop,n uint) uint!bad uses state:
 assert(count==0)
 stop!=n else bad
 n
trial(stop uint)!bad uses alloc state:
 v=vec.new<Leaf>()
 v.push(Leaf{1})
 v.push(Leaf{2})
 n=read(s=(pass(v,stop)?)[..][..step(stop,1)?],n=step(stop,2)?)
 assert(n==3 && count==2 && trace==12)
main() uses alloc state:
 for stop..4:
  trace=0; count=0
  failed=false
  trial(stop) !bad: failed=true
  assert(failed==(stop!=0) && count==2 && trace==12)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    *[_check("slice_arg_" + name, _SLICE_RETAIN.replace("const []byte", ty), "err:E122",
             min_count=2, must_contain=("bind the owner first",))
      for name, ty in (("retained", "const []byte"), ("writable_retained", "bytes"))],
    Case("projection_slice_arg_writable", "temporal", "run", "pass",
         "import std/vec\n" + _TRACE + """pass(v vec.Vec<Leaf>) vec.Vec<Leaf>: v
write(s []Leaf) uint uses state:
 assert(count==0)
 s[0].n+=4
 s[0].n
main() uses alloc state:
 v=vec.new<Leaf>()
 v.push(Leaf{1})
 v.push(Leaf{2})
 n=write(pass(v)[1..])
 assert(n==6 && trace==16 && count==2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("projection_slice_compare", "temporal", "run", "pass", _SLICE_CMP,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    *[_check("slice_arg_" + name, _SLICE_ARG + body, "err:E130",
             must_contain=("invalidated by mutation of 'g'",))
      for name, body in (
          ("implicit_close", "_=read(pass(v),1)\n _=*p"),
          ("output_close", "n=0\n q=&n\n write(pass(v)[..],&q)\n _=*q"),
          ("bound_exit", "defer: _=*p\n _=read(pass(v)[..][..decline()?],1)\n p=&g"),
          ("later_exit", "defer: _=*p\n _=read(pass(v)[..],decline()?)\n p=&g"),
      )],
    _check("slice_arg_before_close", _SLICE_ARG + """_=read(v[..],1)
 defer: _=*p
 _=read(n=decline()?,s=pass(v)[..])
 p=&g"""),
    Case("projection_view_arg", "temporal", "run", "pass", _VIEW,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("projection_view_arg_warning", "temporal", "check", "pass", _VIEW + """create(root str) uses io alloc:
 fs.mkdir_all(path.join(root,"d1").as_str()) !_: return
 fs.write_all(path.join(root,"top.qq").as_str(),"1") !_: return
 fs.write_all(root,path.join("a","b").as_str()) !_: return
write(f *fs.File) uses io alloc:
 _=f.write(path.join("a","b").as_str()) !_: return
 _=f.write(f"n={42}") !_: return
""", check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b", selfhost_strict=True),
    _check("view_write", _WRITE),
    _check("view_write_retained", _WRITE.replace("uses io:", "uses io:\n last=s"), "err:E122"),
    _check("view_mem", """struct Writer: fd int
Writer.emit(s str) bool uses io mem: io.write_all_fd(fd,s)
f(w *Writer) uses alloc io mem: _=w.emit(f"n={42}")""", "err:E122"),
    _check("projection_view_result", """echo(s str) str: s
read() uint uses alloc:
 s=echo(path.join("x","y").as_str())
 s.len
""", "err:E122", must_contain=("bind the owner first",)),
    *[_check("temp_view_forward_" + name, body, "err:E122", must_contain=("bind the owner first",))
      for name, body in (
          ("id_custom", """struct Own: s str
Own.close(): _ = s
Own.view() str: s
mk() Own: Own{s="ok"}
id(s str) str: s
f() uint { s = id(mk().view()); s.len }"""),
          ("pick_two", """struct Own: s str
Own.close(): _ = s
Own.view() str: s
mk() Own: Own{s="ok"}
pick(a, b str) str: a
f() uint { s = pick(mk().view(), mk().view()); s.len }"""),
          ("chained", """id1(s str) str: s
id2(s str) str: id1(s)
f() uint uses alloc { s = id2(id1(str.buf_from("abc").as_str())); s.len }"""),
          ("method_arg", """struct Pass: tag uint
Pass.echo(s str) str: s
f() uint uses alloc { p = Pass{tag=0}; s = p.echo(str.buf_from("abc").as_str()); s.len }"""),
          ("struct_wrap", """struct Wrap: s str
wrap(s str) Wrap: Wrap{s=s}
f() uint uses alloc { w = wrap(str.buf_from("abc").as_str()); w.s.len }"""),
          ("unpack_tuple", """pair(s str) (str, str): (s, s)
f() uint uses alloc { l, r = pair(str.buf_from("a:b").as_str()); l.len + r.len }"""),
          ("if_bind_split", """f() uint uses alloc:
 if p = str.split_once(str.buf_from("a:b").as_str(), ":"): return p.0.len + p.1.len
 0"""),
          ("sync_id", """id(s str) str: s
f() uses io alloc: io.println(id(str.buf_from("abc").as_str()))"""),
          ("indirect_fnptr", """id(s str) str: s
f(fp fn(str) str) uint uses alloc { s = fp(str.buf_from("abc").as_str()); s.len }"""),
          ("indirect_closure", """f() uint uses alloc:
 cl = |s str| s
 s = cl(str.buf_from("abc").as_str())
 s.len"""),
          ("indirect_iface", """iface Echo:
 id(s str) str
struct Impl: x uint
Impl.id(s str) str: s
f() uint uses alloc:
 im = Impl{x=0}
 iv Echo = &im
 s = iv.id(str.buf_from("abc").as_str())
 s.len"""),
          ("wrapper_iter", """struct Hold: b str.Buf
struct View: p const *Hold
Hold.view() View: View{p=self}
mk() Hold uses alloc: Hold{b=str.buf_from("hi")}
f() uint uses alloc { v = mk().view(); v.p.b.len }"""),
          ("nonowning_temp_view", """struct Data: x uint
struct View: p const *Data
Data.view() View: View{p=self}
mk(n uint) Data: Data{x=n}
f() uint:
 d0 = Data{x=0}
 saved = d0.view()
 for i..2:
  v = mk(i).view()
  if i == 0: saved = v
 saved.p.x"""),
          ("opt_else_return", """struct Hold: b str.Buf
Hold.opt_mut() ?*str.Buf: &self.b
mk() Hold uses alloc: Hold{b=str.buf_from("hi")}
f() uint uses alloc { p = mk().opt_mut() else return 0; p.len }"""),
          ("stdlib_trim", """f() uint uses alloc { s = str.trim(str.repeat("A", 16).as_str()); s.len }"""),
      )],
    Case("temp_view_nonowning_frame_scoped", "temporal", "run", "pass", """struct Data: x uint
struct View: p const *Data
Data.view() View: View{p=self}
mk(n uint) Data: Data{x=n}
main():
 v = mk(42).view()
 assert(v.p.x == 42)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("temp_view_sync_nonretaining", "temporal", "run", "pass", """import std/str
mut closed = 0
struct Own: s str
Own.close() uses state: closed += 1
Own.view() str: s
mk() Own: Own{s="ok"}
read_len(s str) uint: s.len
pick_first(a, b str) str: a
main() uses io alloc state:
 assert(read_len(mk().view()) == 2 && closed == 1)
 s = pick_first("ok", mk().view())
 assert(s == "ok" && closed == 2)
 total uint = 0
 for line in str.lines(str.buf_from("a\\nb").as_str()): total += line.len
 assert(total == 2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("projection_view_unproven", "temporal", "check", "warn:E131", """read(s str) uint: s.len
copy(p *str.Buf) str.Buf: trust { load(p) }
f(p *str.Buf) uint: read(copy(p).as_str())
""", check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("array_len_choice", "temporal", "run", "pass", _CHOICE,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("array_len_choice_warning", "temporal", "check", "pass", _CHOICE,
         check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b", selfhost_strict=True),
    Case("array_len_choice_unknown", "temporal", "check", "warn:E131", _HOLDER + """
choose(b bool,x,y Holder) Holder uses state: if b: x else: y
width(b bool) uint uses state: (if b: choose(b,make(1),make(2)) else: make(3)).row.cells.len
""", check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("array_len_transfer", "temporal", "run", "pass", _TRANSFER,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("array_len_transfer_warning", "temporal", "check", "pass", _TRANSFER,
         check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b", selfhost_strict=True),
    Case("array_len_moved", "temporal", "run", "pass", _TRACE + """struct Body: key Leaf, cells byte[2]
maybe(ok bool) Leaf!bad { ok else bad; Leaf{3} }
width(ok bool) uint!bad uses state: [Leaf{2},maybe(ok)?].len
read() uses state:
 items=[Leaf{1},Leaf{2}]
 assert(items.len==2 && count==0)
 x=Leaf{3}
 assert([x,Leaf{4}].len==2 && trace==43)
 k=Leaf{5}
 assert(Body{key=k cells=[3,4]}.cells.len==2 && trace==435)
 n=width(true) !bad { assert(false); return }
 assert(n==2 && trace==43532)
 _=width(false) !bad: record(9)
 assert(trace==4353229 && items.len==2)
main() uses state:
 read()
 assert(trace==435322921 && count==9)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("array_len_owners", "temporal", "run", "pass", _LENGTH,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("array_len_owner_warning", "temporal", "check", "pass", _LENGTH,
         check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b", selfhost_strict=True),
    Case(
        "array_len_receiver", "spatial", "run", "pass",
        """struct Row: cells byte[4]
make(n *uint) byte[4]:
 *n+=1
 b byte[4]
 b
row(n *uint) Row: Row{cells=make(n)}
next(n *uint) uint { *n+=1; 0 }
main():
 n=0
 rows Row[1]
 a=make(&n).len
 b=row(&n).cells.len
 c=rows[next(&n)].cells.len
 assert(a+b+c==12 && n==3)
 assert(make(&n).len==make(&n).len && n==5)
 total=0
 for i..row(&n).cells.len: total+=i
 assert(total==6 && n==6)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "array_len_error", "spatial", "run", "pass",
        """read(ok bool, n *uint) byte[4]!bad:
 *n+=1
 ok else bad
 b byte[4]
 b
width(ok bool, n *uint) uint!bad: read(ok,n)?.len
main():
 n=0
 a=width(true,&n) !bad: { assert(false); return }
 assert(a==4 && n==1)
 _=width(false,&n) !bad: n+=10
 assert(n==12)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "array_len_bounds", "spatial", "run", "trap:0x05",
        """struct Row: cells byte[4]
width(i uint) uint:
 rows Row[1]
 rows[i].cells.len
main(): _=width(1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "projection_inline_copy", "temporal", "run", "pass",
        """struct Row: label str, data byte[2]
make(n byte) Row:
 a byte[2]=[1,n]
 r=Row{"id",a}
 a[1]=3
 r
copy(row Row) Row: Row{data=row.data label="copy"}
main():
 r=copy(make(9))
 assert(r.label=="copy" && r.data[0]==1 && r.data[1]==9)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "projection_inline_write", "temporal", "run", "pass",
        """struct Row: data uint[2], label str
fill(r *Row,x uint):
 a=[x,x+1]
 r.data=a
 a[0]=0
make(x uint) Row:
 r=Row{label="v"}
 a=[x,x+1]
 r.data=a
 r
main():
 r=make(9)
 assert(r.data[0]==9 && r.data[1]==10 && r.label=="v")
 fill(&r,12)
 assert(r.data[0]==12 && r.data[1]==13)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    _check("inline_write_view", """struct Row: data bytes
fill(r *Row):
 a byte[2]
 r.data=a""", "err:E122"),
    _check("inline_slice", """struct Row: data bytes
make() Row:
 data byte[2]
 Row{=data}""", "err:E122"),
    _check("inline_literal", """struct Row: data bytes
make() Row: Row{data=[1 as byte,2 as byte]}""", "err:E122"),
    _check("inline_ref", """struct Row: data str[1]
make() Row:
 text byte[2]
 data str[1]=[text[..] as str]
 Row{=data}""", "err:E122"),
    _check("inline_peer", """struct Row: data byte[2], rest bytes
make() Row:
 data byte[2]
 Row{rest=data[..] data=data}""", "err:E122"),
    _check("local_pointer", "f() *uint:\n x=1\n p=&x\n pp=&p\n *pp", "err:E122"),
    _check("scalar_copy", "f() uint:\n x=1\n p=&x\n pp=&p\n **pp"),
    _check("pointer_argument", "f(p **uint) *uint: *p"),
    _check("str_argument", "f(p *str) str: *p"),
    # A saved view needs backing storage through its last use, including every branch.
    *[_check("temp_" + name, "import std/str\nfailer() str!err: fail err\nsample(a,b bool) uint uses alloc:\n " + bind + "\n s.len",
             "err:E122", must_contain=("bind the owner first",))
      for name, bind in (
          ("typed", f"s str={_TEMP_VIEW}"),
          ("reassign", f's="old"\n s={_TEMP_VIEW}'),
          ("reslice", f"s={_TEMP_VIEW}[..]"),
          ("branch", f's=if a: {_TEMP_VIEW} else: "ok"'),
          ("nested", 's=if a { match b { true: "ok", false: ' + _TEMP_VIEW + ' } } else: "ok"'),
          ("coalesce", f'opt ?str=none\n s=opt ?? {_TEMP_VIEW}'),
          ("catch", f's=failer() !err: {_TEMP_VIEW}'),
      )],
    _check("temp_qq_assign", """import std/str
sample() uint uses alloc:
 s ?str=none
 s ??= str.repeat("a",32).as_str()
 if s as t: return t.len
 0""", "err:E122", must_contain=("bind the owner first",)),
    _check("temp_bound", """import std/str
width(s str) uint: s.len
sample() uint uses alloc:
 b=str.repeat("a",32)
 s=b.as_str()[..]
 s.len+width(str.repeat("a",32).as_str())""",
           check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b"),
    _check("temp_static", """struct Tag: n uint
Tag.close(): n=0
Tag.title() str: "ready"
sample() str: Tag{7}.title()"""),
    _check("temp_index", _TEMP_VEC + "p=&mk()[0]\n q=&mk()[..][..][0]\n assert(*p==*q)", "err:E122", min_count=2,
           must_contain=("bind the owner first",)),
    _check("temp_index_bound", _TEMP_VEC + "v=mk()\n p=&v[0]\n assert(*p==42)\n assert(*(&mk()[0])==42)"),
    _check("before_growth", _BUF + "n=t.len\n b.push(\"d\")\n n"),
    _check("after_growth", _BUF + "b.push(\"d\")\n t.len", "err:E130"),
    _check("arena_reset", """import std/mem
f() uint uses alloc:
 a=mem.arena_new(64)
 s=a.dup("abc") else return 0
 p=&s
 t=*p
 a.reset()
 t.len""", "err:E130"),
    _check("forward_view", "import std/str\nf(b *str.Buf) str:\n s=b.as_str()\n p=&s\n *p"),
    _check("forward_slice", "f(s []uint) []uint:\n p=&s\n *p"),
    _check("local_slice", "f() []uint:\n a=[1,2]\n s=a[0..2]\n p=&s\n *p", "err:E122"),
    _check("branch_rebind", "f(x *uint,k bool) *uint:\n y=1\n z=&y\n p=&x\n if k: p=&z\n *p", "err:E122"),
    _check("loop_rebind", "f(x *uint,n uint) *uint:\n y=1\n z=&y\n p=&x\n for i..n: p=&z\n *p", "err:E122"),
    _check("sibling", _PAIR + 'right.push("x")\n r.len'),
    _check("same_field", _PAIR + 'left.push("x")\n r.len', "err:E130"),
    _check("guard", """import std/par
f() *uint uses alloc sync:
 use l=par.locked<uint>(1)
 use g=l.lock()
 *(&g.as_mut())""", "err:E122"),
    Case("projection_temp_record_copy", "temporal", "run", "pass", """mut closed=0
struct Id: value uint
struct Owner: tag byte, id Id
Owner.close() uses state:
 id.value=99
 closed++
make(n uint) Owner: Owner{1,Id{n}}
Id.read() uint uses state: value+100*closed
take(x Id,count uint) uint: x.value+10*count
main() uses state:
 x=make(41).id
 assert(x.value==41 && closed==1)
 assert(take(make(42).id,closed)==62 && closed==2)
 assert(make(43).id.read()==243 && closed==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("projection_temp_pointer_field_read", "temporal", "run", "pass", """mut closed=0
struct Box: x uint
struct Guard: item Box
Guard.as_mut() *Box: &item
Guard.close() uses state:
 closed++
 item.x=91
make() Guard: Guard{Box{2}}
implicit() uint uses state: make().as_mut().x
explicit() uint uses state: (*make().as_mut()).x
main() uses state:
 assert(implicit()==2 && closed==1)
 assert(explicit()==2 && closed==2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _check("dependent_row", """import std/str
struct Row: label str
f() uint uses alloc:
 b=str.buf_new()
 r=Row{b.as_str()}
 p=&r
 row=*p
 b.push("x")
 row.label.len""", "err:E130"),
    _check("independent_row", """import std/vec
struct Row: label str
struct Table: rows vec.Vec<Row>, n uint
f(t *Table,i uint) str:
 p=&t.rows[i]
 row=*p
 t.n++
 row.label"""),
    Case(
        "projection_local_reservation", "temporal", "run", "pass",
        """import std/vec
struct Bag: ids vec.Vec<uint>, seq uint
Bag.issue(step uint) uint { seq+=step; seq }
Bag.add(i uint) uses alloc:
 ids.push(issue(ids[i]))
 self.ids.push(self.issue(self.ids[i]))
has(b *Bag,k uint) bool: b.seq==k
advance(b *Bag,k uint) uint { b.seq+=k; b.seq }
main() uses alloc panic:
 b=Bag{vec.new<uint>() 1}
 assert(has(&b,b.issue(1)))
 assert(has(&b,advance(&b,2)))
 b.ids.push(b.issue(1))
 i=0
 b.ids.push(b.issue(b.ids[i]))
 b.add(1)
 assert(b.ids.len==4 && b.ids[0]==5 && b.ids[1]==10)
 assert(b.ids[2]==20 && b.ids[3]==30 && b.seq==30)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "projection_method_storage_temp", "temporal", "run", "pass",
        """import std/str; import std/vec
struct Maker: seed uint
Maker.nums(n uint) vec.Vec<uint> uses alloc:
 v=vec.new<uint>()
 for i..n: v.push(seed+i)
 v
Maker.words(n uint) vec.Vec<str> uses alloc:
 v=vec.new<str>()
 for i..n: v.push("ok")
 v
Maker.build(n uint) str.Buf uses alloc:
 b=str.buf_new()
 for i..n: b.push("a")
 b
main() uses alloc panic:
 m=Maker{10}
 assert(m.nums(4).len==4 && m.nums(4)[2]==12)
 assert(m.words(3).len==3)
 assert(m.build(5).as_str()=="aaaaa")
 b=str.buf_new()
 b.push_buf(&str.repeat("x",8))
 b.push_buf(&m.build(3))
 assert(b.as_str()=="xxxxxxxxaaa")
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    _check("method_storage_warning", """import std/str; import std/vec
struct Maker: seed uint
Maker.nums(n uint) vec.Vec<uint> uses alloc:
 v=vec.new<uint>()
 for i..n: v.push(seed+i)
 v
Maker.words(n uint) vec.Vec<str> uses alloc:
 v=vec.new<str>()
 for i..n: v.push("ok")
 v
Maker.build(n uint) str.Buf uses alloc:
 b=str.buf_new()
 for i..n: b.push("a")
 b
sample() uint uses alloc:
 m=Maker{10}
 b=str.buf_new()
 b.push_buf(&str.repeat("x",8))
 b.push_buf(&m.build(3))
 eq=if m.build(5).as_str()=="aaaaa": 1 else: 0
 m.nums(4).len+m.nums(4)[2]+m.words(3).len+m.build(5).len+eq+b.len""",
           check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b"),
    _check("double_ptr_outparam_close", """import std/str
stash(b const *str.Buf, pp **str): *(*pp)=b.as_str()
f() uses alloc io:
 out=""
 p=&out
 b=str.buf_from("0123456789abcdef0123456789abcdef")
 stash(&b,&p)
 b.close()
 puts(out)""", "err:E130"),
    _check("double_ptr_outparam_auto_drop", """import std/str
stash(b const *str.Buf, pp **str): *(*pp)=b.as_str()
f() uses alloc io:
 out=""
 p=&out
 if true:
  b=str.buf_from("0123456789abcdef0123456789abcdef")
  stash(&b,&p)
 puts(out)""", "err:E130"),
    _check("struct_double_ptr_outparam", """import std/str
struct Box2: p **str
stash_p(b const *str.Buf, bx *Box2): *(*(bx.p))=b.as_str()
stash_v(b const *str.Buf, bx Box2): *(*(bx.p))=b.as_str()
f1() uses alloc io:
 out=""; p=&out; bx=Box2{p=&p}
 b=str.buf_from("0123456789abcdef0123456789abcdef")
 stash_p(&b,&bx); b.close(); puts(out)
f2() uses alloc io:
 out=""; p=&out; bx=Box2{p=&p}
 b=str.buf_from("0123456789abcdef0123456789abcdef")
 stash_v(&b,bx); b.close(); puts(out)""", "err:E130", min_count=2),
    _check("triple_ptr_and_slice_double_ptr", """import std/str
stash3(b const *str.Buf, ppp ***str): *(*(*ppp))=b.as_str()
stash_sl(b const *str.Buf, ps []**str): *(*(ps[0]))=b.as_str()
stash2(b const *str.Buf, pp **str): *(*pp)=b.as_str()
f1() uses alloc io:
 out=""; p=&out; pp=&p
 b=str.buf_from("0123456789abcdef0123456789abcdef")
 stash3(&b,&pp); b.close(); puts(out)
f2() uses alloc io:
 out=""; p=&out; a=[&p]; sl=a[..]
 b=str.buf_from("0123456789abcdef0123456789abcdef")
 stash_sl(&b,sl); b.close(); puts(out)
f3() uses alloc io:
 out=""; p=&out; cb fn(const *str.Buf, **str)=stash2
 b=str.buf_from("0123456789abcdef0123456789abcdef")
 cb(&b,&p); b.close(); puts(out)""", "err:E130", min_count=3),
    _check("double_ptr_stack_escape", """struct Box2: p **str
stash3(s str, ppp ***str): *(*(*ppp))=s
stash_b(s str, bx *Box2): *(*(bx.p))=s
stash_sl(s str, ps []**str): *(*(ps[0]))=s
apply(s str, cb Fn(str)): cb(s)
leak3() str:
 out=""; p=&out; pp=&p; a byte[4]=[65,65,65,65]
 stash3(a as str,&pp); out
leak_b() str:
 out=""; p=&out; bx=Box2{p=&p}; a byte[4]=[65,65,65,65]
 stash_b(a as str,&bx); out
leak_sl() str:
 out=""; p=&out; xs=[&p]; a byte[4]=[65,65,65,65]
 stash_sl(a as str,xs[..]); out
leak_param(out *str):
 p=out; bx=Box2{p=&p}; a byte[4]=[65,65,65,65]
 stash_b(a as str,&bx)
leak_clos() str:
 out=""; p=&out; pp=&p; a byte[4]=[65,65,65,65]
 apply(a as str, |s| { *(*pp)=s }); out
leak_clos_param(out *str):
 p=out; pp=&p; ppp=&pp; a byte[4]=[65,65,65,65]
 cb=|s str| { *(*(*ppp))=s }
 apply(a as str, cb)""", "err:E122", min_count=6),
    _check("double_ptr_outparam_ok", """import std/str
struct Box2: p **str
stash(b const *str.Buf, bx *Box2): *(*(bx.p))=b.as_str()
f() uses alloc io:
 a=str.repeat("A",32); b=str.repeat("B",32)
 s=""; other="safe"; p=&s; bx=Box2{p=&p}
 stash(&b,&bx)
 puts(s)
 b.close()
 puts(a.as_str())
 puts(other)""", "pass"),
]
