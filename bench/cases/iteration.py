"""Loop conditions and rejected elements can change ownership even if the body exits."""

from . import ALL_RT_INTERP_PROFILES, Case
from .destruction import _TRACE


def _check(name, code, expected):
    return Case("iteration_" + name, "temporal", "check", expected, code + "\n", selfhost_strict=True)


_MOVE = """struct Item: n uint
Item.close(): _=n
accept(x Item) bool: x.n>0
f(x Item):
 """

_VIEW = """import std/str
append(p *str.Buf) bool uses alloc { p.push("new"); false }
f() uses alloc:
 b=str.buf_new()
 s=b.as_str()
 """

CASES = [
    _check("while_condition", _MOVE + "while accept(x): return\n _=x.n", "err:E123"),
    _check("while_alias", _VIEW + "while append(&b): return\n _=s.len", "err:E130"),
    _check("filter_skip", _MOVE + 'for c in "ab" if accept(x): return', "err:E123"),
    _check("filter_break", _MOVE + 'for c in "ab" if accept(x): break', "err:E123"),
    _check("filter_alias", _VIEW + 'for c in "ab" if append(&b): return\n _=s.len', "err:E130"),
    _check("skip_body", _MOVE + 'for c in "ab" if c==97: return\n _=x.n', "pass"),
    _check("while_reinit", _MOVE + "while accept(x): return\n x=Item{3}\n _=x.n", "pass"),
    Case("iteration_once", "temporal", "run", "pass", _TRACE + """accept(x Leaf) bool uses mem: x.n==1
f(n uint) uses mem:
 a=Leaf{n}
 while accept(a): return
 record(3)
main() uses mem:
 f(1)
 f(2)
 assert(trace==123&&count==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
]

_COPY = """import std/vec
struct Entry: text str
collect(paths const *vec.Vec<str>) uint uses alloc:
 out=vec.new<Entry>()
 for item in *paths:
  out.push(Entry{item})
  out.push(Entry{item})
 a=(*paths)[0]
 b=paths[1]
 for i,row in out if i%2==0: assert(row.text==paths[i/2])
 assert(a==out[0].text&&b==out[3].text)
 out.len
main() uses alloc:
 v=vec.new<str>()
 for s in ["a","b"]: v.push(s)
 assert(collect(&v)==4)
"""

CASES += [
    Case("iteration_copy", "temporal", "run", "pass", _COPY,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _check("reserve_table", """import std/vec
bad(v *vec.Vec<str>) uses alloc:
 for s in *v: v.push("more")
""", "err:E130"),
    _check("reserve_backing", """import std/vec
import std/str
f() uses alloc:
 b=str.buf_new()
 v=vec.new<str>()
 v.push(b.as_str())
 for s in v:
  b.push("a")
  _=s.len
""", "err:E130"),
    _check("keep_backing", """import std/vec
import std/str
f() uses alloc:
 b=str.buf_new()
 v=vec.new<str>()
 v.push(b.as_str())
 x=""
 for s in v: x=s
 b.push("a")
 _=x.len
""", "err:E130"),
]
