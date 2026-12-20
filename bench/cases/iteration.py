"""Loop control flow, carried values, and ownership on skipped iterations."""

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
    Case("iteration_loop_constants", "arith", "run", "pass", """total(n,x,mode uint) uint:
 s=60000; i=0
 if x<4: return n
 while i<n:
  i++
  if i%3==mode: continue
  if i==mode+5: break
  s+=i*(x+3600000)+mode*86400000
 if mode==1: return s+x
 s+86400000

main() int:
 s=0
 for p..72: s+=total((p*5)%18,(p*7+1)%29,(p/3)%8)
 if s==135_313_340_180: 0 else: 1
""", profiles=ALL_RT_INTERP_PROFILES),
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
