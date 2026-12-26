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

_VIEW_RETENTION = """import std/str
mut trace=0
struct Text: data str.Buf
Text.close() uses alloc state { trace+=1; data.close() }
Text.view() str: data.as_str()
Text.forward() str: view()
Text.alias() str:
 v=data.as_str()
 v
Text.branch(ok bool) str:
 v="z"
 if ok: v=data.as_str()
 v
make_text() Text uses alloc: Text{str.repeat("abc",64)}
main() uses alloc state:
 total=0
 for ch in make_text().forward(): { assert(trace==0); total+=1 }
 assert(trace==1)
 assert(total==192)
 total=0
 for ch in make_text().alias(): { assert(trace==1); total+=ch }
 assert(trace==2)
 assert(total==18816)
 total=0
 for ch in make_text().branch(true): { assert(trace==2); total+=ch }
 assert(trace==3)
 assert(total==18816)
"""

_FALLIBLE_VIEW = """import std/str
mut trace=0
struct Text: data str.Buf
Text.close() uses alloc state { trace+=1; data.close() }
Text.maybe_view(ok bool) str!bad uses alloc:
 ok else fail bad
 data.as_str()
make_text() Text uses alloc: Text{str.repeat("abc",64)}
visit(ok bool) uint!bad uses alloc state:
 total=0
 for ch in make_text().maybe_view(ok)?:
  assert(trace==0)
  total+=ch
 total
main() uses alloc state:
 total=visit(true) !bad: assert(false)
 assert(total==18816 && trace==1)
 trace=0
 visit(false) !bad: assert(trace==1)
 assert(trace==1)
"""

_VIEW_SCOPE_EDGES = """import std/str
mut trace=0
struct Text: data str.Buf
Text.close() uses alloc state { trace+=1; data.close() }
Text.while_ret() str:
 i=0
 while i<1:
  i+=1
  return data.as_str()
 "z"
Text.trusted() str:
 trust:
  v=data.as_str()
  return v
 "z"
Text.deep(ok bool) str:
 v=data.as_str()
 if ok:
  if ok:
   if ok: return v
 "z"
Text.deep_trust(ok bool) str:
 v=data.as_str()
 trust:
  if ok:
   if ok: return v
 "z"
make_text() Text uses alloc: Text{str.repeat("abc",64)}
main() uses alloc state:
 total=0
 for ch in make_text().while_ret(): { assert(trace==0); total+=ch }
 assert(total==18816 && trace==1)
 trace=0; total=0
 for ch in make_text().trusted(): { assert(trace==0); total+=ch }
 assert(total==18816 && trace==1)
 trace=0; total=0
 for ch in make_text().deep(true): { assert(trace==0); total+=ch }
 assert(total==18816 && trace==1)
 trace=0; total=0
 for ch in make_text().deep_trust(true): { assert(trace==0); total+=ch }
 assert(total==18816 && trace==1)
"""

_VIEW_NON_TAIL = """import std/str
struct Text: data str.Buf
Text.close() uses alloc { data.close() }
Text.non_tail_if() str:
 if true { data.as_str() }
 "z"
Text.non_tail_match(ok bool) str:
 match ok { true: data.as_str(), false: "z" }
 "z"
Text.non_tail_trust() str:
 trust { data.as_str() }
 "z"
make_text() Text uses alloc: Text{str.repeat("abc",64)}
main() uses alloc:
 for _ in make_text().non_tail_if(): break
 for _ in make_text().non_tail_match(true): break
 for _ in make_text().non_tail_trust(): break
"""

CASES = [
    _check("index", 'f(a []byte): _=a["x"]', "err:E116"),
    _check("checked_index", "f(a []byte): _=a?[1.25]", "err:E116"),
    _check("index_store", "f(a []byte): a[true]=0", "err:E116"),
    _check("slice_low", "f(a []byte): _=a[false..]", "err:E116"),
    _check("slice_high", 'f(a []byte): _=a[.."end"]', "err:E116"),
    _check("range_low", "f(): for i in true..4: _=i", "err:E116"),
    _check("range_high", 'f(): for i in 1..=limit(): _=i\nlimit(): "z"', "err:E116"),
    _check("integer_bounds", "f(a []byte, i int, j u32): for n in i..j: _=a[i..j]?[n]", "pass"),
    _check("scalar", "f(): for x in 123: _=x", "err:E116"),
    _check("pointer", "f(p const *uint): for x in p: _=x", "err:E116"),
    Case("iteration_cursor", "temporal", "check", "pass", """import std/iter
import std/str
f() uses alloc:
 for x in iter.chunks(str.repeat("abc",2).as_str(),2): _=x
""", check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b", selfhost_strict=True),
    _check("struct_no_next", "struct Plain: n uint\nf(): for x in Plain{1}: _=x", "err:E116"),
    _check("iter_unpack_mismatch", """struct One: n uint
One.next() ?uint: none
f() { for a,b in One{0} { _=a; _=b } }""", "err:E116"),
    _check("iter_buf_mutate", """import std/str
f() uses alloc:
 b=str.buf_from("a\\nb")
 for line in str.lines(b.as_str()):
  b.push("x")
  _=line.len""", "err:E130"),
    Case("iteration_saved_line", "temporal", "check", "err:E130", """import std/str
f(input str) uint uses alloc:
 saved=""
 for line in str.lines(str.repeat(input,2).as_str()):
  saved=line
  break
 saved.len
""", must_contain=("bind the buffer before the loop",), selfhost_strict=True),
    _check("iter_lines_escape", """import std/str
bad() str uses alloc:
 b=str.buf_from("a\\nb")
 for line in str.lines(b.as_str()): return line
 "" """, "err:E122"),
    _check("map_iter_mutate", """import std/map
f() uses alloc:
 m=map.new<str,uint>()
 m.set("a",1)
 for k,v in m.iter():
  m.set("b",2)
  _=k.len+v""", "err:E130"),
    _check("map_entry_dangling_grow", """import std/map
f() uses alloc:
 m=map.new<str,uint>()
 p=m.entry("a")
 m.set("b",2)
 _=*p""", "err:E130"),
    _check("map_entry_dangling_close", """import std/map
f() uses alloc:
 m=map.new<str,uint>()
 p=m.entry("a")
 m.close()
 _=*p""", "err:E130"),
    _check("map_entry_escape", """import std/map
bad() *uint uses alloc:
 m=map.new<str,uint>()
 m.entry("a")""", "err:E122"),
    _check("map_key_backing_mutate", """import std/map
import std/str
f() uses alloc:
 b=str.buf_from("hello")
 m=map.new<str,uint>()
 *m.entry(b.as_str())+=1
 b.push("!")
 _=m.get("hello")""", "err:E130"),
    _check("map_entry_and_next_same_call", """import std/map
import std/str
f() uses alloc:
 b=str.buf_from("a\\t1")
 m=map.new<str,uint>()
 fs=str.split(b.as_str(),"\\t")
 *m.entry(fs.next() ?? "")+=1""", "pass"),
    _check("cursor_push_backing_same_call", """import std/str
f() uses alloc:
 b=str.buf_from("a,b")
 fs=str.split(b.as_str(),",")
 b.push(fs.next() ?? "")""", "err:E132"),
    _check("cursor_ptr_and_next_same_call", """import std/str
take(p const *str.Split, s ?str) { _=p.pos; _=s }
f():
 fs=str.split("a,b",",")
 take(&fs,fs.next())""", "err:E132"),
    _check("sized", "import std/vec\nf(v const *vec.Vec<uint>): for x in v: _=x", "pass"),
    _check("late_projection", """struct Row: n uint
first():
 for x in late(): return value(x)
 0
value<T>(v T): v.n
late(): [Row{7}]
""", "pass"),
    _check("while_condition", _MOVE + "while accept(x): return\n _=x.n", "err:E123"),
    _check("while_alias", _VIEW + "while append(&b): return\n _=s.len", "err:E130"),
    _check("filter_skip", _MOVE + 'for c in "ab" if accept(x): return', "err:E123"),
    _check("filter_break", _MOVE + 'for c in "ab" if accept(x): break', "err:E123"),
    _check("filter_alias", _VIEW + 'for c in "ab" if append(&b): return\n _=s.len', "err:E130"),
    _check("range_filter_type", "f(): for i..4 if i: _=i", "err:E116"),
    _check("range_filter_skip", _MOVE + "for i in 1..=2 if accept(x): return", "err:E123"),
    _check("range_filter_alias", _VIEW + "for i..2 if append(&b): return\n _=s.len", "err:E130"),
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
    Case("iteration_indexed_owner", "temporal", "run", "pass", """import std/str
import std/vec
mut trace=0
struct Batch: text str.Buf
mark(n uint) uses state: trace=trace*10+n
Batch.close() uses alloc state { mark(9); text.close() }
batch(n uint) Batch uses alloc state { mark(1); Batch{str.repeat("ab",n)} }
build(ok bool) Batch!bad uses alloc state:
 ok else fail bad
 batch(1)
maybe(ok bool, text str.Buf) ?Batch uses alloc state:
 if !ok: return none
 mark(1)
 Batch{text}
bad()!bad: fail bad
visit(ok bool)!bad uses alloc state:
 for b in build(ok)?.text:
  defer mark(3)
  if b=='a': continue
  bad()?
first() uint uses alloc state:
 for b in batch(1).text.as_str(): return b as uint
 0
numbers() vec.Vec<uint> uses alloc: [4,5]
main() uses alloc state panic:
 visit(false) !bad: mark(7)
 assert(trace==7)
 trace=0
 visit(true) !bad: mark(7)
 assert(trace==13397)
 trace=0
 for _ in batch(0).text: assert(false)
 assert(trace==19)
 for i,b in batch(1).text if i>0:
  assert(b=='b' && trace==191)
  break
 assert(trace==1919)
 for b in [batch(1)][0].text[1..][..1]: assert(b=='b' && trace==19191)
 assert(trace==191919 && first()==97)
 assert(trace==19191919)
 named=batch(1)
 trace=0
 for i..2:
  for b in (if i==0: batch(1).text else: named.text): assert(b=='a'||b=='b')
  assert(named.text.len==2 && trace==19)
 trace=0
 for i..2:
  for _ in (build(i==1) !bad: named).text: break
  text=str.buf_from("ab")
  for _ in (maybe(i==1,text) ?? named).text: break
  assert(trace==i*1919 && named.text.len==2)
 v=numbers()
 total=0
 for i..2:
  for n in (if i==1: v else: numbers()): total+=n
 for n in numbers().as_slice(): total+=n
 assert(v.len==2 && total==27)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("iteration_view_may_return", "temporal", "run", "pass", """import std/str
mut trace=0
struct Text: data str.Buf
Text.close() uses alloc state { trace+=1; data.close() }
Text.mixed(ok bool) str:
 if ok: return data.as_str()
 "z"
make_text() Text uses alloc: Text{str.repeat("abc",64)}
main() uses alloc state:
 total=0
 for ch in make_text().mixed(true):
  assert(trace==0)
  total+=ch
 assert(total==18816)
 assert(trace==1)
 trace=0
 total=0
 for ch in make_text().mixed(false):
  assert(trace==0)
  total+=ch
 assert(total==122)
 assert(trace==1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("iteration_view_direct_control", "temporal", "run", "pass", """import std/str
mut trace=0
struct Text: data str.Buf
Text.close() uses alloc state { trace+=1; data.close() }
Text.view() str: data.as_str()
make_text() Text uses alloc: Text{str.repeat("abc",64)}
main() uses alloc state:
 total=0
 for ch in make_text().view():
  assert(trace==0)
  total+=ch
 assert(total==18816)
 assert(trace==1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("iteration_view_guard_may_return", "temporal", "run", "pass", """import std/str
mut trace=0
struct Text: data str.Buf
Text.close() uses alloc state { trace+=1; data.close() }
Text.guard_view(ok bool) str:
 ok else return data.as_str()
 "z"
make_text() Text uses alloc: Text{str.repeat("abc",64)}
main() uses alloc state:
 total=0
 for ch in make_text().guard_view(false):
  assert(trace==0)
  total+=ch
 assert(total==18816 && trace==1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("iteration_view_receiver_cleanup", "temporal", "run", "pass", _VIEW_RETENTION,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("iteration_view_receiver_no_warning", "temporal", "check", "pass", _VIEW_RETENTION,
         check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b", selfhost_strict=True),
    Case("iteration_view_fallible_receiver", "temporal", "run", "pass", _FALLIBLE_VIEW,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("iteration_view_scope_edges", "temporal", "run", "pass", _VIEW_SCOPE_EDGES,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("iteration_view_non_tail_control", "temporal", "check", "warn:E131", _VIEW_NON_TAIL,
         check_flags=("--warn-leaks",), selfhost_strict=True),
    Case("iteration_once", "temporal", "run", "pass", _TRACE + """accept(x Leaf) bool uses state: x.n==1
f(n uint) uses state:
 a=Leaf{n}
 while accept(a): return
 record(3)
main() uses state:
 f(1)
 f(2)
 assert(trace==123&&count==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
]

_CHOICES = """import std/str
struct Group: left,right,other str.Buf
group() Group uses alloc: Group{str.buf_new(),str.buf_new(),str.buf_new()}
load(ok bool) Group!bad uses alloc:
 ok else fail bad
 group()
maybe(ok bool) ?Group uses alloc:
 if ok: return group()
 none
f(ok bool) uses alloc:
 a=group()
 b=group()
 """

CASES += [
    *[_check("choice_" + name, _CHOICES + f"for _ in ({source}): a.left.push(\"x\")", "err:E130")
      for name, source in (
          ("fields", "if ok: a.left else: a.right"),
          ("match", "match ok { true: b.right; false: a.left }"),
          ("projected", "(if ok: a else: b).left"),
          ("fallback", "(load(ok) !bad: a).left"),
          ("optional", "(maybe(ok) ?? a).left"),
          ("mixed", "if ok: group().left else: a.left"),
          ("slice", "(if ok: b.left else: a.left)[..]"),
      )],
    _check("choice_siblings", _CHOICES + """for _ in (if a.other.len==0: a.left else: a.right): a.other.push("x")
 for _ in (if ok: a else: b).left: a.right.push("y")
 a.left.push("done")""", "pass"),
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

_REPORT = """import std/vec
struct Row: qty,unit uint
struct Report: lines vec.Vec<Row>, text str.Buf
Report.sep(s str) uses alloc: text.push(s)
write(out *str.Buf,n uint) uses alloc: out.push_u64(n)
append(n uint,r *Report) uses alloc: write(n=n+1 out=&r.text)
Report.render() uses alloc:
 for i,row in lines:
  if i>0: sep(",")
  append(r=self n=row.qty*row.unit)
main() uses alloc:
 r=Report{text=str.buf_new() lines=vec.new<Row>()}
 r.lines.push(Row{unit=3 qty=2})
 r.lines.push(Row{5 4})
 r.render()
 assert(r.text.as_str()=="7,21" && r.lines.len==2)
"""

_INDEX = """import std/vec
struct Index: hashes,slots vec.Vec<uint>
"""

_CHAIN = _REPORT.replace(": text.push(s)", """: _mark(s=s r=self)
_mark(r *Report,s str) uses alloc: r._sep(s)
Report._sep(s str) uses alloc { text.push(s); text.push_byte(' ') }""").replace('"7,21"', '"7, 21"')

_COLUMNS = """import std/vec
struct Row: qty,unit uint
struct Report: lines vec.Vec<Row>, totals,counts str.Buf
Report.record(q,n uint) uses alloc: _write(n=n r=self q=q)
_write(r *Report,q,n uint) uses alloc: r._columns(q,n)
Report._columns(q,n uint) uses alloc:
 totals.push(f"{n}")
 self.counts.push_u64(q)
separate(s str,r *Report) uses alloc:
 r.totals.push(s)
 r.counts.push(s)
Report.render() uses alloc:
 for i,row in lines:
  if i>0: separate(r=self s=",")
  record(row.qty,row.qty*row.unit)
"""

_BUMP = "bump(v *vec.Vec<Row>) uint uses alloc { v.push(Row{}); 1 }\n"

_ENTRY = """import std/str
import std/vec
struct Entry: text str, count uint, values vec.Vec<uint>
"""

CASES += [
    Case("iteration_replace_views", "temporal", "run", "pass", _ENTRY + """struct Lines: ids map.StrMap, rows vec.Vec<Entry>
Lines.entry(s str) *Entry uses alloc mem:
 if i=ids.get(s): return &rows[i]
 i=rows.len
 ids.set(s,i)
 rows.push(Entry{text=s})
 &rows[i]
main() uses alloc mem:
 b=str.buf_new()
 b.push("ab")
 s=b.as_str()
 a str[2]
 t=vec.new<str>()
 t.push(s); t.push(s)
 lines=Lines{ids=map.str_new()}
 for i..2:
  a[i]=s[i..i+1]
  t[i]=s[0..i+1]
  lines.entry(s[i..]).count++
  row=&lines.rows[i]
  row.values.push(i)
 same=lines.entry(s)
 same.count++
 assert(s=="ab" && a[0]=="a" && a[1]=="b")
 assert(t[0]=="a" && t[1]=="ab")
 assert(lines.rows[0].text=="ab" && lines.rows[1].text=="b")
 assert(lines.rows.len==2 && lines.rows[0].count==2 && lines.rows[1].values[0]==1)
 v=vec.zeros<uint>(2)
 v[0]=7
 values const []uint=v[..]
 parts=[values,values]
 copies=vec.new<const []uint>()
 copies.push(values); copies.push(values)
 assert(copies[1][0]==7)
 for i..2: parts[i]=values[i..i+1]
 assert(parts[0][0]==7 && parts[1][0]==0)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("iteration_row_backing", "temporal", "check", "err:E130", _ENTRY + """f() uses alloc:
 b=str.repeat("ab",1)
 rows=vec.new<Entry>()
 for i..2:
  text=b.as_str()[i..]
  rows.push(Entry{=text})
 p=&rows
 held=rows.as_slice()
 row=&p[0]
 row.count++
 _=held[0].count
 b.push("!")
 _=rows[0].text.len
""", must_contain=("use of 'held' invalidated by mutation of 'rows'", "use of 'rows' invalidated by mutation of 'b'"),
         selfhost_strict=True),
    _check("replace_backing", """import std/str
f() uses alloc:
 b=str.buf_new()
 b.push("ab")
 s=b.as_str()
 a str[2]
 for i..2: a[i]=s[i..i+1]
 b.clear()
 _=a[0].len""", "err:E130"),
    _check("replace_slot", """f():
 a str[2]
 a[0]="a"
 p=&a[0]
 a[0]="b"
 _=*p""", "err:E130"),
    _check("replace_mutable", """import std/vec
f() uses alloc:
 v=vec.zeros<uint>(2)
 s=v[..]
 parts=vec.new<[]uint>()
 parts.push(s)
 parts.push(s)""", "err:E132"),
    _check("replace_stored", """import std/vec
f() uses alloc:
 v=vec.zeros<uint>(2)
 s const []uint=v[..]
 parts=vec.new<const []uint>()
 parts.push(s)
 parts.push(s)
 v.push(1)
 _=parts[0][0]""", "err:E130"),
    Case("iteration_forward", "temporal", "run", "pass", _REPORT,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("iteration_forward_calls", "temporal", "run", "pass",
         _REPORT.replace(": text.push(s)", " { text.push(s); self.text.push_byte(' ') }")
                .replace(": write(n=n+1 out=&r.text)", " { write(n=n+1 out=&r.text); r.text.push_byte('%') }")
                .replace('"7,21"', '"7%, 21%"'),
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _check("forward_mixed", _REPORT.replace(": text.push(s)", " { text.push(s); lines.reserve(1) }"), "err:E130"),
    _check("forward_calls_mem", _REPORT.replace(": text.push(s)", " { text.push(s); text.push_byte(9) }")
           .replace("uses alloc", "uses alloc mem"), "err:E130"),
    Case("iteration_forward_chain", "temporal", "run", "pass", _CHAIN,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _check("forward_chain_mixed", _CHAIN.replace("text.push_byte(' ')", "lines.reserve(1)"), "err:E130"),
    _check("forward_chain_mem", _CHAIN.replace("uses alloc", "uses alloc mem"), "err:E130"),
    Case("iteration_multi_render", "temporal", "run", "pass", _COLUMNS + """main() uses alloc:
 r=Report{vec.new<Row>() str.buf_new() str.buf_new()}
 r.lines.push(Row{2 3})
 r.lines.push(Row{5 4})
 r.render()
 assert(r.totals.as_str()=="6,20" && r.counts.as_str()=="2,5" && r.lines.len==2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _check("multi_chain_middle", _COLUMNS.replace(" self.counts", " lines.reserve(1)\n self.counts"), "err:E130"),
    Case("iteration_multi_format_effect", "temporal", "check", "err:E130",
         _COLUMNS.replace('f"{n}"', 'f"{bump(&lines)}"') + _BUMP,
         must_contain=("while iterating",), selfhost_strict=True),
    *[Case(f"iteration_nested_helper_{field}_values{suffix}", "temporal", "check", expected,
           f"""import std/vec
struct Grid: rows,cols,keys,values vec.Vec<uint>
emit(g *Grid,r,c uint) uses alloc:
 {guard}g.{field}.push(r)
 g.values.push(c)
collect(g *Grid) uses alloc:
 for r in g.rows:
  for c in g.{inner}:
   emit(g,r,c)
""", must_contain=("while iterating", f":{site}: note: iteration starts here") if site else (),
           must_not_contain_re=None if site else r"note: iteration starts here", selfhost_strict=True)
      for field, inner, suffix, expected, site, guard in (
          ("keys", "cols", "", "pass", "", ""), ("rows", "cols", "", "err:E130", "7:2", ""),
          ("cols", "cols", "", "err:E130", "8:3", ""), ("rows", "rows", "_same_field", "err:E130", "8:3", ""),
          ("rows", "cols", "_unknown_field", "err:E130", "", "if r>0: "))],
    _check("forward_self", _REPORT.replace("text.push(s)", "lines.push(Row{1 1})"), "err:E130"),
    _check("forward_named", _REPORT.replace("write(n=n+1 out=&r.text)", "r.lines.push(Row{n n})"), "err:E130"),
    _check("forward_effect", _REPORT.replace("n=n+1", "n=bump(&r.lines)") + _BUMP, "err:E130"),
    *[Case("iteration_forward_index_" + label, "temporal", "check", "err:E132",
           """struct S: ns,slots,out Vec<uint>
S.append(n uint) uses alloc: out.push(n)
S.go() uses alloc:
 for n in ns:
  _=slots[if n>0 { CALL(n); 0 } else: 0]
""".replace("CALL", call), allow_extra=("E130",), must_contain=("E130",), selfhost_strict=True)
      for label, call in (("implicit", "append"), ("explicit", "self.append"))],
    Case("iteration_scalar_sibling", "temporal", "run", "pass", """import std/vec
struct Sale: units,price uint
struct Batch: items Vec<Sale>, units,total uint
Batch._tally(s Sale):
 units+=s.units
 self.total+=s.units*s.price
Batch.add(s Sale): _tally(s)
Batch.sum():
 for s in items: add(s)
main() uses alloc:
 b=Batch{items=vec.new<Sale>()}
 b.items.push(Sale{2 5})
 b.items.push(Sale{3 7})
 b.sum()
 assert(b.units==5 && b.total==31)
 for s in b.items: b.total-=s.units
 assert(b.total==26)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("iteration_sibling", "temporal", "run", "pass", _INDEX + """Index.rebuild():
 for i,h in hashes:
  original=self.hashes[i]
  slots[i]=h+1
  assert(slots[i]==original+1 && hashes[i]==h)
add_hashes(p *Index):
 for i,h in p.hashes: p.slots[i]+=h
copy_hashes(p,r *Index):
 q=p
 for i,h in p.hashes: q.slots[i]=h
 q.hashes[0]=2
 q=r
 for i,h in p.hashes: q.hashes[i]=h+1
main() uses alloc:
 x=Index{vec.new<uint>() vec.zeros<uint>(2)}
 x.hashes.push(3); x.hashes.push(8)
 x.rebuild()
 x.hashes.push(5)
 for n in x.hashes: x.slots.push(n)
 assert(x.slots.len==5 && x.slots[0]==4 && x.slots[1]==9 && x.slots[4]==5)
 add_hashes(&x)
 assert(x.slots[0]==7 && x.slots[1]==17 && x.slots[2]==8 && x.hashes[2]==5)
 y=Index{vec.zeros<uint>(3) vec.new<uint>()}
 copy_hashes(&x,&y)
 assert(x.slots[0]==3 && x.hashes[0]==2 && y.hashes[0]==3 && y.hashes[2]==6)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _check("same_slot", _INDEX + "Index.change(): for i,h in hashes: self.hashes[i]=h", "err:E130"),
    _check("param_same", _INDEX + "f(p *Index): for i,h in p.hashes: p.hashes[i]=h", "err:E130"),
    _check("param_alias", _INDEX + "f(p *Index):\n q=p\n for i,h in q.hashes: p.hashes[i]=h", "err:E130"),
    _check("param_write", _INDEX + "f(p *Index):\n q=p\n for i,h in p.hashes: q.hashes[i]=h", "err:E130"),
    _check("param_merge", _INDEX + """f(p,r *Index,b bool):
 q=r
 if b: q=p
 for i,h in p.hashes: q.hashes[i]+=h
""", "err:E130"),
    _check("self_write", _INDEX + "Index.work():\n q=self\n for i,h in hashes: q.hashes[i]=h", "err:E130"),
    _check("param_index", _INDEX + "f(p *Index): p.slots[0]=p.hashes.pop() ?? 0", "err:E132"),
    _check("nested_slot", _INDEX + """Index.grow() uses alloc:
 for h in hashes:
  for n in slots: hashes.push(n)
""", "err:E130"),
    _check("alias_slot", _INDEX + """Index.grow() uses alloc:
 p=&hashes
 for h in hashes: p.push(h)
""", "err:E130"),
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


_REF = """import std/str
import std/vec
import std/iter
f() uses alloc:
 v=vec.new<str.Buf>()
 v.push(str.buf_from("abc"))
 """

CASES += [
    _check("refs_escape", """import std/vec
import std/iter
bad() iter.Refs<uint> uses alloc:
 v=vec.new<uint>()
 v.push(1)
 v.iter_ref()""", "err:E122"),
    _check("refs_slice_escape", """import std/iter
bad() const *uint uses panic:
 a=[1,2]
 it=iter.refs(a)
 it.next() else trap()""", "err:E122"),
    _check("refs_buffer_escape", """import std/str
import std/iter
bad() ?const *byte uses alloc:
 b=str.buf_from("abc")
 it=iter.refs(b.as_str())
 it.next()""", "err:E122"),
    _check("refs_const", _REF + 'it=v.iter_ref()\n p=it.next() else return\n p.push("x")', "err:E114"),
    Case("iteration_refs_copy", "temporal", "check", "err:E123",
         _REF + "for p in v.iter_ref():\n  q=*p\n  _=q.as_str().len\n",
         allow_extra=("E114",), selfhost_strict=True),
    *[
        _check("refs_" + place + "_" + name, _REF + code, "err:E130")
        for name, mutation in (("grow", "v.push(str.buf_new())"), ("close", "v.close()"), ("move", "use moved=v"))
        for place, code in (
            ("cursor", "it=v.iter_ref()\n " + mutation + "\n _=it.next()"),
            ("pointer", "it=v.iter_ref()\n p=it.next() else return\n " + mutation + "\n _=p.as_str().len"),
        )
    ],
]

CASES.append(Case("iteration_refs_runtime", "temporal", "run", "pass", _TRACE + """import std/iter
import std/str
import std/vec
struct Empty
struct Row: text str.Buf, nested vec.Vec<str.Buf>
collect(v const *vec.Vec<Row>) uint:
 n=0
 for p in v.iter_ref():
  n+=p.text.as_str().len
  for q in p.nested.iter_ref(): n+=q.as_str().len
 n
main() uses alloc panic state:
 if true:
  use owners=vec.new<Leaf>()
  for n in [1,2,3]: owners.push(Leaf{n})
  total=0
  for p in owners.iter_ref(): total+=p.n
  assert(total==6 && count==0)
 assert(trace==123 && count==3)
 use rows=vec.new<Row>()
 nested=vec.new<str.Buf>(); nested.push(str.buf_from("def"))
 rows.push(Row{text=str.buf_from("abc") =nested})
 assert(collect(&rows)==6 && collect(&rows)==6 && rows.len==1)
 use empty=vec.new<uint>()
 it=empty.iter_ref(); assert(it.next()==none)
 use zeros=vec.new<Empty>()
 for _..4: zeros.push(Empty{})
 n=0
 for p in zeros.iter_ref() { _=*p; n++ }
 assert(n==4)
 zi=zeros.iter_ref()
 for _..4: assert(zi.next()!=none)
 assert(zi.next()==none && zi.next()==none)
 a=[3,5,7]
 n=0
 for p in iter.refs(a): n+=*p
 assert(n==15)
 n=0
 for p in iter.refs(str.repeat("xy",3).as_str()): n+=*p as uint
 assert(n==723)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True))

CASES += [
    _check("direct_for_map_mutate", """import std/map
f() uses alloc:
 m=map.str_new(); m.set("a",1)
 for k,v in m:
  m.set("b",2)
  _=k.len+v""", "err:E130"),
    _check("direct_for_ptr_map_mutate", """import std/map
f() uses alloc:
 m=map.str_new(); m.set("a",1)
 for k,v in &m:
  m.set("b",2)
  _=k.len+v""", "err:E130"),
    Case("iteration_direct_for_u64map_mutate", "temporal", "check", "err:E130", """import std/map
f() uses alloc:
 m=map.u64_new(); m.set(1,2)
 for k,v in m:
  m.set(3,4)
  _=k+v
""", must_contain=("active loop iterator",), selfhost_strict=True),
    _check("direct_for_temp_map_escape", """import std/map
mk() map.StrMap uses alloc:
 m=map.str_new(); m.set("a",1); m
f() uint uses alloc:
 saved=""
 for k,v in mk():
  saved=k; _=v; break
 saved.len""", "err:E130"),
    _check("vec_lit_needs_alloc", "f() Vec<uint>: [1,2,3]", "err:E105"),
    _check("vec_lit_empty_no_alloc", "f() Vec<uint>: []", "pass"),
    _check("vec_lit_owning_double_move", """import std/str
f() uses alloc:
 b=str.buf_from("hi")
 xs Vec<str.Buf> = [b,b]
 _=xs""", "err:E123"),
    _check("vec_lit_view_invalidation", """import std/str
f() uses alloc:
 b=str.buf_from("hi")
 xs Vec<str> = [b.as_str()]
 b.push("!")
 _=xs[0]""", "err:E130"),
    Case("iteration_d5_runtime", "temporal", "run", "pass", """import std/collections
import std/map
import std/str
fail_buf(boom bool) str.Buf!bad uses alloc:
 if boom: fail bad
 str.buf_from("ok")
mid_fail(boom bool) Vec<str.Buf>!bad uses alloc:
 [str.buf_from("a"), fail_buf(boom)?, str.buf_from("c")]
main() uses alloc:
 m=map.u64_new(); m.set(1,10); m.set(2,20)
 s=0; for k,v in m: s+=k+v
 assert(s==33)
 dq=collections.deque_new<uint>(); dq.push_back(4); dq.push_front(2)
 ds=0; for x in dq: ds=ds*10+x
 assert(ds==24)
 xs Vec<uint> = [1,2,3]; empty Vec<uint> = []
 assert(xs.len==3 && xs[2]==3 && empty.len==0 && empty.cap==0)
 r1=mid_fail(false) !bad: []
 r2=mid_fail(true) !bad: []
 assert(r1.len==3 && r1[1].as_str()=="ok" && r2.len==0)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
]
