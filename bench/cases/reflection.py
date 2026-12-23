"""Constant strings and reflected fields must obey the same rules as ordinary code."""
from . import ALL_RT_INTERP_PROFILES, Case
from .destruction import _TRACE

_LABELS = (("labels.qq", r'''const A="x\0y"
const EMPTY str=""
const CRLF="\r\n"
const _HIDDEN="private"
'''),)
_OPS = (("ops.qq", "enum Task<T>: End, Run(T)\n"),)


def _run(name, code, **kwargs):
    return Case("reflect_" + name, "temporal", "run", "pass", code,
                profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True, **kwargs)


def _check(name, expected, code, **kwargs):
    return Case("reflect_" + name, "cap", "check", expected, code,
                selfhost_strict=True, **kwargs)


CASES = [
    _run("strings", r'''import labels
const N=A.len
const A=labels.A
const B="\x78\x00\x79"
const C="x\0z"
const W="💡"
const RAW=r"\\Ab"
const D="\xff\x80"
const SAME=A==B
read(s str=A) str: s
kind(s str) uint:
 match s:
  B|C: 1
  labels.CRLF|labels.EMPTY: 2
  W: 3
  _: 4
main():
 assert(N==3&&SAME&&read()==A&&read(C)==C)
 assert(A[1]==0&&A!="x"&&A!=C&&B==A&&labels.A==A)
 assert(W.len==4&&RAW.len==4&&D.len==2&&D[0]==255&&D[1]==128)
 assert(kind(A)==1&&kind(C)==1&&kind(W)==3&&kind("")==2&&kind("x")==4&&kind(labels.CRLF)==2)
''', extra_files=_LABELS),
    _run("ordinary_field", """const X byte=255
struct Info: name str
probe(v Info) uint:
 if v.name=="": return 9
 if X+1==0&&0-1>0: return 1
 0
main(): assert(probe(Info{"x"})==1&&probe(Info{""})==9)
"""),
    _run("ordinary_widen", """const X byte=1
struct Info: name str
probe(v Info) uint:
 if v.name=="": return 9
 if X>256: return 1
 0
main(): assert(probe(Info{"x"})==0&&probe(Info{""})==9&&256>X&&X<256)
"""),
    _check("ordinary_range", "err:E116", """const X byte=1
struct Info: name str
probe(v Info) uint:
 if v.name=="": return 9
 if X+256>0: return 1
 0
"""),
    _run("prune", """const I="int"
const U="uint"
classify<T>(v T) uint:
 match T.kind:
  I|U: 1
  "bool": 2
  _: 3
pick<T>(v T,b bool) uint:
 if T.is_int: return v+1
 elif b: return 3
 else: return 9
choose<T>(v T,b bool) uint:
 x=if b: 3
 elif T.kind=="str": 9
 else: v+1
 x
early<T>(v T) uint:
 x=if T.kind=="str" { return 3 } else { v+1 }
 x
main():
 assert(classify(3)==1&&classify(-1)==1&&classify(false)==2&&classify("x")==3)
 assert(pick(4,true)==5&&pick("x",true)==3&&pick("x",false)==9)
 assert(choose(4,false)==5&&choose("x",true)==3&&choose("x",false)==9)
 assert(early("x")==3&&early(4)==5)
"""),
    _run("scopes", _TRACE + """probe<T>(v T) uses state:
 if T.is_int:
  a=Leaf{1}
  defer record(2)
 record(3)
 match T.kind:
  "uint":
   use b=Leaf{4}
   defer record(5)
  _: record(6)
 record(7)
main() uses state:
 probe(1)
 assert(trace==213547&&count==6)
 probe(false)
 assert(trace==213547367&&count==9)
"""),
    _run("nested_spans", """struct Pair: x,y uint
struct Row: v Pair, tag uint

pack(a,b) uint: 10*a+b
read(n uint) uint!missing:
 if n==0: fail missing
 n

check<T>(p *T) uses alloc:
 for i,f in T.fields:
  x=f.get(p)
  r=Row{tag=i v=Pair{y=pack(b=x a=pack(i,1)) x=x}}
  assert(r.tag==i && r.v.x==x && r.v.y==10+100*i+x)
  v=read(x) !missing: { read(0) !missing: 7 }
  m=match i:
   0: match v { 7: 9, _: 0 }
   _: r.v.x
  adjust=|a uint| {
   add=|b uint| a+b
   add(2)
  }
  assert(f"{f.name}={adjust(m)}"==(if i==0: "x=11" else: "y=6"))

main() uses alloc:
 p=Pair{0,4}
 check(&p)
"""),
    _run("types", """struct Box<T>: v T
struct Foo: x uint,y bool
copy<T>(p *T,q *T):
 for f in T.fields:
  x f.type=f.get(p)
  t=Box<f.type>{x}
  *f.ptr(q)=t.v
main():
 a=Foo{7,true}
 b=Foo{}
 copy(&a,&b)
 assert(b.x==7&&b.y)
"""),
    _run("returns", """struct Box: value uint
first<T>(p *T) *uint:
 for f in T.fields: return f.ptr(p)
read(p *Box) uint:
 for f in Box.fields:
  if f.name=="value": return f.get(p)
main():
 x=Box{1}
 p=first(&x)
 *p=9
 assert(read(&x)==9)
"""),
    _run("nested", """struct Node<T>: value T,next ?*Node<T>
total<T>(v T) uint:
 s=0
 for i,f in T.fields:
  assert(i==f.index)
  if f.type.kind=="opt":
   if nx=f.get(v): s+=total(*nx)
  else: s+=f.get(v)
 s
digits<T>(v T, width uint=(T,T).size) uint:
 assert(T.kind=="tuple"&&T.field_count==2&&width==2*T.size)
 s=0
 for i,f in T.fields:
  assert(f.index==i&&f.offset==i*8&&f.align==8)
  if f.type.kind=="tuple":
   for j,g in f.type.fields:
    assert(g.offset==j*8)
    s=s*10+g.get(f.get(v))
  else: s=s*10+f.get(v)
 s
main():
 assert((*int).is_pointer)
 assert((int,str).kind=="tuple")
 a=Node<uint>{4,none}
 b=Node<uint>{3,&a}
 assert(total(b)==7&&digits((1,(2,3)))==123)
"""),
    _run("drop", _TRACE + """struct Pair: a,b Leaf
Pair.close() uses state:
 for f in Pair.fields: drop_val(f.ptr(self))
probe(stop bool) uses state:
 p=Pair{Leaf{1},Leaf{2}}
 if stop: return
 p.close()
main() uses state:
 probe(true)
 probe(false)
 assert(trace==1212&&count==4)
"""),
    _run("variants", _TRACE + """import ops
struct Table: variants uint[2]
enum Op: Nop, Show(str), Replace(old str,new str), Stop
inspect<T>(limit uint) uses state:
 for i,v in T.variants if v.index<limit:
  defer record(i+1)
  if v.field_count==0: continue
  if v.name=="Replace": break
  record(v.field_count+4)
main() uses state:
 inspect<Op>(4)
 assert(trace==1523 && count==4)
 n=0
 for v in ops.Task<uint>.variants:
  match v.name:
   "End": assert(v.field_count==0)
   "Run": assert(v.field_count==1)
   _: assert(false)
  n++
  op=Table{[4,5]}
  for v in op.variants: n+=v
 assert(n==20)
""", extra_files=_OPS),
    _run("variant_properties", """enum Key: kind, name, size, align, field_count, variant_count, has_close, is_int, is_float, is_signed, is_pointer, is_plain_enum
struct Storage<T>: buf byte[T.size], align_buf byte[T.align]
struct Pair: value Key, other bool
describe<T>() str: T.kind
count<T>() uint: T.variant_count
check<T>() bool: T.is_plain_enum
test_fields<T>() uint:
 total=0
 for f in T.fields:
  if f.type.is_plain_enum:
   assert(f.type.name=="Key" && f.type.kind=="enum")
   assert(f.type.size>0 && f.type.align>0 && !f.type.has_close)
   assert(f.type.field_count==0 && !f.type.is_int && !f.type.is_pointer)
   assert(!f.type.is_signed && !f.type.is_float && f.type.variant_count==12)
   for v in f.type.variants:
    assert((v.value as uint)==v.index)
    total++
 total
main():
 assert(describe<Key>()=="enum")
 assert(count<Key>()==12 && check<Key>() && !check<uint>())
 assert(test_fields<Pair>()==12)
 assert(Key.kind!=Key.is_plain_enum && Key.size!=Key.name)
 store=Storage<Key>{}
 assert(store.buf.len==sizeof(Key) && store.align_buf.len==alignof(Key))
"""),
    _run("variant_values", """import ops
enum Key: name, kind, size, value, index, variants, fields
parse<T>(s str) ?T:
 for v in T.variants if v.field_count==0:
  if s==v.name: return v.value
 none
main():
 assert(Key.is_plain_enum && !ops.Task<uint>.is_plain_enum)
 assert((parse<Key>("kind") ?? Key.name)==Key.kind)
 hits=0
 for v in Key.variants:
  if k=parse<Key>(v.name):
   assert(k==v.value && (k as uint)==v.index)
   hits++
 assert(hits==7 && parse<Key>("missing")==none)
 task=parse<ops.Task<uint>>("End") ?? ops.Task<uint>.Run(4)
 match task:
  .End: assert(true)
  _: assert(false)
 assert(parse<ops.Task<uint>>("Run")==none)
""", extra_files=_OPS),
    _check("variant_payload", "err:E116", """enum Event: Ping, Set(uint)
probe():
 for v in Event.variants: _=v.value
"""),
    _check("variant_no_offset", "err:E109", """enum Tag: a b
probe():
 for v in Tag.variants: _=v.offset
"""),
    _check("variant_no_get", "err:E109", """enum Tag: a b
struct Row: a,b uint
probe(p *Row):
 for v in Tag.variants: _=v.get(p)
"""),
    _run("loop_exits", _TRACE + """struct R: a,b,c uint
get(i uint) ?uint:
 if i==1: return none
 i+1
probe<T>(v T) uses state:
 for i,f in T.fields:
  use a=Leaf{i+1}
  x=get(i) else break
  if i==2: continue
  record(x)
 assert(trace==112&&count==3)
 for i,f in T.fields:
  defer record(i+1)
  x=get(i) else continue
  if i==2: break
  record(x)
 assert(trace==1121123&&count==7)
 for i,f in T.fields:
  x=match i { 1: continue; _: i+1 }
  record(x)
main() uses state:
 probe(R{})
 assert(trace==112112313&&count==9)
"""),
    _run("nested_headers", """struct Row: a,b,c,d uint

width(k uint) ?uint:
 if k==0: return none
 3

gate(k uint, keep Fn() bool) ?bool:
 if k==2: return none
 keep()

scan<T>() uint:
 done=0; seen=0
 for k,f in T.fields:
  defer done++
  for i..(width(k) else continue) if (gate(f.index, || i>0) else break):
   seen=seen*10+i
  seen=seen*10+9
 assert(done==3)
 seen

collect<T>() uint:
 seen=0
 for k,f in T.fields:
  for i in [0,1,2] if (gate(k, || i>0) else break): seen+=i
 seen

main():
 assert(scan<Row>()==129)
 assert(collect<Row>()==6)
"""),
    _run("shadow", """struct R: a,b,c uint
struct Info: name uint
value() ?uint: 3
probe<T>(v T) uint:
 a=[Info{5},Info{6}]
 seen=0
 for i,f in T.fields:
  n=0
  for i..(i+2) if i<2: n=n*10+i
  for f in a: n=n*10+f.name
  if i=value(): n=n*10+i
  assert(n==1563&&i==f.index)
  Info=&a[0]
  if (*Info).name==5: seen+=i
 seen
main(): assert(probe(R{})==3)
"""),
    _check("pruned_private", "err:E113", """import labels
probe<T>(v T) bool:
 if T.kind=="str"&&labels._HIDDEN=="private": return true
 false
main(): assert(probe(""))
""", extra_files=_LABELS),
    _check("pattern_private", "err:E113", """import labels
probe<T>(v T) uint:
 match T.kind:
  labels._HIDDEN: 1
  _: 2
main(): assert(probe("")==2)
""", extra_files=_LABELS),
    _check("const_cycle", "err:E124", 'const A str=B\nconst B str=A\n'),
    _check("const_type", "err:E116", 'const A="s"\nconst X uint=A\n'),
    _check("invariant", "err:E108", """struct R: a,b uint
probe():
 for f in R.fields inv missing: _=f.name
"""),
    _check("filter_fallthrough", "err:E116", """struct R: a uint
probe(p *R,ok bool) *uint:
 for f in R.fields if ok: return f.ptr(p)
"""),
    _check("field_arity", "err:E111", """struct R: a uint
probe(p *R):
 for f in R.fields: _=f.get(p,p)
"""),
    _check("local", "err:E122", """struct R: a uint
probe() *uint:
 x=R{3}
 for f in R.fields: return f.ptr(&x)
"""),
    _check("const", "err:E114", """struct R: a uint
probe(p const *R):
 for f in R.fields: *f.ptr(p)=3
"""),
    _check("std_storage", "err:E105", """import std/vec
probe<T>(p *T):
 for f in T.fields:
  if f.name=="len": *f.ptr(p)=2
check(p *Vec<uint>): probe(p)
"""),
    *[
        _check("alias_" + field, expected, f"""struct R: a,b uint
put(x,y *uint) {{ *x=3; *y=4 }}
probe(p *R):
 for f in R.fields:
  if f.name=="a": put(f.ptr(p),&p.{field})
""")
        for field, expected in (("a", "err:E132"), ("b", "pass"))
    ],
    *[
        _check("view_" + field, expected, f"""import std/vec
struct Row: n uint
struct R: a,b Vec<Row>
probe(p *R) uses panic:
 for f in R.fields:
  if f.name=="a":
   r=&f.get(p)[0]
   p.{field}[0]=Row{{r.n}}
   r.n=42
""")
        for field, expected in (("a", "err:E130"), ("b", "pass"))
    ],
    *[
        _check("receiver_" + origin, expected, f"""import std/str
struct Doc: body Buf
probe(p *Doc,out *str) uses alloc:
 x=Doc{{str.buf_new()}}
 for f in Doc.fields: *out=f.ptr({origin}).as_str()
""")
        for origin, expected in (("x", "err:E122"), ("p", "pass"))
    ],
    # F-048: compile-time generic type guards via comptime_error("msg")
    _run("comptime_error_dead_branch_pass", """import std/str
copy_ok<T>(x T) T:
 if T.has_close: comptime_error("owning type rejected")
 x
main() uses alloc:
 assert(copy_ok(42) == 42)
 assert(copy_ok("ok") == "ok")
 b = str.buf_from("alive")
 assert(b.len == 5)
 if uint.has_close: comptime_error("never fires")
"""),
    _check("comptime_error_live_generic_e116", "err:E116", """import std/str
copy_ok<T>(x T) T:
 if T.has_close: comptime_error("owning type rejected")
 x
main() uses alloc:
 _ = copy_ok(str.buf_from("nope"))
""", must_contain=("owning type rejected", ".qq:6:6:")),
    _check("comptime_error_const_msg_e116", "err:E116", """const BAD = "const comptime failure"
fail_it<T>():
 if T.kind == "str": comptime_error(BAD)
main():
 fail_it<str>()
""", must_contain=("const comptime failure", ".qq:5:2:")),
    _check("comptime_error_type_name_msg_e116", "err:E116", """fail_ty<T>():
 if !T.is_int: comptime_error(T.name)
main():
 fail_ty<str>()
""", must_contain=("str", ".qq:4:2:")),
    _check("comptime_error_if_expr_diverge_e116", "err:E116", """import std/str
pick<T>(v T) T:
 out = if T.has_close: comptime_error("no owning pick") else: v
 out
main() uses alloc:
 _ = pick(str.buf_from("x"))
""", must_contain=("no owning pick", ".qq:6:6:")),
    _check("comptime_error_nested_caller_site_e116", "err:E116", """import std/str
inner<T>(x T) T:
 if T.has_close: comptime_error("nested owner rejected")
 x
outer<T>(x T) T: inner(x)
main() uses alloc:
 _ = outer(str.buf_from("z"))
""", must_contain=("nested owner rejected", ".qq:7:6:")),
    _check("comptime_error_nonconst_e124", "err:E124", """bad(msg str):
 comptime_error(msg)
""", must_contain=("compile-time constant 'str'",)),
    _check("comptime_error_arity_e111", "err:E111", """bad():
 comptime_error()
"""),
    _check("comptime_error_map_get_owner_e116", "err:E116", """import std/map
import std/str
main() uses alloc:
 m = map.new<str, Buf>()
 _ = m.get("a")
""", must_contain=("Map.get", "get_ref", ".qq:5:6:")),
    _check("comptime_error_map_clone_owner_e116", "err:E116", """import std/map
import std/str
main() uses alloc:
 m = map.new<uint, Buf>()
 _ = m.clone()
""", must_contain=("Map.clone", ".qq:5:6:")),
    _check("comptime_error_map_iter_owner_e116", "err:E116", """import std/map
import std/str
main() uses alloc:
 m = map.new<uint, Buf>()
 _ = m.iter()
""", must_contain=("Map.iter", "iter_ref", ".qq:5:6:")),
    _check("comptime_error_owned_map_get_owner_e116", "err:E116", """import std/owned_map
import std/str
main() uses alloc:
 m = owned_map.new<Buf>()
 _ = m.get("a")
""", must_contain=("OwnedStrMap.get", "get_ref", ".qq:5:6:")),
    _check("comptime_error_owned_map_clone_owner_e116", "err:E116", """import std/owned_map
import std/str
main() uses alloc:
 m = owned_map.new<Buf>()
 _ = m.clone()
""", must_contain=("OwnedStrMap.clone", ".qq:5:6:")),
    _check("comptime_error_iter_items_owner_e116", "err:E116", """import std/iter
import std/str
main() uses alloc:
 xs Vec<Buf> = [str.buf_from("a")]
 _ = iter.items(xs[..])
""", must_contain=("iter.items", "iter.refs", ".qq:5:6:")),
    _check("comptime_error_mem_copy_within_str_e116", "err:E116", """import std/mem
main():
 a str[2] = ["a", "b"]
 mem.copy_within(a[..], 0, 1, 1)
""", must_contain=("mem.copy_within", ".qq:4:2:")),
    _check("comptime_error_deque_owner_e116", "err:E116", """import std/collections
import std/str
main() uses alloc:
 d = collections.deque_new<Buf>()
 _ = d
""", must_contain=("Deque", "owning", ".qq:4:6:")),
    _check("comptime_error_heap_owner_e116", "err:E116", """import std/collections
import std/str
less(a, b Buf) bool uses alloc: a.len < b.len
main() uses alloc:
 h = collections.heap_new<Buf>(less)
 _ = h
""", must_contain=("Heap", "owning", ".qq:5:6:")),
    _check("comptime_error_vec_zeros_str_e116", "err:E116", """import std/vec
main() uses alloc:
 _ = vec.zeros<str>(4)
""", must_contain=("Vec.zeros", ".qq:3:6:")),
    _check("comptime_error_vec_filled_owner_e116", "err:E116", """import std/str
import std/vec
main() uses alloc:
 _ = vec.filled<Buf>(2, str.buf_from("a"))
""", must_contain=("Vec.filled", ".qq:4:6:")),
    _check("comptime_error_vec_extend_slice_owner_e116", "err:E116", """import std/str
import std/vec
main() uses alloc:
 a Vec<Buf> = []
 b Vec<Buf> = []
 a.extend_slice(b[..])
""", must_contain=("Vec.extend_slice", ".qq:6:2:")),
    _check("comptime_error_multistmt_block_e116", "err:E116", """probe<T>(v T) uint:
 if T.kind == "str":
  comptime_error("bad str")
  _ = missing_inner_should_be_pruned
 _ = missing_outer_should_be_pruned
 0
main():
 _ = probe("hi")
""", must_contain=("bad str", ".qq:8:6:"), must_not_contain_re="missing_inner_should_be_pruned|missing_outer_should_be_pruned|E108"),
    _run("comptime_error_shadowed_fn", """comptime_error(s str): _ = s.len
probe<T>() uint:
 n = 0
 if T.kind == "str":
  comptime_error("abc")
  n += 10
 n
main():
 assert(probe<str>() == 10)
"""),
    _run("comptime_error_shadowed_method", """struct Box: n uint
Box.comptime_error(s str): n += s.len
Box.bump<T>():
 if T.kind == "str":
  comptime_error("ab")
  n += 100
main():
 b = Box{0}
 b.bump<str>()
 assert(b.n == 102)
"""),
    _run("comptime_error_shadowed_import", """import ce_mod.*
probe<T>() uint:
 n = 0
 if T.kind == "str":
  comptime_error("abcd")
  n += 7
 n
main():
 assert(probe<str>() == 7)
""", extra_files=(("ce_mod.qq", "comptime_error(s str): _ = s.len\n"),)),
    _run("comptime_error_vec_sort_by_key_str_ok", """import std/vec
main() uses alloc:
 v = vec.new<(str, int)>()
 v.push(("z", 1)); v.push(("a", 2)); v.push(("m", 3))
 v.sort_by_key(|p| p.0)
 assert(v[0].0 == "a" && v[1].0 == "m" && v[2].0 == "z")
"""),
    _check("comptime_error_vec_sort_by_key_bad_e116", "err:E116", """import std/vec
struct Tag: id uint
main() uses alloc:
 v = vec.new<Tag>()
 v.sort_by_key(|p| *p)
""", must_contain=("Vec.sort_by_key", ".qq:5:2:")),
    _check("comptime_error_vec_sort_bad_e116", "err:E116", """import std/vec
struct Tag: id uint
main() uses alloc:
 v = vec.new<Tag>()
 v.sort()
""", must_contain=("Vec.sort", ".qq:5:2:")),
]
