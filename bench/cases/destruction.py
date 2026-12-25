"""Structural cleanup through use, drop_val and T.has_close."""
from . import Case, ALL_RT_INTERP_PROFILES

# A zero-filled inactive member must not close, even if its digit is invisible.
_TRACE = """mut trace=0
mut count=0
record(n uint) uses state { trace=trace*10+n; count++ }
struct Leaf: n uint
Leaf.close() uses state: record(n)
has<T>() bool: T.has_close
wipe<T>(p *T): drop_val(p)
"""

_EFFECTS = _TRACE + """struct Raw: n uint
Raw.close() uses mem: n+=1
"""

_OWNER = """struct Leaf: n uint
Leaf.close() uses io: print_u(n)
struct Box<T>: item T
"""

_LEAF = """mut trace=0
struct Leaf: n uint
Leaf.close() uses state: trace=trace*10+n
has<T>() bool: T.has_close
"""

_MIX = """struct Leaf: n uint
Leaf.close(): _=n
struct Wrap: item Leaf
struct Mix: owned Wrap, sibling *Leaf
"""

_STALE = """import std/vec
struct Leaf: n uint
Leaf.close(): _=n
struct Wrap: item Leaf
struct Record: w Wrap
f() uses alloc:
 use v=vec.new<Record>()
 v.push(Record{Wrap{Leaf{0}}})
 q=&v[0]
 v.push(Record{Wrap{Leaf{1}}})
"""

_TRY = """struct Leaf: n uint
Leaf.close(): _=n
struct Box: item Leaf
get(p *Box) *Box!bad: p
f()!bad:
 x=Box{Leaf{1}}
"""

_FORWARD = """mut count=0
struct Leaf: n uint
Leaf.close() uses state: count+=n
struct Box: item Leaf
"""


def _forward(last, value):
    return "".join(f"mk{i}(): mk{i+1}()\n" for i in range(last)) + f"mk{last}(): {value}\n"


CASES = [
    Case("ownership_return_field", "temporal", "run", "pass", _TRACE + """struct Box<T>: tag byte, item T
take<T>(x Box<T>) T: x.item
pick(x,y Box<Leaf>,first bool) ?Leaf uses state:
 if first: x.item as ?Leaf else: y.item
main() uses state:
 if true:
  a=take(Box<Leaf>{0,Leaf{1}})
  assert(a.n==1&&count==0)
 assert(trace==1&&count==1)
 if true:
  b=pick(Box<Leaf>{0,Leaf{2}},Box<Leaf>{0,Leaf{3}},true) else { assert(false); return }
  assert(b.n==2&&trace==13)
 assert(trace==132&&count==3)
 if true:
  c=pick(Box<Leaf>{0,Leaf{4}},Box<Leaf>{0,Leaf{5}},false) else { assert(false); return }
  assert(c.n==5&&trace==1324)
 assert(trace==13245&&count==5)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("ownership_return_field_guard", "temporal", "check", "err:E123", """import std/mem
struct Leaf: n uint
Leaf.close(): n=0
struct Box: item Leaf
struct Two: item Leaf, other mem.Uninit<Leaf>
struct Custom: item Leaf
Custom.close(): item.close()
borrowed(p *Box) Leaf: p.item
sibling(x Two) Leaf: x.item
custom(x Custom) Leaf: x.item
read(n uint): _=n
pending(x Box) Leaf { defer read(x.item.n); x.item }
""", min_count=4, selfhost_strict=True),
    Case("ownership_return_two_fields_guard", "temporal", "check", "err:E123", """struct Leaf: n uint
Leaf.close(): n=0
struct Pair: left Leaf,right Leaf
split(p Pair) (Leaf,Leaf): (p.left,p.right)
""", min_count=2, selfhost_strict=True),
    Case("ownership_return_field_deferred_alias", "temporal", "check", "err:E130", _LEAF + """struct Box: item Leaf
peek(p *Leaf): _=p.n
take(x Box) Leaf { q=&x.item; defer peek(q); x.item }
""", must_contain=("invalidated by mutation of 'x'",), selfhost_strict=True),
    Case(
        "ownership_move_callback", "temporal", "run", "pass",
        "import std/str\n" + _TRACE + """struct Owner: text str.Buf
Owner.close() uses alloc state { assert(text.len==193); record(9); text.close() }

check_opaque<T>(sample *T):
 assert(T.kind=="closure" && T.field_count==0 && T.has_close)
 for f in T.fields: assert(false)

next(k uint) Owner!bad uses alloc:
 k==2 else bad
 Owner{str.repeat("b",129)}

make() uses alloc state:
 item=Owner{str.repeat("a",1)}
 move |k uint| {
  if k!=0 { item=next(k) !bad: return item.text.len }
  item.text.push("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
  item.text.len
 }

main() uses alloc state:
 if true:
  cb=make()
  check_opaque(&cb)
  assert(cb(0)==65); record(1)
  assert(cb(0)==129); record(2)
  moved=cb
  assert(moved(0)==193); record(3)
  assert(moved(1)==193 && trace==123 && count==3)
  assert(moved(2)==193 && trace==1239 && count==4); record(4)
 assert(trace==123949 && count==6)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3b_replace_field", "temporal", "run", "pass",
        _TRACE + """struct Pair: a,b Leaf
mk(ok bool) Leaf!bad uses state { record(7); ok else bad; Leaf{3} }
set(p Pair,ok bool) !bad uses state: p.b=mk(ok)?
main() uses state:
 if true:
  p=Pair{Leaf{1},Leaf{2}}
  p.a=Leaf{3}
  p.b=Leaf{4}
 assert(trace==1243 && count==4)
 set(Pair{Leaf{1},Leaf{2}},false) !bad: record(9)
 assert(trace==12437219 && count==8)
 set(Pair{Leaf{1},Leaf{2}},true) !bad: record(9)
 assert(trace==124372197231 && count==12)
 if true:
  p=Pair{Leaf{1},Leaf{2}}
  drop_val(&p.b)
  p.b=Leaf{3}
 assert(trace==124372197231231 && count==15)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3b_field_only_effect", "cap", "check", "pass",
        _EFFECTS + """struct Log: n uint
Log.close() uses io: print_u(n)
struct Pair: a Leaf, b Log
struct RawPair: a Raw, b Log
put(p Pair) Pair uses state { p.a=Leaf{3}; p }
replace(x Raw) Raw { trust { x=Raw{7} }; x }
trusted(p RawPair) RawPair:
 trust:
  p.a=Raw{3}
  x=Raw{4}
  x=Raw{5}
  _,n=(Raw{6},7)
  _=n
 p
""", selfhost_strict=True,
    ),
    Case("m3b_field_self_borrow", "temporal", "check", "err:E130",
        """import std/str
struct Part: buf str.Buf, text str
struct Record: part Part
f() uses alloc:
 p=Record{Part{str.buf_new(),""}}; p.part.buf.push("text")
 p.part=Part{str.buf_new(),p.part.buf.as_str()}
""", selfhost_strict=True,
    ),
    Case(
        "m3b_field_missing_effect", "cap", "check", "err:E105",
        _EFFECTS + """struct Pair: a,b Leaf
put(p Pair) Pair { p.b=Leaf{3}; p }
outside() { trust { x=Raw{1} }; x=Raw{2} }
mixed(x Raw) Raw { trust { x=Raw{2} }; x=Raw{3}; trust { x=Raw{4} }; x }
outer() { x=Raw{1}; trust { return } }
""", min_count=4, must_contain=("function 'put'", "state", "function 'outside'", "function 'mixed'", "function 'outer'", "mem"), selfhost_strict=True,
    ),
    Case(
        "m3a_override", "temporal", "run", "pass",
        _TRACE + """struct Manual<T>: item T
Manual<T>.close() uses state: record(8)
main() uses state:
 assert(has<Leaf>() && has<Manual<Leaf> >())
 if true:
  use a=Leaf{1}
  use b=Manual<Leaf>{Leaf{2}}
  c=Manual<Leaf>{Leaf{3}}
  drop_val(&c)
  assert(trace==8 && count==1)
 assert(trace==881 && count==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_borrowed_edges", "temporal", "run", "pass",
        _TRACE + """struct Borrow: p *Leaf, s []Leaf
main() uses state:
 assert(!has<uint>() && !has<*Leaf>() && !has<[]Leaf>() && !has<Borrow>())
 a=Leaf{1}
 data Leaf[2]=[Leaf{2},Leaf{3}]
 if true:
  use b=Borrow{&a data[0..2]}
  assert(b.p.n==1 && b.s.len==2)
 assert(count==0)
 a.close()
 assert(trace==1 && count==1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_has_close", "temporal", "run", "pass",
        _TRACE + """struct Box<T>: item T
enum Choice<T>: Empty, Some(T)
main():
 assert(!has<Box<uint> >() && !has<Choice<uint> >())
 assert(has<Box<Leaf> >() && has<Choice<Leaf> >())
 assert(has<?Leaf>() && has<Leaf[2]>() && has<Box<?Leaf> >())
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_use_reverse", "temporal", "run", "pass",
        _TRACE + """struct Pair<T>: a,b T
struct Nest: first Leaf, pair Pair<Leaf>, last Leaf[2]
main() uses state:
 if true:
  use n=Nest{Leaf{1} Pair<Leaf>{Leaf{2} Leaf{3}} [Leaf{4},Leaf{5}]}
  assert(count==0)
 assert(trace==54321 && count==5)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_drop_payload", "temporal", "run", "pass",
        _TRACE + """enum Choice<T>: Empty, One(T), Pair(T,T)
main() uses state:
 a ?Leaf=none
 b=Choice<Leaf>.Empty
 wipe(&a)
 wipe(&b)
 assert(count==0)
 c ?Leaf=Leaf{1}
 d=Choice<Leaf>.One(Leaf{2})
 e=Choice<Leaf>.Pair(Leaf{3},Leaf{4})
 wipe(&c)
 wipe(&d)
 wipe(&e)
 assert(trace==1243 && count==4)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_nested_payload", "temporal", "run", "pass",
        _TRACE + """enum Payload: Empty, Pair(Leaf[2])
struct Msg: prefix Leaf, body ?Payload
send(p ?Payload) uses state:
 use msg=Msg{Leaf{1} p}
main() uses state:
 send(none)
 send(Payload.Empty)
 send(Payload.Pair([Leaf{2},Leaf{3}]))
 assert(trace==11321 && count==5)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_use_exits", "temporal", "run", "pass",
        _TRACE + """struct Wrap: child Leaf
next(ok bool) uint!bad { ok else bad; 7 }
step(mode uint) uint!bad uses state:
 defer record(1)
 use w=Wrap{Leaf{2}}
 defer record(3)
 if mode==0: return count
 next(mode==1)?
main() uses state:
 assert((step(0) !bad: 99)==0 && trace==321 && count==3)
 assert((step(1) !bad: 99)==7 && trace==321321 && count==6)
 assert((step(2) !bad: 99)==99 && trace==321321321 && count==9)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_vec_elements", "temporal", "run", "pass",
        "import std/vec\n" + _TRACE + """struct Box<T>: item T
main() uses alloc state:
 if true:
  use v=vec.new<Box<Leaf> >()
  v.push(Box<Leaf>{Leaf{1}})
  v.push(Box<Leaf>{Leaf{2}})
  v.set(0,Box<Leaf>{Leaf{3}})
  assert(trace==1 && count==1)
  v.truncate(1)
  assert(trace==12 && count==2)
 assert(trace==123 && count==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_use_effect", "cap", "check", "err:E105",
        """import std/str
struct Wrap: child str.Buf
bad(): use x=Wrap{str.buf_new()}
""", must_contain=("function 'bad'", ": alloc"), selfhost_strict=True,
    ),
    Case(
        "m3a_drop_effect", "cap", "check", "err:E105",
        """mut n=0
struct Hook: k uint
Hook.close() uses state: n+=k
struct Box<T>: item T
wipe<T>(x *T): drop_val(x)
bad(x *Box<Hook>): wipe(x)
""", must_contain=("function 'bad'", ": state"), selfhost_strict=True,
    ),
    Case(
        "m3a_vec_effect", "cap", "check", "err:E105",
        "import std/vec\n" + _OWNER + "bad(v *Vec<Box<Leaf> >) uses alloc: v.close()\n",
        must_contain=("function 'bad'", ": io"), selfhost_strict=True,
    ),
    Case(
        "m3a_no_effect", "cap", "check", "pass",
        _OWNER + """struct View: p *Leaf, s []Leaf
pass_through(x Box<Leaf>) Box<Leaf>: x
plain() { use x=Box<uint>{1}; _=x.item }
borrow(x *View): drop_val(x)
struct Manual: child Leaf
Manual.close(): _=child.n
override() { use x=Manual{Leaf{1}} }
""", selfhost_strict=True,
    ),
    Case(
        "m3a_drop_twice", "temporal", "check", "err:E123",
        _OWNER + """f() uses io:
 x=Box<Leaf>{Leaf{1}}
 drop_val(&x)
 drop_val(&x)
""", must_contain=("double-close",), selfhost_strict=True,
    ),
    Case(
        "m3a_nested_fallible", "cap", "check", "err:E116",
        """struct Hook: n uint
Hook.close()!bad: fail bad
struct Wrap: item Hook
f(): use x=Wrap{Hook{1}}
""", must_contain=("infallible",), selfhost_strict=True,
    ),
    Case(
        "m3a_unbound_close", "cap", "check", "err:E116",
        _LEAF + """struct Box: item Leaf
Box.close<T>(): _=T.size
f(): use x=Box{Leaf{1}}
""", selfhost_strict=True,
    ),
    Case(
        "m3a_overloaded_close", "temporal", "run", "pass",
        _LEAF + """struct Box<T>: item T
Box<T>.close(x uint) uses state: trace=x
main() uses state:
 assert(has<Box<Leaf> >() && !has<Box<uint> >())
 if true: use x=Box<Leaf>{Leaf{3}}
 assert(trace==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_zero_size_array", "temporal", "run", "pass",
        _LEAF + """struct Empty: cells Leaf[0]
copy(x Empty) { y=x; _=x; _=y }
main():
 assert(!has<Leaf[0]>() && !has<Empty>())
 x Empty
 copy(x)
 drop_val(&x)
 drop_val(&x)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_closed_field_use", "temporal", "check", "err:E123",
        _LEAF + """struct Box: item Leaf
f() uses state:
 use x=Box{Leaf{3}}
 drop_val(&x.item)
""", selfhost_strict=True,
    ),
    Case(
        "m3a_closed_field_move", "temporal", "check", "err:E123",
        _LEAF + """struct Box: item Leaf
f() uses state:
 x=Box{Leaf{3}}
 x.item.close()
 use y=x
""", selfhost_strict=True,
    ),
    Case(
        "m3a_borrowed_sibling", "temporal", "run", "pass",
        _LEAF + """struct Mix: child Leaf, borrowed *Leaf
main() uses state:
 p=Leaf{3}
 if true:
  use x=Mix{Leaf{5}, &p}
  drop_val(x.borrowed)
 q=Leaf{4}
 y=Mix{Leaf{7}, &q}
 y.borrowed.close()
 drop_val(&y)
 assert(trace==3547)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_projected_alias_use", "temporal", "check", "err:E123",
        _MIX + """f(p *Leaf):
 use x=Mix{Wrap{Leaf{1}} p}
 q=&x.owned
 q.item.close()
""", selfhost_strict=True,
    ),
    Case(
        "m3a_projected_alias_drop", "temporal", "check", "err:E123",
        _MIX + """f(p *Leaf):
 x=Mix{Wrap{Leaf{1}} p}
 q=&x.owned
 q.item.close()
 drop_val(&x)
""", selfhost_strict=True,
    ),
    *[
        Case("m3a_invalidated_element_" + name, "temporal", "check", "err:E130", _STALE + f" {call}\n", selfhost_strict=True)
        for name, call in [("drop", "drop_val(&q.w)"), ("deref", "drop_val(&(*q).w)")]
    ],
    Case(
        "m3a_vec_tree", "temporal", "run", "pass",
        "import std/vec\n" + _TRACE + """struct Tree: tag Leaf, children vec.Vec<Tree>
node(n uint) Tree: Tree{Leaf{n} vec.new<Tree>()}
main() uses state alloc:
 if true:
  use root=node(1)
  left=node(2)
  left.children.push(node(3))
  root.children.push(left)
  root.children.push(node(4))
  assert(count==0)
 assert(trace==3241 && count==4)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_variant_array", "temporal", "run", "pass",
        _TRACE + """enum Tag<T>: None, Pair(T,T), Count(uint), Single(T)
packed struct Row: marker byte, payload ?Tag<Leaf>
main() uses state:
 rows Row[5]=[Row{1 Tag<Leaf>.Pair(Leaf{1},Leaf{2})},Row{2 none},Row{3 Tag<Leaf>.Count(7)},Row{4 Tag<Leaf>.None},Row{5 Tag<Leaf>.Single(Leaf{3})}]
 wipe(&rows)
 assert(trace==321 && count==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_loop_cleanup", "temporal", "run", "pass",
        _TRACE + """struct Box<T>: item T
main() uses state:
 if true:
  use outer=Box<Leaf>{Leaf{7}}
  for i..4:
   use x=Box<Leaf>{Leaf{i+1}}
   defer record(9)
   if i==0: continue
   break
  assert(trace==9192)
 assert(trace==91927 && count==5)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_zero_stride", "temporal", "run", "pass",
        _TRACE + """struct Unit{}
Unit.close() uses state: record(1)
main() uses state:
 assert(has<Unit[4]>() && !has<Unit[0]>())
 x Unit[4]
 y Unit[0]
 wipe(&x)
 wipe(&y)
 assert(trace==1111 && count==4)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_generic_enum_override", "temporal", "run", "pass",
        _TRACE + """enum Item<T>: Empty, Full(T)
Item<T>.close() uses state: record(8)
struct Pair<T>: first Item<T>, second T
main() uses state:
 assert(has<Item<uint>>() && has<Pair<Leaf>>())
 a=Pair<Leaf>{Item<Leaf>.Full(Leaf{1}) Leaf{2}}
 b=Pair<uint>{Item<uint>.Empty 3}
 wipe(&a)
 wipe(&b)
 assert(trace==288 && count==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_pointer_optin", "temporal", "run", "pass",
        _TRACE + """struct Wrap: item Leaf
main() uses state:
 assert(!has<*Wrap>() && has<Wrap>())
 x=Wrap{Leaf{1}}
 if true:
  use p=&x
  p.item.n=5
  assert(count==0)
 assert(trace==5 && count==1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3a_swap_transfer", "temporal", "run", "pass",
        "import std/vec\n" + _TRACE + """struct Wrap: item Leaf
main() uses state alloc:
 if true:
  use v=vec.new<Wrap>()
  for i..3: v.push(Wrap{Leaf{i+1}})
  use moved=v.swap_remove(0)
  v.truncate(1)
  assert(trace==2 && moved.item.n==1)
 assert(trace==213 && count==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[
        Case(
            "m3a_try_target_" + name, "temporal", "check", "err:E123",
            _TRY + f" {cleanup}\n drop_val(&x)\n", selfhost_strict=True,
        )
        for name, cleanup in [("drop", "drop_val(get(&x)?)"), ("use", "if true: use p=get(&x)?")]
    ],
    Case(
        "m3a_forward_effect", "cap", "check", "err:E105",
        _FORWARD + "bad(): use x=mk0()\n" + _forward(7, "Box{Leaf{1}}"),
        must_contain=("function 'bad'", "state"), selfhost_strict=True,
    ),
    Case(
        "m3a_forward_drop_effect", "cap", "check", "err:E105",
        _FORWARD + "bad() { x=mk0(); drop_val(&x) }\n" + _forward(8, "Box{Leaf{1}}"),
        must_contain=("function 'bad'", "state"), selfhost_strict=True,
    ),
    *[
        Case(
            "m3a_forward_" + name, "temporal", "run", "pass",
            _FORWARD + "f() uses state: use x=mk0()\n" + _forward(12, value)
            + "main() uses state { f(); assert(count==1) }\n",
            profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        )
        for name, value in [("leaf", "Leaf{1}"), ("box", "Box{Leaf{1}}")]
    ],
]

CASES += [
    Case("m3b_late_close", "temporal", "run", "pass", _TRACE + """struct Box<T>: n uint
maybe(n uint) ?Leaf: Leaf{n}
Box<T>.close() uses state:
 if last=maybe(n) {}
main() uses state:
 if true: b=Box<uint>{3}
 assert(trace==3&&count==1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("m3b_assignment_unproven", "temporal", "check", "err:E123", _TRACE + """struct Cell<T>: val T
struct Box<T>: p *Cell<T>
Box<T>.put(v T,ok bool) bool uses state:
 if ok { p.val=v; return true }
 false
f(b Box<Leaf>) bool uses state: b.put(Leaf{1},true)
""", must_contain=("cannot drop the old value automatically",), selfhost_strict=True),
    Case("m3b_assignment_disarm", "temporal", "run", "pass", _TRACE + """struct Cell<T>: val T
struct Box<T>: p *Cell<T>
Box<T>.put(v T,ok bool) bool uses state:
 // send supplies an empty cell exactly once and closes only a successful write.
 if ok { trust { p.val=v }; return true }
 false
send(ok bool) uses state:
 dest Cell<Leaf>
 b=Box<Leaf>{&dest}
 done=b.put(Leaf{1},ok)
 record(2)
 if done: dest.val.close()
main() uses state:
 send(true)
 assert(trace==21&&count==2)
 send(false)
 assert(trace==2112&&count==4)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("audit_if_no_else_escape_default", "temporal", "check", "err:E130", """import std/str
f(cond bool) uses alloc io:
 s=""
 if cond:
  b=str.repeat("a",8)
  s=b.as_str()
 puts(s)
""", selfhost_strict=True),
    Case("audit_lazy_diverge_and_uaf", "temporal", "check", "err:E130", """import std/str
f(cond bool) uses alloc io:
 _=cond && (if true { return } else { return; false })
 b=str.repeat("a",8)
 s=b.as_str()
 b.close()
 puts(s)
""", selfhost_strict=True),
    Case("audit_lazy_diverge_or_closed", "temporal", "check", "err:E123", """import std/str
f(cond bool) uint uses alloc:
 _=cond || (if true { return 0 } else { return 1; false })
 b=str.repeat("a",8)
 b.close()
 b.len
""", selfhost_strict=True),
    Case("audit_lazy_diverge_coalesce_closed", "temporal", "check", "err:E123", """import std/str
f(o ?uint) uint uses alloc:
 _=o ?? (if true { return 0 } else { return 1; 0 })
 b=str.repeat("a",8)
 b.close()
 b.len
""", selfhost_strict=True),
    *[
        Case("audit_explicit_close_partial_" + name, "temporal", "check", "err:E123", _TRACE + """struct Holder: a Leaf
Holder.close() uses state: a.close()
take(h Holder) uses state: h.close()
f() uses state:
""" + body + "\n", selfhost_strict=True)
        for name, body in [
            ("implicit", " h=Holder{Leaf{1}}\n h.a.close()"),
            ("use", " use h=Holder{Leaf{1}}\n h.a.close()"),
            ("move", " h=Holder{Leaf{1}}\n h.a.close()\n take(h)"),
            ("capture", " h=Holder{Leaf{1}}\n h.a.close()\n c=move || { _=&h }\n c()"),
        ]
    ],
    Case("audit_map_entry_nonnull", "temporal", "check", "err:E133", """import std/map
f() uses alloc:
 m=map.new<str,*int>()
 _=m.entry("k")
""", selfhost_strict=True),
    Case("audit_map_entry_no_empty_std", "cap", "check", "err:E105", """import std/map
import std/sync
f() uses alloc sync:
 m=map.new<str,sync.Mutex>()
 _=m.entry("k")
""", must_contain=("mem",), selfhost_strict=True),
    Case("audit_store_fstr_view", "temporal", "check", "err:E116", """f(x uint) uses alloc:
 s=""
 trust { store(&s, f"{x}") }
 _=s
""", selfhost_strict=True),
    Case("packed_struct_drop_aligned_tmp", "temporal", "run", "pass", """import str
import vec
packed struct P: tag byte, b str.Buf, v Vec<uint>
main() uses alloc:
 b = str.buf_new()
 b.push("hello")
 v = vec.new<uint>()
 v.push(42)
 p = P{tag=1 b=b v=v}
 assert(p.tag == 1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
]
