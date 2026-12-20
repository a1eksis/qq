from . import ALL_RT_INTERP_PROFILES, Case
from .destruction import _TRACE

_FIELDS = """struct Item: n uint
Item.close(): n=0
struct H: p,peer *Item
struct Box: h H
"""

CASES = [
    Case(
        "defer_pointer_field_rebind", "temporal", "check", "err:E123",
        _FIELDS + """direct():
 a=Item{1}; b=Item{2}; h=H{&a,&b}
 defer h.p.close()
 h.p=&b
nested():
 a=Item{1}; b=Item{2}; x=Box{H{&a,&b}}
 defer (*x.h.p).close()
 x.h=H{&b,&a}
whole():
 a=Item{1}; b=Item{2}; h=H{&a,&b}
 defer h.p.close()
 h=H{&b,&a}
later():
 a=Item{1}; b=Item{2}; h=H{&a,&b}
 defer h.p.close()
 defer h.p=&b
""",
        min_count=4, must_contain=("cannot reassign 'h.p'", "cannot reassign 'x.h'", "cannot reassign 'h'"),
        selfhost_strict=True,
    ),
    Case(
        "defer_pointer_field_valid", "temporal", "check", "pass",
        _FIELDS + """update():
 a=Item{1}; b=Item{2}; c=Item{3}
 h=H{&a,&b}
 defer h.p.close()
 h.peer=&c
 (*h.p).n+=1
 h.p.n=4
scope():
 a=Item{1}; b=Item{2}; c=Item{3}
 h=[&a,&b]
 if true:
  defer h[0].close()
  h[1]=&c
 h=[&b,&c]
""", selfhost_strict=True,
    ),
    Case(
        "guard_mut_projection", "temporal", "check", "pass",
        """import std/par
shared() uses alloc sync panic:
 v=par.shared_lock(1)
 use g=v.lock()
 *(g.as_mut())+=1
 _=g.get()
local() uses alloc sync:
 v=par.locked(1)
 g=v.lock()
 defer g.close()
 *(g.as_mut())+=1
""", selfhost_strict=True,
    ),
    Case(
        "guard_mut_invalidation", "temporal", "check", "err:E130",
        """import std/par
struct LockGuard: ptr *uint
LockGuard.as_mut() *uint: ptr
LockGuard.close(): _=*ptr
custom():
 v=1
 use g=LockGuard{&v}
 *(g.as_mut())+=1
owner() uses alloc sync panic:
 v=par.shared_lock(1)
 use g=v.lock()
 *(g.as_mut())+=1
 _=v.take_last()
""", min_count=2, selfhost_strict=True,
    ),
]

_SLOTS = """import std/vec
""" + _TRACE + """iface Closer: close() uses mem
struct Holder: c Closer
"""

for label, init in (
    ("array", "p=[&a,&b]; p[0].close()"),
    ("copy", "p=[&b,&a]; q=p; q[1].close()"),
    ("rebind", "p=[&b]; p[0]=&a; p[0].close()"),
    ("slice", "p=[&a]; s=p[..]; s[0].close()"),
    ("offset", "p=[&b,&a]; s=p[1..]; s[0].close()"),
    ("vec", "p=vec.new<*Leaf>(); p.push(&a); p[0].close()"),
    ("iface_field", "c Closer=&a; h=Holder{c}; h.c.close()"),
    ("iface_array", "c Closer=&a; p=[c]; p[0].close()"),
    ("defer", "p=[&b,&a]; if true { defer p[1].close() }"),
    ("use", "p=[&b,&a]; if true { use q=p[1] }"),
    ("copied_pointer", "p=[&a]; q=p[0]; q.close()"),
    ("slice_write", "p=[&b]; s=p[..]; s[0]=&a; s[0].close()"),
):
    CASES.append(Case("slot_closed_" + label, "temporal", "check", "err:E123",
                      _SLOTS + "f() uint uses alloc mem:\n a=Leaf{1}; b=Leaf{2}\n " + init + "\n a.n\n",
                      must_contain=("'a'",), selfhost_strict=True))

CASES += [
    Case("slot_ambiguous", "temporal", "check", "err:E123", _SLOTS + """f(i uint) uses mem:
 a=Leaf{1}; b=Leaf{2}; p=[&a,&b]
 p[i].close()
""", must_contain=("ambiguous cleanup",), selfhost_strict=True),
    Case("slot_branch", "temporal", "check", "err:E123", _SLOTS + """f(c bool) uses mem:
 a=Leaf{1}; b=Leaf{2}; p=[&a]
 if c: p[0]=&b
 p[0].close()
""", must_contain=("ambiguous cleanup",), selfhost_strict=True),
    Case("slot_defer_rebind", "temporal", "check", "err:E123", _SLOTS + """f() uses mem:
 a=Leaf{1}; b=Leaf{2}; c Closer=&a; d Closer=&b
 h=Holder{c}
 defer h.c.close()
 h.c=d
""", must_contain=("cannot reassign 'h.c'",), selfhost_strict=True),
    Case("slot_reference_scope", "temporal", "run", "pass", _SLOTS + """main() uses mem:
 if true:
  a=Leaf{1}; b=Leaf{2}; p=[&b,&a]
  if true: use q=p[1]
  assert(count==1 && trace==1 && b.n==2)
 if true:
  a=Leaf{3}; b=Leaf{4}; p=[&a,&b]
  if true: defer p[0].close()
  assert(count==3 && trace==123 && b.n==4)
 assert(count==4 && trace==1234)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("slot_cleanup", "temporal", "run", "pass", _SLOTS + """main() uses alloc mem:
 if true:
  a=Leaf{1}; b=Leaf{2}; p=[&a,&b]
  p[0].close(); assert(b.n==2)
 assert(trace==12 && count==2)
 if true:
  a=Leaf{3}; b=Leaf{4}; p=[&b,&a]; s=p[1..]
  s[0].close(); assert(b.n==4)
 assert(trace==1234 && count==4)
 if true:
  a=Leaf{5}; p=vec.new<*Leaf>(); p.push(&a); p[0].close()
 if true:
  a=Leaf{6}; c Closer=&a; h=Holder{c}; h.c.close()
 if true:
  a=Leaf{7}; c Closer=&a; p=[c]; p[0].close()
 assert(trace==1234567 && count==7)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
]

_WITH = """struct Leaf: n uint
Leaf.close(): n=0
struct Pair: left,right Leaf
struct Duo: first,second Pair
"""

_WITH_CASES = [
    Case(
        "with_cleanup_scope", "temporal", "run", "pass",
        """struct Leaf: n uint, seen *uint
Leaf.close(): *seen=*seen*10+n
struct Pair: left,right Leaf
struct Duo: first,second Pair
Duo.close():
 with &first
 left.close()
 if true:
  with &second
  right.close()
  left.close()
 right.close()
main() uses panic:
 a=0; b=0; c=0; d=0
 if true:
  x=Duo{Pair{Leaf{1,&a} Leaf{2,&b}} Pair{Leaf{3,&c} Leaf{4,&d}}}
 assert(a==1 && b==2 && c==3 && d==4)
""", selfhost_strict=True,
    ),
    Case(
        "with_cleanup_fields", "temporal", "check", "err:E123",
        _WITH + """twice(x *Pair):
 with x
 left.close()
 x.left.close()
read(x *Duo):
 x.first.left.close()
 with x
 _=first.left.n
shadow(x *Duo):
 with &x.first
 if true:
  with &x.second
  left.close()
 _=x.second.left.n
""", min_count=3, must_contain=("already-closed 'x.left'", "closed field 'x.first.left.n'", "closed field 'x.second.left.n'"),
        selfhost_strict=True,
    ),
    Case(
        "with_cleanup_local", "temporal", "check", "err:E123",
        _WITH + """f():
 x=Pair{Leaf{1} Leaf{2}}
 with &x
 left.close()
""", must_contain=("cannot implicitly close 'x' with a closed field",), selfhost_strict=True,
    ),
    Case(
        "with_cleanup_named_pointer", "temporal", "check", "err:E123",
        _WITH + """f(x *Duo) uint:
 p=&x.first
 with p
 left.close()
 x.first.left.n
""", must_contain=("closed field 'x.first.left.n'",), selfhost_strict=True,
    ),
    Case(
        "with_cleanup_sibling", "temporal", "check", "pass",
        _WITH + """f(x *Duo) uint:
 with x
 with &first
 left.close()
 right.n+x.second.left.n
""", selfhost_strict=True,
    ),
]
CASES.extend(_WITH_CASES)

_WITH_REPLACE = [
    Case(
        "with_cleanup_replace", "temporal", "run", "pass",
        """struct Leaf: n uint, seen *uint
Leaf.close(): *seen=*seen*10+n
struct Pair: left,right Leaf
struct Box: pair Pair
replace(early bool) uses panic:
 a=0; b=0; c=0; d=0
 if true:
  x=Pair{Leaf{1,&a} Leaf{2,&b}}
  with &x
  if early: right.close()
  right=Leaf{3,&c}
  if true:
   x uint=5
   left.close()
   left=Leaf{4,&d}
   assert(x==5)
  assert(a==1 && b==2 && left.n==4 && x.right.n==3)
 assert(a==1 && b==2 && c==3 && d==4)
main() uses panic:
 replace(true); replace(false)
 a=0; b=0; c=0
 if true:
  x=Box{Pair{Leaf{1,&a} Leaf{2,&b}}}
  with &x.pair
  right=Leaf{3,&c}
  assert(a==0 && b==2 && x.pair.right.n==3)
 assert(a==1 && b==2 && c==3)
""", selfhost_strict=True,
    ),
    Case(
        "with_cleanup_unproven", "temporal", "check", "err:E123",
        _WITH + """f(x *Pair):
 with x
 left=Leaf{3}
copy():
 x=Pair{Leaf{1} Leaf{2}}
 with x
 right=Leaf{3}
""", min_count=2, must_contain=("owning replacement requires a definitely live destination",), selfhost_strict=True,
    ),
]
CASES.extend(_WITH_REPLACE)
