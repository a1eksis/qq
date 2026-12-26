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
implicit_close(use row *H,q *Item):
 defer p.close()
 row.p=q
implicit_write(use box *Box,q *Item):
 defer box.h.p.close()
 h.p=q
shadow(owner *H,q *Item):
 with owner
 defer { owner uint=0; p.close() }
 p=q
implicit_alias(use row *H,q *Item):
 p=q
 if true:
  defer { row uint=0; p.close() }
 q.close()
implicit_read(use item *H):
 if true: defer p.close()
 _=p
""",
        min_count=9, must_contain=("cannot reassign 'h.p'", "cannot reassign 'x.h'", "cannot reassign 'h'",
                                   "cannot reassign 'row.p'", "cannot reassign 'box.h.p'", "cannot reassign 'owner.p'",
                                   "double-close of already-closed variable 'q'", "use of closed field 'item.p'"),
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
siblings(use h *H,q *Item):
 defer p.close()
 peer=q
 p.n+=1
local(p,q *Item):
 defer { p *Item=q; p.close() }
 p=q
struct Side: x *Item
separate(use _ *H,use _ *Side,q,r *Item):
 p=q
 x=r
 if true: defer p.close()
 r.close()
revive(use row *H,q *Item):
 if true: defer p.close()
 _=peer
 p=q
 _=p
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

_PAIR = """struct R: n uint
R.close(): _=n
struct Pair: left,right R
"""
_CHAIN = (_PAIR + "f(o *Pair,k uint):\n "
          + "; ".join(f"p{i}=&o.left" for i in range(16))
          + """
 for i..k:
  if i==k-1:
   p0.close()
   _=o.right.n
   break
  """ + "; ".join(f"p{i}=p{i+1}" for i in range(15)) + "; p15=&o.right\n")
_WALK = """run(o *Pair,b *R,n uint):
 a=[&o.left,b,&o.right]
 s=a[..]
 for i..n: s={base}[1..]
 s[0].close()
 _=o.right.n
"""
_DEREF = """struct Holder: slot *R
project(o *Pair):
 q=o; p=&q
 h=Holder{{&(*p).left}}
 h.slot.close()
 _=o.{field}.n
read(o *Pair):
 h=Holder{{&o.left}}; q=&h; p=&q
 other=Holder{{(*p).slot}}
 other.slot.close()
 _=o.{field}.n
"""

CASES += [
    Case("slot_loop_chain", "temporal", "check", "err:E123", _CHAIN,
         must_contain=("closed field 'o.right.n'",), selfhost_strict=True),
    Case("slot_loop_shift", "temporal", "check", "err:E123", _PAIR + _WALK.format(base="s"),
         must_contain=("closed field 'o.right.n'",), selfhost_strict=True),
    Case("slot_loop_reset", "temporal", "check", "pass", _PAIR + _WALK.format(base="a"), selfhost_strict=True),
    Case("slot_loop_recursive", "temporal", "check", "pass", """struct Node: n uint, next *Node
walk(tail *Node,count uint):
 h=Node{1 tail}; q=&h; p=&q
 for i..count: p=&(*p).next
 _=(*p).n
""", selfhost_strict=True),
    Case("slot_deref_closed", "temporal", "check", "err:E123", _PAIR + _DEREF.format(field="left"),
         must_contain=("closed field 'o.left.n'",), min_count=2, selfhost_strict=True),
    Case("slot_deref_sibling", "temporal", "check", "pass", _PAIR + _DEREF.format(field="right"), selfhost_strict=True),
]

_SLOTS = """import std/vec
""" + _TRACE + """iface Closer: close() uses state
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
                      _SLOTS + "f() uint uses alloc state:\n a=Leaf{1}; b=Leaf{2}\n " + init + "\n a.n\n",
                      must_contain=("'a'",), selfhost_strict=True))

CASES += [
    Case("slot_ambiguous", "temporal", "check", "err:E123", _SLOTS + """f(i uint) uses state:
 a=Leaf{1}; b=Leaf{2}; p=[&a,&b]
 p[i].close()
""", must_contain=("ambiguous cleanup",), selfhost_strict=True),
    Case("slot_branch", "temporal", "check", "err:E123", _SLOTS + """f(c bool) uses state:
 a=Leaf{1}; b=Leaf{2}; p=[&a]
 if c: p[0]=&b
 p[0].close()
""", must_contain=("ambiguous cleanup",), selfhost_strict=True),
    Case("slot_defer_rebind", "temporal", "check", "err:E123", _SLOTS + """f() uses state:
 a=Leaf{1}; b=Leaf{2}; c Closer=&a; d Closer=&b
 h=Holder{c}
 defer h.c.close()
 h.c=d
""", must_contain=("cannot reassign 'h.c'",), selfhost_strict=True),
    Case("slot_reference_scope", "temporal", "run", "pass", _SLOTS + """main() uses state:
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
    Case("slot_cleanup", "temporal", "run", "pass", _SLOTS + """main() uses alloc state:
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
 _=right.n
""", min_count=2, must_contain=("cannot drop the old value automatically", "cannot use 'with' on an owning value"), selfhost_strict=True,
    ),
    Case(
        "with_value_readonly_and_owning_err", "temporal", "check", "err:E114",
        """import std/str
struct Plain: u uint
Plain.set(v uint): u = v
struct Wrap: b str.Buf, u uint
bad_scalar():
 w = Plain{u=1}
 with(w)
 u = 9
bad_inc():
 w = Plain{u=1}
 with(w)
 u++
bad_owning() uses alloc:
 w = Wrap{b=str.buf_from("abcdef") u=1}
 with(w)
 b.push("ghijkl0123456789abcdefgh")
""", min_count=3, allow_extra=("E123",), must_contain=("cannot mutate through 'const' pointer or immutable target", "cannot call mutating method 'push' on 'const' receiver", "cannot use 'with' on an owning value"), selfhost_strict=True,
    ),
    Case(
        "with_owning_value_rejected", "temporal", "check", "err:E123",
        """import std/str
struct Wrap: b str.Buf, u uint
bad_read() uint uses alloc:
 w = Wrap{b=str.buf_from("abc") u=1}
 with(w)
 u
""", must_contain=("cannot use 'with' on an owning value",), selfhost_strict=True,
    ),
    Case(
        "with_ptr_mut_propagates", "temporal", "run", "pass",
        """import std/str
struct Wrap: b str.Buf, u uint
main() uses alloc panic:
 w = Wrap{b=str.buf_from("abcdef") u=1}
 with(&w)
 u = 9
 b.push("ghijkl0123456789abcdefgh")
 assert(w.u == 9 && w.b.as_str() == "abcdefghijkl0123456789abcdefgh")
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
]
CASES.extend(_WITH_REPLACE)

_DRAFT = _TRACE + """struct Draft: book *Leaf, text Leaf
draft(book *Leaf,n uint) Draft: Draft{book Leaf{n}}
"""
_FINISH = "finish(d *Draft) uses state: drop_val(d)\n"
_PROJECT = """pair<T>(p *T) (*T,uint): (p,1)
maybe(p *Leaf) ?*Leaf: p
"""
_MANUAL = """Draft.close() uses state: text.close()
finish(d *Draft) uses state: (*d).close()
"""
_REVIEW = """review(book *Leaf) uses state:
 d=draft(book,1)
 finish(&d)
 d=draft(book,2)
 p=&d
 wipe(p)
 d=draft(book,3)
 defer finish(&d)
 record(4)
main() uses state:
 b=Leaf{9}
 review(&b)
 assert(trace==1243 && count==4 && b.n==9)
 b.close()
 assert(trace==12439 && count==5)
"""

CASES += [
    Case("drop_helper_" + name, "temporal", "run", "pass", _DRAFT + hook + _REVIEW,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True)
    for name, hook in [("structural", _FINISH), ("manual", _MANUAL)]
] + [
    Case("drop_helper_root", "temporal", "check", "err:E123", _DRAFT + _FINISH + """read(book *Leaf) uses state:
 d=draft(book,1)
 finish(&d)
 _=d.text.n
""", must_contain=("variable 'd'",), selfhost_strict=True),
] + [
    Case("drop_helper_field_" + name, "temporal", "check", "err:E123", _DRAFT + _FINISH + _PROJECT + f"""Draft.close() uses state {{ text.close(); {consume} }}
review(book *Leaf) uses state:
 d=draft(book,1)
 {action}
read() uses state:
 b=Leaf{{9}}
 review(&b)
 _=b.n
""", must_contain=("variable 'b'",), selfhost_strict=True)
    for name, consume, action in [
        ("forward", "book.close()", "finish(&d)"),
        ("explicit", "self.book.close()", "d.close()"),
        ("alias", "p=book; p.close()", "d.close()"),
        ("direct", "book.close()", "drop_val(&d)"),
        ("optional", "if p=maybe(book): p.close()", "d.close()"),
        ("unpack", "p,_=pair(book); p.close()", "d.close()"),
        ("tuple", "t=pair(book); p=t.0; p.close()", "d.close()"),
    ]
]

CASES.append(Case(
    "drop_helper_local_choice", "temporal", "run", "pass", _DRAFT + _PROJECT + _MANUAL + """review(book *Leaf,c bool) uses state:
 d=draft(book,1)
 a,_=pair(&d)
 p=if c: a else: &d
 p.close()
main() uses state:
 b=Leaf{9}
 review(&b,false)
 review(&b,true)
 assert(trace==11 && count==2 && b.n==9)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
))

CASES.append(Case(
    "drop_helper_vector", "temporal", "run", "pass", "import std/vec\n" + _TRACE + """struct Row: source const *Leaf, item Leaf
review(book const *Leaf) uses alloc state:
 p=book
 v=vec.new<Row>()
 v.push(Row{p Leaf{1}})
 v.push(Row{p Leaf{2}})
 q=&v
 q.clear()
 assert(v.len==0 && q.len==0 && p.n==9 && trace==12 && count==2)
 v.push(Row{p Leaf{3}})
main() uses alloc state:
 b=Leaf{9}
 review(&b)
 assert(b.n==9 && trace==123 && count==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
))

_REPLACE = _DRAFT + """Draft.close() uses state { text.close(); _=book.n }
struct Shelf: note Draft
shelf(b *Leaf,n uint) Shelf: Shelf{draft(b,n)}
"""
CASES += [
    Case("drop_replace_read", "temporal", "run", "pass", _REPLACE + """main() uses state:
 b=Leaf{9}
 if true { x=draft(&b,1); x=draft(&b,2) }
 if true { y=shelf(&b,3); y=shelf(&b,4) }
 assert(trace==1234 && count==4 && b.n==9)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("drop_replace_changed", "temporal", "check", "err:E130", _REPLACE + """change(b *Leaf) Draft { b.n++; draft(b,2) }
before() uses state:
 b=Leaf{9}; c=Leaf{8}
 x=draft(&b,1); b.n++; x=draft(&c,2)
during() uses state:
 b=Leaf{9}
 x=draft(&b,1); x=change(&b)
""", must_contain=("cleanup of 'x' invalidated by mutation of 'b'",), min_count=2, selfhost_strict=True),
]

_BORROWED = _DRAFT + """struct Shelf: note Draft
enum Edit: Empty, Saved(Draft)
select(p *Leaf) ?Draft: draft(p,3)
pack(p *Leaf) Edit: Edit.Saved(draft(p,4))
pair(p *Leaf) (Draft,uint): (draft(p,5),0)
take(x Draft,n uint=0) uses state: _=x.text.n+n
later() ?uint: none
attempt(p *Leaf) ?uint uses state:
 take(draft(p,6),later()?)
 1
save(p *Leaf) Draft:
 x=draft(p,7)
 x
"""
_CONSUME = "Draft.close() uses state { text.close(); book.close() }\n"
CASES += [
    Case("drop_borrow_" + name, "temporal", "check", "err:E123",
         _BORROWED + _CONSUME + f"""review(p *Leaf) uses state:
 {action}
read() uses state:
 b=Leaf{{9}}
 review(&b)
 _=b.n
""", must_contain=("close",), selfhost_strict=True)
    for name, action in [
        ("local", "x=draft(p,1)"),
        ("use", "use x=draft(p,1)"),
        ("outer", "x=Shelf{draft(p,2)}"),
        ("optional", "if x=select(p): _=x.text.n"),
        ("while", "while select(p) as x: break"),
        ("payload", "match pack(p) { .Saved(x): _=x.text.n, .Empty: _=0 }"),
        ("skip", "match pack(p) { .Saved(_): _=0, .Empty: _=0 }"),
        ("tuple", "_,y=pair(p); _=y"),
        ("pending", "_=attempt(p) ?? 0"),
        ("returned", "save(p)"),
    ]
] + [
    Case("drop_borrow_same_scope", "temporal", "check", "err:E123",
         _BORROWED + _CONSUME + """read() uses state:
 b=Leaf{9}
 if true { x=Shelf{draft(&b,1)} }
take_both(left,right Draft) uses state: _=left.text.n+right.text.n
take_arg() uses state:
 x=Leaf{1}
 y=Leaf{2}
 take_both(right=draft(&y,3),left=draft(&x,4))
""", must_contain=("borrowed owner 'b'", "borrowed owner 'y'", "borrowed owner 'x'",
                   "close only owned fields or take ownership"), min_count=3, selfhost_strict=True),
    Case("drop_borrow_aliased", "temporal", "check", "err:E123",
         _BORROWED + _CONSUME + """aliased() uses state:
 b=Leaf{9}
 x=draft(&b,3); y=&x; y.close()
""", must_contain=("borrowed owner 'b'",), selfhost_strict=True),
    Case("drop_borrow_reader", "temporal", "run", "pass", _BORROWED + """Draft.close() uses state { text.close(); _=book.n }
review(p *Leaf) uses state:
 if true { x=draft(p,1) }
 if true { x=Shelf{draft(p,2)} }
 if x=select(p): _=x.text.n
 match pack(p) { .Saved(_): _=0, .Empty: _=0 }
 _,y=pair(p)
 _=attempt(p) ?? 0
 _=save(p)
main() uses state:
 b=Leaf{9}
 review(&b)
 take(draft(&b,8))
 if true { x=draft(&b,0); y=&x; y.close() }
 assert(trace==123456780 && count==9 && b.n==9)
 b.close()
 assert(trace==1234567809 && count==10)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
]

_BOX = """import std/box
import std/str
struct Reader: p *str.Buf
struct Shelf: item Reader
"""
CASES += [
    Case("drop_box_nested_reader", "temporal", "run", "pass", _BOX + """Reader.close(): assert(p.as_str()=="x")
main() uses alloc:
 b=str.buf_from("x")
 if true:
  x=box.new(box.new(b.as_str()))
  assert(x.as_ref().get()=="x")
  y=box.new(box.new(Shelf{Reader{&b}}))
 b.push("!")
 assert(b.as_str()=="x!")
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("drop_box_nested_close", "temporal", "check", "err:E123", _BOX + """Reader.close() uses alloc: p.close()
read() uses alloc:
 b=str.buf_from("x")
 y=box.new(box.new(Shelf{Reader{&b}}))
""", must_contain=("borrowed owner 'b'",), selfhost_strict=True),
    Case("drop_box_nested_stale", "temporal", "check", "err:E130", _BOX + """struct View: s str
read() uses alloc:
 b=str.buf_from("x")
 x=box.new(box.new(View{""}))
 x.as_mut().as_mut().s=b.as_str()
 b.push("!")
 _=x.as_ref().as_ref().s.len
""", must_contain=("use of 'x' invalidated by mutation of 'b'",), selfhost_strict=True),
]

# Callees follow their callers, so 64 passes in source order cannot reach Reader.
CASES.append(Case(
    "depth_drop_borrow_close", "temporal", "check", "err:E123", """struct Leaf: n uint
Leaf.close(): n=0
struct Reader: p *Leaf
Reader.close(): forward0(p)
read():
 b=Leaf{7}
 y=Reader{&b}
""" + "".join(f"forward{i}(p *Leaf): forward{i+1}(p)\n" for i in range(72))
    + "forward72(p *Leaf): p.close()\n", must_contain=("borrowed owner 'b'",), selfhost_strict=True,
))
