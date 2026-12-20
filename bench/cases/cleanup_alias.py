from . import Case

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
