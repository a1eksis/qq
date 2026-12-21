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
main() uses alloc: paint(2)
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
    Case("store_alias_defer_literal", "temporal", "check", "pass", _CTX + """struct Sema: ctx *Ctx, label str
Sema.close(): _=label.len
save(dst *Ctx,sm *Sema): dst.text=sm.label
f():
 ctx=Ctx{""}
 defer read(&ctx)
 sm=Sema{&ctx "ok"}
 save(sm.ctx,&sm)
""", selfhost_strict=True),
    Case("store_alias_defer_owned", "temporal", "check", "err:E130", _CTX + """struct Sema: ctx *Ctx, buf str.Buf
Sema.close() uses alloc: buf.close()
save(dst *Ctx,sm *Sema): dst.text=sm.buf.as_str()
f() uses alloc:
 ctx=Ctx{""}
 defer read(&ctx)
 sm=Sema{&ctx str.buf_new()}
 sm.buf.push("ok")
 save(sm.ctx,&sm)
""", selfhost_strict=True, must_contain=("invalidated by mutation of 'sm'",)),
    Case("store_alias_project_sibling", "temporal", "check", "pass",
         _PROJECTION + " t.text.len\n", selfhost_strict=True),
    Case("store_alias_project_target", "temporal", "check", "err:E130",
         _PROJECTION + " s.text.len\n", selfhost_strict=True,
         must_contain=("invalidated by mutation of 'b'",)),
]
