"""Independent lifecycle oracle for generic maps and ``mem.Uninit`` slots.

Map storage uses SwissTable probing, so bulk destruction order is unspecified.
The oracle compares the closed-owner bitset and count instead of imposing an
iteration order. ``Uninit.write`` deliberately does not close an old value.
"""

from __future__ import annotations

_COMMON = """import std/map
import std/mem
mut closed=0
mut count=0
struct Probe: id uint
Probe.close() uses state { closed|=1<<id; count++ }
emit() uses state io { print_u(closed); print_u(count); closed=0; count=0 }
"""

_MAP = """map_replace() uses alloc state:
 m=map.new<uint,Probe>()
 m.set(1,Probe{1}); m.set(2,Probe{2})
 m.set(1,Probe{3})
 m.remove(2)
map_clear() uses alloc state:
 m=map.new<uint,Probe>()
 m.set(1,Probe{1}); m.set(2,Probe{2}); m.set(3,Probe{3})
 m.clear()
map_into() uses alloc state:
 m=map.new<uint,Probe>()
 m.set(1,Probe{1}); m.set(2,Probe{2}); m.set(3,Probe{3})
 it=m.into_iter()
 if p=it.next():
  k,v=p
  v.close()
 it.close()
map_fail(ok bool)!stop uses alloc state:
 m=map.new<uint,Probe>()
 m.set(1,Probe{1})
 ok else stop
 m.set(2,Probe{2})
"""

_UNINIT = """slots(ok bool) uses alloc mem state:
 arr mem.Uninit<Probe>[3]
 arr[0].write(Probe{4})
 arr[0].write(Probe{1})
 if ok: arr[1].write(Probe{2})
 x=trust { arr[0].take() }
 x.close()
 if ok: trust { arr[1].drop_in_place() }
unwind(ok bool)!stop uses alloc mem state:
 u=mem.uninit<Probe>()
 u.write(Probe{3})
 ok else stop
 x=trust { u.take() }
 x.close()
"""


def _mask(ids):
    """Return the order-independent expected close set and number of closes."""
    return sum(1 << item for item in ids), len(ids)


def _rows():
    return [
        ("map_replace", _mask((1, 2, 3))),
        ("map_clear", _mask((1, 2, 3))),
        ("map_into", _mask((1, 2, 3))),
        ("map_fail(false)", _mask((1,))),
        ("map_fail(true)", _mask((1, 2))),
        ("slots(false)", _mask((1,))),
        ("slots(true)", _mask((1, 2))),
        ("unwind(false)", _mask(())),
        ("unwind(true)", _mask((3,))),
    ]


def program():
    """Generate traces whose expected masks are derived without compiling."""
    calls = [
        " map_replace()\n emit()",
        " map_clear()\n emit()",
        " map_into()\n emit()",
        " map_fail(false) !stop: closed += 0\n emit()",
        " map_fail(true) !stop: closed += 0\n emit()",
        " slots(false)\n emit()",
        " slots(true)\n emit()",
        " unwind(false) !stop: closed += 0\n emit()",
        " unwind(true) !stop: closed += 0\n emit()",
    ]
    source = _COMMON + _MAP + _UNINIT + "main() uses alloc mem state io:\n" + "\n".join(calls) + "\n"
    return source, _rows()


_SCHEDULE = """import std/par
struct Arg: out par.OneShot<uint>
worker(a Arg) uses alloc sync panic: assert(a.out.send(9))
main() uses alloc sync io panic:
 os=par.oneshot<uint>()
 f=par.go_void(worker,Arg{out=os.clone()}) !_: trap()
 assert((os.recv()??0)==9)
 _=f.join()
 print_u(9)
"""


def strict_cases():
    """Selfhost interpreter checks for OneShot scheduling and initialization bits."""
    yield "oneshot", _SCHEDULE, ["9"], None
    # Removal must consume the initialized slot even when close only writes.
    yield "removed-slot", """import std/map
struct Item: n uint
Item.close(): n=0
main() uses mem alloc:
 m=map.new<uint,Item>()
 m.set(1,Item{9})
 p=m.get_ref(1) else return
 i=0
 while i<m.cap&&m.slots[i].val.as_const_ptr()!=p: i++
 assert(i<m.cap)
 assert(m.remove(1))
 m.slots[i].val.drop_in_place()
""", [], 0x28
    yield "default-payload", """import std/mem
enum Entry: Live(byte,mem.Uninit<uint>), Empty
struct Row: count uint, data Entry[2]
mut row Row
main() uses mem state:
 match row.data[1] { .Live(b,slot): slot.drop_in_place(), .Empty: return }
""", [], 0x28
    # Check an empty inner slot only after moving its initialized outer record.
    yield "omitted-field", """import std/mem
enum Entry: Live(mem.Uninit<uint>), Empty
struct Row: count uint, data Entry
main() uses mem io:
 u=mem.init(Row{count=3})
 row=u.take()
 print_u(row.count)
 match row.data { .Live(slot): _=slot.take(), .Empty: return }
""", ["3"], 0x28
    # An unmatched scalar expression still returns an empty slot.
    yield "unmatched", """import std/mem
get(k uint) mem.Uninit<uint>: match k { 1: mem.init(9 as uint) }
main() uses mem io:
 a=get(1)
 print_u(a.take())
 b=get(0)
 print_u(b.take())
""", ["9"], 0x28
    depth = 40
    wrappers = "".join(f"struct L{i}: x L{i-1}\n" for i in range(1, depth + 1))
    for name, leaf, body in (
        ("nested-slot", "mem.Uninit<uint>", f"s L{depth}\n _=s{'.x'*depth}.x.take()"),
        ("nested-value", "uint", f"s=mem.uninit<L{depth}>()\n s.drop_in_place()"),
    ):
        yield name, f"import std/mem\nstruct L0: x {leaf}\n{wrappers}main() uses mem:\n {body}\n", [], 0x28
    # Padding, an inactive payload and an empty inner slot may all be unwritten.
    for tag, output, trap in ((0, ["7"], None), (1, [], 0x28)):
        yield f"partial-{tag}", f"""import std/mem
struct Row: tag byte, value uint, slot mem.Uninit<uint>, extra ?uint
main() uses mem io:
 u=mem.uninit<Row>()
 p=u.as_ptr()
 p.tag=1
 p.value=7
 q=(&p.extra) as *byte
 q[uint.size]={tag}
 row=u.take()
 row.slot.write(row.value)
 print_u(row.slot.take())
""", output, trap
