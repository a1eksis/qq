"""Initialized Vec and Chan slots across removal, reuse and failure."""
from . import ALL_RT_INTERP_PROFILES, Case
from .destruction import _TRACE


def _case(label, source):
    return Case("ownership_slot_" + label, "temporal", "run", "pass", source,
                profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True)


CASES = [
    _case("prefix", """import std/vec
const ROWS=4
mut closed=0
struct Row: id uint

Row.close() uses mem:
 assert(id<ROWS)
 bit=1<<id
 assert((closed&bit)==0)
 closed|=bit

_read_row(i,stop uint) Row!invalid:
 if i==stop: fail invalid
 Row{i}

_read_rows(stop uint) vec.Vec<Row>!invalid:
 rows=vec.with_cap<Row>(2)
 for i..ROWS: rows.push(_read_row(i,stop)?)
 rows

_consume(rows vec.Vec<Row>):
 assert(closed==0 && rows.len==ROWS)
 for i..rows.len: assert(rows[i].id==i)

_try_rows(stop uint) bool:
 rows=_read_rows(stop) !invalid: return false
 _consume(rows)
 true

main() uses alloc mem:
 for stop..=ROWS:
  closed=0
  ok=_try_rows(stop)
  assert(ok==(stop==ROWS))
  assert(closed==((1<<stop)-1))
"""),
    _case("read_field", """import std/vec
import std/str
struct Row: n uint, note ?str.Buf
size(v *vec.Vec<Row>,i uint) uint:
 row=v.at(i) else return 0
 if text=row.note: return text.len
 0

main() uses alloc:
 v=vec.new<Row>()
 v.push(Row{1,none})
 v.push(Row{2,str.repeat("a",3)})
 assert(size(&v,0)==0 && size(&v,1)==3 && size(&v,2)==0)
 v.reserve(20)
 assert(size(&v,1)==3)
"""),
    _case("pending", "import std/vec\n" + _TRACE + """struct Triple: a,b,c Leaf

gate(ok bool) Leaf!bad uses mem:
 record(9)
 ok else bad
 Leaf{6}

attempt(ok bool)!bad uses alloc mem:
 v=vec.with_cap<Triple>(3)
 v.push(Triple{Leaf{1},Leaf{2},Leaf{3}})
 defer record(7)
 v.push(Triple{Leaf{4},Leaf{5},gate(ok)?})
 out=v.pop() else return
 record(8)

main() uses alloc mem:
 attempt(true) !bad: record(0)
 assert(trace==986547321 && count==9)
 trace=0; count=0
 attempt(false) !bad: record(0)
 assert(trace==95473210 && count==8)
"""),
    _case("channel", "import std/sync\n" + _TRACE + """_cycle(drain bool):
 q=sync.chan<Leaf>(3)
 for id in 1..=3: assert(q.try_send(Leaf{id}))
 first=q.try_recv() else trap()
 assert(q.try_send(Leaf{4}) && first.n==1 && count==0)
 assert(!q.try_send(Leaf{5}) && trace==5)
 q.shutdown()
 assert(!q.try_send(Leaf{6}) && trace==56)
 second=q.try_recv() else trap()
 assert(second.n==2 && count==2)

 // Items 3 and 4 occupy slots 2 and 0. Slot 1 has already been received.
 if drain:
  while q.try_recv() as item: assert(item.n==count+1)
  assert(trace==5634 && count==4)
 q.close()
 assert(trace==5634 && count==4)
 assert(first.n==1 && second.n==2)

main() uses alloc sync mem panic:
 for drain in [false,true]:
  trace=0; count=0
  _cycle(drain)
  assert(trace==563421 && count==6)
"""),
]


# 1..7 are owners. 8 starts the attempted set, 0 separates successful
# operations and 9 marks normal scope exit or the caller's error handler.
_SOURCE = """import std/vec
mut trace=0
mut count=0
mut closed=0
mark(n uint) uses mem { trace=trace*10+n; count++ }
struct Item: id uint
Item.close() uses mem:
 assert(id>0 && id<=7)
 bit=1<<id
 assert((closed&bit)==0)
 closed|=bit

// Observe the set closed by a bulk operation independent of traversal order.
flush() uses mem:
 for id in 1..=7: if (closed&(1<<id))!=0: mark(id)
 closed=0

replacement(ok bool) Item!stop uses mem { mark(8); ok else stop; Item{6} }

cycle(index,keep uint,ok bool)!stop uses alloc mem panic:
 v=vec.new<Item>()
 for id in 1..=5: v.push(Item{id})
 moved=v.swap_remove(index)
 defer flush()
 held=v.pop() else trap()
 v.reserve(16)
 v.push(moved)
 assert(closed==0)
 for i..v.len: mark(v[i].id)
 v.set(1,replacement(ok)?)
 flush(); mark(0)
 v.retain(|p| p.id%2==1)
 flush(); mark(0)
 v.truncate(keep)
 flush()
 v.push(held)
 v.push(Item{7})
 assert(closed==0)
 mark(9)

main() uses alloc mem io panic:
"""


def predict(index, keep, ok):
    slots = [1, 2, 3, 4, 5]
    slots[index], slots[-1] = slots[-1], slots[index]
    moved = slots.pop()
    held = slots.pop()
    slots.append(moved)
    contents = slots.copy()
    events = [8]
    if ok:
        events.append(slots[1])
        slots[1] = 6
        events.append(0)
        events.extend(sorted(n for n in slots if n % 2 == 0))
        slots = [n for n in slots if n % 2]
        events.append(0)
        events.extend(sorted(slots[keep:]))
        slots = slots[:keep] + [held, 7]
        events.extend([9, *sorted(slots)])
    else:
        # The defer separates the popped local from the unchanged vector.
        events.extend([held, *sorted(slots), 9])
    assert sorted(n for n in events if 1 <= n <= 7) == list(range(1, 8 if ok else 6))
    return "".join(map(str, contents + events))


def program():
    source, rows = [_SOURCE], []
    for index in range(5):
        for ok, keep in ((False, 0), (True, 0), (True, 1), (True, 2), (True, 3)):
            call = f"cycle({index},{keep},{str(ok).lower()})"
            source.append(f" {call} !stop {{ flush(); mark(9) }}\n")
            source.append(" flush(); print_u(trace); print_u(count); trace=0; count=0\n")
            rows.append((call, predict(index, keep, ok)))
    return "".join(source), rows
