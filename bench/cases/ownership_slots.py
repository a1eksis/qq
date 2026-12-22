"""Initialized Vec and Chan slots and the transfer of a wrapped Deque."""
from collections import deque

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

Row.close() uses state:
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

main() uses alloc state:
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

gate(ok bool) Leaf!bad uses state:
 record(9)
 ok else bad
 Leaf{6}

attempt(ok bool)!bad uses alloc state:
 v=vec.with_cap<Triple>(3)
 v.push(Triple{Leaf{1},Leaf{2},Leaf{3}})
 defer record(7)
 v.push(Triple{Leaf{4},Leaf{5},gate(ok)?})
 out=v.pop() else return
 record(8)

main() uses alloc state:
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
 assert((trace==5634 || trace==5643) && count==4)
 assert(first.n==1 && second.n==2)

main() uses alloc sync state panic:
 for drain in [false,true]:
  trace=0; count=0
  _cycle(drain)
  assert((trace==563421 || trace==564321) && count==6)
"""),
]


# 1..7 are owners. 8 starts the attempted set, 0 separates successful
# operations and 9 marks normal scope exit or the caller's error handler.
_SOURCE = """import std/vec
mut trace=0
mut count=0
mut closed=0
mark(n uint) uses state { trace=trace*10+n; count++ }
struct Item: id uint
Item.close() uses state:
 assert(id>0 && id<=7)
 bit=1<<id
 assert((closed&bit)==0)
 closed|=bit

// Observe the set closed by a bulk operation independent of traversal order.
flush() uses state:
 for id in 1..=7: if (closed&(1<<id))!=0: mark(id)
 closed=0

replacement(ok bool) Item!stop uses state { mark(8); ok else stop; Item{6} }

cycle(index,keep uint,ok bool)!stop uses alloc state panic:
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

main() uses alloc state io panic:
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


_CHANNEL = "import std/sync\n" + _TRACE + """cycle(cap uint,steps str) uses alloc sync state panic:
 q=sync.chan<Leaf>(cap)
 id=0
 for op in steps:
  if op=='s':
   id++
   record(if q.try_send(Leaf{id}): 7 else: 8)
  elif op=='r':
   if v=q.try_recv() { record(v.n+1) } else { record(0) }
  else { q.shutdown(); assert(q.is_closed()) }
 record(9)

main() uses alloc sync state panic io:
"""


def _channel_events(cap, steps):
    queue, events = [], []
    sent, closed = 0, False
    for op in steps:
        if op == "s":
            sent += 1
            if closed or len(queue) == cap:
                events.extend((sent, 8))  # A rejected value closes before return.
            else:
                queue.append(sent)
                events.append(7)
        elif op == "r":
            if queue:
                value = queue.pop(0)
                events.extend((value + 1, value))  # Read, then leave the binding.
            else:
                events.append(0)
        else:
            assert op == "!"
            closed = True
    # Leave at most one unread owner so bulk destruction order is irrelevant.
    assert len(queue) <= 1 and sent <= 6
    events.extend((9, *queue))
    assert len(events) <= 19
    return "".join(map(str, events))


def channel_program():
    source, rows = [_CHANNEL], []
    for cap in (1, 2, 3):
        fill = "s" * cap
        leave_one = "r" * (cap - 1)
        wrapped = fill + "srs"  # Reject when full, then receive and refill.
        for steps in (
            "r" + fill + "rsrs" + leave_one,
            wrapped + "!" + leave_one + "s",
            wrapped + "!" + "r" * cap + "sr",
        ):
            call = f'cycle({cap},"{steps}")'
            source.append(f" {call}; print_u(trace); print_u(count); trace=0; count=0\n")
            rows.append((call, _channel_events(cap, steps)))
    return "".join(source), rows


_DEQUE = """import std/collections
mut trace=0
mut count=0
mark(n uint) uses state { trace=trace*10+n; count++ }
struct Leaf: n uint
struct Batch: ring collections.Deque<Leaf>

Batch.close() uses alloc state panic:
 for i..ring.len():
  leaf=ring.get(i) else trap()
  mark(leaf.n)
 ring.close()

wrapped() collections.Deque<Leaf> uses alloc state panic:
 q=collections.deque_with_cap<Leaf>(8)
 for n in 1..=6: q.push_back(Leaf{n})
 q.push_front(Leaf{7})
 q.push_front(Leaf{8})
 first=q.pop_front() else trap()
 mark(first.n)
 q.push_back(first)
 q

finish(b Batch,early bool) uses alloc state panic:
 defer mark(0)
 if early: return
 b.ring.push_front(Leaf{9})
 last=b.ring.pop_back() else trap()
 b.ring.push_front(last)
 b.close()

main() uses alloc state io panic:
 for early in [true,false]:
  q=wrapped()
  finish(Batch{q},early)
  print_u(trace); print_u(count); trace=0; count=0
"""


def deque_program():
    q = deque(range(1, 7))
    q.extendleft((7, 8))
    first = q.popleft()
    q.append(first)
    # The defer runs before automatic disposal of the parameter on early return.
    early = [first, 0, *q]
    q.appendleft(9)
    q.appendleft(q.pop())
    normal = [first, *q, 0]
    return _DEQUE, [("wrapped early", "".join(map(str, early))),
                     ("grown explicit", "".join(map(str, normal)))]
