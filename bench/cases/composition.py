"""Ordinary programs combining generics, dispatch, callbacks and error paths."""

import hashlib

from . import ALL_RT_INTERP_PROFILES, Case
from .destruction import _TRACE
from .mono_names import (
    _compact_enum_method_case,
    _compact_fn_collision,
    _compact_ownedfn_collision,
    _compact_method_collision,
)


def _run(name, code):
    return Case("compose_" + name, "cap", "run", "pass", code,
                profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True)


_LATE_IFACE = """mut total=0
iface Rate: weight(x uint) uint
struct RatePer: k uint
RatePer.weight(x uint) uint: x*k
value(r Rate,x uint) uint: r.weight(x)
struct Box<T>: tag uint
Box<T>.close() uses state:
 r=RatePer{3}
 total+=value(&r,tag)
main() uses state:
 if true: a=Box<word>{4}
 assert(total==12)
"""


def _late_owners(n):
    # Each generic destructor introduces a new owning local after ordinary inference.
    lines = ["mut ticks=0"]
    for i in range(n):
        lines.extend((f"struct Wrap{i}<T>: item T", f"Wrap{i}<T>.close() uses state:", " ticks++"))
        if i + 1 < n:
            lines.append(f" child=Wrap{i+1}<T>{{item}}")
    lines += ["main() uses state:", " if true: x=Wrap0<uint>{1}", f" assert(ticks=={n})"]
    return "\n".join(lines) + "\n"


def _specialization(n):
    name = "G" * n
    return f"struct {name}<T>: value T\ntake(v {name}<byte>): _=v\n"


def _long_generic_enum(n):
    name = "E" * n
    return f"enum {name}<T>: Empty, Item(T)\ntake(v {name}<byte>): _=v\n"


def _long_type_argument(n):
    name = "A" * n
    return (f"struct {name}: value byte\nidentity<T>(x T) T: x\n"
            f"main():\n v={name}{{value=1}}\n _=identity<{name}>(v)\n")


def _long_generic_function(n):
    name = "F" * n
    return f"{name}<T>(x T) T: x\nmain(): _={name}<uint>(1)\n"


def _long_generic_method(n):
    name = "M" * n
    return (f"struct Receiver: value uint\nReceiver.{name}<T>(x T) T: x\n"
            f"main():\n r=Receiver{{value=0}}\n _=r.{name}<uint>(73)\n")


def _long_nested_generic(n):
    name = "F" * n
    return ("struct Leaf: value byte\nstruct Wrap<T>: value T\n"
            f"{name}<T>(x T) T: x\nmain():\n w=Wrap<Leaf>{{Leaf{{value=1}}}}\n"
            f" _={name}<Wrap<Leaf>>(w)\n _={name}<(uint,str)>((1,\"x\"))\n")


def _compact_name_collision():
    prefix = "G" * 12
    long_name = prefix + "x" * (4200 - len(prefix))
    digest = hashlib.sha256(
        b"qq-mono-name-v1"
        + len(long_name).to_bytes(8, "little")
        + long_name.encode()
        + (1).to_bytes(8, "little")
        + bytes((3,))
        + (64).to_bytes(8, "little")
        + bytes((0,))
    ).hexdigest()
    arg_name = f"h{digest}"
    return (f"struct {long_name}<T>: value T\nstruct {prefix}<T>: value T\n"
            f"enum {arg_name}: Empty\nuse_long(v {long_name}<uint>): _=v\n"
            f"make<T>(x T): _={prefix}<T>{{value=x}}\n"
            f"main(): make({arg_name}.Empty)\n")


def _late_returns(n, result=""):
    calls = "".join(f"_f{i}<T>(x T){result}: _f{i+1}(x)\n" for i in range(n))
    return """mut result=0
struct Box<T>: item T
Box<T>.close() uses state: result=_f0(item)
""" + calls + f"_f{n}<T>(x T){result}: x\n" + """main() uses state:
 if true: x=Box<uint>{9}
 assert(result==9)
"""


_LATE_GLOBAL = """struct Item<T>: n T
Item<T>.close() uses io: puts("done")
_make<T>(n T) uint { x=Item<T>{n}; 1 }
mut cached=_make(7)
main(): _=0
"""


_RECORD_STORE = """struct Slot: value str
struct Pair: first,second *Slot
Pair.set(s str): first.value=s
Pair.copy(): self.first.value=self.second.value
store(a,b *Slot,s str):
 p=Pair{second=b first=a}
 p.set(s)
"""
_RECORD = _RECORD_STORE + """Slot.assign(b *Slot,s str):
 p=Pair{self b}
 p.set(s)
put(dst *Slot,s str): dst.value=s
forward(dst,src,other *Slot):
 p=Pair{src other}
 put(dst,p.first.value)
copy(a,b *Slot):
 p=Pair{a b}
 p.copy()
keep(a,b *Slot) str:
 p Pair=.{a b}
 p.first.value
check_pair(dst *Slot) str uses alloc:
 b=str.repeat("seen",1)
 inner=Slot{}
 store(&inner,dst,b.as_str())
 assert(inner.value=="seen")
 copy(&inner,dst)
 assert(inner.value=="outer")
 fresh=Slot{}
 fresh.assign(dst,b.as_str())
 assert(fresh.value=="seen")
 keep(dst,&inner)
main() uses alloc:
 s=Slot{"outer"}
 assert(check_pair(&s)=="outer")
 dst=Slot{}
 check_forward(&dst,&s)
 assert(dst.value=="outer")
check_forward(dst,src *Slot):
 other=Slot{}
 forward(dst,src,&other)
"""

CASES = [
    _run("record_paths", _RECORD),
    _run("record_local_writer", """struct Cell: text str
struct Counter: n uint
struct Writer: counter *Counter, src,dst *Cell
Writer.copy(): dst.text=src.text
view(c *Counter,s *Cell) Cell:
 out=Cell{}
 Writer{c s dst=&out}.copy()
 out
read(c *Counter,v Cell) uint:
 c.n++
 c.n+v.text.len
main():
 c=Counter{}
 src=Cell{"ab"}
 v=view(&c,&src)
 assert(read(&c,v)==3)
"""),
    _run("record_sibling_path", """struct Slot: value str
struct Pair: first,second *Slot
struct Peer: slot *Slot, count uint
route(a *Slot,b *Peer,s str):
 with b
 p=Pair{second=b.slot first=a}
 a uint=count
 k=s.len
 _=k
 p.first.value=s
 assert(a==7)
Peer.route(a *Slot,s str):
 p=Pair{a slot}
 a uint=count
 p.first.value=s
 assert(a==7)
client(peer *Peer) uses alloc:
 text=str.repeat("new",1)
 local=Slot{}
 route(&local,peer,text.as_str())
 assert(local.value=="new")
 peer.route(&local,text.as_str())
 assert(local.value=="new")
main() uses alloc:
 other=Slot{"keep"}
 peer=Peer{&other 7}
 client(&peer)
 assert(peer.slot.value=="keep")
"""),
    Case("compose_record_implicit_address", "cap", "check", "err:E122",
         """struct Holder: n uint
read(h *Holder) *uint:
 with h
 cp=&n
 cp
bad() *uint:
 h=Holder{3}
 read(&h)
""", selfhost_strict=True),
    _run("record_paths_direct", _RECORD.replace("p.set(s)", "p.first.value=s")
         .replace("p.copy()", "p.first.value=p.second.value")),
    *[Case("compose_record_paths_" + label, "cap", "check", "err:E122",
           _RECORD_STORE.replace("p.set(s)", body) + """check_pair(dst *Slot) uses alloc:
 b=str.repeat("seen",1)
 inner=Slot{}
 store(&inner,dst,b.as_str())
""", selfhost_strict=True)
      for label, body in [
          ("sibling", "p.second.value=s"),
          ("rebind_scalars", "p.first=b\n n=s.len\n _=n\n p.first.value=s"),
          ("rebind", "p.first=b\n p.set(s)"),
          ("conditional", "if s!=\"\" { p.first=b }\n p.set(s)"),
      ]],
    _run("match_record_and_block", """struct Entry: x uint
pick(d uint) Entry: match d { 0: .{x=7}, _: .{x=1} }
main():
 x=0
 match pick(0).x { 7: {x=pick(1).x;}, _: {} }
 assert(x==1)
"""),
    Case("compose_match_record_no_context", "cap", "check", "err:E116",
         """update(d uint):
 x=1
 match d { 0: .{x=7} }
 _=x
bad() uint: .{n=.{x=7}}
""", min_count=2, must_contain=("struct literal",), selfhost_strict=True),
    Case("compose_record_fields", "cap", "check", "err:E115",
         """struct Box<T>: value T
bad(raw uint):
 _=Box<uint>{valu=1}
 _=Box<uint>{=raw}
 _=Box<uint>{1 2}
""", min_count=3, must_contain=("Box<uint>", "no field 'valu'", "no field 'raw'", "too many fields"), selfhost_strict=True),
    _run("late_owners", _late_owners(40)),
    _run("late_returns", _late_returns(24)),
    Case("compose_late_depth", "cap", "check", "err:E020", _late_returns(64, " T"), selfhost_strict=True),
    Case("compose_long_name", "cap", "check", "pass", _specialization(4093), selfhost_strict=True),
    Case("compose_name_compact", "cap", "check", "pass", _specialization(4096), selfhost_strict=True),
    Case("compose_long_generic_enum", "cap", "check", "pass", _long_generic_enum(4200), selfhost_strict=True),
    Case("compose_long_type_arg", "cap", "check", "pass", _long_type_argument(4200), selfhost_strict=True),
    Case("compose_long_generic_fn", "cap", "check", "pass", _long_generic_function(4200), selfhost_strict=True),
    Case("compose_long_generic_method", "cap", "check", "pass", _long_generic_method(4200), selfhost_strict=True),
    Case("compose_long_nested_generic", "cap", "check", "pass", _long_nested_generic(4200), selfhost_strict=True),
    Case("compose_compact_name_collision", "cap", "check", "err:E020", _compact_name_collision(),
         must_contain=("generic specialization name fingerprint collision",), selfhost_strict=True),
    Case("compose_compact_fn_collision", "cap", "check", "err:E020", _compact_fn_collision(),
         must_contain=("generic specialization name fingerprint collision",), selfhost_strict=True),
    Case("compose_compact_ownedfn_collision", "cap", "check", "err:E020", _compact_ownedfn_collision(),
         must_contain=("generic specialization name fingerprint collision",), selfhost_strict=True),
    Case("compose_compact_method_collision", "cap", "check", "err:E020", _compact_method_collision(),
         must_contain=("generic specialization name fingerprint collision",), selfhost_strict=True),
    Case("compose_compact_enum_method_forward", "cap", "check", "err:E020",
         _compact_enum_method_case(("short", "long")),
         must_contain=("generic specialization name fingerprint collision",), selfhost_strict=True),
    Case("compose_compact_enum_method_reverse", "cap", "check", "err:E020",
         _compact_enum_method_case(("long", "short")),
         must_contain=("generic specialization name fingerprint collision",), selfhost_strict=True),
    Case("compose_compact_enum_method_reuse", "cap", "check", "pass",
         _compact_enum_method_case(("long", "long")), selfhost_strict=True),
    _run("late_callback", """mut result=0
struct Item: x uint
struct Receipt<T>: val T
nop(): _=0
mark(): nop()
make<T>(): build(mark)
build<U>(f fn() U) { _=f(); Item{17} }
read<T>(f fn() T): f().x
apply<T>(f Fn() T): f().x
Receipt<T>.close() uses state:
 value=make<T>()
 result+=read(make<T>)+read(|| make<T>())+apply(|| value)
main() uses state:
 if true: r=Receipt<uint>{3}
 assert(result==51)
"""),
    Case("compose_late_global", "cap", "check", "err:E105", _LATE_GLOBAL,
         must_contain=("cached", "io"), selfhost_strict=True),
    Case("compose_late_pure", "cap", "check", "pass",
         _LATE_GLOBAL.replace(' uses io: puts("done")', ': _=n'), selfhost_strict=True),
    _run("late_iface", _LATE_IFACE),
    Case("compose_late_iface_missing", "cap", "check", "err:E116",
         _LATE_IFACE.replace("RatePer.weight", "RatePer.other"),
         must_contain=(":9:15: error[E116]: type 'RatePer' does not implement interface 'Rate': missing method 'weight'",), selfhost_strict=True),
    Case("compose_late_error", "cap", "check", "err:E104", """struct Box<T>: n T
gate<T>(x T) uint!bad { x!=0 else other; 2 }
Box<T>.close(): _=gate(n) !bad: 0
main(): if true: a=Box<uint>{4}
""", must_contain=("other",), selfhost_strict=True),
    Case("compose_late_void", "cap", "check", "err:E116", """struct Box<T>: n T
finish<T>(x T): return
Box<T>.close(): item=finish(n)
main(): if true: a=Box<uint>{4}
""", selfhost_strict=True),
    _run("forward_unpack", """struct Row: n uint
row() { a,_=source(); a }
source(): (Row{19},true)
read<T>(v T): v.n
project<T>(f fn() T): f().n
main(): assert(read(row())+project(row)==38)
"""),
    _run("offer_totals", """struct Price<T>: cents T
enum Offer<T>: Missing, Unit(T), Lot(price T,qty uint)
cost(item Offer<Price<uint>>) ?uint:
 match item:
  Missing: none
  Unit(p): p.cents
  Lot(p,n): p.cents*n
invoice(items const []Offer<Price<uint>>) (uint,uint):
 count=0
 total=0
 for item in items:
  n=cost(item) else continue
  count++
  total+=n
 (count,total)
main():
 a=Offer.Unit(Price<uint>{0})
 b=Offer<Price<uint>>.Missing
 c=Offer.Lot(Price<uint>{7},5)
 d=Offer.Unit(Price<uint>{6})
 items=[a,b,c,d]
 count,total=invoice(items)
 assert(count==3&&total==41)
 used,due=invoice(items[1..3])
 assert(used==1&&due==35)
"""),
    _run("reading_rules", """const DATA uint[_]=[0,2,5,7]
iface Rule:
 adjust(x uint) ?uint
struct Above: floor uint
Above.adjust(x uint) ?uint:
 if x<floor: return none
 x-floor
struct Even: factor uint
Even.adjust(x uint) ?uint:
 if x%2!=0: return none
 x*factor
score(xs const []uint,r Rule,f Fn(uint) uint) uint:
 total=0
 for x in xs:
  y=r.adjust(x) else continue
  total+=f(y)
 total
main():
 a=Above{2}
 b=Even{4}
 calls=0
 weight=3
 points Fn(uint) uint=|n| { calls++; n*weight+1 }
 assert(score(DATA,&a,points)==27&&calls==3)
 assert(score(DATA,&b,points)==26&&calls==5)
 assert(score(DATA[..0],&a,points)==0&&calls==5)
"""),
    _run("frame_price", """const DATA byte[_]=[2,4,5]
enum Frame: Empty, Single(byte), Pair(byte,byte)
decode(s const []byte) Frame!short|bad:
 n=s?[0] else short
 n<=2 else bad
 s.len>(n as uint) else short
 if n==0: return Frame.Empty
 if n==1: return Frame.Single(s[1])
 Frame.Pair(s[1],s[2])
iface Rate:
 price(v Frame) uint
struct Cost: unit uint
Cost.price(v Frame) uint:
 match v:
  Empty: 0
  Single(x): unit*(x as uint)
  Pair(x,y): unit*((x as uint)+(y as uint))
quote(s const []byte,r Rate) uint!short|bad:
 v=decode(s)?
 r.price(v)
bill(s const []byte,r Rate) uint: quote(s,r) catch { short: 91 bad: 92 }
main():
 c=Cost{3}
 assert(bill(DATA,&c)==27)
 assert(bill(DATA[..2],&c)==91)
 assert(bill(DATA[1..],&c)==92)
 one byte[2]=[1,8]
 assert(bill(one,&c)==24)
 assert(bill(one[..0],&c)==91)
 one[0]=0
 assert(bill(one,&c)==0)
"""),
    _run("record_projection", """struct Row<T>: amount T,code uint
struct Box<T>: item T
lookup<T>(xs const []T,i uint) T!missing:
 return xs?[i] else missing
project<T>(xs const []T,i uint,f Fn(T) uint) uint!missing:
 f(lookup(xs,i)?)
main():
 a=Box<Row<uint>>{Row<uint>{4,2}}
 b=Box<Row<uint>>{Row<uint>{9,7}}
 rows=[a,b]
 calls=0
 digits Fn(Box<Row<uint>>) uint=|x| { calls++; x.item.amount*10+x.item.code }
 first=project(rows,0,digits) !missing: 0
 assert(first==42&&calls==1)
 absent=project(rows,2,digits) !missing: 101
 assert(absent==101&&calls==1)
 last=project(rows[1..],0,digits) !missing: 0
 assert(last==97&&calls==2)
"""),
    _run("event_delivery", """enum Step<T>: Skip, Emit(T), Repeat(T)
struct Batch<T>: first,last T
iface Sink:
 add(x uint)
struct Tape: value uint
Tape.add(x uint): value=value*10+x
deliver<T>(batch Batch<Step<T>>,sink Sink,f Fn(T) uint):
 for step in [batch.first,batch.last]:
  match step:
   Skip: continue
   Emit(x): sink.add(f(x))
   Repeat(x):
    y=f(x)
    sink.add(y)
    sink.add(y)
main():
 a=Batch<Step<uint>>{Step.Emit(1),Step.Repeat(4)}
 b=Batch<Step<uint>>{Step.Skip(),Step.Emit(0)}
 tape=Tape{0}
 calls=0
 shift Fn(uint) uint=|x| { calls++; x+1 }
 deliver(a,&tape,shift)
 assert(tape.value==255&&calls==2)
 deliver(b,&tape,shift)
 assert(tape.value==2551&&calls==3)
"""),
]


def _format_view(name, code, reject=False):
    return Case("compose_format_" + name, "temporal", "check", "err:E122" if reject else "pass",
                code, must_contain=("may retain formatted argument",) if reject else (),
                selfhost_strict=True)


_FORMAT_CALL = 'main() uses alloc state: show(f"n={42}")\n'
_CAPTURE = """mut address=0
capture(s str) uses state: trust { address=s.ptr as uint }
"""
_RELAY = _CAPTURE + """relay(s str="hint") uses state: forward(s)
forward(s str) uses state: capture(s)
"""

CASES += [
    _format_view("web_wrapper", """import std/web
_message(msg str): web.set_text(web.by_id("hint"),msg)
main() uses io alloc: _message(f"n={42}")
"""),
    # Both calls to the same target must survive call graph deduplication.
    *(_format_view("mixed_" + order, _CAPTURE + "show(msg str) uses state { " + calls + " }\n" + _FORMAT_CALL, True)
      for order, calls in (("literal_first", 'capture("hint"); capture(msg)'),
                           ("literal_last", 'capture(msg); capture("hint")'))),
    _format_view("named_literal", _RELAY + 'show(msg str) uses state { relay(s="hint"); _=msg.len }\n' + _FORMAT_CALL),
    _format_view("callback", _RELAY + 'show(msg str) uses state { relay("hint"); cb=relay; cb(msg) }\n' + _FORMAT_CALL, True),
    # Literal calls still contribute ordinary effects.
    Case("compose_format_literal_io", "cap", "check", "err:E105", """main() uses alloc: _show(f"n={42}")
_show(msg str) { _log("hint"); _=msg.len }
_log(s str): puts(s)
""", must_contain=("function 'main' performs undeclared effect(s): io",), selfhost_strict=True),
    Case("compose_format_literal_mem", "cap", "check", "err:E105", """mut count=0
main(): _record("hint")
_record(s str): count+=s.len
""", must_contain=("function 'main' performs undeclared effect(s): state",), selfhost_strict=True),
    _run("format_view_cleanup", _TRACE + """struct Text: data str.Buf, done Leaf
Text.view() str: data.as_str()
make() Text uses alloc: Text{str.repeat("ok",2),Leaf{7}}
lookup(key str) uint uses state { assert(count==0); key.len }
show(msg str) uint uses state:
 id=lookup("hint")
 assert(msg=="okok")
 id+msg.len
main() uses alloc state:
 n=show(make().view())
 assert(n==8 && trace==7 && count==1)
"""),
]
