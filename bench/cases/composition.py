"""Ordinary programs combining generics, dispatch, callbacks and error paths."""

from . import ALL_RT_INTERP_PROFILES, Case


def _run(name, code):
    return Case("compose_" + name, "cap", "run", "pass", code,
                profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True)


CASES = [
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
