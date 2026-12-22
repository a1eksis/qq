"""Replacement cleanup runs on the old projected value after a successful RHS."""
from . import Case, ALL_RT_INTERP_PROFILES
from .destruction import _TRACE

_BASE = _TRACE + """struct Pair: a,b Leaf
struct Box: pad Leaf, inner Pair
"""

_INDEX = _TRACE + """index(ok bool) uint!bad uses state { record(9); ok else bad; 1 }
value(ok bool) uint!bad uses state { record(7); ok else bad; 4 }
consume(y Leaf) uint uses state: y.n
close(p *Leaf) uint uses state { p.close(); 1 }
struct Cell: v ?uint
target(p *Cell) *Cell uses state { record(9); p }
"""

# Fresh owners at 64, 65 and 129. Replace at 128 before dropping the first and last slots.
_WIDE_UNPACK = (
    " " + "_," * 63 + "a,b," + "_," * 62 + "old,c,n,_=(\n"
    + "  Leaf{6}," + "0," * 62 + "Leaf{2},Leaf{3},\n"
    + "  " + "0," * 62 + "Leaf{4},Leaf{5},small,Leaf{7})\n"
)

CASES = [
    Case(
        "replacement_drop_generic", "temporal", "run", "pass", _TRACE + """set<T>(p *?T, x ?T) uses state:
 drop_val(p)
 *p=x
main() uses state:
 if true:
  v ?Leaf=Leaf{1}
  set(&v,Leaf{2})
  set(&v,none)
  set(&v,Leaf{3})
  assert(trace==12 && count==2)
 assert(trace==123 && count==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "replacement_drop_conditional", "temporal", "check", "err:E123", _TRACE + """set(p *?Leaf, c bool) uses state:
 if c: drop_val(p)
 *p=Leaf{2}
""", selfhost_strict=True,
    ),
    Case(
        "tuple_unpack_wide_cleanup", "temporal", "run", "pass",
        _TRACE + """run() uses state:
 old=Leaf{1}
 small byte=255
 n uint=8192
""" + _WIDE_UNPACK + """ assert(n==255 && trace==167)
main() uses state:
 run()
 assert(trace==1675324 && count==7)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3b_index_before_rhs", "temporal", "run", "pass",
        _INDEX + """struct Item: x Leaf
struct Slot: y ?Leaf
check(want uint) uses state { assert(trace==want); trace=0 }
mut total=1
mut step=0
counter(ok bool) *uint!bad uses state { record(6); ok else bad; &total }
bump() uint uses state { record(7); step=4; 3 }
update(ok bool) !bad uses state: *counter(ok)?+=bump()
replace(i,v bool) !bad uses state:
 a=[Leaf{1},Leaf{2}]; a[index(i)?]=Leaf{value(v)?}
move(ok bool) !bad uses state:
 a=[Item{Leaf{1}},Item{Leaf{2}}]; y=Leaf{3}
 a[index(ok)?].x=y
put(p *Leaf,ok bool) !bad uses state:
 a=[1,2]; a[close(p)]=value(ok)?
run() !bad uses state:
 a=[1,2]; a[index(true)?]+=value(true)?
 record(a[1]); check(976)
 b=[Cell{},Cell{}]
 b[index(true)?].v??=value(true)?
 b[index(true)?].v??=value(true)?
 record(b[1].v ?? 8); check(9794)
 c=Cell{}
 target(&c).v??=value(true)?
 target(&c).v=(c.v ?? 0)+value(true)?
 record(c.v ?? 8); check(97978)
 update(false) !bad: record(8)
 update(true)?
 assert(step==4)
 record(total); check(68674)
 if true:
  x=[Slot{},Slot{Leaf{2}}]; y=Leaf{3}; x[index(true)?].y??=y
 check(932)
 if true:
  x=[Slot{},Slot{}]; y=Leaf{3}; x[index(true)?].y??=y
 check(93)
 l=1; h=2; p=[&l,&h]
 *p[index(true)?]=value(true)?
 record(h); check(974)
 y=Leaf{3}; a[if y.n==3: 1 else: 0]=consume(y)
 record(a[1]); check(33)
main() uses state:
 replace(true,true) !bad: record(8)
 check(97241)
 replace(false,true) !bad: record(8)
 check(9218)
 replace(true,false) !bad: record(8)
 check(97218)
 move(false) !bad: record(8)
 check(93218)
 move(true) !bad: record(8)
 check(9231)
 if true:
  x=Leaf{1}; put(&x,false) !bad: record(8)
 check(178)
 run() !bad: assert(false)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3b_index_move_before_rhs", "temporal", "check", "err:E123",
        _INDEX + """slot(p *uint,y Leaf) *uint uses state: p
f() uses state { a=[1,2]; y=Leaf{1}; a[consume(y)]=y.n }
g() uses state { n=0; y=Leaf{1}; *slot(&n,y)=y.n }
""", min_count=2, selfhost_strict=True,
    ),
    Case(
        "m3b_index_lazy_close", "temporal", "check", "err:E123",
        _INDEX + """put(p *Leaf) uses state { a=[Cell{},Cell{2}]; a[1].v??=close(p) }
place(p *Leaf) uses state { c=Cell{1}; target(&c).v??=close(p) }
f() uses state { y=Leaf{1}; put(&y) }
g() uses state { y=Leaf{1}; place(&y) }
""", min_count=2, selfhost_strict=True,
    ),
    Case(
        "m3b_index_conditional_close", "temporal", "check", "err:E123",
        _INDEX + """put(p *Leaf,ok bool) !bad uses state:
 a=[1,2]; a[index(ok)?]=close(p)
f() uses state { y=Leaf{1}; put(&y,false) !bad: record(8) }
""", selfhost_strict=True,
    ),
    Case(
        "m3b_replace_projection", "temporal", "run", "pass",
        _BASE + """mut calls=0
one() uint uses state { calls++; 1 }
make() Leaf uses state { record(7); Leaf{4} }
mk(ok bool) Leaf!bad uses state { record(7); ok else bad; Leaf{4} }
set(x Box,ok bool) !bad uses state: x.inner.b=mk(ok)?
check(want,n uint) uses state { assert(trace==want && count==n); trace=0; count=0 }
main() uses state:
 set(Box{Leaf{1} Pair{Leaf{2} Leaf{3}}},false) !bad: record(9)
 check(73219,5)
 set(Box{Leaf{1} Pair{Leaf{2} Leaf{3}}},true) !bad: record(9)
 check(73421,5)
 if true:
  x=[Leaf{1},Leaf{2}]; defer drop_val(&x); x[one()]=make()
 check(7241,4); assert(calls==1)
 if true:
  x=[Pair{Leaf{1} Leaf{2}},Pair{Leaf{3} Leaf{5}}]
  y=Leaf{4}; x[1].b=y
 check(54321,5)
 if true:
  x=Leaf{1}; p=&x; defer p.close(); *p=make()
 check(714,3)
 if true:
  x=Leaf{1}; use p=&x; *p=make()
 check(714,3)
 if true:
  x=Pair{Leaf{1} Leaf{2}}; p=&x; p.b=make()
 check(7241,4)
 if true:
  x=Pair{Leaf{1} Leaf{2}}; p *Leaf=&x.b; *p=make()
 check(7241,4)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3b_replace_first_write", "temporal", "run", "pass",
        """mut calls=0
struct Leaf: n uint
Leaf.close() uses state: calls++
struct Pair: a,b Leaf
struct Box: a Pair
main() uses state:
 if true:
  x Box; x.a.b=Leaf{4}; assert(calls==0)
 calls=0
 if true:
  x Leaf[2]; x[1]=Leaf{4}; assert(calls==0)
 calls=0
 if true:
  x Leaf; p=&x; *p=Leaf{4}; assert(calls==0)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3b_branch_initializer", "temporal", "run", "pass",
        _TRACE + """struct Row: head uint, item Leaf, tail uint
row(n uint) Row: Row{n+10,Leaf{n},n+20}
digit(p *Row) uint:
 n=p.item.n
 assert(p.head==n+10 && p.tail==n+20)
 n
get(n uint) Row!bad { n!=2 else bad; row(5) }
struct Point: x,y,z uint
trial(n uint) uint!bad uses state:
 p=match n { 0: Point{9,8,7} }
 assert(p.x+p.y+p.z==(if n==0: 24 else: 0))
 a=if n==0: row(1) else: row(2)
 b Row=match n { 0: row(3), 1: return 7, _: get(n)? }
 use c=trust { if n==3: row(6) else: row(7) }
 100*digit(&a)+10*digit(&b)+digit(&c)
main() uses state io:
 x=trial(0) !bad: 0
 y=trial(1) !bad: 0
 z=trial(2) !bad: 99
 w=trial(3) !bad: 0
 assert(x==137 && y==7 && z==99 && w==256)
 assert(trace==73122652 && count==8)
 print_u(trace)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m3b_replace_projection_effect", "cap", "check", "err:E105",
        _BASE + "put(x Box) Box { x.inner.b=Leaf{3}; x }\n", selfhost_strict=True,
    ),
    Case(
        "m3b_replace_projection_self", "temporal", "check", "err:E123",
        _BASE + "put(x Box) uses state: x.inner.b=x.inner.b\n", selfhost_strict=True,
    ),
]
