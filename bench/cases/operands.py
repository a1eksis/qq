"""Operator checks for scalars, byte views and aggregate values."""

from . import ALL_RT_INTERP_PROFILES, Case


def _reject(name, hint, count, code):
    return Case("operands_" + name, "arith", "check", "err:E116", code,
                min_count=count, must_contain=(hint,), selfhost_strict=True)


CASES = [
    _reject("optional_payloads", "optional equality requires", 8, """import std/cell
struct Owner: n uint
Owner.close(): n=0
struct Wrap: value ?Owner
enum Kind:
 absent
 present(n uint)
owner(a ?Owner,b Owner) bool: a==b
owners(a,b ?Owner) bool: a!=b
wrapper(a,b Wrap) bool: a==b
cell_value(a ?cell.Cell<uint>,b cell.Cell<uint>) bool: b==a
variant(a ?Kind,b Kind) bool: a==b
width(a ?byte,b uint) bool: b==a
sign(a ?int,b uint) bool: a==b
depth(a ? ?uint,b uint) bool: a==b
"""),
    Case("operands_repair_hints", "arith", "check", "err:E116", """import std/str
join(a str.Buf,b str) uses alloc: _=a+b
order(x ?uint) bool: x<1
add(x ?uint) uint: x+1
logical(x ?bool) bool: x&&true
absent(x ?uint) bool: x<none
""", min_count=5, must_contain=('f"{a}{b}"', "str.Buf", "(opt ?? fallback)", "== none"),
         must_not_contain_re="require (numeric|scalar) operands", selfhost_strict=True),
    _reject("records", "cannot compare aggregates", 3, """struct S: x,y uint
mixed() bool: S{1,2}==1
chain(a,b,c S) bool: a<b<c
"""),
    _reject("operators", "require numeric operands", 8, """struct S: n uint
offset(a S): _=1+a
bits(a,b S): _=a|b
step(a S): a++
update(a,b S): a+=b
callback(f fn()): _=~f
skip(): return
empty(): _=skip()+skip()
negate(a S): _=!a
either(a S): _=false || a
"""),
    _reject("indirect", "cannot compare aggregates", 2, """iface I: get() uint
objects(a,b I) bool: a==b
closures(a,b Fn() uint) bool: a!=b
"""),
    _reject("containers", "cannot compare aggregates", 6, """import mem; import cell
mixed() bool: [1,2]==1
pair() bool: (1,2)==1
member(a,b byte[2]) bool: a in b
vecs(a,b Vec<uint>) bool uses alloc: a==b
uninits(a,b mem.Uninit<uint>) bool: a==b
cells(a,b cell.Cell<uint>) bool: a==b
"""),
    _reject("tagged", "cannot compare aggregates", 3, """enum E:
 A
 B(x uint)
mixed() bool: E.B(1)==1
values(a,b E) bool: a==b
unit(a E) bool: a in E.A
"""),
    _reject("pointers", "compatible scalar", 5, """address(x uint) bool: &x==1
reverse(p *uint) bool: 1!=p
element(p *uint,q *byte) bool: p==q
chain(p *uint) bool: p==p==1
member(p *uint) bool: p in p,1
"""),
    _reject("offsets", "pointer offset", 2, """struct Off: n uint
record(p *byte,d Off) uses mem: _=p+d
flag(p *byte) uses mem: _=p-true
"""),
    _reject("subtraction", "cannot subtract a pointer from a non-pointer", 1, """reverse(p *byte) uses mem: _=1-p
"""),
    _reject("scalars", "compatible scalar", 5, """enum A: first last
enum B: first last
distinct() bool: A.first==B.first
number() bool: A.first==0
flag() bool: true in 1
skip(): return
empty() bool: skip()==skip()
callback(f fn(uint) uint) bool: f==0
"""),
    Case("operands_array_repeat_e010", "cap", "check", "err:E010", """f(n uint):
 buf = [byte(0); 32]
 pair = ([byte(1); n], 2)
""", min_count=2, must_contain=("buf byte[32]", "vec.filled<T>(n, value)"),
         must_not_contain_re=r"\b(?:expected|unexpected)\b", selfhost_strict=True),
    Case("operands_bool_words_e010", "cap", "check", "err:E010", """f(a,b bool) bool:
 if a and not b:
  return true
 elif (a or b):
  return false
 return not b
inline(x,y bool) bool: x and y or not x
explicit(x bool) bool: return not x
group(x,y bool) bool: x or (y)
range_ok(x bool,req uint) bool: x and req<5 or req>=9
""", min_count=7, must_contain=("use '&&' for 'and', '||' for 'or' and '!' for 'not'",),
         must_not_contain_re=r"\b(?:expected|unexpected)\b", selfhost_strict=True),
    Case("operands_values", "arith", "run", "pass", """enum State: off on
struct S: x,y uint
step(n uint) uint: n+1
pick(and,or,not bool) bool: if not: and else: or
keep(not bool) bool: not and(x bool) bool req x
: x
base() bool: true or bool=false
main():
 assert(keep(and(true)) && base() && !or)
 and, or, not = (true,false,true)
 assert(pick(and or not))
 x=1; y=1; p=&x; q const *uint=p
 assert(p==q && p!=&y && (q in &y,p))
 s=State.on
 assert(State.off!=s && State.off<=s<=State.on && (s in State.off,State.on))
 cb fn(uint) uint=step
 assert(cb==step && (true in false,true))
 opt ?S=S{1,2}
 assert(opt!=none && none!=opt)
 assert(S{1,2}==S{1,2} && S{1,2}!=S{1,3})
 assert([1,2]==[1,2] && [1,2]!=[1,3])
 t1 (uint,uint)=(1,2); t2 (uint,uint)=(1,3)
 assert(t1==(1,2) && t1!=t2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
]
