from . import Case, ALL_RT_INTERP_PROFILES, NAT_O3_PROFILES
from .fields import deep_field, deep_types

_BRANCH_FORMS = """choose_stmt(value uint) uint:
 if value==0:
  return 2
 elif value==1:
  return 5
 9
choose_expr(value uint) uint:
 x = if value==0: 2 elif value==1: 5 else: 9
 x
"""

CASES = [
    Case(
        "else_if_diagnostic", "cap", "check", "err:E010",
        _BRANCH_FORMS.replace("elif", "else if"),
        min_count=2, selfhost_strict=True,
        must_contain=(
            ":4:7: error[E010]: write 'elif' for this branch",
            ":8:26: error[E010]: write 'elif' for this branch",
        ),
        must_not_contain_re=r"(?s)(?:error\[E010\].*?){3}",
    ),
    Case(
        "branch_diagnostic_repairs", "cap", "run", "pass",
        _BRANCH_FORMS + """choose_nested(value uint) uint:
 if value==0:
  return 2
 else:
  if value==1: return 5
  return 9
guarded(value bool) uint:
 if true: value else return 9
 7
main():
 for x,e in [2,5,9]:
  assert(choose_stmt(x)==e && choose_expr(x)==e && choose_nested(x)==e)
 assert(guarded(true)==7 && guarded(false)==9)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    # LF at byte 255 refills the lexer. Losing the dedent silently skips n+=2.
    Case(
        "lexer_refill_dedent", "cap", "run", "pass",
        "main():\n n=1\n if false:\n  n=2 //".ljust(254, "-") + "\n n+=2\n assert(n==3)\n",
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "while_short_circuit_order", "arith", "run", "pass",
        """tick(p *uint) bool { *p+=1; true }
gate(i,stop uint) ?bool: if i==stop: none else: true
count(n,stop uint,p *uint) ?uint:
 i=0
 while i<n && tick(p) && gate(i,stop)?:
  i++
 i
main():
 sizes=[0,1,2,3,31,32,33,64]
 for n in sizes:
  a=0; b=0; i=0
  while tick(&a) && (i<n && (i%2==0 || tick(&b))):
   i++
   if i%3==1: continue
  assert(i==n && a==n+1 && b==n/2)
  before=0
  value=count(n,n,&before) ?? 999
  assert(value==n && before==n)
  if n>0:
   until=0
   v=count(n,n/2,&until) ?? 999
   assert(v==999 && until==n/2+1)
""", profiles=ALL_RT_INTERP_PROFILES + NAT_O3_PROFILES, selfhost_strict=True,
    ),
    Case(
        "assigned_multiline_value", "cap", "run", "pass",
        """shade(d uint) uint:
 c =
  if d<58*58: 1
  elif d<45000: 2
  else: 3
 c
braced(d uint) uint {
 color uint = // Keep the branch chain in the assignment.
  if d==0: return 7
  elif d==1: 5
  else: 3
 color
}
missing() uint!miss: fail miss
main():
 x uint =
  shade(58*58)
 if x==2: x =
  if x==2:
   y,_ :=
    (shade(0),0)
   y+shade(45000)
  else: 0
 else: x=5
 assert(x==4)
 assert(braced(0)==7 && braced(1)==5 && braced(2)==3)
 _=missing() catch {miss: x=
  9}
 assert(x==9)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "assigned_multiline_recovery", "cap", "check", "err:E016",
        """bad():
 a =
 b =
  1
  2
 c=3
empty() {
 x =
 ; y =
}
""", min_count=4, selfhost_strict=True,
        must_contain=("expected indented expression", "expected only one indented expression"),
    ),
    Case(
        "colon_statement_block", "cap", "check", "err:E017",
        """inc(x uint) uint: { return x+1 }
add(x uint) uint: { y=x; y+=2; y }
step(x uint) uint: { y=x+1; return y }
main():
 i=1
 _=if i==1: { i++; i } else { 0 }
""", min_count=4, must_contain=("remove `:` before `{ ... }`",), selfhost_strict=True,
    ),
    Case(
        "colon_literal_or_arm", "cap", "run", "pass",
        """struct Config: req,ens uint
struct Box<T>: v T
struct Pair: nested Box<Box<uint>>, n uint
make(x Box<Box<uint>>,n uint) Pair: .{nested=x as Box<Box<uint>>=n}
cfg(x ?uint) Config: .{req=if n:=x: n else: 0; ens=1}
pick(b bool) Config: if b: .{} else: .{3,4}
arm(d uint) Config: match d { 0: .{req=2}, _: { v=d; v++; Config{v 0} } }
names(use,with uint,t bool) Config: if t: .{with use} else: .{use ens=with}
value_arm(with,n uint,t bool) Config: return match t { true: .{with,n}, false: .{n,with} }
stmt_arm(s Config,t bool): match t { true: {with s}, false: {use x=1} }
scoped(s Config,t bool) uint: match t { true: {with s
 req} false: {use x=1
 x} }
cell(with uint[2][2],s Config) uint { with [s][0]; with[req][0] }
miss() uint!bad: fail bad
main():
 n=0
 for i..3: {
  if i==0: { n++ } elif i==1:{ n*=2 } else: { n+=4 }
 }
 while n>0: { n--; break }
 assert(n==5)
 assert(names(2,5,true).ens==2 && names(2,5,false).ens==5)
 assert(scoped(Config{5,0},true)==5 && scoped(Config{},false)==1)
 assert(value_arm(3,7,true).req==3 && cell([[1,2],[7,8]],Config{1,0})==7)
 assert(cfg(7).req==7 && cfg(none).ens==1)
 assert(make(Box<Box<uint>>{Box<uint>{7}},2).n==2)
 assert(pick(true).req==0 && pick(false).ens==4)
 assert(arm(0).req==2 && arm(3).req==4)
 assert((miss() catch { bad: { 3 } })==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "explicit_record_prefix", "cap", "run", "pass",
        """struct P: n uint
struct Pair<T>: a,b T
enum Choice: Low, High
make(n uint) P: .{=n}
digits(a,b,c P) uint: 100*a.n+10*b.n+c.n
read(v ?P) ?uint: v?.n
miss() P!bad: fail bad
pick(n uint,b bool,p P) uint: if b: p.n else: n
main():
 ps P[3]=[.{1} .{n=2} .{}]
 pair=Pair<P>{make(3) .{4}}
 assert(digits(.{5} .{6} .{7})==567)
 assert(digits(ps[0] as P .{3},pair.b)==134)
 assert(digits(P{2} .{4} ps[2])==240)
 assert((read(.{8}) ?? 0)==8 && pair.a .n==3)
 a=false; b=false
 assert(pick(1 !a|b .{9})==9)
 p=miss() catch { bad: .{10} }
 q=miss() !bad: .{11}
 side Choice=.Low
 assert(side==.Low && p.n+q.n==21)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "explicit_record_prefix_spacing", "cap", "check", "err:E011",
        """struct P: n uint
get(p P) uint: p.n
bad(p P,o ?P):
 _=get(. {1})
 _=get(p.{2})
 _=get(o?.{3})
 _=get(p . {4})
""", min_count=4, must_contain=("expected enum variant", "expected field or method name"),
        selfhost_strict=True,
    ),
    Case(
        "a64_branch_join", "spatial", "run", "pass",
        """struct Pair: x,y uint
struct Box: tag uint, p Pair
pick(a,b *Box, c bool) uint:
 p=&a.p
 if c: p=&b.p
 _=p // Keep a removable move at the join before the paired load.
 p.x+p.y
shade(d uint) uint:
 c=if d<58*58: 1 elif d<45000: 2 else: 3
 c
main():
 assert(shade(0)+shade(0)==2)
 a=Box{0,Pair{3,5}}
 b=Box{0,Pair{8,13}}
 assert(pick(&a,&b,true)==21)
 assert(pick(&a,&b,false)==8)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "loop_header_progress", "arith", "run", "pass",
        """width(i uint) ?uint: if i==1: none else: 2
row(i uint) ?str: if i==1: none else: "ab"
main():
 n=0; s=0; done=0
 for i..3:
  n++
  if n>3: break
  defer done++
  for j..(width(i) else continue): s=s*10+1+i*2+j
 assert(n==3 && done==3 && s==1256)
 n=0; s=0
 for i,c in "abc":
  n++
  if n>3: break
  for j in (width(i) else continue)..=4:
   if j==3: continue
   s=s*10+i*2+j
 assert(n==3 && s==2468)
 n=0; s=0
 for i..=2:
  n++
  if n>3: break
  for c in (row(i) else continue):
   if c=='b': break
   s=s*10+i+1
 assert(n==3 && s==13)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "loop_header_transfers", "arith", "run", "pass",
        """gate(i uint) ?bool: if i==1: none else: true
main():
 n=0; s=0; done=0
 for i..3:
  n++
  if n>3: break
  defer done++
  for j,c in "abc" if (gate(j) else continue): s=s*10+j+1
  s+=10
 assert(n==3 && done==3 && s==111)
 for i..3:
  while (gate(i) else break): break
  s++
 assert(s==112)
 n=0; s=0; done=0
 for i..3:
  n++
  if n>3: break
  defer done++
  for j..=1 if (gate(j) else continue): s=s*10+i+1
  s+=10
 assert(n==3 && done==3 && s==123)
 for i..3:
  for j in 0..2 if (gate(j) else break): s++
  s+=10
 assert(s==124)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case("guard_exit_scope", "arith", "check", "err:E119", """f(ok bool):
 ok else break
g(ok bool):
 ok else continue
""", must_contain=("'break' requires an enclosing loop", "'continue' requires an enclosing loop"), selfhost_strict=True),
    Case("guard_defer_exit", "arith", "check", "err:E116", """f(ok bool):
 for i..2:
  defer: ok else continue
  defer: break
""", must_contain=("'break' cannot exit", "'continue' cannot exit", "move the exit outside 'defer'"), selfhost_strict=True),
    Case(
        "loop_header_scope", "arith", "check", "err:E119",
        """count() ?uint: none
row() ?str: none
gate() ?bool: none
main():
 for i in (count() else continue)..2: _=i
 for i..(count() else continue): _=i
 for c in (row() else continue): _=c
 for c in "ab" if (gate() else continue): _=c
 for i..2 if (gate() else continue): _=i
 for i in 1..=2 if (gate() else break): _=i
 while (gate() else continue): break
""", min_count=7, selfhost_strict=True,
    ),
    Case(
        "method_receiver_write", "cap", "check", "err:E114",
        """struct Row: n uint
invoke(cb Fn() void): cb()
Row.change(q *Row) uses mem:
 self=q
 self++
 invoke(|| { self=q })
 invoke(|| { invoke(|| { self=self }) })
""", min_count=4, selfhost_strict=True,
        must_contain=("cannot assign to method receiver 'self'",
                      "cannot assign to immutable captured variable 'self'"),
    ),
    Case(
        "method_receiver_borrow", "cap", "check", "err:E116",
        """struct Row: n uint
invoke(cb Fn() void): cb()
change(p **Row,q *Row): *p=q
pair(p *Row) (*Row,uint): (p,1)
Row.check(q *Row):
 change(&self,q)
 self,_=pair(q)
 invoke(|| { self,_=pair(q) })
""", min_count=3, selfhost_strict=True,
        must_contain=("got 'const **Row'", "cannot assign to immutable binding 'self'"),
    ),
    Case(
        "method_receiver_pointee", "cap", "run", "pass",
        """struct Row: n uint
invoke(cb Fn() void): cb()
inc(p *Row): p.n++
read(p const **Row) uint: (*p).n
Row.bump():
 *self=Row{1}
 n++
 self.n++
 inc(self)
 invoke(|| { self.n++ })
 assert(read(&self)==5)
main():
 r=Row{}
 r.bump()
 assert(r.n==5)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "loop_binding_write", "cap", "check", "err:E114",
        """struct Row: n uint
invoke(cb Fn() void): cb()
Row.check(): for self..2 { invoke(|| { self++ }) }
f(rows []Row):
 for i,row in rows:
  i+=1
  row.n++
  invoke(|| { i=3 })
 for j..4: j=0
 vals=[0,1]
 for x in vals inv x<2 { x++; continue }
""", min_count=6, selfhost_strict=True,
        must_contain=("cannot assign to immutable captured variable 'self'",
                      "cannot assign to loop variable 'x'",
                      "cannot assign to immutable captured variable 'i'",
                      "cannot mutate through 'const' pointer or immutable target"),
    ),
    Case(
        "loop_binding_receiver", "cap", "run", "pass",
        """struct Row: n uint
value(cb Fn() uint) uint: cb()
invoke(cb Fn() void): cb()
Row.check():
 for self..2: assert(value(|| self)==self)
 assert(value(|| self.n)==8)
 self uint=3
 invoke(|| { self++ })
 assert(value(|| self)==4)
Row.change(other *Row):
 self *Row=other
 self.n=3
 n=4
main():
 row=Row{8}
 row.check()
 assert(row.n==8)
 other=Row{}
 row.change(&other)
 assert(row.n==4 && other.n==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "loop_binding_borrow", "cap", "check", "err:E116",
        """write(p *uint): *p=2
pair() (uint,uint): (1,2)
f():
 for i..2 { write(&i); i,_=pair() }
""", min_count=2, selfhost_strict=True,
    ),
    Case(
        "computed_place_write", "cap", "check", "err:E114",
        """row() uint[2]: [1,2]
f(s []uint,b bytes,t str) uses mem:
 s.ptr=s.ptr
 b.len++
 t.len=1
 row().len+=1
 p=&s.len
 *p=0
""", min_count=5, selfhost_strict=True,
    ),
    Case(
        "computed_place_address", "cap", "check", "err:E116",
        """const K uint=2
row() uint[2]: [1,2]
write(p *uint): *p=0
bind(p **uint): _=p
f(a uint[2],s []uint) uses mem:
 bind(&a.ptr)
 write(&s.len)
 write(&row().len)
 write(&K)
 write(&uint.size)
 write(&alignof(K))
""", min_count=6, must_contain=("got 'const **uint'", "got 'const *uint'"), selfhost_strict=True,
    ),
    Case(
        "computed_place_pointee", "cap", "check", "pass",
        """struct Row: ptr *uint, len,size uint
bump(p *uint): *p+=1
f(r *Row,s []uint) uses mem:
 r.len++
 bump(&r.size)
 r.ptr=s.ptr
 *s.ptr=1
 bump(&s.ptr[0])
""", selfhost_strict=True,
    ),
    Case(
        "deep_binding_write", "cap", "check", "err:E114",
        deep_types + f"""struct S70: value uint
f(rows []S0):
 for x in rows: {deep_field}=2
""", selfhost_strict=True,
    ),
    Case(
        "deep_const_address", "cap", "check", "err:E116",
        deep_types + f"""struct S70: value uint[2]
f(x const *S0) *uint: &{deep_field}[1]
""", must_contain=("const *uint",), selfhost_strict=True,
    ),
    Case(
        "packed_inline_address", "cap", "check", "err:E105",
        deep_types + f"""struct S70: value uint
packed struct Row: tag byte, r S0, slots uint[2], link *S0
deep(p *Row) *uint: &p.r{deep_field[1:]}
indexed(x *Row) *uint: &x.slots[1]
Row.implicit() *uint: &slots[0]
via_with(p *Row) *uint {{ with(p); &slots[0] }}
aligned(p *Row) *uint: &p.link{deep_field[1:]}
""", min_count=4, must_not_contain_re="function 'aligned'", selfhost_strict=True,
    ),
    Case(
        "packed_array_slice_coercion_err", "cap", "check", "err:E116",
        """struct Small: x int, y byte
struct Inner: vals int[2]
packed struct Row: tag byte, arr int[4], uarr uint[2], items Small[2], inner Inner
struct Hold: xs const []int
take_c(xs const []int) int: xs[0]
take_m(xs []uint) uint: xs[0]
take_s(xs const []Small) int: xs[0].x
c_call(p *Row) int: take_c(p.arr)
m_call(p *Row) uint: take_m(p.uarr)
s_call(p *Row) int: take_s(p.items)
nested(p *Row) int: take_c(p.inner.vals)
let_bind(p *Row) int:
 xs const []int = p.arr
 xs[0]
cast_sl(p *Row) int:
 xs = p.arr as const []int
 xs[0]
lit_sl(p *Row) int:
 h = Hold{xs=p.arr}
 h.xs[0]
exp_sl(p *Row) int:
 xs = p.arr[0..2]
 xs[0]
if_unify(p *Row, alt const []int) int:
 xs = if p.tag == 1: p.arr else: alt
 xs[0]
match_unify(p *Row, alt const []int) int:
 xs = match p.tag { 1: p.arr; _: alt }
 xs[0]
Row.self_arr() const []int: arr
via_with(p *Row) int { with(p); take_c(arr) }
""", min_count=12, must_contain=("unaligned packed struct field",), selfhost_strict=True,
    ),
    Case(
        "packed_array_align1_and_copy_ok", "cap", "check", "pass",
        """packed struct Elem: a byte, b int
struct Aligned: vals int[2]
packed struct Row: tag byte, raw byte[4], elems Elem[2], arr int[4], link *Aligned
take_b(xs const []byte) byte: xs[0]
take_e(xs const []Elem) int: xs[0].b
take_i(xs const []int) int: xs[0]
as_str(p *Row) str: p.raw
as_bytes(p *Row) const []byte: p.raw[1..3]
call_b(p *Row) byte: take_b(p.raw)
call_e(p *Row) int: take_e(p.elems)
via_ptr(p *Row) int: take_i(p.link.vals)
via_copy(p *Row) int:
 tmp = p.arr
 take_i(tmp)
direct_idx(p *Row) int: p.arr[0] + p.arr[1]
""", selfhost_strict=True,
    ),
    Case(
        "packed_atomic_address_err", "cap", "check", "err:E116",
        """struct Aligned: value uint
packed struct Row: tag byte, value uint, fields uint[2], nest Aligned
read(p *Row) uint uses sync mem: atomic_load(&p.value)
write(p *Row) uses sync mem: atomic_store(&p.fields[1],1)
add(p *Row) uint uses sync mem: atomic_add(&p.nest.value,1)
Row.sub() uint uses sync mem: atomic_sub(&value,1)
swap(p *Row) uint uses sync mem { with(p); atomic_xchg(&value,0) }
compare(p *Row) uint uses sync: trust { atomic_cas(&p.value,1,0) }
""", min_count=6, must_contain=("atomic operation requires an aligned uint",), selfhost_strict=True,
    ),
    Case(
        "packed_atomic_pointee_ok", "cap", "check", "pass",
        """struct Aligned: value uint
packed struct Row: tag byte, value uint, link *Aligned, words []uint, raw *uint
read(p *Row) uint uses sync mem:
 b=&p.tag
 *b=1
 atomic_store(&p.link.value,3)
 _=atomic_xchg(&p.words[0],5)
 _=atomic_cas(p.raw,5,8)
 v=p.value
 atomic_load(&v)
""", selfhost_strict=True,
    ),
    Case(
        "packed_method_recv_err", "cap", "check", "err:E116",
        """import std/str
struct S: x int
S.bump(): x += 1
S.get() int: x
S.id<T>(v T) T: v
enum E: A(x int), B
E.get() int:
 match self:
  .A(x): x
  .B: 0
packed struct Inner: tag byte, s S
packed struct Q: tag byte, s S, e E, inner Inner, items S[2]
packed struct P: tag byte, b str.Buf, v Vec<uint>
mut_call(q *Q): q.s.bump()
read_call(q *Q) int: q.s.get()
gen_expl(q *Q) int: q.s.id<int>(5)
gen_inf(q *Q) int: q.s.id(5)
enum_call(q *Q) int: q.e.get()
buf_call(p *P) uint: p.b.as_str().len
vec_call(p *P) uses alloc: p.v.push(1)
via_with(q *Q) { with(q); s.bump() }
Q.via_self(): s.bump()
nested(q *Q): q.inner.s.bump()
indexed(q *Q): q.items[0].bump()
in_trust(q *Q): trust { q.s.bump() }
""", min_count=12, must_contain=("cannot call method on unaligned packed struct field",), selfhost_strict=True,
    ),
    Case(
        "packed_method_recv_align1_and_copy_ok", "cap", "check", "pass",
        """import std/str
struct S: x int
S.bump(): x += 1
packed struct Inner: a byte, b int
Inner.bump(): b += 1
Inner.get() int: b
packed struct Outer: tag byte, inner Inner, s S, link *S
packed struct P: tag byte, b str.Buf, v Vec<uint>
take_str(s str) uint: s.len
take_slice(xs const []uint) uint: xs.len
Outer.run() int:
 inner.bump()
 inner.get()
align1(o *Outer) int:
 o.inner.bump()
 o.run()
via_ptr(o *Outer): o.link.bump()
via_copy(o *Outer) int:
 tmp = o.s
 tmp.bump()
 tmp.x
via_view(p *P) uint:
 n = take_str(p.b) + take_slice(p.v) + p.v.len
 n + (if p.b == "hi": 1 else: 0)
""", selfhost_strict=True,
    ),
    Case(
        "loop_binding_copy", "cap", "check", "pass",
        """write(p *uint): *p=2
read(p const *uint) uint: *p
f(i uint,p *uint):
 vals=[i]
 for i,x in vals:
  tmp=x
  write(&tmp)
  _=read(&i)
  if true { i uint=1; i++ }
  x uint=x
  write(&x)
 for q in [p]: *q=1
 i++
""", selfhost_strict=True,
    ),
    Case(
        "c7_trust_arena_ok", "temporal", "check", "pass",
        """struct P: buf *byte, used uint
pnew() P uses alloc: trust { P{buf=alloc(32) used=0} }
P.take(n uint) []byte uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out
P.close() uses alloc:
 trust:
  if (buf as uint) != 0 { free(buf); buf = 0 as *byte }
f() uint uses alloc:
 arena = 42
 sp = pnew()
 a = sp.take(2)
 b = sp.take(2)
 r = a.len + b.len + arena
 sp.close()
 r
""",
        selfhost_strict=True,
    ),
    Case(
        "a3_c14_arena_gaps_err", "temporal", "check", "err:E130",
        """struct Pool:
 buf *byte
 used uint
pool_new() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(n uint) []byte uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out
Pool.reset(): used = 0
Pool.close() uses alloc:
 trust:
  if (buf as uint) != 0:
   free(buf)
   buf = 0 as *byte
struct Holder: v Pool
f1() uint uses alloc:
 a = Holder{v=pool_new()}
 s = a.v.take(2)
 drop_val(&a)
 s.len
f2() uint uses alloc:
 use a = pool_new()
 s = a.take(2)
 a.reset()
 s.len
""",
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "a4_20_arena_reborrow_reset_err", "temporal", "check", "err:E130",
        """struct Pool: buf *byte, used uint
pnew() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(n uint) []byte uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out
Pool.reset(): used = 0
Pool.close() uses alloc:
 trust:
  if (buf as uint) != 0 { free(buf); buf = 0 as *byte }
f() byte uses alloc:
 use a = pnew()
 s = a.take(4)
 q = &s[0]
 a.reset()
 *q
""",
        selfhost_strict=True,
    ),
    Case(
        "p06_par_lockguard_uau_err", "temporal", "check", "err:E130",
        """import std/par
f() uint uses alloc sync:
 use lk = par.locked<uint>(10)
 g = lk.lock()
 p = g.as_mut()
 g.close()
 *p
""",
        selfhost_strict=True,
    ),
    Case(
        "w101_guard_lifetime", "temporal", "check", "err:E130",
        """import std/par
import std/sync
read() uint uses alloc sync:
 v=par.locked(1)
 g=v.lock()
 v.close()
 g.get()
manual() uses alloc sync:
 v=par.locked(1)
 g=v.lock()
 v.close()
 g.close()
automatic() uses alloc sync:
 v=par.locked(1)
 use g=v.lock()
 v.close()
deferred() uses alloc sync:
 v=sync.mutex()
 g=v.guard()
 defer g.close()
 v.close()
moved() uses alloc sync:
 v=par.locked(1)
 use g=v.lock()
 w=v
 w.close()
""",
        min_count=5, selfhost_strict=True,
    ),
    Case(
        "w101_shared_guard_lifetime", "temporal", "check", "err:E130",
        """import std/sync
import std/par
read_lock() uses alloc sync:
 v=sync.rwlock()
 use g=v.rguard()
 v.close()
permit() uses alloc sync:
 v=sync.semaphore(2)
 use g=v.guard()
 v.close()
last() uses alloc sync panic:
 v=par.shared_lock(1)
 use g=v.lock()
 _=v.take_last()
""",
        min_count=3, selfhost_strict=True,
    ),
    Case(
        "w101_custom_cleanup", "temporal", "check", "err:E130",
        """import std/str
import std/io
struct Reader: data str
Reader.close() uses io: io.print(data)
f(b *str.Buf) uses alloc io:
 use r=Reader{b.as_str()}
 b.reserve(4096)
""",
        selfhost_strict=True,
    ),
    Case(
        "w101_guard_valid", "temporal", "check", "pass",
        """import std/par
import std/sync
import std/str
import std/vec
f(ok bool) uses alloc sync:
 v=par.locked(1)
 defer v.close()
 if ok {use g=v.lock(); g.set(3)}
 g=v.lock()
 _=g.get()
 g.close()
 v.set(4)
 use rw=sync.rwlock()
 if ok {use a=rw.rguard(); use b=rw.rguard()}
 use sem=sync.semaphore(2)
 if ok {use p=sem.guard(); _=sem.try_acquire()}
 use xs=vec.new<str>()
 b=str.repeat("x",1)
 xs.push(b.as_str())
 b.close()
""",
        selfhost_strict=True,
    ),
    Case(
        "w103_optional_guard", "temporal", "run", "pass",
        """import std/str
pick(o ?uint) uint!bad { x=o else bad; x+7 }
pair(p ?(uint,uint)) uint { a,b=p else return 3; a*b }
one(n *uint) ?uint { *n+=1; 0 }
tick(n *uint,o ?uint) { defer *n+=10; x=o else return; *n+=x }
size(o ?str.Buf) uint uses alloc { use b=o else return 9; b.len }
main() uses alloc panic:
 n=0
 v uint=one(&n) else return trap()
 assert(v==0&&n==1)
 tick(&n,none); tick(&n,2)
 assert(n==23&&pair(none)==3&&pair((3,4))==12)
 a=pick(0) catch {bad: 1}
 b=pick(none) catch {bad: 1}
 assert(a==7&&b==1&&size(none)==9&&size(str.buf_new())==0)
 r=0; s="az"
 for i..3:
  x=s?[i] else continue
  r+=x as uint
 for i..3:
  y=s?[i] else break
  r-=y as uint
 assert(r==0)
""",
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w103_guard_view", "temporal", "check", "err:E130",
        """import std/str
get(s str) ?str: s
f() uses alloc:
 use b=str.buf_new()
 v=get(b.as_str()) else return
 b.push("a")
 _=v.len
""", selfhost_strict=True,
    ),
    Case(
        "none_pattern_diagnostic", "cap", "check", "err:E011",
        """pick(x ?uint) uint:
 match x:
  some(v): return v
  none: return 0
 0
""",
        selfhost_strict=True,
        must_contain=(
            ":4:3: error[E011]: bind the optional with 'if value = optional:' and handle 'none' with 'else:'",
        ),
        must_not_contain_re=r"(?s)(?:error\[E011\].*?){2}",
    ),
    Case(
        "none_pattern_repairs", "cap", "run", "pass",
        """from_optional(x ?uint) uint:
 if value=x: return value
 else: return 9
enum Choice: some(uint), missing
from_enum(x Choice) uint: match x { some(v): v, missing: 9 }
main():
 assert(from_optional(5)==5 && from_optional(none)==9)
 assert(from_enum(Choice.some(5))==5 && from_enum(Choice.missing)==9)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w122_deep_arena_replacement", "temporal", "check", "err:E130",
        """struct Pool: buf *byte
Pool.take() []byte uses alloc: trust arena { buf[0..2] }
""" + deep_types + f"""struct S70: value Pool
f(x *S0,y S0) uint uses alloc:
 s={deep_field}.take()
 *x=y
 s.len
""", selfhost_strict=True,
    ),
]

CASES += [
    Case("incoming_vec_" + name, "temporal", "check", expected,
         """import std/str
import std/vec
struct Doc: text str.Buf
struct Other: text str.Buf
struct Holder: p *Doc
act(h *vec.Vec<Holder>) uses alloc panic:
 """ + body + """
inspect(s *""" + owner + """,h vec.Vec<Holder>) uint uses alloc panic:
 v=s.text.as_str(); act(&h); v.len
""", selfhost_strict=True)
    for name, owner, body, expected in (
        ("write", "Doc", 'h[0].p.text.push("!")', "err:E130"),
        ("local", "Doc", 'p=h[0].p; p.text.push("!")', "err:E130"),
        ("record", "Doc", 'e=h[0]; e.p.text.push("!")', "err:E130"),
        ("foreign", "Other", 'h[0].p.text.push("!")', "pass"),
        ("reserve", "Doc", "h.reserve(2)", "pass"),
    )
]
