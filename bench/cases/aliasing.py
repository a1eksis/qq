from . import Case, ALL_RT_INTERP_PROFILES
from .fields import deep_field, deep_types

_SWAP = """struct Pair: a,b int, x,y int[2]
swap(a,b *int):
 t = *a
 *a = *b
 *b = t
"""

_MULTI_OWNER = """import std/vec
struct Row: buf [4]byte
addr_of_r(alt const *vec.Vec<Row>, rows const *vec.Vec<Row>, choose bool) uint uses alloc:
 out = vec.new<const *const *Row>()
 for i in 0..rows.len:
  if r = (if choose: {first}.at(i) else: {second}.at(i)):
{copy}   out.push(&{arg})
 return out.len
"""

CASES = [
    *[
        Case(
            f"e132_multi_owner_order_{first}_{arg}", "temporal", "check", "err:E132",
            _MULTI_OWNER.format(first=first, second=second, arg=arg, copy="   alias = r\n" if arg == "alias" else ""),
            must_contain=("cannot borrow 'alt' as mutable",), allow_extra=("E122",), selfhost_strict=True,
        )
        for first, second in (("rows", "alt"), ("alt", "rows"))
        for arg in ("r", "alias")
    ],
    Case(
        "t16_alias_mut_call", "temporal", "check", "err:E132",
        _SWAP + """f():
 x int=1
 swap(&x, &x)
g() uses mem:
 s Pair
 swap(s.x.ptr, &s.x[1])
""",
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "t17_alias_disjoint_ok", "temporal", "check", "pass",
        _SWAP + """f():
 s=Pair{a=1 b=2}
 swap(&s.a, &s.b)
g() uses mem:
 s Pair
 swap(s.x.ptr, s.y.ptr)
""",
    ),
    Case(
        "t18_self_append_static", "temporal", "check", "err:E132",
        """import std/str
f() uses alloc mem:
 b = str.buf_new()
 b.push(b.as_str())
""",
        selfhost_strict=True,
    ),
    Case(
        "c4_idx_mut_alias_err", "temporal", "check", "err:E132",
        """import std/vec
grow(v *vec.Vec<uint>) uint uses alloc:
 v.push(9)
 1
shrink(v *vec.Vec<uint>) uint uses alloc:
 v.push(1)
 0
f1() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 v[0] = grow(&v)
f2() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 v[0] += grow(&v)
f3() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 _ = v[shrink(&v)]
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "c8_alias_self_glob_with_err", "temporal", "check", "err:E132",
        """swap(a *uint, b *uint):
 t = *a
 *a = *b
 *b = t
struct S: a uint
S.bad(): swap(&a, &a)
mut G = 1
f_glob() uses state: swap(&G, &G)
f_with():
 s = S{a=1}
 with &s
 swap(&a, &a)
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "c8_alias_agg_builtin_err", "temporal", "check", "err:E132",
        """struct W: p *uint
enum E:
 a(*uint)
gw(x W, y W): _ = *x.p + *y.p
ge(x E, y E):
 _ = x
 _ = y
ga(x W[1], y W[1]):
 _ = x[0].p
 _ = y[0].p
f1():
 v = 1
 gw(W{p=&v}, W{p=&v})
f2():
 v = 1
 ge(E.a(&v), E.a(&v))
f3():
 v = 1
 ga([W{p=&v}], [W{p=&v}])
f4() uses net mem:
 fd = 0 as int
 ev = 1
 _ = poll_fds(&fd, &ev, &ev, 1, 0 as int)
""",
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "c8_builtin_memcpy_overlap", "temporal", "run", "pass",
        """main() uses mem panic:
 b byte[5]=[1,2,3,4,5]
 memcpy(b.ptr,b.ptr,5)
 memcpy(b.ptr+1,b.ptr,4)
 assert(b[0]==1 && b[1]==1 && b[2]==2 && b[3]==3 && b[4]==4)
 memcpy(b.ptr,b.ptr+1,4)
 assert(b[0]==1 && b[1]==2 && b[2]==3 && b[3]==4 && b[4]==4)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "c9_builtin_memcpy_nested_mutations", "temporal", "check", "err:E132",
        """bump(p *byte) *byte { *p += 1; p }
bump_len(p *byte) uint { *p += 1; 1 }
main() uses mem:
 b byte[4]=[1,2,3,4]
 memcpy(bump(b.ptr),b.ptr,1)
 memcpy(b.ptr+1,bump(b.ptr),1)
 memcpy(b.ptr,b.ptr,bump_len(b.ptr))
""", min_count=3, selfhost_strict=True,
    ),
    Case(
        "nc_alias_call_err", "temporal", "check", "err:E132",
        """import std/vec
bump(p *uint) uint { *p += 1; 1 }
bumpb(p *byte) uint { *p += 1; 1 }
take(p *uint, n uint): *p += n
takev(a uint, b uint): _ = a + b
pi(v *vec.Vec<uint>) uint uses alloc { v.push(1); 1 }
tv(v *vec.Vec<uint>, n uint): _ = v.len + n
f1() { x = 1; take(&x, bump(&x)+1) }
f2() uses io mem { b byte[4]; _ = read_fd(0, &b[0], bumpb(&b[0])) }
f3() uses io mem { b byte[4]; _ = sys_random(&b[0], bumpb(&b[0])) }
f4() uses alloc { use v = vec.new<uint>(); tv(&v, pi(&v)) }
f5() uses alloc { use v = vec.new<uint>(); v.push(7); takev(v[0], pi(&v)) }
""",
        min_count=5,
        selfhost_strict=True,
    ),
    Case(
        "nc_alias_call_ok", "temporal", "check", "pass",
        """import std/vec
bump(p *uint) uint { *p += 1; 1 }
ro(p *uint) uint: *p
take(p *uint, n uint): *p += n
tv(n uint, v *vec.Vec<uint>): _ = n + v.len
f1() { a = 1; b = 2; take(&a, bump(&b)) }
f2() uses alloc { use v = vec.new<uint>(); v.push(1); tv(v.len, &v); v.push(v[0]) }
f3() { s = 1; take(&s, ro(&s)) }
pick(v *vec.Vec<uint>) *uint: &v[0]
f4(a,b *vec.Vec<uint>) uint:
 p=a
 q=pick(p)
 p=b
 *q
""",
        selfhost_strict=True,
    ),
    Case(
        "e132_projected_index_nested_write", "temporal", "check", "err:E132",
        """import std/vec
struct Holder: first,second *vec.Vec<uint>
write(xs *vec.Vec<uint>) uint uses alloc { xs.push(2); xs.len }
add(a,b uint) uint: a+b
direct(h *Holder) uint uses alloc: add(h.first[0],write(h.first))
cast(h *Holder) uint uses alloc: add(write(h.first as *vec.Vec<uint>),h.first[0])
copied(h *Holder) uint uses alloc:
 xs=h.first
 add(h.first[0],write(xs))
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "e132_projected_index_disjoint_and_detached", "temporal", "run", "pass",
        """import std/vec
struct Holder: first,second *vec.Vec<uint>
write(xs *vec.Vec<uint>) uint uses alloc { xs.push(2); xs.len }
len(xs *vec.Vec<uint>) uint: xs.len
add(a,b uint) uint: a+b
main() uses alloc panic:
 use xs=vec.filled<uint>(1,4)
 use ys=vec.filled<uint>(1,7)
 h=Holder{&xs,&ys}
 assert(add(h.first[0],write(h.second))==6)
 assert(add(h.first[0],len(h.first))==5)
 n=h.first[0]
 assert(add(n,write(h.first))==6)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "sha_alias_err", "temporal", "check", "err:E132",
        """f() uses mem { st word[16]; sha256_block(&st[0], &st[0] as const *byte) }
""",
        selfhost_strict=True,
    ),
    Case(
        "a3_c8_c9_slice_idx_err", "temporal", "check", "err:E132",
        """import std/vec
struct W: v *vec.Vec<uint>
grow(v *vec.Vec<uint>) uint uses alloc:
 v.push(9)
 0
f1() uses alloc:
 use v = vec.new<uint>()
 v.push(0)
 v.as_slice()[0] = grow(&v)
f2() uses alloc:
 use v = vec.new<uint>()
 v.push(0)
 W{v=&v}.v[0] = grow(&v)
f3() uses alloc:
 use v = vec.new<uint>()
 v.push(0)
 _ = v.as_slice()[grow(&v)..1]
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "a3_c13_lit_sibling_alias_err", "temporal", "check", "err:E132",
        """import std/vec
struct P: s []uint, k uint
struct Q: a *uint, b *uint
grow(v *vec.Vec<uint>) uint uses alloc:
 v.push(9)
 1
f1() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 _ = P{s=v.as_slice() k=grow(&v)}
f2():
 x = 1
 _ = Q{a=&x b=&x}
f3():
 x = 1
 _ = [&x, &x]
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "a3_c14_arena_call_alias_err", "temporal", "check", "err:E132",
        """struct Pool:
 buf *byte
 used uint
pool_new() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(n uint) []byte uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out
Pool.close() uses alloc:
 trust:
  if (buf as uint) != 0:
   free(buf)
   buf = 0 as *byte
drop_a(a *Pool) uint uses alloc:
 a.close()
 0
use_s(s []byte, n uint) uint: s.len + n
f() uint uses alloc:
 a = pool_new()
 s = a.take(2)
 use_s(s, drop_a(&a))
""",
        selfhost_strict=True,
    ),
    Case(
        "a3_h5_alias_gaps_err", "temporal", "check", "err:E132",
        """import std/vec
struct S: x uint
S.m(p *uint): x += *p
sw(a *uint, b *uint): *a = *b
mut G uint
take(s []uint, n uint): _ = s.len + n
f1():
 s = S{x=1}
 (if true { &s } else { &s }).m(&s.x)
f2():
 s = S{x=1}
 with &s
 sw(&x, &s.x)
f3() uses state:
 p = &G
 q = &G
 sw(p, q)
f4() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 take(v.as_slice(), trust { v.push(1); 0 })
""",
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "a4_12_deref_assign_rhs_err", "temporal", "check", "err:E132",
        """import std/vec
gp(v *vec.Vec<uint>) *uint: &v[0]
id(p *uint) *uint: p
grow(v *vec.Vec<uint>) uint uses alloc { v.push(9); 1 }
f1() uses alloc:
 v = vec.new<uint>()
 v.push(0)
 *gp(&v) = grow(&v)
f2(v *vec.Vec<uint>) uses alloc: *gp(v)+=grow(v)
f3(v *vec.Vec<uint>) uses alloc:
 pick=gp
 p=id(pick(v))
 *p=grow(v)
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "a4_19_sibling_cast_enum_alias_err", "temporal", "check", "err:E132",
        """struct P: a ?*uint, b ?*uint
enum E: pair(*uint, *uint)
f1():
 x = 1
 _ = P{a=(&x as ?*uint) b=(&x as ?*uint)}
f2():
 x = 1
 _ = [(&x as ?*uint), (&x as ?*uint)]
f3():
 x = 1
 _ = E.pair(&x, &x)
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "a4_20b_arena_bad_call_alias_err", "temporal", "check", "err:E132",
        """struct Pool: buf *byte, used uint
pnew() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(n uint) []byte uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out
Pool.reset(): used = 0
Pool.bad(s []byte) []byte uses alloc:
 _ = s.len
 reset()
 take(4)
Pool.close() uses alloc:
 trust:
  if (buf as uint) != 0 { free(buf); buf = 0 as *byte }
f() uint uses alloc:
 use a = pnew()
 s = a.take(4)
 b = a.bad(s)
 b.len
""",
        selfhost_strict=True,
    ),
    Case(
        "a5_m5_slice_alias_err", "temporal", "check", "err:E132",
        "g(a bytes, b bytes): _ = a.len + b.len\nf():\n a byte[4] = [1, 2, 3, 4]\n s bytes = a\n g(s, s)\n",
        selfhost_strict=True,
    ),
    Case(
        "w97_borrow_and_move_call", "temporal", "check", "err:E132",
        """import std/str
take(x str.Buf,s str) byte uses alloc { x.close(); s[0] }
first() byte uses alloc:
 x=str.repeat("a",1)
 s=x.as_str()
 take(s=s,x=x)
last() byte uses alloc:
 x=str.repeat("b",1)
 s=x.as_str()
 take(x,s)
""",
        min_count=2, allow_extra=("E130",), selfhost_strict=True,
    ),
    Case(
        "w122_deep_mutable_alias", "temporal", "check", "err:E132",
        deep_types + f"""struct S70: value uint
put(a *uint,b *uint): *a=*b
f(x S0): put(&{deep_field}, &{deep_field})
""", selfhost_strict=True,
    ),
    Case(
        "w124_pointer_reservation", "temporal", "run", "pass",
        """struct Counter: value uint
struct Box: slot Counter, seq uint
struct Record: state Box
Counter.put(v uint): value=v
next(r *Record) uint { r.state.seq++; r.state.seq }
assign(r *Record): r.state.slot.put(next(r))
bump(p *uint) uint { *p+=1; *p }
take(p *uint,n uint): *p+=n
two(p *uint): take(p,bump(p))
read(b *Box,n,key uint) uint uses mem { if n==0 { b.seq=7 }; b.seq+key }
write(b *Box,n,key,v uint) uses mem: b.slot.value=100*b.seq+n+key+v
call(b *Box,a,c uint,t *Counter) uses mem: write(b,key=t.value,v=read(b,key=t.value,n=c),n=a)
main() uses mem panic:
 r=Record{}
 assign(&r)
 assert(r.state.slot.value==1 && r.state.seq==1)
 x=3
 two(&x)
 assert(x==8)
 x=3
 take(&x,bump(&x))
 assert(x==8)
 b=Box{}
 t=Counter{value=5}
 call(&b,1,0,&t)
 assert(b.slot.value==718 && b.seq==7)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w124_method_reservation", "temporal", "run", "pass",
        """import std/vec
struct Box: ids vec.Vec<uint>, seq uint
next(b *Box) uint { b.seq++; b.seq }
Box.issue() uint { seq+=1; seq }
push(b *Box) uses alloc { b.ids.push(next(b)); b.ids.push(b.issue()) }
main() uses alloc panic:
 b=Box{ids=vec.new<uint>()}
 push(&b)
 assert(b.ids.len==2 && b.ids[0]==1 && b.ids[1]==2)
 drop_val(&b)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w124_call_activation", "temporal", "check", "err:E132",
        """bump(p *uint) uint { *p+=1; *p }
take(p *uint,n uint): *p+=n
pair(p *uint,n uint,q *uint): *p=*q+n
callback(p *uint,f fn(*uint) uint): take(p,f(p))
indirect(p *uint,f fn(*uint,uint)): f(p,bump(p))
reverse(p *uint): take(n=bump(p),p=p)
overlap(p *uint): pair(p,bump(p),p)
temporary() { x=1; p=&x; take(p,bump(p)) }
""", min_count=5, selfhost_strict=True,
    ),
    Case(
        "w124_projection_hazards", "temporal", "check", "err:E132",
        """import std/vec
struct Box: ids vec.Vec<uint>, seq uint
struct Record: box Box, other *Box
Box.put(n uint): seq=n
next(r *Record) uint { r.box.seq++; r.box.seq }
wipe(r *Record) uint uses alloc { r.box.ids.close(); 0 }
replace(r *Record) uint { r.box=Box{}; 1 }
shrink(r *Record) uint { r.box.ids.truncate(0); 0 }
pointer(r *Record): r.other.put(next(r))
Record.issue() uint { box.seq++; box.seq }
Record.indirect(): other.put(issue())
close(r *Record) uses alloc: r.box.ids.push(wipe(r))
swap(r *Record) uses alloc: r.box.ids.push(replace(r))
resize(r *Record) uses alloc: r.box.ids.push(shrink(r))
""", min_count=5, allow_extra=("E123",),
        must_contain=("E123", "cannot drop the old value automatically"), selfhost_strict=True,
    ),
    Case(
        "w124_escaped_argument", "temporal", "check", "err:E132",
        """import std/vec
struct Box: ids vec.Vec<uint>, seq uint
Box.close() uses alloc: ids.close()
put(b *Box,v uint): b.seq=v
read(b *Box,p *uint): b.seq=*p
get(b *Box) *uint { b.seq++; &b.seq }
steal(b *Box) uint uses alloc { use owned=b; owned.seq }
retained(b *Box): read(b,get(b))
consume(b *Box) uses alloc: put(b,steal(b))
""", min_count=2, selfhost_strict=True,
    ),
    Case(
        "w128_implicit_index_assignment", "temporal", "check", "err:E132",
        """import std/vec
struct Box: data vec.Vec<uint>
Box.add() uint uses alloc { data.push(1); 2 }
Box.clear() uint uses alloc { data.close(); 0 }
Box.write() uses alloc: data[0]=add()
Box.update() uses alloc: data[0]+=clear()
""", min_count=2, selfhost_strict=True,
    ),
    Case(
        "w126_implicit_receiver_exclusive", "temporal", "check", "err:E132",
        """struct Box: n uint
Box.copy(p *uint): n=*p
Box.run(): copy(&n)
""", selfhost_strict=True,
    ),
    Case(
        "w126_implicit_receiver_realloc", "temporal", "check", "err:E132",
        """import std/vec
struct Box: data vec.Vec<uint>
Box.add() uint uses alloc { data.push(1); 2 }
write(p *uint,v uint): *p=v
Box.run() uses alloc: write(&data[0],add())
""", selfhost_strict=True,
    ),
    Case(
        "w126_implicit_receiver_close", "temporal", "check", "err:E132",
        """import std/vec
struct Box: data vec.Vec<uint>
Box.clear() uint uses alloc { data.close(); 0 }
Box.run() uses alloc: data.push(clear())
""", selfhost_strict=True,
    ),
    Case(
        "w126_implicit_receiver_both", "temporal", "check", "err:E132",
        """import std/vec
struct Box: data vec.Vec<uint>
Box.add() uint uses alloc { data.push(1); 2 }
Box.save(v uint) uses alloc: data.push(v)
Box.run() uses alloc: save(add())
""", selfhost_strict=True,
    ),
]

CASES.append(Case(
    "buffer_self_append", "temporal", "run", "pass",
    """import std/str
check(n uint) uses alloc:
 use b=str.buf_with_cap(n)
 b.push("abcd")
 trust { b.push(b.as_str()[1..3]) }
 assert(b.as_str()=="abcdbc")
 trust { b.push(b.as_str()) }
 assert(b.as_str()=="abcdbcabcdbc")
main() uses alloc:
 check(4)
 check(16)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
))

for form, expr in [("record", "_=Trio{&x,7,&x}"), ("named", "put(b=&x,n=7,a=&x)")]:
    CASES.append(Case(
        f"alias_literal_between_pointers_{form}", "temporal", "check", "err:E132",
        f"""struct Trio: a *uint, n uint, b *uint
put(a *uint,n uint,b *uint): *a=*b+n
f():
 x=1
 {expr}
""", selfhost_strict=True,
    ))
