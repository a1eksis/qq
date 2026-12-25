from . import Case, ALL_RT_INTERP_PROFILES, DEV_RT_PROFILES, NAT_O3_PROFILES, INTERP_ONLY_PROFILE

_CATCH = """struct Item: n uint
item() Item!bad: fail bad
scalar() uint!bad: fail bad
noop(): _=0
"""

CASES = [
    Case(
        "a01_div_zero", "arith", "run", "trap:0x10",
        """main() uses io:
 z = args_len() >> 30
 print_u(10 / z)
""",
    ),
    Case(
        "a02_sdiv_min_neg1_ok", "arith", "run", "pass",
        """main() uses io:
 z = (args_len() >> 30) as int
 lo = (-9223372036854775807 as int) - (1 as int) + z
 d = z - (1 as int)
 r = lo / d
 if r != lo: exit(1)
""",
    ),
    Case(
        "a03_alloc_u64max_o3", "arith", "run", "trap:0x12",
        """main() uses alloc mem io:
 p = alloc(0xffff_ffff_ffff_ffff)
 print_u(p as uint)
""",
        profiles=NAT_O3_PROFILES,
    ),
    Case(
        "a04_vec_withcap_ovf", "arith", "run", "trap:0x12",
        """import std/vec
main() uses alloc io:
 v = vec.with_cap<uint>(1 << 62)
 print_u(v.len)
""",
    ),
    Case(
        "a05_vec_reserve_ovf", "arith", "run", "trap:0x12",
        """import std/vec
main() uses alloc io:
 v = vec.new<uint>()
 v.push(1)
 v.reserve(0xffff_ffff_ffff_ffff)
 print_u(v.len)
""",
    ),
    Case(
        "a06_map_cap_ovf", "arith", "run", "trap:0x12",
        """import std/map
main() uses alloc mem io:
 m = map.u64_with_cap(1 << 62)
 print_u(m.len)
""",
    ),
    Case(
        "a07_buf_reserve_ovf", "arith", "run", "trap:0x12",
        """import std/str
main() uses alloc io:
 b = str.buf_new()
 b.push_byte(1 as byte)
 b.reserve(0xffff_ffff_ffff_ffff)
 print_u(b.len)
""",
    ),
    Case(
        "a08_inv_fail_dev", "arith", "run", "trap:0x06",
        """main() uses io:
 n = 5 + (args_len() >> 30)
 s = 0
 for i..n inv i < 3:
  s += i
 print_u(s)
""",
        profiles=DEV_RT_PROFILES,
    ),
    Case(
        "a09_shift32_by32_ok", "arith", "run", "pass",
        """main() uses io:
 sh = (32 + (args_len() >> 30)) as word
 x = (1 as word) << sh
 if x != (0 as word): exit(1)
""",
    ),
    Case(
        "a10_u16_mul_wrap_ok", "arith", "run", "pass",
        """main() uses io:
 z = (args_len() >> 30) as half
 a = (65535 as half) + z
 r = a * a
 if r != (1 as half): exit(1)
""",
    ),
    Case(
        "m4_mixed_sign_cmp_err", "arith", "check", "err:E116",
        """f(u uint, i int) bool: u < i
""",
        must_contain=("cannot compare signed and unsigned integers 'uint' and 'int'",), selfhost_strict=True,
    ),
    Case(
        "m6_lit64_range_err", "arith", "check", "err:E116",
        """f():
 x int = 9223372036854775808
 y int = -9223372036854775809
 u uint = -1
 _ = (x as uint) + (y as uint) + u
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "m6_lit64_cast_ok", "arith", "check", "pass",
        """f():
 a = 9223372036854775808 as int
 b = -1 as uint
 c int = -9223372036854775808
 _ = a
 _ = b + (c as uint)
""",
        selfhost_strict=True,
    ),
    Case(
        "sl_shallow_ok", "arith", "check", "pass",
        """main() uint { a = 1; b = 2; c = 3; a + b + c }
""",
        check_flags=("--stack-limit", "256"),
        selfhost_strict=True,
    ),
    Case(
        "sl_big_local_ok", "arith", "check", "pass",
        """main() uint { buf byte[2048]; buf[0] = 7; buf[0] as uint }
""",
        check_flags=("--stack-limit", "4096"),
        selfhost_strict=True,
    ),
    Case(
        "sl_decimal_ok", "arith", "check", "pass",
        """import std/str
!main():
 _=str.parse_u64("000000000000000001_23")?
 _=str.parse_i64("-_7")?
""",
        check_flags=("--stack-limit", "320"),
        selfhost_strict=True,
    ),
    Case(
        "sl_unreachable_huge_ok", "arith", "check", "pass",
        """huge() uint { b byte[65536]; b[0] as uint }
rec(n uint) uint: if n == 0: 0 else: rec(n - 1)
main() uint: 42
""",
        check_flags=("--stack-limit", "64"),
        selfhost_strict=True,
    ),
    *[
        Case("catch_value_" + name, "arith", "check", "err:E116",
             _CATCH + "probe():\n x=" + expr + "\n _=x\n", selfhost_strict=True)
        for name, expr in (
            ("if_first", "if true { item() !_ { noop() } } else { Item{7} }"),
            ("if_last", "if false { Item{7} } else { item() !_ { noop() } }"),
            ("match", "match 0 { 0: scalar() !_ { noop() }, _: 7 }"),
            ("trust", "trust { item() !_ { noop() } }"),
            ("nested", "item() catch { _: trust { item() catch { _: noop() } } }"),
            ("projection", "(trust { item() !_ { noop() } }).n"),
            ("mismatch", "if true { scalar() !_ { Item{1} } } else { 7 }"),
        )
    ],
    Case(
        "catch_discard_type_mismatch", "arith", "check", "err:E116",
        'probe(): _=if true { 1 } else { "x" }\n', selfhost_strict=True,
    ),
    Case(
        "catch_discarded_blocks", "arith", "run", "pass",
        _CATCH + """add(p *uint, d uint) uses mem: *p+=d
pick(ok bool) uint:
 x=if ok { scalar() !_ { return 9 } } else { 4 }
 x
main() uses mem panic:
 n=0
 _=if true { item() !_ { add(&n,1) } } else { Item{7} }
 _=if false { Item{7} } else { item() !_ { add(&n,2) } }
 _=match 0 { 1: Item{7}, _: item() !_ { add(&n,4) } }
 _=trust { item() !_ { add(&n,8) } }
 _=item() catch { _: scalar() catch { _: add(&n,16) } }
 y=trust { item() !_ { Item{7} } }
 assert(n==31 && y.n==7 && pick(true)==9 && pick(false)==4)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "a4_04_catch_discard_ok", "arith", "run", "pass",
        """type E = e1|e2
struct S: a uint, b uint, c uint
g(k uint) S !E:
 if k == 1: fail e1
 if k == 2: fail e2
 S{a=1 b=2 c=3}
run() !E:
 _ = g(1) catch { _: 1 }
 _ = (g(1) catch { e1: 1 })?
main() uses io:
 run() !_: exit(2)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "a4_05_nested_catch_discard_ok", "arith", "run", "pass",
        """type E = e1|e2
struct S: a uint, b uint, c uint
g(k uint) S !E:
 if k == 1: fail e1
 if k == 2: fail e2
 S{a=1 b=2 c=3}
main() uses io:
 y = 0
 _ = (g(1) catch { e1: y = 10 }) catch { e2: y = 20 }
 z = 0
 _ = (g(2) catch { e1: z = 10 }) catch { e2: z = 20 }
 if y + z != 30: exit(1)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "a4_25_qq_assign_single_eval_ok", "arith", "run", "pass",
        """mut N = 0
mut V ?uint = none
idx() *?uint uses state:
 N += 1
 &V
main() uses io state:
 *idx() ??= 42
 if N != 1: exit(1)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_nested_defer_order_ok", "arith", "run", "pass",
        """main() uses mem panic:
 acc = 0 as uint
 p = &acc
 if true:
  defer { *p = *p * 10 + 1 }
  defer:
   *p = *p * 10 + 2
   defer { *p = *p * 10 + 8 }
   *p = *p * 10 + 3
  *p = *p * 10 + 4
 assert(acc == 42381)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_tcp_connect_args", "arith", "run", "pass",
        """tick(n *uint,i uint) uint { *n+=1; assert(*n==i); i }
host(n *uint) str { _=tick(n,1); "127.0.0.1" }
main() uses net panic:
 n=0
 assert(tcp_connect(host(&n),65536+tick(&n,2),tick(&n,3)==3,tick(&n,4) as int)<0)
 assert(n==4)
 assert(tcp_connect("127.0.0.1",1,false,-1)<0)
 assert(tcp_connect("127.0.0.1",1,true,0x80000000)<0)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_interp_net_roundtrip_ok", "arith", "run", "pass",
        """main() uses io net mem panic:
 assert(fd_set_nonblock(0 as int, true) == (-1 as int))
 assert(tcp_listen("127.0.0.1", 70000) == (-1 as int))
 ln = tcp_listen("127.0.0.1", 0)
 assert(ln >= (100 as int))
 port = tcp_local_port(ln)
 assert(port > (0 as int))
 assert(fd_set_nonblock(ln, true) == (0 as int))
 assert(tcp_accept(ln) == (-1 as int))
 cli = tcp_connect("127.0.0.1", port as uint)
 fds int[3] = [ln, 150 as int, -1 as int]
 ev uint[3] = [1, 1, 1]
 rev uint[3]
 rc = poll_fds(&fds[0], &ev[0], &rev[0], 3, 2000 as int)
 assert(rc >= (1 as int) && rev[1] == 4 && rev[2] == 0)
 fds2 int[1] = [ln]
 ev2 uint[1] = [1]
 rev2 uint[1]
 assert(poll_fds(&fds2[0], &ev2[0], &rev2[0], 1, 2000 as int) == (1 as int) && (rev2[0] & 1) == 1)
 srv = tcp_accept(ln)
 assert(srv >= (100 as int))
 assert(fd_set_nonblock(srv, false) == (0 as int))
 assert(write_fd(cli, "hi".ptr, 2) == (2 as int))
 buf byte[4]
 assert(read_fd(srv, &buf[0], 4) == (2 as int) && buf[0] == 'h' && buf[1] == 'i')
 assert(close_fd(cli) == (0 as int) && close_fd(srv) == (0 as int) && close_fd(ln) == (0 as int))
""",
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_interp_poll_cap_trap", "arith", "run", "trap:0x22",
        "main() uses net mem:\n fds int[1]; ev uint[1]; rev uint[1]\n _ = poll_fds(&fds[0], &ev[0], &rev[0], 257, 0 as int)\n",
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
    Case(
        "a5_rt_interp_sock_cap_trap", "arith", "run", "trap:0x22",
        "main() uses net:\n for i..65:\n  _ = i\n  _ = tcp_listen(\"127.0.0.1\", 0)\n",
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
    Case(
        "p13_lambda_and_generics_rt_ok", "arith", "run", "pass",
        """import std/vec
struct _Box<T>: v T
iface _Eval: run() uint
_Box<T>.run() uint: v as uint
_id<T>(x T) T: x
apply<A, R>(f fn(A) R, a A) R: (f)(a)
struct _Cfg: req uint
_Cfg.with(x uint) uint uses panic req x > 0: req + x
_check_req(req uint) uint uses panic req req > 0: req * 2
main() uses alloc panic:
 assert(_Box<uint>.size == 8 && _Box<uint>.align == 8)
 fp = _id<uint>
 z = || 42
 assert(fp(7) == 7 && z() == 42)
 b = _Box<uint>{v=19}
 ev _Eval = &b
 assert(ev.run() == 19)
 assert(apply(|x| x * x, 9) == 81)
 assert(apply(|a| { b = a + 3; b * 2 }, 5) == 16)
 v = vec.new<vec.Vec<uint>>()
 v.close()
 c = _Cfg{req=10}
 assert(c.with(5) == 15 && _check_req(6) == 12)
 fd = -1 as int
 assert(-1 == fd)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "w07_tuple_swap_rt_ok", "arith", "run", "pass",
        """_pair(x uint) (uint, uint): (x + 1, x * 2)
main() uses panic:
 a = 10; b = 20
 a, b = (b, a)
 assert(a == 20 && b == 10)
 x, y = _pair(7)
 assert(x == 8 && y == 14)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "w11_opt_try_in_loop_rt_ok", "arith", "run", "pass",
        """_half(x uint) ?uint: if (x & 1) == 0: x / 2 else: none
_chain(x uint) ?uint: _half(_half(x)?)
main() uses panic:
 s = 0
 for i..12: s += _chain(i) ?? 0
 assert(s == 3)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "w84_named_extern_abi", "arith", "run", "pass",
        """extern pow(x,y f64) f64 uses mem
extern ldexp(x f64,n i32) f64 uses mem
main() uses mem:
 assert(pow(y=3.0 x=2.0)==8.0)
 assert(ldexp(n=3 as i32 x=5.0)==40.0)
""",
        requires_extern=True,
        selfhost_strict=True,
    ),
    Case(
        "w118_table_cycle", "arith", "check", "err:E124",
        """const Table uint[1]=[Table.len]
""", selfhost_strict=True,
    ),
    Case(
        "w113_recursive_indirect", "arith", "check", "pass",
        """struct Node: parent *Node, children []Node, value fn(*Node) uint
enum E<T>: Next(*E<T>), End
f(e E<uint>, p *Node): _=0
""", selfhost_strict=True,
    ),
    Case(
        "w116_const_array_length", "arith", "check", "err:E116",
        """struct Box: item Later
struct Later: n uint
const WIDTH=Box.size+1
const Small uint[WIDTH]=[7]
""", must_contain=("length mismatch",), selfhost_strict=True,
    ),
    Case(
        "float_width_operands", "arith", "run", "pass",
        """mut trace=0
small(x f32,n uint) f32 uses state { trace=trace*10+n; x }
big(x f64,n uint) f64 uses state { trace=trace*10+n; x }
mix(x,y f64,z f32) f64: x*z+y
choose(x f32,y f64) uint: if x<y: 7 else: 8
main() uses state:
 a f32=2.5
 b=3.5
 near=3.500000000001
 c f32=3.5
 assert(a+b==6.0 && b+a==6.0)
 assert(mix(b,1.0,a)==9.75 && choose(c,b)==8)
 assert(c==b && b==c && c<near)
 x=b
 x+=a
 d f64[1]
 d[0]=b
 d[0]+=a
 assert(x==6.0 && d[0]==6.0)
 assert(small(a,1)+big(b,2)==6.0 && trace==12)
 trace=0
 assert(small(a,1)<big(b,2)<=small(c,3))
 assert(trace==123)
 trace=0
 assert(!(big(b,1)<small(a,2)<big(b,3)))
 assert(trace==12)
 trace=0
 assert((big(b,1) in small(a,2),small(c,3),big(b,4)))
 assert(trace==123)
 assert((small(c,5) in big(b,6),small(a,7)))
 assert(trace==12356)
 assert((c in a,c) && (b in b) && !(c in near))
 nan=0.0/0.0
 assert((-0.0 in 0.0) && !(nan in nan))
""",
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "float_call_liveness", "arith", "run", "pass",
        """struct Owner: n uint
mut trace=0
Owner.close() uses state: trace=trace*10+n
calc(x,y f64) f64: (x+y)*(x-y)
member(v,x,y f64) bool: v in calc(x,y)
product(v,x,y f64) f64: (v+1.0)*calc(x,y)
live(a,b,c,d,e,f f32) f64: calc(e,f)+a+b+c+d+e+f
main() uses state:
 Owner{1}
 assert(trace==1)
 assert(member(21,5,2) && !member(22,5,2))
 assert(product(4,5,2)==105)
 assert(live(5,2,3,4,6,1)==56)
""",
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case("float_integer_context", "arith", "run", "pass", """const K=3
const N=-3
f(x f32=K) f32: x
g(x f64=1/2) f64: x
pick(x,y f64) f64:
 a f64=if x<y: 13 else: 42
 a
wide(x f32) f64: 1+x
main():
 assert(2.0+132==134&&132+2.0==134&&3*2.5==7.5&&2.5*3==7.5)
 assert(N*2.5==-7.5&&-2.5*K==-7.5&&-3*-2.5==7.5)
 assert(f()==3.0&&g()==0.5&&pick(1,2)==13&&pick(2,1)==42)
 assert(0<2.5<3&&-3<-2.5<0&&wide(16777216)==16777216)
 x f32=16777218
 y f64=9223372036854775808
 assert(x==16777218.0&&y==0x8000000000000000)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("float_const_fold", "arith", "run", "pass", """const Half f64=1/2
const A f64[4]=[1/2,3*2.5,-(1/4),9007199254740994]
const R f32=16777216+1-16777216
const C=1.25+2.75
const D=1.5*3
const E=4<4.25
mut G f64=1/2
calc() f64 uses div: 1/2
main() uses state div:
 assert(Half==0.5&&A[0]==Half&&G==Half&&calc()==Half)
 assert(A[1]==7.5&&A[2]==-0.25&&A[3]==9007199254740994.0)
 assert(R==0&&C==4&&D==4.5&&E)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("float_inference_membership", "arith", "run", "pass", """one<T>() T: 1 as T
member(b byte,u uint) bool: (300 in b,u)&&(300 in u,b)
main():
 assert(member(3,300)&&!(-1 in one(),2))
 assert((1.0 in one(),2))
 x f32=2
 assert((x in 1,2)&&(2 in x,3))
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("float_integer_inexact", "arith", "check", "err:E116", """const N=9007199254740993
a() f32: 16777217
b() f64: -9007199254740993
c(x f64) f64: N+x
""", min_count=3, selfhost_strict=True),
    Case("float_const_inexact", "arith", "check", "err:E116", """const Bad f32=16777217
const A f64[1]=[9007199254740993]
""", min_count=2, selfhost_strict=True),
    Case("float_typed_mixed", "arith", "check", "err:E116", """a(n uint) uint: n*2.5
b(n int) bool: n<2.5
c(n uint) bool: 1.0 in n,2
""", min_count=3, selfhost_strict=True),
    Case("float_integer_ops", "arith", "check", "err:E116", """a(x f64) f64: x%2
b(x f64) f64: ~x
c(x f64) f64: x&7
d() { x=4.0; x<<=2 }
e() { x=3; x<<=true; x>>=1.5 }
f(x word,b bool) word: x>>b
g(b bool) bool: b<<b
const BAD_SHIFT=1<<true
""", min_count=9, must_contain=("shift count must be an integer, got 'bool'",), selfhost_strict=True),
    Case("f32_literal_context", "arith", "run", "pass", """import std/math
import std/math_f32
const HALF = 0.5
const THIRD = 1.0 / 3.0
const NEG_HALF = -HALF
struct Pt: x, y f32
take_f32(x f32) f32: x
id<T>(x T) T: x
ret_lit() f32: 0.5
ret_pi() f32: math.PI
pick_if(c, d bool, t f32): if c: 0.5 elif d: 1 else: t
pick_match(k uint, t f32): match k { 0: 0.5, 1: 0, _: t }
main():
 t f32 = 0.25
 u = 1.0 - t
 poly = 3.0 * t * t - 2.0 * t * t * t
 c1 = 2.0 * 3.0 * t
 c2 = (1.0 - 0.25) * t
 c3 = (1.0 / 3.0) * t
 c4 = -(1.0 + 0.5) * t
 c5 = (1 + 2) * t
 c6 = (if t < 0.5: 0.5 else: 1.0) * t
 c7 = HALF * t + NEG_HALF
 c8 = math.PI * t
 assert(u.size == 4 && poly.size == 4 && c1.size == 4 && c2.size == 4 && c3.size == 4 && c4.size == 4 && c5.size == 4 && c6.size == 4 && c7.size == 4 && c8.size == 4)
 assert(u == 0.75 && c1 == 1.5 && c2 == 0.1875 && c4 == -0.375 && c5 == 0.75 && c6 == 0.125 && c7 == -0.375)
 third f32 = 1.0 / 3.0
 assert(1.0 / 3.0 == third && third == 1.0 / 3.0 && THIRD == third && 1 / 2 > t && 0.0 <= t <= 1.0 && 0.5 > t && t < 0.5)
 assert((0.5 + 0.25 in u, 1.0) && (u in 0.25, 0.75))
 assert(take_f32(0.5) == 0.5 && take_f32(-1.0) == -1.0 && take_f32(ret_lit()) == 0.5 && take_f32(ret_pi()) == math.PI)
 assert(math.f64_bits(take_f32(-0.0) as f64) == 0x8000_0000_0000_0000)
 assert(math.f64_bits(take_f32(0.1) as f64) == 0x3fb9_9999_a000_0000)
 assert(math.f64_bits(take_f32(1e-45) as f64) == 0x36a0_0000_0000_0000)
 assert(take_f32(1.000000059604644775390625) == 1.0)
 assert(take_f32(1.000000059604645) as f64 == 1.00000011920928955078125)
 g1 f32 = id(1.0 + 0.5); g2 f32 = id(math.PI)
 assert(g1 == 1.5 && g2 == math.PI)
 p = Pt{0.5, -1.0}
 arr f32[2] = [0.5, -1.0]; arr[0] = 0.25; arr[1] += 0.5
 a1 = [0.5, t]; a2 = [1, t]
 assert(p.x == 0.5 && p.y == -1.0 && arr[0] == 0.25 && arr[1] == -0.5 && a1[0].size == 4 && a2[0].size == 4 && a1[0] == 0.5 && a2[0] == 1.0)
 i1 = pick_if(true, false, t); i2 = pick_if(false, true, t); m1 = pick_match(0, t); m2 = pick_match(1, t)
 assert(i1.size == 4 && i2.size == 4 && m1.size == 4 && m2.size == 4 && i1 == 0.5 && i2 == 1.0 && m1 == 0.5 && m2 == 0.0)
 def_half = HALF
 assert(def_half.size == 8 && def_half == 0.5)
 b byte = 1
 sum_u = (200 + 200) + b; arr_u = [256, b]; if_u = if false: 256 else: b
 assert(sum_u == 401 && arr_u[0] == 256 && arr_u[1] == 1 && if_u == 1)
 assert(math.abs_f32(poly - math.smoothstep_f32(0.0, 1.0, t)) == 0.0 && math.lerp_f32(0.0, 4.0, t) == 1.0)
 assert(math.abs_f32(math.sin_f32(math.PI * 0.5) - 1.0) < 1e-6 && math.abs_f32(math_f32.cos_f32(math_f32.PI) + 1.0) < 1e-6)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("f32_narrow_err", "arith", "check", "err:E116", """const HALF = 0.5
const F64 f64 = 0.5
const CASTED = 0.5 as f64
const BAD f32 = F64
take_f32(x f32) f32: x
r1(y f64) f32: y
r2(a f32, y f64) f32: a + y
r3() f32: F64
r4() f32: CASTED
r5(y f64):
 x f32 = y
 x += y
 _ = take_f32(y)
 g = HALF
 z f32 = g
 _ = x + z
r6(v f64) ?f32: v
""", min_count=10, selfhost_strict=True,
         must_contain=("check range and precision before 'y as f32'",
                       "check range and precision before 'as f32'",
                       "expected '?f32', got 'f64' (check range and precision before 'v as f32')")),
    Case("float_minmax", "arith", "run", "pass", """import std/math

struct Range: lo f32, hi f64
extend(r *Range, x f32):
 r.lo min= x
 r.hi max= x as f64
levels(xs const []f32) (f32,f64):
 low f32=0.0; high=0.0
 for x in xs:
  low min= x
  high max= x as f64
 (low,high)
select(r *Range,a,b const []uint,i,j uint,x,y f64):
 r.hi min= if a[i] < b[j+1]: x else: y
main():
 neg=math.f64_from_bits(1<<63)
 r=Range{neg as f32 neg}
 extend(&r,0.0)
 extend(&r,math.nan() as f32)
 assert(math.f64_bits(r.lo as f64)==1<<63 && math.f64_bits(r.hi)==1<<63)
 xs f32[5]=[2.0,-0.5,math.nan() as f32,4.0,-0.25]
 for x in xs: extend(&r,x)
 lo,hi=levels(xs[..])
 assert(lo == -0.5 && hi == 4.0 && lo == r.lo && hi == r.hi)
 a uint[3]=[13,2,3]; b uint[3]=[2,3,4]
 select(&r,a[..],b[..],0,0,1.0,2.0)
 assert(r.hi==2.0)
 r.hi=math.f64_from_bits(0x7ff8_0000_0000_0123)
 extend(&r,8.0)
 assert(math.f64_bits(r.hi)==0x7ff8_0000_0000_0123)

""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("float_paired_minmax", "arith", "run", "pass", """import std/math

extrema<T>(xs,ys const []T,low,high T) (T,T):
 assert(xs.len==ys.len)
 for i..xs.len:
  a=xs[i]; b=ys[i]
  low min= a; low min= b
  high max= a; high max= b
 (low,high)
main():
 neg=math.f64_from_bits(1<<63)
 nan=math.f64_from_bits(0x7ff8_0000_0000_0017)
 x=[neg,nan,3.0,nan]; y=[0.0,-2.0,nan,nan]
 a,b=extrema(x[..1],y[..1],1.0,-1.0)
 assert(math.f64_bits(a)==1<<63 && math.f64_bits(b)==1<<63)
 c,d=extrema(x[..],y[..],nan,nan)
 assert(math.f64_bits(c)==math.f64_bits(nan) && math.f64_bits(d)==math.f64_bits(nan))
 u f32[3]=[nan as f32,3.0,nan as f32]
 v f32[3]=[-2.0,nan as f32,nan as f32]
 lo,hi=extrema(u[..],v[..],0.0 as f32,0.0 as f32)
 assert(lo == -2.0 && hi == 3.0)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("f32_slice_mix", "arith", "run", "pass", """mix(d []f32, a,b const []f32):
 assert(d.len == a.len && a.len == b.len)
 for i..d.len: d[i] = a[i] * 0.75 + b[i] * 0.25
scaled(d []f32, a,b const []f32, k f32):
 assert(d.len == a.len && a.len == b.len)
 for i..d.len: d[i] = k * a[i] - b[i]
main() uses panic:
 a f32[73]; b f32[73]; d f32[73]
 for i..73 { a[i] = ((i*11+19)%31) as f32; b[i] = ((i*7+3)%37) as f32 }
 for n..66:
  if !(n in 0,1,15,16,17,31,32,33,65): continue
  for i..73: d[i] = -1.0
  mix(d[3..3+n],a[1..1+n],b[2..2+n])
  for i..n: assert(d[3+i] == a[1+i]*0.75 + b[2+i]*0.25)
  assert(d[2] == -1.0 && d[3+n] == -1.0)
 // (1 + 2^-23)^2 rounds to 1 + 2^-22 before subtraction.
 for i..73 { a[i] = 1.00000011920928955078125; b[i] = 1.0000002384185791015625 }
 scaled(d[..],a[..],b[..],a[0])
 for i..73: assert(d[i] == 0.0)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("f32_pointwise", "arith", "run", "pass", """mut calls uint
step() f32 uses state:
 calls++
 calls as f32
bus(d []f32, a,b const []f32, gain f32) uses state:
 assert(d.len == a.len && a.len == b.len)
 for i..d.len: d[i] = a[i] * b[i]
 for i..d.len: d[i] *= gain
 for i..d.len: d[i] += b[i] * 0.25
 for i..d.len: d[i] = 0.5 - d[i]
 // An effectful source must still be evaluated once per element.
 for i..d.len: d[i] -= step()
side_power(d []f32, x const []f32, left,right f32):
 assert(d.len == x.len)
 for i..d.len: d[i] = left*x[i] - x[i]*right
 for i..d.len: d[i] *= d[i]
main() uses panic state:
 a f32[67]; b f32[67]; out f32[69]
 for i..67 { a[i] = (i%37) as f32; b[i] = (i%23) as f32 }
 for n in [0,3,4,7,8,15,16,17,29,32,67]:
  calls = 0
  for i..69: out[i] = 99.0
  bus(out[1..1+n],a[..n],b[..n],0.75)
  assert(calls == n && out[0] == 99.0 && out[n+1] == 99.0)
  for i..n: assert(out[i+1] == 0.5 - (a[i]*b[i]*0.75 + b[i]*0.25) - ((i+1) as f32))
  side_power(out[1..1+n],a[..n],0.75,0.25)
  assert(out[0] == 99.0 && out[n+1] == 99.0)
  for i..n: assert(out[i+1] == a[i]*a[i]*0.25)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("f32_slice_mix_overlap", "arith", "run", "pass", """add(d []f32, a,b const []f32):
 assert(d.len == a.len && a.len == b.len)
 for i..d.len: d[i] = a[i] + b[i]
large(d []f32, a,b const []f32):
 assert(d.len == 4097 && a.len == 4097 && b.len == 4097)
 for i..4097: d[i] = a[i] - b[i]
main() uses panic mem:
 x f32[4098]; y f32[4097]
 for i..4097: y[i] = 1.0
 // Each write feeds a subsequent read, including across block boundaries.
 for gap in 1..18:
  for i..67: x[i] = 0.0
  trust { add(x[gap..gap+49], x[..49], y[..49]) }
  for i..49: assert(x[gap+i] == (1+i/gap) as f32)
 for i..4098: x[i] = 9.0
 // A large immediate uses the saved range bound and a scalar tail.
 trust { large(x[..4097], x[..4097], y[..]) }
 for i..4097: assert(x[i] == 8.0)
 assert(x[4097] == 9.0)
""", selfhost_strict=True),
    Case("f32_slice_mix_short", "arith", "run", "trap:0x05", """mix(d []f32, a,b const []f32):
 for i..d.len: d[i] = a[i] * 0.75 + b[i] * 0.25
main() uses io panic:
 d f32[33]; a f32[33]; b f32[32]
 mix(d[..],a[..],b[..])
 print_u(d[32] as uint)
""", selfhost_strict=True),
    Case("slice_header_snapshot", "arith", "run", "pass", """struct Block: data str
mut calls uint
read(s str) uint uses state:
 calls++
 s.len
mutate(s str, v *Block) uint uses state:
 // This field use disappears when the condition folds. The slice is still by value.
 if false: calls = s.len
 v.data = "q"
 read(s)
main() uses state panic:
 v = Block{data="quality"}
 n = mutate(v.data, &v)
 assert(n == 7 && v.data == "q" && calls == 1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("full_slice_arguments", "arith", "run", "pass", """import std/vec
mut seen uint
check_length(n uint) bool uses state:
 seen += n
 (n & 1) != 0
mix(d []f32, a,b const []f32, x,y f32):
 assert(d.len == a.len && a.len == b.len)
 for i..d.len: d[i] = a[i] * x + b[i] * y
copy(d []f32, a const []f32) uses state panic:
 assert(d.len == a.len && check_length(a.len))
 for i..d.len: d[i] = a[i]
main() uses state alloc mem panic:
 use a = vec.zeros<f32>(65)
 use b = vec.zeros<f32>(65)
 use d = vec.zeros<f32>(65)
 for i..65 { a[i] = (i*3) as f32; b[i] = (i*5) as f32 }
 copy(d[..], a[..])
 for i..65: assert(d[i] == a[i])
 mix(d[..], a[..], b[..], 0.75, 0.25)
 for i..65: assert(d[i] == (i as f32) * 3.5)
 mix(d[1..64], a[..63], b[2..], 0.25, 0.75)
 for i..63: assert(d[i+1] == (i as f32)*4.5 + 7.5)
 assert(d[0] == 0.0 && d[64] == 224.0 && seen == 65)
 for n..65:
  d[n] = -1.0
  mix(d[..n], a[..n], b[..n], 0.25, 0.75)
  for i..n: assert(d[i] == (i as f32)*4.5)
  assert(d[n] == -1.0)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
]
