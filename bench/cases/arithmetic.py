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
        selfhost_strict=True,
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
idx() *?uint uses mem:
 N += 1
 &V
main() uses io mem:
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
]
