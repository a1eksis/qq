from . import Case, ALL_RT_PROFILES, ALL_RT_INTERP_PROFILES

CASES = [
    Case(
        "call_const_capture", "temporal", "check", "err:E114",
        """struct W: cb Fn() void
direct(cs const []Fn() void): cs[0]()
field(cs const []W): cs[0].cb()
pointer(p const *W): p.cb()
branch(p const *W,f Fn() void,b bool): (if b: p.cb else: f)()
choose(p const *W,f Fn() void,b bool): (match b { true => p.cb, false => f })()
fallback(cs const []?Fn() void,f Fn() void): (cs[0]??f)()
""", min_count=6, must_contain=("cannot use a closure",), selfhost_strict=True,
    ),
    Case(
        "call_const_function", "temporal", "run", "pass",
        """struct W: cb fn(uint) uint
plus(n uint) uint: n+1
apply(p const *W,cs const []fn(uint) uint) uint: p.cb(cs[0](4))
mutable(cs []Fn() uint) uint: cs[0]()
main():
 w=W{plus}
 assert(apply(&w,[plus])==6)
 n=1
 c Fn() uint=|| { n++; n }
 assert(mutable([c])==2 && n==2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "p15_par_lambda_rt_ok", "temporal", "run", "pass",
        """import std/par
import std/sync
main() uses io alloc sync panic:
 use f = par.go(|x| x * x + 1, 11)?
 assert(f.join() == 122)
 use p = sync.pool_new(2)?
 s uint[8]; d uint[8]
 for i..8: s[i] = i + 2
 par.map(&p, s[0..8], d[0..8], |x| x * 3)
 assert(d[0] == 6 && d[7] == 27)
 r1 = 0; r2 = 0
 par.join2(&p, |x| x + 10, 5, |y| y * 4, 6, &r1, &r2)
 assert(r1 == 15 && r2 == 24)
""",
        profiles=ALL_RT_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "w32_clos_uaf_after_close_e130_err", "temporal", "check", "err:E130",
        """import std/str
bad() uint uses alloc:
 b = str.buf_new(); b.push("a")
 f Fn() uint = || b.len
 b.close()
 f()
""",
        selfhost_strict=True,
    ),
    Case(
        "w33_clos_uaf_nested_e130_err", "temporal", "check", "err:E130",
        """import std/str
bad() uint uses alloc:
 b = str.buf_new(); b.push("a")
 f Fn() uint = || b.len
 g Fn() uint = || f()
 b.close()
 g()
""",
        selfhost_strict=True,
    ),
    Case(
        "w40_clos_nocap_ret_and_rt_ok", "temporal", "run", "pass",
        """_make_pure() Fn(uint) uint: |x| x * 3 + 1
_apply<T, R>(x T, f Fn(T) R) R: f(x)
_run_io(f Fn() void uses io) uses io: f()
main() uses io panic:
 p = _make_pure()
 assert(p(10) == 31)
 acc = 0
 for i..5: _run_io(|| { acc += i + 1 })
 assert(acc == 15)
 k = 4
 assert(_apply(6, |x| x * k + acc) == 39)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "w51_clos_safe_find_by_and_retain_ok", "temporal", "check", "pass",
        """import std/vec
f() uses alloc panic:
 use v = vec.new<uint>()
 v.push(1); v.push(2); v.push(3)
 target = 2
 assert((v.find_by(|p| *p == target) ?? 9) == 1)
 use ov = vec.new<vec.Vec<uint>>()
 iv = vec.new<uint>(); iv.push(5); ov.push(iv)
 ov.retain(|p| p.get(0) > 0)
 assert(ov.len == 1)
""",
        selfhost_strict=True,
    ),
    Case(
        "w60_wave4_rt_all_ok", "temporal", "run", "pass",
        """import std/str
import std/vec
main() uses alloc panic:
 use v = vec.new<uint>()
 for i..=4: v.push(i + 1)
 tot = 0
 for i, x in v: tot += i * x
 assert(tot == 40)
 sl = v[1..4]
 assert(sl.len == 3 && sl[2] == 4)
 umax = 0xffff_ffff_ffff_ffff
 cnt = 0
 for i in (umax - 1)..=umax { if i == umax: cnt += 10 else: cnt += 1 }
 assert(cnt == 11)
 tag = match (-5 as int) { -10..=-1 => 1, 0..10 => 2, _ => 3 }
 assert(tag == 1)
 use s = f"{0x2a:04X}:{5:04b}:{-7 as int:04}"
 assert(s.as_str() == "002A:0101:-007")
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "w63_clos_mut_slice_inval_e130_err", "temporal", "check", "err:E130",
        """import std/vec
f() uses alloc io:
 use v = vec.new<uint>()
 v.push(1); v.push(2)
 c Fn() void uses alloc = || { v.push(99) }
 s = v[0..v.len]
 c()
 print_u(s[0])
""",
        selfhost_strict=True,
    ),
    Case(
        "w64_clos_mut_wrapper_inval_e130_err", "temporal", "check", "err:E130",
        """import std/vec
run(cb Fn() void uses alloc) uses alloc: cb()
f() uses alloc io:
 use v = vec.new<uint>()
 v.push(1); v.push(2)
 s = v[0..v.len]
 run(|| { v.push(99) })
 print_u(s[0])
""",
        selfhost_strict=True,
    ),
    Case(
        "w65_clos_mut_iter_inval_e130_err", "temporal", "check", "err:E130",
        """import std/vec
f() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 c Fn() void uses alloc = || { v.push(99) }
 for _x in v:
  c()
""",
        selfhost_strict=True,
    ),
    Case(
        "w66_clos_call_twice_ok", "temporal", "run", "pass",
        """import std/vec
main() uses alloc panic:
 use v = vec.new<uint>()
 c Fn() void uses alloc = || { v.push(7) }
 c(); c()
 assert(v.len == 2 && v[0] == 7 && v[1] == 7)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "w68_clos_ret_borrow_uaf_e130_err", "temporal", "check", "err:E130",
        """import std/str
f() uses alloc io:
 b = str.buf_new()
 b.push("hi")
 c Fn() str = || { b.as_str() }
 s = c()
 b.close()
 puts(s)
""",
        selfhost_strict=True,
    ),
    Case(
        "w79_a64_audit6_codegen_rt_ok", "temporal", "run", "pass",
        """const K uint = 1000000
foo(a uint) uint:
 t = a + 1; u = t * 2; v = u + 3
 v + t + u
struct S: k uint
S.add(v uint) uint: k + v
S.bug(a uint) uint: add(if a > 0: foo(a) else: 1)
struct Big: a uint[32]
big_fn(x uint, b Big) uint:
 r = x + x
 r + b.a[0]
u4_iv(n uint) uint:
 acc = 0
 for i in 0..n:
  t = i + 1
  acc += K ^ (t * 7)
 acc
u4_bnd(n uint) uint:
 acc = 0
 for i in 0..n:
  acc += K ^ (K ^ (i * 7))
 acc
main() uses panic:
 s = S{k=100}
 assert(s.bug(5) == 100 + foo(5))
 b = Big{}
 b.a[0] = 7
 assert(big_fn(21, b) == 49)
 assert(u4_iv(10) == (K ^ 7) + (K ^ 14) + (K ^ 21) + (K ^ 28) + (K ^ 35) + (K ^ 42) + (K ^ 49) + (K ^ 56) + (K ^ 63) + (K ^ 70))
 assert(u4_bnd(10) == 7 * 45)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "w87_push_fstr_alias_runtime", "temporal", "run", "pass",
        """import std/str
main() uses alloc:
 use b = str.buf_new()
 b.push("abcde")
 b.push(f"|d:{b.as_str()}")
 s = b.as_str()
 b.push(f"|i:{s}")
 sub = b[1..4]
 b.push(f"|s:{sub}")
 assert(b.as_str() == "abcde|d:abcde|i:abcde|d:abcde|s:bcd")
 use b2 = str.buf_new()
 b2.push("xy")
 b2.push(f"-{b2}")
 assert(b2.as_str() == "xy-xy")
""",
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
]
