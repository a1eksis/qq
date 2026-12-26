from . import Case, ALL_RT_PROFILES, ALL_RT_INTERP_PROFILES

_RECEIPT = """struct Receipt: n uint
Receipt.close() uses io: print_u(n)
"""
_GENERIC = """struct Mark<T>: n uint
mark<T>(x T) Mark<Mark<T>>: Mark<Mark<T>>{3}
struct Box<T>: f T
pack<T>(x T) Box<T>: Box<T>{x}
"""
_COUNTER = """mut seen=0
struct Count: n uint
Count.close() uses state: seen+=n
"""
_IO_ERROR = ("closure performs undeclared effect(s): io",)

# Keep Arena provenance precise when a closure has more than the 62-bit flow
# mask can represent. The Arena owner is deliberately the final capture.
_WIDE_ARENA_CAPS = "\n".join(f"  d{i}=0" for i in range(64))
_WIDE_ARENA_SUM = " + ".join(["s.len", *(f"d{i}" for i in range(64))])
_WIDE_ARENA_CAPTURE = (
    "import std/mem\n"
    "f() uses alloc:\n"
    " ar=mem.arena_new(256)\n"
    " if s=ar.dup(\"hello\"):\n"
    f"{_WIDE_ARENA_CAPS}\n"
    f"  c Fn() uint uses alloc = || {{ {_WIDE_ARENA_SUM}; ar.reset(); s.len }}\n"
    "  _=c()\n"
)

def _io_limit(name, code, count=1):
    return Case(name, "cap", "check", "err:E105", _RECEIPT + code,
                must_contain=_IO_ERROR, min_count=count, selfhost_strict=True)

CASES = [
    Case(
        "closure_alias_effect_once", "cap", "check", "err:E105",
        _RECEIPT + """take(f Fn() uint) uint: f()
main() uses io:
 n=7
 p=|| { r=Receipt{n}; n }
 q=|| p()
 r=|| q()
 _=take(r)
""", must_contain=_IO_ERROR, must_not_contain_re=r"(?s)error\[E105\].*error\[E105\]", selfhost_strict=True,
    ),
    _io_limit("closure_generic_invoke", """_call<T>(x T) uint: x()
run<T>(x T) uint: _call(x)
main() uses io:
 n=7
 f=|| { r=Receipt{n}; n }
 _=run(f)
"""),
    Case(
        "closure_generic_adapter_effect_once", "cap", "check", "err:E105",
        _RECEIPT + """_call<T>(x T) uint: x()
run<T>(x T) uint: _call(|| x())
main() uses io:
 n=7
 _=run(|| { r=Receipt{n}; r.close(); n })
""", must_contain=("function 'run",), must_not_contain_re=r"(?s)error\[E105\].*error\[E105\]", selfhost_strict=True,
    ),
    _io_limit("closure_generic_adapter", """pure_cb(f Fn() uint) uint: f()
run<T>(x T) uint uses io:
 a=|| x()
 b=|| a()
 pure_cb(b)
main() uses io:
 n=7
 _=run(|| { r=Receipt{n}; n })
"""),
    _io_limit("closure_generic_slots", """take(f Fn() uint) uint: f()
_run<A,B>(a A,b B) uint:
 copy=b
 take(copy)
main() uses io:
 n=7; m=5
 p=|| { r=Receipt{n}; n }
 q=|| m
 _=_run(b=p,a=q)
"""),
    _io_limit("closure_generic_return", """id<T>(x T) T: x
relay<T>(x T): id(x)
pure<T>(x T) Fn() uint { return id(x) }
take(f Fn() uint) uint: f()
main() uses io:
 a=7; b=3
 p=|| { r=Receipt{a}; a }
 x=relay(id(p))
 _=take(x)
 _=pure(|| { r=Receipt{b}; b })
""", count=2),
    Case(
        "closure_generic_cleanup", "cap", "run", "pass",
        _COUNTER + """id<T>(x T) T: x
_skip<T>(x T) uint: 2
_call<T>(x T) uint: x()
_relay<T>(x T) uint: _call(x)
quiet() uint:
 n=7
 p=|| { c=Count{n}; n }
 _skip(|| p())+_skip(|| { c=Count{n}; n })+_relay(|| n)
main() uses state:
 assert(quiet()==11 && seen==0)
 n=5
 p=|| { c=Count{n}; n }
 assert(_relay(p)==5 && seen==5)
 alias=id(id(p))
 assert(seen==5 && alias()==5 && seen==10)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    _io_limit("closure_alias_join", """take(f Fn(uint) uint) uint: f(4)
main() uses io:
 a=7; b=3
 loud=|x uint| { r=Receipt{a}; x }
 quiet=|x uint| x+b
 choice=if b==3: quiet else: loud
 copy=choice
 _=take(copy)
"""),
    Case(
        "closure_alias_join_mismatch", "cap", "check", "err:E116",
        _COUNTER + _RECEIPT + """main() uses io state:
 a=7; b=3
 count=|x uint| { r=Count{a}; x }
 loud=|x uint| { r=Receipt{b}; x }
 choice=if a==7: count else: loud
 _=choice
 _=later()
later(): 3
""", must_contain=("incompatible branch types",), must_not_contain_re=r"(?s)error\[E116\].*error\[E116\]", selfhost_strict=True,
    ),
    _io_limit("closure_alias_nested_hint", """main() uses io:
 a=7; b=3
 quiet=|x uint| x+b
 loud=|x uint| { r=Receipt{a}; x }
 choice=if b==3: quiet else: if a==7: loud else: |x uint| { r=Receipt{b}; x }
 _=choice
"""),
    Case(
        "closure_alias_join_ok", "cap", "run", "pass",
        _COUNTER + """take(f Fn(uint) uint uses state) uint uses state: f(4)
main() uses state:
 a=7; b=11; c=3
 count=|x uint| { r=Count{a}; x }
 quiet=|x uint| x+c
 slot=if c==0: count else: if b==11: quiet else: |x uint| { r=Count{a}; x }
 slot=match c { 3: |x uint| { r=Count{b}; x }; _: count }
 copy=slot
 wrap=|x uint| copy(x)
 assert(take(wrap)==4 && seen==11 && quiet(4)==7)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    _io_limit("closure_alias_generic_anchor", _GENERIC + """sample<T>(box Box<T>, f T): _=f
main() uses io:
 a=7; b=11; c=3; d=2
 box Box<Fn() uint>=.{|| c}
 p=|| { r=Receipt{a}; a }
 sample(box,p)
 sample(box,|| { r=Receipt{b}; b })
 m Mark<Mark<Fn() uint>>=mark(|| { r=Receipt{c}; c })
 q=|| { r=Receipt{d}; d }
 narrow Box<Fn() uint>=pack(q)
""", count=4),
    Case(
        "closure_alias_generic_slots_ok", "cap", "check", "pass",
        _RECEIPT + _GENERIC + """pair<T>(x T,y T) uint uses io: x()+y()
both<U,V>(x U,y V) uint uses io: x()+y()
nest<T>(x T) Box<Box<T>>: Box<Box<T>>{pack(x)}
main() uses io:
 a=7; b=11
 p=|| { r=Receipt{a}; a }
 q=|| { r=Receipt{b}; b }
 wide Box<Fn() uint uses io>=pack(p)
 wrapped Box<Box<Fn() uint uses io>>=nest(q)
 _=pair(p,q)
 _=mark(p)
 m Mark<Mark<Fn() uint>>=mark(|| a+1)
 _=both(|| a+3,|| { r=Receipt{b}; b })
""", selfhost_strict=True,
    ),
    Case(
        "closure_alias_unbound", "cap", "check", "err:E116",
        _COUNTER + """struct Log: n uint
Log.close() uses io: print_u(n)
ignore<T>(v T): _=v
main() void uses state io:
 a=7; b=11
 p=|| { r=Count{a}; a }
 q=|| { r=Log{b}; b }
 _=if a==7: p else: q
 ignore(match b { 11: q; _: p })
""", must_contain=("incompatible branch types",), min_count=2, selfhost_strict=True,
    ),
    Case(
        "closure_alias_join_discard_ok", "cap", "check", "pass",
        _COUNTER + """struct Log: n uint
Log.close() uses io: print_u(n)
main() void uses state io:
 a=7; b=11
 p=|| { r=Count{a}; a }
 q=|| { r=Log{b}; b }
 _=if a==7 { if b==11: p else: q } else { p }
 if a==7: p else: q
""", selfhost_strict=True,
    ),
    _io_limit("closure_alias_block", """take(f Fn(uint) uint) uint: f(4)
main() uses io:
 a=7
 loud=|x uint| { r=Receipt{a}; x }
 choice=trust { copy=loud; copy }
 _=take(choice)
"""),
    Case(
        "closure_alias_block_ok", "cap", "check", "pass",
        _RECEIPT + """main() uses io:
 a=7; b=11
 slot=|x uint| { r=Receipt{a}; x }
 slot=trust { |x uint| { r=Receipt{b}; x } }
 _=slot(4)
""", selfhost_strict=True,
    ),
    _io_limit("closure_alias_rebind", """take(f Fn(uint) uint) uint: f(4)
main() uses io:
 a=7; b=3
 cb=|x uint| { r=Receipt{a}; x }
 slot=|x uint| x+b
 slot=cb
 alias=slot
 _=take(alias)
"""),
    Case(
        "closure_alias_rebind_ok", "cap", "run", "pass",
        _COUNTER + """take(f Fn(uint) uint uses state) uint uses state: f(4)
main() uses state:
 a=7; b=3
 cb=|x uint| { r=Count{a}; x }
 slot=|x uint| { r=Count{b}; x }
 slot=cb
 alias=slot
 assert(take(alias)==4 && seen==7)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    _io_limit("closure_alias_cleanup", """take<T>(other T,f Fn(uint) uint) uint: f(4)
main() uses io:
 a=7; b=3
 cb=|x uint| { r=Receipt{a}; x }
 alias=cb
 other=|x uint| x+b
 _=take(other,alias)
"""),
    _io_limit("closure_alias_field", """struct Box<T>: value T
main() uses io:
 a=7
 cb=|x uint| { r=Receipt{a}; x }
 _=Box<Fn(uint) uint>{cb}
"""),
    Case(
        "closure_alias_contexts", "cap", "run", "pass",
        """mut seen=0
struct Receipt: n uint
Receipt.close() uses state: seen+=n
take<T>(other T,f Fn(uint) uint) uint: f(4)
allow(f Fn(uint) uint uses state) uint uses state: f(4)
main() uses state:
 a=7; b=3
 cb=|x uint| { r=Receipt{a}; x }
 alias=cb
 other=|x uint| x+b
 assert(take(alias,other)==7 && allow(alias)==4 && seen==7)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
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
        "w143_clos_wide_capture_arena_e130_err", "temporal", "check", "err:E130",
        _WIDE_ARENA_CAPTURE,
        must_contain=("use of 's' invalidated by mutation of 'ar'",), selfhost_strict=True,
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
