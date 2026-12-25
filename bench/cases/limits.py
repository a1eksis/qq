from . import ALL_RT_INTERP_PROFILES, DEV_RT_PROFILES, INTERP_ONLY_PROFILE, Case

_BOUND_WHILE = """mut closed=0
struct Leaf: n uint
Leaf.close() uses state { closed+=n; n=0 }
next(i *uint) ?Leaf:
 if *i==2: return none
 *i+=1
 Leaf{*i}
main() uses state:
 i=0
 while x=next(&i) inv x.n==i:
"""

CASES = [
    *[
        Case("loop_inv_" + name, "arith", "run", "trap:0x06",
             "main():\n n=0\n " + loop + "\n", profiles=INTERP_ONLY_PROFILE + DEV_RT_PROFILES,
             selfhost_strict=True)
        for name, loop in [
            ("empty", "for i..0 inv false: n++"),
            ("terminal", "for i..3 inv i<3: n++"),
            ("false", "while false inv false: n++"),
            ("continue", "while n<2 inv n<2 { n++; continue }"),
            ("inclusive", "for i in 0xffff_ffff_ffff_ffff..=0xffff_ffff_ffff_ffff inv n==0: n++"),
            ("defer", "for i..=0 inv n==0 { defer n=1; continue }"),
            ("guard", "for i..=0 inv n==0 { n++; n==0 else continue }"),
            ("iter", "a=[0,1]\n for x in a if x>0 inv n==0: n++"),
            ("filter_pre", "for i in 1..=2 if i==2 inv n>0: n++"),
            ("filter_post", "for i..2 if i==1 inv n==0 { defer n++; continue }"),
        ]
    ],
    Case(
        "loop_inv_skip", "arith", "run", "pass",
        """main():
 a=[0,1]
 n=0
 for x in a if x>0 inv x>0 && n==0 { n++; break }
 assert(n==1)
 for i..3 if i==1 inv i==1: n+=i
 for i in 1..=2 if false inv false: n++
 for i..0 if true inv false: n++
 assert(n==2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "loop_inv_release", "arith", "run", "pass",
        """f(x uint) uint req x>0 ens ret>0: x
main():
 for i..1 inv false: assert(f(i+1)==1)
 for i..2 if i>0 inv false: assert(i==1)
""", profiles=(("interp", ("-t", "interp", "--release")), ("nat-rel", ("-t", "native", "--release"))),
        selfhost_strict=True,
    ),
    Case(
        "req_ens_release_trap", "arith", "run", "trap:0x02",
        """f(x uint) uint req x>0 ens ret>0: x
main():
 assert(f(0)==0)
""", profiles=(("interp", ("-t", "interp", "--release")), ("nat-rel", ("-t", "native", "--release"))),
        selfhost_strict=True,
    ),
    Case(
        "hmac_sha256_oversize_traps", "cap", "run", "trap:0x02",
        """import std/crypto as crypto
main() uses alloc mem:
 data byte[1]
 p = data.ptr as const *byte
 msg = trust { p[..0x1fff_ffff_ffff_ffc0] as str }
 tag = crypto.hmac_sha256_str("k", msg)
 assert(tag.as_str()[0] == 0 && tag.as_str()[31] == 0)
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "req_ens_release_unchecked", "arith", "run", "pass",
        """f(x uint) uint req x>0 ens ret>0: x
main():
 assert(f(0)==0)
""", profiles=(("nat-unc", ("-t", "native", "--release", "--unchecked")),),
        selfhost_strict=True,
    ),
    Case(
        "loop_inv_binding", "temporal", "run", "pass",
        _BOUND_WHILE + """  defer closed+=5
  if i==1: continue
  _=x.n
 assert(closed==13)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[
        Case("loop_inv_binding_" + name, "temporal", "check", expected,
             _BOUND_WHILE + "  " + body + "\n", selfhost_strict=True)
        for name, body, expected in [
            ("close", "if i==1: x.close()", "err:E123"),
            ("continue", "x.close()\n  continue", "err:E123"),
            ("move", "t=x\n  _=t.n", "err:E123"),
            ("break", "x.close()\n  break", "pass"),
        ]
    ],
    Case(
        "c10_arr_over_1gib_err", "arith", "check", "err:E117",
        """f():
 a byte[1073741825]
 _ = a
""",
        selfhost_strict=True,
    ),
    Case(
        "sl_shallow_err", "arith", "check", "err:E136",
        """main() uint { a = 1; b = 2; c = 3; a + b + c }
""",
        check_flags=("--stack-limit", "32"),
        selfhost_strict=True,
    ),
    Case(
        "sl_big_local_err", "arith", "check", "err:E136",
        """main() uint { buf byte[2048]; buf[0] = 7; buf[0] as uint }
""",
        check_flags=("--stack-limit", "1024"),
        selfhost_strict=True,
    ),
    Case(
        "sl_chain_err", "arith", "check", "err:E136",
        """c() uint { x byte[64]; x[0] as uint }
b() uint { x byte[64]; c() + (x[0] as uint) }
a() uint { x byte[64]; b() + (x[0] as uint) }
main() uint: a()
""",
        check_flags=("--stack-limit", "200"),
        must_contain=("a -> b -> c",),
        selfhost_strict=True,
    ),
    Case(
        "sl_direct_rec_err", "arith", "check", "err:E136",
        """r(n uint) uint: if n == 0: 0 else: r(n - 1)
main() uint: r(3)
""",
        check_flags=("--stack-limit", "65536"),
        must_contain=("r -> r",),
        selfhost_strict=True,
    ),
    Case(
        "sl_mutual_rec_err", "arith", "check", "err:E136",
        """f(n uint) uint: if n == 0: 0 else: g(n - 1)
g(n uint) uint: if n == 0: 0 else: f(n - 1)
main() uint: f(2)
""",
        check_flags=("--stack-limit", "65536"),
        must_contain=("f -> g -> f",),
        selfhost_strict=True,
    ),
    Case(
        "sl_indirect_fnptr_err", "arith", "check", "err:E136",
        """hi() uint: 1
main() uint { p = hi; p() }
""",
        check_flags=("--stack-limit", "65536"),
        must_contain=("indirect",),
        selfhost_strict=True,
    ),
    Case(
        "sl_h6_use_close_rec_err", "arith", "check", "err:E136",
        """struct R: x uint
R.close(): r(1)
r(n uint): r(n)
main():
 s = R{x=1}
 use p = &s
 _ = p
""",
        check_flags=("--stack-limit", "4096"),
        selfhost_strict=True,
    ),
    Case(
        "sl_h6_glob_rec_err", "arith", "check", "err:E136",
        """rec(n uint) uint: if n == 0: 0 else: rec(n - 1)
mut G = rec(100)
main() uint: 0
""",
        check_flags=("--stack-limit", "4096"),
        selfhost_strict=True,
    ),
    Case(
        "sl_h6_req_inv_rec_err", "arith", "check", "err:E136",
        """r1(n uint) uint: if n == 0: 0 else: r1(n - 1)
r2(n uint) uint: if n == 0: 0 else: r2(n - 1)
f(x uint) uint req r1(x) == 0: x
main() uint:
 _ = f(1)
 for i..2 inv r2(i) == 0:
  _ = i
 0
""",
        check_flags=("--stack-limit", "4096"),
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "sl_h7_sret_err", "arith", "check", "err:E136",
        """struct Big: d byte[1024]
mk() Big { Big{} }
main(): _ = mk()
""",
        check_flags=("--stack-limit", "1500"),
        selfhost_strict=True,
    ),
    Case(
        "sl_h7_param_big_err", "arith", "check", "err:E136",
        """struct Big: d byte[512]
take(b Big) uint: b.d[0] as uint
main() uint { b Big; take(b) }
""",
        check_flags=("--stack-limit", "700"),
        selfhost_strict=True,
    ),
    Case(
        "sl_h7_param_small_err", "arith", "check", "err:E136",
        """struct Sm: a uint, b uint
take(s Sm) uint: s.a + s.b
main() uint: take(Sm{a=1 b=2})
""",
        check_flags=("--stack-limit", "40"),
        selfhost_strict=True,
    ),
    Case(
        "a3_c5_generic_pair_1gib_err", "arith", "check", "err:E117",
        """struct Pair<T>: a T, b T
struct Big: d byte[644245094]
f():
 x = Pair<byte>{a=1 b=2}
 _ = x
 y Big
 z = Pair<Big>{a=y b=y}
 _ = z
""",
        selfhost_strict=True,
    ),
    Case(
        "a4_11_gen_fn_1gib_err", "arith", "check", "err:E117",
        """f<T>(x ?*T[200000000]): _ = x
g():
 f<byte>(none)
 f<uint>(none)
""",
        selfhost_strict=True,
    ),
    Case(
        "a4_21_sl_sret16_err", "arith", "check", "err:E136",
        "struct S: a uint, b uint\nmk() S { S{a=1 b=2} }\nmain():\n" + " _ = mk()\n" * 100,
        check_flags=("--stack-limit", "256"),
        selfhost_strict=True,
    ),
    Case(
        "a4_22a_sl_if_err", "arith", "check", "err:E136",
        """struct Big: d byte[512]
main(c bool):
 a Big
 _ = if c { a } else { a }
""",
        check_flags=("--stack-limit", "800"),
        selfhost_strict=True,
    ),
    Case(
        "a4_22b_sl_match_err", "arith", "check", "err:E136",
        """struct Big: d byte[512]
main(n uint):
 a Big
 _ = match n { 0: a, _: a }
""",
        check_flags=("--stack-limit", "800"),
        selfhost_strict=True,
    ),
    Case(
        "a4_22c_sl_str_temps_err", "arith", "check", "err:E136",
        "main():\n" + ' _ = "s"\n' * 50,
        check_flags=("--stack-limit", "256"),
        selfhost_strict=True,
    ),
    Case(
        "a4_22d_sl_if_bind_err", "arith", "check", "err:E136",
        """struct Big: d byte[512]
main():
 a ?Big
 if x = a { _ = x.d[0] }
""",
        check_flags=("--stack-limit", "800"),
        selfhost_strict=True,
    ),
    Case(
        "a4_23_sl_opt_coerce_err", "arith", "check", "err:E136",
        """struct B: d byte[8192]
main():
 a = B{}
 o ?B = none
 x = o ?? a
 _ = x
""",
        check_flags=("--stack-limit", "22000"),
        selfhost_strict=True,
    ),
    Case(
        "a5_l2_pat_or_stack_err", "arith", "check", "err:E136",
        "struct B: d byte[4096]\nenum E: A(B), C(B), D\nmain(e E):\n match e:\n  A(x) | C(x): _ = x.d[0]\n  D: _ = 0\n",
        check_flags=("--stack-limit", "2048"),
        selfhost_strict=True,
    ),
    Case(
        "w104_enum_cleanup_stack", "arith", "check", "err:E136",
        """enum Phase: red blue
Phase.close() { a byte[2048]; a[0]=1; assert(a[0]==1) }
main(): use c=Phase.blue
""", check_flags=("--stack-limit", "800"), must_contain=("Phase.close",), selfhost_strict=True,
    ),
    Case(
        "w105_match_stack", "arith", "check", "err:E136",
        """struct B: d byte[4096]
enum E: A(B), N
main(e *E): match e { E.A(x): _=x.d[0], E.N: _=0 }
""", check_flags=("--stack-limit", "2048"), selfhost_strict=True,
    ),
    Case(
        "w118_named_layout_errors", "arith", "check", "err:E117",
        """enum Tree: Branch((Tree,uint)), End
enum Cycle<T>: More((Cycle<T>,uint)), End
struct Bad<T>: item Bad<T>
f(tree Tree, b Bad<uint>, c Cycle<byte>): _=0
""", min_count=3, must_contain=("recursive by-value type 'Tree'", "recursive by-value type 'Cycle'",
                            "recursive by-value type 'Bad'"), selfhost_strict=True,
    ),
    Case(
        "w113_recursive_value_layout", "arith", "check", "err:E117",
        """struct Direct: next Direct
struct Optional: next ?Optional
struct Zero: next Zero[0]
struct Left: right Right
enum Right: Back(Left), End
struct Tuple: pair (uint,Tuple)
""", min_count=5, must_contain=("recursive by-value",), selfhost_strict=True,
    ),
    Case(
        "w113_recursive_signature", "arith", "check", "err:E117",
        """enum E<T>: Item(E<T>), End
struct Box<T>: box Box<T>
f(e E<uint>, b Box<byte>): _=0
""", min_count=2, selfhost_strict=True,
    ),
    Case(
        "w113_unstable_layout", "arith", "check", "err:E117",
        """struct Packet: data byte[N]
const N=Packet.size+1
""", must_contain=("did not converge",), selfhost_strict=True,
    ),
    *[
        Case("array_bound_" + name, "spatial", "check", "err:" + code,
             decl + f"f(x byte[{bound}]): _=x.len\n", selfhost_strict=True)
        for name, decl, bound, code in (
            ("unknown_type", "", "Absent.size", "E102"),
            ("unknown_constant", "", "Absent.len", "E108"),
            ("scalar", "const N=3\n", "N.len", "E116"),
            ("variant", "enum Mode: size, Other\n", "Mode.size", "E116"),
            ("member", "", "word.kind", "E015"),
        )
    ],
    Case(
        "array_bound_ambiguous", "spatial", "check", "err:E118",
        "import b.*\nimport a.*\nf(x [Item.align]byte): _=x.len\n",
        extra_files=tuple((f"{m}.qq", "struct Item: n uint\n") for m in "ab"),
        must_contain=("'a.Item' or 'b.Item'",), selfhost_strict=True,
    ),
    Case(
        "array_bound_variant_field", "spatial", "check", "err:E015",
        "enum Bad: Payload(byte[Unknown.something]), End\n",
        must_not_contain_re=r"(?s)error\[E015\].*error\[E015\]", selfhost_strict=True,
    ),
    Case(
        "inference_void_array", "cap", "check", "err:E116",
        "empty(): _=0\nunused(): _=[empty()]\n", selfhost_strict=True,
    ),
    Case(
        "inference_typed_init", "cap", "run", "pass",
        """mut g uint=id(wrap(make().n))
struct Item: n uint
make(): Item{17}
wrap<T>(x T): x
id<T>(x T): x
main() uses state: assert(g==17)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "inference_global_forward_read", "cap", "check", "err:E105",
        """mut value uint=trust { get(item) }
mut item=make()
struct Item: n uint
make(): Item{17}
get<T>(x T): x.n
main() uses state { assert(value==0); assert(item.n==17) }
""", must_contain=("state",), selfhost_strict=True,
    ),
    Case(
        "inference_global_init", "cap", "run", "pass",
        """mut g=make()
struct Item: n uint
get<T>(x T): x.n
make(): Item{17}
main() uses state: assert(get(g)==17)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "inference_init_effect", "cap", "check", "err:E105",
        """mut g uint=_id(make())
make(): 17
_id<T>(v T) uint: _io(v)
_io(x uint) uint { puts("io"); x }
""", selfhost_strict=True,
    ),
    Case(
        "inference_extern_req", "cap", "check", "pass",
        """extern c() req ok(id(make()))
make(): 17
id<T>(x T): x
ok<T>(x T): x==17
""", selfhost_strict=True,
    ),
    Case(
        "inference_extern_body", "cap", "check", "err:E109",
        """extern c() req ok(make())
make(): 17
ok<T>(x T) bool: x.missing
""", selfhost_strict=True,
    ),
    Case(
        "inference_projection", "cap", "run", "pass",
        """struct Item: n uint
get<T>(x T): x.n
first<T>(x []T): x[0].n
field<T>(x T): x.0.n
main():
 assert(get(arr()[0])==7)
 assert(first(arr()[..])==7)
 assert(field((make(),1))==7)
 assert(nested()[0][0].n==7)
arr(): [make()]
nested(): [[make()]]
make(): Item{7}
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "inference_tuple_arity", "cap", "check", "err:E116",
        "first<T>(x (T,uint)) T:\n a,_=x\n a\nmain():\n _=first((1 as byte,2,3))\n",
        must_contain=("expected '(uint, uint)', got '(byte, uint, uint)'",),
        selfhost_strict=True,
    ),
    Case(
        "inference_tuple_short_arity", "cap", "check", "err:E116",
        "first<T>(x (T,uint,uint)) T:\n a,_,_=x\n a\nmain():\n _=first((1 as byte,2))\n",
        must_contain=("expected '(uint, uint, uint)', got '(byte, uint)'",),
        selfhost_strict=True,
    ),
    Case(
        "inference_callback", "cap", "run", "pass",
        """struct Item: n uint
main():
 p=make
 assert(read(p)==17)
 assert(read(|| make())==17)
 assert(apply(|x| make())==17)
 base=16
 assert(apply(|x| Item{base+x})==17)
make(): build(empty)
empty(): _=0
build<T>(f fn() T) { _=f(); Item{17} }
read<T>(f fn() T): f().n
apply<T>(f Fn(uint) T): f(1).n
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "inference_global_callback", "cap", "run", "pass",
        """struct Item: n uint
mut cb=empty
main() uses state: assert(read(make)==17)
make() uses state: build(cb)
empty(): _=0
build<T>(f fn() T) { _=f(); Item{17} }
read<T>(f fn() T): f().n
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "inference_callback_cycle", "cap", "check", "pass",
        """struct Item: n uint
main(): assert(read(make)==17)
make(): build(a)
build<T>(f fn() T) { _=f(); Item{17} }
a(): if false: b()
b(): a()
read<T>(f fn() T): f().n
""", selfhost_strict=True,
    ),
    *[
        Case("inference_callback_mixed_" + form, "cap", "run", "pass",
             """struct Item: n uint
main(): assert(read(make)==17)
make(): build(empty)
empty(): """ + prefix + """run(make)
build<T>(f fn() T): Item{17}
run<T>(f fn() T): _=f()
read<T>(f fn() T): f().n
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True)
        for form, prefix in (("tail", ""), ("return", "return "))
    ],
    Case(
        "inference_callback_void_field", "cap", "check", "err:E109",
        "main(): _=read(empty)\nempty(): _=0\nread<T>(f fn() T): f().n\n", selfhost_strict=True,
    ),
    Case(
        "inference_callback_effect", "cap", "check", "err:E105",
        """main(): _=read(make)
make() uses io { puts("io"); 17 }
read<T>(f fn() T): f()
""", selfhost_strict=True,
    ),
    Case(
        "inference_error_chain", "cap", "check", "err:E104",
        "bad() !other: e0()?\n" + "".join(f"!e{i}(): e{i+1}()?\n" for i in range(32)) + "!e32(): fail late\n",
        must_contain=("late",), selfhost_strict=True,
    ),
    *[
        Case(
            "inference_void_" + suffix, "cap", "check", "err:E116",
            f"empty(): _=0\nid<T>(x T) T: x\nunused(): _=id{args}(empty())\nmain(): _=0\n",
            selfhost_strict=True,
        )
        for suffix, args in [("inferred", ""), ("explicit", "<void>"), ("typed", "<uint>")]
    ],
    *[
        Case("inference_cycle_" + name, "cap", "check", "err:E116", code, selfhost_strict=True)
        for name, code in [
            ("self", "f(): [f()]\n"),
            ("pair", "f(): (1,g())\ng(): f()\n"),
            ("global", "mut g=f()\nf() uses state: [g]\n"),
        ]
    ],
]
