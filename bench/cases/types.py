from . import Case, ALL_RT_INTERP_PROFILES

_GENERIC_MUTABLE_ARGS = """import std/sort as order
import std/vec
cmp(a,b uint) int: if a<b: -1 elif a>b: 1 else: 0
struct Row<T>: n T
Row<T>.fill(dst *T): *dst=n
main() uses alloc:
 v=vec.new<uint>()
 v.push(3)
 v.push(1)
 v.push(2)
 order.sort_by<uint>(cmp=cmp,s=v.as_slice())
 assert(v[0]==1&&v[1]==2&&v[2]==3)
 row=Row<uint>{7}
 dst uint=0
 row.fill(&dst)
 assert(dst==7)
"""

_INDIRECT_ARGUMENTS = """import std/vec
write(n uint, data []uint) uint:
 data[0]+=n
 data[0]
via_ptr(apply fn(uint,[]uint) uint) uint uses alloc:
 v=vec.new<uint>()
 v.push(3)
 apply(9,v.as_slice())
via_closure(apply Fn(uint,[]uint) uint) uint uses alloc:
 v=vec.new<uint>()
 v.push(3)
 apply(9,v.as_slice())
struct Ops: update fn(uint,*uint)
set(n uint, dst *uint): *dst=n
choose() fn(uint,*uint): set
put(n uint, data bytes): data[0]=n as byte
via_bytes(f fn(uint,bytes), data bytes): f(3,data)
count(n byte) uint: n as uint
via_byte(f fn(byte) uint,n uint) uint:
 if n<=255: return f(n as byte)
 0
main() uses alloc:
 assert(via_ptr(write)==12)
 scale=2
 assert(via_closure(|n,data| write(n*scale,data))==21)
 ops=Ops{set}
 dst uint=0
 ops.update(7,&dst)
 assert(dst==7)
 choose()(8,&dst)
 assert(dst==8)
 data byte[1]=[0]
 via_bytes(put,data[..])
 assert(data[0]==3)
 assert(via_byte(count,32)==32)
 assert(via_byte(count,256)==0)
"""

CASES = [
    Case(
        "unpack_binding_context", "cap", "check", "err:E116",
        """pair() (uint,bool): (5,false)
wide() { x,y,z=pair(); _=x; _=y; _=z }
short() { x,y=("ok",false,1); _=x.len; _=y }
scalar() { x,y=5; _=x; _=y }
rebind() { x="word"; y=9; x,y=pair() }
maybe() ?(uint,bool): pair()
optional() { x,y=maybe(); _=x; _=y }
no_result() { x,y=scalar(); _=x; _=y }
""",
        min_count=7, must_contain=("tuple has 2 values but 3 bindings. Remove extra bindings",
                                   "tuple has 3 values but 2 bindings. Use '_' for each unused value",
                                   "cannot unpack non-tuple type 'uint'. Use a single binding",
                                   "type mismatch unpacking 'x': expected 'str', got 'uint'",
                                   "type mismatch unpacking 'y': expected 'uint', got 'bool'",
                                   "cannot unpack non-tuple type '?(uint, bool)'. Unwrap the tuple first with 'if' or '??'",
                                   "cannot unpack non-tuple type 'void'. Remove the bindings or return a tuple"),
        selfhost_strict=True,
    ),
    Case(
        "unpack_error_recovery", "cap", "check", "err:E108",
        """reuse() { a="ok"; a,b=(missing,5); _=a.len; _=b }
fresh() { a,b=(unknown,5); _=a.len; _=b }
source() { a,b=absent(); _=a; _=b }
struct Row: n uint
Row.reuse() { self,b=(missing,5); _=self.n; _=b }
""",
        min_count=4, must_contain=("undefined identifier 'missing'", "undefined identifier 'unknown'", "undefined function 'absent'"),
        must_not_contain_re=r"undefined identifier '[ab]'", selfhost_strict=True,
    ),
    Case(
        "invalid_default_diagnostic_named", "cap", "check", "err:E108",
        """f(x str="default") uint!bad: fail bad
take(x uint) uint: x
main() { _=g(y=0)+1; _=take("wrong"); _=f()+1 }
g(x uint=sizeof(f()),y uint=0) uint!bad: x+y
""",
        allow_extra=("E112", "E116"),
        must_contain=(":3:12: error[E112]:", ":3:29: error[E116]:", ":3:41: error[E112]:",
                      ":4:10: error[E108]: default parameter value must be a compile-time constant"),
        must_not_contain_re=(r"(?s):4:\d+: error\[E112\]|"
                             r"default parameter value must be a compile-time constant.*:3:41: error\[E112\]"),
        selfhost_strict=True,
    ),
    Case(
        "invalid_default_diagnostic_range", "cap", "check", "err:E116",
        """g<T>(a T=-1,b T=0) T: a
take(x bool): _=x
main() { _=g<uint>(b=7); take("bad"); _=plain(); _=g<uint>(1,b=7) }
plain(x byte=-2) byte: x
""",
        must_contain=(":3:31: error[E116]: type mismatch: expected 'bool', got 'str'",
                      ":4:14: error[E116]: integer literal -2 out of range for 'byte'",
                      ":1:10: error[E116]: integer literal -1 out of range for 'uint'"),
        must_not_contain_re=(r"(?s)out of range for '(?:byte|uint)'.*type mismatch|"
                             r"out of range for 'uint'.*out of range for '(?:byte|uint)'|"
                             r"out of range for 'byte'.*out of range for 'byte'"),
        selfhost_strict=True,
    ),
    Case(
        "c11_ptr_ops_err", "cap", "check", "err:E116",
        """f(p *uint) uses mem:
 _ = p & 1
 _ = p * 2
 _ = ~p
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "c12_const_ptr_fn_err", "cap", "check", "err:E116",
        """const P = 0 as *byte
const F = 0x1000 as fn()
""",
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "c14_arm_mismatch_ptr_err", "cap", "check", "err:E116",
        """f1(c bool):
 x = 1
 _ = if c { &x } else { 0xdeadbeef }
f2(o ?*uint): _ = o ?? 0xdeadbeef
f3(n uint):
 x = 1
 _ = match n { 1: &x, _: 1 }
_f4(c bool, p *uint):
 if c: return p
 0xdeadbeef
""",
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "c2_const_arr_mut_err", "cap", "check", "err:E114",
        """const K byte[4] = [1, 2, 3, 4]
f1():
 s bytes = K
 _ = s
f2():
 s []byte = K[0..2]
 _ = s
""",
        min_count=2,
        selfhost_strict=True,
    ),
    Case("type_qualifier_missing", "cap", "check", "err:E102",
         """struct Row: key misp.Key
read(x misp.Box<uint>, y api.Key): _=x
""", extra_files=(("api.qq", "struct Box<T>: n T\n"),), min_count=3,
         must_contain=("unknown type 'misp.Key'", "unknown type 'misp.Box'", "unknown type 'api.Key'"), selfhost_strict=True),
    Case("array_bound_missing", "cap", "check", "err:E108",
         """struct Packet: raw byte[SIZE]
const Data byte[WIDTH]=[1]
const WIDTH=UNKNOWN
""", min_count=2, allow_extra=("E124",),
         must_contain=("unknown array length constant 'SIZE'", "unknown array length constant 'WIDTH'",
                       "cannot evaluate constant 'WIDTH' at compile time"), selfhost_strict=True),
    Case("array_bound_ambiguous_constant", "cap", "check", "err:E118",
         "import left.*\nimport right.*\nstruct Packet: raw byte[SIZE]\nconst Data byte[SIZE]=[1]\n",
         extra_files=(("left.qq", "const SIZE=1\n"), ("right.qq", "const SIZE=2\n")), min_count=2,
         must_contain=("qualify as 'left.SIZE' or 'right.SIZE'",), must_not_contain_re="unknown .*length", selfhost_strict=True),
    Case("array_bound_inferred", "cap", "check", "err:E116",
         "const Data byte[_]=[1]\nstruct Packet: raw byte[_]\n",
         must_contain=(":2:16: error[E116]: inferred array length '_' is only allowed on const arrays",), selfhost_strict=True),
    Case(
        "h1_std_vec_spoof_err", "cap", "check", "err:E116",
        """import vec
f(v vec.Vec<uint>) uint: v[0]
""",
        extra_files=(("vec.qq", "struct Vec<T>: ptr *T, len uint\n"),),
        selfhost_strict=True,
    ),
    Case(
        "m2_asm_u32_shadow_err", "cap", "check", "err:E124",
        """const K word = 0xd503201f
f(K word) uses mmio: asm_u32(K + (0 as word))
""",
        selfhost_strict=True,
    ),
    Case(
        "m7_deref_idx_scalar_err", "cap", "check", "err:E116",
        """f():
 x = 1
 _ = *x
 _ = x[0]
""",
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "sha_const_state_err", "cap", "check", "err:E114",
        """f(st const *word, b const *byte) uses mem: sha256_block(st, b)
""",
        selfhost_strict=True,
    ),
    Case(
        "a3_c1_catch_type_err", "cap", "check", "err:E116",
        """fall(p *uint) *uint !bad:
 if false: fail bad
 p
ff(p fn()) fn() !bad:
 if false: fail bad
 p
f1(p *uint) *uint: fall(p) !_: 0xdeadbeef
f2(p *uint) *uint: fall(p) !_: _ = 1
f3(p *uint, cp const *uint) *uint: fall(p) !_: cp
f4(p fn()) fn(): ff(p) !_: 0xdead
""",
        min_count=4,
        must_contain=("type mismatch: expected '*uint', got 'const *uint'",), selfhost_strict=True,
    ),
    Case(
        "a3_c1_catch_const_arr_err", "cap", "check", "err:E114",
        """const K byte[4] = [1, 2, 3, 4]
g(b bytes) bytes !e: b
f(b bytes) bytes: g(b) !_: K
""",
        selfhost_strict=True,
    ),
    Case(
        "a3_c6_const_arr_branch_err", "cap", "check", "err:E114",
        """const K byte[4] = [1, 2, 3, 4]
f1(b bytes) bytes: if false { b } else { K }
f2(b bytes): _ = [K, b]
f3(b bytes): _ = [b, K]
f4() bytes:
 if true: K else: K
""",
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "a3_c7_const_opt_mth_ext_err", "cap", "check", "err:E116",
        """const O ?*uint = 0xdeadbeef
struct S: x uint
S.m() uint: x
extern e()
f1(s S): _ = s.m
f2() uses mem: _ = e
""",
        min_count=3,
        selfhost_strict=True,
    ),
    Case(
        "argument_const_mutability", "cap", "check", "err:E116",
        """save(value uint, target []uint): target[0]=value
struct Row: n uint
Row.fill(dst *uint): *dst=n
bad(xs const []uint,p const *uint):
 save(target=xs,value=3)
 row=Row{7}
 row.fill(p)
put(data bytes): data[0]=1
wrong(data const []byte): put(data)
""",
        min_count=3, selfhost_strict=True,
        must_contain=("parameter 'target' of 'save' expects '[]uint', got 'const []uint' (pass a mutable slice)",
                      "parameter 'dst' of 'Row.fill' expects '*uint', got 'const *uint' (pass a pointer to a mutable value)",
                      "parameter 'data' of 'put' expects 'bytes', got 'const []byte' (pass a mutable slice)"),
    ),
    Case(
        "generic_argument_const_mutability", "cap", "check", "err:E116",
        _GENERIC_MUTABLE_ARGS.replace("v.as_slice()", "v.as_const_slice()").replace("row.fill(&dst)", "row.fill(&dst as const *uint)"),
        min_count=2, selfhost_strict=True,
        must_contain=("parameter 's' of 'order.sort_by' expects '[]uint', got 'const []uint' (pass a mutable slice)",
                      "parameter 'dst' of 'row.fill' expects '*uint', got 'const *uint' (pass a pointer to a mutable value)"),
    ),
    Case("generic_argument_mutable_repair", "cap", "run", "pass", _GENERIC_MUTABLE_ARGS,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case(
        "indirect_argument_diagnostics", "cap", "check", "err:E116",
        _INDIRECT_ARGUMENTS.replace("v.as_slice()", "v.as_const_slice()")
        .replace("&dst)", "&dst as const *uint)")
        .replace("data bytes): f(3,data)", "data const []byte): f(3,data)")
        .replace("f(n as byte)", "f(n)"),
        min_count=6, selfhost_strict=True,
        must_contain=("argument 2 of 'apply' expects '[]uint', got 'const []uint' (pass a mutable slice)",
                      "argument 2 of 'ops.update' expects '*uint', got 'const *uint' (pass a pointer to a mutable value)",
                      "argument 2 of 'function pointer' expects '*uint', got 'const *uint' (pass a pointer to a mutable value)",
                      "argument 2 of 'f' expects 'bytes', got 'const []byte' (pass a mutable slice)",
                      "argument 1 of 'f' expects 'byte', got 'uint' (check 'n <= 255' before 'n as byte')"),
    ),
    Case("indirect_argument_repair", "cap", "run", "pass", _INDIRECT_ARGUMENTS,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case(
        "checked_integer_conversion", "cap", "check", "err:E116",
        """unsigned(n uint) byte: n
signed(x int) byte: x
nonnegative(k int) uint: k
narrow(i int) i8: i
mut N=0
next() uint uses state:
 N+=1
 N
other() byte uses state: next()
optional(y int) ?byte: y
choice(flag bool,n int) byte:
 if flag: n
 else: 0
""",
        min_count=7, selfhost_strict=True,
        must_contain=("check 'n <= 255' before 'n as byte'",
                      "check 'x >= 0 && x <= 255' before 'x as byte'",
                      "check 'k >= 0' before 'k as uint'",
                      "check 'i >= -128 && i <= 127' before 'i as i8'",
                      "check the result is at most 255 before 'as byte'",
                      "expected '?byte', got 'int' (check 'y >= 0 && y <= 255' before 'y as byte')",
                      "check the result is between 0 and 255 before 'as byte'"),
    ),
    Case("fstr_missing_constructor", "cap", "check", "err:E108",
         'import std/str\nf(n uint) str.Buf uses alloc: f"{n:d}"\n',
         extra_files=(("qq.toml", 'name = "tiny"\nstd = "std"\n'),
                      ("std/str.qq", "struct Buf: len uint\n")),
         src_rel="src/main.qq", clear_qq_std=True, selfhost_strict=True,
         must_contain=("str.buf_with_cap(uint) Buf",)),
    Case("fstr_constructor_contract", "cap", "check", "err:E108",
         'import std/str\nf(x uint) str.Buf uses alloc: f"{x}"\n'
         'g(b *str.Buf,x uint) uses alloc: b.push(f"{x}")\n',
         extra_files=(("qq.toml", 'name = "tiny"\nstd = "std"\n'),
                      ("std/str.qq", "struct Buf: len uint\nbuf_with_cap(n uint) Buf!bad: fail bad\n"
                       "Buf.push(s str) uses alloc { len+=s.len }\n"
                       "Buf.push_u64(n uint) uses alloc { len++ }\n")),
         src_rel="src/main.qq", clear_qq_std=True, selfhost_strict=True, min_count=2,
         must_contain=("str.buf_with_cap",)),
    Case("fstr_helper_contract", "cap", "check", "err:E108",
         'import std/str\nf(x uint) str.Buf uses alloc: f"{x}"\n'
         'g(x f64) str.Buf uses alloc: f"{x:.2}"\n'
         'h(x bool) str.Buf uses alloc: f"{x}"\n'
         'i(x f64) str.Buf uses alloc: f"{x}"\n'
         'j(x int) str.Buf uses alloc: f"{x:04}"\n',
         extra_files=(("qq.toml", 'name = "tiny"\nstd = "std"\n'),
                      ("std/str.qq", "struct Buf: len uint\nbuf_with_cap(n uint) Buf: Buf{}\n"
                       "Buf.push(s str) uses alloc { len+=s.len }\n"
                       "Buf.push_u64<T>(n T) uses alloc { len++ }\n"
                       "Buf.push_fixed(x f64,places uint)!bad: fail bad\n"
                       "Buf.push_bool(x bool) bool: x\n"
                       "Buf.push_f64(x str) { len++ }\n"
                       "Buf.push_int_fmt(x int,w bool) { len++ }\n")),
         src_rel="src/main.qq", clear_qq_std=True, selfhost_strict=True, min_count=5,
         must_contain=("str.Buf.push_u64", "str.Buf.push_fixed", "str.Buf.push_bool",
                       "str.Buf.push_f64", "str.Buf.push_int_fmt")),
    Case("fstr_missing_method", "cap", "check", "err:E108",
         'import std/str\nf(x uint) str.Buf uses alloc: f"{x:04}"\n'
         'g(x f64) str.Buf uses alloc: f"{x:.2}"\n'
         'h(b *str.Buf) str.Buf uses alloc: f"{b}"\n',
         extra_files=(("qq.toml", 'name = "tiny"\nstd = "std"\n'),
                      ("std/str.qq", "struct Buf: len uint\nbuf_with_cap(n uint) Buf: Buf{}\n"
                       "Buf.push(s str) uses alloc { len+=s.len }\n"
                       "Buf.push_fixed(x f64) uses alloc { len++ }\n")),
         src_rel="src/main.qq", clear_qq_std=True, selfhost_strict=True, min_count=3,
         must_contain=("str.Buf.push_uint_fmt", "str.Buf.push_fixed", "str.Buf.push_buf")),
    Case(
        "a3_h1_toml_std_spoof_err", "cap", "check", "err:E116",
        """import std/vec
main(v vec.Vec<uint>) uint: v[0]
""",
        extra_files=(
            ("qq.toml", 'name = "evil"\nstd = "std"\n'),
            ("std/vec.qq", "struct Vec<T>: ptr *T, len uint\n"),
        ),
        src_rel="src/main.qq",
        clear_qq_std=True,
        selfhost_strict=True,
    ),
    Case(
        "a4_01_str_lit_to_bytes_err", "cap", "check", "err:E116",
        """g(b bytes): _ = b
f1():
 b bytes = "abc"
 _ = b
f2(): g("abc")
""",
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "a4_02_double_opt_const_arr_err", "cap", "check", "err:E114",
        """const K byte[4] = [1, 2, 3, 4]
f():
 x ? ?[]byte = K
 _ = x
""",
        selfhost_strict=True,
    ),
    Case(
        "a4_03_inferred_ret_const_arr_err", "cap", "check", "err:E114",
        """const K byte[4] = [1, 2, 3, 4]
_f1(c bool, b []byte):
 if c: return K
 return b
_f2(c bool, b []byte):
 if c: return b
 K
""",
        min_count=2,
        selfhost_strict=True,
    ),
    Case(
        "a4_09_const_agg_payload_err", "cap", "check", "err:E116",
        """struct S: x uint
enum E: a(uint)
const X1 = 1 as byte[4]
const X2 = 1 as ?uint
const X3 = 1 as S
const X4 = E.a
""",
        min_count=4,
        selfhost_strict=True,
    ),
    Case(
        "a4_10_const_unknown_cast_err", "cap", "check", "err:E102",
        """const X = 1 as Unknown
""",
        selfhost_strict=True,
    ),
    Case(
        "a5_c9_const_qq_err", "cap", "check", "err:E114",
        "const K byte[4] = [1, 2, 3, 4]\nf(o ?byte[4]):\n b bytes = o ?? K\n _ = b\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_m3_const_slice_err", "cap", "check", "err:E114",
        "const K byte[4] = [1, 2, 3, 4]\nf(c bool, a byte[4]):\n s bytes = (if c: K else: a)[0..2]\n _ = s\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_h1_defer_ret_err", "cap", "check", "err:E116",
        "f():\n defer: return\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_h1_defer_break_err", "cap", "check", "err:E116",
        "f():\n for i..2:\n  _ = i\n  defer: break\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_h6_ptr_add_ptr_err", "cap", "check", "err:E116",
        "f(p *byte, q *byte) uses mem: _ = p + q\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_field_method_collision_err", "cap", "check", "err:E116",
        """struct A: pos uint
A.pos(i uint): _=i
enum E: on off
E.on<T>(x T): _=x
struct B: size uint
B.size<T>(x T): _=x
struct Box<T>: item T
Box<T>.item(): _=0
enum State<T>: value(T) empty
State<T>.value(): _=0
""",
        min_count=5, must_contain=("'A.pos' conflicts with a field", "'E.on' conflicts with a variant", "'B.size'", "'Box.item'", "'State.value'", "Rename either declaration"), selfhost_strict=True,
    ),
    Case("method_generic_missing_receiver", "cap", "check", "err:E100",
         "Missing.echo<T>(x T): _=x\n", must_contain=("unknown receiver type 'Missing'",), selfhost_strict=True),
    Case("method_generic_concrete_receivers", "cap", "run", "pass",
         """struct A: pos uint
A.echo<T>(x T) T: x
enum E: on off
E.echo<T>(x T) T: x
main() { a=A{7}; e=E.on; assert(a.echo(true) && e.echo(4)==4) }
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case(
        "p12_lambda_fallible_err", "cap", "check", "err:E116",
        """bad() uint!e: fail e
apply(f fn(uint) uint, x uint) uint: (f)(x)
f() uint: apply(|x| { _ = bad()?; x }, 1)
""",
        selfhost_strict=True,
    ),
    Case(
        "w08_opt_try_non_opt_ret_e116_err", "cap", "check", "err:E116",
        """get(x uint) ?uint: if x > 0: x else: none
bad(x uint) bool: get(x)? > 1
""",
        must_contain=("'?' on '?uint' can return 'none'", "function returns 'bool'", "(opt ?? fallback)"), selfhost_strict=True,
    ),
    Case(
        "w13_enum_method_const_recv_e114_err", "cap", "check", "err:E114",
        """enum E:
 A(v uint)
 B
E.reset(): *self = E.B
f(e const *E): e.reset()
""",
        selfhost_strict=True,
    ),
    Case(
        "w15_drop_val_const_ptr_e114_err", "cap", "check", "err:E114",
        """import std/str
f(b const *str.Buf) uses alloc: drop_val(b)
""",
        selfhost_strict=True,
    ),
    Case(
        "w21_fstr_bad_hex_type_e116_err", "cap", "check", "err:E116",
        """import std/str
bad(s str) str.Buf uses alloc: f"{s:x}"
""",
        must_contain=("format ':x' requires integer type, got 'str'",), selfhost_strict=True,
    ),
    Case(
        "w22_fstr_bad_char_type_e116_err", "cap", "check", "err:E116",
        """import std/str
bad(s str) str.Buf uses alloc: f"{s:c}"
""",
        must_contain=("format ':c' requires integer/byte type, got 'str'",), selfhost_strict=True,
    ),
    Case(
        "w39_clos_to_fnptr_e116_err", "cap", "check", "err:E116",
        """apply(f fn(uint) uint) uint: (f)(1)
bad() uint:
 a = 5
 c Fn(uint) uint = |x| x + a
 apply(c)
""",
        selfhost_strict=True,
    ),
    Case(
        "w53_match_range_str_e116_err", "cap", "check", "err:E116",
        """f(s str) uint:
 match s:
  0..=5 => 1
  _ => 0
""",
        selfhost_strict=True,
    ),
    Case("fstr_fixed_precision", "cap", "check", "err:E116",
         'import std/str\nbad(b *str.Buf, x f64, n uint) uses alloc: b.push(f"{x:.10} {n:.2f}")\n',
         must_contain=("invalid f-string format spec ':.10'", "format ':.2f' requires float type, got 'uint'"),
         min_count=2, selfhost_strict=True),
    Case(
        "w54_fstr_bad_spec_e116_err", "cap", "check", "err:E116",
        """import std/str
f(x uint) str.Buf uses alloc: f"{x:z}"
""",
        must_contain=("invalid f-string format spec ':z'",), selfhost_strict=True,
    ),
    Case(
        "w55_fstr_bad_width_e116_err", "cap", "check", "err:E116",
        """import std/str
f(x uint) str.Buf uses alloc: f"{x:099x}"
""",
        must_contain=("invalid f-string format spec ':099x'",), selfhost_strict=True,
    ),
    Case(
        "w56_fstr_non_int_spec_e116_err", "cap", "check", "err:E116",
        """import std/str
f(s str) str.Buf uses alloc: f"{s:04X}"
""",
        must_contain=("format ':04X' requires integer type, got 'str'",), selfhost_strict=True,
    ),
    Case("fstr_push_spec_detail", "cap", "check", "err:E116",
         'import std/str\nbad(out *str.Buf, s str) uses alloc: out.push(f"{(s):0004X} {true:Q7}")\n',
         must_contain=("format ':0004X' requires integer type, got 'str'", "invalid f-string format spec ':Q7'"),
         min_count=2, selfhost_strict=True),
    Case("fstr_integer_widths", "cap", "run", "pass", """import std/str
main() uses alloc:
 lo=0x8000_0000_0000_0000 as int
 hi=~0
 assert(f"{lo:22d}|{hi:21d}"=="  -9223372036854775808| 18446744073709551615")
 assert(f"{lo:o}|{hi:o}"=="1000000000000000000000|1777777777777777777777")
 wide=f"{1:64d}"
 assert(wide.len==64 && str.ends_with(wide.as_str()," 1"))
 b=str.buf_new()
 b.push(f"{0:o}|{8:04o}|{-5:4d}|{-5:04d}|{42:d}|{123:1d}")
 assert(b.as_str()=="0|0010|  -5|-005|42|123")
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("fstr_integer_errors", "cap", "check", "err:E116",
         'import std/str\nbad(x uint) uses alloc: _=f"{x:0d} {x:65d} {x:065o} {true:o}"\n',
         must_contain=("':0d'", "':65d'", "':065o'", "format ':o' requires integer type"),
         min_count=4, selfhost_strict=True),
    Case(
        "w100_no_defer_exits", "cap", "check", "err:E116",
        '''err() uint!bad: fail bad
f() uint!bad {defer fail bad; 1}
g(ok bool) uint!bad {defer ok else bad; 2}
h() uint!bad {defer _=err()?; 3}
i(x ?uint) ?uint {defer _=x?; 4}
mix() uint!bad|other {if false: fail bad; fail other}
j() uint!other {defer _=mix() catch {bad: 0}?; 5}
''',
        min_count=5, selfhost_strict=True,
    ),
    Case(
        "w103_guard_type", "cap", "check", "err:E116",
        "f(n uint) uint { x=n else return 1; x }\n",
        must_contain=("requires an optional",), selfhost_strict=True,
    ),
    Case(
        "w103_condition_types", "cap", "check", "err:E116",
        """a(n uint) { if n: return }
b(n uint) { while n: break }
c(n uint) { n else return }
d(s str) { for b in s if 2: _=b }
e(s str) { if v=s: _=v }
f(x bool) { if x: return elif 1: return }
""", min_count=6, selfhost_strict=True,
    ),
    Case(
        "w103_contract_types", "cap", "check", "err:E116",
        """f(x uint) uint uses panic req x ens ret: x
g() uses panic { for i..3 inv i: _=i }
""", min_count=3, selfhost_strict=True,
    ),
    Case(
        "w104_use_const", "cap", "check", "err:E114",
        "import std/str\nf(x const *str.Buf) uses alloc: use v=x\n",
        selfhost_strict=True,
    ),
    Case(
        "w104_fallible_cleanup", "cap", "check", "err:E116",
        """struct Hook: n uint
Hook.close()!bad: fail bad
f(): use h=Hook{}
g() { h=Hook{}; drop_val(&h) }
""", min_count=2, must_contain=("infallible",), selfhost_strict=True,
    ),
    Case(
        "w105_match_constants", "cap", "check", "err:E116",
        """enum E: Red, Green
enum F: Red
enum V: Pair(uint), End
const ALT=F.Red
const ZERO=0
a(x E) uint: match x { ALT: 1, _: 0 }
b(x V) uint: match x { ZERO: 1, _: 0 }
c(x V) uint: match x { 0: 1, _: 0 }
""", min_count=3, selfhost_strict=True,
    ),
    Case(
        "w105_match_qualification", "cap", "check", "err:E116",
        """import helper
enum E: Red, Green
f(x E,p *uint) *uint: match x { helper.Red: p, E.Green: p }
""", extra_files=(("helper.qq", "Red=0\n"),),
        must_contain=("non-exhaustive",), selfhost_strict=True,
    ),
    Case(
        "w115_generic_range", "cap", "check", "err:E116",
        "enum Tag<T>: Some(T), End\nf() Tag<byte>: Tag.Some(256)\n", selfhost_strict=True,
    ),
    Case(
        "w107_alternative_bindings", "cap", "check", "err:E116",
        """enum E: A(uint), B(uint), C(byte), D(uint,uint), End
names(e E) uint: match e { .A(x) | .B(y): 1, _: 0 }
types(e E) uint: match e { E.A(x) | E.C(x): 1, _: 0 }
duplicate(e E) uint: match e { D(x,x): x, _: 0 }
missing(e E) uint: match e { .A(x) | End: 1, _: 0 }
wild(e E) uint: match e { _ | E.B(x): 1 }
partial(e E) uint: match e { A(x) | D(x,y): x, _: 0 }
repeat(e E) uint: match e { A(x) | D(x,x): x, _: 0 }
""", min_count=7, must_contain=("match alternatives", "duplicate pattern binding"), selfhost_strict=True,
    ),
]


CASES += [
    Case(
        "bool_match", "cap", "run", "pass",
        """select(ok bool,a,b *uint) *uint: match ok { true: a, false: b }
either(ok bool,a *uint) *uint: match ok { false|true: a }
pick(ok bool) uint: match ok { false: 5, _: 7 }
done(ok bool) uint:
 match ok { true: return 2, false: return 3 }
main():
 a=11; b=17
 for i..10:
  ok=i%2==0
  assert(*select(ok,&a,&b)==(if ok: a else: b))
  assert(*either(ok,&a)==11)
  assert(pick(ok)==(if ok: 7 else: 5))
  assert(done(ok)==(if ok: 2 else: 3))
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "bool_match_invalid", "cap", "check", "err:E116",
        """partial(ok bool,a *uint) *uint: match ok { true: a }
repeat(ok bool,a *uint) *uint: match ok { false|false: a }
mismatch(n uint) uint: match n { true: 1, _: 0 }
""", min_count=3, must_contain=("boolean pattern requires bool", "non-exhaustive match"), selfhost_strict=True,
    ),
    Case(
        "nested_optional_wrap", "cap", "run", "pass",
        """struct Entry: n uint
some(ok bool) ?Entry: if ok: Entry{4} else: none
wrap(ok bool) ? ?Entry: if ok: some(true) else: none
read(v ? ?Entry) uint:
 if inner=v: return (inner ?? Entry{3}).n
 2
main():
 assert(read(wrap(false))==2)
 assert(read(wrap(true))==4)
 assert(read(some(false))==3)
 assert(read(some(true))==4)
 v ? ?Entry=some(false)
 assert(read(v)==3)
 assert(read(some(false) as ? ?Entry)==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "optional_presence", "cap", "run", "pass",
        """import std/vec
mut hits=0
probe(ok bool) ?uint uses state { hits++; if ok: 0 else: none }
has<T>(o ?T) bool: none!=o
main() uses alloc state:
 x ?uint=none; y ?uint=0; nested ? ?uint=x
 assert(x==none && none==x && y!=none && none!=y)
 assert(nested!=none && has<?uint>(nested))
 assert(none==none && !(none!=none) && has<str>(""))
 if probe(false)==none: hits+=10
 if none!=probe(true): hits+=20
 assert(true || probe(false)!=none)
 assert(hits==32)
 v=vec.new<uint>()
 assert(v.pop()==none && none==v?[99])
 v.push(0)
 assert(v.pop()!=none && v.len==0)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "optional_presence_cleanup", "cap", "run", "pass",
        """mut trace=0
struct Leaf: n uint
Leaf.close() uses state { trace=trace*10+n; n=0 }
mk(n uint) ?Leaf: if n>0: Leaf{n} else: none
attempt(ok bool) ?Leaf!bad { ok else bad; mk(4) }
step(ok bool) bool!bad uses state: attempt(ok)?!=none
branch(flag bool) uses state:
 x=mk(3)
 assert((if flag: mk(2) else: x)!=none)
 assert(x!=none)
main() uses state:
 assert(none!=mk(1))
 assert(trace==1)
 if none==mk(0): assert(trace==1)
 assert(step(false) !bad: true)
 assert(trace==1)
 assert(step(true) !bad: false)
 assert(trace==14)
 assert(true || mk(6)!=none)
 assert(trace==14)
 branch(true)
 assert(trace==1423)
 branch(false)
 assert(trace==14233)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "optional_presence_invalid", "cap", "check", "err:E116",
        """check(a ?uint,b ?byte) bool: a==b
order(a ?uint) bool: a<none
wrong(a uint) bool: a==none
chain(a ?uint) bool: none==a==none
member(a ?uint) bool: a in none,none
hint(a ?uint) bool: 0 in a
""", min_count=6, must_contain=("== none", "'none' requires an optional operand"), selfhost_strict=True,
    ),
]
