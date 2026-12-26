from . import Case, ALL_RT_INTERP_PROFILES

CASES = [
    Case(
        "time_public_calendar", "cap", "run", "pass",
        "import std/time\nmain():\n d=time.DateTime{year=1970 month=1 day=1}\n d.off_sec=3600\n assert(d.to_unix_sec()? == -3600)\n",
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "grouped_slice_parameters", "cap", "run", "pass",
        """struct b: n uint
legacy(cb fn(fn() b []uint), x []uint) uint: x.len
one(v []uint) uint: v.len
pair(x,y []uint,n uint=1) uint: x.len+y.len+n
generic<T>(x,y []T) uint: x.len+y.len
main():
 left uint[2]
 right uint[3]
 assert(pair(left[..],right[..])==6)
 assert(generic<uint>(left[..],right[..])==5)
 assert(one(left[..])==2)
 join=|x,y []uint| {
  size=|v []uint| v.len
  size(x)*10+size(y)
 }
 assert(join(left[..],right[..])==23)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "m10_safe_deref_ok", "cap", "check", "pass",
        """inc(p *int):
 *p += 1
""",
    ),
    Case(
        "c11_ptr_cmp_trust_ok", "cap", "check", "pass",
        """f(p *uint, q *uint) bool:
 trust: _ = p + 1
 p == q || p < q
""",
        selfhost_strict=True,
    ),
    Case(
        "c15_foreign_struct_empty_ok", "cap", "check", "pass",
        """import std/str
import std/vec
f() uses alloc:
 v = vec.Vec<uint>{}
 b = str.Buf{}
 _ = v.len + b.len
""",
        selfhost_strict=True,
    ),
    Case(
        "c2_const_arr_str_ok", "cap", "check", "pass",
        """const K byte[4] = [65, 66, 67, 68]
f():
 a str = K
 b str = K[0..2]
 _ = a.len + b.len
""",
        selfhost_strict=True,
    ),
    Case(
        "sha_freestanding_ok", "cap", "check", "pass",
        """main() uses mem { st word[8]; blk byte[64]; sha256_block(&st[0], blk.ptr) }
""",
        check_flags=("--freestanding",),
        selfhost_strict=True,
    ),
    Case(
        "a3_c1_catch_ok", "cap", "check", "pass",
        """import std/str
fall(p *uint) *uint !bad:
 if false: fail bad
 p
f1(s str) bool:
 ok = true
 _ = str.parse_u64(s) !_: ok = false
 ok
f2(p *uint, q *uint) *uint: fall(p) !_: return q
f3(p *uint, q *uint) *uint: fall(p) !_: q
""",
        selfhost_strict=True,
    ),
    Case(
        "a3_c2_cast_safe_ok", "cap", "check", "pass",
        """const K byte[4] = [65, 66, 67, 68]
f():
 buf byte[4]
 x = 1
 _ = buf[0..2] as str
 _ = K as str
 _ = x as int
 _ = (&x) as const *uint
 _ = (&x) as ?*uint
""",
        selfhost_strict=True,
    ),
    Case(
        "a3_c3_std_invar_ok", "cap", "check", "pass",
        """import std/vec
import std/str
f(v *vec.Vec<uint>) uint uses alloc:
 _ = vec.Vec<uint>{}
 _ = str.Buf{}
 v.len
""",
        selfhost_strict=True,
    ),
    Case(
        "a4_06b_enum_to_int_ok", "cap", "check", "pass",
        """enum C: r, g
f() uint: C.r as uint
""",
        selfhost_strict=True,
    ),
    Case(
        "a4_24_deep_nest_e020_err", "cap", "check", "err:E020",
        "f():\n " + "if true { " * 600 + "1" + " }" * 600 + "\n",
        selfhost_strict=True,
    ),
    Case(
        "a4_26_poly_rec_e020_err", "cap", "check", "err:E020",
        """f<T>(x T) T: f<*T>(&x)
a<T>(x T) T: b<*T>(&x)
b<T>(x T) T: a<*T>(&x)
struct P<A, B>: a A, b B
ep<T>(x T): ep<P<T, T>>(P<T, T>{a=x b=x})
g():
 _ = f<uint>(1)
 _ = a<uint>(1)
 ep<uint>(1)
""",
        allow_extra=("E116",),
        selfhost_strict=True,
    ),
    Case(
        "a5_c2_user_wrap_buf_ok", "cap", "check", "pass",
        "import std/str\nstruct Wrap: b str.Buf\nf() uses alloc:\n w = Wrap{b=str.buf_new()}\n w.b.push(\"b\")\n drop_val(&w)\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_c4_wrap_given_ok", "cap", "check", "pass",
        "import std/net\nstruct W: x uint, ln net.TcpListener\nf(ln net.TcpListener) uses io: _ = W{x=1 ln=ln}\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_pod_allowed_ok", "cap", "check", "pass",
        "import std/time\nimport std/math3d\nimport std/h2\nimport std/tls\nf() uint:\n p = math3d.Vec3{1,2,3}\n p.x = 0\n m = math3d.Mat4{m=[0,1,0,0, -1,0,0,0, 0,0,1,0, 0,0,0,1]}\n m.m[12] = p.x\n d = time.Dur{ns=5}\n d.ns = 6\n s = h2.Setting{id=3 as half val=4 as word}\n e = tls.RawExt{id=1 as half off=0 len=0}\n d.ns + (s.id as uint) + (e.id as uint)\n",
        selfhost_strict=True,
    ),
    Case(
        "a5_h3_packed_align1_ok", "cap", "check", "pass",
        "packed struct P: a byte, b uint\nf(p *P): _ = &p.a\n",
        selfhost_strict=True,
    ),
    Case(
        "p11_lambda_nocapture_err", "cap", "check", "err:E108",
        """apply(f fn(uint) uint, x uint) uint: (f)(x)
f(a uint) uint: apply(|x| x + a, 5)
""",
        selfhost_strict=True,
    ),
    Case(
        "w77_fstr_inline_catch_match_ok", "cap", "run", "pass",
        """import std/str
boom() uint!err: fail err
main() uses alloc panic:
 use s1 = f"{boom() !_:7}"
 use s2 = f"{match 1: _:2}"
 use s3 = f"{match 1 { 0:1, _:15 }:04X}"
 use s4 = f"{(boom() !_:0x2a):04X}"
 assert(s1.as_str() == "7" && s2.as_str() == "2" && s3.as_str() == "000F" && s4.as_str() == "002A")
""",
        profiles=ALL_RT_INTERP_PROFILES,
        selfhost_strict=True,
    ),
    Case(
        "w80_parser_left_spine_e020_err", "cap", "check", "err:E020",
        "f(a uint) uint:\n x = a" + ".b" * 300 + "\n x\n",
        selfhost_strict=True,
    ),
    *[
        Case(f"depth_{name}_{n}", "cap", "check", "pass" if n == limit else "err:E020",
             head + left * n + term + right * n + "\n", selfhost_strict=True)
        for name, limit, head, left, term, right in (
            ("paren", 169, "f(x uint) uint: ", "(", "x", ")"),
            ("unary", 507, "f(x uint) uint: ", "~", "x", ""),
            ("sum", 256, "f(x uint) uint: ", "", "x", "+1"),
            ("mixed", 126, "f(x uint) uint: ", "1+(", "x", ")"),
            ("loop", 253, "f():\n ", "while false { ", "_=1", " }"),
        )
        for n in (limit, limit + 1)
    ],
    Case("depth_flat_comparison", "cap", "check", "pass",
         "f(x uint) bool: x" + "<=1" * 257 + "\n", selfhost_strict=True),
    Case(
        "w82_struct_shorthand_expr_err", "cap", "check", "err:E018",
        "struct Pt: x uint\nf(x uint) Pt: Pt{=x+1}\n",
        selfhost_strict=True,
    ),
    Case(
        "w83_named_arguments_err", "cap", "check", "err:E121",
        """enum V:
 pair(a uint,b uint)
iface Join:
 combine(a,b uint) uint
extern ext(a,b uint) uint uses mem
pair(a,b uint) uint: a*10+b
f(d Join) uses mem:
 _=pair(a=1 a=2)
 _=pair(b=1 2)
 _=d.combine(c=1 b=2)
 _=V.pair(a=1 a=2)
 _=ext(a=1 c=2)
""",
        min_count=5, must_contain=("unknown named argument 'c' in call to 'Join.combine'",
                                   "duplicate named argument 'a' in call to 'V.pair'",
                                   "argument 2 already provided in call to 'pair'"),
        selfhost_strict=True,
    ),
    Case(
        "w88_default_param_non_trailing_e108", "cap", "check", "err:E108",
        """f(a = 1, b uint) uint: a + b
main(): _ = f(1, 2)
""",
        selfhost_strict=True,
    ),
    Case(
        "w89_default_param_non_const_e108", "cap", "check", "err:E108",
        """g() uint: 7
f(a, b = g()) uint: a + b
main(): _ = f(1)
""",
        selfhost_strict=True,
    ),
    Case(
        "w90_default_param_missing_req_e111", "cap", "check", "err:E111",
        """f(a, b = 2, c = 3) uint: a + b + c
main():
 _ = f(c=1)
 _ = f()
""",
        min_count=2, selfhost_strict=True,
    ),
    Case(
        "named_required_all", "cap", "check", "err:E111",
        "f(a,b,c uint,d=1) uint: a+b+c+d\nmain(): _=f(c=1)\n",
        min_count=2, must_contain=("missing required argument 'a' in call to 'f'",
                                   "missing required argument 'b' in call to 'f'"),
        selfhost_strict=True,
    ),
    Case(
        "w91_default_param_named_e121", "cap", "check", "err:E121",
        """f(a, b = 2, c = 3) uint: a + b + c
main():
 _ = f(1, b=2, b=3)
 _ = f(1, z=4)
""",
        min_count=2, selfhost_strict=True,
    ),
    Case(
        "w100_handle_inside_defer", "cap", "check", "pass",
        '''err() uint!bad: fail bad
f(x ?uint):
 defer {_=err() catch {bad: 0}; _=x ?? 0}
''',
        selfhost_strict=True,
    ),
    Case(
        "w102_drop_effect_forward", "cap", "check", "pass",
        """struct Hook: n uint
Hook.close() uses io: print_u(n)
relay<T>(x *T): discard(x)
discard<T>(x *T): drop_val(x)
f(x *Hook) uses io: relay(x)
pure(x *uint): relay(x)
""",
        selfhost_strict=True,
    ),
    Case(
        "w105_match_unknown", "cap", "check", "err:E107",
        """enum E: Red, Green
enum F: Red
const ALT=1
a(x E) uint: match x { .Reed: 1, _: 2 }
b(x E) uint: match x { F.Red: 1, _: 2 }
c(x E) uint: match x { Missing.Red: 1, _: 2 }
d(x E) uint: match x { E.Red | E.green: 1, _: 2 }
e(x E) uint: match x { .ALT: 1, _: 2 }
f(x E) bool: false && (match x { .Reed: true, _: false })
g(x E) uint: match x { _: 0, Unknown: 1 }
h(x **E) uint: match x { E.Red: 1, _: 2 }
""", min_count=8, must_contain=("variant pattern 'E.Red' cannot match '**E'",), selfhost_strict=True,
    ),
    Case(
        "enum_bare_call", "cap", "check", "err:E108",
        """enum E: Empty, Pair(uint,uint)
enum Box<T>: End, Item(T)
f() E: Pair(1,2)
g() ?E: Empty()
h() Box<uint>: Item(7)
""", min_count=3, must_contain=("undefined function 'Pair'", "undefined function 'Empty'", "undefined function 'Item'"),
        selfhost_strict=True,
    ),
    Case(
        "w105_match_arity", "cap", "check", "err:E111",
        """enum E: Pair(a,b uint), End
a(x E) uint: match x { .Pair(a): a, _: 0 }
b(x E) uint: match x { E.Pair(a,b,c): c, _: 0 }
c(x E) uint: match x { End(_): 1, _: 0 }
""", min_count=3, selfhost_strict=True,
    ),
    Case(
        "enum_payload_value_arity", "cap", "check", "err:E111",
        """import helper as h
enum E: Empty, Ref(*uint), Pair(uint,uint)
enum Box<T>: End, Item(T)
a() E: .Ref
b() E: .Pair
c() ?E: E.Ref
d() Box<uint>: Box<uint>.Item
e() h.Event: h.Event.Data
""", extra_files=(("helper.qq", "enum Event: Empty, Data(str)\n"),),
        min_count=5, must_contain=("variant 'Ref' expects 1 argument(s)", "variant 'Pair' expects 2 argument(s)",
                                   "variant 'Item' expects 1 argument(s)", "variant 'Data' expects 1 argument(s)"),
        selfhost_strict=True,
    ),
    Case(
        "d4_bare_enum_variant_rejected", "cap", "check", "err:E108",
        """enum E: Red, Green
a() E: Red
b() bool { x E = .Red; x == Green }
""", min_count=2, must_contain=("requires a leading '.' or type prefix: write '.Red' or 'E.Red'",
                                "requires a leading '.' or type prefix: write '.Green' or 'E.Green'"),
        selfhost_strict=True,
    ),
    Case(
        "opt_else_inline", "cap", "run", "pass",
        """pick(i uint) ?uint:
 if i<3: return i
 none
choose(b bool,o ?uint) uint:
 x uint=o else: 7
 if b: x+=1 else: x+=2
 x
label(b bool,o ?str) str:
 v=if b: o else: r"a
b" else: "other"
 v
main() uses panic:
 sum=0
 for i..6:
  v=pick(i) else: break
  sum+=v
 for i..6 { v=pick(i) else: continue; sum+=v }
 assert(sum==6 && choose(false,none)==9 && choose(true,4)==5)
 assert(label(true,none)=="other" && label(false,none)=="a\\nb")
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "opt_else_multiline", "cap", "run", "pass",
        """read(v ?uint) uint:
 x=v else:
  return 1
 (x+2)
pick(v ?uint,b bool) uint:
 x uint=v else:
  n=3
  n+1
 if b: x+=1 else:
  x+=2
 x
main() uses panic:
 assert(read(7)==9 && read(none)==1)
 assert(pick(none,true)==5 && pick(7,false)==9)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "d4_opt_try_in_test", "cap", "run", "pass",
        """opt_val(ok bool) ?uint: if ok: 42 else: none
test "opt? works in test blocks":
 v = opt_val(true)?
 assert(v == 42)
main(): assert(true)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w105_match_exhaustive", "cap", "check", "pass",
        """enum E: Red, Green
enum Option<T>: Some(T), Empty
f(x *E,p *uint) *uint: match x { E.Red | E.Green: p }
g(x *Option<uint>,p *uint) *uint: match x { Option.Some(_): p, Option.Empty: p }
h(x E): match x { E.Red: _=0, _: {} }
""", selfhost_strict=True,
    ),
    Case(
        "enum_match_incomplete", "cap", "check", "err:E116",
        """enum E: Red, Green
enum Item<T>: Left(T), Right(T), End
statement(x E): match x { Red: return }
duplicate(x E) bool: match x { .Red | E.Red: true }
value(x *Item<uint>) uint: 1 + (match x { Left(v) | Right(v): v })
""", min_count=3, must_contain=("non-exhaustive match on enum 'E'", "non-exhaustive match on enum 'Item<uint>'"),
        selfhost_strict=True,
    ),
    Case(
        "enum_match_external", "cap", "check", "err:E116",
        """import model as lib
f(x lib.Status): match x { Ready | Busy: return }
g(x const *lib.Item<byte>) uint: match x { Item.Value(n): n as uint, End: 0 }
""", extra_files=(("model.qq", """@non_exhaustive enum Status: Ready, Busy
@non_exhaustive
enum Item<T>: Value(T), End
"""),), min_count=2, must_contain=("requires '_' outside its defining module",), selfhost_strict=True,
    ),
    Case(
        "enum_match_defining_module", "cap", "run", "pass",
        """import model
enum Item<T>: Some(T), Empty
pick(x Item<uint>) uint: match x { Some(v): v, Empty: 0 }
read(x model.Item<uint>) uint: match x { .Value(n): n, _: 0 }
main():
 x=model.Item<uint>.Value(7)
 assert(model.read(x)==7 && read(x)==7 && pick(.Some(7))==7)
""", extra_files=(("model.qq", """@non_exhaustive enum Item<T>: Value(T), End
read<T>(x Item<T>) T: match x { .Value(n): n, .End: 0 }
"""),), profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w105_match_values", "cap", "run", "pass",
        """import helper as h
enum E: Red, Green
enum Option<T>: Some(T), Empty
enum Pair: Two(a,b uint), None
const ALT=E.Green
value(x Option<uint>) uint: match x { Option.Some(v): v, Option.Empty: 0 }
sum(x *Pair) uint: match x { Pair.Two(a,b): a+b, _: 0 }
score(x E) uint: match x { E.Green: 2, _: 0 }
named(x E) bool: match x { ALT: true, _: false }
qualified(x E) bool: match x { h.Red: true, _: false }
main():
 p Pair=.Two(12,30)
 assert(sum(&p)==42 && value(Option<uint>.Some(7))==7)
 assert(score(.Red)==0 && score(.Green)==2)
 assert(named(E.Green) && !named(E.Red))
 assert(qualified(E.Green) && !qualified(E.Red))
""", extra_files=(("helper.qq", "Red=1\n"),),
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w115_generic_constructor", "cap", "run", "pass",
        """import helper as lib
enum Box<T>: Data(T), Empty
enum Pair<A,B>: Both(first A, second B), Empty
pick<T>(a,b T) T: a
get<T>(b Box<T>,d T) T: match b { Box.Data(x): x, Box.Empty: d }
make(n byte) Box<byte>: Box.Data(1+n)
text() Box<str>: Box.Empty()
read(b lib.Item<byte>) uint: match b { Item.Of(v): v as uint, _: 0 }
main():
 n byte=7
 a=Box.Data(n)
 b Box<byte> = Box.Data(255)
 c=Pair.Both(second="ok" first=pick(3,n))
 d lib.Item<byte> = lib.Item.Of(4)
 assert(get(a,0)==7&&get(b,0)==255&&get(make(1),0)==2)
 assert(get(text(),"abc")=="abc"&&read(d)==4)
 match c { Pair.Both(x,y): assert(x==3&&y=="ok"), _: assert(false) }
""", extra_files=(("helper.qq", "enum Item<T>: Of(T), End\n"),),
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w115_generic_ambiguous", "cap", "check", "err:E118",
        "import aux1.*; import aux2.*\nf() { _=Tag.Some(1) }\n",
        extra_files=tuple((n+".qq", "enum Tag<T>: Some(T), End\n") for n in ("aux1", "aux2")),
        selfhost_strict=True,
    ),
    *[
        Case("w114_call_" + name, "cap", "check", "err:" + code, src + "\n", selfhost_strict=True)
        for name, code, src in (
            ("generic", "E108", "f() uint: missing<uint>(1)"),
            ("method", "E109", "struct S: n uint\nf(s S) uint: s.missing<byte>(1)"),
            ("scalar", "E110", "f(n uint) uint: n()"),
            ("with_scalar", "E110", "f(n uint) { with n }"),
            ("scalar_field", "E110", "struct S: n uint\nf(s S) uint: s.n()"),
            ("non_generic", "E111", "g() uint: 1\nf() uint: g<byte>()"),
            ("fn_count", "E111", "g<T>(x T) T: x\nf() uint: g<uint,byte>(1)"),
            ("method_count", "E111", "struct S: n uint\nS.g<T>(x T) T: x\nf(s S) uint: s.g<uint,byte>(1)"),
            ("enum_count", "E111", "enum E<T>: Some(T), None\nf() E<uint,byte>: E<uint,byte>.Some(1)"),
            ("field_count", "E111", "struct S<T>: n T\nstruct R: s S<uint,byte>\nf(r R) uint: r.s.n"),
        )
    ],
    Case(
        "w109_forward_payload_layout", "cap", "run", "pass",
        """struct Holder: item Generic<Pad>
enum Generic<T>: One(T,uint), Wide(uint,uint,uint,uint)
struct Wrapper: before uint, value E, after uint
enum E: End, Pair(Pad,uint), Complex(Late,uint), Empty(Zero,uint), Wide(uint,uint,uint,uint)
struct Pad: a uint
struct Late: p Pad2
struct Pad2: a,b uint
struct Zero: data byte[0]
read(e E) uint:
 match e:
  E.Pair(p,n): p.a+n
  .Complex(l,n): l.p.a+l.p.b+n
  Empty(_,n): n
  _: 0
wrapped(w *Wrapper) uint: w.before+read(w.value)+w.after
take(g Generic<Pad>) uint: match g { Generic.One(p,n): p.a+n, _: 0 }
main():
 p=E.Pair(Pad{a=11},17)
 assert(read(p)==28)
 nested=Late{p=Pad2{a=3 b=7}}
 c=E.Complex(nested,19)
 assert(read(c)==29)
 z Zero
 assert(read(E.Empty(z,23))==23)
 w=Wrapper{before=2 value=c after=5}
 assert(wrapped(&w)==36)
 h=Holder{item=Generic<Pad>.One(Pad{a=29},31)}
 assert(take(h.item)==60)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w107_alternative_values", "cap", "run", "pass",
        """enum E: A(uint), B(uint), C(uint,uint), End
enum Box<T>: Left(T), Right(T)
qualified(e E) uint: match e { E.A(x) | E.B(x) | E.C(x,_): x, _: 0 }
shorthand(e *E) uint: match e { .A(x) | .B(x): x, C(_,_) | End: 0 }
bare(e E) uint: match e { A(x), B(x): x, _: 0 }
boxed(e Box<uint>) uint: match e { Box.Left(x) | Right(x): x }
main():
 a=E.A(11)
 b=E.B(13)
 assert(qualified(a)==11 && qualified(b)==13 && qualified(E.C(17,99))==17)
 assert(shorthand(&a)==11 && shorthand(&b)==13 && bare(b)==13)
 assert(boxed(Box<uint>.Right(42))==42 && qualified(E.End)==0)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[
        Case(f"match_pointer_size_{size}", "cap", "run", "pass",
             f"enum R: Item(uint), Big(byte[{size - 8}]), End\n"
             """read(v *R,x,y,m,n uint) uint:
 match v { .Item(q): q+x+y+m+n, _: 333+x+y+m+n }
main():
 a=R.Item(42)
 b=R.End
 assert(read(&a,3,5,7,11)==68 && read(&b,1,2,3,4)==343)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True)
        for size in (64, 72, 128, 136, 144)
    ],
    Case(
        "catch_tuple_braced_body", "cap", "run", "pass",
        """pair(ok bool) (byte,uint)!bad { ok else bad; (7 as byte,42) }
calc() uint!bad: fail bad
pick(ok bool) uint: if ok: calc() catch bad: 42 else { 3 }
braced(ok bool) uint: if ok: calc() catch bad: { 42 } else { 3 }
main():
 assert(pick(true)==42 && pick(false)==3)
 assert(braced(true)==42 && braced(false)==3)
 hits=0
 a,b=pair(false) catch { bad: { hits++; (1 as byte,2) } _: (0 as byte,0) }
 assert(hits==1 && a==1 && b==2)
 c,d=pair(false) catch bad: { hits+=2; (3 as byte,4) }
 assert(hits==3 && c==3 && d==4)
 _,_=pair(false) catch { bad: { hits=7; (0 as byte,0) } }
 assert(hits==7)
 x,y=pair(true) !bad: { hits=99; (0 as byte,0) }
 assert(hits==7 && x==7 && y==42)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "catch_group_expression", "cap", "run", "pass",
        """import std/str
f(k uint) uint!a|b|c:
 if k==1: fail a
 if k==2: fail b
 if k==3: fail c
 7
struct Box: v uint
pick(n uint, b bool=false, x ?Box=none) uint: if b: 2 else: n
choose<T>(k uint,v,other T) T { _=f(k) !a|b: { return v } !_: return other; other }
main() uses alloc panic:
 for k,want in [7,11,11,12]:
  x=(f(k) catch {a|b: 11}) catch {c: 12}
  y=f(k) !b | a: 11 !b|c: 12
  assert(x==want && y==want)
 assert(choose<uint>(2,42,0)==42 && choose<bool>(1,true,false) && !choose<bool>(3,true,false))
 assert(f"{f(2) !a|b|c:27:x}"=="1b")
 lo=8; mask=3; end=14
 xs byte[16]
 assert(xs[f(1) catch lo|mask:end].len==3)
 assert(f"{f(1) catch lo|mask:x}"=="b")
 a=false; b=true
 assert(pick(1 !a|b, .{3})==2)
 assert(f"{lo+(uint)!a|mask:x}"=="b")
 assert(f"{lo+(uint)!a|mask:x}"=="b")
 assert(f"{f(1) !a|b|c:
  lo+(uint)!a|mask:x}"=="b")
 a=true
 n=0
 if !a|b: n++
 if (f(2) !a|b|c: 0)==0: n++
 assert(n==2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    # Distinct tag names must keep their identity even after inference and propagation.
    Case("error_tag_identity", "cap", "check", "err:E120",
         "f(): fail liquid\ng(): fail costarring\nmain() { f()?; g()? }\n", selfhost_strict=True),
    *[
        Case("catch_group_" + name, "cap", "check", "err:" + code,
             "f() uint!a|b|c: fail b\ng() uint: f() " + arm + "\n", selfhost_strict=True)
        for name, code, arm in (
            ("leading_wild", "E010", "catch { _ | b: 7 }"),
            ("trailing_wild", "E010", "!a|_: 7"),
            ("partial", "E112", "catch { a|b: 7 }"),
            ("wrong_type", "E116", "!a|b|c: false"),
            ("no_value", "E116", "!a|b: { n=9 } !_: 7"),
        )
    ],
    Case("catch_group_format_width", "cap", "check", "err:E116",
         'import std/str\nf(n,y uint,x bool) uses alloc: _=f"{n + !x|y:0x}"\n', selfhost_strict=True),
    # D5-Quick: vec.from safety (dangling view E122 and borrow invalidation E130).
    Case("vec_from_dangling_view", "temporal", "check", "err:E122",
         "import std/vec\nbad() vec.Vec<str> uses alloc:\n b byte[4] = [65, 66, 67, 68]\n vec.from([b[..] as str])\n",
         selfhost_strict=True),
    Case("vec_from_borrow_invalidated", "temporal", "check", "err:E130",
         'import std/str\nimport std/vec\nf() uses alloc:\n b = str.buf_from("hi")\n xs = vec.from([b.as_str()])\n b.push("!")\n _ = xs[0]\n',
         selfhost_strict=True),
    Case("vec_extend_array_views", "temporal", "run", "pass",
         """import std/vec
import std/str
copy() vec.Vec<uint> uses alloc:
 src=[2,5]
 dst=vec.new<uint>()
 dst.extend_slice(src[..])
 dst
main() uses alloc:
 b=str.buf_from("alpha")
 v=vec.new<str[1]>()
 v.extend_slice([[b.as_str()]])
 v.extend_from_within(0,1)
 ns=copy()
 assert(v.len==ns[0]&&v[0][0]=="alpha"&&v[1][0].len==ns[1])
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("vec_extend_bulk_borrow", "temporal", "check", "err:E130",
         """import std/vec
import std/str
store<T>(v *vec.Vec<T>,s const []T) uses alloc: v.extend_slice(s)
f() uses alloc:
 b=str.buf_from("hi")
 v=vec.new<str[2]>()
 store(&v,[[b.as_str(),"ok"],["x","y"]])
 b.push("!")
 _=v[0][0]
""", must_not_contain_re="E122", selfhost_strict=True),
    Case("vec_extend_const_field", "temporal", "check", "err:E114",
         "import std/vec\nstruct Row: data []byte\nf(s const []Row) vec.Vec<Row> uses alloc: vec.from(s)\n",
         selfhost_strict=True, expected_file="std/vec.qq"),
    *[
        Case("vec_extend_move_only_" + name, "temporal", "check", "err:E123",
             "import std/vec\nimport std/cell\nstruct Z {}\n" + src + "\n",
             selfhost_strict=True, expected_file="std/vec.qq")
        for name, src in (
            ("within", "f(v *vec.Vec<cell.Cell<Z>>) uses alloc: v.extend_from_within(0,1)"),
            ("slice", "f(v *vec.Vec<cell.Cell<uint[4]>>,s const []cell.Cell<uint[4]>) uses alloc: v.extend_slice(s)"),
        )
    ],
    Case("let_else_optional", "cap", "run", "pass",
         """first<T>(x ?T,d T) T:
 let x=x else: return d
 x
next(p *uint,ok bool) ?uint:
 *p+=1
 if ok: 9 else: none
read(x uint,p *uint,ok bool) uint:
 if true:
  let x=next(p,ok) else:
   *p+=8
   return x+1
  assert(x==9)
 x
main():
 calls=0
 assert(read(3,&calls,true)==3 && calls==1)
 assert(read(3,&calls,false)==4 && calls==10)
 assert(first<str>("a","b")=="a" && first<uint>(none,7)==7)
 o ?uint=none
 legacy=o else { 7 }
 assert(legacy==7)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("let_else_cleanup", "cap", "run", "pass",
         """mut closed=0
struct Owner: n uint
Owner.close() uses state: closed+=n
make(n uint) ?Owner:
 if n==0: return none
 Owner{n}
take(n uint) uint uses state:
 tmp=make(n)
 let v=tmp else: return 0
 v.n
discard(o ?Owner) uses state: let _=o else: return
main() uses state panic:
 assert(take(3)==3 && closed==3)
 assert(take(0)==0 && closed==3)
 discard(Owner{4})
 discard(none)
 assert(closed==7)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("let_else_inline", "cap", "run", "pass",
         """f(o ?uint,b bool) uint:
 if b: let _=o else: return 4
 5
main():
 assert(f(none,true)==4 && f(3,false)==5)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("let_else_discard", "cap", "check", "err:E108",
         "f(o ?uint) uint { let _=o else: return 4; _ }\n", selfhost_strict=True),
    Case("let_else_pointer_return", "cap", "check", "err:E122",
         """bad(incoming *uint) *uint:
 x=1
 let p=(&x as ?*uint) else: return incoming
 p
""", selfhost_strict=True),
    Case("let_else_value", "cap", "check", "err:E018",
         "f(o ?uint) uint { let x=o else { 7 }; x }\n",
         must_contain=("must exit",), selfhost_strict=True),
    Case("let_else_partial", "cap", "check", "err:E116",
         "f(o ?uint,b bool) uint { let x=o else { if b: return 1 }; x }\n",
         selfhost_strict=True),
    Case("let_else_scope", "cap", "check", "err:E108",
         "f(o ?uint) uint { let x=o else: return x; x }\n",
         selfhost_strict=True),
    Case("let_else_scalar", "cap", "check", "err:E116",
         "f(o bool) bool { let x=o else: return false; x }\n",
         must_contain=("requires an optional",), selfhost_strict=True),
    Case("let_else_void", "cap", "check", "err:E116",
         "f(o ?void) { let x=o else: return; _=x }\n",
         must_contain=("must produce a value",), selfhost_strict=True),
    # D3: transfer-habit diagnostics and zero false positives on valid identifiers.
    Case("d3_valid_contextual_names", "cap", "run", "pass",
         """import std/str
mut g = 0
let(x uint) uint: x + 1
def = 7
main() uses alloc state:
 or = 3
 g += let(or) + def
 assert(g == 11)
 use b = str.buf_from("ok")
 assert(b.len == 2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("d3_import_dot", "cap", "check", "err:E010",
         "import std.fs\nmain(): _=0\n",
         must_contain=("import a/b",), selfhost_strict=True),
    Case("d3_use_top", "cap", "check", "err:E010",
         "use std.fs\nmain(): _=0\n",
         must_contain=("use 'import'",), selfhost_strict=True),
    Case("d3_let_mut_local", "cap", "check", "err:E010",
         "main():\n let mut x = 1\n _=x\n",
         must_contain=("do not use 'let' or 'mut'",), selfhost_strict=True),
    Case("d3_mut_local", "cap", "check", "err:E010",
         "main():\n mut x = 1\n _=x\n",
         must_contain=("mutable by default",), selfhost_strict=True),
    Case("d4_adjacent_statement_tokens_e010", "cap", "check", "err:E010",
         "main():\n x = 0 y = 1\n",
         selfhost_strict=True),
    Case("d3_uses_pipe", "cap", "check", "err:E010",
         'main() uses io|alloc:\n puts("hi")\n',
         must_contain=("uses io alloc",), selfhost_strict=True),
    Case("d3_def_fn", "cap", "check", "err:E010",
         "def foo(x uint) uint: x\n",
         must_contain=("do not use 'def'",), selfhost_strict=True),
    Case("d3_or_brace", "cap", "check", "err:E010",
         "f() uint!bad: 1\nmain() uint: f() or { return 0 }\n",
         must_contain=("unexpected 'or'",), selfhost_strict=True),
    Case("d3_bang_postfix", "cap", "check", "err:E010",
         "f() uint!bad: 1\nmain(): x = f()!\n",
         must_contain=("unexpected '!'",), selfhost_strict=True),
    Case("d3_else_fallible", "cap", "check", "err:E116",
         "f() uint!bad: fail bad\nmain(): x = f() else return\n",
         must_contain=("cannot use 'else' on a fallible expression",), selfhost_strict=True),
    Case("d3_else_opt_fallible", "cap", "check", "err:E112",
         "f() ?uint!bad: fail bad\nmain(): x = f() else return\n",
         selfhost_strict=True),
    Case("d3_null_hint", "cap", "check", "err:E108",
         "f(x ?uint) bool: x == null\n",
         must_contain=("use 'none' for empty optionals",), selfhost_strict=True),
    Case("d3_map_index_hint", "cap", "check", "err:E116",
         'import std/map\nf(m map.StrMap) uint uses alloc: m["k"]\n',
         must_contain=(".get(k)",), selfhost_strict=True),
    Case("d3_func_go", "cap", "check", "err:E010",
         "func add(a, b uint) uint: a + b\n",
         must_contain=("omit 'func'",), selfhost_strict=True),
    Case("d3_lambda_colon", "cap", "check", "pass",
         "import std/vec\nf(v *vec.Vec<uint>):\n v.sort_by(|a, b|:\n  if *a < *b: -1 else: 1)\n",
         selfhost_strict=True),
    Case("indented_closure_handlers", "cap", "run", "pass",
         """pick(n uint) uint!low|high:
 if n<3: fail low
 if n>7: fail high
 n
main():
 n=1
 next=move ||:
  n+=1
  n
 limit=move |x uint|:
  pick(x) catch:
   low:
    delta=3-x
    x+delta
   high: 7
 count=0
 step=|x uint|:
  count+=1
  limit(x)+count
 assert(step(next())==4 && step(next())==5 && step(10)==10)
 assert(next()==4 && n==1 && count==3)
 x=pick(10) catch _:
  count+=1
  count
 assert(x==4)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("d3_empty_wild_arm", "cap", "check", "err:E016",
         "f(x uint):\n match x:\n  1: _ = x\n  _:\n",
         must_contain=("write '_: {}'",), selfhost_strict=True),
    Case("std_field_ro_method_ok", "cap", "check", "pass",
         "import std/cli\nimport std/bytes\nimport std/http\nf(a const *cli.Args, w const *bytes.Writer, r const *http.Resp) bool:\n a.pos.is_empty() && w.buf.as_str().len == 0 && r.headers.last() == none && r.headers.at(0) == none\n",
         selfhost_strict=True),
    Case("std_field_mut_ret_method_err", "cap", "check", "err:E105",
         "import std/http\nf(r *http.Resp) []http.Header: r.headers.as_slice()\n",
         selfhost_strict=True),
    Case("std_field_push_method_err", "cap", "check", "err:E105",
         'import std/cli\nf(a *cli.Args) uses alloc: a.pos.push("x")\n',
         selfhost_strict=True),
]
