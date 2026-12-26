"""Contextual integer constants and range-bounded results."""

from . import Case, ALL_RT_INTERP_PROFILES


def _check(name, code, expected="pass", **kwargs):
    return Case("const_" + name, "arith", "check", expected, code + "\n", selfhost_strict=True, **kwargs)


def _bounds():
    for ty, bits in (("byte", 8), ("half", 16), ("word", 32), ("uint", 64),
                     ("i8", 8), ("i16", 16), ("i32", 32), ("int", 64)):
        signed = ty.startswith("i")
        limit = 1 << (bits - 1 if signed else bits)
        lo = -limit if signed else 0
        yield _check(f"{ty}_fits", f"const LO={lo}\nconst HI={limit-1}\nf() {ty}: LO\ng() {ty}: HI")
        yield _check(f"{ty}_below", f"const K={lo-1}\nf() {ty}: K", "err:E116")
        if ty != "uint":  # 2**64 already fails in the lexer with E002.
            yield _check(f"{ty}_above", f"const K={limit}\nf() {ty}: K", "err:E116")


def _initializers():
    for name, decl, ty, value in (
        ("literal", "", "byte", "256"),
        ("above", "const K=256\n", "byte", "K"),
        ("negative", "const K=-1\n", "byte", "K"),
        ("signed", "const K=-129\n", "i8", "K"),
        ("typed", "const K uint=1\n", "byte", "K"),
    ):
        yield _check("scalar_" + name, f"{decl}const S {ty}={value}", "err:E116")
        yield _check("array_" + name, f"{decl}const A {ty}[1]=[{value}]", "err:E116")


def _rejected_uses():
    decl = "items=[1,2]"
    hint = "const array 'items' requires explicit type T[N] or T[_]"
    yield _check("rejected_reads", decl + "\nmain():\n assert(items[0]==1)\n _=items.len",
                 "err:E124", must_contain=(hint,))
    yield _check("rejected_call_and_typo", decl + "\nmain(): items(item)",
                 "err:E124", allow_extra=("E108",),
                 must_contain=(hint, "undefined identifier 'item'"),
                 must_not_contain_re=r"undefined function|try 'items'")
    yield _check("rejected_assignment", decl + "\nmain():\n items=[2,1]\n assert(items[0]==2)",
                 "err:E124", must_contain=(hint,))
    for form, imp, expr in (
        ("selective", "data: items", "items[0]"),
        ("wildcard", "data.*", "items[0]"),
        ("qualified", "data", "data.items[0]"),
    ):
        yield _check("rejected_" + form, f"import {imp}\nmain(): assert({expr}==1)",
                     "err:E124", extra_files=(("data.qq", decl + "\n"),), must_contain=(hint,))
    yield _check("rejected_typed_selective", "import data: items\nmain(): assert(items[0]==1)",
                 "err:E102", extra_files=(("data.qq", "items Missing[1]=[1]\n"),),
                 must_contain=("unknown type 'Missing'",))
    yield _check("rejected_private_qualified", "import data\nmain(): assert(data._items[0]==1)",
                 "err:E124", allow_extra=("E113",), extra_files=(("data.qq", "_" + decl + "\n"),),
                 must_contain=("'_items' is private to module 'data'",))
    yield _check("rejected_wildcard_ambiguity", "import data.*\nimport other.*\nmain(): items=2",
                 "err:E124", allow_extra=("E118",),
                 extra_files=(("data.qq", decl + "\n"), ("other.qq", "mut items uint=1\n")),
                 must_contain=("ambiguous symbol 'items', qualify as 'data.items' or 'other.items'",))
    yield _check("rejected_qualifier_shadow",
                 "import data\ndata=[1,2]\nf(data uint[1]): _=data.missing\nmain(): _=data.missing",
                 "err:E124", allow_extra=("E109",), extra_files=(("data.qq", "items=1\n"),),
                 must_contain=("type 'uint[1]' has no field or method 'missing'",),
                 must_not_contain_re=r"(?s)error\[E109\].*error\[E109\]")
    yield _check("rejected_other_valid_assignment", decl + "\nother=1\nmain(): other=2",
                 "err:E124", allow_extra=("E114",),
                 must_contain=("cannot assign to constant 'other'",))


def _array_lengths():
    for tag, value, expected in (
        ("negative", "-18446744073709551615", "err:E015"),
        ("overflow", "18446744073709551615+2", "err:E117"),
    ):
        for form, prefix, bound, extra in (
            ("named", f"const N={value}\n", "N", ()),
            ("forward", f"const N=NEXT\nconst NEXT={value}\n", "N", ()),
            ("qualified", "import lengths\n", "lengths.N", (("lengths.qq", f"const N={value}\n"),)),
            ("imported", "import lengths.*\n", "N", (("lengths.qq", f"const N={value}\n"),)),
        ):
            for site, use in (("field", f"struct A: data byte[{bound}]"),
                              ("const", f"const A byte[{bound}]=[1]")):
                yield _check(f"array_len_{tag}_{form}_{site}", prefix + use, expected, extra_files=extra)
    yield _check("array_len_unsigned_high_bit", "const N uint=9223372036854775808\nstruct A: data byte[N]", "err:E117")


CASES = [
    Case("const_not_float", "arith", "run", "pass", """const P=!0.0
const N=!-0.0
const ONE=!1.0
const P32 f32=0.0
const N32 f32=-0.0
const NOT_P32=!P32
const NOT_N32=!N32
const NOT_ONE32=!(1.0 as f32)
main():
 assert(P && N && !ONE && NOT_P32 && NOT_N32 && !NOT_ONE32)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _check("duplicate_names", "const N=1\nconst N=missing\nconst A byte[_]=[1]\nconst A byte[2]=[2]",
           "err:E118", min_count=2, must_not_contain_re=r"\bE(?:108|116)\b"),
    Case("const_method_namespace", "arith", "run", "pass", """struct Rec: n uint
Rec.width() uint: n
const width=3
const data byte[width]=[4,5,6]
main():
 r=Rec{2}
 assert(r.width()==2 && data.len==3 && data[r.width()]==6)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    *_bounds(),
    *_initializers(),
    *_array_lengths(),
    _check("array_declaration_hints", """items = [1, 2, 3]
scalar uint = [4]
prefilled uint[3] = 4
source() uint: 8
value = source()
wrong str[3] = 4
unknown Missing[3] = 4""", "err:E124", min_count=4, allow_extra=("E102", "E116"),
           must_contain=(":1:1: error[E124]: const array 'items' requires explicit type T[N] or T[_]",
                         ":2:1: error[E124]: const array 'scalar' requires explicit type T[N] or T[_]",
                         ":3:21: error[E124]: const array 'prefilled' initializer must be an array literal",
                         ":5:1: error[E124]: cannot evaluate constant 'value' at compile time",
                         ":6:1: error[E116]: const array element type must be a scalar, got 'str'",
                         ":7:1: error[E102]: unknown type 'Missing'"),
           must_not_contain_re=r":[67]:\d+: error\[E124\]"),
    _check("typed", "const K uint=1\nf() byte: K", "err:E116"),
    _check("local", "const K=1\nf() byte:\n x=K\n return x", "err:E116"),
    _check("runtime_expr", "const K=1\nf(x uint) byte: x+K", "err:E116"),
    _check("cast", "const K uint=256\nf() byte: K as byte"),
    _check("unsigned_bits", "const K=0xffff_ffff_ffff_ffff\nf() int: K", "err:E116"),
    _check("forward_alias", "const K=M\nconst M=255\nf() byte: K"),
    _check("folded", "const K=(1<<8)-1\nf() byte: K"),
    _check("folded_above", "const K=255+1\nf() byte: K", "err:E116"),
    _check("comparison", "const K=127\nf(x i8) bool: K==x && x==K"),
    _check("neg_unsigned", """const P=1
copy() byte: -P
equal(x uint) bool: x== -P
member(x uint) bool: -P in x
mask(x uint) uint: x & -P""", "err:E116", min_count=4),
    _check("neg_below", "const BIG=0x8000_0000_0000_0001\nf():\n n=-BIG", "err:E116"),
    Case("const_neg_context", "arith", "run", "pass", """const P=1
const N=-P
const Z=0
const M=0x8000_0000_0000_0000
const U uint=1
main():
 x=-P
 y=-N
 z byte=-Z
 low=-M
 assert(x<0&&x==N&&N in -P)
 assert(y==U&&z==0&&low==-9223372036854775808)
 assert((-P as uint)==-U&&-U==0xffff_ffff_ffff_ffff)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _check("arithmetic", "const K=1\nf(x i8) i8: K+x\ng(x i8) i8: x+K"),
    _check("peer", "f() byte: palette.MAX", extra_files=(("palette.qq", "const MAX=255\n"),)),
    Case(
        "generic_default_context", "arith", "run", "pass",
        """import helper
const K uint=9
const SMALL byte=7
label<T>(x T=helper.LABEL) T:x
flag<T>(x T=true) T:x
ratio<T>(x T=1.5) T:x
width<T>(x T=SMALL) uint:T.size
main():
 s=label()
 b=flag()
 f=ratio()
 g f32=ratio()
 n=helper.signed(mark=1)
 i i8=helper.signed()
 w=width()
 v=late()
 assert(s=="qq" && b && f==1.5 && g==1.5)
 assert(n== -3 && i== -3 && w==8 && width<byte>()==1 && v==1)
late():1
""", extra_files=(("helper.qq", """const LABEL="qq"
const K=-3
signed<T>(x T=K,mark uint=0) T:x
"""),), profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    _check("generic_default_explicit", "pick<T>(n T=-1) T:n\nf() uint:pick<uint>()", "err:E116"),
    _check("generic_default_arg", "pick<T>(a T=-1,b T=7) T:a\nf(n uint) uint:pick(b=n)", "err:E116"),
    _check("generic_default_bound", "pick<T>(n T=-129) T:n\nf() i8:pick()", "err:E116"),
    _check("peer_typed", "f() byte: palette.K", "err:E116", extra_files=(("palette.qq", "const K uint=1\n"),)),
    *[_check(name + "_above", "const K=256\n" + code, "err:E116") for name, code in (
        ("local", "f():\n x byte=K"),
        ("call", "take(x byte) byte: x\nf() byte: take(K)"),
        ("default", "take(x byte=K) byte: x\nf() byte: take()"),
        ("field", "struct S: x byte\nf() S: S{x=K}"),
        ("generic", "enum Tag<T>: Some(T), End\nf() Tag<byte>: Tag.Some(K)"),
    )],
    Case(
        "const_layout_defaults", "arith", "run", "pass",
        """import layout.*
const Header half=3
value(n uint=sizeof(Header),a uint=Header.align):
 assert(n==2 && a==2)
other(n uint=FLAG.size,a uint=alignof(layout.FLAG),f uint=(1.5 as f32).align):
 assert(n==1 && a==1 && f==4)
table(WORDS byte,n uint=WORDS.len,s uint=sizeof(layout.WORDS),a uint=WORDS.align):
 assert(n==3 && s==6 && a==2 && WORDS.size==1)
main():
 value()
 other()
 table(0)
""", extra_files=(("layout.qq", "struct Header: n word\nconst FLAG=true\nconst WORDS half[3]=[1,2,3]\n"),),
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    _check("layout_call", "get() uint: 3\nf(n uint=sizeof(get()),a uint=alignof(get())) uint: n+a",
           "err:E108", min_count=2),
    _check("layout_param", "f(x byte[3],n uint=sizeof(x)) uint: n", "err:E108"),
    Case(
        "const_contexts", "arith", "run", "pass",
        """const MAX=255
MIN=-128
const LIMIT=256
const A byte[2]=[0,MAX]
const LO i8=MIN
struct Box<T>: item T
id<T>(x T) T: x
take(x byte=MAX) byte: x
low() i8: return MIN
wider(x byte) bool: x<LIMIT && LIMIT>x
main():
 x byte=MAX
 y i8=MIN
 z byte=0
 z=MAX
 w=Box<Box<byte> >{item=Box<byte>{item=MAX}}
 assert(x==255 && x==A[1] && z==x && wider(x))
 assert(y == -128 && low()==y && LO==y)
 assert(take(MAX)==x && take()==x)
 assert(w.item.item==x && id<byte>(id<byte>(MAX))==x)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[_check("bound_" + name, code, "err:E116") for name, code in (
        ("mask", "f(x uint) byte: x&256"),
        ("unknown", "f(x,m uint) byte: x&m"),
        ("sign", "f(x uint) i8: x&128"),
        ("negative", "f(x int) byte: x&-1"),
        ("widened", "f(x uint) byte: (x&255)+1"),
        ("combined_bits", "f(x,y uint) byte uses div: ((x%129)|(y%129))+1"),
        ("underflow", "f(x uint) byte: (x&255)-1"),
        ("shift", "f(x uint) byte: x>>55"),
        ("wrapped", "f(x uint) byte: x>>64"),
        ("arithmetic", "f(x int) byte: x>>56"),
        ("divisor", "f(x uint) byte uses div: x%257"),
        ("remainder", "f(x int) byte uses div: x%10"),
        ("zero", "f(x uint) byte uses div: x%0"),
    )],
    _check("bound_left", """f(x uint) byte: (x&0x8000_0000_0000_0000)<<1
g(x int) byte: (x&15)<<4""", "err:E116", min_count=2),
    _check("bound_division", """const NEG int=-3
above(x uint) byte uses div: (x&768)/3
unknown(x,d uint) byte uses div: (x&767)/d
negative(x uint) byte uses div: (x&767)/NEG
zero(x half) byte uses div: x/0
signed(x i16) byte uses div: x/256
wrapped(x half) byte uses div: (x+1)/256""", "err:E116", min_count=6),
    Case(
        "const_bounded_results", "arith", "run", "pass",
        """MASK=255
const SHIFT uint=68
struct Box: b byte
struct Design: pixels word[23]
take(x byte) byte: x
low(x int) byte: x&MASK
high(x uint) ?byte: x>>56
mid(x word) byte: return x>>24
rem(x uint) byte uses div: x%256
level(x half) byte uses div: x/256
pack(s int,x uint) byte uses div: ((s&64)|(x%65))+(x>>121)+1
join(x,y uint) word: ((x&0xffff)<<16)|(y&0xffff)
make(x uint) Box: Box{MASK&x}
calc(x uint) byte:
 b byte[1]
 b[0]=(x*37+17)&255
 b[0]
main() uses div:
 x=0x80ab_cdef_1234_56ff
 words word=Design.size/4
 assert(words==23 && level(65535)==255 && take((x&767)/3)==255)
 y i8=x&127
 z byte=0
 z=x&word.size
 assert(y==127 && z==4 && take(x&255)==255)
 assert(low(-1)==255 && make(x).b==255 && calc(x)==236)
 assert((high(x) ?? 0)==128 && mid(x as word)==18 && rem(x)==255)
 assert(pack(-1,0xffff_ffff_ffff_ffee)==255 && take(128^(x&127))==255)
 assert(join(x,0x1234_abcd)==0x56ff_abcd)
 assert(take(((x>>60)<<SHIFT)+(x&15))==143)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    _check("range_offset_unproven", """f(n uint) uses div:
 for x..n: dx int=x-320
 for x in n..3: dx int=x
 for x..=0xffff_ffff_ffff_ffff: dx int=x-1
 for x..640:
  if x==0 { x uint=n; dx int=x-320 }
  dy int=x-n
  dz int=(x-320)/2
  a int=n-x
  b ?int=x-n
""", "err:E116", min_count=8),
    Case("range_signed_offsets", "arith", "run", "pass", """W=640
MAX=0x7fff_ffff_ffff_ffff
struct Point: x,y int
take(x int) int:x
main():
 for x..W:
  dx int=x-320
  assert(dx==(x as int)-320 && take(x-320)==dx)
  p=Point{x-320,x}
  assert(p.x+320==p.y)
 b byte=2; w word=3
 for x..5:
  a ?int=x-b
  v ?int=w-x
  y ?int=x
  assert((a ?? 99)==(x as int)-2 && (v ?? 99)==3-(x as int) && (y ?? 99)==(x as int))
 for row..4:
  for col..=row:
   d int[2]=[col-row,row-col]
   assert(d[0]==(col as int)-(row as int) && d[1]== -d[0])
 for x in MAX..=MAX: assert(take(x)==MAX)
 for x..1:
  d int=x-MAX
  u=x-1
  assert(d== -MAX && u==0xffff_ffff_ffff_ffff && u>>1==MAX)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("deferred_zero", "arith", "run", "pass", """width<T>(x T) uint: sizeof(T)
mut reads uint
sample(x int) int uses state:
 reads+=1
 x
twice<T>(x T) T:
 total=0
 next=x
 total+=next
 total+=x
 total
main() uses state panic:
 x i8=-7
 y f32=1.25
 n=0
 if x==0: return
 n=x
 assert(n== -7 && width(n)==1)
 assert(twice(x)== -14 && twice(y)==2.5)
 signed=0
 signed+=sample(-3)
 scaled=0
 scaled=y+y
 assert(signed== -3 && reads==1 && scaled==2.5 && width(scaled)==4)
 b byte=200
 u=0
 u+=b
 u+=b
 assert(u==400 && width(u)==8)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    *[_check("deferred_zero_"+name, "f(x int,b bool) { "+body+" }", "err:E116") for name, body in (
        ("alias", "n=0; p=&n; _=p; n=x"),
        ("capture", "n=0; read=|| n; _=read(); n+=x"),
        ("branch", "n=0; if b { n=x } else { n+=1 }"),
        ("observed", "n=0; if b { _=n }; n+=x"),
        ("unreachable", "n=0; if b { return } else { return }; n=x"),
        ("unsigned", "n=0; n+=x; u uint=n"),
        ("prior_write", "n=0; n=1; n+=x+x"),
    )],
    _check("deferred_zero_rhs", "read(p const *uint) int: *p as int\nf():\n n=0\n n+=read(&n)", "err:E116",
           must_contain=("expected 'uint', got 'int'",)),
    Case(
        "generic_literal_context", "arith", "run", "pass",
        """const K=7
const ALL=18446744073709551615
struct Box<T>: n T
id<T>(x T) T:x
first<T>(x,y T) T:x
wrap<T>(x T) ?T:x
box<T>(x T) Box<T>:Box<T>{n=x}
width<T>(x T) T:sizeof(T) as T
size<T>(x T) uint:sizeof(T)
take(x byte) byte:x
low() byte:id(256)&255
branch(b byte,c bool) uint { r=if c:b else:id(256); r }
matcharm(b byte,c bool) uint { r=match c {true:b,false:id(256)}; r }
main():
 b byte=id(9)
 i i8=id(-128)
 f f32=id(16777216)
 g f32=id(1.5)
 c byte=first(x=K,y=b)
 n i8=first(-1,i)
 opt ?byte=wrap(2)
 absent ?byte=id(none)
 rec Box<byte> =box(3)
 assert(b==9 && i== -128 && c==7 && n== -1)
 assert(f==16777216 && g==1.5)
 assert((opt ?? 0)==2 && absent==none && rec.n==3)
 assert(b+take(id(7))==16)
 assert(b<id(256) && b+id(256)==265 && b+(id(256)+1)==266)
 assert(b>width(0) && 0<b<id(256) && b in (id(256),9))
 nested ? ?uint=id(none)
 if inner=nested { assert(inner==none) } else: assert(false)
 v=first(K,b)
 a=[b,id(256)]
 assert(size(v)==8 && size(first(-1,i))==8 && first(ALL,b)==ALL)
 assert(a[1]==256 && size(a[0])==8)
 assert(branch(b,false)==256 && matcharm(b,false)==256)
 assert(low()==0 && take(width(7)&255)==8)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[_check("generic_"+name, "id<T>(x T) T:x\nfirst<T>(x,y T) T:x\n"+code, "err:E116") for name, code in (
        ("typed", "const K uint=7\nf() byte:id(K)"),
        ("value", "f(x uint) byte:id(x)"),
        ("cast", "f() byte:id(7 as uint)"),
        ("wide", "f(x uint) byte:first(1,x)"),
        ("wide_alias", "const K=7\nf(x uint) byte:first(K,x)"),
        ("overflow", "f() byte:id(256)"),
        ("unsigned", "f() byte:id(-1)"),
        ("negative", "f() i8:id(-129)"),
        ("precision", "f() f32:id(16777217)"),
        ("explicit", "f() byte:id<uint>(7)"),
    )],
    *_rejected_uses(),
]
