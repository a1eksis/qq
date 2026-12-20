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


CASES = [
    *_bounds(),
    *_initializers(),
    _check("typed", "const K uint=1\nf() byte: K", "err:E116"),
    _check("local", "const K=1\nf() byte:\n x=K\n return x", "err:E116"),
    _check("runtime_expr", "const K=1\nf(x uint) byte: x+K", "err:E116"),
    _check("cast", "const K uint=256\nf() byte: K as byte"),
    _check("unsigned_bits", "const K=0xffff_ffff_ffff_ffff\nf() int: K", "err:E116"),
    _check("forward_alias", "const K=M\nconst M=255\nf() byte: K"),
    _check("folded", "const K=(1<<8)-1\nf() byte: K"),
    _check("folded_above", "const K=255+1\nf() byte: K", "err:E116"),
    _check("comparison", "const K=127\nf(x i8) bool: K==x && x==K"),
    _check("arithmetic", "const K=1\nf(x i8) i8: K+x\ng(x i8) i8: x+K"),
    _check("peer", "f() byte: palette.MAX", extra_files=(("palette.qq", "const MAX=255\n"),)),
    _check("peer_typed", "f() byte: palette.K", "err:E116", extra_files=(("palette.qq", "const K uint=1\n"),)),
    *[_check(name + "_above", "const K=256\n" + code, "err:E116") for name, code in (
        ("local", "f():\n x byte=K"),
        ("call", "take(x byte) byte: x\nf() byte: take(K)"),
        ("default", "take(x byte=K) byte: x\nf() byte: take()"),
        ("field", "struct S: x byte\nf() S: S{x=K}"),
        ("generic", "enum Tag<T>: Some(T), End\nf() Tag<byte>: Tag.Some(K)"),
    )],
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
        ("underflow", "f(x uint) byte: (x&255)-1"),
        ("shift", "f(x uint) byte: x>>55"),
        ("wrapped", "f(x uint) byte: x>>64"),
        ("arithmetic", "f(x int) byte: x>>56"),
        ("divisor", "f(x uint) byte uses div: x%257"),
        ("remainder", "f(x int) byte uses div: x%10"),
        ("zero", "f(x uint) byte uses div: x%0"),
    )],
    Case(
        "const_bounded_results", "arith", "run", "pass",
        """MASK=255
struct Box: b byte
take(x byte) byte: x
low(x int) byte: x&MASK
high(x uint) ?byte: x>>56
mid(x word) byte: return x>>24
rem(x uint) byte uses div: x%256
make(x uint) Box: Box{MASK&x}
calc(x uint) byte:
 b byte[1]
 b[0]=(x*37+17)&255
 b[0]
main() uses div:
 x=0x80ab_cdef_1234_56ff
 y i8=x&127
 z byte=0
 z=x&word.size
 assert(y==127 && z==4 && take(x&255)==255)
 assert(low(-1)==255 && make(x).b==255 && calc(x)==236)
 assert((high(x) ?? 0)==128 && mid(x as word)==18 && rem(x)==255)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
]
