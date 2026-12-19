"""An unannotated integer constant can take the integer type of its use."""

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
]
