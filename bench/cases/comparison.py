"""Comparison and membership operand contracts."""

from . import ALL_RT_INTERP_PROFILES, Case


def _reject(name, code, count, hint):
    return Case("compare_" + name, "arith", "check", "err:E116", code,
                min_count=count, must_contain=(hint,), selfhost_strict=True)


CASES = [
    Case("compare_condition_args", "arith", "run", "pass", """sum(a,b uint): a+b
pick(k uint):
 sum(if k in 1,2: 10 elif k in 3,4: 20 else: 30,5)
flag(ok bool,n uint) uint: if ok: n else: 0
main():
 assert(pick(2)==15 && pick(4)==25 && pick(5)==35)
 k=4
 assert(sum(match k in 2,4 { true: 7, false: 0 },3)==10)
 assert(flag(k in 4,7)==7 && flag(k in 1,4)==0)
 assert(sum(if flag(k in 4,7)==7: 2 else: 0,3)==5)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("compare_views", "arith", "run", "pass", r"""same(s str,b bytes,v []byte,r const []byte) bool:
 s==b&&b==v&&v==r&&r==s&&r!="ab"&&(s in "no",v)&&(b in r,"no")&&!(r in "no","ab")
main():
 a byte[3]=[97,0,98]
 b byte[3]=[97,0,98]
 assert(same("a\x00b",a,b,"a\x00b"))
 assert(("a" in "x","a")&&!("" in "a","b"))
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("compare_buffer", "arith", "run", "pass", """import std/str
left(s str) bool uses alloc { b=str.buf_from("ab"); b==s }
right(s str) bool uses alloc { b=str.buf_from("ab"); s!=b }
member(s str) bool uses alloc { b=str.buf_from("ab"); s in "x",b }
both() bool uses alloc { b=str.buf_from("ab"); c=str.buf_from("ab"); b==c }
main() uses alloc:
 assert(left("ab") && !left("cd"))
 assert(right("cd") && !right("ab"))
 assert(member("ab") && member("x") && !member("z"))
 assert(both())
 assert(str.buf_from("hi")=="hi" && "hi"==str.buf_from("hi"))
 assert(str.buf_from("hi")!="no" && (str.buf_from("hi") in "no",str.buf_from("hi")))
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _reject("mixed", """a(s str) bool: s==0
b(s bytes) bool: 0!=s
c(v []byte) bool: v in 1,2
d(s const []byte) bool: 1 in s
e(s str) bool: s=="x"==1
""", 5, "byte comparison requires"),
    _reject("slices", """compare(a []uint,b const []uint) bool: a==b
member(a []uint,b []uint) bool: a in b
""", 2, "compare lengths and elements"),
    Case("compare_ordering", "arith", "check", "err:E116", """less(s str) bool: s<"z"
after(a bytes,b const []byte) bool: a>=b
""", min_count=2, must_contain=("str.cmp(a, b)",), must_not_contain_re="&&", selfhost_strict=True),
    Case("compare_byte_chain", "arith", "check", "err:E116", """chain(s str) bool: "a"==s=="a"
""", must_contain=("split chained byte comparisons with '&&'",),
         must_not_contain_re=r"(?s)error\[E116\].*error\[E116\]", selfhost_strict=True),
    Case("compare_membership", "arith", "run", "pass", """const ONE=1
const NEG=-1
ok(i int,u uint,b byte) bool:
 (i in b,3)&&(ONE in i,u)&&(ONE in u,i)&&(1 in b,-1)&&!(1 in NEG)&&!(1 in -1)
bound(i int,u uint) bool:
 b byte=u&127
 i in b
main():
 assert(ok(1,2,1)&&bound(1,257)&&!bound(-1,255))
 x i8=-128
 assert((-128 in x)&&(x in -128,127))
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _reject("member_sign", """const U uint=1
a(u uint,i int) bool: u in i
b(i int) bool: i in 0,U
c(x i8,y byte) bool: x in y
d(i int,u uint) bool: 0x8000000000000000 in i,u
""", 4, "cannot compare signed and unsigned integers"),
    _reject("member_range", """a(u uint) bool: -1 in u
b(x int) bool: 0x8000_0000_0000_0000 in x
c(v byte) byte: v+300
""", 3, "out of range"),
    _reject("chain_sign", """a(x byte) bool: x < -1 < 0xffff_ffff_ffff_ffff
b(x word) bool: 0xffff_ffff_ffff_ffff < -1 < x
""", 2, "cannot compare signed and unsigned integers"),
    Case("compare_exact", "arith", "run", "pass", """const N=-1
const P=1
const B=300
const M=0xffff_ffff_ffff_ffff
wide(b byte) bool:
 -1<b<300&&N<b<B&& -P<b<M&&!(300 in b)&&!(-1 in b)
mixed(u uint,i int) bool:
 (-N in u,i)&&(-0 in i,u)&&(1 in N,-N)
between(u uint) bool: N< -N<u
main():
 assert(wide(0)&&wide(255))
 assert(mixed(1,0)&&mixed(0,1)&&!mixed(M,0))
 assert(between(M)&&!between(1))
 assert(-0<M&&M> -0&& -N>N)
 x int=0
 assert(-1<x<4294967296)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
]
