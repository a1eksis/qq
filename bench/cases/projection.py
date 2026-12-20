"""Reference-bearing loads retain their origins. Scalar copies stay independent."""

from . import ALL_RT_INTERP_PROFILES, Case


def _check(name, src, expected="pass"):
    return Case("projection_" + name, "temporal", "check", expected, src + "\n", selfhost_strict=True)


_BUF = """import std/str
f() uint uses alloc:
 b=str.buf_new()
 b.push("abc")
 s=b.as_str()
 p=&s
 t=*p
 """


_PAIR = """import std/str
struct Pair: left,right str.Buf
f(t *Pair) uint uses alloc:
 s=t.left.as_str()
 p=&s
 r=*p
 t."""


CASES = [
    Case(
        "projection_inline_copy", "temporal", "run", "pass",
        """struct Row: label str, data byte[2]
make(n byte) Row:
 a byte[2]=[1,n]
 r=Row{"id",a}
 a[1]=3
 r
copy(row Row) Row: Row{data=row.data label="copy"}
main():
 r=copy(make(9))
 assert(r.label=="copy" && r.data[0]==1 && r.data[1]==9)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "projection_inline_write", "temporal", "run", "pass",
        """struct Row: data uint[2], label str
fill(r *Row,x uint):
 a=[x,x+1]
 r.data=a
 a[0]=0
make(x uint) Row:
 r=Row{label="v"}
 a=[x,x+1]
 r.data=a
 r
main():
 r=make(9)
 assert(r.data[0]==9 && r.data[1]==10 && r.label=="v")
 fill(&r,12)
 assert(r.data[0]==12 && r.data[1]==13)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    _check("inline_write_view", """struct Row: data bytes
fill(r *Row):
 a byte[2]
 r.data=a""", "err:E122"),
    _check("inline_slice", """struct Row: data bytes
make() Row:
 data byte[2]
 Row{=data}""", "err:E122"),
    _check("inline_literal", """struct Row: data bytes
make() Row: Row{data=[1 as byte,2 as byte]}""", "err:E122"),
    _check("inline_ref", """struct Row: data str[1]
make() Row:
 text byte[2]
 data str[1]=[text[..] as str]
 Row{=data}""", "err:E122"),
    _check("inline_peer", """struct Row: data byte[2], rest bytes
make() Row:
 data byte[2]
 Row{rest=data[..] data=data}""", "err:E122"),
    _check("local_pointer", "f() *uint:\n x=1\n p=&x\n pp=&p\n *pp", "err:E122"),
    _check("scalar_copy", "f() uint:\n x=1\n p=&x\n pp=&p\n **pp"),
    _check("pointer_argument", "f(p **uint) *uint: *p"),
    _check("str_argument", "f(p *str) str: *p"),
    _check("before_growth", _BUF + "n=t.len\n b.push(\"d\")\n n"),
    _check("after_growth", _BUF + "b.push(\"d\")\n t.len", "err:E130"),
    _check("arena_reset", """import std/mem
f() uint uses alloc:
 a=mem.arena_new(64)
 s=a.dup("abc") else return 0
 p=&s
 t=*p
 a.reset()
 t.len""", "err:E130"),
    _check("forward_view", "import std/str\nf(b *str.Buf) str:\n s=b.as_str()\n p=&s\n *p"),
    _check("forward_slice", "f(s []uint) []uint:\n p=&s\n *p"),
    _check("local_slice", "f() []uint:\n a=[1,2]\n s=a[0..2]\n p=&s\n *p", "err:E122"),
    _check("branch_rebind", "f(x *uint,k bool) *uint:\n y=1\n z=&y\n p=&x\n if k: p=&z\n *p", "err:E122"),
    _check("loop_rebind", "f(x *uint,n uint) *uint:\n y=1\n z=&y\n p=&x\n for i..n: p=&z\n *p", "err:E122"),
    _check("sibling", _PAIR + 'right.push("x")\n r.len'),
    _check("same_field", _PAIR + 'left.push("x")\n r.len', "err:E130"),
    _check("guard", """import std/par
f() *uint uses alloc sync:
 use l=par.locked<uint>(1)
 use g=l.lock()
 *(&g.as_mut())""", "err:E122"),
    _check("dependent_row", """import std/str
struct Row: label str
f() uint uses alloc:
 b=str.buf_new()
 r=Row{b.as_str()}
 p=&r
 row=*p
 b.push("x")
 row.label.len""", "err:E130"),
    _check("independent_row", """import std/vec
struct Row: label str
struct Table: rows vec.Vec<Row>, n uint
f(t *Table,i uint) str:
 p=&t.rows[i]
 row=*p
 t.n++
 row.label"""),
    Case(
        "projection_local_reservation", "temporal", "run", "pass",
        """import std/vec
struct Bag: ids vec.Vec<uint>, seq uint
Bag.issue(step uint) uint { seq+=step; seq }
has(b *Bag,k uint) bool: b.seq==k
advance(b *Bag,k uint) uint { b.seq+=k; b.seq }
main() uses alloc panic:
 b=Bag{vec.new<uint>() 1}
 assert(has(&b,b.issue(1)))
 assert(has(&b,advance(&b,2)))
 b.ids.push(b.issue(1))
 i=0
 b.ids.push(b.issue(b.ids[i]))
 assert(b.ids.len==2 && b.ids[0]==5 && b.ids[1]==10 && b.seq==10)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
]
