"""Reference-bearing loads retain their origins. Scalar copies stay independent."""

from . import Case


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
]
