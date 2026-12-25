"""An explicit _= consumes its result. A bare expression reads places and closes fresh owners."""
from . import ALL_RT_INTERP_PROFILES, Case
from .destruction import _TRACE
from .implicit import _check, _run
from .pending import _trials


def _discard(label, rows, extra=""):
    # Record 7 before lexical cleanup to distinguish immediate and scope-end closes.
    return _trials(label, [(code + "\n record(7)", trace) for code, trace in rows], extra, "discard")


CASES = [
    _discard("value", [
        ("fresh()", 1717),
        ("_=Leaf{2}", 2727),
        ("Leaf{1}", 1717),
        ("_=fresh()", 1717),
        ("_=relay(Leaf{2})", 2727),
        ("_=Leaf{1} as Leaf", 1717),
    ]),
    _discard("place", [
        ("x=Leaf{3}\n _=x", 3737),
        ("x=Leaf{3}\n x\n record(x.n)", 373373),
        ("x=Leaf{3}\n x as Leaf\n record(x.n)", 373373),
        ("x=Leaf{3}\n if ok: _=x", 7337),
        ("x=Leaf{3}\n _=if ok: x else: Leaf{2}", 27337),
        ("x=Leaf{3}\n if ok: x else: Leaf{2}\n record(x.n)", 2373373),
    ]),
    _discard("branch", [
        ("_=if ok: Leaf{1} else: Leaf{2}", 2717),
        ("_=match ok { true: Leaf{1}, false: Leaf{2} }", 2717),
        ("_=trust { fresh() }", 1717),
        ("trust { fresh() }", 1717),
        ("x=Leaf{1}\n _=trust { y=Leaf{2}; x } as Leaf", 127127),
        ("x=if ok: Leaf{2} else: Leaf{3}\n record(x.n)", 373272),
    ]),
    _discard("error", [
        ("_=maybe(ok)", 717),
        ("_=maybe(ok)?", 817),
        ("maybe(ok)?", 817),
        ("_=maybe(ok) !bad: Leaf{2}", 2717),
        ("maybe(ok) !bad: record(3)", 3717),
        ("_=maybe(ok) !bad: record(3)", 3717),
        ("_=maybe(ok) !bad: return", 17),
    ]),
    _discard("nested", [
        ("x=Leaf{3}\n _=maybe(ok) !bad: x", 37173),
        ("_=maybe(ok) !bad: if ok: Leaf{3} else: Leaf{2}", 2717),
        ("_=maybe(ok) !bad: { a=Leaf{2}; Leaf{3} }", 32717),
        ("_=maybe(ok) catch bad: maybe(true) catch bad: record(2)", 1717),
        ("_=gate(ok) !bad: Leaf{2}", 32737),
        ("_=pack(Leaf{1},gate(ok)?)", 318317),
    ], "pack(x Leaf,n uint) Leaf: x\n"),
    _discard("propagation", [
        ("_=reject(Leaf{1},gate(ok)?) catch {bad: record(2)}", 3183127),
        ("_=reject(Leaf{1},gate(ok)?)", 318317),
    ], "reject(x Leaf,n uint)!bad uses state: fail bad\n"),
    _discard("optional", [
        ("_=opt(ok)", 717),
        ("_=opt(ok) ?? Leaf{2}", 2717),
        ("x=opt(ok)\n _=x", 717),
        ("x=opt(ok)\n _=x ?? Leaf{2}", 2717),
        ("_=opt(ok) else return", 17),
        ("x=Leaf{3}\n opt(ok) ?? x\n record(x.n)", 3731373),
        ("_=read(ok) ?? 0", 717),
        ("_=test_opt(ok) ?? 0", 717),
    ], """read(ok bool) ?uint uses state { _=opt(ok)?; 4 }
test_opt(ok bool) ?uint uses state { opt(ok)?; 4 }
"""),
    _discard("optional_source", [
        ("x ?Leaf=Leaf{3}\n (if ok: opt(true) else: x) ?? Leaf{2}", 73173),
        ("x ?Leaf=Leaf{3}\n (match ok { true: opt(true), false: x }) ?? Leaf{2}", 73173),
        ("x ?Leaf=Leaf{3}\n (choice(ok) !bad: x) ?? Leaf{2}", 73173),
        ("(trust { opt(ok) }) ?? Leaf{2}", 2717),
        ("(nested(false) ?? opt(ok)) ?? Leaf{2}", 2717),
        ("_=read_mixed(ok) ?? 0", 4371437),
        ("_=Leaf{1} as ?Leaf", 1717),
        ("y=Leaf{4}\n _=y as ?Leaf", 4747),
        ("y=Leaf{4}\n y as ?Leaf\n record(y.n)", 474474),
    ], """choice(ok bool) ?Leaf!bad { ok else bad; opt(true) }
nested(ok bool) ? ?Leaf: if ok: opt(true) else: none
read_mixed(ok bool) ?uint uses state:
 x ?Leaf=Leaf{3}
 (if ok: opt(true) else: x)?
 record(4)
 5
"""),
    _discard("aggregate", [
        ("_=Pair{Leaf{1},Leaf{2}}", 217217),
        ("_=[Leaf{1},Leaf{2}]", 217217),
        ("_=(Leaf{1},Leaf{2})", 217217),
        ("_=E.One(Leaf{2})", 2727),
        ("_=Tag.Empty", 3737),
        ("_=match E.One(Leaf{4}) { One(x): x, Zero: Leaf{5} }", 4747),
    ], """struct Pair: a,b Leaf
enum E: Zero, One(Leaf)
enum Tag: Empty, One(uint)
Tag.close() uses state: record(3)
"""),
    _discard("scope", [
        ("defer record(4)\n _=fresh()", 174174),
        ("defer { _=fresh() }", 7171),
        ("for i..2: _=Leaf{i+1}", 127127),
        ("for i..2: if i==0: Leaf{1} else: Leaf{2}", 127127),
        ("if x=opt(ok): _=x", 717),
    ]),
    _trials("tail", [
        ("for i..2: fresh()", 1111),
        ("i=0\n while i<2 { i++; fresh() }", 1111),
        ("if ok: fresh()", 1),
        ("if ok: fresh() else: record(3)", 31),
        ("match ok { true: fresh(), false: record(3) }", 31),
        ("defer fresh()", 11),
        ("defer { y=Leaf{2}; fresh() }", 1212),
    ], group="discard"),
    _run("discard_return", """make(ok bool) Leaf!bad { ok else bad; Leaf{1} }
take(ok bool) Leaf uses state:
 _=make(ok) !bad: return Leaf{5}
 Leaf{2}
main() uses state:
 _=take(false)
 _=take(true)
 assert(trace==512&&count==3)
"""),
    _run("discard_continue", """main() uses state:
 for i..3:
  x=Leaf{i+1}
  if i==1: continue
  _=x
  record(7)
 assert(trace==17237&&count==5)
"""),
    Case("m3b_discard_buffer", "temporal", "run", "pass", "import std/str\n" + _TRACE + """struct Blob: b str.Buf
Blob.close() uses alloc state:
 assert(b.as_str()=="hello7")
 b.close()
 record(1)
make(ok bool) Blob!bad uses alloc { ok else bad; Blob{f"hello{7}"} }
f(ok bool)!bad uses alloc state:
 _=make(ok)?
 record(2)
main() uses alloc state:
 f(false) !bad: record(3)
 f(true) !bad: assert(false)
 assert(trace==312&&count==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _check("discard_effect", "mk() Leaf: Leaf{1}\nf() uses io: _=mk()\n", "err:E105"),
    _check("discard_defer_effect", "f(): defer Leaf{1}\n", "err:E105"),
    _check("discard_reuse", "f() uses state:\n x=Leaf{1}\n _=x\n _=x.n\n", "err:E123"),
    _check("discard_use", "f() uses state:\n use x=Leaf{1}\n _=x\n", "err:E123"),
    _check("discard_deferred", "f() uses state:\n x=Leaf{1}\n defer x.close()\n _=x\n", "err:E123"),
    _check("discard_invalid", "struct Bad: n uint\nBad.close() uint: n\nf(): _=Bad{1}\n", "err:E116"),
    _trials("scalar", [
        ("record(maybe(ok)?.n+3)", 814),
        ("n=fresh().n\n record(n+3)", 1414),
        ("_=Leaf{2}.n", 22),
        ("defer record(5)\n _=fresh().n\n record(3)", 135135),
        ("send(Leaf{2},fresh().n+gate(ok)?)", 13281362),
        ("send(Leaf{2},gate(ok)?+fresh().n)", 3283162),
        ("x=Leaf{2}\n if ok: _=fresh().n\n record(x.n)", 22122),
        ("if Wrap{Leaf{2},ok}.ready: record(4)", 224),
    ], "struct Wrap: item Leaf, ready bool\n", group="projection"),
    _run("projection_copy", """struct Handle<T>: item T, n uint
Handle<T>.close() uses state { record(n); n=9 }
make(n uint) Handle<uint>: Handle<uint>{0,n}
mark(n uint) uint uses state { record(7); n }
read() uint uses state: make(3).n
main() uses state:
 n=make(mark(2)).n
 assert(n==2 && trace==72)
 assert(read()==3 && trace==723 && count==3)
"""),
    _run("projection_borrow", """read(x *Leaf) Leaf: trust { load(x) }
Leaf.peek() uint: n
f() uses mem state:
 x=Leaf{3}
 assert(load(&x).n==3&&read(&x).n==3&&x.peek()==3&&count==0)
main() uses mem state:
 f()
 assert(trace==3&&count==1)
"""),
    _check("projection_effect", "make() Leaf: Leaf{1}\nf() uint: make().n\n", "err:E105"),
    _check("projection_invalid", "struct Bad: n uint\nBad.close() uint: n\nf(): _=Bad{1}.n\n", "err:E116"),
    *[
        Case("m3b_" + label, "temporal", "check", "warn:E131",
             _TRACE + code + "\n", check_flags=("--warn-leaks",), selfhost_strict=True)
        for label, code in (
            ("discard_projection", 'struct View: x Leaf, text str\nmake() View: View{Leaf{2},"v"}\nf() uses state: _=make().text'),
            ("projection_owner", "struct Pair: x,y Leaf\nf() void uses state: Pair{Leaf{1},Leaf{2}}.x"),
            ("projection_global", "make() Leaf: Leaf{2}\nmut n=make().n"),
        )
    ],
    *[
        Case("m3b_discard_" + label, "temporal", "check", "pass",
             _TRACE + "make() Leaf: Leaf{2}\nf() uses state:\n " + body + "\n",
             check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b", selfhost_strict=True)
        for label, body in (("literal", "_=Leaf{1}"), ("call", "make(); record(1)"), ("scalar", "_=make().n"))
    ],
    Case("m3b_projection_set", "temporal", "check", "err:E114",
         _TRACE + "make() Leaf: Leaf{2}\nf(): make().n=3\n",
         check_flags=("--warn-leaks",), allow_extra=("E131",),
         must_contain=("cannot assign to non-place expression", "warning[E131]"),
         selfhost_strict=True),
]
