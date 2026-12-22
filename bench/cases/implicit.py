"""Implicit destruction of named owners. Both order and number of closes matter."""
from . import Case, ALL_RT_INTERP_PROFILES
from .destruction import _TRACE


def _run(name, code):
    return Case("m3b_" + name, "temporal", "run", "pass", _TRACE + code,
                profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True)


def _check(name, code, expected):
    return Case("m3b_" + name, "temporal", "check", expected, _TRACE + code, selfhost_strict=True)


CASES = [
    _run("lifo", """f(stop bool) uses state:
 a=Leaf{1}
 defer record(2)
 use b=Leaf{3}
 c=Leaf{4}
 if stop: return
 record(5)
main() uses state:
 f(true)
 assert(trace==4321 && count==4)
 f(false)
 assert(trace==432154321 && count==9)
"""),
    _run("manual", """f() uses state:
 a=Leaf{1}
 b=Leaf{2}
 c=Leaf{3}
 d=Leaf{4}
 defer c.close()
 b.close()
 drop_val(&a)
 record(5)
main() uses state:
 f()
 assert(trace==21534 && count==5)
"""),
    _run("move", """f() uses state:
 a=Leaf{1}
 b=Leaf{2}
 c=a
 assert(c.n==1 && count==0)
main() uses state:
 f()
 assert(trace==12 && count==2)
"""),
    _run("params", """f(x,y Leaf) uses state:
 z=Leaf{3}
 assert(x.n+y.n==z.n)
main() uses state:
 f(Leaf{1},Leaf{2})
 assert(trace==321 && count==3)
"""),
    _run("return_param", """first(x,y Leaf) Leaf uses state: x
main() uses state:
 if true:
  z=first(Leaf{1},Leaf{2})
  assert(z.n==1 && trace==2)
 assert(trace==21 && count==2)
"""),
    _run("return_local", """make(n uint) Leaf:
 x=Leaf{n}
 x
main() uses state:
 if true:
  a=make(1)
  assert(count==0 && a.n==1)
 assert(trace==1 && count==1)
"""),
    _run("conditional_move", """take(a Leaf) uses state: _=a.n
f(cond bool) uses state:
 x=Leaf{1}
 if cond: take(x)
 record(2)
main() uses state:
 f(false)
 assert(trace==21 && count==2)
 f(true)
 assert(trace==2112 && count==4)
"""),
    _run("conditional_close", """f(cond bool) uses state:
 x=Leaf{1}
 if cond: x.close()
 record(2)
main() uses state:
 f(true)
 f(false)
 assert(trace==1221 && count==4)
"""),
    _run("no_init", """Leaf.get() uint: n
f(cond bool) uses state:
 x Leaf
 assert(x.get()==0)
 if cond: x=Leaf{3}
main() uses state:
 f(false)
 assert(count==0)
 f(true)
 assert(trace==3 && count==1)
"""),
    _run("init_field", """Leaf.set(k uint): n=k
f(cond bool) uses state:
 x Leaf
 y Leaf
 if cond:
  x.n=1
  y.set(2)
main() uses state:
 f(false)
 assert(count==0)
 f(true)
 assert(trace==21 && count==2)
"""),
    _run("replace", """mk() Leaf uses state { record(2); Leaf{3} }
f() uses state:
 x=Leaf{1}
 x=mk()
 assert(trace==21 && x.n==3)
main() uses state:
 f()
 assert(trace==213 && count==3)
"""),
    _run("self_replace", """relay(x Leaf) Leaf: x
f() uses state:
 x=Leaf{1}
 x=relay(x)
 assert(x.n==1 && count==0)
main() uses state:
 f()
 assert(trace==1 && count==1)
"""),
    _run("replace_error", """mk(ok bool) Leaf!bad uses state { record(2); ok else bad; Leaf{3} }
f(ok bool) uint!bad uses state:
 x=Leaf{1}
 x=mk(ok)?
 x.n
main() uses state:
 assert((f(false) !bad: 9)==9 && trace==21)
 assert((f(true) !bad: 9)==3 && trace==21213 && count==5)
"""),
    _run("late_move", """next(ok bool) uint!bad uses state { record(2); ok else bad; 3 }
take(x Leaf,y uint) uint uses state { record(y); x.n }
f(ok bool) uint!bad uses state:
 a=Leaf{1}
 take(a,next(ok)?)
main() uses state:
 assert((f(false) !bad: 9)==9 && trace==21)
 assert((f(true) !bad: 9)==1 && trace==21231 && count==5)
"""),
    _run("late_literal", """struct Pair: x Leaf, y uint
next(ok bool) uint!bad uses state { record(2); ok else bad; 3 }
f(ok bool) uint!bad uses state:
 a=Leaf{1}
 p=Pair{a next(ok)?}
 p.y
main() uses state:
 assert((f(false) !bad: 9)==9 && trace==21)
 assert((f(true) !bad: 9)==3 && trace==2121 && count==4)
"""),
    _run("error_return", """next(ok bool) uint!bad { ok else bad; 3 }
make(ok bool) Leaf!bad uses state:
 x=Leaf{1}
 _=next(ok)?
 x
main() uses state:
 if true:
  x=make(false) !bad: Leaf{2}
  assert(x.n==2 && trace==1)
 assert(trace==12 && count==2)
 if true:
  y=make(true) !bad: Leaf{3}
  assert(y.n==1 && trace==12)
 assert(trace==121 && count==3)
"""),
    _run("optional_exit", """get(ok bool) ?uint: if ok: 3 else: none
f(ok bool) ?uint uses state:
 x=Leaf{1}
 n=get(ok)?
 record(n)
 x.n
main() uses state:
 assert((f(false) ?? 9)==9 && trace==1)
 assert((f(true) ?? 9)==1 && trace==131 && count==3)
"""),
    _run("loop", """f() uses state:
 outer=Leaf{7}
 for i..4:
  x=Leaf{i+1}
  defer record(9)
  if i==0: continue
  break
 assert(trace==9192)
main() uses state:
 f()
 assert(trace==91927 && count==5)
"""),
    _run("tuple_ignore", """pair() (Leaf,Leaf): (Leaf{1},Leaf{2})
f() uses state:
 a,_=pair()
 assert(a.n==1)
main() uses state:
 f()
 assert(trace==21 && count==2)
"""),
    _run("structural", """struct Pair: a,b Leaf
f() uses state:
 p=Pair{Leaf{1} Leaf{2}}
 q=Leaf{3}
main() uses state:
 f()
 assert(trace==321 && count==3)
"""),
    _run("helper", """release(p *Leaf) uses state: p.close()
f() uses state:
 x=Leaf{1}
 release(&x)
 record(2)
main() uses state:
 f()
 assert(trace==12 && count==2)
"""),
    _check("no_effect", "relay(x Leaf) Leaf: x\nmake(n uint) Leaf { x=Leaf{n}; x }\n", "pass"),
    _check("missing_effect", "f(): x=Leaf{1}\n", "err:E105"),
    _check("missing_param_effect", "f(x Leaf): _=x.n\n", "err:E105"),
    _check("already_managed", "f() uses state { use x=Leaf{1}; x.close() }\n", "err:E123"),
    _check("ambiguous", """maybe(p *Leaf,ok bool) uses state: if ok: p.close()
f(ok bool) uses state:
 x=Leaf{1}
 maybe(&x,ok)
""", "err:E123"),
    _run("branch_defer", """f(b bool) uses state:
 x=Leaf{1}
 if b { defer x.close(); record(2) }
 record(3)
main() uses state:
 f(true)
 f(false)
 assert(trace==21331&&count==5)
"""),
    _run("replace_mixed", """f(b bool) uses state:
 x=Leaf{1}
 if b: x.close()
 record(2)
 x=Leaf{3}
 record(4)
main() uses state:
 f(true)
 f(false)
 assert(trace==12432143&&count==8)
"""),
    _run("late_nested", """gate(ok bool) uint!bad uses state { record(3); ok else bad; 5 }
consume(y Leaf) uint uses state { record(6); 4 }
send(x Leaf,a,b uint) uses state { record(a); record(b) }
f(ok bool)!bad uses state:
 x=Leaf{1}
 y=Leaf{2}
 send(x,consume(y),gate(ok)?)
main() uses state:
 f(false) !bad: record(8)
 f(true) !bad: record(8)
 assert(trace==62318623451&&count==11)
"""),
    _run("late_helper", """gate(ok bool) uint!bad uses state { record(3); ok else bad; 5 }
release(p *Leaf,n uint) uses state { p.close(); record(n) }
f(ok bool)!bad uses state:
 x=Leaf{1}
 defer record(2)
 release(&x,gate(ok)?)
main() uses state:
 f(false) !bad: record(8)
 f(true) !bad: record(8)
 assert(trace==32183152&&count==8)
"""),
    _check("conditional_helper", """release(p *Leaf,ok bool)!bad uses state:
 ok else bad
 p.close()
f(ok bool)!bad uses state:
 x=Leaf{1}
 release(&x,ok)?
main() uses state:
 f(false) !bad: record(8)
 f(true) !bad: record(8)
""", "err:E123"),
    _check("partial_aggregate", """struct Pair: left,right Leaf
f() uses state:
 x=Pair{Leaf{1} Leaf{2}}
 x.left.close()
main() uses state:
 f()
""", "err:E123"),
    _run("opt_unpack", """get(ok bool) ?(Leaf,Leaf): if ok { (Leaf{1},Leaf{2}) } else { none }
f(ok bool) uses state:
 x,_=get(ok) else return
 record(x.n+2)
main() uses state:
 f(true)
 f(false)
 assert(trace==231&&count==3)
"""),
    _run("opt_if", """get(ok bool) ?Leaf: if ok { Leaf{1} } else { none }
f(ok bool) uses state:
 if x=get(ok): record(x.n+1)
 record(3)
main() uses state:
 f(true)
 f(false)
 assert(trace==2133&&count==4)
"""),
    _run("opt_while", """next(i *uint) ?Leaf:
 if *i==3: return none
 *i+=1
 Leaf{*i}
main() uses state:
 i=0
 while x=next(&i):
  defer record(8)
  if i==1: continue
  if i==3: break
  record(x.n+3)
 assert(trace==8158283&&count==7)
"""),
    _run("opt_elif", """get(ok bool) ?Leaf: if ok: Leaf{1} else: none
f(ok bool) uses state:
 if ok: record(4)
 elif x=get(!ok): record(x.n+1)
 record(3)
main() uses state:
 f(true); f(false)
 assert(trace==43213&&count==5)
"""),
    _check("no_return", """pick(x Leaf,ok bool) Leaf:
 if !ok:
  y=x
  assert(false)
 x
""", "pass"),
    Case("m3b_owner_and_view", "temporal", "run", "pass",
         """import std/str
struct Packet: text str, raw str.Buf
pack(raw str.Buf) Packet:
 s=raw.as_str()
 trust { Packet{text=s[..] =raw} }
main() uses alloc:
 p=pack(str.repeat("x",3))
 assert(p.text=="xxx"&&p.raw.len==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("m3b_view_without_owner", "temporal", "check", "err:E130",
         """import std/str
bad(raw str.Buf) str uses alloc:
 s=raw.as_str()
 s
""", selfhost_strict=True),
    _run("opt_shadow", """f(x ?Leaf) uses state:
 if x=x: assert(x.n==1)
main() uses state:
 f(Leaf{1})
 f(none)
 assert(trace==1&&count==1)
"""),
    _run("match_payload", """enum E: A(Leaf), B(Leaf), Pair(Leaf,Leaf), Empty
f(e E) uses state:
 match e { A(x): record(3), _: return }
main() uses state:
 f(E.A(Leaf{1}))
 assert(trace==31 && count==2)
"""),
    _run("match_wildcard", """enum E: A(Leaf), B(Leaf), Pair(Leaf,Leaf), Empty
f(e E) uses state:
 match e { A(x): x.close(), _: record(3) }
main() uses state:
 f(E.B(Leaf{1}))
 assert(trace==31 && count==2)
"""),
    _run("match_partial", """enum E: A(Leaf), B(Leaf), Pair(Leaf,Leaf), Empty
f(e E) uses state:
 match e { Pair(x,_): x.close(), _: return }
main() uses state:
 f(E.Pair(Leaf{1},Leaf{2}))
 assert(trace==21 && count==2)
"""),
    _run("match_borrow", """enum E: A(Leaf), B(Leaf), Pair(Leaf,Leaf), Empty
read(e *E) uint: match e { A(x): x.n, _: 0 }
f(e E) uses state: record(read(&e)+2)
main() uses state:
 f(E.A(Leaf{1}))
 assert(trace==31 && count==2)
"""),
    _run("match_shadow", """enum E: A(Leaf), B(Leaf), Pair(Leaf,Leaf), Empty
f(e E) uses state:
 match e { A(e): record(e.n+2), _: return }
main() uses state:
 f(E.A(Leaf{1}))
 assert(trace==31 && count==2)
"""),
    _run("match_ora", """enum E: A(Leaf), B(Leaf), Pair(Leaf,Leaf), Empty
f(e E) uses state:
 match e { A(x) | B(x): record(x.n+2), _: return }
main() uses state:
 f(E.B(Leaf{1}))
 assert(trace==31 && count==2)
"""),
    _run("match_orb", """enum E: A(Leaf), B(Leaf), Pair(Leaf,Leaf), Empty
f(e E) uses state:
 match e { A(x) | Pair(_,x): record(x.n+1), _: return }
main() uses state:
 f(E.Pair(Leaf{1},Leaf{2}))
 assert(trace==132 && count==3)
"""),
    _run("match_moved", """enum E: A(Leaf), B(Leaf), Pair(Leaf,Leaf), Empty
f(e E) Leaf uses state:
 match e { A(x): x, _: Leaf{4} }
main() uses state:
 v=f(E.A(Leaf{1})); record(v.n+2); v.close()
 assert(trace==31 && count==2)
"""),
]

_REFS = """struct Refs: a,b *Leaf
finish(x *Leaf) uses state: x.close()
pick(x,y *Leaf,b bool) *Leaf: if b: x else: y
f(b bool) uses state:
 x=Leaf{1}; y=Leaf{2}
 """

CASES += [
    _check("ambiguous_" + name, _REFS + body + "\n", "err:E123")
    for name, body in (
        ("if", "p=if b: &x else: &y\n p.close()"),
        ("rebind", "p=&x\n if b: p=&y\n p.close()"),
        ("helper", "p=if b: &x else: &y\n finish(p)"),
        ("expression", "finish(if b: &x else: &y)"),
        ("return", "p=pick(&x,&y,b)\n p.close()"),
        ("use", "p=if b: &x else: &y\n use q=p"),
        ("defer", "p=if b: &x else: &y\n defer p.close()"),
    )
]
CASES += [
    _run("refs_" + name, _REFS + body + """
main() uses state:
 f(true); f(false)
 assert(trace==""" + str(expected) + "&&count==4)\n")
    for name, body, expected in (
        ("same", "p=if b: &x else: &x\n p.close()", 1212),
        ("split", "if b: x.close()\n else: y.close()", 1221),
        ("read", "p=if b: &x else: &y\n _=p.n", 2121),
        ("field", "v=Refs{a=&x b=&y}\n v.a.close()", 1212),
        ("use", "if b: use p=&x", 1221),
        ("use_field", "v=Refs{a=&x b=&y}\n use p=v.a", 1212),
    )
]

CASES += [
    Case("m3b_generic_iface" + label, "cap", "check", expected,
         """struct Leaf: n uint
Leaf.close() uses io: print_u(n)
struct Box<T>: n uint
iface Sink: take(x Leaf)""" + effects + """
Box<T>.take(x T): _=x.n
send(s Sink) uses io: s.take(Leaf{3})
main() uses io:
 b=Box<Leaf>{1}
 send(&b)
""", selfhost_strict=True)
    for label, effects, expected in (("_missing", "", "err:E116"), ("_declared", " uses io", "pass"))
]

CASES += [
    _run("lazy_"+name, """hit(x Leaf) bool uses state { record(5); true }
num(x Leaf) uint uses state { record(5); 3 }
f(b bool) uses state:
 x=Leaf{1}
 _=""" + expr + """
 record(7)
main() uses state:
 f(false)
 f(true)
 assert(trace==71517&&count==5)
""") for name,expr in (("and","b&&hit(x)"),("or","!b||hit(x)"),("in","(b as uint) in (0,num(x))"),("chain","0<(b as uint)<num(x)"))
]
CASES.append(_run("lazy_opt","""pick(b bool) ?Leaf: if b: Leaf{2} else: none
f(b bool) uses state:
 x=Leaf{1}
 y=pick(b) ?? x
 record(7)
main() uses state:
 f(false)
 f(true)
 assert(trace==71721&&count==5)
"""))


# Short if statements must finish implicit cleanup before later view uses.
CASES += [
    Case("m3b_short_if_read_view", "temporal", "check", "err:E130",
         """main() uses alloc io:
 s=""
 if true:
  b=str.repeat("A",32)
  s=b.as_str()
 puts(s)
""", selfhost_strict=True),
    Case("m3b_short_if_write_view", "temporal", "check", "err:E130",
         """main() uses alloc:
 s bytes
 if true:
  b=str.repeat("A",32)
  s=b[..]
 s[0]=90
""", selfhost_strict=True),
    Case("m3b_short_if_typed_view", "temporal", "check", "err:E130",
         """import std/vec
main() uses alloc:
 s []uint
 if true:
  b=vec.zeros<uint>(4)
  s=b[..]
 s[0]=42
""", selfhost_strict=True),
]
