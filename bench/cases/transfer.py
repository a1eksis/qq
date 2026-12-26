"""Owners chosen inside an expression move at the selected producer."""

from . import ALL_RT_INTERP_PROFILES, Case
from .destruction import _TRACE


def _run(name, body):
    return Case("transfer_" + name, "temporal", "run", "pass", _TRACE + body,
                profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True)


def _check(name, body):
    return Case("transfer_" + name, "temporal", "check", "err:E123", _TRACE + body, selfhost_strict=True)


CASES = [
    *[
        _run(kind, f"""f(flag bool) uses state:
 a ?Leaf=Leaf{{1}}
 b ?Leaf=Leaf{{2}}
 {head} x=({select}):
  record(x.n+3){tail}
 record(8)
main() uses state:
 f(true)
 f(false)
 assert(trace==41825281&&count==8)
""") for kind, head, select, tail in (
            ("if", "if", "if flag: a else: b", ""),
            ("elif", "if false: record(9)\n elif", "match flag { true: a, false: b }", ""),
            ("while", "while", "match flag { true: a, false: b }", "\n  break"),
        )
    ],
    _run("if_none", """f(flag bool) uses state:
 a ?Leaf=Leaf{1}
 if x=(if flag: a else: none): record(x.n+1)
 record(3)
main() uses state:
 f(true)
 f(false)
 assert(trace==21331&&count==5)
"""),
    _run("optional_read", """value(p const *Leaf) uint: p.n
pick<T>(a,b const *?T) uint:
 if x = *a: return value(&x)
 elif x = *b: return value(&x)
 0
peek(p const *?Leaf) uint:
 n=0
 while x = *p:
  n=x.n
  break
 n
read() uses state:
 a ?Leaf=Leaf{3}
 b ?Leaf=none
 assert(pick(&a,&b)==3 && pick(&b,&a)==3 && pick(&b,&b)==0)
 assert(peek(&a)==3 && peek(&b)==0 && count==0)
 if x=a: record(x.n+1)
 record(8)
main() uses state:
 read()
 assert(trace==438 && count==3)
"""),
    Case("transfer_optional_const", "temporal", "check", "err:E114", _TRACE + """edit(p const *?Leaf):
 if x = *p: x.n++
""", selfhost_strict=True),
    _check("optional_return", """take(p const *?Leaf) Leaf uses state:
 if x = *p: return x
 Leaf{0}
"""),
    _run("optional_field_read", """struct Row: id uint, item ?Leaf

pick(a,b const *Row) uint:
 if x=a.item: return x.n
 elif x=b.item: return x.n
 0

peek(r const *Row) uint:
 n=0
 while r.item as x:
  n=x.n
  break
 n

via_ptr(r const *Row) uint:
 p=&r.item
 if x=*p: return x.n
 0

read() uses state:
 a=Row{41,Leaf{3}}
 b=Row{42,Leaf{5}}
 empty=Row{43,none}
 assert(pick(&a,&b)==3 && pick(&empty,&b)==5 && pick(&empty,&empty)==0)
 assert(peek(&a)==3 && via_ptr(&a)==3)
 assert(peek(&empty)==0 && via_ptr(&empty)==0 && count==0)

main() uses state:
 read()
 assert(trace==53 && count==2)
"""),
    _check("optional_field_move", """struct Row: item ?Leaf
take(r const *Row) Leaf uses state:
 if x=r.item: return x
 Leaf{0}
"""),
    _check("optional_field_extract", """struct Row: item ?Leaf
read(r const *Row) uint uses state:
 x=r.item else return 0
 x.n
"""),
    Case("transfer_optional_field_edit", "temporal", "check", "err:E114", _TRACE + """struct Row: item ?Leaf
edit(r const *Row):
 if x=r.item: x.n++
""", selfhost_strict=True),
    *[
        _check("optional_field_" + name, f"""struct Row: item ?Leaf
read(r {ty}) uses state:
 if x=r.item: record(x.n)
""")
        for name, ty in (("value", "Row"), ("mutable", "*Row"))
    ],
    *[
        Case("transfer_optional_field_" + name, "temporal", "check", expected,
             """import std/str
struct Row: item ?str.Buf
size(a,b const *Row) uint uses alloc:
 r=a
 """ + header + """
  """ + body + """
 0
""", selfhost_strict=True)
        for name, header, body, expected in (
            ("buffer", "if x=r.item:", "return x.len", "pass"),
            ("rebind", "if x=r.item:", "r=b; return x.len", "err:E130"),
            ("rebind_after_read", "if x=r.item:", "n=x.len; r=b; return n", "pass"),
            ("loop_rebind", "while r.item as x:", "r=b; return x.len", "err:E130"),
            ("write", "if x=r.item:", 'x.push("!")', "err:E114"),
        )
    ],
    # An integer-backed owner borrows the optional slot. An ordinary integer is copied.
    *[
        Case("transfer_handle_" + name, "temporal", "check", "err:E130" if root else "pass",
             """struct Handle: id uint
Handle.close(): id=0
Handle.read() uint: id
struct Row: item ?Handle, tag ?uint, count uint
Row.bump(): count++
main():
 opt ?Handle=Handle{1}
 p const *?Handle=&opt
 row=Row{Handle{2},3,0}
 r const *Row=&row
 """ + header + ":\n  " + body + "\n",
             must_contain=(f"use of 'x' invalidated by mutation of '{root}'",) if root else (), selfhost_strict=True)
        for name, header, body, root in (
            ("clear", "if x=*p", "opt=none; _=x.read()", "opt"),
            ("field", "if x=r.item", "row.item=none; _=x.id", "row"),
            ("replace", "while x=*p", "opt=Handle{4}; _=x.id; break", "opt"),
            ("row", "while r.item as x", "row=Row{Handle{4},5,0}; _=x.id; break", "row"),
            ("sibling", "if x=r.item", "row.count++; _=x.id", ""),
            ("sibling_loop", "while x=r.item", "row.bump(); _=x.id; break", ""),
            ("sibling_clear", "if x=r.item", "row.count++; row.item=none; _=x.id", "row"),
            ("before", "if x=r.item", "n=x.id; row.item=none; _=n", ""),
            ("separate", "while x=*p", "row.item=none; _=x.id; break", ""),
            ("scalar", "if n=r.tag", "row.tag=none; _=n", ""),
        )
    ],
    _check("optional_taken", """take(a ?Leaf) uses state:
 if x=a: record(x.n)
 if y=a: record(y.n)
"""),
    *[
        _run(kind, f"""enum E: A(Leaf), B(Leaf)
f(flag bool) uses state:
 a=E.A(Leaf{{1}})
 b=E.B(Leaf{{2}})
 match ({select}) {{ A(x): record(x.n+3), B(x): record(x.n+3) }}
 record(8)
main() uses state:
 f(true)
 f(false)
 assert(trace==41825281&&count==8)
""") for kind, select in (
            ("match_if", "if flag: a else: b"),
            ("match_match", "match flag { true: a, false: b }"),
        )
    ],
    _run("match_default", """enum E: A(Leaf), Empty
f(flag bool) uses state:
 a ?E=if flag: E.A(Leaf{1}) else: none
 b=E.A(Leaf{2})
 match (a ?? b) { A(x): record(x.n+3), Empty: record(7) }
 record(8)
main() uses state:
 f(true)
 f(false)
 assert(trace==4182528&&count==7)
"""),
    _check("use_chosen", """f(flag bool) uses state:
 a ?Leaf=Leaf{1}
 if x=(if flag: a else: none): record(x.n)
 if y=a: record(y.n)
"""),
    _check("use_selected_enum", """enum E: A(Leaf), Empty
f(flag bool) uses state:
 e=E.A(Leaf{1})
 match (if flag: e else: E.Empty) { A(x): record(x.n), Empty: record(2) }
 match e { A(x): record(x.n), Empty: record(3) }
"""),
]

CASES += [
    _run("try", """enum E: A(Leaf), Empty
get(ok bool) E!bad { ok else bad; E.A(Leaf{1}) }
trial(ok bool)!bad uses state:
 match get(ok)? { A(x): record(x.n+3), Empty: record(7) }
 record(8)
main() uses state:
 trial(true) !bad: record(5)
 trial(false) !bad: record(5)
 assert(trace==4185&&count==4)
"""),
    _run("catch", """get(ok bool) ?Leaf!bad { ok else bad; Leaf{1} }
f(ok bool) uses state:
 b ?Leaf=Leaf{2}
 if x=(get(ok) !bad: b): record(x.n+3)
 record(8)
main() uses state:
 f(true)
 f(false)
 assert(trace==4182528&&count==7)
"""),
    _run("wild", """enum E: A(Leaf), B(Leaf), Empty
f(flag bool) uses state:
 a=E.A(Leaf{1})
 b=E.B(Leaf{2})
 match (if flag: a else: b) { A(x): record(x.n+3), _: record(9) }
 record(8)
main() uses state:
 f(true)
 f(false)
 assert(trace==41822981&&count==8)
"""),
    _run("ignored", """enum E: Single(Leaf), Pair(Leaf,Leaf), Empty
make(k uint) E: if k==0: E.Single(Leaf{1}) elif k==1: E.Pair(Leaf{2},Leaf{3}) else: E.Empty
main() uses state:
 for i..3:
  match make(i) { Pair(_,_) | Single(_): record(7), _: record(8) }
 assert(trace==173278&&count==6)
"""),
    _check("nonexhaustive_owner", """make() Leaf: Leaf{7}
f() uses state: match make() {}
"""),
    Case("transfer_nonexhaustive", "temporal", "check", "err:E116", _TRACE + """enum E: A(Leaf), B(Leaf)
f(flag bool) uses state:
 a=E.A(Leaf{1})
 b=E.B(Leaf{2})
 match (if flag: a else: b) { A(x): record(x.n) }
""", must_contain=("non-exhaustive match on enum",), selfhost_strict=True),
]

_SOURCE = """source(n uint)!one|two|three:
 if n==1: fail one
 if n==2: fail two
 if n==3: fail three
"""

CASES += [
    _run("catch_exhaustive", _SOURCE + """make(n uint) Leaf:
 v=Leaf{n+1}
 source(n) !one|two|three: {}
 (source(n) catch {one|two|three: {}})?
 v
restore(v *Leaf,n uint) uses state:
 v.close()
 (source(n) catch {_: {}})?
 *v=Leaf{n+5}
finish(v *Leaf,n uint)!one|two|three uses state:
 v.close()
 source(n)?
release(v *Leaf,n uint) uses state:
 source(n) !one|two: {} !three: {}
 (source(n) catch {_: {}})?
 finish(v,n) !_: {}
main() uses state:
 for n..4:
  v=make(n)
  restore(&v,n)
  release(&v,n)
 assert(trace==15263748&&count==8)
"""),
    _check("catch_partial", _SOURCE + """release(v *Leaf,n uint)!three uses state:
 source(n) !one|two: {}
 v.close()
f(n uint)!three uses state:
 v=Leaf{1}
 release(&v,n)?
"""),
    Case("transfer_catch_partial_effect", "temporal", "check", "err:E105", _TRACE + _SOURCE + """make(n uint) Leaf!three:
 v=Leaf{n}
 source(n) !one|two: {}
 v
""", selfhost_strict=True),
]

CASES += [
    Case("transfer_vec_owned", "temporal", "run", "pass", """struct Row: n uint
struct Block: rows Vec<Row>
struct Item: block Block,label Buf
struct Pool: items Vec<Item>
make(n uint) Item uses alloc:
 rows=vec.new<Row>()
 rows.push(Row{n})
 Item{Block{rows} str.repeat("x",n)}
take(p *Pool) ?Item uses alloc: p.items.pop()
main() uses alloc panic:
 p=Pool{vec.new<Item>()}
 p.items.push(make(1))
 p.items.push(make(2))
 first=p.items.swap_remove(0)
 pending=take(&p)
 p.items.push(make(3))
 next=pending else trap()
 assert(first.block.rows[0].n==1 && first.label.as_str()=="x")
 assert(next.block.rows[0].n==2 && next.label.as_str()=="xx")
 assert(p.items[0].block.rows[0].n==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    *[
        Case("transfer_vec_borrow_" + kind, "temporal", "check", "err:E130", f"""struct Meta: tag {ty}
struct Entry: data Vec<uint>,meta Meta
entry(tag str) Entry: Entry{{vec.new<uint>() Meta{{tag}}}}
read() uses alloc:
 b=str.repeat("q",1)
 v=vec.new<Entry>()
 v.push(entry(b.as_str()))
 e={take}
 b.reserve(4096)
 _=e.meta.tag.len
""", must_contain=("use of 'e' invalidated by mutation of 'b'",), selfhost_strict=True)
        for kind, ty, take in (
            ("str", "str", "v.pop() else return"),
            ("slice", "const []byte", "v.swap_remove(0)"),
        )
    ],
    Case("transfer_vec_peer", "temporal", "check", "err:E130", """import vec
read(v *vec.Vec<str>) uses alloc:
 a=v.pop() else return
 b=v.swap_remove(0)
 v.data.reserve(4096)
 _=a.len
 _=b.len
""", extra_files=(("vec.qq", """struct Vec<T>: ptr *T,len uint,data Buf
Vec<T>.pop() ?str: data.as_str()
Vec<T>.swap_remove(i uint) str: data.as_str()
"""),), min_count=2, selfhost_strict=True),
]
