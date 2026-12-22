from . import Case, ALL_RT_INTERP_PROFILES

_BUFFER_PAIR = """import std/str
struct S: a,b str.Buf
S.close() uses alloc { a.close(); b.close() }
"""
_ROWS = """import std/vec
struct Row: n uint
struct Pair: a,b vec.Vec<Row>"""

deep_types = "".join(f"struct S{i}: item S{i+1}\n" for i in range(70))
deep_field = "x" + ".item" * 70 + ".value"
CASES = [
    Case(
        "param_row_swap", "temporal", "run", "pass",
        """import std/vec
struct Entry: name str, start,n uint
struct Change: id,start,n uint
struct Log: entries vec.Vec<Entry>, changes vec.Vec<Change>
swap(p *Log) uses panic:
 for j..p.changes.len:
  c=p.changes[j]; r=&p.entries[c.id]
  p.changes[j]=Change{c.id,r.start,r.n}
  r.start=c.start; r.n=c.n
main() uses alloc panic:
 use p=Log{vec.new<Entry>() vec.new<Change>()}
 p.entries.push(Entry{"f" 1 2})
 p.changes.push(Change{0 3 4})
 swap(&p)
 assert(p.entries[0].start==3 && p.changes[0].n==2)
 swap(&p)
 assert(p.entries[0].n==2 && p.changes[0].start==3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[
        Case("param_row_" + name, "temporal", "check", expected,
             _ROWS + """, link *Pair, seen uint
inspect(p,other *Pair, cond bool, cb fn(*Pair)) uint uses alloc panic:
 r=&p.a[0]
 """ + body + "\n r.n\n", selfhost_strict=True)
        for name, expected, body in (
            ("sibling", "pass", "p.b[0]=Row{r.n}"),
            ("different_join", "pass", "if cond { r=&p.b[0] }; p.seen+=1"),
            ("same", "err:E130", "p.a[1]=Row{r.n}"),
            ("branch", "err:E130", "if cond { r=&p.b[0] }; p.b[0]=Row{3}"),
            ("pointer", "err:E130", "p.link.a[0]=Row{3}"),
            ("linked_source", "err:E130", "r=&p.link.a[0]; p.b[0]=Row{3}"),
            ("alias", "err:E130", "p.b[0]=Row{3}; q=p; q.a[0]=Row{4}"),
            ("foreign", "err:E130", "if cond { r=&other.a[0] }; p.b[0]=Row{3}"),
            ("growth", "err:E130", "p.b[0]=Row{3}\n p.a.reserve(32)"),
            ("same_after", "err:E130", "p.b[0]=Row{3}\n p.a[0]=Row{4}"),
            ("sibling_reserve", "err:E130", "p.b[0]=Row{3}; p.b.reserve(32)"),
            ("call", "err:E130", "p.b[0]=Row{3}; cb(p)"),
        )
    ],
    *[
        Case("param_row_" + name + "_" + field, "temporal", "check", expected,
             _ROWS + "\n" + body + "\n", selfhost_strict=True)
        for field, expected in (("a", "err:E130"), ("b", "pass"))
        for name, body in (
            ("defer", "inspect(p *Pair) *Row uses panic:\n defer p." + field + "[0]=Row{1}\n &p.a[0]"),
            ("store", "Pair.save() uses panic { r=&a[0]; r.n++; self." + field + "[0]=Row{r.n}; r.n++ }"),
            # One parameter and 63 locals put self at local ID 64. Both arms borrow the same field.
            ("self_defer", "Pair.pick(x bool) *Row uses alloc panic:\n" + "".join(f" v{i}={i}\n" for i in range(63))
             + " defer " + field + ".push(Row{1})\n if x: &a[0] else: &self.a[1]"),
        )
    ],
    Case(
        "field_subslice", "temporal", "run", "pass",
        """import std/str
import std/vec
struct Doc: text str.Buf
struct LineIdx: offs vec.Vec<uint>
struct Scan: doc Doc, lines LineIdx
inspect(s *Scan) uses alloc panic:
 tail=s.doc.text.as_str()[1..]
 s.lines.offs.push(1)
 assert(tail=="bc")
 starts=s.lines.offs[..]
 copy=starts[..]
 s.doc.text.push("d")
 assert(copy[0]==1)
main() uses alloc panic:
 use s=Scan{Doc{str.repeat("abc",1)} LineIdx{vec.new<uint>()}}
 inspect(&s)
 assert(s.doc.text.as_str()=="abcd")
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[
        Case("field_subslice_" + name, "temporal", "check", "err:E130",
             """import std/str
struct Doc: text str.Buf
struct Pair: """ + fields + """
inspect(s *Pair, b bool) uint uses alloc:
 v=s.a.text.as_str()[1..]
 """ + body + "\n v.len\n", selfhost_strict=True)
        for name, fields, body in (
            ("own", "a,b Doc", 's.a.text.push("!")'),
            ("join", "a,b Doc", 'if b: v=s.b.text.as_str()[..]\n s.b.text.push("!")'),
            ("alias", "a,b *Doc", 's.b.text.push("!")'),
        )
    ],
    *[
        Case("field_view_" + name, "temporal", "check", expected,
             """import std/str
import std/vec
struct Doc: text str.Buf
struct Scan: doc Doc
struct Holder: p *Scan
keep(v str) str:v
inspect(s *Scan) """ + ty + " uses alloc panic:\n " + body + "\n", selfhost_strict=True)
        for name, expected, ty, body in (
            ("alias", "err:E130", "uint", 'q=s; v=s.doc.text.as_str(); q.doc.text.push("!"); v.len'),
            ("reverse", "err:E130", "uint", 'q=s; v=q.doc.text.as_str(); s.doc.text.push("!"); v.len'),
            ("fresh", "pass", "uint", 'q=s; s.doc.text.push("!"); q.doc.text.as_str().len'),
            ("retained", "err:E130", "uint", 'use h=vec.new<Holder>(); h.push(Holder{s})\n v=s.doc.text.as_str(); h[0].p.doc.text.push("!"); v.len'),
            ("loaded", "err:E130", "uint", 'use h=vec.new<Holder>(); h.push(Holder{s})\n v=h[0].p.doc.text.as_str(); s.doc.text.push("!"); v.len'),
            ("defer", "err:E130", "str", 'q=s; defer q.doc.text.push("!")\n keep(s.doc.text.as_str())'),
        )
    ],
    *[
        Case("field_view_" + name, "temporal", "check", "err:E130",
             """import std/str
import std/vec
struct Scan: text str.Buf
struct Holder: p *Scan
""" + code + "\n", selfhost_strict=True)
        for name, code in (
            ("input", 'get(s *Scan,h vec.Vec<Holder>) uint uses alloc panic:\n v=s.text.as_str(); h[0].p.text.push("!"); v.len'),
            ("drop", 'Holder.close() uses alloc:p.text.push("!")\nget(s *Scan) str uses alloc:\n h=vec.new<Holder>(); h.push(Holder{s}); s.text.as_str()'),
        )
    ],
    Case(
        "param_field_buffer", "temporal", "run", "pass",
        """import std/str
import std/vec
struct Scan: source,log str.Buf, errors vec.Vec<uint>
emit(b *str.Buf,s str,suffix str="!") uses alloc { b.push(s); b.push(suffix) }
Scan.report() uses alloc:
 v=source.as_str()
 log.push(v)
 emit(&log,v)
 emit(&log,v,".")
inspect(s *Scan) uses alloc:
 v=s.source.as_str()
 s.errors.push(1)
 s.errors.push(2)
 assert(v=="abc")
main() uses alloc:
 s=Scan{str.repeat("abc",1) str.buf_new() vec.new<uint>()}
 inspect(&s)
 s.report()
 assert(s.errors.len==2 && s.log.as_str()=="abcabc!abc.")
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[
        Case(
            "param_field_" + name, "temporal", "check", "err:E130",
            """import std/str
struct S: a,b str.Buf
inspect(s *S, flag bool) uses alloc:
 """ + body + "\n _=v.len\n", selfhost_strict=True,
        )
        for name, body in [
            ("same", 'v=s.a.as_str(); s.a.push("more")'),
            ("branch", 'v=s.a.as_str(); if flag: v=s.b.as_str()\n s.b.push("more")'),
            ("rebind", 'v=s.a.as_str(); q=s; if flag: q=s\n q.a.push("more")'),
        ]
    ],
    Case(
        "w92_borrow_sibling_after_join", "temporal", "run", "pass",
        _BUFFER_PAIR + """f(flag bool) uses alloc:
 use x=S{str.repeat("x",1) str.buf_new()}
 use y=S{str.buf_new() str.repeat("y",1)}
 s=x.a.as_str()
 if flag: s=y.b.as_str()
 x.b.push("1")
 y.a.push("2")
 assert(s==(if flag: "y" else: "x"))
main() uses alloc { f(false); f(true) }
""",
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "w93_borrow_mixed_fields", "temporal", "check", "err:E130",
        _BUFFER_PAIR + """f(flag bool) uint uses alloc:
 use x=S{str.buf_new() str.buf_new()}
 s=x.a.as_str()
 if flag: s=x.b.as_str()
 x.b.push("1")
 s.len
""",
        selfhost_strict=True,
    ),
    Case(
        "w94_borrow_defer_same_field", "temporal", "check", "err:E130",
        """import std/vec
struct S: a,b vec.Vec<uint>
S.close() uses alloc { a.close(); b.close() }
f() uses alloc:
 use x=S{vec.new<uint>() vec.new<uint>()}
 s=x.a[..]
 defer assert(s.len==0)
 x.a.push(1)
""",
        selfhost_strict=True,
    ),
    Case(
        "w95_owner_move_view", "temporal", "check", "err:E130",
        _BUFFER_PAIR + """drop(x S) uses alloc: x.close()
local() byte uses alloc:
 x=S{str.repeat("a",1) str.buf_new()}
 v=x.a.as_str()
 t=v
 y S=x
 use z=y
 z.a.reserve(4096)
 t[0]
by_value() byte uses alloc:
 x=S{str.repeat("b",1) str.buf_new()}
 v=x.a.as_str()
 drop(x)
 v[0]
""",
        min_count=2, selfhost_strict=True,
    ),
    Case(
        "w96_branch_view_cleanup", "temporal", "check", "err:E130",
        """import std/str
branch(flag bool) byte uses alloc:
 s=if flag {use x=str.repeat("a",1); x.as_str()} else: "b"
 s[0]
arm(n uint) byte uses alloc:
 s=match n {1 {x=str.repeat("a",1); defer x.close(); x.as_str()} _: "b"}
 s[0]
loop_exit() byte uses alloc:
 s="b"
 for i..2 {use x=str.repeat("a",1); s=x.as_str(); break}
 s[0]
branch_alias(flag bool) byte uses alloc:
 use x=str.repeat("a",1)
 s=if flag {t=x.as_str(); t} else: "b"
 x.reserve(4096)
 s[0]
""",
        min_count=4, selfhost_strict=True,
    ),
    Case(
        "w98_owner_move_live_view", "temporal", "check", "pass",
        _BUFFER_PAIR + """take(n uint,c byte,x S) byte uses alloc { x.close(); assert(n==1); c }
f(flag bool) byte uses alloc:
 x=S{str.repeat("a",1) str.buf_new()}
 v=x.a.as_str()
 t=v
 y S=x
 z=y
 z.b.push("b")
 s=if flag {defer z.b.reserve(4096); t} else: "b"
 take(s.len,s[0],z)
""",
        selfhost_strict=True,
    ),
    Case(
        "w99_vec_extract_view", "temporal", "check", "err:E130",
        """import std/str
import std/vec
owned() byte uses alloc:
 use v=vec.new<str.Buf>()
 v.push(str.repeat("a",1))
 p=&v
 x=p.swap_remove(0)
 s=x.as_str()
 y=x
 y.close()
 s[0]
borrowed() byte uses alloc:
 use x=str.repeat("a",1)
 use v=vec.new<str>()
 v.push(x.as_str())
 p=&v
 s=p.pop() ?? "b"
 x.reserve(4096)
 s[0]
""",
        min_count=2, selfhost_strict=True,
    ),
    Case(
        "w100_nested_cleanup_results", "temporal", "check", "err:E130",
        '''import std/str
both(a,b *str.Buf,flag bool) str uses alloc:
 defer:
  t=if flag {defer {a.reserve(32); b.reserve(32)}; b.as_str()} else: ""
  _=t.len
 a.as_str()
''',
        min_count=2, selfhost_strict=True,
    ),
    Case(
        "w100_deep_cleanup", "temporal", "check", "err:E130",
        "import std/str\nf(a *str.Buf) str uses alloc:\n " + "defer {" * 24 + "a.reserve(32)" + "}" * 24 + "\n a.as_str()\n",
        selfhost_strict=True,
    ),
    Case(
        "w100_deep_cleanup_sibling", "temporal", "check", "pass",
        "import std/str\nf(a,b *str.Buf) str uses alloc:\n " + "defer {" * 24 + "b.reserve(32)" + "}" * 24 + "\n a.as_str()\n",
        selfhost_strict=True,
    ),
    Case(
        "w104_borrow_contract_read", "temporal", "check", "err:E130",
        """import std/str
struct Record: key str, buf str.Buf
Record.close() uses alloc panic req key[0]=='a': buf.close()
f() uses alloc panic:
 use b=str.buf_new()
 b.push("a")
 use r=Record{b.as_str() str.buf_new()}
 b.reserve(4096)
""", selfhost_strict=True,
    ),
    Case(
        "w105_match_view", "temporal", "check", "err:E130",
        """import std/str
enum E: S(str), N
mutate() byte uses alloc:
 use b=str.repeat("a",1)
 e=E.S(b.as_str())
 s=match e { E.S(v): v, E.N: "x" }
 b.reserve(4096)
 s[0]
release() byte uses alloc:
 b=str.repeat("b",1)
 e=E.S(b.as_str())
 s=match &e { E.S(v): v, E.N: "x" }
 b.close()
 s[0]
""", min_count=2, selfhost_strict=True,
    ),
    Case(
        "w125_nested_pointer", "temporal", "check", "err:E130",
        """import std/vec
struct Child: p *uint
struct Row: child Child
struct Config: rows vec.Vec<Row>
get(c *Config) *uint uses panic: c.rows[0].child.p
f() uses alloc panic:
 c=Config{vec.new<Row>()}
 p=get(&c)
 drop_val(&c)
 _=*p
""", selfhost_strict=True,
    ),
    Case(
        "w122_deep_borrow_invalidation", "temporal", "check", "err:E130",
        "import std/vec\n" + deep_types + f"""struct S70: value vec.Vec<uint>
f(x *S0) uint uses alloc:
 s={deep_field}.as_slice()
 {deep_field}.push(3)
 s.len
""", selfhost_strict=True,
    ),
    Case(
        "w128_implicit_mutation", "temporal", "check", "err:E130",
        """import std/vec
struct Box: data vec.Vec<uint>
Box.add() uses alloc: data.push(1)
Box.run() uint uses alloc { p=&data[0]; add(); *p }
Box.loop() uses alloc { for item in data { add() } }
Box.slice() uint uses alloc { s=data.as_slice(); add(); s[0] }
""", min_count=3, selfhost_strict=True,
    ),
    Case(
        "w128_implicit_return", "temporal", "check", "err:E130",
        """import std/vec
struct Box: data vec.Vec<uint>
Box.first() *uint: &data[0]
Box.forward() *uint: first()
Box.add() uses alloc: data.push(1)
Box.run() uint uses alloc { p=forward(); add(); *p }
Box.cleanup() uint uses alloc { p=first(); data.close(); *p }
""", min_count=2, selfhost_strict=True,
    ),
    Case(
        "w128_implicit_read", "temporal", "check", "pass",
        """import std/vec
struct Box: data vec.Vec<uint>
Box.first() *uint: &data[0]
Box.count() uint: data.len
Box.add() uses alloc: data.push(1)
Box.run() uint uses alloc { add(); data[0]=count(); p=first(); _=count(); *p }
""", selfhost_strict=True,
    ),
    Case(
        "w126_implicit_receiver_independent", "temporal", "check", "pass",
        """struct Box: n uint
Box.read() uint: n
Box.inc() uint { n++; n }
Box.copy(p *uint): n=*p
write(p *uint,v uint): *p=v
Box.run():
 x=0
 copy(&x)
 write(&n,read())
 write(&x,inc())
""", selfhost_strict=True,
    ),
    Case(
        "w121_deep_copy", "temporal", "check", "pass",
        "".join(f"struct S{i}: item S{i+1}\n" for i in range(80))
        + """struct S80: value uint, chain []S0
f(x S0):
 y=x
 _=y
 _=x
""", selfhost_strict=True,
    ),
    Case(
        "w106_match_reads", "temporal", "run", "pass",
        """import std/str
enum Owned: V(str.Buf), N
enum Borrow: V(*str.Buf,uint), N
read(e *Owned) uint: match e { Owned.V(x): x.as_str().len, _: 0 }
count(e *Owned) uint: match e { Owned.V(x): x.len, _: 0 }
take(e *Borrow) uint:
 match e:
  Borrow.V(x,n): n+x.len
  _: 0
main() uses alloc:
 e=Owned.V(str.repeat("a",3))
 assert(read(&e)==3 && count(&e)==3)
 match e { Owned.V(x): x.close(), _: return }
 b=str.repeat("b",1)
 t=Borrow.V(&b,42)
 assert(take(&t)==43)
 match t { Borrow.V(x,_): x.close(), _: return }
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    *[
        Case("owner_sibling_" + name, "temporal", "check", expected,
             """import std/str
import std/vec
struct Item: bytes str.Buf, ids vec.Vec<uint>
struct Pack: l,r Item
Item.close() uses alloc { bytes.close(); ids.close() }
mutate(i *Item) uses alloc: i.ids.push(3)
act(top *Pack, b bool) uses alloc panic:
 x=&top.l; y=&top.r; """ + body + "\n", selfhost_strict=True)
        for name, expected, body in (
            ("close", "pass", "x.close(); y.close()"),
            ("grow", "pass", "x.ids.push(2); _=y.ids.len"),
            ("helper", "pass", "mutate(x); _=y.bytes.len"),
            ("alternate", "pass", 'x.bytes.push("z"); y.ids.push(2); _=x.bytes.len'),
            ("alternate_push", "pass", "x.ids.push(2); y.ids.push(3); x.ids.push(4)"),
            ("partial", "pass", "x.bytes.close(); y.bytes.close()"),
            ("same", "err:E130", "y=&top.l; x.bytes.close(); _=y.bytes.len"),
            ("reuse", "err:E130", "x.close(); _=x.ids.len"),
            ("rebound", "err:E130", "if b { x=y }; x.close(); _=y.bytes.len"),
            ("merged", "err:E130", "if b { y=&top.l }; x.bytes.close(); y.bytes.close()"),
            ("conditional", "err:E130", "y=if b: &top.l else: &top.r; mutate(x); _=y.ids.len"),
        )
    ],
    Case(
        "owner_sibling_drop_runtime", "temporal", "run", "pass",
        """mut n=0
struct Item: id uint
Item.close() uses state: n=n*10+id
struct Pair: a,b Item
clean(p *Pair) uses state:
 x=&p.a; y=&p.b
 x.close()
 y.close()
Pair.close() uses state: clean(self)
main() uses state { p=Pair{Item{1} Item{2}}; p.close(); assert(n==12) }
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
]

CASES += [
    Case(
        "return_view_with_owner", "temporal", "run", "pass",
        """import std/str
struct Pack: view str, raw str.Buf
wrap(raw str.Buf) Pack uses alloc:
 use side=str.buf_new()
 s=raw.as_str()
 trust { Pack{s raw} }
main() uses alloc:
 use p=wrap(str.repeat("ok",2))
 assert(p.view=="okok"&&p.raw.as_str()==p.view)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "return_view_with_owner_other_closed", "temporal", "check", "err:E130",
        """import std/str
struct Pack: view, other str, raw str.Buf
wrap(raw,side str.Buf) Pack uses alloc:
 a=raw.as_str(); b=side.as_str()
 trust { Pack{a b raw} }
""", selfhost_strict=True,
    ),
]
