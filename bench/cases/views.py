from . import Case

deep_types = "".join(f"struct S{i}: item S{i+1}\n" for i in range(70))
deep_field = "x" + ".item" * 70 + ".value"
CASES = [
    *[
        Case("w117_index_" + name, "temporal", "check", expected,
             """import std/vec
import std/str
struct Row: text str, n uint
struct Table: rows vec.Vec<Row>, buf str.Buf
Table.close() uses alloc { rows.close(); buf.close() }
grow(t *Table) uint uses alloc { t.buf.reserve(4096); 1 }
read(t const *Table) uint: t.rows.len
expand(data *str.Buf) uses alloc: data.reserve(4096)
forward(t *Table) uses alloc: expand(&t.buf)
borrow(t *Table) str uses panic: t.rows[0].text
take(s str,n uint): _=s.len+n
inspect(t *Table) uses alloc panic:
 """ + body + "\n", selfhost_strict=True)
        for name, expected, body in (
            ("inline", "err:E130", "s=t.rows[0].text; t.close(); _=s.len"),
            ("copy", "err:E130", "r=t.rows[0]; t.close(); _=r.text.len"),
            ("store", "err:E130", "use v=vec.new<Row>(); v.push(Row{t.rows[0].text 1}); t.close(); _=v[0].text.len"),
            ("alias", "err:E130", "p=t; s=t.rows[0].text; p.close(); _=s.len"),
            ("mutate", "err:E130", "s=t.rows[0].text; t.buf.reserve(4096); _=s.len"),
            ("wrapper", "err:E130", "s=borrow(t); forward(t); _=s.len"),
            ("buffer_alias", "err:E130", "s=t.rows[0].text; b=&t.buf; expand(b); _=s.len"),
            ("row_growth", "pass", "s=t.rows[0].text; t.rows.reserve(4096); _=s.len"),
            ("arg", "err:E132", "take(t.rows[0].text,grow(t))"),
            ("nested", "err:E132", "r=t.rows[0]; use v=vec.new<Row>(); v.push(Row{r.text grow(t)})"),
            ("pure", "pass", "take(t.rows[0].text,read(t))"),
            ("scalar", "pass", "n=t.rows[0].n; t.close(); _=n"),
            ("dead", "pass", "use v=vec.new<Row>(); v.push(t.rows[0]); t.close()"),
            ("independent", "pass", 'v=vec.new<str>(); v.push("ok"); s=v[0]; v.close(); _=s.len'),
        )
    ],
    *[
        Case("w117_marks_" + name, "temporal", "check", expected,
             """import std/vec
struct Diag: fix_arg str
struct Ctx: diags vec.Vec<Diag>
struct Insert: pos, kind uint, text str
Ctx.close() uses alloc: diags.close()
f(ctx """ + ptr + """*Ctx, marks *vec.Vec<Insert>) uses alloc panic:
 for i..ctx.diags.len:
  d=ctx.diags[i]
  marks.push(Insert{i 0 d.fix_arg})
 """ + tail + "\n", selfhost_strict=True)
        for name, ptr, expected, tail in (
            ("independent", "const ", "pass", "_=marks[0].text.len"),
            ("closed", "", "err:E130", "ctx.close(); _=marks[0].text.len"),
        )
    ],
    Case(
        "w117_implicit_backing", "temporal", "check", "err:E130",
        """import std/vec
import std/str
struct Table: rows vec.Vec<str>, data str.Buf
Table.expand() uses alloc: data.reserve(4096)
Table.inspect() uses alloc panic:
 s=rows[0]
 expand()
 _=s.len
""", selfhost_strict=True,
    ),
    Case(
        "w117_index_defer", "temporal", "check", "err:E130",
        """import std/vec
struct Row: text str
struct Table: rows vec.Vec<Row>
Table.close() uses alloc: rows.close()
read(t *Table) str uses alloc panic:
 r=t.rows[0]
 defer t.close()
 r.text
""", selfhost_strict=True,
    ),
    Case(
        "w117_index_bytes", "temporal", "check", "err:E130",
        """import std/vec
struct Table: rows vec.Vec<str>, bytes vec.Vec<byte>
inspect(t *Table) uses alloc panic:
 s=t.rows[0]
 t.bytes.reserve(4096)
 _=s.len
""", selfhost_strict=True,
    ),
    Case(
        "w111_vec_scalar_write", "temporal", "run", "pass",
        """import std/vec
struct Row: flags uint, ready bool
struct Table: rows vec.Vec<Row>
struct Cursor: table *Table, seen uint
read(c *Cursor,i uint) bool uses panic:
 r=&c.table.rows[i]
 c.seen|=r.flags
 _=c.seen
 r.ready
main() uses alloc panic:
 t=Table{vec.new<Row>()}
 defer t.rows.close()
 t.rows.push(Row{7 true})
 c=Cursor{&t 0}
 assert(read(&c,0))
 assert(c.seen==7)
""", selfhost_strict=True,
    ),
    *[
        Case("w111_vec_" + name, "temporal", "check", "err:E130",
             """import std/vec
struct Row: flags uint, ready bool
struct Table: rows vec.Vec<Row>
struct Cursor: table *Table, seen uint
struct Holder: cur *Cursor
inspect(c *Cursor,other *Cursor,i uint,cond bool) bool uses alloc panic:
 r=&c.table.rows[i]
 """ + body + "\n r.ready\n", selfhost_strict=True)
        for name, body in (
            ("same", "c.table.rows[i].flags|=1"),
            ("reserve", "c.seen|=1; c.table.rows.reserve(32)"),
            ("rebind", "p=c; c.seen|=1; c=other; _=p.seen"),
            ("alias", "p=c; p.table.rows.reserve(32); c.seen|=1"),
            ("join", "c.seen|=1; if cond { r=(&c.table.rows[i]) as *Row }; p=c; p.table.rows.reserve(32)"),
            ("loop", "c.seen|=1; for j..2 { p=c; p.table.rows.reserve(32) }"),
            ("container", "use v=vec.new<Holder>(); v.push(Holder{c}); v[0].cur.table.rows.reserve(32); c.seen|=1"),
            ("temporary", "c.seen|=1; (if cond: c else: c).table.rows.reserve(32)"),
        )
    ],
    *[
        Case("w111_vec_defer_" + name, "temporal", "check", "err:E130",
             """import std/vec
struct Row: n uint
struct Table: rows vec.Vec<Row>
struct Holder: p *Table
get(t *Table,i uint) *Row uses alloc panic:
 defer """ + cleanup + "\n &t.rows[i]\n", selfhost_strict=True)
        for name, cleanup in (
            ("temporary", "(if i==0: t else: t).rows.reserve(32)"),
            ("container", "{ use v=vec.new<Holder>(); v.push(Holder{t}); v[0].p.rows.reserve(32) }"),
        )
    ],
    Case(
        "w111_vec_high_param", "temporal", "check", "err:E130",
        "import std/vec\nstruct Row: n uint\nstruct Table: rows vec.Vec<Row>, seen uint\ninspect("
        + "".join(f"a{i} uint," for i in range(64))
        + """t *Table) uint uses alloc panic:
 r=&t.rows[0]
 t.seen|=1
 t.rows.reserve(32)
 r.n
""", selfhost_strict=True,
    ),
    *[
        Case("w108_record_" + name, "temporal", "check", expected,
             """import std/str
import std/vec
struct Record: key str, views vec.Vec<str>, buf str.Buf
Record.close() uses alloc { views.close(); buf.close(); key="" }
f(cond bool) uses alloc:
 use b=str.buf_new()
 use key=b.as_str()
 """ + body + "\n", selfhost_strict=True)
        for name, expected, body in (
            ("local", "pass", "v=vec.new<str>(); use r=Record{key v str.buf_new()}; r.views.push(key); _=key.len; b.reserve(4096)"),
            ("named", "pass", "use r=Record{buf=str.buf_new() views=vec.new<str>() key=key}; r.buf.push(key)"),
            ("branch", "pass", "use r=Record{key vec.new<str>() str.buf_new()}; if cond: r.views.push(key) else: r.views.push(key)"),
            ("same", "err:E132", 'v=vec.new<str>(); v.push(key); use r=Record{"" v str.buf_new()}; r.views.push(key)'),
            ("alias", "err:E132", "use r=Record{key vec.new<str>() str.buf_new()}; p=&r; p.views.push(key)"),
            ("move", "err:E132", "r=Record{key vec.new<str>() str.buf_new()}; use q=r; q.views.push(key)"),
            ("join", "err:E132", "use r=Record{key vec.new<str>() str.buf_new()}; if cond { r.views.push(key) }; r.views.push(key)"),
            ("loop", "err:E132", "use r=Record{key vec.new<str>() str.buf_new()}; for i..2: r.views.push(key)"),
            ("view", "err:E130", "use r=Record{key vec.new<str>() str.buf_new()}; x=r.buf.as_str(); r.buf.push(key); _=x.len"),
            ("owner", "err:E130", "use r=Record{key vec.new<str>() str.buf_new()}; r.views.push(key); b.reserve(4096); _=r.key.len"),
        )
    ],
    Case(
        "w104_borrow_independent_cleanup", "temporal", "check", "pass",
        """import std/str
import std/vec
struct Record: key str, views vec.Vec<str>, buf str.Buf
Record.close() uses alloc { views.close(); buf.close(); key="" }
f() uses alloc:
 use b=str.buf_new()
 use key=b.as_str()
 v=vec.new<str>(); v.push(key)
 use r=Record{"" v str.buf_new()}
 b.reserve(4096)
""", selfhost_strict=True,
    ),
    *[
        Case("w125_copy_" + name, "temporal", "check", "pass",
             """import std/vec
import std/str
struct Row: n uint
struct Config: rows vec.Vec<Row>
struct Client: n uint, buf str.Buf
Client.close() uses alloc: buf.close()
Client.send(c *Config) uses alloc { c.rows.reserve(16); buf.push("ok") }
open(c *Config) Client uses alloc panic:
 """ + body + """
 Client{n str.buf_new()}
f() uses alloc panic:
 c=Config{vec.new<Row>()}
 use client=open(&c)
 client.send(&c)
 c.rows.close()
""", selfhost_strict=True)
        for name, body in (
            ("record", "n=0; for i..c.rows.len { r=c.rows[i]; n=r.n }"),
            ("field", "r=&c.rows[0]; n=r.n"),
            ("deref", "p=&c.rows[0].n; n=*p"),
        )
    ],
    *[
        Case("w125_keep_" + name, "temporal", "check", "err:E130",
             """import std/vec
struct Row: n uint, nums uint[2]
struct Config: rows vec.Vec<Row>
Row.view() *uint: &n
get(c *Config) """ + ty + " uses panic: " + value + """
f() uses alloc panic:
 c=Config{vec.new<Row>()}
 v=get(&c)
 c.rows.reserve(4096)
 _=""" + read + "\n c.rows.close()\n", selfhost_strict=True)
        for name, ty, value, read in (
            ("address", "*Row", "&c.rows[0]", "v.n"),
            ("member", "*uint", "&c.rows[0].n", "*v"),
            ("slice", "[]uint", "c.rows[0].nums[..]", "v.len"),
            ("receiver", "*uint", "c.rows[0].view()", "*v"),
        )
    ],
    *[
        Case("w125_flow_" + name, "temporal", "check", expected,
             """import std/vec
import std/str
struct Config: rows vec.Vec<""" + ty + ">, data " + ty + """
struct Client: value """ + ty + """, buf str.Buf
Client.send(c *Config) uses alloc: c.rows.reserve(4096)
Config.open() Client uses alloc:
 """ + body + """
f(c Config) uses alloc:
 v=c.open()
 v.send(&c)
""", selfhost_strict=True)
        for name, ty, expected, body in (
            ("iter_number", "uint", "pass", "x=0; for n in rows { x=n }; Client{x str.buf_new()}"),
            ("iter_view", "str", "err:E132", 'x=""; for n in rows { x=n }; Client{x str.buf_new()}'),
            ("literal_number", "uint", "pass", "Client{data str.buf_new()}"),
            ("literal_view", "str", "err:E132", "Client{data str.buf_new()}"),
        )
    ],
    Case(
        "w122_deep_indices", "temporal", "check", "pass",
        "import std/vec\n" + deep_types + f"""struct S70: value vec.Vec<uint>[16]
f(x S0) uses alloc:
 {deep_field}[13].close()
 {deep_field}[1].close()
""", selfhost_strict=True,
    ),
    *[
        Case("w127_iter_" + name, "temporal", "check", expected,
             """import std/vec
struct Hdr: bad bool, name str
f(b bool) """ + ty + """ uses alloc panic:
 use th=vec.new<Hdr>()
 th.push(Hdr{b "ok"})
 """ + body + "\n " + tail + "\n", selfhost_strict=True)
        for name, ty, expected, body, tail in (
            ("return", "bool", "pass", "for h in th: if h.bad: return false", "true"),
            ("nested", "bool", "pass",
             "for h in th { use z=vec.new<Hdr>(); z.push(h); for x in z: if x.bad: return false }", "true"),
            ("fail", "bool!bad", "pass", "for h in th: if h.bad: fail bad", "true"),
            ("defer", "bool", "pass", "for h in th { defer { _=h.name }; if h.bad: return false }", "true"),
            ("mutation", "bool", "err:E130",
             "for h in th { if h.bad: return false\n  if b: th.reserve(256) }", "true"),
            ("continue", "bool", "err:E130", "for h in th { defer th.reserve(256); continue }", "true"),
            ("view", "str", "err:E130", "for h in th: if h.bad: return h.name", '""'),
            ("address", "*Hdr", "err:E122", "for h in th: if h.bad: return &th[0]", "&th[0]"),
        )
    ],
    *[
        Case("owner_pointer_field_" + name, "temporal", "check", expected,
             """import std/vec
import std/str
struct Row: text str
struct Table: rows vec.Vec<Row>, data str.Buf
Table.close() uses alloc { rows.close(); data.close() }
Table.grow() uses alloc: data.reserve(4096)
struct Holder: p *Table
struct Pair: a,b *Table
wrap(t *Table) Holder: Holder{t}
finish(h Holder) uses alloc: h.p.close()
first(h Pair) uses alloc: h.a.close()
inspect(t,u *Table,b bool) uses alloc panic:
 text=t.rows[0].text
 """ + action + "\n _=text.len\n", selfhost_strict=True)
        for name, expected, action in (
            ("close", "err:E130", "h=Holder{t}; h.p.close()"),
            ("factory", "err:E130", "h=wrap(t); h.p.close()"),
            ("temporary", "err:E130", "Holder{t}.p.close()"),
            ("temporary_call", "err:E130", "wrap(t).p.close()"),
            ("parameter_rebind", "err:E130", "u=t; h=Holder{u}; h.p.close()"),
            ("pointer_choice", "err:E130", "h=Holder{if b: t else: u}; h.p.close()"),
            ("deref", "err:E130", "h=Holder{t}; q=&h; (*q).p.close()"),
            ("helper", "err:E130", "h=Holder{t}; finish(h)"),
            ("grow", "err:E130", "h=Holder{t}; h.p.grow()"),
            ("copy", "err:E130", "h=Holder{t}; a=h; h.p=u; a.p.close()"),
            ("selected", "err:E130", "h=Pair{b=t a=u}; h.b.close()"),
            ("sibling", "pass", "h=Pair{b=t a=u}; h.a.close()"),
            ("forwarded", "err:E130", "h=Pair{t u}; first(h)"),
            ("forwarded_sibling", "pass", "h=Pair{u t}; first(h)"),
            ("conditional", "err:E130", "h=if b: Holder{t} else: Holder{u}; h.p.close()"),
            ("branch", "err:E130", "h=Holder{t}; if b { h.p=u }; h.p.close()"),
            ("loop", "err:E130", "h=Holder{u}; for i..2 { if b: h=Holder{t} }; h.p.close()"),
            ("replace", "pass", "h=Holder{t}; h.p=u; h.p.close()"),
            ("copy_slot", "err:E130", "h=Pair{u t}; h.a=h.b; h.a.close()"),
            ("self", "err:E130", "h=Holder{t}; h=Holder{h.p}; h.p.close()"),
            ("write_alias", "err:E130", "h=Holder{u}; q=&h; q.p=t; q.p.close()"),
            ("read", "pass", "h=Holder{t}; _=h.p.rows.len"),
        )
    ],
    Case(
        "owner_pointer_field_local", "temporal", "check", "err:E130",
        """import std/vec
struct Table: rows vec.Vec<uint>
Table.close() uses alloc: rows.close()
struct Holder: p *Table
f() uses alloc panic:
 t=Table{vec.new<uint>()}
 p=&t.rows[0]
 h=Holder{&t}
 h.p.close()
 _=*p
""", selfhost_strict=True,
    ),
]
