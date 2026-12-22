from . import Case
from .fields import deep_field, deep_types

_TABLE = """import std/vec
import std/str
struct Row: text str
struct Table: rows vec.Vec<Row>, data str.Buf
Table.close() uses alloc { rows.close(); data.close() }
Table.grow() uses alloc: data.reserve(4096)
struct Holder: p *Table
"""

_GROW = "v.push(Record{Wrap{Leaf{1}}}); "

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
            ("buffer_alias", "err:E130", "r=&t.rows[0]; s=r.text; b=&t.buf; expand(b); _=s.len"),
            ("row_growth", "pass", "s=t.rows[0].text; r=&t.rows[0]; q=r.text; t.rows.reserve(4096); _=s.len+q.len"),
            ("arg", "err:E132", "take(t.rows[0].text,grow(t))"),
            ("arg_deref", "err:E132", "r=&t.rows[0]; take((*r).text,grow(t))"),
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
 defer drop_val(&t)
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
            ("same", "pass", 'v=vec.new<str>(); v.push(key); use r=Record{"" v str.buf_new()}; r.views.push(key)'),
            ("same_owner", "err:E130", 'v=vec.new<str>(); v.push(key); use r=Record{"" v str.buf_new()}; r.views.push(key); b.reserve(4096); _=r.views[0].len'),
            ("alias", "err:E132", "use r=Record{key vec.new<str>() str.buf_new()}; p=&r; p.views.push(key)"),
            ("move", "pass", "r=Record{key vec.new<str>() str.buf_new()}; use q=r; q.views.push(key)"),
            ("join", "pass", "use r=Record{key vec.new<str>() str.buf_new()}; if cond { r.views.push(key) }; r.views.push(key)"),
            ("loop", "pass", "use r=Record{key vec.new<str>() str.buf_new()}; for i..2: r.views.push(key)"),
            ("loop_owner", "err:E130", 'use r=Record{"" vec.new<str>() str.buf_new()}; for i..2 { r.views.push(key) }; b.reserve(4096); _=r.views[0].len'),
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
 drop_val(&c)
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
 _=""" + read + "\n drop_val(&c)\n", selfhost_strict=True)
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
""", allow_extra=("E130",) if expected == "err:E132" else (), selfhost_strict=True)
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
f(x *S0) uses alloc:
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
            ("view", "str", "pass", "for h in th: if h.bad: return h.name", '""'),
            ("address", "*Hdr", "err:E122", "for h in th: if h.bad: return &th[0]", "&th[0]"),
        )
    ],
    # A row copies the descriptor. Only the owner of its bytes must survive.
    Case("w127_iter_local_bytes", "temporal", "check", "err:E122", _TABLE + """
f() str uses alloc:
 use b=str.buf_new()
 b.push("ok")
 use th=vec.new<Row>()
 th.push(Row{b.as_str()})
 for h in th: return h.text
 ""
""", selfhost_strict=True),
    Case("w127_iter_caller_bytes", "temporal", "run", "pass", _TABLE + """
first(s str) str uses alloc:
 use th=vec.new<Row>()
 th.push(Row{s})
 for h in th: return h.text
 ""
main() uses alloc:
 b=str.buf_new()
 b.push("kept")
 assert(first(b.as_str())=="kept" && first("ok")=="ok")
""", selfhost_strict=True),
    *[
        Case("owner_pointer_field_" + name, "temporal", "check", expected,
             _TABLE + """struct Pair: a,b *Table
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
    *[
        Case("owner_nested_" + name, "temporal", "check", expected,
             _TABLE + """struct Nest: tag byte, a,b Holder
struct Outer: x,y Nest
wrap(t,u *Table) Nest: Nest{tag=0 b=Holder{u} a=Holder{t}}
pick(t,u *Table,b bool) Nest: if b: Nest{0 Holder{u} Holder{t}} else: Nest{0 Holder{t} Holder{u}}
reset(n *Nest,t *Table): n.b.p=t
finish(h Holder) uses alloc: h.p.close()
first(n Nest) uses alloc: n.a.p.close()
inspect(t,u,v *Table,b bool,other *Holder) uses alloc panic:
 text=t.rows[0].text
 n=Nest{b=Holder{u} a=Holder{t} tag=7}
 """ + action + "\n _=text.len\n", selfhost_strict=True)
        for name, expected, action in (
            ("selected", "err:E130", "n.a.p.close()"),
            ("factory", "err:E130", "x=wrap(u=u t=t); x.a.p.close()"),
            ("factory_sibling", "pass", "x=wrap(t,u); x.b.p.close()"),
            ("factory_branch", "err:E130", "x=pick(t,u,b); x.b.p.close()"),
            ("temporary", "err:E130", "wrap(t,u).a.p.grow()"),
            ("temporary_copy", "err:E130", "x=wrap(t,u).a; x.p.close()"),
            ("temporary_pointer", "err:E130", "p=wrap(t,u).a.p; p.close()"),
            ("deref", "err:E130", "q=&n; (*q).a.p.close()"),
            ("address", "err:E130", "q=&n.a; r=q; r.p.close()"),
            ("address_sibling", "pass", "q=&n.b; q.p.close()"),
            ("address_update", "err:E130", "q=&n.b; q.p=t; n.b.p.close()"),
            ("address_clear", "pass", "q=&n.a; q.p=u; n.a.p.close()"),
            ("address_choice", "err:E130", "q=if b: &n.a else: &n.b; q.p.close()"),
            ("address_join", "err:E130", "q=&n.a; if b { q=&n.b }; q.p=u; n.a.p.close()"),
            ("setter", "err:E130", "reset(&n,t); n.b.p.close()"),
            ("setter_clear", "pass", "n.b.p=t; reset(&n,v); n.b.p.close()"),
            ("forward", "err:E130", "first(n)"),
            ("forward_sibling", "pass", "first(wrap(u,t))"),
            ("forward_part", "err:E130", "finish(n.a)"),
            ("forward_part_ok", "pass", "finish(n.b)"),
            ("nested_copy", "err:E130", "x=Outer{wrap(v,u) n}; x.y.a.p.close()"),
            ("loop", "err:E130", "for i..2 { if b: n.b=Holder{t} }; n.b.p.close()"),
            ("sibling", "pass", "n.b.p.close()"),
            ("set_leaf", "err:E130", "n.b.p=t; n.b.p.close()"),
            ("clear_leaf", "pass", "n.a.p=v; n.a.p.close()"),
            ("keep_other", "err:E130", "n.b=Holder{v}; n.a.p.close()"),
            ("copy_field", "err:E130", "n.b=n.a; n.b.p.close()"),
            ("replace_field", "pass", "n.a=n.b; n.a.p.close()"),
            ("copy_value", "err:E130", "m=n; n.a.p=v; m.a.p.close()"),
            ("project", "err:E130", "h=n.a; n.a=Holder{v}; h.p.close()"),
            ("self", "err:E130", "n.a=Holder{n.a.p}; n.a.p.close()"),
            ("join", "err:E130", "if b { n.a.p=v }; n.a.p.close()"),
            ("join_sibling", "pass", "if b { n.a.p=v }; n.b.p.close()"),
            ("join_clear", "pass", "if b { n.a.p=u } else { n.a=Holder{v} }; n.a.p.close()"),
            ("param_join", "err:E130", "if b { other=&n.a }; other.p=u; n.a.p.close()"),
            ("param_loop", "err:E130", "while b { other=&n.a; break }; other.p=u; n.a.p.close()"),
            ("param_whole", "err:E130", "if b { other=&n.a }; *other=Holder{u}; n.a.p.close()"),
            ("param_definite", "pass", "other=&n.a; other.p=u; n.a.p.close()"),
            ("param_both", "pass", "if b { other=&n.a } else { other=&n.a }; other.p=u; n.a.p.close()"),
            ("param_return", "pass", "if b { other=&n.a } else { return }; other.p=u; n.a.p.close()"),
        )
    ],
    *[
        Case("owner_projection_" + name, "temporal", "check", expected,
             _TABLE + """struct Many: a,b Table
install(a,b *Table) uses alloc: a.rows.push(Row{b.data.as_str()})
forward(a,b *Table) uses alloc: install(a,b)
read(a,b *Table) uses alloc { _=b.data.len; a.rows.push(Row{""}) }
Table.take(b *Table) uses alloc: rows.push(Row{b.data.as_str()})
struct Link: p *Table
struct Links: a,b Link
pass_ptr(t *Table) *Table: t
relay(t *Table) *Table { p=t; p }
get(m *Many) *Table: &m.b
get_link(l Link) *Table: l.p
get_ref(l *Link) *Table: l.p
local(m *Many) *Table { p=&m.b; p }
typed(m *Many) *Table { p *Table=&m.b; return p }
fallible(m *Many) *Table!bad: &m.b
read_link(a,b *Link) uses alloc { a.p.grow(); _=b.p.rows.len }
inspect(top *Many,t,u *Table,b bool,links *Links)!bad uses alloc panic:
 """ + action + "\n", selfhost_strict=True)
        for name, expected, action in (
            ("alias", "err:E123", "q=&top.a; q.close(); top.a.close()"),
            ("sibling", "pass", "q=&top.a; q.close(); top.b.close()"),
            ("read_sibling", "pass", "top.a.data.close(); _=top.a.rows.len"),
            ("read_closed", "err:E123", "top.a.data.close(); _=top.a.data.len"),
            ("copy", "err:E123", "h=Holder{&top.a}; q=h.p; q.data.close(); top.a.close()"),
            ("copy_other", "pass", "h=Holder{&top.a}; q=h.p; q.data.close(); top.a.rows.close()"),
            ("indirect", "err:E123", "h=Holder{&top.a}; h.p.data.close(); top.a.data.close()"),
            ("indirect_sibling", "pass", "h=Holder{&top.a}; h.p.data.close(); _=h.p.rows.len"),
            ("twice", "err:E123", "h=Holder{&top.a}; r=&h.p.data; r.close(); top.a.data.close()"),
            ("twice_sibling", "pass", "h=Holder{&top.a}; r=&h.p.data; r.close(); top.a.rows.close()"),
            ("addr", "err:E123", "q=&top.a; r=&q.data; r.close(); _=top.a.data.len"),
            ("addr_sibling", "pass", "q=&top.a; r=&q.data; r.close(); _=top.a.rows.len"),
            ("choice", "err:E123", "h=if b: Holder{&top.a} else: Holder{&top.b}; h.p.close(); top.a.close()"),
            ("shared", "err:E130", "text=top.a.rows[0].text; top.b.close(); _=text.len"),
            ("store", "err:E130", "install(t,u); u.close(); _=t.rows[0].text.len"),
            ("store_grow", "err:E130", "forward(t,u); u.grow(); _=t.rows[0].text.len"),
            ("store_recv", "err:E130", "t.take(u); u.close(); _=t.rows[0].text.len"),
            ("store_ok", "pass", "read(t,u); u.close(); _=t.rows[0].text.len"),
            ("store_self", "err:E132", "install(&top.a,&top.b)"),
            ("store_sibling", "pass", "read(&top.a,&top.b)"),
            ("named", "pass", "l=&top.a; r=&top.b; read(l,r)"),
            ("named_same", "err:E132", "l=&top.a; r=&top.a; read(l,r)"),
            ("named_rebind", "err:E132", "l=&top.a; r=&top.b; if b { l=r }; read(l,r)"),
            ("named_branch", "pass", "l=&top.a; r=&top.b; if b { r=&top.b }; read(l,r)"),
            ("named_loop", "err:E132", "l=&top.a; r=&top.b; while b { l=&top.b; break }; read(l,r)"),
            ("named_store", "err:E132", "l=&top.a; r=&top.b; install(l,r)"),
            ("pass_ptr", "err:E123", "q=pass_ptr(&top.a); q.data.close(); top.a.data.close()"),
            ("relay", "pass", "q=relay(&top.a); q.close(); top.b.close()"),
            ("rebind_call", "err:E123", "q=&top.a; if b { q=relay(&top.b) }; q.close(); top.b.close()"),
            ("select_call", "err:E123", "q=if b: &top.a else: pass_ptr(&top.b); q.data.close(); top.b.data.close()"),
            ("get", "err:E123", "q=get(top); q.close(); top.b.close()"),
            ("get_other", "pass", "q=get(top); q.close(); top.a.close()"),
            ("get_field", "err:E123", "q=get_link(Link{&top.b}); q.data.close(); top.b.data.close()"),
            ("get_ref", "err:E123", "l=Link{&top.b}; q=get_ref(&l); q.data.close(); top.b.data.close()"),
            ("get_try", "err:E123", "q=fallible(top)?; q.data.close(); top.b.close()"),
            ("get_try_sibling", "pass", "q=fallible(top)?; q.data.close(); top.a.close()"),
            ("get_branch", "err:E123", "q=&top.a; if b {q=get(top)}; q.close(); top.b.close()"),
            ("returned_local", "err:E123", "q=local(top); q.close(); top.b.close()"),
            ("returned_local_sibling", "pass", "q=local(top); q.close(); top.a.close()"),
            ("returned_typed", "err:E123", "q=&top.a; if b { q=typed(top) }; q.data.close(); top.b.data.close()"),
            ("returned_typed_sibling", "pass", "q=typed(top); q.data.close(); top.a.close()"),
            ("named_shared", "err:E132", "l=&links.a; r=&links.b; read_link(l,r)"),
        )
    ],
    *[
        Case("owner_nested_storage_" + name, "temporal", "check", expected,
             """import std/vec
struct Leaf: n uint
Leaf.close(): _=n
struct Wrap: item Leaf
struct Record: w Wrap
struct Link: p *Record
f() uses alloc:
 use v=vec.new<Record>()
 v.push(Record{Wrap{Leaf{0}}})
 q=&v[0]
 """ + op + "\n", selfhost_strict=True)
        for name, expected, op in (
            ("close", "err:E130", _GROW + "q.w.item.close()"),
            ("drop", "err:E130", _GROW + "drop_val(&q.w.item)"),
            ("explicit", "err:E130", _GROW + "(*q).w.item.close()"),
            ("copy", "err:E130", "r=q; " + _GROW + "r.w.item.close()"),
            ("stored", "err:E130", "h=Link{q}; " + _GROW + "h.p.w.item.close()"),
            # Closing a field inside an owned Vec element double-closes when v drops at scope exit.
            ("fresh", "err:E123", "q.w.item.close()"),
            ("fresh_drop", "err:E123", "drop_val(&q.w.item)"),
            ("fresh_explicit", "err:E123", "(*q).w.item.close()"),
            ("fresh_stored", "err:E123", "h=Link{q}; h.p.w.item.close()"),
        )
    ],
]
