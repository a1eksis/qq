"""Scalar cursor advances preserve the source. Its borrow remains live."""

from . import ALL_RT_INTERP_PROFILES, Case

_CURSOR = """struct Cursor: src str,pos uint
Cursor.next() str:
 t=src[pos..pos+1]
 pos++
 t
"""

_OWN = """struct Cursor: src str.Buf,pos uint
Cursor.next() str:
 t=src.as_str()[pos..pos+1]
 pos++
 t
"""

_LEXER = r"""struct Lexer: src str,pos uint
enum Kind: word,keyword
struct Token: kind Kind,text str
Lexer.peek() Token: Token{Kind.word,src[pos..pos+1]}
Lexer.next() ?Token:
 while pos<src.len&&src[pos] in ' ','\t': pos++
 if pos>=src.len: return none
 scan_word(i=&pos,s=src)
scan_word(s str,i *uint,sep byte=' ') Token:
 start=*i
 while *i<s.len&&s[*i]!=sep: *i+=1
 Token{Kind.word,s[start..*i]}
"""


def _run(name, code):
    return Case("cursor_view_" + name, "temporal", "run", "pass", code,
                profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True)


def _reject(name, body, owner="p", prefix=_CURSOR):
    return Case("cursor_view_" + name, "temporal", "check", "err:E130",
                prefix + "main() uses alloc:\n " + body + "\n",
                must_contain=(f"use of 'a' invalidated by mutation of '{owner}'",), selfhost_strict=True)


_INPUT = """import std/bytes
payload(input const []byte) const []byte!short:
 r=bytes.reader(input)
 n=r.u8()?
 r.take(n)?
"""

_TEXT = """import std/bytes
tag(input str) str!short:
 r=bytes.reader(input)
 r.take(2)?
forward(input str) str!short: tag(input)?
"""

_HTML = """import std/html
import std/str
first_link(page str) ?str uses alloc:
 doc=html.parse(page)
 pos=0
 while doc.next(&pos) as tag:
  if str.eq_ignore_ascii(tag.name,"a"):
   if href=tag.attr("href"): return href
 none
"""

_ROW = """struct Row: key,value str
Row.get() str: value
"""

_AFTER = """import std/bytes
struct Packet: body bytes.Reader
after(header,source const []byte) Packet:
 n=if source.len<header.len: source.len else: header.len
 Packet{bytes.reader(source[n..])}
tag(input,head str) str!short:
 r bytes.Reader=after(source=input header=head).body
 r.take(2)?
"""


_COPY = """struct View: label,src str,pos uint
copy(v const *View,out *str): *out=v.src
decode(data str,out *str):
 v=View{src=data}
 copy(out=out v=&v)
"""

_READER = """import std/bytes
copy(v const *bytes.Reader,out *str): *out=v.src
decode(data const []byte,out *str):
 r=bytes.reader(data)
 copy(&r,out)
"""


_CSV = r"""import std/csv
main() uses alloc:
 input=str.repeat("apple,9\npear,8\n",1)
 reader=csv.reader(input.as_str())
 row=csv.row_new()
 ok=reader.next_row(&row) !_: return
 assert(ok)
"""

_OUT = """struct Cut: text str
struct Parts: src str
Parts.fill(other,out *Cut):
 other.text="ready"
 out.text=src
main() uses alloc:
 input=str.repeat("fruit",1)
 p=Parts{input.as_str()}
 x=Cut{}
 y=Cut{}
 p.fill(out=&x other=&y)
 input.clear()
"""


_PACK = """struct Row: text str
Row.get() str: text
pack(s str) Row: Row{s}
"""

CASES = [
    _run("output_reuse", _CSV + """ next=csv.row_new()
 ok=reader.next_row(&next) !_: return
 assert(ok&&row.get(0)=="apple"&&next.get(0)=="pear")
 input.clear()
"""),
    _run("output_other", _OUT + ' assert(y.text=="ready")\n'),
    *[
        Case("cursor_view_output_" + name, "temporal", "check", "err:E130", code,
             must_contain=(f"use of '{var}' invalidated by mutation of 'input'",), selfhost_strict=True)
        for name, code, var in (
            ("row", _CSV + " input.clear()\n _=row.len()\n", "row"),
            ("field", _CSV + " key=row.get(0)\n input.clear()\n _=key.len\n", "key"),
            ("named", _OUT + " _=x.text.len\n", "x"),
        )
    ],
    *[
        Case("cursor_view_array_" + name, "temporal", "check", expected, f"""struct Frame: data byte[2]
copy<T>(v const *Frame,out *T):
 {body}
decode<T>(out *T):
 v=Frame{{}}
 copy<T>(&v,out)
check():
 a {ty}
 decode<{ty}>(&a)
""", selfhost_strict=True)
        for name, body, ty, expected in (
            ("copy", "*out=v.data", "byte[2]", "pass"),
            ("borrow", "*out=v.data", "const []byte", "err:E122"),
            ("explicit", "*out=v.data[..]", "const []byte", "err:E122"),
            ("bound", "s T=v.data\n *out=s", "const []byte", "err:E122"),
        )
    ],
    _run("copy_view", _COPY + """relay(s str,out *str): decode(s,out)
main():
 a=""
 relay("qq",&a)
 assert(a=="qq")
"""),
    _run("copy_reader", _READER + """main():
 a=""
 decode("qq",&a)
 assert(a=="qq")
"""),
    _reject("copy_growth", 'b=str.repeat("qq",1); a=""; decode(b.as_str(),&a); b.reserve(4096); _=a.len', "b", _READER),
    Case("cursor_view_copy_branch", "temporal", "check", "err:E122", _COPY + """bad(data str,out *str,flag bool):
 s byte[2]
 v=View{src=data}
 if flag: v.src=s[..] as str
 copy(&v,out)
""", selfhost_strict=True),
    Case("cursor_view_copy_caller", "temporal", "check", "err:E122", _COPY + """bad() str:
 s byte[2]
 a=""
 decode(s[..] as str,&a)
 a
""", selfhost_strict=True),
    Case("cursor_view_copy_inline", "temporal", "check", "err:E122", """struct View: data byte[2],src str
copy(v const *View,out *str): *out=v.data[..] as str
bad(data str,out *str):
 v=View{src=data}
 copy(&v,out)
""", selfhost_strict=True),
    _run("string_input", _TEXT + """main():
 t=forward("qq42") !_: { assert(false); return }
 assert(t=="qq")
 bad=false
 _=forward("q") !short { bad=true }
 assert(bad)
"""),
    _run("string_step", """struct Cursor: src str,pos uint
Cursor.step(data str):
 if pos<src.len&&pos<data.len&&src[pos]==data[pos]: pos++
tail(data str) str:
 c=Cursor{src=data}
 c.step(data)
 data[c.pos..]
main(): assert(tail("/qq")=="qq")
"""),
    _reject("string_growth", 'b=str.repeat("qq",1); a=forward(b.as_str()) !_: return\n b.reserve(4096); _=a.len', "b", _TEXT),
    _run("html_input", _HTML + """first_tag(page str) ?html.Tag uses alloc:
 doc=html.parse(page)
 pos=0
 doc.next(&pos)
link(page str) ?str uses alloc:
 tag=first_tag(page) else return none
 tag.attr("href")
main() uses alloc:
 b=str.repeat("<!-- <a href='/old'> --><a href='/docs'>read me</a>",1)
 assert((link(b.as_str()) ?? "")=="/docs")
 href=first_link(b.as_str()) else { assert(false); return }
 assert(href=="/docs")
 b.push("!")
"""),
    _reject("html_growth", 'b=str.repeat("<a href=docs>",1); a=first_link(b.as_str()) else return\n b.push("!"); _=a.len',
            "b", _HTML),
    _reject("html_parent", 'p=html.parse("<a>"); pos=0\n if a=p.next(&pos):\n  p=html.parse("<b>")\n  _=a.name.len',
            prefix="import std/html\n"),
    Case("cursor_view_html_local", "temporal", "check", "err:E122", """import std/html
bad() ?str uses alloc:
 b=str.repeat("<a href=docs>",1)
 doc=html.parse(b.as_str())
 pos=0
 while doc.next(&pos) as tag:
  if href=tag.attr("href"): return href
 none
""", selfhost_strict=True),
    _run("string_record", _ROW + """pick(s str) str:
 r=Row{"k" s}
 r.get()
fixed() str:
 r=Row{"k","abc"}
 r.get()
main(): assert(pick("qq")=="qq"&&fixed()=="abc")
"""),
    Case("cursor_view_string_mixed", "temporal", "check", "err:E122", _ROW + """bad(key str) str uses alloc:
 b=str.repeat("abc",1)
 r=Row{key b.as_str()}
 r.get()
""", selfhost_strict=True),
    Case("cursor_view_string_branch", "temporal", "check", "err:E122", _ROW + """bad(s str,replace bool) str:
 buf byte[2]
 r=Row{"k" s}
 if replace: r.value=buf[..] as str
 r.get()
""", selfhost_strict=True),
    *[
        Case("cursor_view_string_" + name, "temporal", "check", expected, _PACK + """read(s str,local bool) str:
 buf byte[2]
 r=pack(s)
 """ + body + "\n r.get()\n", selfhost_strict=True)
        for name, body, expected in (
            ("exit_first", """if local:
  r=Row{buf[..] as str}
  return ""
""", "pass"),
            ("match_return", """match local:
  true: { r=Row{buf[..] as str}; return "" }
  _: _=s.len""", "pass"),
            ("exit_bad_value", """if local:
  r=Row{buf[..] as str}
  return r.get()""", "err:E122"),
            ("branch_survives", "if local: r=Row{buf[..] as str}", "err:E122"),
            ("break_before_return", """for i..2:
  if local:
   r=Row{buf[..] as str}
   if i==0: break
   return ""
""", "err:E122"),
        )
    ],
    Case("cursor_view_string_parameter_local", "temporal", "check", "err:E122", _PACK + """read(s str,local bool) str:
 buf byte[2]
 if local: s=buf[..] as str
 r=pack(s)
 r.get()
mut saved="x"
reset(p *str,s str): *p=s
copy(a,b str,change bool) str uses state:
 if change: reset(&a,saved)
 b=a
 r=pack(b)
 r.get()
""", min_count=2, selfhost_strict=True),
    Case("cursor_view_string_arena_reset", "temporal", "check", "err:E130", "import std/mem\n" + _PACK + """read(s str) uint uses alloc:
 a=mem.arena_new(64)
 s=a.dup(s) else return 0
 r=pack(s)
 a.reset()
 r.get().len
""", selfhost_strict=True),
    Case("cursor_view_string_inline", "temporal", "check", "err:E122", """struct Cell: data byte[3]
struct Entry: label str,cell Cell
Entry.view() str: cell.data[..] as str
bad(label str) str:
 item=Entry{label Cell{}}
 item.view()
""", selfhost_strict=True),
    _run("string_header", _AFTER + """main() uses alloc:
 b=str.repeat("/",1)
 a=tag("/qq",b.as_str()) !_: { assert(false); return }
 b.reserve(4096)
 assert(a=="qq")
"""),
    _reject("string_source", 'b=str.repeat("/qq",1); a=tag(b.as_str(),"/") !_: return\n b.reserve(4096); _=a.len', "b", _AFTER),
    Case("cursor_view_escape_string_branch", "temporal", "check", "err:E122", """import std/bytes
bad(data str,flag bool) str!short:
 s byte[2]
 r=bytes.reader(data)
 if flag: r=bytes.reader(s)
 r.take(2)?
""", selfhost_strict=True),
    _run("return_input", _INPUT + r"""forward(input const []byte) str!short:
 data=payload(input)?
 data as str
main():
 p=forward("\x03abc") !_: { assert(false); return }
 assert(p=="abc")
"""),
    _reject("return_growth", 'b=str.repeat("\\x01z",1); a=payload(b.as_str()) !_: return\n b.reserve(4096); _=a.len', "b", _INPUT),
    *[
        Case("cursor_view_escape_" + name, "temporal", "check", "err:E122",
             _INPUT + "bad(src const []byte,flag bool) const []byte!short uses alloc:\n " + body + "\n",
             selfhost_strict=True)
        for name, body in (
            ("local", "s byte[2]; r=bytes.reader(s); r.take(1)?"),
            ("buffer", 'b=str.repeat("z",4); r=bytes.reader(b.as_str()); r.take(1)?'),
            ("rebound", "s byte[2]; r=bytes.reader(src); r=bytes.reader(s); r.take(1)?"),
            ("branch", "s byte[2]; r=bytes.reader(src)\n if flag: r=bytes.reader(s)\n r.take(1)?"),
            ("wrapper", 'b=str.repeat("z",4); payload(b.as_str())?'),
        )
    ],
    Case("cursor_view_escape_field", "temporal", "check", "err:E122", """struct Input: data const []byte
Input.head() const []byte: data[..1]
bad(source const []byte,flag bool) const []byte:
 s byte[2]
 r=Input{source}
 if flag: r.data=s
 r.head()
""", selfhost_strict=True),
    _run("tokens", _LEXER + """read(input str) ?Token:
 p=Lexer{src=input}
 initial=p.peek()
 first=p.next() else return none
 n=0
 if column=p.next():
  while p.next() as key:
   value=p.next() else return none
   if n==0: assert(key.text=="FROM"&&value.text=="users")
   else: assert(key.text=="AS"&&value.text=="u")
   n++
  assert(column.text=="id")
 assert(initial.text=="S"&&n==2)
 first
main():
 word=read("SELECT  id FROM users AS u") else { assert(false); return }
 assert(word.kind==Kind.word&&word.text=="SELECT")
"""),
    *[
        _reject("token_" + name, f"""buf=str.repeat("SELECT id",1)
 p=Lexer{{src=buf.as_str()}}
 if a=p.next():
  {mutation}
  _=a.text.len""", owner, _LEXER)
        for name, mutation, owner in (("source", 'p.src="UPDATE"', "p"), ("growth", "buf.reserve(4096)", "buf"))
    ],
    _run("borrowed", _CURSOR + """Cursor.skip_spaces():
 if pos<src.len:
  while pos<src.len&&src[pos]==' ': pos++
read(input str) str:
 p=Cursor{src=input}
 a=p.next()
 b=p.next()
 c=a[..]
 p.skip_spaces()
 d=p.next()
 assert(b=="x"&&c=="q"&&d=="!"&&p.pos==5)
 a
main(): assert(read("qx  !")=="q")
"""),
    _run("local", _CURSOR + """main() uses alloc:
 buf=str.repeat("q-x",1)
 p=Cursor{src=buf.as_str()}
 a=p.next()
 p.pos++
 b=p.next()
 assert(a=="q"&&b=="x")
"""),
    _run("bytes", """struct Cursor: src const []byte,pos uint
Cursor.next() str:
 t=self.src[self.pos..self.pos+1] as str
 self.pos+=1
 t
main():
 p=Cursor{src="qx"}
 a=p.next()
 b=p.next()
 assert(a=="q"&&b=="x")
"""),
    _run("owned", _OWN + """main() uses alloc:
 p=Cursor{src=str.repeat("qx",1)}
 first=p.src.as_str()[..1]
 a=p.next()
 b=p.next()
 assert(a=="q"&&b=="x"&&a==first)
"""),
    _run("frame", r"""import std/bytes
parse(s const []byte) bool!short:
 r=bytes.reader(s)
 magic=r.take(2)?
 n=r.u16_be()?
 body=r.take(n)?
 magic=="qq"&&body=="one"&&r.remaining()==0
main():
 ok=parse("qq\x00\x03one") !_: { assert(false); return }
 assert(ok)
 bad=false
 _=parse("qq\x00\x04one") !short { bad=true }
 assert(bad)
"""),
    _run("chained_builtin", """struct Cursor: src str,pos uint
Cursor.take2() str!short:
 p=pos
 q=p+2
 2<=q<=src.len else short
 pos=q
 src[p..q]
Cursor.bits() uint!short:
 pos<src.len else short
 v=bswap32(src[pos] as word) as uint
 pos++
 popcnt(v)
read(s str) bool!short:
 c=Cursor{src=s}
 a=c.take2()?
 b=c.bits()?
 d=c.take2()?
 a=="qq" && b==2 && d=="ok"
main():
 ok=read("qqAok") !_: { assert(false); return }
 assert(ok)
"""),
    _run("handled", r"""import std/bytes
decode(src str) bool:
 r=bytes.reader(src)
 a=r.take(2) !short: return false
 n=r.u16_be() !_: return false
 b=r.take(n) !short { return false }
 a=="qq"&&b=="one"&&r.remaining()==0
main():
 assert(decode("qq\x00\x03one"))
 assert(!decode("qq\x00\x04one"))
"""),
    _reject("builtin_mutation", 'p=Cursor{src="qx"}; a=p.next(); _=p.bits(); _=a.len',
            prefix=_CURSOR + 'Cursor.reset() uint { src=""; 0 }\nCursor.bits() uint { pos++; popcnt(reset()) }\n'),
    _reject("decode_growth", 'buf=str.repeat("qx",1); r=bytes.reader(buf.as_str()); a=r.take(1) !_: return\n buf.reserve(4096); _=a.len', "buf", "import std/bytes\n"),
    _reject("conditional", 'p=Cursor{src="qx"}; a=p.next()[..]; p.reset(true); _=a.len',
            prefix=_CURSOR + 'Cursor.reset(clear bool):\n if clear: src=""\n pos=0\n'),
    _reject("source", 'p=Cursor{src="qx"}; a=p.next(); p.src="xy"; _=a.len'),
    _reject("whole", 'p=Cursor{src="qx"}; a=p.next(); p=Cursor{src="xy"}; _=a.len'),
    _reject("position", 'p=Cursor{src="qx"}; a=&p.pos; _=p.next(); _=*a'),
    _reject("external_growth", 'buf=str.repeat("qx",1); p=Cursor{src=buf.as_str()}; a=p.next(); buf.reserve(4096); _=a.len', "buf"),
    _reject("inline_growth", 'p=Cursor{src=str.repeat("qx",1)}; a=p.next(); p.src.reserve(4096); _=a.len', prefix=_OWN),
]
