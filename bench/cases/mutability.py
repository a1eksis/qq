"""Const receivers and views through projections, control flow and descriptors."""

from . import Case


def _check(name, src, expected="pass"):
    return Case("mutability_" + name, "temporal", "check", expected, src + "\n", selfhost_strict=True)


_BOX = """struct Leaf: n uint
Leaf.inc(): n++
Leaf.read() uint: n
struct Box: item *Leaf
Box.get() *Leaf: item
Box.copy() Leaf: *item
Box.maybe() ?*Leaf: item
Box.fetch() *Leaf!missing: item
"""
_CHECK = _BOX + "check(p const *Box,q,r *Leaf,ok bool,n uint): "
_STORE = _BOX + """iface Ops:
 inc()
 read() uint
struct Store: value Ops
check(s const *Store): """
_SOURCE = _BOX + """iface Source:
 get() *Leaf
struct Store: value Source
check(s const *Store): """
_CLOSE = """iface Closable: close()
struct Handle: n uint
Handle.close(): _=n
"""
_COPY = _BOX + """iface Copier: copy(src const *Leaf, dst *Leaf)
check(c Copier, p const *Box, q *Leaf): """
_SHARED = """import std/par
struct Leaf: n uint
Leaf.inc(): n++
Leaf.read() uint: n
struct Box: item Leaf
Box.get() *Leaf: &item
check(sh *par.Shared<Box>) uses panic: """
_BYTES = """check(b bytes) uint uses alloc:
 if b.len==0: return 0
 """


CASES = [
    # A compound assignment reads its target. The RHS still gets its own lookup.
    Case("mutability_unbound_compound", "cap", "check", "err:E106", "f(): n+=n\n",
         allow_extra=("E108",), selfhost_strict=True,
         must_contain=("cannot compound-assign undeclared 'n'", "undefined identifier 'n'")),
    _check("get_read", _CHECK + "_=p.get().read()"),
    _check("copy", _CHECK + "p.copy().inc()"),
    *[
        _check("cursor_" + label, """struct Cursor: src str,pos uint
struct Scratch: src str,pos uint,counter *uint,pair uint[2]
Cursor.next() uint:
 n=1
 c=Scratch{src,pos,&n,[1,2]}
 """ + op + """
 c.pos
check(p const *Cursor) uint: p.next()""")
        for label, op in (("assign", "c.pos=c.pos+1"), ("compound", "c.pos+=1"),
                          ("increment", "c.pos++"), ("index", "c.pair[0]++"))
    ],
    _check("cursor_indirect", """struct Cursor: src str,pos uint
struct Scratch: p *Cursor
Cursor.next() uint { c=Scratch{self}; c.p.pos++; c.p.pos }
check(p const *Cursor) uint: p.next()""", "err:E114"),
    _check("cursor_copy", """struct Cursor: src str,pos uint
Cursor.next() uint { c=Cursor{src pos}; c.pos++; c.pos }
check(p const *Cursor) uint: p.next()"""),
    _check("cursor_alias", """struct Cursor: src str,pos uint
Cursor.next() uint { c=self; c.pos++; c.pos }
check(p const *Cursor) uint: p.next()""", "err:E114"),
    _check("condition", _CHECK + "(if p.item.read()==0: q else: r).inc()"),
    _check("shared_read", _SHARED + "_=sh.as_ref().get().read()"),
    _check("shared_write", _SHARED + "sh.as_ref().get().inc()", "err:E114"),
    _check("shared_chan_payload", """import std/par
import std/sync
check() uses alloc sync: _=par.shared(sync.chan<*uint>(1))""", "err:E134"),
    _check("shared_chan_close", """import std/sync
check(q const *sync.Chan<uint>) uses alloc sync: q.close()""", "err:E114"),
    _check("shared_chan_lookalike", """struct Chan<T>: val T
Chan<T>.send(x T): val=x
check(q const *Chan<uint>): q.send(1)""", "err:E114"),
    _check("shared_lock_lookalike", """struct SharedLock<T>: val T
SharedLock<T>.lock() *T: &val
check(sl const *SharedLock<uint>): *sl.lock()=1""", "err:E114"),
    _check("shared_lock_callback", """import std/par
check(sl const *par.SharedLock<uint>) uses alloc sync: sl.mutate(|p| { *p=1 })""", "err:E114"),
    _check("shared_lock_immediate", """import std/par
check(sl const *par.SharedLock<uint>) uses sync: *sl.lock().as_mut()=1"""),
    _check("shared_lock_temporary", """import std/par
check(sl const *par.SharedLock<uint>) uses sync:
 p=sl.lock().as_mut()
 *p=1""", "err:E122"),
    _check("shared_lock_released", """import std/par
check(sl const *par.SharedLock<uint>) uses sync:
 g=sl.lock()
 p=g.as_mut()
 g.close()
 *p=1""", "err:E130"),
    _check("shared_lock_owner", """import std/par
check(sl *par.SharedLock<uint>) uses alloc sync:
 p const *par.SharedLock<uint> = sl
 g=p.lock()
 sl.close()
 _=g.get()""", "err:E130"),
    _check("iface_close_const", _CLOSE + "check(p const *Closable): (*p).close()", "err:E114"),
    _check("iface_close_mut", _CLOSE + "check(p *Closable): (*p).close()"),
    _check("iface_read", _STORE + "_=s.value.read()"),
    _check("iface_write", _STORE + "s.value.inc()", "err:E114"),
    _check("iface_get_read", _SOURCE + "_=s.value.get().read()"),
    _check("iface_get_write", _SOURCE + "s.value.get().inc()", "err:E114"),
    _check("iface_arg_const", _COPY + "c.copy(dst=q, src=p.item)"),
    _check("iface_arg_mut", _COPY + "c.copy(dst=p.item, src=q)", "err:E114"),
    _check("rows", """check(rows []str) uint:
 if rows.len==0: return 0
 s=rows; sub=s[..]; sub[0]="x"; s[0].len"""),
    _check("row_reader", """check(rows []str) uint:
 if rows.len==0: return 0
 p const *str=&rows[0]; rows[0]="x"; (*p).len""", "err:E130"),
    _check("while", _BYTES + """opt ?str=b as str
 while opt as t:
  b[0]='X'
  return t.len
 0""", "err:E130"),
    _check("match", """enum Message:
 text(str)
 empty
""" + _BYTES + """m=Message.text(b as str)
 match m:
  text(t): { b[0]='X'; return t.len }
  _: return 0""", "err:E130"),
]

for _name, _recv in (
    ("get", "p.get()"),
    ("if", "(if ok: q else: p.item)"),
    ("match_arm", "(match n { 0:q, _:p.item })"),
    ("coalesce", "(p.maybe()??q)"),
    ("catch", "(p.fetch() catch {missing:q})"),
):
    CASES.append(_check(_name, _CHECK + _recv + ".inc()", "err:E114"))
CASES.append(_check("project", _CHECK + "(if ok: q else: p.item).n++", "err:E114"))

for _name, _head, _setup, _read in (
    ("pointer", "", "t=b as str; p=&t", "(*p).len"),
    ("slice", "", "t=[b as str]; v=t[..]", "v[0].len"),
    ("vec", "import std/vec\n", "v=vec.new<str>(); v.push(b as str)", "v[0].len"),
):
    _src = _head + _BYTES + _setup + "\n "
    CASES.append(_check(_name + "_read", _src + f"n={_read}; b[0]='X'; n"))
    CASES.append(_check(_name + "_late", _src + f"b[0]='X'; {_read}", "err:E130"))
