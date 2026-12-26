"""Drop order for borrowed receivers and writes into live owning storage."""
from . import ALL_RT_INTERP_PROFILES, Case
from .destruction import _TRACE

_RECV = _TRACE + """mk(n uint) Leaf: Leaf{n}
Leaf.get() uint: n
Leaf.bump(): n++
Leaf.add(x uint) uint: n+x
Leaf.take(x Leaf) uint uses state: n+x.n
Leaf.mix(x Leaf,y uint) uint uses state: n+x.n+y
gate(ok bool) uint!bad uses state { record(7); ok else bad; 9 }
check(t,k uint) uses state { assert(trace==t && count==k); trace=0; count=0 }
"""

def _run(name, code):
    return Case(name, 'temporal', 'run', 'pass', code, profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True)


def _check(name, code, expected, category='temporal', **kwargs):
    return Case(name, category, 'check', expected, code, selfhost_strict=True, **kwargs)


CASES = [
    _run('receiver_branch', _RECV + """Leaf.ok() bool: n>1
Leaf.edit(ok bool)!bad { ok else bad; n++ }
branch(x uint) uses state:
 if mk(x).ok(): record(9)
 else: record(8)
handle(c bool) uses state:
 mk(3).edit(c) !bad: record(8)
main() uses state:
 branch(1)
 check(18,2)
 branch(2)
 check(29,2)
 handle(true)
 check(4,1)
 handle(false)
 check(38,2)
"""),
    _run('receiver_fallible', _RECV + """Leaf.read(ok bool) uint!bad uses state { record(7); ok else bad; n+4294967296 }
Leaf.edit(ok bool)!bad uses state { record(6); n++; ok else bad }
Leaf.accept(x Leaf,ok bool) uint!bad uses state { record(5); ok else bad; n+x.n }
read(ok bool) uint!bad uses state: mk(1).read(ok)?
edit(ok bool)!bad uses state: mk(2).edit(ok)?
main() uses state:
 x=read(true) !bad: 0
 check(71,2); assert(x==4294967297)
 y=read(false) !bad { record(8); 42 }
 check(718,3); assert(y==42)
 edit(true) !bad: assert(false)
 check(63,2)
 edit(false) !bad: record(8)
 check(638,3)
 a=mk(1).accept(mk(2),true) !bad: 0
 check(521,3); assert(a==3)
 b=mk(3).accept(mk(4),false) !bad { record(8); 7 }
 check(5438,4); assert(b==7)
"""),
    _run('receiver_fallible_cleanup', _RECV + """struct Tag: n uint
Tag.close() uses state { _=gate(true) !bad: 0; record(n) }
Tag.read(ok bool) uint!bad { ok else bad; n }
fresh(ok bool) Tag!bad { ok else bad; Tag{2} }
both(a,b bool) uint!bad uses state: fresh(a)?.read(b)?
main() uses state:
 x=both(false,true) !bad { record(8); 0 }
 check(8,1); assert(x==0)
 y=both(true,false) !bad { record(8); 0 }
 check(728,3); assert(y==0)
 z=both(true,true) !bad: 0
 check(72,2); assert(z==2)
"""),
    _run('receiver_factory', _RECV + """prepared(n uint) Leaf:
 x=Leaf{n}
 x.n++
 x.n+=n
 x
explicit(n uint) Leaf:
 x Leaf=Leaf{0}
 x.n=n
 return x
struct Label: name str, n uint
Label.close() uses state: record(n)
Label.size() uint: name.len
main() uses state:
 a=prepared(1).get()
 check(3,1); assert(a==3)
 b=explicit(4).n
 check(4,1); assert(b==4)
 assert(Label{"hi" 5}.size()==2)
 check(5,1)
"""),
    _run('receiver_scope', _RECV + """main() uses state:
 a=mk(1).get()
 check(1,1); assert(a==1)
 b=Leaf{2}.add(mk(3).get())
 check(32,2); assert(b==5)
 mk(4).bump()
 check(5,1)
 mk(6).close()
 check(6,1)
 if true:
  x=mk(7); assert(x.get()==7); check(0,0)
 check(7,1)
 if true:
  x=mk(8); p=&x; assert(p.get()==8); check(0,0)
 check(8,1)
"""),
    _run('receiver_arguments', _RECV + """attempt(ok bool) uint!bad uses state: mk(1).add(gate(ok)?)
named(ok bool) uint!bad uses state:
 x=mk(2)
 mk(3).mix(x,gate(ok)?)
main() uses state:
 n=attempt(true) !bad: 0
 check(71,2); assert(n==10)
 _=attempt(false) !bad: 0
 check(71,2)
 u=mk(1).take(mk(2)); check(21,2); assert(u==3)
 v=named(true) !bad: 0
 check(723,3); assert(v==14)
 _=named(false) !bad: 0
 check(732,3)
"""),
    _check('receiver_cleanup_effect', _RECV + "f() uint: mk(1).get()\n", "err:E105", category='cap',
           must_contain=("function 'f'", "state")),
    _check('receiver_cleanup_known', _RECV + "f() uint uses state: mk(1).get()\n", 'pass',
           check_flags=('--warn-leaks',), must_not_contain_re="E131"),
    _run('receiver_pending_transfer', _RECV + """Leaf.accept(a,b Leaf,y uint,ok bool) uint!bad uses state:
 record(8); ok else bad; n+a.n+b.n+y
f(ok,call bool) uint!bad uses state: mk(1).accept(mk(2),mk(3),gate(ok)?,call)?
nested(ok bool) uint!bad uses state: mk(1).mix(mk(2),mk(3).mix(mk(4),gate(ok)?))
named(ok bool) uint!bad uses state: mk(1).accept(b=mk(2) a=mk(3) y=gate(ok)? ok=true)?
main() uses state:
 x=f(true,true) !bad: 0
 check(78321,5); assert(x==15)
 _=f(true,false) !bad { record(9); 0 }
 check(783219,6)
 _=f(false,true) !bad { record(9); 0 }
 check(73219,5)
 y=nested(true) !bad: 0
 check(74321,5); assert(y==19)
 _=nested(false) !bad { record(9); 0 }
 check(743219,6)
 _=named(true) !bad: 0
 check(78231,5)
 _=named(false) !bad: 0
 check(7321,4)
"""),
    _run('receiver_formatted_transfer', 'import std/str\n' + _RECV + """Leaf.buffer(v str.Buf,y uint) uint uses alloc: n+v.len+y
formatted(ok bool) uint!bad uses state alloc: mk(1).buffer(f"value={42}",gate(ok)?)
main() uses state alloc:
 x=formatted(true) !bad: 0
 check(71,2); assert(x==18)
 _=formatted(false) !bad: 0
 check(71,2)
"""),
    _run('receiver_formatted_borrow', 'import std/str\n' + _RECV + """Leaf.borrow(v *str.Buf,y uint) uint: n+v.len+y
Leaf.pair(y uint,a,b *str.Buf,ok bool) uint!bad uses state { record(8); ok else bad; n+a.len*10+b.len+y }
one(first,last bool) uint!bad uses state alloc: mk(1).borrow(&f"value={gate(first)?}",gate(last)?)
both(ok,call bool) uint!bad uses state alloc: mk(1).pair(b=&f"{222}" a=&f"{11}" y=gate(ok)? ok=call)?
main() uses state alloc:
 p=mk(1).borrow(&f"value={42}",9)
 check(1,1); assert(p==18)
 x=one(true,true) !bad: 0
 check(771,3); assert(x==17)
 _=one(true,false) !bad: 0
 check(771,3)
 _=one(false,true) !bad: 0
 check(71,2)
 y=both(true,true) !bad: 0
 check(781,3); assert(y==33)
 _=both(false,true) !bad: 0
 check(71,2)
 _=both(true,false) !bad { record(9); 0 }
 check(7819,4)
"""),
    _check('receiver_formatted_mutation', 'import std/str\n' + _RECV + """Leaf.edit(y uint,v *str.Buf) uint uses alloc { v.push("more"); n+v.len+y }
f(ok bool) uint!bad uses state alloc: mk(1).edit(v=&f"value={ok}" y=gate(ok)?)
""", 'err:E123', must_contain=('bind the formatted buffer',)),
    _check('receiver_formatted_close', 'import std/str\n' + _RECV + """Leaf.consume(v *str.Buf,y uint) uint uses alloc { v.close(); n+y }
f(ok bool) uint!bad uses state alloc: mk(1).consume(&f"value={ok}",gate(ok)?)
""", 'err:E123', must_contain=('bind the formatted buffer',)),
    _check('receiver_formatted_mixed', 'import std/str\n' + _RECV + """Leaf.mixed(v *str.Buf,x Leaf,y uint) uint uses state: n+x.n+v.len+y
f(ok bool) uint!bad uses state alloc: mk(1).mixed(&f"value={ok}",mk(2),gate(ok)?)
""", 'err:E123', must_contain=('bind the formatted buffer',)),
    _check('receiver_formatted_escape', 'import std/str\n' + _RECV + """mut saved ?*str.Buf
Leaf.remember(y uint,v *str.Buf) uint uses state { saved=v; n+y }
f(ok bool) uint!bad uses state alloc: mk(1).remember(v=&f"{ok}" y=gate(ok)?)
""", 'err:E122', allow_extra=('E123',)),
    _run('receiver_format_view', _RECV + """Leaf.size(key,value str,extra uint=0) uint: n+key.len*10+value.len+extra
Leaf.matches(s str) bool: s=="n=1"
Leaf.label() bool uses alloc: matches(f"n={n}")
trial(first,last bool) uint!bad uses state alloc:
 mk(1).size(value=f"{gate(first)?}" key=f"{12}" extra=gate(last)?)
main() uses state alloc:
 if mk(2).matches(f"n={1}"): record(3)
 check(23,2)
 assert(mk(1).label())
 check(1,1)
 assert(mk(1).size(f"k{2}",f"v{3}")==23)
 check(1,1)
 x=trial(true,true) !bad: 0
 check(771,3); assert(x==31)
 _=trial(true,false) !bad: 0
 check(771,3)
 _=trial(false,true) !bad: 0
 check(71,2)
"""),
    _run('receiver_format_copy', """import std/bytes
struct Label: text str
main() uses alloc:
 w=bytes.writer()
 w.str(f"count={7}")
 x=Label{""}
 assert(x.put(value=f"{42}" key="ok")==2)
 assert(x.text=="ok"&&w.as_str()=="count=7")
Label.put(key,value str) uint { text=key; value.len }
"""),
    _check('receiver_format_ui', """import std/ui
render(u *ui.Ui,n uint) uses alloc:
 u.label(f"Count {n}")
 u.label_kv("FPS",f"{n}")
 _=u.button(f"Add {n}")
""", 'pass', check_flags=("--warn-leaks",)),
    _check('receiver_format_retain', """struct Label: text str
f() uses alloc { x=Label{""}; x.put(key=f"v={1}" n=0) }
Label.put(n uint,key str): save(self,key)
save(x *Label,v str): x.text=v
""", 'err:E122', must_contain=('may retain formatted argument',)),
    _check('receiver_format_implicit', """struct Label: text str
Label.put() uses alloc: set(f"value {1}")
Label.set(v str): text=v
""", 'err:E122'),
    _check('receiver_format_pointer', """struct Label: text *str
Label.put(v str): *text=v
f(x *Label) uses alloc: x.put(f"value {1}")
""", 'err:E122'),
    _check('receiver_format_global', """mut saved=""
struct Label: n uint
Label.put(v str) uses state: saved=v
f(x *Label) uses alloc state: x.put(f"value {1}")
""", 'err:E122'),
    _check('receiver_format_opaque', """struct Buf: n uint
Buf.write(s str): push(s)
Buf.push(s str): trust { n=s.len }
f(b *Buf) uses alloc: b.write(f"v={1}")
""", 'err:E122'),
    _run('receiver_format_static', """mut closes=0
struct Label: text str
Label.close() uses state { assert(text=="ok"); closes++ }
Label.put(key,value str) uint { text=key; value.len }
main() uses alloc state:
 assert(Label{""}.put("ok","one")==3)
 assert(closes==1)
 assert(Label{""}.put(value=f"v={1}" key="ok")==3)
 assert(closes==2)
"""),
    _check('receiver_format_unplanned', """struct Label: text str
Label.close(): text=""
Label.put(key,value str) uint { text=key; value.len }
f(key str) uint uses alloc: Label{""}.put(key,f"v={1}")
""", 'err:E123', must_contain=('bind the temporary receiver',)),
    _run('receiver_format_owner', """struct Label: n uint
Label.size(s str) uint: s.len
f(x *Label) uint uses alloc { b=f"value {1}"; x.size(b) }
main() uses alloc { l=Label{0}; assert(f(&l)==7) }
"""),
    _run('receiver_format_fallible', _RECV + """Leaf.size(s str,d uint,ok bool) uint!bad { ok else bad; 4294967296+n+s.len+d }
Leaf.keep(s str)!bad: s=="v1" else bad
width(s str) uint!bad { s=="v1" else bad; s.len }
put(s str)!bad: s=="v1" else bad
trial(a,b,ok bool) uint!bad uses alloc state: mk(1).size(f"{gate(a)?}",gate(b)?,ok)?
save(n uint)!bad uses alloc: put(f"v{n}")?
main() uses alloc state:
 x=trial(true,true,true) !bad: 0
 check(771,3); assert(x==4294967307)
 _=trial(true,true,false) !bad { record(8); 0 }
 check(7718,4)
 _=trial(true,false,true) !bad: 0
 check(771,3)
 _=trial(false,true,true) !bad: 0
 check(71,2)
 mk(2).keep(f"v{2}") !bad: record(8)
 check(28,2)
 save(1) !bad: assert(false)
 save(2) !bad: record(6)
 check(6,1)
 assert((width(f"v{1}") !bad: 0)==2&&(width(f"v{2}") !bad: 0)==0)
"""),
    _run('receiver_format_optional', _RECV + """Leaf.peek(s str) ?uint: if s=="v1": 4294967296+n else: none
peek(s str) ?uint: if s=="v1": 0 else: none
read(n uint) ?uint uses alloc state: mk(3).peek(f"v{n}")?
main() uses alloc state:
 assert((peek(f"v{1}")??9)==0&&(peek(f"v{2}")??9)==9)
 assert((read(1)??9)==4294967299&&(read(2)??9)==9)
 check(33,2)
"""),
    _check('receiver_format_retained_free', """mut saved=""
save(s str)!bad uses state { s.len>0 else bad; saved=s }
f()!bad uses state alloc: save(f"v{1}")?
""", 'err:E122'),
    _check('receiver_format_borrowed', """echo(s str) ?str: s
f() ?str uses alloc: echo(f"v{1}")
""", 'err:E116'),
    _check('receiver_format_owned', """import std/str
copy(s str) str.Buf!bad uses alloc { s.len>0 else bad; str.repeat(s,2) }
f() str.Buf!bad uses alloc: copy(f"v{1}")?
""", 'err:E116', must_contain=('bind the buffer as b and pass b.as_str()',)),
    _check('receiver_format_result', """struct Label: n uint
Label.echo(v str) str: v
f(x *Label) str uses alloc: x.echo(f"value {1}")
""", 'err:E116'),
    _check('receiver_format_arity', """struct Label: n uint
Label.size(v str) uint: v.len
f(x *Label) uint uses alloc: x.size(f"value {1}",2)
""", 'err:E111', must_not_contain_re=r'\bE116\b'),
]

_OWN = _TRACE + """struct Pair: a,b Leaf
struct Box: a Leaf, pair Pair
struct Hook: item Leaf
Hook.close() uses state { record(9); item.close() }
check(t,k uint) uses state { assert(trace==t && count==k); trace=0; count=0 }
"""

CASES += [
    _run('replacement_live', _OWN + """main() uses state:
 if true:
  x=Leaf{1}; x=Leaf{2}
 check(12,2)
 if true:
  x=Hook{Leaf{1}}; x.item=Leaf{2}
 check(192,3)
 if true:
  x=Box{Leaf{1} Pair{Leaf{2} Leaf{3}}}
  x.a.close(); x.pair.b=Leaf{4}; x.a=Leaf{5}
 check(13425,5)
 if true:
  x=Leaf{1}; p=&x
  for i in 2..5: *p=Leaf{i}
 check(1234,4)
 if true:
  use x=Hook{Leaf{1}}; x.item=Leaf{2}
 check(192,3)
 if true:
  use x=Hook{Leaf{1}}; x.item.close(); x.item=Leaf{2}
 check(192,3)
"""),
    _run('replacement_vector', "import std/vec\n" + _OWN + """value(ok bool) Leaf!bad uses state { record(7); ok else bad; Leaf{4} }
idx() uint uses state { record(9); 1 }
put(ok bool)!bad uses state alloc:
 v=vec.new<Leaf>(); v.push(Leaf{1}); v.push(Leaf{2})
 v[idx()]=value(ok)?
main() uses state alloc:
 put(false) !bad: record(8)
 check(97128,5)
 put(true) !bad: record(8)
 check(97214,5)
 if true:
  use v=vec.new<Leaf>(); v.push(Leaf{1}); v[0]=Leaf{2}
 check(12,2)
"""),
    _run('replacement_explicit', _OWN + """Hook.reset() uses state { item.close(); item=Leaf{2} }
Hook.reset_again() uses state { drop_val(&self.item); self.item=Leaf{5} }
put(p *Hook) uses state { p.item.close(); p.item=Leaf{3} }
next(p *Hook) uses state:
 v=Leaf{p.item.n+1}
 drop_val(&p.item)
 p.item=v
main() uses state:
 if true:
  h=Hook{Leaf{1}}; h.reset(); h.reset_again()
  assert(h.item.n==5)
 check(1295,4)
 if true:
  h=Hook{Leaf{3}}; next(&h)
 check(394,3)
"""),
    _check('replacement_closed_receiver', _OWN + """Leaf.get() uint uses state { self.close(); self.n }
Leaf.read() uint uses state { self.close(); n }
Hook.read() uint uses state { self.close(); item.n }
""", "err:E123", min_count=3, must_contain=("use of closed/freed variable 'self'",),
           must_not_contain_re="use of closed field"),
    _run('replacement_restore', _OWN + """reset(p *Leaf) uint uses state { p.close(); *p=Leaf{2}; p.n }
Leaf.reset() uses state { drop_val(self); *self=Leaf{4} }
again(p *Leaf,c bool) uses state:
 if c: p.close() else: p.close()
 *p=Leaf{3}
main() uses state:
 if true:
  x=Leaf{1}
  assert(reset(&x)==2&&x.n==2)
  again(&x,true)
  assert(x.n==3)
  x.reset()
  assert(x.n==4)
 check(1234,4)
 if true:
  use x=Leaf{1}
  again(&x,false)
 check(13,2)
"""),
    _check('replacement_restore_receiver', _OWN + """Hook.put() uint uses state:
 self.item.close()
 self.item=Leaf{2}
 self.item.n
""", "pass"),
    _check('replacement_restore_vec', """import std/vec
f(e *vec.Vec<uint>) uint uses alloc:
 e.close()
 *e=vec.new<uint>()
 e.len
""", "pass"),
    _check('replacement_restore_partial', """import std/vec
maybe(e *vec.Vec<uint>,c bool) uses alloc:
 if c { e.close(); return }
 e.close()
 *e=vec.new<uint>()
f(c bool) uint uses alloc:
 v=vec.new<uint>()
 maybe(&v,c)
 v.len
""", "err:E123"),
    _check('replacement_restore_conditional', _OWN + """put(p *Leaf,c bool) uses state:
 if c: p.close()
 *p=Leaf{2}
""", "err:E123"),
    _check('replacement_restore_alias', _OWN + """put(p *Leaf) uses state:
 q=p
 q.close()
 *q=Leaf{2}
""", "err:E123"),
    _check('replacement_restore_moved', _OWN + """f() uses state:
 x=Leaf{1}; p=&x; y=x
 *p=Leaf{2}
""", "err:E123", allow_extra=("E130",)),
    _check('replacement_restore_twice', _OWN + """put(p *Leaf) uses state:
 p.close()
 *p=Leaf{2}
 *p=Leaf{3}
""", "err:E123", must_contain=("cannot drop the old value automatically",)),
    _check('replacement_restore_rebound', _OWN + """put(p,q *Leaf) uses state:
 p=q
 p.close()
 *p=Leaf{2}
""", "err:E123"),
    _check('replacement_restore_branch', _OWN + """put(p *Leaf,c bool) uses state:
 p.close()
 if c: *p=Leaf{2}
f(c bool) uses state:
 x=Leaf{1}; put(&x,c)
""", "err:E123", must_contain=("only conditionally closed",)),
    _check('replacement_restore_loop', _OWN + """put(p *Leaf,c bool) uses state:
 p.close()
 while c { *p=Leaf{2}; break }
f(c bool) uses state:
 x=Leaf{1}; put(&x,c)
""", "err:E123", must_contain=("only conditionally closed",)),
    _check('conditional_helper_field_wording', """struct Handle: n uint
Handle.close(): _=n
struct Pair: a,b Handle
maybe(q *Handle,c bool):
 if c: q.close()
probe(p Pair,c bool):
 maybe(&p.a,c)
 p.a=Handle{2}
 p.a.close()
""", "err:E123", min_count=2, must_contain=(
        ":7:2: error[E123]: helper may leave an owning field only conditionally closed",
        ":6:1: error[E123]: cannot implicitly close 'p' with a closed field",
    ), must_not_contain_re=r"(?s)(?:error\[E123\].*?){3}"),
    Case('conditional_helper_whole_control', 'temporal', 'run', 'pass', _TRACE + """finish(p *Leaf,c bool) uses state:
 if !c: p.n+=1
 p.close()
probe(c bool) uses state:
 v=Leaf{3}
 finish(&v,c)
main() uses state:
 probe(true)
 probe(false)
 assert(trace==34 && count==2)
""", profiles=(("nat-dev", ("-t", "native")),), selfhost_strict=True),
    _check('conditional_borrowed_element_close', """import std/net
import std/vec

struct Conn:
 st net.TcpStream

_drop_conn(c *Conn) uses io:
 c.st.close()

main() int uses alloc io net:
 conns = vec.new<Conn>()
 if c = conns.at_mut(0):
  _drop_conn(c)
 0
""", "err:E123",
           must_contain=(":13:3: error[E123]: cannot manually close element borrowed from 'conns'",),
           must_not_contain_re="only conditionally closed"),
    Case('remove_before_element_cleanup', 'temporal', 'run', 'pass', _TRACE + """import std/vec
struct Conn: stream Leaf
main() uses alloc state:
 conns=vec.new<Conn>()
 conns.push(Conn{Leaf{3}})
 if owned=conns.pop(): assert(owned.stream.n==3)
 assert(trace==3 && count==1)
""",
         profiles=(("nat-dev", ("-t", "native")),), selfhost_strict=True),
    _check('replacement_restore_early', _OWN + """make(ok bool) Leaf!bad { ok else bad; Leaf{2} }
put(p *Leaf,c bool)!bad uses state:
 p.close()
 *p=make(c)?
f(c bool) uint uses state:
 x=Leaf{1}; put(&x,c) !bad: return 0
 x.n
""", "err:E123"),
]
for suffix, body in (
    ("ptr", "put(p *Leaf) uses state: *p=Leaf{2}"),
    ("param", "put(p *Hook) uses state: p.item=Leaf{2}"),
    ("sibling", "put(p *Pair) uses state { p.a.close(); p.b=Leaf{2} }"),
    ("defer", "put(p *Leaf) uses state { defer p.close(); *p=Leaf{2} }"),
    ("slice", "put(p []Leaf) uses state: p[0]=Leaf{2}"),
    ("self", "Hook.put() uses state: item=Leaf{2}"),
    ("self_dot", "Hook.put() uses state: self.item=Leaf{2}"),
    ("receiver", "Leaf.put() uses state: *self=Leaf{2}"),
    ("self_maybe", "Hook.put(c bool) uses state { if c { self.item.close() }; self.item=Leaf{2} }"),
    ("self_defer", "Hook.put() uses state { defer self.item.close(); self.item=Leaf{2} }"),
    ("packed", "packed struct P: a byte, item Leaf\nput(p P) uses state: p.item=Leaf{2}"),
    ("maybe", "Hook.put(c bool) uses state { if c { item.close() }; item=Leaf{2} }"),
    ("use_maybe", "put(c bool) uses state { use x=Hook{Leaf{1}}; if c { x.item.close() }; x.item=Leaf{2} }"),
    ("loop", "put(q *Leaf) uses state { x=Leaf{1}; p=&x; for i..2 { *p=Leaf{i}; p=q } }"),
):
    hint = {
        "ptr": "drop_val(p)",
        "param": "drop_val(&p.item)",
        "self": "drop_val(&item)",
        "self_dot": "drop_val(&self.item)",
        "receiver": "drop_val(self)",
        "self_maybe": "every path",
        "self_defer": "cleanup is deferred",
        "maybe": "every path",
        "use_maybe": "every path",
        "sibling": "drop_val(&p.b)",
        "defer": "cleanup is deferred",
    }.get(suffix, "mutate in place")
    CASES.append(_check("replacement_unknown_" + suffix, _OWN + body + "\n", "err:E123",
                        must_contain=("cannot drop the old value automatically", hint)))

CASES += [
    _run('replacement_first_write', _OWN + """mixed(c bool) uses state:
 x=Hook{Leaf{1}}
 if c: x.item.close()
 x.item=Leaf{2}
main() uses state:
 if true:
  x Leaf; p=&x; *p=Leaf{1}; check(0,0)
 check(1,1)
 if true:
  x Leaf; p=&x; *p=Leaf{1}; *p=Leaf{2}
 check(12,2)
 if true:
  x Leaf; x=Leaf{1}; p=&x; *p=Leaf{2}
 check(12,2)
 if true:
  x Pair; x.a=Leaf{1}; x.b=Leaf{2}; check(0,0); x.a=Leaf{3}
 check(123,3)
 if true:
  x Leaf[2]; x[1]=Leaf{1}; x[0]=Leaf{2}; check(0,0); x[1]=Leaf{3}
 check(132,3)
 mixed(true); check(192,3)
 mixed(false); check(192,3)
"""),
    _check("replacement_ambiguous_first", _OWN + """put(c bool) uses state:
 x Pair
 if c: x.a=Leaf{1}
 x.a=Leaf{2}
""", "err:E123", must_contain=("initialize it on every path",)),
    _check("replacement_active_view", "import std/vec\n" + _OWN + """put() uint uses alloc state:
 v=vec.new<Leaf>(); v.push(Leaf{1})
 p=&v[0]; v[0]=Leaf{2}
 p.n
""", "err:E130"),
]
CASES.append(_check("replacement_zero_size", "import std/vec\n" + _OWN + """struct Unit{}
Unit.close() uses state: record(1)
put() uses state alloc:
 v=vec.new<Unit>(); v.push(Unit{}); v[0]=Unit{}
""", "err:E123", must_contain=("zero-sized owning storage",)))
