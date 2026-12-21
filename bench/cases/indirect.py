"""Indirect calls carry a retained view to the destination's actual storage."""

from . import Case


def _call(name, decl, invoke, retains=True, read="s.text.len"):
    source = f"""struct Slot: text str
{decl}
f(flag bool) uint uses alloc:
 s=Slot{{"s"}}
 use b=str.buf_new()
 b.push("one")
 {invoke}
 b.push("two")
 {read}
"""
    return Case("indirect_" + name, "temporal", "check",
                "err:E130" if retains else "pass", source, selfhost_strict=True,
                must_contain=("invalidated by mutation of 'b'",) if retains else ())


_SINK = "iface Sink: put(v str)\nSlot.put(v str): text=v"
_SAVE = "save(d *Slot,v str): d.text=v"
_PUT = "p Sink=&s\n p.put(b.as_str())"
_JOIN = 'a=Slot{"a"}\n p=if flag: &s else: &a\n '
_JOIN_CB = _JOIN + "cb fn(*Slot,str)=save\n cb(p,b.as_str())"
_METHOD = "Slot.put(v str): text=v"
_JOIN_PUT = _JOIN + "p.put(b.as_str())"
_REPEAT = 'use c=str.buf_new()\n c.push("word")\n ' + _JOIN

CASES = [
    _call("receiver", _SINK, _PUT),
    _call("copy", _SINK, "p Sink=&s\n q=p\n q.put(b.as_str())"),
    _call("iface_arg", "iface I: copy(d *Slot)\nSlot.copy(d *Slot): d.text=text",
          'a=Slot{b.as_str()}\n p I=&a\n p.copy(&s)'),
    _call("iface_read", "iface Sink: put(v str)\nSlot.put(v str): _=v.len",
          "(&s as Sink).put(b.as_str())", False),
    _call("ptr", _SAVE, "cb fn(*Slot,str)=save\n cb(&s,b.as_str())"),
    _call("ptr_join", _SAVE, _JOIN_CB),
    _call("ptr_join_copy", _SAVE, _JOIN_CB + "\n q=p", read="q.text.len"),
    _call("ptr_join_view", _SAVE, _JOIN_CB + "\n v=p.text", read="v.len"),
    _call("join_method_a", _METHOD, _JOIN_PUT, read="a.text.len"),
    _call("join_unrelated", _METHOD, 't=Slot{"t"}\n ' + _JOIN_PUT, False, "t.text.len"),
    _call("join_repeat_method", _METHOD, _REPEAT + 'p.put(c.as_str())\n p.put("ok")', False),
    _call("mixed", _SAVE + "\nread(d *Slot,v str): _=v.len",
          "cb fn(*Slot,str)=read\n if flag: cb=save\n cb(&s,b.as_str())"),
    _call("ptr_read", "read(d *Slot,v str): _=v.len",
          "cb fn(*Slot,str)=read\n cb(&s,b.as_str())", False),
    _call("slice", "save(d []str,v str): d[0]=v",
          "a str[2]\n cb fn([]str,str)=save\n cb(a[1..],b.as_str())", read="a[1].len"),
    _call("closure", "", "cb Fn(str,*Slot) void=|v,d| { if flag: d.text=v }\n cb(b.as_str(),&s)"),
    _call("closure_read", "", "cb Fn(str,*Slot) void=|v,d| { if flag: _=v.len }\n cb(b.as_str(),&s)", False),
    _call("two_views", _SINK, 'use c=str.buf_new()\n c.push("word")\n p Sink=&s\n p.put(c.as_str())\n q=p\n q.put(b.as_str())',
          False, "c.as_str().len"),
    *(Case("indirect_arena_" + k, "temporal", "check", "err:E130",
           f"""import std/mem
struct Slot: text str
{decl}
f() uint uses alloc:
 s=Slot{{"s"}}
 use pool=mem.arena_new(64)
 v=pool.dup("one") else return 0
 {call}
 pool.reset()
 s.text.len
""", selfhost_strict=True, must_contain=("invalidated by mutation of 'pool'",))
      for k, decl, call in (
          ("receiver", _SINK, "p Sink=&s\n p.put(v)"),
          ("ptr", _SAVE, "cb fn(*Slot,str)=save\n cb(&s,v)"),
          ("closure", "", "cb Fn(*Slot,str) void=|d,x| { d.text=x }\n cb(&s,v)"))),
    *(_call("named_" + k, "iface I: put(x,y str)\nSlot.put(x,y str): text=y",
            f'p I=&s\n p.put(y={y},x={x})', k == "y")
      for k, x, y in (("x", "b.as_str()", '"ok"'), ("y", '"ok"', "b.as_str()"))),
    _call("join_read_back", _SAVE, _REPEAT + 'save(p,c.as_str())\n save(p,s.text)', False),
]
