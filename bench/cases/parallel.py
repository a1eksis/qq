"""Check Send and Sync at std/par call sites and model sequential handle lifetimes."""
from . import ALL_RT_INTERP_PROFILES, Case


def _check(name, source, expected="pass", **checks):
    return Case("ownership_par_client_" + name, "temporal", "check", expected,
                "import std/par\n" + source + "\n", selfhost_strict=True, **checks)


def _stale_guard(name, source, view="p"):
    return _check("guard_" + name, source, "err:E130",
                  must_contain=(f"use of '{view}' invalidated by mutation",),
                  must_not_contain_re=r"cleanup of '[gh]' invalidated")


_VIEW = """struct Job: name ?str
read(j Job): _=j
f() uses alloc sync:
 """
_GUARD = """read(s par.SharedLock<uint>) uint uses alloc sync panic:
 g=s.lock()
 p=g.as_mut()
 """
_GUARD_BUF = """import std/str
append(sl *par.SharedLock<str.Buf>) uses alloc sync panic:
 g=sl.lock()
 """
_LOCKS = """write(flag bool) uses alloc sync panic:
 a=par.locked<uint>(1)
 b=par.locked<uint>(2)
 g=a.lock()
 p=g.as_mut()
 """
_TWO_GUARDS = _LOCKS + "h=b.lock()\n q=h.as_mut()\n "
_CONTEXT = """import std/sync
struct C: data str
tick(a,b uint,c const *C): _=c.data.len
part(a,b uint,c const *C) uint: c.data.len
run(p *sync.Pool) uses sync:
 """


_ROW = """struct Row: value *uint
read(r Row) uint: *r.value
run(s par.SharedLock<uint>) uint uses alloc sync panic:
 g=s.lock()
 row=Row{g.as_mut()}
 """

_BOUND = """import std/os
struct Handle: raw uint, _thread os.ThreadBound
"""

_CELL = """struct Cell: n uint
Cell.view() *uint: &n
Cell.close(): n=0
make(n uint) Cell: Cell{n}
"""

# Count closes independently of the trace. On a failed RHS the guard must
# already be released when the handler calls get() on the same lock.
_DIRECT_TEMP = """import std/par
import std/str

mut trace=0
mut closes=0
mark(n uint) uses mem: trace=trace*10+n

struct Cell: n uint
Cell.view() *uint: &n
Cell.dest() *uint uses mem { mark(6); &n }
Cell.close() uses mem { mark(n); closes++; n=0 }

later(ok bool) uint!bad uses mem { mark(7); ok else bad; 4 }
try_write(ok bool)!bad uses mem: *Cell{3}.dest()=later(ok)?
lazy(take bool) bool uses mem: take && *Cell{5}.view()==5

scalar() uses mem:
 n=*Cell{1}.view()
 assert(n==1 && trace==1 && closes==1)
 *Cell{2}.view()=9
 assert(trace==19 && closes==2)
 assert(!lazy(false) && trace==19 && closes==2)
 assert(lazy(true) && trace==195 && closes==3)
 trace=0
 try_write(false) !bad: mark(8)
 assert(trace==6738 && closes==4)
 trace=0
 try_write(true) !bad: assert(false)
 assert(trace==674 && closes==5)

value(ok bool) uint!bad { ok else bad; 12 }
update(sl *par.SharedLock<uint>,ok bool)!bad uses sync panic:
 *sl.lock().as_mut()=value(ok)?

locks() uses alloc sync panic:
 assert(*par.shared<uint>(42).as_ref()==42)
 sl=par.shared_lock<uint>(7)
 *sl.lock().as_mut()=99
 assert(sl.get()==99)
 update(&sl,false) !bad: assert(sl.get()==99)
 update(&sl,true) !bad: assert(false)
 assert(sl.get()==12)
 local=par.locked<uint>(8)
 assert(*local.lock().as_mut()==8)
 assert(local.get()==8)

append(sl *par.SharedLock<str.Buf>) uses alloc sync panic:
 g=sl.lock()
 g.as_mut().push("ready")
push() uses alloc sync panic:
 sl=par.shared_lock<str.Buf>(str.buf_new())
 append(&sl)
 g=sl.lock()
 assert(g.as_mut().as_str()=="ready")

main() uses alloc mem sync panic:
 scalar()
 locks()
 push()
"""

CASES = [
    _check("thread_bound_copy", _BOUND + """copy(h const *Handle) Handle: *h
make(x uint) Handle:
 a=[Handle{raw=x}]
 b=copy(&a[0])
 a[0].raw++
 b"""),
    _check("thread_bound_name", """struct ThreadBound: id uint
run() uses alloc sync: _=par.shared(ThreadBound{7})"""),
    _check("thread_bound_job", """import std/window
draw(w window.Window) uses io alloc: _=w.width()
run(w window.Window) uses io alloc sync: _=par.go_void(draw,w) !_: return""", "err:E134"),
    _check("thread_bound_return", _BOUND + """make(x uint) Handle: Handle{raw=x}
run() uses alloc sync: _=par.go(make,1) !_: return""", "err:E134"),
    _check("thread_bound_channel", _BOUND + """import std/sync
run() uses alloc sync panic: _=sync.chan<Handle>(1)""", "err:E134"),
    _check("thread_bound_nested", _BOUND + """struct Wrap: items ?Handle[1]
run() uses alloc sync: _=par.shared(Wrap{})""", "err:E134"),
    _check("thread_bound_vector", _BOUND + """import std/vec
run() uses alloc sync: _=par.shared(vec.new<Handle>())""", "err:E134"),
    _check("fresh_clone", """share() par.Shared<uint> uses alloc sync panic:
 a=par.shared(1)
 a.clone()
run() uses alloc sync panic:
 a=share()
 b=a.clone()
 p=b.as_ref()
 a.close()
 assert(*p==1 && b.strong_count()==1)"""),
    _check("clone_ref", """run() uses alloc sync panic:
 a=par.shared(1)
 b=a.clone()
 p=b.as_ref()
 b.close()
 _=*p""", "err:E130"),
    _check("clone_guard", """run() uses alloc sync panic:
 a=par.shared_lock(1)
 b=a.clone()
 g=b.lock()
 b.close()
 _=g.as_mut()""", "err:E130"),
    *[_check("clone_returned_view_" + handle, """struct View: value const *uint
view(s const *par.Shared<uint>) View uses panic: View{s.as_ref()}
read() uint uses alloc sync panic:
 a=par.shared(17)
 b=a.clone()
 row=view(&b)
 _=""" + handle + """.take_last()
 *row.value""", expected) for handle, expected in [("a", "pass"), ("b", "err:E130")]],
    _check("clone_guard_owner", """import std/str
read() uint uses alloc sync panic:
 a=par.shared_lock(str.repeat("ab",2))
 b=a.clone()
 use g=b.lock()
 p=g.as_mut()
 a.close()
 p.len"""),
    _check("custom_clone", """struct Shared<T>: val *T
Shared<T>.clone() Shared<T>: Shared<T>{val}
run():
 x=1
 a=Shared<uint>{&x}
 b=a.clone()
 x=2
 _=*b.val""", "err:E130"),
    _check("void_view", _VIEW + '_=par.go_void(read,Job{"x"}) !_: return', "err:E134"),
    _check("scope_view", _VIEW + 's=par.scope(); s.go(read,Job{"x"}) !_: return', "err:E134"),
    _check("scope_pointer", """struct Job: data *uint
write(j Job): *j.data=3
f(p *uint) uses alloc sync:
 s=par.scope()
 s.go(write,Job{p}) !_: return""", "err:E134"),
    _check("view_result", """f() uses alloc sync:
 _=par.go(|x| "view",1) !_: return""", "err:E134"),
    _check("moved", """import std/str
read(b str.Buf) uses alloc: _=b.len
f() uses alloc sync:
 b=str.buf_new()
 t=par.go_void(read,b) !_: return
 _=t.join()
 _=b.len""", "err:E123"),
    _check("shared_read", """import std/vec
read(v par.Shared<vec.Vec<uint>>) uint uses alloc sync panic: v.as_ref().get(0)
run() uint uses alloc sync panic:
 v=vec.new<uint>()
 v.push(42)
 f=par.go(read,par.shared(v)) !_: return 0
 f.join()"""),
    _check("shared_write", """import std/vec
write(s par.Shared<vec.Vec<uint>>) uses alloc sync panic:
 s.as_ref().push(8)""", "err:E114"),
    *[_check("temp_" + name, "read(sl *par.SharedLock<uint>) uses alloc sync panic:\n " + body,
             "err:E122", must_contain=("bind the owner first",))
      for name, body in (
          ("shared", "r=par.shared<uint>(42).as_ref()\n assert(*r==42)"),
          ("guard", "p=sl.lock().as_mut()\n *p=99"),
          ("locked", "p=par.locked<uint>(42).lock().as_mut()\n *p=99"),
      )],
    Case("ownership_par_direct_cleanup", "temporal", "run", "pass", _DIRECT_TEMP,
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    _check("temp_immediate", _CELL + """fresh() uint:
 *Cell{1}.view()=2
 *make(3).view()
named() uint:
 c=make(1)
 *c.view()=4
 *c.view()
read(sl *par.SharedLock<uint>) uses alloc sync panic:
 assert(*par.shared<uint>(42).as_ref()==42)
 *sl.lock().as_mut()=99
 _=sl.get()""", check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b"),
    _check("temp_saved", _CELL + "sample() uint:\n p=make(1).view()\n *p", "err:E122",
           must_contain=("bind the owner first",)),
    _check("temp_unproven", _CELL + """choose(b bool) Cell: if b: Cell{1} else: Cell{2}
sample(b bool) uint: *choose(b).view()""", "warn:E131", check_flags=("--warn-leaks",)),
    _check("temp_compound", _CELL + "sample(): *Cell{1}.view()+=1", "warn:E131",
           check_flags=("--warn-leaks",)),
    # The outer lock is itself temporary. Only the named-parent case above
    # has a cleanup proof and a warning-free guarantee.
    _check("temp_nested", "write() uses alloc sync panic: *par.locked<uint>(42).lock().as_mut()=99"),
    _check("guard_read", _GUARD + "*p"),
    _check("guard_write", _GUARD + "*p=99\n g.get()"),
    _check("guard_push", _GUARD_BUF + 'g.as_mut().push("ready")\n _=g.as_mut().as_str()'),
    _check("guard_named_push", _GUARD_BUF + 'p=g.as_mut()\n p.push("ready")\n _=p.as_str()'),
    _check("guard_vec_push", """import std/vec
append(sl *par.SharedLock<vec.Vec<uint>>) uses alloc sync panic:
 g=sl.lock()
 g.as_mut().push(42)
 p=g.as_mut()
 p.push(7)
 g.close()"""),
    _stale_guard("push_sibling", _GUARD_BUF + 'p=g.as_mut()\n g.as_mut().push("ready")\n _=p.as_str()'),
    _stale_guard("push_view", _GUARD_BUF + 'p=g.as_mut()\n old=p.as_str()\n p.push("ready")\n _=old.len', "old"),
    _stale_guard("push_end", _GUARD_BUF + 'p=g.as_mut()\n p.push("ready")\n g.close()\n _=p.as_str()'),
    _check("guard_use", """write(sl *par.SharedLock<uint>) uses sync panic:
 use g=sl.lock()
 p=g.as_mut()
 *p=99"""),
    # A write preserves guard cleanup and invalidates sibling views.
    _check("guard_two_reads", _GUARD + "other=g.as_mut()\n *p+*other"),
    _stale_guard("sibling", _GUARD + "other=g.as_mut()\n *p=99\n *other", "other"),
    _stale_guard("set", _GUARD + "g.set(99)\n *p"),
    _stale_guard("end", _GUARD + "g.close()\n *p"),
    _stale_guard("replaced", _LOCKS + "*p=7\n g=b.lock()\n _=*p"),
    _check("guard_detached", _LOCKS + "n=0\n p=&n\n g.close()\n *p=7"),
    _stale_guard("maybe_detached", _LOCKS + "n=0\n if flag: p=&n\n g.close()\n _=*p"),
    _check("guard_rebound", _TWO_GUARDS + "p=q\n g.close()\n assert(*p==2)"),
    _stale_guard("swapped", _TWO_GUARDS + "p,q=(q,p)\n g.close()\n _=*p\n _=*q", "q"),
    _check("guard_transfer", """f(s par.SharedLock<uint>) uses alloc sync panic:
 g=s.lock()
 _=par.go_void(|x| { _=x.get() },g) !thread: return""", "err:E134"),
    # The lock and the exposed field need different checks on the same type.
    _check("sync_nested", """import std/sync
struct State: guarded par.SharedLock<par.Future<uint>>, pending par.Future<uint>
run(q const *sync.Chan<par.Shared<State>>): _=q""", "err:E134", must_contain=("requires Sync",)),
    _check("sync_handles", _CELL + """struct State: guarded par.SharedLock<Cell>, reply par.OneShot<Cell>, f fn(uint) uint
read(s par.Shared<State>) uses alloc sync: _=s
run(s par.Shared<State>) uses alloc sync: _=par.go_void(read,s) !_: return"""),
    _check("sync_for_each_value", "import std/sync\n" + _CELL + """tick(a,b uint,c const *Cell): _=c.n
run(p *sync.Pool) uses sync:
 each=par.for_each<Cell>
 each(p,8,make(1),tick)""", "err:E134", must_contain=("requires Sync",)),
    _check("sync_reduce", "import std/sync\n" + _CELL + """part(a,b uint,c const *Cell) uint: c.n
run(p *sync.Pool) uses sync: _=par.reduce(p,8,make(1),part,|a,b| a+b,0)""",
           "err:E134", must_contain=("requires Sync",)),
    _check("sync_map_result", "import std/sync\n" + _CELL + """run(p *sync.Pool,src const []uint,dst []Cell) uses sync panic:
 par.map(p,src,dst,make)"""),
    _check("shared_context", """import std/sync
tick(a,b uint,c const *par.Shared<uint>) uses panic: _=c.get()
run(p *sync.Pool,s par.Shared<uint>) uses alloc sync panic:
 par.for_each(p,8,s,tick)"""),
    _check("map_mutable", """import std/sync
run(p *sync.Pool,src,dst []uint) uses sync panic:
 par.map(p,src,dst,|x| x*x)"""),
    _check("map_const", """import std/sync
run(p *sync.Pool,src const []uint,dst []uint) uses sync panic:
 par.map(p,src,dst,|x| x+1)"""),
    _check("map_string_bytes", """import std/sync
run(p *sync.Pool,src str,dst []uint) uses sync panic:
 par.map(p,src,dst,|b| b as uint)"""),
    _check("map_owned_result", """import std/sync
wrap(x uint) par.Shared<uint> uses alloc sync: par.shared(x)
run(p *sync.Pool,src const []uint,dst []par.Shared<uint>) uses alloc sync panic:
 par.map(p,src,dst,wrap)"""),
    _check("map_nonsend_input", """import std/sync
run(p *sync.Pool,src const []str,dst []uint) uses sync panic:
 par.map(p,src,dst,|s| s.len)""", "err:E134"),
    _check("map_nonsend_result", """import std/sync
run(p *sync.Pool,src const []uint,dst []str) uses sync panic:
 par.map(p,src,dst,|x| "result")""", "err:E134"),
    *[_check("map_owned_input_" + label, f"""import std/sync
import std/str
size(b str.Buf) uint uses alloc: b.len
run(p *sync.Pool,src {ty},dst []uint) uses alloc sync panic:
 par.map(p,src,dst,size)""", "err:E123")
      for label, ty in (("mutable", "[]str.Buf"), ("const", "const []str.Buf"))],
    _check("borrowed_context", _CONTEXT + 'par.for_each(p,8,C{"demo"},tick)', "err:E134"),
    _check("borrowed_reduce", _CONTEXT + '_=par.reduce(p,8,C{"demo"},part,|a,b| a+b,0)', "err:E134"),
    # A specialized submitter must accept every variant, even if the job uses count.
    *[_check("submit_" + name, f"""import std/sync
struct Batch: values {values}
enum Job: count(uint), batch(Batch)
work(j Job): _=j
run(p *sync.Pool) uses alloc sync:
 submit=par.pool_submit<Job>
 _=submit(p,work,Job.count(1))
 _=submit(p,work,Job.count(2))""", expected)
      for name, values, expected in (
          ("inline_batch", "uint[2]", "pass"),
          ("borrowed_batch", "const []uint", "err:E134"),
      )],
    *[_check("scope_" + name, f"""struct Job: n uint, cb {kind}(uint) uint
apply(j Job): _=j.cb(j.n)
run(offset uint) uses alloc sync:
 cb {kind}(uint) uint=|n| n+{delta}
 group=par.scope()
 group.go(apply,Job{{offset,cb}}) !thread: return
 group.wait()""", expected)
      for name, kind, delta, expected in (
          ("function_field", "fn", "1", "pass"),
          ("closure_field", "Fn", "offset", "err:E134"),
      )],
    *[_check("reply_" + name, f"""import std/str
struct Row: label {ty}
enum Reply: missing, row(Row)
build(n uint) Reply uses alloc: Reply.row(Row{{{value}}})
run() uses alloc sync panic:
 f=par.go(build,2) !thread: return
 _=f.join()""", expected)
      for name, ty, value, expected in (
          ("owned", "str.Buf", 'str.repeat("ab",n)', "pass"),
          ("view", "str", '"ab"', "err:E134"),
      )],
    _check("shared_at_worker", """import std/vec
ends(s par.Shared<vec.Vec<uint>>) uint uses alloc sync panic:
 v=s.as_ref()
 first=v.at(0) else return 0
 last=v.last() else return 0
 *first+last
run(s par.Shared<vec.Vec<uint>>) uint uses alloc sync panic:
 f=par.go(ends,s.clone()) !thread: return 0
 total=f.join()
 total+s.as_ref().len"""),
    _check("shared_at_write", """import std/vec
run(s par.Shared<vec.Vec<uint>>) uses alloc sync panic:
 first=s.as_ref().at(0) else return
 *first=7""", "err:E114"),
    *[_check("shared_at_send_" + name, f"""import std/vec
read(x {ty}) uint: {value}
run(s par.Shared<vec.Vec<uint>>) uint uses alloc sync panic:
 first=s.as_ref().at(0) else return 0
 f=par.go(read,{arg}) !thread: return 0
 f.join()""", expected)
      for name, ty, value, arg, expected in (
          ("copy", "uint", "x", "*first", "pass"),
          ("view", "const *uint", "*x", "first", "err:E134"),
      )],
    _check("scope_lock_clone", """write(s par.SharedLock<uint>) uses alloc sync panic:
 g=s.lock()
 g.set(7)
run(s par.SharedLock<uint>) uses alloc sync panic:
 group=par.scope()
 group.go(write,s.clone()) !thread: return
 group.wait()
 assert(s.get()==7)"""),
    _check("scope_live_guard", """write(g par.LockGuard<uint>) uses sync: g.set(7)
run(s par.SharedLock<uint>) uses alloc sync panic:
 group=par.scope()
 g=s.lock()
 group.go(write,g) !thread: return
 group.wait()""", "err:E134"),
    _check("guard_row_transfer", _ROW + """f=par.go(read,row) !thread: return 0
 f.join()""", "err:E134"),
    _check("guard_row_after_close", _ROW + """g.close()
 read(row)""", "err:E130"),
]


# Owners 1 and 2 record their destruction. A successful take records 3 or 4,
# the reference count plus five gives 6 or 7, and 9 precedes scope cleanup.
def _shared_events(replace_at, take):
    events = []
    owner = 1
    for handles in (2, 1):
        events.append(5 + handles)
        if handles == replace_at:
            events.append(owner)
            owner = 2
    events.extend([owner + 2, owner, 9] if take else [9, owner])
    return "".join(map(str, events))


# A guard borrows its handle. Swapping that handle's sibling out of a
# Locked slot transfers the reference, leaving an independent owner behind.
def _guard_events(take):
    aliases, value = {"slot", "b"}, 1
    aliases.remove("slot")
    aliases.add("old")
    slot = 2
    events = [5 + len(aliases)]
    aliases.remove("old")
    events.extend((0, value))  # old closed, then the guard replaces the value
    value = 3
    events.extend((2 + value, 5 + len(aliases)))
    if take:
        aliases.remove("b")
        events.extend((1 + value, value))
    events.extend((slot, 9))
    if aliases:
        events.append(value)
    return "".join(map(str, events))


# The first send or cancellation settles the promise, even after a read.
# Record acceptance/rejection as 4/5, a read as 6, an empty poll as 8 and
# completed handle operations as 0. The event count preserves leading zeros.
def _oneshot_events(steps):
    first = next(op for _, op in steps if op in ("send", "cancel"))
    handles, events = {"a"}, []
    sent = queued = 0
    for handle, op in steps:
        assert handle in handles
        if op == "send":
            sent += 1
            if sent == 1 and first == "send":
                queued = sent
                events.append(4)
            else:
                events.extend((sent, 5))
        elif op == "try_recv":
            if queued:
                events.extend((5 + queued, queued))
                queued = 0
            else:
                events.append(8)
        else:
            if op == "clone":
                handles.add("b")
            elif op == "close":
                handles.remove(handle)
                if not handles and queued:
                    events.append(queued)
                    queued = 0
            events.append(0)
    events.append(9)
    if queued:
        events.append(queued)
    assert sorted(x for x in events if x in (1, 2)) == list(range(1, sent + 1))
    return "".join(map(str, events))


def program():
    from .destruction import _TRACE

    source = ["import std/par", _TRACE]
    calls, rows = ["main() uses alloc sync panic mem io:"], []

    def trial(name, body, events):
        source.extend((f"{name}() uses alloc sync panic mem:", *body, " record(9)"))
        calls.append(f" {name}(); print_u(trace); print_u(count); trace=0; count=0")
        rows.append((name, events))

    for factory, stages in (("shared", (0,)), ("shared_lock", (0, 2, 1))):
        for replace_at in stages:
            for take in (False, True):
                body = [f" a=par.{factory}(Leaf{{1}})", " b=a.clone()", " record(5+a.strong_count())"]
                if replace_at == 2:
                    body.append(" a.set(Leaf{2})")
                body.extend((" if _=a.take_last(): trap()", " record(5+b.strong_count())"))
                if replace_at == 1:
                    body.append(" b.set(Leaf{2})")
                if take:
                    body.append(" if v=b.take_last() { record(v.n+2) } else { trap() }")
                trial(f"{factory}_replace_{replace_at}_take_{int(take)}", body, _shared_events(replace_at, take))

    for take in (False, True):
        body = [
            " a=par.shared_lock(Leaf{1})", " b=a.clone()", " slot=par.locked(a)",
            " g=b.lock()", " old=slot.swap(par.shared_lock(Leaf{2}))",
            " record(5+old.strong_count())", " old.close(); record(0)",
            " g.set(Leaf{3})", " record(2+g.as_mut().n)", " g.close()",
            " record(5+b.strong_count())",
        ]
        if take:
            body.append(" if v=b.take_last() { record(1+v.n) } else { trap() }")
        body.append(" slot.close()")
        trial(f"shared_lock_guard_swap_take_{int(take)}", body, _guard_events(take))

    paths = (
        "a.send",
        "a.send a.clone a.close b.cancel",
        "a.clone b.send b.close a.close",
        "a.clone b.cancel a.send b.try_recv",
        "a.send a.send",
        "a.clone b.send a.cancel a.send a.try_recv b.try_recv",
        "a.clone b.try_recv a.send a.close b.try_recv b.try_recv b.send",
    )
    for i, path in enumerate(paths):
        steps = [step.split(".") for step in path.split()]
        body = [" a=par.oneshot<Leaf>()"]
        sent = 0
        for handle, op in steps:
            if op == "send":
                sent += 1
                body.append(f" record(if {handle}.send(Leaf{{{sent}}}): 4 else: 5)")
            elif op == "try_recv":
                body.append(f" if v={handle}.try_recv() {{ record(5+v.n) }} else {{ record(8) }}")
            else:
                bind = "b=" if op == "clone" else ""
                body.append(f" {bind}{handle}.{op}(); record(0)")
        trial(f"oneshot_{i}", body, _oneshot_events(steps))
    return "\n".join(source + calls) + "\n", rows
