"""Safe client calls to std/par run the Send checks skipped inside the library."""
from . import Case


def _check(name, source, expected="pass"):
    return Case("ownership_par_client_" + name, "temporal", "check", expected,
                "import std/par\n" + source + "\n", selfhost_strict=True)


_VIEW = """struct Job: name ?str
read(j Job): _=j
f() uses alloc sync:
 """
_GUARD = """read(s par.SharedLock<uint>) uint uses alloc sync panic:
 g=s.lock()
 p=g.as_mut()
 """
_CONTEXT = """import std/sync
struct C: data str
tick(a,b uint,c const *C): _=c.data.len
part(a,b uint,c const *C) uint: c.data.len
run(p *sync.Pool) uses sync:
 """


CASES = [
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
    _check("guard_read", _GUARD + "*p"),
    _check("guard_end", _GUARD + "g.close()\n *p", "err:E130"),
    _check("guard_transfer", """f(s par.SharedLock<uint>) uses alloc sync panic:
 g=s.lock()
 _=par.go_void(|x| { _=x.get() },g) !thread: return""", "err:E134"),
    _check("shared_context", """import std/sync
tick(a,b uint,c const *par.Shared<uint>) uses panic: _=c.get()
run(p *sync.Pool,s par.Shared<uint>) uses alloc sync panic:
 par.for_each(p,8,s,tick)"""),
    _check("borrowed_context", _CONTEXT + 'par.for_each(p,8,C{"demo"},tick)', "err:E134"),
    _check("borrowed_reduce", _CONTEXT + '_=par.reduce(p,8,C{"demo"},part,|a,b| a+b,0)', "err:E134"),
]
