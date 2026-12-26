"""Check Sync constraints for shared state, parallel work and interior mutability."""
from . import ALL_RT_INTERP_PROFILES, Case


def _check(name, source, expected="pass", **checks):
    return Case("ownership_par_client_" + name, "temporal", "check", expected,
                "import std/par\n" + source + "\n", selfhost_strict=True, **checks)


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

CASES = [
    _check("worker_cleanup", """import std/sync
mut count uint
struct Result: x uint
Result.close() uses state: count+=x
struct Box: inner Result
run(p *sync.Pool) uses alloc sync state:
 task=move || { Box{Result{1}} }
 s=par.scope()
 s.spawn(task) !thread: return
 other=move || { Result{2} }
 _=par.pool_spawn(p,other)""", "err:E134", min_count=2, must_contain=("uses state",)),
    _check("worker_local_result", _BOUND + """run() uses alloc sync:
 task=move || { Handle{_thread=os.ThreadBound{}} }
 s=par.scope()
 s.spawn(task) !thread: return"""),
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
 par.map(p,src,dst,size)""", "err:E123", expected_file="std/par.qq")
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
    # User-extensible Sync & interior mutability (std/cell: NoSync, Cell, SyncCell).
    _check("cell_nosync_send_ok", """import std/cell; import std/sync
struct Tok: n uint, _ns cell.NoSync
work(t Tok) uint: t.n
run() uses alloc sync panic:
 c=sync.chan<Tok>(2); _=c.send(Tok{n=1 _ns=cell.NoSync{}}); c.close()
 f=par.go(work,Tok{n=2 _ns=cell.NoSync{}}) !thread: return
 _=f.join()
 sl=par.shared_lock(Tok{n=3 _ns=cell.NoSync{}}); _=sl.get()"""),
    _check("cell_nosync_shared_err", """import std/cell
run() uses alloc sync: _=par.shared(cell.NoSync{})""", "err:E134", must_contain=("requires Sync",)),
    _check("cell_nosync_for_each_err", """import std/cell; import std/sync
struct W: x uint, _ns cell.NoSync
tick(a,b uint,w const *W): _=w.x
run(p *sync.Pool) uses sync: par.for_each(p,4,W{x=1 _ns=cell.NoSync{}},tick)""", "err:E134", must_contain=("requires Sync",)),
    _check("cell_nosync_reduce_err", """import std/cell; import std/sync
struct W: x uint, _ns cell.NoSync
part(a,b uint,w const *W) uint: w.x
run(p *sync.Pool) uses sync: _=par.reduce(p,4,W{x=1 _ns=cell.NoSync{}},part,|a,b| a+b,0)""", "err:E134", must_contain=("requires Sync",)),
    _check("cell_nosync_map_input_err", """import std/cell; import std/sync
struct W: x uint, _ns cell.NoSync
run(p *sync.Pool,src const []W,dst []uint) uses sync panic: par.map(p,src,dst,|w| w.x)""", "err:E134", must_contain=("requires Sync",)),
    _check("cell_user_nosync_sync_ok", """struct NoSync{}
struct Plain: x uint, _u NoSync
run() uses alloc sync: _=par.shared(Plain{x=1 _u=NoSync{}})"""),
    _check("cell_not_sync_err", """import std/cell
run() uses alloc sync: _=par.shared(cell.new(1 as uint))""", "err:E134", must_contain=("requires Sync",)),
    _check("cell_threadbound_nonsend_err", _BOUND + """import std/cell
work(c cell.Cell<Handle>) { _=c }
run() uses alloc sync: _=par.go_void(work,cell.new(Handle{raw=1 _thread=os.ThreadBound{}})) !thread: return""", "err:E134"),
    _check("cell_move_only_err", """import std/cell
run() uint:
 c=cell.new(1 as uint); d=c; c.get()+d.get()""", "err:E123"),
    _check("cell_field_mem_err", """import std/cell
run() uint { c=cell.new(1 as uint); c._val }""", "err:E113",
           allow_extra=("E105",), must_contain=("E105", "'_val' is private")),
    _check("cell_const_escape_err", """import std/cell
store_loc(c const *cell.Cell<const *uint>) { y=1; c.set(&y) }
run() { x=0; c=cell.new<const *uint>(&x); store_loc(&c) }""", "err:E134", allow_extra=("E122",)),
    _check("cell_const_swap_escape_err", """import std/cell
bad(dst const *cell.Cell<const *uint>) { y=1; tmp=cell.new<const *uint>(&y); tmp.swap(dst) }
run() { x=0; c=cell.new<const *uint>(&x); bad(&c) }""", "err:E134", allow_extra=("E122",)),
    _check("cell_const_get_mut_err", """import std/cell
bad(c const *cell.Cell<*uint>) *uint: c.get()
run() { x=1; c=cell.new<*uint>(&x); _=bad(&c) }""", "err:E134", allow_extra=("E114",)),
    _check("cell_const_swap_mut_err", """import std/cell
bad(c const *cell.Cell<*uint>,d *cell.Cell<*uint>) { c.swap(d) }
run() { x=1; y=2; c=cell.new<*uint>(&x); d=cell.new<*uint>(&y); bad(&c,&d) }""", "err:E134", allow_extra=("E114",)),
    _check("cell_borrow_inval_err", """import std/cell
run() { x=1; y=2; c=cell.new<*uint>(&x); r const *cell.Cell<*uint>=&c; r.set(&y); p=c.get(); y=3; _=*p }""", "err:E134", allow_extra=("E130",)),
    _check("cell_view_str_err", """import std/cell
run() { c=cell.new<str>("a"); _=c.get() }""", "err:E134"),
    _check("cell_view_slice_err", """import std/cell
run() { a=[1,2]; c=cell.new<const []uint>(a[..]); _=c.get().len }""", "err:E134"),
    _check("cell_synccell_ctor_mem_err", """import std/cell
run() { _=cell.sync_cell(1 as uint) }""", "err:E105"),
    _check("cell_synccell_empty_mem_err", """import std/cell
run() { _=cell.SyncCell<uint>{} }""", "err:E105"),
    _check("cell_synccell_ptr_mem_err", """import std/cell
run(s const *cell.SyncCell<uint>) { _=s.as_ptr() }""", "err:E105"),
    _check("cell_synccell_nonsend_err", _BOUND + """import std/cell
run() uses alloc sync: _=par.shared(trust { cell.sync_cell(Handle{raw=1 _thread=os.ThreadBound{}}) })""", "err:E134"),
    _check("cell_synccell_nested_bad_shared_err", """import std/cell
run(s par.Shared<cell.SyncCell<par.Shared<cell.NoSync>>>) uses alloc sync: _=s""", "err:E134", must_contain=("requires Sync",)),
    _check("cell_synccell_copy_err", """import std/cell
run() uses alloc sync panic { s=par.shared(trust { cell.sync_cell(1 as uint) }); bad=*s.as_ref(); _=bad }""", "err:E123"),
    _check("cell_synccell_branch_plain_err", """import std/cell
struct Bad: plain uint, inner cell.SyncCell<uint>
Bad.sneaky(cond bool) { trust { p=if cond: inner.as_ptr() else: &plain; *p=1 } }
run(b const *Bad): b.sneaky(false)""", "err:E114"),
    _check("cell_synccell_loop_plain_err", """import std/cell
struct Bad: plain uint, inner cell.SyncCell<uint>
Bad.sneaky(n uint) { trust { p=inner.as_ptr(); for _..n { *p=1; p=&plain } } }
run(b const *Bad): b.sneaky(2)""", "err:E114"),
    _check("cell_synccell_leak_ptr_err", """import std/cell
struct Bad: inner cell.SyncCell<uint>
Bad.leak() *uint: trust { inner.as_ptr() }
run() uses alloc sync panic { s=par.shared(Bad{inner=trust { cell.sync_cell(1 as uint) }}); p=s.as_ref().leak(); *p=2 }""", "err:E114"),
    _check("cell_synccell_close_inner_err", """import std/cell; import std/sync
struct Inner: mu sync.Mutex, v uint
struct Bad: inner cell.SyncCell<Inner>
Bad.destroy() uses alloc sync { trust { p=inner.as_ptr(); p.mu.close() } }
run() uses alloc sync panic { s=par.shared(Bad{inner=trust { cell.sync_cell(Inner{mu=sync.mutex() v=0}) }}); s.as_ref().destroy() }""", "err:E114"),
    # Implicit-drop state propagation across threads (both read-only and mutating close()).
    _check("state_implicit_drop_read_go", """mut g_read uint = 0
struct ReadDrop: id uint
ReadDrop.close() uses state panic { if g_read==0xdead_beef: trap() }
_work(x uint) uint uses panic { _d=ReadDrop{id=x}; x }
run() uses alloc sync panic state { f=par.go(_work,1 as uint) !thread: return; _=f.join() }""", "err:E134"),
    _check("state_implicit_drop_write_scope", """mut g_write uint = 0
struct WriteDrop: id uint
WriteDrop.close() uses state { g_write+=id }
_work(x uint) { _d=WriteDrop{id=x} }
run() uses alloc sync state { sc=par.scope(); sc.go(_work,1 as uint) !thread: return; sc.wait() }""", "err:E134"),
    _check("state_implicit_drop_read_move", """mut g_read uint = 0
struct ReadDrop: id uint
ReadDrop.close() uses state panic { if g_read==0xdead_beef: trap() }
run() uses alloc sync panic state { sc=par.scope(); sc.spawn(move || { _d=ReadDrop{id=1} }) !thread: return; sc.wait() }""", "err:E134"),
    _check("state_implicit_drop_read_pool", """import std/sync
mut g_read uint = 0
struct ReadDrop: id uint
ReadDrop.close() uses state panic { if g_read==0xdead_beef: trap() }
run(p *sync.Pool) uses alloc sync panic state { par.for_each(p,8,1 as uint,|lo,hi,c| { _d=ReadDrop{id=lo+hi+*c} }) }""", "err:E134"),
    _check("state_implicit_drop_fn_arg", """mut g_read uint = 0
struct ReadDrop: id uint
ReadDrop.close() uses state panic { if g_read==0xdead_beef: trap() }
_cb() uses panic { _d=ReadDrop{id=1} }
_run_cb(f fn()) uses panic { f() }
run() uses alloc sync panic state { sc=par.scope(); sc.go(_run_cb,_cb) !thread: return; sc.wait() }""", "err:E134"),
    # Function pointer return types with stateful close() discarded on worker threads.
    _check("state_scope_spawn_ret_drop", """mut g_ret uint = 0
struct StateDrop: id uint
StateDrop.close() uses state { g_ret+=id }
make_sd() StateDrop: StateDrop{id=1}
run() uses alloc sync state { sc=par.scope(); sc.spawn(make_sd) !thread: return; sc.wait() }""", "err:E134"),
    _check("state_pool_spawn_ret_drop", """import std/sync
mut g_ret uint = 0
struct StateDrop: id uint
StateDrop.close() uses state { g_ret+=id }
make_sd() StateDrop: StateDrop{id=1}
run(p *sync.Pool) uses alloc sync state { _=par.pool_spawn(p,make_sd) }""", "err:E134"),
    # Test blocks without mem operations still enforce E133/E134 safety gates.
    _check("test_block_enforces_e134", """import std/cell
test "cell_not_sync_in_test":
 _=par.shared(cell.new(1 as uint))""", "err:E134"),
    _check("test_block_enforces_e133", """test "null_ptr_in_test":
 p *uint
 _=p""", "err:E133"),
    Case("ownership_par_client_cell_custom_sync_rt", "temporal", "run", "pass", """import std/cell; import std/par; import std/sync; import std/vec
struct _Inner: mu sync.Mutex, v uint
struct SafeCnt: _c cell.SyncCell<_Inner>
safe_cnt() SafeCnt uses alloc sync: SafeCnt{_c=trust { cell.sync_cell(_Inner{mu=sync.mutex() v=0}) }}
SafeCnt.add(d uint) uses sync { trust { p=_c.as_ptr(); p.mu.lock(); p.v+=d; p.mu.unlock() } }
SafeCnt.get() uint uses sync { trust { p=_c.as_ptr(); p.mu.lock(); r=p.v; p.mu.unlock(); r } }
_step(lo,hi uint,s const *par.Shared<SafeCnt>) uses sync { for _ in lo..hi: s.as_ref().add(1) }
main() uses alloc sync io panic:
 c=cell.new(10 as uint); p const *cell.Cell<uint>=&c; q const *cell.Cell<uint>=&c
 p.set(q.get()+5); assert(c.get()==15)
 sc=par.shared(safe_cnt()); a=sc.clone()
 t=par.spawn(move || { a.as_ref().add(7) }) !thread: trap()
 sc.as_ref().add(3); _=t.join()
 pl=sync.pool_new(2) !thread: trap()
 par.for_each(&pl,5,sc.clone(),_step)
 assert(sc.as_ref().get()==15)
""", selfhost_strict=True),
    Case("ownership_par_client_cell_single_rt", "temporal", "run", "pass", """import std/cell; import std/vec
struct Counter: n cell.Cell<uint>
Counter.inc(): n.set(n.get()+1)
main() uses alloc panic:
 c=Counter{n=cell.new(4 as uint)}
 p const *Counter=&c; q const *Counter=&c
 p.inc(); q.inc(); assert(c.n.get()==6)
 a=cell.new(vec.new<uint>()); b=cell.new(vec.new<uint>())
 pa const *cell.Cell<vec.Vec<uint>>=&a
 v=vec.new<uint>(); v.push(9); pa.set(v); pa.swap(&b)
 assert(cell.into_inner(b)[0]==9)
 sc=trust { cell.sync_cell(11 as uint) }
 trust { *sc.as_ptr()+=4 }
 assert(cell.sync_into_inner(sc)==15)
""", selfhost_strict=True, profiles=ALL_RT_INTERP_PROFILES),
]
