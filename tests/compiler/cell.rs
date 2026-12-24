use crate::common::{TempDir, run_all_backends};
use qq::backend::{c11, run_bin_reported};
use qq::check::CheckOpts;
use qq::cli::load_and_check_opts_std;
use qq::mir;
use std::path::PathBuf;

fn std_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("std")
}

fn check_std(dir: &TempDir, src: &str, freestanding: bool) -> (bool, String) {
    let p = dir.write("case.qq", src);
    let sd = std_root();
    let opts = CheckOpts { freestanding, ..CheckOpts::default() };
    match load_and_check_opts_std(&[p], opts, Some(sd.as_path())) {
        Ok((sm, _, diags)) => (true, diags.render_json(&sm)),
        Err((sm, diags)) => (false, diags.render_json(&sm)),
    }
}

#[track_caller]
fn rejects(dir: &TempDir, name: &str, src: &str, code: &str) {
    let (ok, json) = check_std(dir, src, false);
    assert!(!ok, "{name} unexpectedly compiled");
    assert!(json.contains(&format!("\"code\":\"{code}\"")), "{name}: expected {code}, got {json}");
}

#[track_caller]
fn rejects_with(dir: &TempDir, name: &str, src: &str, code: &str, needle: &str) {
    let (ok, json) = check_std(dir, src, false);
    assert!(!ok, "{name} unexpectedly compiled");
    assert!(json.contains(&format!("\"code\":\"{code}\"")), "{name}: expected {code}, got {json}");
    assert!(json.contains(needle), "{name}: expected '{needle}' in {json}");
}

#[track_caller]
fn accepts(dir: &TempDir, name: &str, src: &str) {
    let (ok, json) = check_std(dir, src, false);
    assert!(ok, "{name} failed to compile: {json}");
}

#[test]
fn no_sync_send_and_sync_boundaries() {
    let dir = TempDir::new("cell_nosync");
    // NoSync is Send (Chan, par.go, par.spawn, SharedLock, OneShot, SyncCell) and user NoSync stays Sync.
    accepts(&dir, "nosync_send_ok_and_user_name", "\
import std/cell; import std/par; import std/sync
struct Tok: n uint, _ns cell.NoSync
struct NoSync{}
struct UserPlain: x uint, _u NoSync
work(t Tok) uint: t.n
main() uses alloc sync panic:
 c=sync.chan<Tok>(2); _=c.send(Tok{n=1 _ns=cell.NoSync{}}); c.close()
 f=par.go(work,Tok{n=2 _ns=cell.NoSync{}}) !thread { trap() }; _=f.join()
 t=Tok{n=3 _ns=cell.NoSync{}}
 s=par.spawn(move || { t.n }) !thread { trap() }; _=s.join()
 sl=par.shared_lock(Tok{n=4 _ns=cell.NoSync{}}); _=sl.get()
 os=par.oneshot<Tok>(); _=os.send(Tok{n=5 _ns=cell.NoSync{}})
 sc=par.shared(trust { cell.sync_cell(Tok{n=6 _ns=cell.NoSync{}}) }); _=sc
 up=par.shared(UserPlain{x=7 _u=NoSync{}}); _=up
");

    // NoSync rejected at every Sync boundary, directly and nested across all containers.
    let shared_cases = [
        ("direct_shared", "", "s=par.shared(cell.NoSync{}); _=s"),
        ("struct_field", "struct W: _n cell.NoSync\n", "s=par.shared(W{_n=cell.NoSync{}}); _=s"),
        ("enum_variant", "enum E: a, b(cell.NoSync)\n", "s=par.shared(E.a); _=s"),
        ("array_elem", "", "arr cell.NoSync[2]; s=par.shared(arr); _=s"),
        ("opt_elem", "", "o ?cell.NoSync=none; s=par.shared(o); _=s"),
        ("vec_elem", "", "v=vec.new<cell.NoSync>(); s=par.shared(v); _=s"),
        ("uninit_elem", "", "u=mem.uninit<cell.NoSync>(); s=par.shared(u); _=s"),
    ];
    for (name, decl, body) in shared_cases {
        let src = format!("import std/cell; import std/mem; import std/par; import std/vec\n{decl}main() uses alloc sync:\n {body}\n");
        rejects_with(&dir, name, &src, "E134", "requires Sync");
    }
    rejects_with(&dir, "for_each_nosync", "\
import std/cell; import std/par; import std/sync
struct W: x uint, _n cell.NoSync
tick(a,b uint,w const *W): _=w.x
run(p *sync.Pool) uses sync: par.for_each(p,8,W{x=1 _n=cell.NoSync{}},tick)
main() {}
", "E134", "requires Sync");
    rejects_with(&dir, "reduce_nosync", "\
import std/cell; import std/par; import std/sync
struct W: x uint, _n cell.NoSync
part(a,b uint,w const *W) uint: w.x
run(p *sync.Pool) uses sync: _=par.reduce(p,8,W{x=1 _n=cell.NoSync{}},part,|a,b| a+b,0)
main() {}
", "E134", "requires Sync");
    rejects_with(&dir, "map_input_nosync", "\
import std/cell; import std/par; import std/sync
struct W: x uint, _n cell.NoSync
run(p *sync.Pool,src const []W,dst []uint) uses sync panic: par.map(p,src,dst,|w| w.x)
main() {}
", "E134", "requires Sync");
}

#[test]
fn cell_capability_move_only_borrows_and_escapes() {
    let dir = TempDir::new("cell_safety");
    // Positive: 0-trust interior mutability, owning Vec return via into_inner, freestanding.
    accepts(&dir, "cell_safe_patterns", "\
import std/cell; import std/par; import std/vec
const G=42
make_vec() vec.Vec<uint> uses alloc { c=cell.new(vec.new<uint>()); c.set(vec.new<uint>()); cell.into_inner(c) }
swap_vecs(a,b const *cell.Cell<vec.Vec<uint>>) uses alloc: a.swap(b)
work(c cell.Cell<uint>) uint: c.get()
main() uses alloc sync panic:
 v=make_vec(); _=v
 c1=cell.new(vec.new<uint>()); c2=cell.new(vec.new<uint>())
 r1 const *cell.Cell<vec.Vec<uint>>=&c1; r2 const *cell.Cell<vec.Vec<uint>>=&c2
 swap_vecs(r1,r2); old=r1.replace(vec.new<uint>()); _=old
 f=par.go(work,cell.new(7 as uint)) !thread { trap() }; _=f.join()
");

    // Field & literal capability gating (E105).
    rejects(&dir, "cell_field_read", "import std/cell\nf() uint { c=cell.new(1 as uint); c._val }\nmain() { _=f() }\n", "E105");
    rejects(&dir, "cell_field_write", "import std/cell\nf() { c=cell.new(1 as uint); c._val=2 }\nmain() { f() }\n", "E105");
    rejects(&dir, "cell_struct_lit", "import std/cell\nf() { _=cell.Cell<uint>{_val=1 _unsync=cell.NoSync{}} }\nmain() { f() }\n", "E105");

    // Move-only (E123) even for copyable T; get() on owning T rejected.
    rejects(&dir, "cell_get_owning", "import std/cell; import std/vec\nf() uses alloc { c=cell.new(vec.new<uint>()); _=c.get() }\nmain() uses alloc { f() }\n", "E123");
    rejects(&dir, "cell_move_only", "import std/cell\nf() uint { c=cell.new(1 as uint); c2=c; c.get()+c2.get() }\nmain() { _=f() }\n", "E123");
    rejects(&dir, "cell_deref_copy", "import std/cell\nf(p const *cell.Cell<uint>) uint { c=*p; c.get() }\nmain() { c=cell.new(1 as uint); _=f(&c) }\n", "E123");
    rejects(&dir, "cell_index_copy", "import std/cell\nf() uint { a cell.Cell<uint>[2]; x=a[0]; x.get() }\nmain() { _=f() }\n", "E123");

    // Send / Sync (E134).
    rejects_with(&dir, "cell_not_sync", "import std/cell; import std/par\nmain() uses alloc sync { _=par.shared(cell.new(1 as uint)) }\n", "E134", "requires Sync");
    rejects(&dir, "cell_threadbound_not_send", "\
import std/cell; import std/os; import std/par
struct Win: _tb os.ThreadBound
w(c cell.Cell<Win>) { _=c }
main() uses alloc sync { th=par.go_void(w,cell.new(Win{_tb=os.ThreadBound{}})) !thread { return }; _=th.join() }
", "E134");
    rejects(&dir, "cell_ptr_not_send", "import std/cell; import std/sync\nmain() uses alloc sync panic { c=sync.chan<cell.Cell<*uint>>(2); c.close() }\n", "E134");

    // View-free element constraint on Cell<T> (E134): pointers, views, and structs containing them are rejected.
    rejects(&dir, "cell_escape_mut_ptr", "import std/cell\nstore_loc(c const *cell.Cell<*uint>) { y=1; c.set(&y) }\nmain() { x=0; c=cell.new<*uint>(&x); store_loc(&c) }\n", "E134");
    rejects(&dir, "cell_escape_const_ptr", "import std/cell\nstore_loc(c const *cell.Cell<const *uint>) { y=1; c.set(&y) }\nmain() { x=0; c=cell.new<const *uint>(&x); store_loc(&c) }\n", "E134");
    rejects(&dir, "cell_escape_helper", "\
import std/cell
put(c const *cell.Cell<const *uint>,p const *uint): c.set(p)
bad(c const *cell.Cell<const *uint>) { y=1; put(c,&y) }
main() { x=0; c=cell.new<const *uint>(&x); bad(&c) }
", "E134");
    rejects(&dir, "cell_escape_swap", "\
import std/cell
bad(dst const *cell.Cell<const *uint>) { y=1; tmp=cell.new<const *uint>(&y); tmp.swap(dst) }
main() { x=0; c=cell.new<const *uint>(&x); bad(&c) }
", "E134");
    rejects(&dir, "cell_escape_into_inner", "import std/cell\nbad() *uint { x=1; c=cell.new<*uint>(&x); cell.into_inner(c) }\nmain() { _=bad() }\n", "E134");
    rejects(&dir, "cell_const_get_mut_ptr", "import std/cell\nbad(c const *cell.Cell<*uint>) *uint: c.get()\nmain() { x=1; c=cell.new<*uint>(&x); _=bad(&c) }\n", "E134");
    rejects(&dir, "cell_const_replace_mut_ptr", "import std/cell\nbad(c const *cell.Cell<*uint>,p *uint) *uint: c.replace(p)\nmain() { x=1; y=2; c=cell.new<*uint>(&x); _=bad(&c,&y) }\n", "E134");
    rejects(&dir, "cell_const_swap_mut_ptr", "import std/cell\nbad(c const *cell.Cell<*uint>,d *cell.Cell<*uint>) { c.swap(d) }\nmain() { x=1; y=2; c=cell.new<*uint>(&x); d=cell.new<*uint>(&y); bad(&c,&d) }\n", "E134");
    rejects(&dir, "cell_view_str", "import std/cell\nmain() { c=cell.new<str>(\"a\"); _=c.get() }\n", "E134");
    rejects(&dir, "cell_view_slice", "import std/cell\nmain() { a=[1,2]; c=cell.new<const []uint>(a[..]); _=c.get().len }\n", "E134");
    rejects(&dir, "cell_view_struct", "import std/cell\nstruct W: s str\nmain() { c=cell.new<W>(W{s=\"a\"}); _=c.get().s.len }\n", "E134");
    rejects(&dir, "mixed_plain_write", "\
import std/cell
struct Mixed: plain uint, c cell.Cell<uint>
Mixed.bad() { c.set(1); plain=2 }
use_c(m const *Mixed): m.bad()
main() { m=Mixed{plain=0 c=cell.new(0 as uint)}; use_c(&m) }
", "E114");

    // View-free check catches pointer cells before borrow invalidation (E134).
    rejects(&dir, "cell_borrow_inval", "import std/cell\nmain() { x=1; c=cell.new<*uint>(&x); p=c.get(); x=2; _=*p }\n", "E134");
    rejects(&dir, "cell_set_through_const_inval", "import std/cell\nmain() { x=1; y=2; c=cell.new<*uint>(&x); r const *cell.Cell<*uint>=&c; r.set(&y); p=c.get(); y=3; _=*p }\n", "E134");
}

#[test]
fn sync_cell_boundary_and_adversarial_checks() {
    let dir = TempDir::new("synccell_safety");
    // Capability gating (E105): construction, empty literal, uninit local/global, field, as_ptr, as_const_ptr.
    rejects(&dir, "sync_cell_ctor", "import std/cell\nf() { _=cell.sync_cell(1 as uint) }\nmain() { f() }\n", "E105");
    rejects(&dir, "sync_cell_empty_lit", "import std/cell\nf() { _=cell.SyncCell<uint>{} }\nmain() { f() }\n", "E105");
    rejects(&dir, "sync_cell_uninit_local", "import std/cell\nf() { sc cell.SyncCell<uint>; _=sc }\nmain() { f() }\n", "E105");
    rejects(&dir, "sync_cell_uninit_global", "import std/cell\nmut g cell.SyncCell<uint>\nmain() {}\n", "E105");
    rejects(&dir, "sync_cell_field_read", "import std/cell\nf(sc const *cell.SyncCell<uint>) uint: sc._val\nmain() { sc=trust { cell.sync_cell(1 as uint) }; _=f(&sc) }\n", "E105");
    rejects(&dir, "sync_cell_as_ptr", "import std/cell\nf(sc const *cell.SyncCell<uint>) { _=sc.as_ptr() }\nmain() { sc=trust { cell.sync_cell(1 as uint) }; f(&sc) }\n", "E105");
    rejects(&dir, "sync_cell_as_const_ptr", "import std/cell\nf(sc const *cell.SyncCell<uint>) { _=sc.as_const_ptr() }\nmain() { sc=trust { cell.sync_cell(1 as uint) }; f(&sc) }\n", "E105");

    // Send/Sync soundness (E134): cannot smuggle !Send or nested invalid Shared<NoSync>.
    rejects(&dir, "synccell_threadbound", "\
import std/cell; import std/os; import std/par
struct Win: _tb os.ThreadBound
main() uses alloc sync { sc=trust { cell.sync_cell(Win{_tb=os.ThreadBound{}}) }; _=par.shared(sc) }
", "E134");
    rejects(&dir, "synccell_ptr_nonsend", "import std/cell; import std/par\nmain() uses alloc sync { x=1; sc=trust { cell.sync_cell(&x) }; _=par.shared(sc) }\n", "E134");
    rejects(&dir, "synccell_str_nonsend", "import std/cell; import std/par\nmain() uses alloc sync { sc=trust { cell.sync_cell(\"hi\") }; _=par.shared(sc) }\n", "E134");
    rejects_with(&dir, "synccell_nested_bad_shared", "\
import std/cell; import std/par
run(s par.Shared<cell.SyncCell<par.Shared<cell.NoSync>>>) uses alloc sync: _=s
main() {}
", "E134", "requires Sync");

    // Move-only (E123): cannot unsafely copy out of Shared<SyncCell<uint>>.
    rejects(&dir, "synccell_shared_copy", "\
import std/cell; import std/par
main() uses alloc sync { s=par.shared(trust { cell.sync_cell(1 as uint) }); bad=*s.as_ref(); _=bad }
", "E123");
    rejects(&dir, "synccell_move_only", "\
import std/cell
main() { sc=trust { cell.sync_cell(1 as uint) }; sc2=sc; _=trust { *sc.as_const_ptr()+*sc2.as_const_ptr() } }
", "E123");

    // Adversarial const-receiver soundness (E114).
    rejects(&dir, "synccell_sneaky_plain", "\
import std/cell
struct Bad: plain uint, inner cell.SyncCell<uint>
Bad.sneaky() { trust { p=inner.as_ptr(); *p=1 }; plain=2 }
f(b const *Bad): b.sneaky()
main() { b=Bad{plain=0 inner=trust { cell.sync_cell(0 as uint) }}; f(&b) }
", "E114");
    rejects(&dir, "synccell_branch_plain", "\
import std/cell
struct Bad: plain uint, inner cell.SyncCell<uint>
Bad.sneaky(cond bool) { trust { p=if cond: inner.as_ptr() else: &plain; *p=1 } }
f(b const *Bad): b.sneaky(false)
main() { b=Bad{plain=0 inner=trust { cell.sync_cell(0 as uint) }}; f(&b) }
", "E114");
    rejects(&dir, "synccell_loop_plain", "\
import std/cell
struct Bad: plain uint, inner cell.SyncCell<uint>
Bad.sneaky(n uint) { trust { p=inner.as_ptr(); for _..n { *p=1; p=&plain } } }
f(b const *Bad): b.sneaky(2)
main() { b=Bad{plain=0 inner=trust { cell.sync_cell(0 as uint) }}; f(&b) }
", "E114");
    rejects(&dir, "synccell_leak_mut_ptr", "\
import std/cell; import std/par
struct Bad: inner cell.SyncCell<uint>
Bad.leak() *uint: trust { inner.as_ptr() }
main() uses alloc sync { s=par.shared(Bad{inner=trust { cell.sync_cell(1 as uint) }}); p=s.as_ref().leak(); *p=2 }
", "E114");
    rejects(&dir, "synccell_close_inner_mutex", "\
import std/cell; import std/par; import std/sync
struct Inner: mu sync.Mutex, v uint
struct Bad: inner cell.SyncCell<Inner>
Bad.destroy() uses alloc sync { trust { p=inner.as_ptr(); p.mu.close() } }
main() uses alloc sync panic { s=par.shared(Bad{inner=trust { cell.sync_cell(Inner{mu=sync.mutex() v=0}) }}); s.as_ref().destroy() }
", "E114");
}

#[test]
fn cell_runtime_all_backends_and_custom_sync_threads() {
    let dir = TempDir::new("synccell_rt");
    // Single-threaded Cell + SyncCell runtime verified across Stage 0 interp AND C11.
    let single_src = "\
import std/cell; import std/vec
struct Counter: n cell.Cell<uint>
Counter.inc(): n.set(n.get()+1)
Counter.get() uint: n.get()
bump(c const *Counter) uint { c.inc(); c.get() }
main() uint uses alloc:
 c=Counter{n=cell.new(10 as uint)}
 p const *Counter=&c; q const *Counter=&c
 _=bump(p); _=bump(q)
 cv=cell.new(vec.new<uint>())
 r const *cell.Cell<vec.Vec<uint>>=&cv
 v=vec.new<uint>(); v.push(30); r.set(v)
 sc=trust { cell.sync_cell(8 as uint) }
 trust { *sc.as_ptr()+=2 }
 p.get() + cell.into_inner(cv)[0] + cell.sync_into_inner(sc)
";
    let ps = dir.write("single.qq", single_src);
    let sd = std_root();
    let (_, checked_s, _) = load_and_check_opts_std(&[ps], CheckOpts::default(), Some(sd.as_path()))
        .unwrap_or_else(|(sm, d)| panic!("check failed: {}", d.render_json(&sm)));
    let mut prog_s = mir::lower(&checked_s, false);
    mir::optimize(&mut prog_s);
    run_all_backends("cell_single_rt", &prog_s, 52, None);

    // Multi-threaded user-defined SafeCounter + ShardedLog compiled to native C11 binary.
    let src = "\
import std/cell; import std/par; import std/sync; import std/vec

struct _CntInner: mu sync.Mutex, val uint
struct SafeCounter: _inner cell.SyncCell<_CntInner>
safe_counter() SafeCounter uses alloc sync:
 SafeCounter{_inner=trust { cell.sync_cell(_CntInner{mu=sync.mutex() val=0}) }}
SafeCounter.inc(delta uint) uses sync:
 trust { p=_inner.as_ptr(); p.mu.lock(); p.val+=delta; p.mu.unlock() }
SafeCounter.get() uint uses sync:
 trust { p=_inner.as_ptr(); p.mu.lock(); v=p.val; p.mu.unlock(); v }

struct _Shard: mu sync.Mutex, vals vec.Vec<uint>
struct ShardedLog: _inner cell.SyncCell<_Shard>
sharded_log() ShardedLog uses alloc sync:
 ShardedLog{_inner=trust { cell.sync_cell(_Shard{mu=sync.mutex() vals=vec.new<uint>()}) }}
ShardedLog.push(x uint) uses alloc sync:
 trust { p=_inner.as_ptr(); p.mu.lock(); p.vals.push(x); p.mu.unlock() }
ShardedLog.sum() uint uses sync:
 trust { p=_inner.as_ptr(); p.mu.lock(); s=0; for i..p.vals.len { s+=p.vals[i] }; p.mu.unlock(); s }

_bump(lo,hi uint,c const *par.Shared<SafeCounter>) uses sync:
 for i in lo..hi: c.as_ref().inc(1)

_read_part(lo,hi uint,c const *par.Shared<SafeCounter>) uint uses sync:
 if lo<hi: c.as_ref().get() else: 0

main() uint uses alloc sync io panic:
 c=par.shared(safe_counter())
 c1=c.clone(); c2=c.clone()
 t1=par.spawn(move || { for _..5: c1.as_ref().inc(2) }) !thread { trap() }
 t2=par.spawn(move || { for _..5: c2.as_ref().inc(3) }) !thread { trap() }
 _=t1.join(); _=t2.join()
 p=sync.pool_new(2) !thread { trap() }
 par.for_each(&p,10,c.clone(),_bump)
 _=par.reduce(&p,2,c.clone(),_read_part,|a,b| a+b,0)
 lg=par.shared(sharded_log())
 l1=lg.clone()
 t3=par.spawn(move || { l1.as_ref().push(4); l1.as_ref().push(6) }) !thread { trap() }
 lg.as_ref().push(5)
 _=t3.join()
 c.as_ref().get() + lg.as_ref().sum()
";
    let p = dir.write("rt.qq", src);
    let (_, checked, _) = load_and_check_opts_std(&[p], CheckOpts::default(), Some(sd.as_path()))
        .unwrap_or_else(|(sm, d)| panic!("check failed: {}", d.render_json(&sm)));
    let mut prog = mir::lower(&checked, false);
    mir::optimize(&mut prog);
    let entry = prog.main_fn.expect("main");
    let c_src = c11::emit_c(&prog, Some(entry), true);
    let c_bin = dir.0.join("synccell_rt_bin");
    c11::compile_c_to_bin(&c_src, &c_bin, "2").unwrap_or_else(|e| panic!("c11 compile: {e}"));
    let rc = run_bin_reported(&c_bin, &[]).unwrap_or_else(|e| panic!("c11 run: {e}"));
    assert_eq!(rc.trapped, None, "synccell_rt c11 trap: {}", rc.stderr);
    assert_eq!((rc.err_tag, rc.value), (0, 50), "synccell_rt c11 val");
}
