use crate::common::{TempDir, run_all_backends};
use qq::check::CheckOpts;
use qq::cli::load_and_check_opts_std;
use qq::mir;
use std::path::PathBuf;

fn std_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("std")
}

fn check_real_std(dir: &TempDir, src: &str) -> (bool, String) {
    let p = dir.write("case.qq", src);
    let sd = std_root();
    match load_and_check_opts_std(&[p], CheckOpts::default(), Some(sd.as_path())) {
        Ok((sm, _, diags)) => (true, diags.render_json(&sm)),
        Err((sm, diags)) => (false, diags.render_json(&sm)),
    }
}

#[track_caller]
fn rejects(dir: &TempDir, name: &str, src: &str, code: &str) {
    let (ok, json) = check_real_std(dir, src);
    assert!(!ok, "{name} unexpectedly compiled");
    assert!(json.contains(&format!("\"code\":\"{code}\"")), "{name}: expected {code}, got {json}");
}

#[track_caller]
fn accepts(dir: &TempDir, name: &str, src: &str) {
    let (ok, json) = check_real_std(dir, src);
    assert!(ok, "{name} failed to compile: {json}");
}

#[test]
fn uninit_capability_boundary_and_init_rules() {
    let dir = TempDir::new("uninit_cap");
    // Unsafe operations and raw field access require `uses mem` / `trust`.
    rejects(&dir, "take_needs_mem", "import std/mem\nf() uint { u=mem.init(42 as uint); u.take() }\nmain() { _=f() }\n", "E105");
    rejects(&dir, "drop_in_place_needs_mem", "import std/mem\nf() { u=mem.init(42 as uint); u.drop_in_place() }\nmain() { f() }\n", "E105");
    rejects(&dir, "as_ptr_needs_mem", "import std/mem\nf() uint { u=mem.init(42 as uint); *u.as_ptr() }\nmain() { _=f() }\n", "E105");
    rejects(&dir, "as_const_ptr_needs_mem", "import std/mem\nf() uint { u=mem.init(42 as uint); *u.as_const_ptr() }\nmain() { _=f() }\n", "E105");
    rejects(&dir, "raw_field_read_needs_mem", "import std/mem\nf() uint { u=mem.init(42 as uint); u._val }\nmain() { _=f() }\n", "E105");
    rejects(&dir, "raw_field_write_needs_mem", "import std/mem\nf() { u=mem.uninit<uint>(); u._val=1 }\nmain() { f() }\n", "E105");
    rejects(&dir, "raw_struct_lit_needs_mem", "import std/mem\nf() { _=mem.Uninit<uint>{_val=1} }\nmain() { f() }\n", "E105");

    // Safe constructors/write and uninit nonnull/handle slots require zero `trust`.
    accepts(&dir, "safe_nonnull_and_handle_slots", "\
import std/mem; import std/sync
struct H: slot mem.Uninit<*uint>, m mem.Uninit<sync.Mutex>, ok bool
mut g mem.Uninit<*uint>
main() { u=mem.uninit<*uint>(); f=mem.uninit<fn(uint) uint>(); m=mem.uninit<sync.Mutex>(); h=H{ok=false}; _=u; _=f; _=m; _=h }
");
}

#[test]
fn uninit_move_only_and_send_sync() {
    let dir = TempDir::new("uninit_move_send");
    // Uninit<Owned> is non-Copy / move-only while suppressing auto-drop.
    rejects(&dir, "dup_uninit_owned", "\
import std/mem; import std/vec
f() uses alloc { u=mem.init(vec.new<uint>()); u2=u; trust { u.drop_in_place(); u2.drop_in_place() } }
main() uses alloc { f() }
", "E123");
    rejects(&dir, "dup_wrapper_of_uninit_owned", "\
import std/mem; import std/vec
struct Boxed: slot mem.Uninit<vec.Vec<uint>>
f() uses alloc { b=Boxed{slot=mem.init(vec.new<uint>())}; b2=b; trust { b.slot.drop_in_place(); b2.slot.drop_in_place() } }
main() uses alloc { f() }
", "E123");
    rejects(&dir, "move_uninit_owned_field", "\
import std/mem; import std/vec
struct Boxed: slot mem.Uninit<vec.Vec<uint>>
f() uses alloc { b=Boxed{slot=mem.init(vec.new<uint>())}; s=b.slot; trust { s.drop_in_place() } }
main() uses alloc { f() }
", "E123");
    rejects(&dir, "for_iter_uninit_owned", "\
import std/mem; import std/vec
f() uses alloc { arr mem.Uninit<vec.Vec<uint>>[2]; for x in arr { _=x } }
main() uses alloc { f() }
", "E123");
    rejects(&dir, "index_uninit_owned", "\
import std/mem; import std/vec
f() uses alloc { arr mem.Uninit<vec.Vec<uint>>[2]; x=arr[0]; _=x }
main() uses alloc { f() }
", "E123");
    rejects(&dir, "double_unwrap_opt_uninit_owned", "\
import std/mem; import std/vec
f() uses alloc { o ?mem.Uninit<vec.Vec<uint>>=mem.init(vec.new<uint>()); if a=o { trust { a.drop_in_place() } }; if b=o { trust { b.drop_in_place() } } }
main() uses alloc { f() }
", "E123");

    // Send / Sync inherited from T (E134).
    rejects(&dir, "not_send_threadbound", "\
import std/mem; import std/os; import std/par
struct Window: tb os.ThreadBound
work(u mem.Uninit<Window>) { _=u }
main() uses alloc sync { th=par.go_void(work,mem.uninit<Window>()) !thread { return }; _=th.join() }
", "E134");
    rejects(&dir, "not_send_ptr_chan", "\
import std/mem; import std/sync
main() uses alloc sync panic { c=sync.chan<mem.Uninit<*uint>>(4); c.close() }
", "E134");
    rejects(&dir, "not_sync_shared_uninit", "\
import std/mem; import std/par
struct Res: x uint
Res.close() { x=0 }
main() uses alloc sync { s=par.shared(mem.init(Res{x=1})); s.close() }
", "E134");

    // Copy T stays Copy, Send owned T passes par.go cleanly.
    accepts(&dir, "copy_scalar_and_send_owned", "\
import std/mem; import std/vec; import std/par
work(u mem.Uninit<vec.Vec<uint>>) uint uses alloc { v=trust { u.take() }; v[0] }
main() uses alloc sync panic:
 u=mem.init(42 as uint); u2=u; assert(trust { u.take() }==42 && trust { u2.take() }==42)
 v=vec.new<uint>(); v.push(9)
 f=par.go(work,mem.init(v)) !thread { trap() }
 assert(f.join()==9)
");
}

#[test]
fn uninit_borrows_and_escape_precision() {
    let dir = TempDir::new("uninit_borrows");
    rejects(&dir, "escape_as_ptr", "import std/mem\nbad() *uint { u=mem.init(42 as uint); trust { u.as_ptr() } }\nmain() { _=bad() }\n", "E122");
    rejects(&dir, "escape_as_const_ptr", "import std/mem\nbad() const *uint { u=mem.init(42 as uint); trust { u.as_const_ptr() } }\nmain() { _=bad() }\n", "E122");
    rejects(&dir, "escape_take_written_local", "import std/mem\nbad() *uint { x=42; u=mem.uninit<*uint>(); u.write(&x); trust { u.take() } }\nmain() { _=bad() }\n", "E122");
    rejects(&dir, "escape_take_init_local", "import std/mem\nbad() *uint { x=42; u=mem.init(&x); trust { u.take() } }\nmain() { _=bad() }\n", "E122");
    rejects(&dir, "inval_taken_borrow_mut_src", "import std/mem\nbad() uint { x=42; u=mem.init(&x); p=trust { u.take() }; x=99; *p }\nmain() { _=bad() }\n", "E130");
    rejects(&dir, "inval_const_ptr_on_take", "import std/mem\nbad() uint { u=mem.init(42 as uint); p=trust { u.as_const_ptr() }; _=trust { u.take() }; *p }\nmain() { _=bad() }\n", "E130");
    rejects(&dir, "inval_const_ptr_on_write", "import std/mem\nbad() uint { u=mem.init(42 as uint); p=trust { u.as_const_ptr() }; u.write(99); *p }\nmain() { _=bad() }\n", "E130");
    rejects(&dir, "const_recv_write", "import std/mem\nbad(c const *mem.Uninit<uint>) { c.write(1) }\nmain() { u=mem.uninit<uint>(); bad(&u) }\n", "E114");

    // Local write/take/reuse and parameter pointer roundtrip produce zero false positives.
    accepts(&dir, "local_write_take_reuse_and_param_rt", "\
import std/mem; import std/vec
make() vec.Vec<uint> uses alloc { u=mem.uninit<vec.Vec<uint>>(); v=vec.new<uint>(); v.push(7); u.write(v); trust { u.take() } }
rt(p *uint) *uint { u=mem.uninit<*uint>(); u.write(p); trust { u.take() } }
rd(c const *mem.Uninit<uint>) uint uses mem: *c.as_const_ptr()
main() uses alloc:
 v=make(); assert(v[0]==7)
 u=mem.uninit<vec.Vec<uint>>()
 a=vec.new<uint>(); a.push(1); u.write(a)
 x=trust { u.take() }
 b=vec.new<uint>(); b.push(2); u.write(b)
 trust { u.drop_in_place() }
 c=vec.new<uint>(); c.push(3); u.write(c)
 y=trust { u.take() }
 assert(x[0]==1&&y[0]==3)
 n=5; assert(*rt(&n)==5)
 sc=mem.init(77 as uint); assert(trust { rd(&sc) }==77)
");
}

#[test]
fn uninit_runtime_owning_zst_padding_and_large_structs() {
    let dir = TempDir::new("uninit_rt");
    let src = "\
import std/mem; import std/vec
struct Probe: p uint, tag uint
Probe.close() uses mem { if p!=0 { q=p as *uint; *q+=tag } }
struct Zst:
struct Pad: a byte, b uint
struct Big: xs uint[24]
main() uint uses alloc:
 assert(mem.Uninit<Probe>.size==Probe.size && !mem.Uninit<Probe>.has_close)
 assert(mem.Uninit<Zst>.size==0 && !mem.Uninit<Zst>.has_close)
 drops=0; dp=(&drops) as uint
 empty=mem.uninit<Probe>()
 slot=mem.init(Probe{p=dp tag=1})
 trust { slot.drop_in_place() }
 slot.write(Probe{p=dp tag=2})
 taken=trust { slot.take() }
 trust { taken.close() }
 slot.write(Probe{p=dp tag=4})
 trust { slot.drop_in_place() }
 _=empty
 up=mem.uninit<Pad>()
 trust { p=up.as_ptr(); p.a=7; p.b=30; g=up.take(); assert(g.a==7&&g.b==30) }
 ub=mem.uninit<Big>(); b0=Big{}; for i..24 { b0.xs[i]=i+1 }; ub.write(b0)
 b1=trust { ub.take() }; assert(b1.xs[0]==1&&b1.xs[23]==24)
 uz=mem.uninit<Zst>(); uz.write(Zst{}); _=trust { uz.take() }
 u=mem.uninit<vec.Vec<uint>>(); v=vec.new<uint>(); v.push(10); u.write(v)
 v2=trust { u.take() }
 drops + v2[0]
";
    let p = dir.write("rt.qq", src);
    let sd = std_root();
    let (_, checked, _) = load_and_check_opts_std(&[p], CheckOpts::default(), Some(sd.as_path()))
        .unwrap_or_else(|(sm, d)| panic!("check failed: {}", d.render_json(&sm)));
    let mut prog = mir::lower(&checked, false);
    mir::optimize(&mut prog);
    run_all_backends("uninit_rt", &prog, 17, None);
}
