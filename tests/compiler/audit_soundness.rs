use crate::common::TempDir;
use qq::check::CheckOpts;
use qq::cli::load_and_check_opts_std;
use std::path::PathBuf;

fn std_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("std")
}

fn check_std(dir: &TempDir, src: &str) -> (bool, String) {
    let p = dir.write("case.qq", src);
    let sd = std_root();
    match load_and_check_opts_std(&[p], CheckOpts::default(), Some(sd.as_path())) {
        Ok((sm, _, diags)) => (true, diags.render_json(&sm)),
        Err((sm, diags)) => (false, diags.render_json(&sm)),
    }
}

#[track_caller]
fn rejects_any(dir: &TempDir, name: &str, src: &str, codes: &[&str]) {
    let (ok, json) = check_std(dir, src);
    assert!(!ok, "{name} unexpectedly compiled");
    assert!(
        codes.iter().any(|c| json.contains(&format!("\"code\":\"{c}\""))),
        "{name}: expected one of {codes:?}, got {json}"
    );
}

#[track_caller]
fn accepts(dir: &TempDir, name: &str, src: &str) {
    let (ok, json) = check_std(dir, src);
    assert!(ok, "{name} failed to compile: {json}");
}

#[test]
fn c1_interior_mut_pattern_copy_rejected() {
    let dir = TempDir::new("audit_c1");
    rejects_any(&dir, "if_bind_deref_cell", "
import std/cell
f(p const *?cell.Cell<uint>):
 if c = *p: _ = c.get()
", &["E123"]);
    rejects_any(&dir, "if_bind_field_cell", "
import std/cell
struct Box: c ?cell.Cell<uint>
f(p const *Box):
 if c = p.c: _ = c.get()
", &["E123"]);
    rejects_any(&dir, "match_ptr_cell", "
import std/cell
enum E: empty, some(cell.Cell<uint>)
f(p const *E):
 match *p:
  E.some(c): _ = c.get()
  E.empty: return
", &["E123"]);
}

#[test]
fn c2_store_pointee_and_container_borrow_tracking() {
    let dir = TempDir::new("audit_c2");
    rejects_any(&dir, "map_get_mut_store_view", "
import std/map
import std/str
import std/vec
f() uses alloc:
 use m = map.new<uint, vec.Vec<str>>()
 m.set(1, vec.new<str>())
 if true:
  use s = str.buf_from(\"temp\")
  if v = m.get_mut(1): v.push(s.as_str())
 if v = m.get_ref(1): _ = v.get(0)
", &["E122", "E130", "E131"]);
    rejects_any(&dir, "map_get_ref_cell_store_view", "
import std/cell
import std/map
import std/str
f() uses alloc:
 use m = map.new<uint, cell.Cell<str>>()
 m.set(1, cell.cell(\"\"))
 if true:
  use s = str.buf_from(\"temp\")
  if c = m.get_ref(1): c.set(s.as_str())
 if c = m.get_ref(1): _ = c.get()
", &["E122", "E130", "E131"]);
    rejects_any(&dir, "vec_at_store_view", "
import std/cell
import std/str
import std/vec
f() uses alloc:
 use v = vec.new<cell.Cell<str>>()
 v.push(cell.cell(\"\"))
 if true:
  use s = str.buf_from(\"temp\")
  if c = v.at(0): c.set(s.as_str())
 if c = v.at(0): _ = c.get()
", &["E122", "E130", "E131"]);
    rejects_any(&dir, "const_slice_cell_store_view", "
import std/cell
import std/str
store(xs const []cell.Cell<str>, v str): xs[0].set(v)
f() uses alloc:
 cs cell.Cell<str>[1] = [cell.cell(\"\")]
 if true:
  use s = str.buf_from(\"temp\")
  store(cs[..], s.as_str())
 _ = cs[0].get()
", &["E122", "E130", "E131"]);
    rejects_any(&dir, "struct_ptr_field_store_view", "
import std/str
import std/vec
struct PtrBox: p *vec.Vec<str>
f() uses alloc:
 use v = vec.new<str>()
 bx = PtrBox{p = &v}
 if true:
  use s = str.buf_from(\"temp\")
  bx.p.push(s.as_str())
 _ = v.get(0)
", &["E122", "E130", "E131"]);
    rejects_any(&dir, "slice_elem_vec_store_view", "
import std/str
import std/vec
f() uses alloc:
 use v = vec.new<vec.Vec<str>>()
 v.push(vec.new<str>())
 sl = v.as_slice()
 if true:
  use s = str.buf_from(\"temp\")
  sl[0].push(s.as_str())
 if r = v.at(0): _ = r.get(0)
", &["E122", "E130", "E131"]);
    accepts(&dir, "ptr_param_field_write_ok", "
struct Pair: a str, b str
write_pair(src str, dst *Pair):
 dst.a = src[..1]
 dst.b = src[1..]
");
}

#[test]
fn c3_manual_close_on_borrowed_and_indexed_elements_rejected() {
    let dir = TempDir::new("audit_c3");
    rejects_any(&dir, "slice_elem_close", "
import std/str
f(xs []str.Buf) uses alloc: xs[0].close()
", &["E122", "E123", "E124", "E131"]);
    rejects_any(&dir, "slice_elem_field_close", "
import std/str
struct Holder: b str.Buf
f(xs []Holder) uses alloc: xs[0].b.close()
", &["E122", "E123", "E124", "E131"]);
    rejects_any(&dir, "dynamic_array_elem_close", "
import std/str
f(i uint) uses alloc:
 arr str.Buf[2] = [str.buf_from(\"a\"), str.buf_from(\"b\")]
 arr[i].close()
", &["E122", "E123", "E124", "E131"]);
    rejects_any(&dir, "map_get_mut_close", "
import std/map
import std/str
f() uses alloc:
 use m = map.new<uint, str.Buf>()
 m.set(1, str.buf_from(\"a\"))
 if p = m.get_mut(1): p.close()
", &["E122", "E123", "E124", "E131"]);
    rejects_any(&dir, "map_get_mut_field_close", "
import std/map
import std/str
struct Holder: b str.Buf
f() uses alloc:
 use m = map.new<uint, Holder>()
 m.set(1, Holder{b = str.buf_from(\"a\")})
 if h = m.get_mut(1): h.b.close()
", &["E122", "E123", "E124", "E131"]);
    rejects_any(&dir, "shared_lock_guard_close", "
import std/par
import std/str
f() uses alloc sync:
 use lk = par.shared_lock(str.buf_from(\"a\"))
 g = lk.lock()
 g.as_mut().close()
", &["E122", "E123", "E124", "E131"]);
    rejects_any(&dir, "shared_lock_guard_field_close", "
import std/par
import std/str
struct Holder: b str.Buf
f() uses alloc sync:
 use lk = par.shared_lock(Holder{b = str.buf_from(\"a\")})
 g = lk.lock()
 hp = g.as_mut()
 hp.b.close()
", &["E122", "E123", "E124", "E131"]);
    rejects_any(&dir, "vec_elem_ptr_field_close", "
import std/str
import std/vec
struct Holder: b str.Buf
f() uses alloc:
 v = vec.new<Holder>()
 v.push(Holder{b = str.buf_from(\"a\")})
 p = &v[0]
 p.b.close()
", &["E122", "E123", "E124", "E131"]);
    rejects_any(&dir, "map_get_mut_param_field_close", "
import std/map
import std/str
struct Holder: b str.Buf
f(m *map.Map<uint, Holder>) uses alloc:
 if h = m.get_mut(1): h.b.close()
", &["E123"]);
    accepts(&dir, "drop_val_direct_helper_ok", "
import std/str
touch(p *str.Buf) *str.Buf: p
f() uses alloc:
 x = str.buf_from(\"a\")
 drop_val(touch(&x))
");
}

#[test]
fn c4_container_view_and_noncopy_soundness() {
    let dir = TempDir::new("audit_c4");
    rejects_any(&dir, "map_clone_composite_view_uaf", "
import std/map
import std/str
struct View: s str
f() map.Map<uint, View> uses alloc:
 use m = map.new<uint, View>()
 use b = str.buf_from(\"temp\")
 m.set(1, View{s = b.as_str()})
 m.clone()
", &["E122", "E130", "E131"]);
    rejects_any(&dir, "strmap_iter_invalidation", "
import std/map
import std/str
f() uses alloc:
 use m = map.str_new()
 m.set(\"k\", 1)
 it = m.iter()
 if e = it.next():
  m.set(\"k2\", 2)
  _ = e.key
", &["E122", "E130", "E131"]);
    rejects_any(&dir, "vec_extend_slice_view_uaf", "
import std/str
import std/vec
f() vec.Vec<str> uses alloc:
 use out = vec.new<str>()
 use b = str.buf_from(\"temp\")
 tmp str[1] = [b.as_str()]
 out.extend_slice(tmp[..])
 out
", &["E122", "E130", "E131"]);
    rejects_any(&dir, "vec_extend_slice_noncopy_cell", "
import std/cell
import std/vec
f() uses alloc:
 cs cell.Cell<uint>[1] = [cell.cell(1)]
 use v = vec.new<cell.Cell<uint>>()
 v.extend_slice(cs[..])
", &["E124", "E122", "E123"]);
    rejects_any(&dir, "map_clone_noncopy_cell", "
import std/cell
import std/map
f() uses alloc:
 use m = map.new<uint, cell.Cell<uint>>()
 m.set(1, cell.cell(7))
 use m2 = m.clone()
", &["E124", "E122", "E123"]);
}

#[test]
fn c5_stateful_drop_rejected_across_threads() {
    let dir = TempDir::new("audit_c5");
    let racer = "
mut _g uint = 0
struct Racer: x uint
Racer.close() uses state: _g += x
";
    rejects_any(&dir, "par_spawn_stateful_close", &format!("
import std/par
{racer}
f() uses alloc sync state:
 r = Racer{{x = 1}}
 t = par.spawn(move || {{ _ = r.x }}) !thread: return
 _ = t.join()
"), &["E134"]);
    rejects_any(&dir, "par_go_void_stateful_close", &format!("
import std/par
{racer}
worker(r Racer): _ = r.x
f() uses alloc sync state:
 r = Racer{{x = 1}}
 t = par.go_void(worker, r) !thread: return
 t.join()
"), &["E134"]);
    rejects_any(&dir, "par_shared_lock_stateful_close", &format!("
import std/par
{racer}
f() uses alloc sync state:
 use lk = par.shared_lock(Racer{{x = 1}})
"), &["E134"]);
    rejects_any(&dir, "par_go_chan_stateful_close", &format!("
import std/par
import std/sync
{racer}
worker(ch sync.Chan<Racer>) uses sync: _ = ch.try_recv()
f() uses alloc sync state panic:
 use ch = sync.chan<Racer>(2)
 t = par.go_void(worker, ch.clone()) !thread: return
 t.join()
"), &["E134"]);
    accepts(&dir, "local_chan_stateful_close_ok", &format!("
import std/sync
{racer}
f() uses alloc sync state panic:
 use ch = sync.chan<Racer>(2)
 _ = ch.try_send(Racer{{x = 1}})
"));
}

#[test]
fn c6_strmap_key_lifetimes_and_arena_stores() {
    let dir = TempDir::new("audit_c6");
    rejects_any(&dir, "strmap_key_grow", "
import std/map
import std/str
f() uses alloc:
 use m = map.str_new(); use k = str.buf_from(\"a\")
 m.set(k.as_str(), 1); k.push(\"b\"); _ = m.get(\"a\")
", &["E130"]);
    rejects_any(&dir, "strmap_key_inc", "
import std/map
import std/str
f() uses alloc:
 use m = map.str_new(); use k = str.buf_from(\"a\")
 _ = m.inc(k.as_str(), 1); k.push(\"b\"); _ = m.get(\"a\")
", &["E130"]);
    rejects_any(&dir, "strmap_key_scope", "
import std/map
import std/str
f() uses alloc:
 use m = map.str_new()
 if true { use k = str.buf_from(\"a\"); m.set(k.as_str(), 1) }
 _ = m.get(\"a\")
", &["E122", "E130"]);
    rejects_any(&dir, "strmap_clone_key_owner", "
import std/map
import std/str
f() uses alloc:
 use m = map.str_new(); use k = str.buf_from(\"a\")
 m.set(k.as_str(), 1); use c = m.clone(); k.push(\"b\"); _ = c.get(\"a\")
", &["E130"]);
    rejects_any(&dir, "strmap_entries_key_owner", "
import std/map
import std/str
f() uses alloc:
 use m = map.str_new(); use k = str.buf_from(\"a\")
 m.set(k.as_str(), 1); use es = m.entries(); k.push(\"b\"); _ = es.len
", &["E130"]);
    accepts(&dir, "strmap_arena_dup_append_ok", "
import std/map
import std/mem
f() uses alloc:
 use a = mem.arena_new(256); use m = map.str_new()
 m.set(a.dup(\"a\") ?? \"\", 1); m.set(a.dup(\"b\") ?? \"\", 2); _ = m.get(\"a\")
");
    rejects_any(&dir, "strmap_arena_reset_err", "
import std/map
import std/mem
f() uses alloc:
 use a = mem.arena_new(256); use m = map.str_new()
 m.set(a.dup(\"a\") ?? \"\", 1); a.reset(); _ = m.get(\"a\")
", &["E130"]);
    rejects_any(&dir, "strmap_arena_mixed_err", "
import std/map
import std/mem
import std/str
pick(c bool, x, y str) str: if c: x else: y
f() uses alloc:
 use a = mem.arena_new(256); use b = str.buf_from(\"b\"); use m = map.str_new()
 m.set(pick(true, a.dup(\"a\") ?? \"\", b.as_str()), 1); b.push(\"!\"); _ = m.get(\"a\")
", &["E130"]);
}

#[test]
fn c7_global_borrows_aliasing_and_escape() {
    let dir = TempDir::new("audit_c7");
    rejects_any(&dir, "glob_transitive_mut", "
import std/str
mut G = str.buf_new()
bump() uses alloc state: G.push(\"!\")
relay() uses alloc state: bump()
f() uses alloc state:
 G.push(\"hi\"); s = G.as_str(); relay(); _ = s.len
", &["E130"]);
    rejects_any(&dir, "glob_out_param", "
import std/str
mut G = str.buf_new()
fill(d *str) uses state: *d = G.as_str()
bump() uses alloc state: G.push(\"!\")
f() uses alloc state:
 G.push(\"hi\"); s = \"\"; fill(&s); bump(); _ = s.len
", &["E130"]);
    rejects_any(&dir, "glob_drop_mut", "
import std/str
mut G = str.buf_new()
struct W: x uint
W.close() uses alloc state: G.push(\"!\")
f() uses alloc state:
 G.push(\"hi\"); s = G.as_str()
 if true { use w = W{x = 1}; _ = w.x }
 _ = s.len
", &["E130"]);
    rejects_any(&dir, "glob_extern_state", "
import std/str
mut G = str.buf_new()
extern \"C\" ext_mut() uses state
f() uses alloc state mem:
 G.push(\"hi\"); s = G.as_str(); ext_mut(); _ = s.len
", &["E130"]);
    accepts(&dir, "glob_close_reinit_ok", "
import std/str
mut G = str.buf_new()
f() uses alloc state:
 G.push(\"hi\"); G.close(); G.push(\"ok\"); _ = G.as_str().len
");
    rejects_any(&dir, "glob_call_alias", "
import std/str
mut G = str.buf_new()
touch(s str) uses alloc state { G.push(\"!\"); _ = s.len }
f() uses alloc state:
 G.push(\"hi\"); touch(G.as_str())
", &["E132"]);
    accepts(&dir, "glob_seq_nested_ok", "
import std/str
mut G = str.buf_new()
bump(x uint) uint uses alloc state { G.push(\"!\"); x + 1 }
f() uses alloc state: _ = bump(bump(1))
");
    rejects_any(&dir, "glob_to_glob_escape", "
import std/str
mut G1 = str.buf_new()
mut G2 str = \"\"
f() uses alloc state:
 G1.push(\"hi\"); G2 = G1.as_str()
", &["E122"]);
}

#[test]
fn c8_closure_direct_self_aliasing() {
    let dir = TempDir::new("audit_c8");
    rejects_any(&dir, "closure_direct_self", "
import std/vec
f() uses alloc:
 use v = vec.new<uint>(); v.push(1)
 g = |s const []uint| { v.push(2); _ = s.len }
 g(v[..])
", &["E132"]);
    rejects_any(&dir, "closure_iife_self", "
import std/vec
f() uses alloc:
 use v = vec.new<uint>(); v.push(1)
 (|s const []uint| { v.push(2); _ = s.len })(v[..])
", &["E132"]);
    rejects_any(&dir, "closure_nested_mut", "
import std/vec
pair(s const []uint, n uint): _ = s.len + n
f() uses alloc:
 use v = vec.new<uint>(); v.push(1)
 g = |x uint| { v.push(x); v.len }
 pair(v[..], g(9))
", &["E132"]);
}

mod owned_fields;
