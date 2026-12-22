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
fn strmap_key_lifetimes_survive_raw_storage_and_derived_views() {
    let dir = TempDir::new("strmap_keys");
    rejects_any(&dir, "grow_get", r#"import std/map
import std/str
main() uses alloc:
 m=map.str_new()
 b=str.buf_from("hello")
 m.set(b.as_str(),42)
 b.push(" world")
 _=m.get("hello")
"#, &["E130"]);
    rejects_any(&dir, "grow_has", r#"import std/map
import std/str
main() uses alloc:
 m=map.str_new()
 b=str.buf_from("hello")
 m.set(b.as_str(),42)
 b.push(" world")
 _=m.has("hello")
"#, &["E130"]);
    rejects_any(&dir, "grow_remove", r#"import std/map
import std/str
main() uses alloc:
 m=map.str_new()
 b=str.buf_from("hello")
 m.set(b.as_str(),42)
 b.push(" world")
 _=m.remove("hello")
"#, &["E130"]);
    rejects_any(&dir, "close_get", r#"import std/map
import std/str
main() uses alloc:
 m=map.str_new()
 b=str.buf_from("hello")
 m.set(b.as_str(),42)
 b.close()
 _=m.get("hello")
"#, &["E130"]);
    rejects_any(&dir, "inc_retains_key", r#"import std/map
import std/str
main() uses alloc:
 m=map.str_new()
 b=str.buf_from("hello")
 _=m.inc(b.as_str(),42)
 b.push(" world")
 _=m.get("hello")
"#, &["E130"]);
    rejects_any(&dir, "entries_key", r#"import std/map
import std/str
main() uses alloc io:
 m=map.str_new()
 b=str.buf_from("hello")
 m.set(b.as_str(),42)
 es=m.entries()
 b.push(" world")
 puts(es[0].0)
"#, &["E130"]);
    rejects_any(&dir, "clone_key", r#"import std/map
import std/str
main() uses alloc:
 m=map.str_new()
 b=str.buf_from("hello")
 m.set(b.as_str(),42)
 c=m.clone()
 m.close()
 b.push(" world")
 _=c.get("hello")
"#, &["E130"]);
    rejects_any(&dir, "iterator_key", r#"import std/map
import std/str
main() uses alloc io:
 m=map.str_new()
 b=str.buf_from("hello")
 m.set(b.as_str(),42)
 it=m.iter()
 b.push(" world")
 if p=it.next(): puts(p.0)
"#, &["E130"]);
    rejects_any(&dir, "yielded_key", r#"import std/map
import std/str
main() uses alloc io:
 m=map.str_new()
 b=str.buf_from("hello")
 m.set(b.as_str(),42)
 it=m.iter()
 if p=it.next():
  b.push(" world")
  puts(p.0)
"#, &["E130"]);
    rejects_any(&dir, "forwarded_insert", r#"import std/map
import std/str
put(out *map.StrMap,key str) uses alloc: out.set(key,42)
main() uses alloc:
 m=map.str_new()
 b=str.buf_from("hello")
 put(&m,b.as_str())
 b.push(" world")
 _=m.get("hello")
"#, &["E130"]);
    rejects_any(&dir, "alias_insert", r#"import std/map
import std/str
main() uses alloc:
 m=map.str_new()
 b=str.buf_from("hello")
 p=&m
 p.set(b.as_str(),42)
 b.push(" world")
 _=m.get("hello")
"#, &["E130"]);
    rejects_any(&dir, "cloned_key_owner", r#"import std/map
import std/str
main() uses alloc io:
 m=map.str_new()
 b=str.buf_from("hello")
 m.set(b.as_str(),42)
 c=m.clone()
 es=c.entries()
 c.close()
 m.close()
 b.close()
 puts(es[0].0)
"#, &["E130"]);
    rejects_any(&dir, "scope_exit_map", r#"import std/map
import std/str
make() map.StrMap uses alloc:
 use b=str.buf_from("hello")
 m=map.str_new()
 m.set(b.as_str(),42)
 m
"#, &["E122", "E130"]);
    rejects_any(&dir, "scope_exit_clone", r#"import std/map
import std/str
make() map.StrMap uses alloc:
 use b=str.buf_from("hello")
 use m=map.str_new()
 m.set(b.as_str(),42)
 m.clone()
"#, &["E122", "E130"]);
    rejects_any(&dir, "scope_exit_entries", r#"import std/map
import std/str
make() Vec<(str,uint)> uses alloc:
 use b=str.buf_from("hello")
 use m=map.str_new()
 m.set(b.as_str(),42)
 m.entries()
"#, &["E122", "E130"]);
    accepts(&dir, "independent_storage", r#"import std/map
import std/str
main() uses alloc:
 b=str.buf_from("hello")
 m=map.str_new()
 m.set(b.as_str(),42)
 c=m.clone()
 es=m.entries()
 m.close()
 assert((c.get("hello")??0)==42)
 c.close()
 assert(es[0].0=="hello")
 es.close()
 b.close()
"#);
    accepts(&dir, "view_finished_before_mutation", r#"import std/map
import std/str
main() uses alloc:
 b=str.buf_from("hello")
 m=map.str_new()
 m.set(b.as_str(),42)
 assert((m.get("hello")??0)==42)
 m.close()
 b.push(" world")
 b.close()
"#);
}

#[test]
fn retained_arena_stores_distinguish_append_reset_and_mixed_sources() {
    let dir = TempDir::new("retained_arena_stores");
    accepts(&dir, "arena_strmap_append", r#"import std/map
import std/mem
put(a *mem.Arena,m *map.StrMap,s str) uses alloc:
 m.set(a.dup(s)??"",1)
main() uses alloc:
 a=mem.arena_new(128)
 m=map.str_new()
 put(&a,&m,"one")
 put(&a,&m,"two")
 assert(m.has("one"))
 m.close()
 a.close()
"#);
    rejects_any(&dir, "arena_strmap_reset", r#"import std/map
import std/mem
put(a *mem.Arena,m *map.StrMap,s str) uses alloc:
 m.set(a.dup(s)??"",1)
main() uses alloc:
 a=mem.arena_new(128)
 m=map.str_new()
 put(&a,&m,"one")
 a.reset()
 assert(m.has("one"))
 m.close()
 a.close()
"#, &["E130"]);
    rejects_any(&dir, "arena_strmap_close", r#"import std/map
import std/mem
put(a *mem.Arena,m *map.StrMap,s str) uses alloc:
 m.set(a.dup(s)??"",1)
main() uses alloc:
 a=mem.arena_new(128)
 m=map.str_new()
 put(&a,&m,"one")
 a.close()
 assert(m.has("one"))
 m.close()
"#, &["E130"]);
    accepts(&dir, "arena_generic_append", r#"import std/map
import std/mem
put(a *mem.Arena,m *map.Map<str,uint>,s str) uses alloc:
 m.set(a.dup(s)??"",1)
main() uses alloc:
 a=mem.arena_new(128)
 m=map.new<str,uint>()
 put(&a,&m,"one")
 put(&a,&m,"two")
 assert(m.has("one"))
 m.close()
 a.close()
"#);
    rejects_any(&dir, "arena_generic_reset", r#"import std/map
import std/mem
put(a *mem.Arena,m *map.Map<str,uint>,s str) uses alloc:
 m.set(a.dup(s)??"",1)
main() uses alloc:
 a=mem.arena_new(128)
 m=map.new<str,uint>()
 put(&a,&m,"one")
 a.reset()
 assert(m.has("one"))
 m.close()
 a.close()
"#, &["E130"]);
    rejects_any(&dir, "arena_generic_close", r#"import std/map
import std/mem
put(a *mem.Arena,m *map.Map<str,uint>,s str) uses alloc:
 m.set(a.dup(s)??"",1)
main() uses alloc:
 a=mem.arena_new(128)
 m=map.new<str,uint>()
 put(&a,&m,"one")
 a.close()
 assert(m.has("one"))
 m.close()
"#, &["E130"]);
    accepts(&dir, "arena_wrapper_append", r#"import std/map
import std/mem
struct Target: m *map.StrMap
put(dst Target,a *mem.Arena,s str) uses alloc:
 dst.m.set(a.dup(s)??"",1)
main() uses alloc:
 a=mem.arena_new(128)
 m=map.str_new()
 put(Target{m=&m},&a,"one")
 put(Target{m=&m},&a,"two")
 assert(m.has("one"))
 m.close()
 a.close()
"#);
    rejects_any(&dir, "arena_wrapper_close", r#"import std/map
import std/mem
struct Target: m *map.StrMap
put(dst Target,a *mem.Arena,s str) uses alloc:
 dst.m.set(a.dup(s)??"",1)
main() uses alloc:
 a=mem.arena_new(128)
 m=map.str_new()
 put(Target{m=&m},&a,"one")
 a.close()
 assert(m.has("one"))
 m.close()
"#, &["E130"]);
    accepts(&dir, "arena_receiver_append", r#"import std/map
import std/mem
struct Saved: m map.StrMap
Saved.put(a *mem.Arena,s str) uses alloc:
 m.set(a.dup(s)??"",1)
Saved.close() uses alloc: m.close()
main() uses alloc:
 a=mem.arena_new(128)
 dst=Saved{m=map.str_new()}
 dst.put(&a,"one")
 dst.put(&a,"two")
 assert(dst.m.has("one"))
 dst.close()
 a.close()
"#);
    rejects_any(&dir, "arena_receiver_reset", r#"import std/map
import std/mem
struct Saved: m map.StrMap
Saved.put(a *mem.Arena,s str) uses alloc:
 m.set(a.dup(s)??"",1)
Saved.close() uses alloc: m.close()
main() uses alloc:
 a=mem.arena_new(128)
 dst=Saved{m=map.str_new()}
 dst.put(&a,"one")
 a.reset()
 assert(dst.m.has("one"))
 dst.close()
 a.close()
"#, &["E130"]);
    rejects_any(&dir, "arena_mixed_grow", r#"import std/map
import std/mem
import std/str
struct Owner: a mem.Arena, b str.Buf
Owner.close() uses alloc { a.close(); b.close() }
put(src *Owner,m *map.StrMap,use_arena bool) uses alloc:
 key=if use_arena: src.a.dup("one")??"" else: src.b.as_str()
 m.set(key,1)
main() uses alloc:
 src=Owner{a=mem.arena_new(128) b=str.buf_from("one")}
 m=map.str_new()
 put(&src,&m,false)
 src.b.push(" changed")
 assert(m.has("one"))
 m.close()
 src.close()
"#, &["E130"]);
    rejects_any(&dir, "arena_mixed_reset", r#"import std/map
import std/mem
import std/str
struct Owner: a mem.Arena, b str.Buf
Owner.close() uses alloc { a.close(); b.close() }
put(src *Owner,m *map.StrMap,use_arena bool) uses alloc:
 key=if use_arena: src.a.dup("one")??"" else: src.b.as_str()
 m.set(key,1)
main() uses alloc:
 src=Owner{a=mem.arena_new(128) b=str.buf_from("one")}
 m=map.str_new()
 put(&src,&m,false)
 src.a.reset()
 assert(m.has("one"))
 m.close()
 src.close()
"#, &["E130"]);
}
