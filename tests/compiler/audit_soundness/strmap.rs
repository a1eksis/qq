use super::{accepts, rejects_any, TempDir};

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
