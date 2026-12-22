use super::*;

#[test]
fn intra_view_followups_reject_stale_fields() {
    let dir = TempDir::new("intra_views_bad");
    rejects_any(&dir, "alias_store", r#"import std/vec
import std/io
struct Row: b vec.Vec<byte>, v []byte
main() uses alloc io:
 r=Row{}
 r.b.push(65)
 p=&r
 p.v=r.b.as_slice()
 r.b=vec.zeros<byte>(64)
 r.v[0]=66
 puts(f"{r.v[0]}")
"#, &["E130"]);
    rejects_any(&dir, "callee_growth", r#"import std/vec
import std/io
struct Row: b vec.Vec<byte>, v []byte
cache(r *Row) uses alloc:
 r.v=r.b.as_slice()
 r.b.reserve(65536)
main() uses alloc io:
 r=Row{}
 r.b.push(65)
 cache(&r)
 r.v[0]=66
 puts(f"{r.v[0]}")
"#, &["E130"]);
    rejects_any(&dir, "move", r#"import std/vec
import std/io
struct Row: b vec.Vec<byte>, v []byte
main() uses alloc io:
 r=Row{}
 r.b.push(65)
 r.v=r.b.as_slice()
 s=r
 s.b=vec.zeros<byte>(64)
 s.v[0]=66
 puts(f"{s.v[0]}")
"#, &["E130"]);
    rejects_any(&dir, "returned_owner", r#"import std/vec
import std/io
struct Row: b vec.Vec<byte>, v []byte
owner(r *Row) *vec.Vec<byte>: &r.b
main() uses alloc io:
 r=Row{}
 r.b.push(65)
 r.v=r.b.as_slice()
 owner(&r).reserve(65536)
 r.v[0]=66
 puts(f"{r.v[0]}")
"#, &["E130"]);
    rejects_any(&dir, "alias_source", r#"import std/vec
struct Row: b vec.Vec<byte>, v []byte, n uint
main() uses alloc:
 r=Row{}
 r.b.push(65)
 p=&r
 r.v=p.b.as_slice()
 r.b.reserve(65536)
 _=r.v[0]
"#, &["E130"]);
    rejects_any(&dir, "self_copy", r#"import std/vec
struct Row: b vec.Vec<byte>, v []byte, n uint
main() uses alloc:
 r=Row{}
 r.b.push(65)
 r.v=r.b.as_slice()
 r.v=r.v
 r.b.reserve(65536)
 _=r.v[0]
"#, &["E130"]);
    rejects_any(&dir, "forward_callee", r#"import std/vec
struct Row: b vec.Vec<byte>, v []byte, n uint
bad(r *Row) uses alloc { r.v=r.b.as_slice(); r.b.reserve(65536) }
forward(r *Row) uses alloc: bad(r)
main() uses alloc:
 r=Row{}
 r.b.push(65)
 forward(&r)
 _=r.v[0]
"#, &["E130"]);
    rejects_any(&dir, "method_callee", r#"import std/vec
struct Row: b vec.Vec<byte>, v []byte, n uint
Row.bad() uses alloc { v=b.as_slice(); b.reserve(65536) }
main() uses alloc:
 r=Row{}
 r.b.push(65)
 r.bad()
 _=r.v[0]
"#, &["E130"]);
    rejects_any(&dir, "branch_callee", r#"import std/vec
struct Row: b vec.Vec<byte>, v []byte, n uint
bad(r *Row, mutate bool) uses alloc:
 r.v=r.b.as_slice()
 if mutate: r.b.reserve(65536)
main() uses alloc:
 r=Row{}
 r.b.push(65)
 bad(&r,true)
 _=r.v[0]
"#, &["E130"]);
    rejects_any(&dir, "return_move", r#"import std/vec
struct Row: b vec.Vec<byte>, v []byte, n uint
make() Row uses alloc:
 r=Row{}
 r.b.push(65)
 r.v=r.b.as_slice()
 r
main() uses alloc:
 r=make()
 r.b.reserve(65536)
 _=r.v[0]
"#, &["E130"]);
}

#[test]
fn intra_view_followups_preserve_refresh_and_siblings() {
    let dir = TempDir::new("intra_views_ok");
    accepts(&dir, "refresh", include_str!("../../qq/intra_views.qq"));
}
