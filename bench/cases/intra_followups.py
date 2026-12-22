"""Follow-ups for intra-aggregate view tracking across aliases, moves, and calls."""
from . import Case

CASES = [
    Case("intra_followup_alias_store", "temporal", "check", "err:E130", """import std/vec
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
""", selfhost_strict=True),
    Case("intra_followup_callee_growth", "temporal", "check", "err:E130", """import std/vec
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
""", selfhost_strict=True),
    Case("intra_followup_move", "temporal", "check", "err:E130", """import std/vec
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
""", selfhost_strict=True),
    Case("intra_followup_returned_owner", "temporal", "check", "err:E130", """import std/vec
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
""", selfhost_strict=True),
    Case("intra_followup_alias_source", "temporal", "check", "err:E130", """import std/vec
struct Row: b vec.Vec<byte>, v []byte, n uint
main() uses alloc:
 r=Row{}
 r.b.push(65)
 p=&r
 r.v=p.b.as_slice()
 r.b.reserve(65536)
 _=r.v[0]
""", selfhost_strict=True),
    Case("intra_followup_self_copy", "temporal", "check", "err:E130", """import std/vec
struct Row: b vec.Vec<byte>, v []byte, n uint
main() uses alloc:
 r=Row{}
 r.b.push(65)
 r.v=r.b.as_slice()
 r.v=r.v
 r.b.reserve(65536)
 _=r.v[0]
""", selfhost_strict=True),
    Case("intra_followup_forward_callee", "temporal", "check", "err:E130", """import std/vec
struct Row: b vec.Vec<byte>, v []byte, n uint
bad(r *Row) uses alloc { r.v=r.b.as_slice(); r.b.reserve(65536) }
forward(r *Row) uses alloc: bad(r)
main() uses alloc:
 r=Row{}
 r.b.push(65)
 forward(&r)
 _=r.v[0]
""", selfhost_strict=True),
    Case("intra_followup_method_callee", "temporal", "check", "err:E130", """import std/vec
struct Row: b vec.Vec<byte>, v []byte, n uint
Row.bad() uses alloc { v=b.as_slice(); b.reserve(65536) }
main() uses alloc:
 r=Row{}
 r.b.push(65)
 r.bad()
 _=r.v[0]
""", selfhost_strict=True),
    Case("intra_followup_branch_callee", "temporal", "check", "err:E130", """import std/vec
struct Row: b vec.Vec<byte>, v []byte, n uint
bad(r *Row, mutate bool) uses alloc:
 r.v=r.b.as_slice()
 if mutate: r.b.reserve(65536)
main() uses alloc:
 r=Row{}
 r.b.push(65)
 bad(&r,true)
 _=r.v[0]
""", selfhost_strict=True),
    Case("intra_followup_return_move", "temporal", "check", "err:E130", """import std/vec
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
""", allow_extra=("E122",), selfhost_strict=True),
    Case("intra_followup_refresh_ok", "temporal", "check", "pass", """import std/vec
struct Row: b vec.Vec<byte>, v []byte, n uint
prepare(r *Row) uses alloc:
 r.b.reserve(65536)
 r.v=r.b.as_slice()
forward(r *Row) uses alloc: prepare(r)
Row.bind(): v=b.as_slice()
Row.grow() uses alloc: b.reserve(131072)
number(r *Row) *uint: &r.n
view(r *Row) []byte: r.v
main() uses alloc:
 r=Row{}
 r.b.push(65)
 p=&r
 p.v=r.b.as_slice()
 assert(r.v[0]==65)
 r.b.reserve(65536)
 r.n=7
 assert(r.n==7)
 r.v=r.b.as_slice()
 assert(r.v[0]==65)
 r.bind()
 r.grow()
 assert(r.n==7)
 r.bind()
 assert(r.v[0]==65)
 *number(&r)=8
 view(&r)[0]=66
 assert(r.v[0]==66 && r.n==8)
 r.v=[]
 s=r
 forward(&s)
 assert(s.v[0]==66)
 s.v=[]
 t=s
 assert(t.b[0]==66)
""", selfhost_strict=True),
]
