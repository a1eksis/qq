"""Check borrowed descriptor storage, Arena generations, and cell restrictions in both solvers."""
from cases.borrow_gaps import CASES as BORROW_CASES
from cases.replace import CASES as REPLACE_CASES
from cases.view_coerce import CASES as VIEW_CASES


def matrix_cases():
    fixtures = {case.name: case for case in (*BORROW_CASES, *REPLACE_CASES, *VIEW_CASES)}
    out = {}
    for name in ("arena_vec_transitive_err", "arena_std_parsers_transitive_err",
                 "arena_vec_transitive_ok", "cell_view_free_err",
                 "arena_vec_nested_view_join_e130", "arena_cell_nested_view_join_e134",
                 "arena_vec_nested_static_view_after_reset_ok", "arena_vec_helper_return_loop_e130",
                 "replacement_restore_vec", "map_get_or_put_ptr_inval_e130"):
        case = fixtures[name]
        ok = case.expected == "pass"
        codes = () if ok else (case.expected.removeprefix("err:"),) * case.min_count
        if name == "cell_view_free_err":
            # Shadow reports the Cell bindings and typed pointer as well as the calls.
            codes += ("E134",) * 4
            # Both pointer and captured-closure reads retain the stored view.
            codes += ("E130", "E130")
        elif name == "arena_cell_nested_view_join_e134":
            # The Cell binding has its own finding. The read follows the Arena reset.
            codes += ("E134", "E130")
        out[name] = (case.code, ok, codes)
    return out


CASES = {
    **matrix_cases(),
    "arena_forwarded_reset": ('''import std/mem
import std/vec
clear(a *mem.Arena): a.reset()
change(x *mem.Arena): clear(x)
main() uses alloc:
 a=mem.arena_new(256)
 v=vec.from([a.dup("abc") ?? ""])
 s=v.as_slice()
 change(&a)
 _=s[0].len
''', False, ("E130",)),
    "arena_other_reset": ('''import std/mem
import std/vec
clear(b,a *mem.Arena): a.reset()
main() uses alloc:
 a=mem.arena_new(256)
 v=vec.from([a.dup("abc") ?? ""])
 s=v.as_slice()
 b=mem.arena_new(256)
 clear(&a,&b)
 _=s[0].len
''', True, ()),
    "arena_after_clear": ('''import std/mem
import std/vec
main() uses alloc:
 a=mem.arena_new(256)
 v=vec.new<str>()
 v.push(a.dup("hi") ?? "")
 p=&v
 p.clear()
 p.push("fixed")
 a.reset()
 _=p.get(0).len
''', True, ()),
    "arena_slice_store_sibling": ('''import std/mem
import std/vec
save(dst []str, value str): dst[0]=value
main() uses alloc:
 a=mem.arena_new(256)
 v=vec.from(["a","b"])
 s=v.as_slice()
 save(v.as_slice()[1..],a.dup("hi") ?? "")
 a.reset()
 _=s[1].len
''', False, ("E130",)),
    "borrowed_copy_live": ('''import std/str
import std/vec
main() uses alloc:
 owner=str.buf_from("abc")
 v=vec.from([owner.as_str()])
 item=v.get(0)
 ptr=&v
 ptr.close()
 _=item.len
 _=owner.as_str().len
 owner.close()
''', True, ()),
    "borrowed_table_closed": ('''import std/str
import std/vec
main() uses alloc:
 owner=str.buf_from("abc")
 v=vec.from([owner.as_str()])
 item=v.as_slice()
 ptr=&v
 ptr.close()
 _=item[0].len
 _=owner.as_str().len
 owner.close()
''', False, ("E130",)),
    "nested_bytes_live": ('''import std/vec
main() uses alloc:
 inner=vec.new<byte>()
 inner.push(65)
 outer=vec.new<[]byte>()
 outer.push(inner.as_slice())
 view=outer.get(0)
 outer.close()
 _=view[0]
 inner.close()
''', True, ()),
    "temporary_cell_container": ('''import std/cell
import std/vec
main() uses alloc: _=vec.new<cell.Cell<str>>().len
''', False, ("E134",)),
    "arena_reader_live": ('''import std/mem
import std/multipart
import std/json
f() uses alloc:
 a=mem.arena_new(256)
 s=a.dup("--b\\r\\nContent-Disposition: form-data; name=\\"x\\"\\r\\n\\r\\nhi\\r\\n--b--") ?? ""
 r=multipart.reader(s, "multipart/form-data; boundary=b") !_: return
 p=r.next() !_: return
 if x=p: _=x.data.len
 it=json.obj_iter(a.dup("{\\"key\\":1}") ?? "")
 if pair=it.next(): _=pair.0.len
 a.close()
''', True, ()),
    "arena_reset_generations": ('''import std/mem
main() uses alloc:
 a=mem.arena_new(128)
 old=a.dup("old") ?? ""
 a.reset()
 fresh=a.dup("fresh") ?? ""
 a.reset()
 _=old.len
 _=fresh.len
''', False, ("E130", "E130")),
    "arena_closure_call": ('''import std/mem
main() uses alloc:
 a=mem.arena_new(128)
 view=a.dup("old") ?? ""
 read=|| view[0]
 a.reset()
 _=read()
''', False, ("E130",)),
    "arena_while_payload": ('''import std/mem
make(a *mem.Arena) str uses alloc:
 while s=a.dup("abc"): return s
 ""
main() uses alloc:
 a=mem.arena_new(128)
 s=make(&a)
 a.reset()
 _=s.len
''', False, ("E130",)),
    "arena_vec_slice_alias": ('''import std/mem
import std/vec
main() uses alloc:
 a=mem.arena_new(128)
 v=vec.from(["first","second"])
 s=v.as_slice()
 alias=s
 alias[1]=a.dup("hi") ?? ""
 s[0]="static"
 a.reset()
 _=v[1].len
''', False, ("E130",)),
    "arena_vec_copy": ('''import std/mem
import std/vec
main() uses alloc:
 a=mem.arena_new(128)
 v=vec.filled<str>(2, a.dup("hi") ?? "")
 copy=vec.from(v.as_const_slice())
 v.clear()
 a.reset()
 _=copy.get(0).len
''', False, ("E130",)),
    "copied_static_descriptors": ('''import std/vec
make() Vec<str> uses alloc:
 source=vec.from(["abc"])
 table=source.as_slice()
 vec.from(table)
''', False, ()),
    "copied_local_table": ('''import std/vec
main() uses alloc:
 a=["abc"]
 v=vec.from(a[:])
 a[0]="xyz"
 _=v.get(0).len
''', False, ()),
    "copied_scalar_table": ('''import std/vec
make() Vec<uint> uses alloc:
 a=[1,2]
 vec.from(a[:])
''', True, ()),
    "copied_pointer_payload": ('''import std/vec
struct Row: p const *uint
make() Vec<Row> uses alloc:
 n uint=1
 rows=vec.new<Row>()
 rows.push(Row{&n})
 vec.from(rows.as_slice())
''', False, ("E122",)),
    "cell_container_control": ('''import std/cell
import std/vec
main() uses alloc:
 c=cell.new(vec.new<uint>())
 c.set(vec.new<uint>())
''', True, ()),
    "nested_cell_view": ('''import std/cell
struct W: c cell.Cell<?str>
f(w W) { _=w.c.get() }
''', False, ("E134",)),
    "sync_cell_view": ('''import std/cell
f(c cell.SyncCell<str>) { _=c }
''', False, ("E134",)),
    "arena_indexed_clear": ('''import std/vec
import std/mem
struct Items: v Vec<str>
main() uses alloc:
 a=mem.arena_new(256)
 items=[Items{vec.from(["static"])}, Items{vec.from([a.dup("hi") ?? ""])}]
 items[0].v.clear()
 a.reset()
 _=items[1].v.get(0).len
''', False, ("E130",)),
    "arena_nested_table_write": ('''import std/vec
import std/mem
main() uses alloc:
 a=mem.arena_new(256)
 inner=vec.from(["static"])
 outer=vec.new<[]str>()
 outer.push(inner.as_slice())
 view=outer.as_slice()[0]
 view[0]=a.dup("hi") ?? ""
 a.reset()
 _=inner[0].len
''', False, ("E130",)),
    "table_generation": ('''import std/vec
main() uses alloc:
 v=vec.new<str>()
 v.push("a")
 s=v.as_slice()
 v.clear()
 v.push("b")
 _=s[0].len
''', False, ("E130",)),
    "nested_table_closed": ('''import std/vec
main() uses alloc:
 inner=vec.from(["a"])
 outer=vec.new<[]str>()
 outer.push(inner.as_slice())
 view=outer.get(0)
 inner.close()
 _=view[0].len
''', False, ("E130",)),
    "nested_table_live": ('''import std/vec
main() uses alloc:
 inner=vec.from(["a"])
 outer=vec.new<[]str>()
 outer.push(inner.as_slice())
 view=outer[0]
 outer.close()
 _=view[0].len
''', True, ()),
    "nested_table_escape": ('''import std/vec
make() []str uses alloc:
 inner=vec.from(["fixed"])
 outer=vec.new<[]str>()
 outer.push(inner.as_slice())
 outer.get(0)
''', False, ("E122",)),
    "arena_helper_store": ('''import std/mem
import std/vec
struct Row: name str
append(rows *Vec<Row>, a *mem.Arena) uses alloc:
 if s=a.dup("abc"): rows.push(Row{s})
forward(rows *Vec<Row>, a *mem.Arena) uses alloc: append(rows,a)
main() uses alloc:
 a=mem.arena_new(128)
 rows=vec.new<Row>()
 forward(&rows,&a)
 name=rows.get(0).name
 a.reset()
 _=name.len
''', False, ("E130",)),
    "arena_vec_field_copy": ('''import std/mem
import std/vec
struct Row: name str
main() uses alloc:
 a=mem.arena_new(128)
 rows=vec.from([Row{a.dup("abc") ?? ""}])
 name=rows.as_slice()[0].name
 a.close()
 _=name.len
''', False, ("E130",)),
    "arena_vec_byte_write": ('''import std/mem
import std/vec
main() uses alloc:
 a=mem.arena_new(128)
 if s=a.dup("abc"):
  v=vec.new<[]byte>()
  v.push(trust { s as []byte })
  x=v.as_slice()
  a.reset()
  x[0][0]=42
''', False, ("E130",)),
    "arena_vec_byte_copy": ('''import std/mem
import std/vec
main() uses alloc:
 a=mem.arena_new(128)
 if s=a.dup("abc"):
  v=vec.from([s as const []byte])
  if x=v.pop():
   a.reset()
   _=x[0]
''', False, ("E130",)),
    "arena_if_bound_helper_return": ('''import std/mem
struct NameView: label str, bytes const []byte
struct Row: id uint, inner NameView
make_row(ar *mem.Arena) ?Row uses alloc:
 if s=ar.dup("helper"): Row{id=1 inner=NameView{label=s bytes=s as const []byte}} else: none
f() uint uses alloc:
 ar=mem.arena_new(64)
 if r=make_row(&ar):
  ar.reset()
  r.inner.bytes[0] as uint
 else: 0
''', False, ("E130",)),
    "arena_elif_bound_helper_return": ('''import std/mem
struct NameView: label str, bytes const []byte
struct Row: id uint, inner NameView
make_row(ar *mem.Arena, choose bool) ?Row uses alloc:
 if choose:
  return none
 elif s=ar.dup("helper"):
  return Row{id=1 inner=NameView{label=s bytes=s as const []byte}}
 none
f() uint uses alloc:
 ar=mem.arena_new(64)
 if r=make_row(&ar,true):
  ar.reset()
  r.inner.bytes[0] as uint
 else: 0
''', False, ("E130",)),
}


# Keep the mirrored span check independent of whether the ordinary checker reports the same location.
EXPECTED_SPANS = {
    "cell_view_free_err": [(4, 23, 4, 23, 4, 23), (4, 25, 4, 25, 4, 25), (4, 119, 4, 91, 4, 104),
                           (5, 24, 5, 24, 5, 24), (5, 26, 5, 26, 5, 26), (5, 49, 5, 49, 5, 49),
                           (5, 145, 5, 106, 5, 130), (6, 14, 6, 14, 6, 14), (6, 16, 6, 16, 6, 16)],
    "arena_cell_nested_view_join_e134": [(8, 3, 8, 3, 8, 3), (8, 5, 8, 5, 8, 5), (12, 10, 10, 9, 11, 3)],
    "map_get_or_put_ptr_inval_e130": [(2, 83, 2, 49, 2, 69)],
    "arena_forwarded_reset": [(10, 4, 7, 14, 9, 2)],
    "arena_slice_store_sibling": [(10, 4, 8, 25, 9, 2)],
    "borrowed_table_closed": [(9, 4, 6, 7, 8, 2)],
    "temporary_cell_container": [(3, 22, 3, 22, 3, 22)],
    "arena_indexed_clear": [(9, 4, 6, 54, 8, 2)],
    "arena_nested_table_write": [(11, 4, 9, 10, 10, 2)],
    "table_generation": [(8, 4, 5, 4, 6, 2)],
    "nested_table_closed": [(8, 4, 5, 13, 7, 2)],
    "arena_helper_store": [(13, 4, 10, 16, 12, 2)],
    "arena_vec_slice_alias": [(11, 4, 8, 11, 10, 2)],
    "arena_vec_copy": [(9, 4, 5, 23, 8, 2)],
    "arena_reset_generations": [(8, 4, 4, 6, 5, 2), (9, 4, 6, 8, 7, 2)],
    "arena_closure_call": [(7, 4, 4, 7, 6, 2)],
    "arena_vec_nested_view_join_e130": [(14, 2, 10, 8, 13, 2)],
    "arena_vec_helper_return_loop_e130": [(17, 2, 14, 17, 16, 2)],
}


def check_spans(name, findings):
    if name in EXPECTED_SPANS:
        spans = sorted(tuple(row[key][coord] for key in ("primary", "origin", "invalidation")
                             for coord in ("line", "col")) for row in findings)
        assert spans == EXPECTED_SPANS[name], (name, spans)
    if name in ("arena_vec_transitive_err", "arena_std_parsers_transitive_err"):
        for row in findings:
            assert row["origin"]["col"] < row["invalidation"]["col"] < row["primary"]["col"], (name, row)
