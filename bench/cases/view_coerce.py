"""Proposal D1 implicit zero-cost view coercions (`Buf -> str`, `Vec<T> -> const []T`, `Buf == str`)."""

from . import ALL_RT_INTERP_PROFILES, Case

_HDR = "import std/str\nimport std/vec\n"

CASES = [
    Case(
        "d1_view_coerce_runtime", "temporal", "run", "pass",
        _HDR + """struct ViewBox: text str, nums const []uint
struct Wrap: b str.Buf, v vec.Vec<uint>
Wrap.close() uses alloc { b.close(); v.close() }
take_str(s str) uint: s.len
take_bytes(bs const []byte) uint: bs.len
take_opt(o ?str) uint: if s = o: s.len else: 0
take_slice<T>(xs const []T) uint: xs.len
from_ptr(b const *str.Buf) str: b
from_wrap(w const *Wrap) str: w.b
from_vec_ptr(v const *vec.Vec<uint>) const []uint: v
make_buf() str.Buf uses alloc: str.buf_from("temp")
make_vec() vec.Vec<uint> uses alloc { v = vec.new<uint>(); v.push(10); v.push(20); v }
main() uses alloc:
 b = str.buf_from("hello")
 v = vec.new<uint>(); v.push(1); v.push(2); v.push(3)
 s str = b
 bs const []byte = b
 xs const []uint = v
 assert(s == "hello" && bs.len == 5 && xs.len == 3 && xs[2] == 3)
 assert(take_str(b) == 5 && take_bytes(b) == 5 && take_opt(b) == 5)
 assert(take_str(&b) == 5 && take_slice(v) == 3 && take_slice(&v) == 3)
 assert(take_str(make_buf()) == 4 && take_slice(make_vec()) == 2)
 assert(from_ptr(&b) == "hello" && from_vec_ptr(&v).len == 3)
 w = Wrap{str.buf_from("inside") make_vec()}
 assert(from_wrap(&w) == "inside")
 box = ViewBox{b v}
 assert(box.text == "hello" && box.nums[1] == 2)
 arr str[2] = [b, "world"]
 assert(arr[0] == "hello" && arr[1] == "world")
 p str = if true: b else: "alt"
 q str = match 1 { 1: b, _: "alt" }
 assert(p == "hello" && q == "hello")
 c = b as str
 assert(c == "hello" && (v as const []uint).len == 3)
 b2 = str.buf_from("hello")
 assert(b == "hello" && "hello" == b && b != "world" && b == b2 && !(b != b2))
 assert(make_buf() == "temp" && "temp" == make_buf() && make_buf() != "other")
 assert((b in "no", "hello") && ("hello" in "no", b) && (make_buf() in "no", "temp"))
 assert((make_buf() in "temp", make_buf()) && !(make_buf() in "a", "b"))
 lines = 0
 for ln in str.lines(str.buf_from("a\\nb\\nc")): lines += ln.len
 assert(lines == 3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    # E122: dangling return of coerced local or temporary Buf/Vec
    Case("d1_ret_local_buf_e122", "temporal", "check", "err:E122",
         _HDR + "f() str uses alloc { b = str.buf_from(\"hi\"); b }\n", selfhost_strict=True),
    Case("d1_ret_local_buf_explicit_e122", "temporal", "check", "err:E122",
         _HDR + "f() str uses alloc { b = str.buf_from(\"hi\"); return b }\n", selfhost_strict=True),
    Case("d1_ret_local_vec_e122", "temporal", "check", "err:E122",
         _HDR + "f() const []uint uses alloc { v = vec.new<uint>(); v.push(1); v }\n", selfhost_strict=True),
    Case("d1_ret_temp_buf_e122", "temporal", "check", "err:E122",
         _HDR + "f() str uses alloc: str.buf_from(\"hi\")\n", selfhost_strict=True),
    Case("d1_ret_cast_local_buf_e122", "temporal", "check", "err:E122",
         _HDR + "f() str uses alloc { b = str.buf_from(\"hi\"); b as str }\n", selfhost_strict=True),
    Case("d1_keep_temp_buf_var_e122", "temporal", "check", "err:E122",
         _HDR + "f() uint uses alloc { s str = str.buf_from(\"hi\"); s.len }\n", selfhost_strict=True),
    Case("d1_keep_temp_vec_var_e122", "temporal", "check", "err:E122",
         _HDR + "mk() vec.Vec<uint> uses alloc: vec.new<uint>()\nf() uint uses alloc { xs const []uint = mk(); xs.len }\n", selfhost_strict=True),
    Case("d1_keep_temp_buf_struct_e122", "temporal", "check", "err:E122",
         _HDR + "struct Box: s str\nf() uint uses alloc { b = Box{str.buf_from(\"hi\")}; b.s.len }\n", selfhost_strict=True),
    Case("d1_keep_temp_buf_array_e122", "temporal", "check", "err:E122",
         _HDR + "f() uint uses alloc { a str[1] = [str.buf_from(\"hi\")]; a[0].len }\n", selfhost_strict=True),
    Case("d1_keep_temp_buf_global_e122", "temporal", "check", "err:E122",
         _HDR + "mut g = \"\"\nsave(s str) uses state: g = s\nf() uses alloc state: save(str.buf_from(\"hi\"))\n", selfhost_strict=True),
    Case("d1_ret_if_local_buf_e122", "temporal", "check", "err:E122",
         _HDR + "f(c bool) str uses alloc { b = str.buf_from(\"hi\"); if c: b else: \"no\" }\n", selfhost_strict=True),
    # E130: owner mutated or closed while coerced view is live
    Case("d1_buf_mut_while_view_live_e130", "temporal", "check", "err:E130",
         _HDR + "f() uint uses alloc { b = str.buf_from(\"hi\"); s str = b; b.push(\"!\"); s.len }\n", selfhost_strict=True),
    Case("d1_buf_close_while_view_live_e130", "temporal", "check", "err:E130",
         _HDR + "f() uint uses alloc { b = str.buf_from(\"hi\"); s str = b; b.close(); s.len }\n", selfhost_strict=True),
    Case("d1_vec_mut_while_view_live_e130", "temporal", "check", "err:E130",
         _HDR + "f() uint uses alloc { v = vec.new<uint>(); xs const []uint = v; v.push(1); xs.len }\n", selfhost_strict=True),
    Case("d1_vec_close_while_view_live_e130", "temporal", "check", "err:E130",
         _HDR + "f() uint uses alloc { v = vec.new<uint>(); xs const []uint = v; v.close(); xs.len }\n", selfhost_strict=True),
    Case("d1_if_arm_local_buf_e130", "temporal", "check", "err:E130",
         _HDR + "f(c bool) uint uses alloc { s str = if c { b = str.buf_from(\"hi\"); b } else: \"no\"; s.len }\n", selfhost_strict=True),
    Case("d1_if_else_arm_local_buf_e130", "temporal", "check", "err:E130",
         _HDR + "f(c bool) uint uses alloc { s str = if c: \"no\" else { b = str.buf_from(\"hi\"); b }; s.len }\n", selfhost_strict=True),
    Case("d1_match_arm_local_buf_e130", "temporal", "check", "err:E130",
         _HDR + "f(n uint) uint uses alloc { s str = match n { 0 { b = str.buf_from(\"hi\"); b }, _: \"no\" }; s.len }\n", selfhost_strict=True),
    Case("d1_match_second_arm_local_buf_e130", "temporal", "check", "err:E130",
         _HDR + "f(n uint) uint uses alloc { s str = match n { 0: \"no\", _ { b = str.buf_from(\"hi\"); b } }; s.len }\n", selfhost_strict=True),
    Case("d1_struct_field_buf_mut_e130", "temporal", "check", "err:E130",
         _HDR + "struct Box: s str\nf() uint uses alloc { b = str.buf_from(\"hi\"); x = Box{b}; b.push(\"!\"); x.s.len }\n", selfhost_strict=True),
    Case("d1_array_elem_buf_mut_e130", "temporal", "check", "err:E130",
         _HDR + "f() uint uses alloc { b = str.buf_from(\"hi\"); a str[1] = [b]; b.push(\"!\"); a[0].len }\n", selfhost_strict=True),
    Case("d1_cast_buf_mut_e130", "temporal", "check", "err:E130",
         _HDR + "f() uint uses alloc { b = str.buf_from(\"hi\"); s = b as str; b.push(\"!\"); s.len }\n", selfhost_strict=True),
    Case("d1_fn_forward_buf_mut_e130", "temporal", "check", "err:E130",
         _HDR + "id(s str) str: s\nf() uint uses alloc { b = str.buf_from(\"hi\"); s = id(b); b.push(\"!\"); s.len }\n", selfhost_strict=True),
    # E132: aliasing XOR mutability with coerced view
    Case("d1_alias_mut_and_view_buf_e132", "temporal", "check", "err:E132",
         _HDR + "mix(b *str.Buf, s str) uint uses alloc { b.push(\"!\"); s.len }\nf() uint uses alloc { b = str.buf_from(\"hi\"); mix(&b, b) }\n", selfhost_strict=True),
    Case("d1_alias_mut_and_view_vec_e132", "temporal", "check", "err:E132",
         _HDR + "mix(v *vec.Vec<uint>, xs const []uint) uint uses alloc { v.push(1); xs.len }\nf() uint uses alloc { v = vec.new<uint>(); mix(&v, v) }\n", selfhost_strict=True),
    # E116: reject mutable slice coercion and tuple unpack of owner into view
    Case("d1_vec_to_mut_slice_e116", "temporal", "check", "err:E116",
         _HDR + "f() uses alloc { v = vec.new<uint>(); xs []uint = v; _ = xs }\n", selfhost_strict=True),
    Case("d1_buf_to_mut_bytes_e116", "temporal", "check", "err:E116",
         _HDR + "f() uses alloc { b = str.buf_from(\"hi\"); bs bytes = b; _ = bs }\n", selfhost_strict=True),
    Case("d1_unpack_owner_into_view_e116", "temporal", "check", "err:E116",
         _HDR + "mk() (str.Buf, uint) uses alloc: (str.buf_from(\"hi\"), 1)\nf() uint uses alloc { s = \"\"; n = 0; s, n = mk(); s.len + n }\n", selfhost_strict=True),
    # Buf.take() / Vec.take() safety: invalidate live borrows, preserve element borrows, reject const/temp receivers
    Case("take_buf_invalidates_view_e130", "temporal", "check", "err:E130",
         _HDR + "f() uint uses alloc { b = str.buf_from(\"hi\"); s = b.as_str(); b2 = b.take(); s.len + b2.len }\n", selfhost_strict=True),
    Case("take_vec_invalidates_view_e130", "temporal", "check", "err:E130",
         _HDR + "f() uint uses alloc { v = vec.from([1, 2]); s = v.as_slice(); v2 = v.take(); s.len + v2.len }\n", selfhost_strict=True),
    Case("take_vec_str_preserves_escape_e122", "temporal", "check", "err:E122",
         _HDR + "f() vec.Vec<str> uses alloc { b = str.buf_from(\"x\"); v = vec.new<str>(); v.push(b.as_str()); v.take() }\n", selfhost_strict=True),
    Case("take_vec_str_preserves_uaf_e130", "temporal", "check", "err:E130",
         _HDR + "f() uint uses alloc { b = str.buf_from(\"x\"); v = vec.new<str>(); v.push(b.as_str()); v2 = v.take(); b.push(\"!\"); v2[0].len }\n", selfhost_strict=True),
    Case("take_buf_const_recv_e114", "temporal", "check", "err:E114",
         _HDR + "f(b const *str.Buf) str.Buf: b.take()\n", selfhost_strict=True),
    Case("take_vec_const_recv_e114", "temporal", "check", "err:E114",
         _HDR + "f(v const *vec.Vec<uint>) vec.Vec<uint>: v.take()\n", selfhost_strict=True),
    Case("take_buf_temp_recv_e123", "temporal", "check", "err:E123",
         _HDR + "f() str.Buf uses alloc: str.buf_from(\"x\").take()\n", selfhost_strict=True),
    Case("take_vec_temp_recv_e123", "temporal", "check", "err:E123",
         _HDR + "f() vec.Vec<uint> uses alloc: vec.from([1, 2]).take()\n", selfhost_strict=True),
]
