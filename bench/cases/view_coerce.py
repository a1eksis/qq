"""Proposal D1 implicit zero-cost view coercions (`Buf -> str`, `Vec<T> -> const []T`, `Buf == str`)."""

from . import ALL_RT_INTERP_PROFILES, ALL_RT_PROFILES, Case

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
         _HDR + "f() str uses alloc: str.buf_from(\"hi\")\n", must_contain=("return the owner",), selfhost_strict=True),
    Case("d1_ret_cast_local_buf_e122", "temporal", "check", "err:E122",
         _HDR + "f() str uses alloc { b = str.buf_from(\"hi\"); b as str }\n", selfhost_strict=True),
    Case("d1_keep_temp_buf_var_e122", "temporal", "check", "err:E122",
         _HDR + "f() uint uses alloc { s str = str.buf_from(\"hi\"); s.len }\n", must_contain=("bind the owner first",), selfhost_strict=True),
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
    # E116: reject unsupported view conversions
    Case("d1_writer_slice_e116", "temporal", "check", "err:E116",
         "import std/bytes\nf(w bytes.Writer) uint uses alloc { s str = w[..3]; s.len }\n",
         must_contain=("cannot slice value of type",), selfhost_strict=True),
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
    # f-string Buf interpolation, const []byte format views, PushFStr aliasing, and indirect temp-owner views
    Case(
        "d1_fstr_buf_and_bytes_runtime", "temporal", "run", "pass",
        _HDR + """take_bytes(bs const []byte) uint: bs.len
take_bytes_opt(bs const []byte) ?uint: bs.len
maybe_tag(ok bool) str!bad { if !ok: fail bad; "ok" }
early_bytes(ok bool) uint!bad uses alloc { big = str.repeat("B", 300); take_bytes(f"{big}:{maybe_tag(ok)?}") }
main() uses alloc:
 b = str.buf_from("world")
 s = f"hi {b}"
 assert(s == "hi world" && b == "world")
 assert(f"{str.to_lower("ABC")}-{str.to_upper("xy")}" == "abc-XY")
 b.push(f" {str.to_lower("Z")}")
 assert(b == "world z")
 big = str.repeat("A", 300)
 assert(take_bytes(f"v={b}") == 9 && take_bytes(f"v={big}") == 302)
 assert((take_bytes_opt(f"v={big}") ?? 0) == 302)
 assert((early_bytes(true) catch { _: 0 }) == 303 && (early_bytes(false) catch { _: 7 }) == 7)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case("d1_fstr_closed_buf_e123", "temporal", "check", "err:E123",
         _HDR + "f() str.Buf uses alloc { b = str.buf_from(\"x\"); b.close(); f\"{b}\" }\n", selfhost_strict=True),
    Case("d1_fstr_moved_buf_e123", "temporal", "check", "err:E123",
         _HDR + "take(b str.Buf) uses alloc: b.close()\nf() str.Buf uses alloc { b = str.buf_from(\"x\"); take(b); f\"{b}\" }\n", selfhost_strict=True),
    Case("d1_push_self_buf_e132", "temporal", "check", "err:E132",
         _HDR + "f() uses alloc { b = str.buf_from(\"x\"); b.push(b) }\n", selfhost_strict=True),
    Case("d1_push_fstr_nested_mut_e132", "temporal", "check", "err:E132",
         _HDR + "grow(b *str.Buf) str uses alloc { b.push(\"!\"); \"ok\" }\nf() uses alloc { b = str.buf_from(\"x\"); b.push(f\"{b}|{grow(&b)}|{b}\") }\n", selfhost_strict=True),
    Case("d1_fstr_const_bytes_ret_e116", "temporal", "check", "err:E116",
         _HDR + "keep(bs const []byte) const []byte: bs\nf() uint uses alloc { b = str.buf_from(\"x\"); keep(f\"a={b}\").len }\n", selfhost_strict=True),
    Case("d1_fstr_const_bytes_store_e122", "temporal", "check", "err:E122",
         _HDR + "struct Box: bs const []byte\nBox.save(x const []byte): bs = x\nf() uint uses alloc { b = str.buf_from(\"x\"); bx = Box{\"\"}; bx.save(f\"a={b}\"); bx.bs.len }\n", selfhost_strict=True),
    Case("d1_fstr_const_bytes_iface_e116", "temporal", "check", "err:E116",
         _HDR + "iface Counter: count(bs const []byte) uint\nstruct C: n uint\nC.count(bs const []byte) uint: bs.len\nf() uint uses alloc { b = str.buf_from(\"x\"); c = C{0}; iv Counter = &c; iv.count(f\"a={b}\") }\n", selfhost_strict=True),
    Case("d1_iface_save_temp_buf_e122", "temporal", "check", "err:E122",
         _HDR + "iface Sink: save(s str)\nstruct S: s str\nS.save(x str): s = x\nf() uint uses alloc { s = S{\"\"}; iv Sink = &s; iv.save(str.buf_from(\"tmp\")); s.s.len }\n", selfhost_strict=True),
    Case("d1_iface_save_temp_vec_e122", "temporal", "check", "err:E122",
         _HDR + "iface Sink: save(xs const []uint)\nstruct S: xs const []uint\nS.save(v const []uint): xs = v\nmk() vec.Vec<uint> uses alloc: vec.from([1, 2])\nf() uint uses alloc { s = S{[]}; iv Sink = &s; iv.save(mk()); s.xs.len }\n", selfhost_strict=True),
    Case("d1_iface_ret_temp_buf_e122", "temporal", "check", "err:E122",
         _HDR + "iface Id: id(s str) str\nstruct I: n uint\nI.id(s str) str: s\nf() uint uses alloc { i = I{0}; iv Id = &i; r = iv.id(str.buf_from(\"tmp\")); r.len }\n", selfhost_strict=True),
    Case("d1_iface_save_temp_as_str_e122", "temporal", "check", "err:E122",
         _HDR + "iface Sink: save(s str)\nstruct S: s str\nS.save(x str): s = x\nf() uint uses alloc { s = S{\"\"}; iv Sink = &s; iv.save(str.buf_from(\"tmp\").as_str()); s.s.len }\n", selfhost_strict=True),
    Case("d1_closure_ret_temp_buf_e122", "temporal", "check", "err:E122",
         _HDR + "f() uint uses alloc { cl Fn(str) str = |s str| { s }; r = cl(str.buf_from(\"tmp\")); r.len }\n", selfhost_strict=True),
    Case("d1_closure_store_temp_buf_e122", "temporal", "check", "err:E122",
         _HDR + "f() uint uses alloc { saved = \"\"; cl Fn(*str, str) void = |p *str, s str| { *p = s }; cl(&saved, str.buf_from(\"tmp\")); saved.len }\n", selfhost_strict=True),
    Case("d1_fnptr_ret_temp_buf_e122", "temporal", "check", "err:E122",
         _HDR + "id(s str) str: s\nrun(fp fn(str) str) uint uses alloc { r = fp(str.buf_from(\"tmp\")); r.len }\nf() uint uses alloc: run(id)\n", selfhost_strict=True),
    Case("d1_fnptr_store_temp_buf_e122", "temporal", "check", "err:E122",
         _HDR + "put(p *str, s str): *p = s\nrun(fp fn(*str, str) void, p *str) uses alloc: fp(p, str.buf_from(\"tmp\"))\nf() uint uses alloc { saved = \"\"; run(put, &saved); saved.len }\n", selfhost_strict=True),
    # Vec/Map into_iter draining owned elements while keeping borrowed-element soundness
    Case(
        "f032_into_iter_drain_runtime", "temporal", "run", "pass",
        "import std/map\n" + _HDR + """struct Item: v str.Buf
drain_vec(raw vec.Vec<Item>) vec.Vec<Item> uses alloc:
 out = vec.new<Item>()
 for x in raw.into_iter(): out.push(x)
 out
drain_map(raw map.Map<uint, str.Buf>) vec.Vec<str.Buf> uses alloc:
 out = vec.new<str.Buf>()
 for _, v in raw.into_iter(): out.push(v)
 out
main() uses alloc:
 raw = vec.new<Item>()
 raw.push(Item{str.buf_from("a")}); raw.push(Item{str.buf_from("bb")})
 got = drain_vec(raw)
 assert(got.len == 2 && got[0].v == "a" && got[1].v == "bb")
 m = map.new<uint, str.Buf>()
 m.set(1, str.buf_from("x")); m.set(2, str.buf_from("yy"))
 mv = drain_map(m)
 assert(mv.len == 2 && mv[0].len + mv[1].len == 3)
 m2 = map.new<uint, str.Buf>(); m2.set(7, str.buf_from("drop"))
 it = m2.into_iter(); drop_val(&it.next())
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case("f032_vec_str_into_iter_ret_e122", "temporal", "check", "err:E122",
         _HDR + "f() str uses alloc { b = str.buf_from(\"hi\"); v = vec.new<str>(); v.push(b.as_str()); for s in v.into_iter() { return s }; \"\" }\n", selfhost_strict=True),
    Case("f032_map_str_into_iter_ret_e122", "temporal", "check", "err:E122",
         "import std/map\n" + _HDR + "f() str uses alloc { b = str.buf_from(\"hi\"); m = map.new<uint, str>(); m.set(1, b.as_str()); for _, s in m.into_iter() { return s }; \"\" }\n", selfhost_strict=True),
    Case("f032_vec_str_into_iter_uaf_e130", "temporal", "check", "err:E130",
         _HDR + "first(v vec.Vec<str>) ?str uses alloc { it = v.into_iter(); it.next() }\n", selfhost_strict=True),
    # fn -> Fn non-capturing closure coercion with full effect and safety parity
    Case(
        "f035_fn_to_closure_runtime", "temporal", "run", "pass",
        _HDR + """_cmp_buf(a, b const *str.Buf) int: str.cmp(*a, *b)
_id<T>(x T) T: x
_inc(x uint) uint: x + 1
_add(a uint, b uint = 1) uint: a + b
_sum(s const []uint) uint { t = 0; for x in s { t += x }; t }
_apply<T>(x T, f Fn(T) T) T: f(x)
_apply2(f Fn(uint, uint) uint) uint: f(2, 3)
_apply_slice(f Fn([]uint) uint) uint { a uint[2] = [3, 4]; f(a[..]) }
_apply_cmp(f Fn(str, str) int) int: f("a", "b")
_opt_call(f ?Fn(uint) uint) uint: if g = f: g(4) else: 0
main() uses alloc:
 ks = vec.new<str.Buf>()
 ks.push(str.buf_from("c")); ks.push(str.buf_from("a")); ks.push(str.buf_from("b"))
 ks.sort_by(_cmp_buf)
 assert(ks[0] == "a" && ks[1] == "b" && ks[2] == "c")
 assert(_apply(7, _id<uint>) == 7 && _apply2(_add) == 5 && _apply_slice(_sum) == 7)
 assert(_apply_cmp(str.cmp) < 0 && _opt_call(_id<uint>) == 4)
 k uint = 10
 cl Fn(uint) uint = if false: _inc else: |x| x + k
 assert(cl(3) == 13)
 cl2 Fn(uint) uint = if true { _id<uint> } else: |x| x + k
 assert(cl2(3) == 3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case("f035_fn_to_closure_eff_e105", "temporal", "check", "err:E105",
         _HDR + "_mk(s str) uint uses alloc { b = str.buf_from(s); b.len }\nrun(f Fn(str) uint) uint: f(\"hi\")\nf() uint: run(_mk)\n",
         must_contain=("closure performs undeclared effect(s): alloc", ":3:34: note: calling 'str.buf_from' requires alloc"), selfhost_strict=True),
    Case("f035_fn_to_closure_drop_eff_e105", "temporal", "check", "err:E105",
         _HDR + "_drop(b str.Buf) uint: b.len\nrun(f Fn(str.Buf) uint) uint uses alloc: f(str.buf_from(\"a\"))\nf() uint uses alloc: run(_drop)\n",
         must_contain=("closure performs undeclared effect(s): alloc", ":3:7: note: implicit cleanup calling 'str.Buf.close' requires alloc"), selfhost_strict=True),
    Case("fn_to_closure_declared_e105", "temporal", "check", "err:E105",
         "read() uint uses state: 42\nrun(f Fn() uint) uint: f()\nbad() uint: run(read)\n",
         must_contain=("closure performs undeclared effect(s): state", ":1:1: note: function signature requires state"), selfhost_strict=True),
    Case("f035_fn_to_closure_ret_temp_e122", "temporal", "check", "err:E122",
         _HDR + "_id(s str) str: s\nf() uint uses alloc { cl Fn(str) str = _id; r = cl(str.buf_from(\"tmp\")); r.len }\n", selfhost_strict=True),
    Case("f035_fn_to_closure_store_local_e122", "temporal", "check", "err:E122",
         _HDR + "_put(p *str, s str): *p = s\nf() str uses alloc { out = \"\"; cl Fn(*str, str) = _put; b = str.buf_from(\"tmp\"); cl(&out, b.as_str()); out }\n", selfhost_strict=True),
    Case("f035_fn_to_closure_store_temp_e122", "temporal", "check", "err:E122",
         _HDR + "_put(p *str, s str): *p = s\nf() uint uses alloc { out = \"\"; cl Fn(*str, str) = _put; cl(&out, str.buf_from(\"tmp\")); out.len }\n", selfhost_strict=True),
    Case("f035_fn_to_owned_fn_e116", "temporal", "check", "err:E116",
         "_inc(x uint) uint: x + 1\ntake(f OwnedFn(uint) uint) uint uses alloc: f(2)\nf() uint uses alloc: take(_inc)\n", selfhost_strict=True),
    Case("f035_fn_to_closure_fallible_e116", "temporal", "check", "err:E116",
         "_may(x uint) uint!bad { if x == 0: fail bad; x }\nrun(f Fn(uint) uint) uint: f(1)\nf() uint: run(_may)\n",
         must_contain=(":3:15: error[E116]: cannot convert fallible function '_may' to 'Fn(uint) uint' (handle errors in a wrapper)",),
         must_not_contain_re=r"(?s)error\[E116\].*error\[E116\]", selfhost_strict=True),
    Case("callback_conversion_context", "temporal", "check", "err:E116",
         """_may<T>(x T) T!bad { if x==0: fail bad; x }
run(f Fn(uint) uint) uint: f(1)
ptr(f fn(uint) uint) uint: f(1)
own(f OwnedFn(uint) uint) uint uses alloc: f(1)
bad(ok bool) uses alloc:
 _=run(_may<uint>)
 _=ptr(_may<uint>)
 _=own(_may<uint>)
 f Fn(uint) uint=if ok { _may<uint> } else: |x| x
 _=f(1)
""", min_count=4, must_contain=("function '_may' to 'Fn(uint) uint'", "function '_may' to 'fn(uint) uint'",
                                     "function '_may' to 'OwnedFn(uint) uint'"),
         must_not_contain_re=r"type mismatch|\$u64", selfhost_strict=True),
    Case("interface_method_context", "temporal", "check", "err:E116",
         """iface Rate: weight(x uint) uint
struct Box<T>: n T
Box<T>.weight(x T) uint: 1
apply(r Rate) uint: r.weight(1)
bad():
 b=Box<str>{"hi"}
 _=apply(&b)
 item=Box<uint>{3}
 _=apply(item)
""", min_count=2, must_contain=("method 'Box<str>.weight' parameter 1 has type 'str', 'Rate' expects 'uint'",
                                     "cannot coerce 'Box<uint>' to interface 'Rate' (pass '&item' for a '*Box<uint>')"), selfhost_strict=True),
    Case("f035_fn_to_closure_default_arity_e116", "temporal", "check", "err:E116",
         "_add(a uint, b uint = 1) uint: a + b\nrun(f Fn(uint) uint) uint: f(1)\nf() uint: run(_add)\n", selfhost_strict=True),
    # Map<K, V> rejects unsupported key types at the caller site with OwnedStrMap hint
    Case("f037_map_buf_key_e116", "temporal", "check", "err:E116",
         "import std/map\nimport std/str\nmain() uses alloc { m = map.new<Buf, uint>(); m.set(str.buf_from(\"a\"), 1) }\n",
         must_contain=("OwnedStrMap",), selfhost_strict=True),
    Case("f037_map_struct_key_e116", "temporal", "check", "err:E116",
         "import std/map\nstruct Pt: x, y uint\nmain() uses alloc { m = map.with_cap<Pt, uint>(4); _ = m }\n",
         must_contain=("not supported", "OwnedStrMap"), selfhost_strict=True),
    # for-in on owning Vec element suggests .iter_ref() and .into_iter()
    Case("f038_for_owning_vec_hint_e123", "temporal", "check", "err:E123",
         _HDR + "f() uses alloc { xs Vec<Buf> = [str.buf_from(\"a\")]; for x in xs { _ = x } }\n",
         must_contain=(".iter_ref()", ".into_iter()"), selfhost_strict=True),
    # OwnedStrMap.into_iter / into_entries / clone and Map.get_or_put soundness & runtime
    Case("f039_owned_map_str_into_iter_escape_e122", "temporal", "check", "err:E122",
         "import std/owned_map\n" + _HDR + "f() str uses alloc { b = str.buf_from(\"hi\"); m = owned_map.new<str>(); m.set(\"k\", b.as_str()); for _, s in m.into_iter() { return s }; \"\" }\n",
         selfhost_strict=True),
    Case("f039_owned_map_clone_view_inval_e130", "temporal", "check", "err:E130",
         "import std/owned_map\n" + _HDR + "f() uses alloc { b = str.buf_from(\"hi\"); m = owned_map.new<str>(); m.set(\"k\", b.as_str()); c = m.clone(); b.push(\"!\"); _ = c.get(\"k\") }\n",
         selfhost_strict=True),
    Case("f039_map_get_or_put_ptr_inval_e130", "temporal", "check", "err:E130",
         "import std/map\nf() uses alloc { m = map.new<uint, uint>(); p = m.get_or_put(1, 2); m.set(2, 3); *p = 9 }\n",
         selfhost_strict=True),
    # Read-only captured views stay valid across sort_by/closure calls, while mutating captures still emit E130/E132
    Case(
        "f059_sort_by_readonly_view_runtime", "temporal", "run", "pass",
        _HDR + """struct Row: off, len uint
_cmp_row(a, b const *Row, pool str) int:
 sa = pool[a.off..a.off + a.len]
 sb = pool[b.off..b.off + b.len]
 str.cmp(sa, sb)
_apply_ro(s str, f Fn() int) int: if s.len > 0: f() else: 0
main() uses alloc:
 pool = str.buf_from("ba")
 rows = vec.new<Row>()
 rows.push(Row{off: 0, len: 1}); rows.push(Row{off: 1, len: 1})
 kp = pool.as_str()
 rows.sort_by(|a, b| _cmp_row(a, b, kp))
 assert(rows[0].off == 1 && rows[1].off == 0 && kp == "ba")
 cmp = |a const *Row, b const *Row| _cmp_row(a, b, kp)
 rows.sort_by(cmp)
 assert(kp.len == 2 && _apply_ro(kp, || if kp.len == 2: 1 else: 0) == 1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case("f059_sort_by_mut_capture_e130", "temporal", "check", "err:E130",
         _HDR + """f() int uses alloc:
 pool = str.buf_from("ba"); kp = pool.as_str()
 xs = vec.new<int>(); xs.push(2); xs.push(1)
 xs.sort_by(|a, b| { pool.clear(); if *a < *b: -1 else: 1 })
 if kp.len > 0: 0 else: 1
""", selfhost_strict=True),
    Case("f059_sort_by_mut_ptr_capture_e130", "temporal", "check", "err:E130",
         _HDR + """f() int uses alloc:
 pool = str.buf_from("ba"); p = &pool; kp = pool.as_str()
 xs = vec.new<int>(); xs.push(2); xs.push(1)
 xs.sort_by(|a, b| { p.clear(); if *a < *b: -1 else: 1 })
 if kp.len > 0: 0 else: 1
""", selfhost_strict=True),
    Case("f059_sort_by_bound_mut_closure_e130", "temporal", "check", "err:E130",
         _HDR + """f() int uses alloc:
 pool = str.buf_from("ba"); kp = pool.as_str()
 xs = vec.new<int>(); xs.push(2); xs.push(1)
 cmp = |a const *int, b const *int| { pool.clear(); if *a < *b: -1 else: 1 }
 xs.sort_by(cmp)
 if kp.len > 0: 0 else: 1
""", selfhost_strict=True),
    Case("f059_sort_by_rebind_owner_e130", "temporal", "check", "err:E130",
         """import std/vec
struct S: a int[2]
f() int uses alloc:
 s = S{a: [1, 2]}; p = &s.a[0]
 xs = vec.new<int>(); xs.push(2); xs.push(1)
 xs.sort_by(|a, b| { s = S{a: [3, 4]}; if *a < *b: -1 else: 1 })
 *p
""", selfhost_strict=True),
    Case("f059_sort_by_arena_reset_e130", "temporal", "check", "err:E130",
         "import std/mem\n" + _HDR + """f() int uses alloc:
 ar = mem.arena_new(64); s = ar.dup("hi") ?? ""
 xs = vec.new<int>(); xs.push(2); xs.push(1)
 xs.sort_by(|a, b| { ar.reset(); if *a < *b: -1 else: 1 })
 if s.len > 0: 0 else: 1
""", selfhost_strict=True),
    Case("f059_closure_mut_alias_same_call_e132", "temporal", "check", "err:E132",
         _HDR + """_apply(s str, f Fn() int) int: if s.len > 0: f() else: 0
f() int uses alloc:
 pool = str.buf_from("ba"); kp = pool.as_str()
 _apply(kp, || { pool.clear(); 1 })
""", selfhost_strict=True),
    # Contextual E010/E016 parser hints + multi-tag inline !a|b { ... } block
    Case("f060_match_colon_in_brace_e010", "cap", "check", "err:E010",
         "import std/vec\nf(xs *vec.Vec<int>):\n xs.sort_by(|a, b| {\n  match *a < *b:\n   true: -1\n   false: 1\n })\n",
         must_contain=("found ':'", "indented ':' blocks are not allowed inside '{ ... }'"), selfhost_strict=True),
    Case("f060_if_colon_indent_in_brace_e016", "cap", "check", "err:E016",
         "f(x int) int:\n g = || {\n  if x > 0:\n   return 1\n  0\n }\n g()\n",
         must_contain=("expected indented block", "indented ':' blocks are not allowed inside '{ ... }'"),
         selfhost_strict=True),
    Case("f060_catch_arm_indent_in_brace_e016", "cap", "check", "err:E016",
         "g() uint!a|b: fail a\nf() uint:\n g() catch {\n  a:\n   1\n  _: 0\n }\n",
         must_contain=("expected indented block", "indented ':' blocks are not allowed inside '{ ... }'"),
         allow_extra=("E010",), selfhost_strict=True),
    Case("f060_multiline_expr_newline_e010", "cap", "check", "err:E010",
         "f() uint:\n x = 1 +\n  2\n x\n",
         must_contain=("found newline", "wrap multi-line expressions in '( ... )'"), selfhost_strict=True),
    Case("f060_else_colon_in_brace_e010", "cap", "check", "err:E010",
         "import std/vec\nf(xs *vec.Vec<int>):\n xs.sort_by(|a, b| {\n  x = 0\n  else: 1\n })\n",
         must_contain=("found 'else'", "if c { ... } else { ... }"), selfhost_strict=True),
    Case(
        "f060_inline_multi_tag_brace_runtime", "cap", "run", "pass",
        """_fail(k uint) uint!open|read: if k == 0: fail open elif k == 1: fail read else: 7
_pick(n uint, b bool=false, x ?uint=none) uint: if b: 2 else: n
main():
 x = _fail(0) !open|read {
  y = 40
  y + 2
 }
 z = _fail(2) !open|read {
  return
 }
 a = false; b = true
 assert(x == 42 && z == 7 && _pick(1 !a|b 9) == 2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    # Non-escaping closure capturing locals in callbacks (e.g. json.obj_each)
    Case(
        "f058_obj_each_local_capture_runtime", "temporal", "run", "pass",
        """import std/json
import std/str
_parse_store(line str) int:
 raw_ts = ""
 json.obj_each(line, |k, v| {
  if k == "ts": raw_ts = v
  true
 })
 raw_ts.len as int
_run_buf(b *str.Buf) int: _parse_store(b.as_str())
main() uses alloc:
 use b = str.buf_from("{\\"ts\\":\\"42\\"}")
 assert(_run_buf(&b) == 4)
 raw = ""
 json.obj_each(b.as_str(), |k, v| {
  if k == "ts": raw = v
  true
 })
 assert(raw == "\\"42\\"")
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case("f058_obj_each_mut_after_e130", "temporal", "check", "err:E130",
         """import std/json
import std/str
f() uint uses alloc:
 use b = str.buf_from("{\\"ts\\":\\"42\\"}")
 raw = ""
 json.obj_each(b.as_str(), |k, v| { if k == "ts": raw = v; true })
 b.push("x")
 raw.len
""", selfhost_strict=True),
    Case("f058_obj_each_ret_capture_e122", "temporal", "check", "err:E122",
         """import std/json
import std/str
bad() str uses alloc:
 use b = str.buf_from("{\\"ts\\":\\"42\\"}")
 raw = ""
 json.obj_each(b.as_str(), |k, v| { if k == "ts": raw = v; true })
 raw
""", selfhost_strict=True),
    Case("f058_obj_each_out_param_e122", "temporal", "check", "err:E122",
         """import std/json
import std/str
bad(out *str) uses alloc:
 use b = str.buf_from("{\\"ts\\":\\"42\\"}")
 json.obj_each(b.as_str(), |k, v| { if k == "ts": *out = v; true })
""", selfhost_strict=True),
    Case("f058_obj_each_param_cb_e122", "temporal", "check", "err:E122",
         """import std/json
import std/str
bad(cb Fn(str, str) bool) uses alloc:
 use b = str.buf_from("{\\"ts\\":\\"42\\"}")
 json.obj_each(b.as_str(), cb)
""", selfhost_strict=True),
    Case("f058_obj_each_global_cap_e122", "temporal", "check", "err:E122",
         """import std/json
import std/str
mut G str = ""
bad() uses alloc state:
 p = &G
 use b = str.buf_from("{\\"ts\\":\\"42\\"}")
 json.obj_each(b.as_str(), |k, v| { if k == "ts": *p = v; true })
""", selfhost_strict=True),
    Case("f058_obj_each_self_field_e122", "temporal", "check", "err:E122",
         """import std/json
import std/str
struct Holder: saved str
Holder.load() uses alloc:
 use b = str.buf_from("{\\"ts\\":\\"42\\"}")
 json.obj_each(b.as_str(), |k, v| { if k == "ts": self.saved = v; true })
""", selfhost_strict=True),
    Case("f058_closure_2hop_local_escape_e122", "temporal", "check", "err:E122",
         """import std/str
_inner(s str, cb Fn(str) bool): _ = cb(s)
_outer(cb Fn(str) bool) uses alloc:
 use b = str.buf_from("hello")
 _inner(b.as_str(), cb)
main() uses alloc:
 saved = ""
 _outer(|s| { saved = s; true })
 assert(saved.len == 5)
""", selfhost_strict=True),
    Case("f058_obj_each_bound_cb_mut_e130", "temporal", "check", "err:E130",
         """import std/json
import std/str
f() uint uses alloc:
 use b = str.buf_from("{\\"ts\\":\\"42\\"}")
 raw = ""
 cb Fn(str, str) bool = |k, v| { if k == "ts": raw = v; true }
 json.obj_each(b.as_str(), cb)
 b.push("x")
 raw.len
""", selfhost_strict=True),
    Case("f058_obj_each_nested_cb_mut_e130", "temporal", "check", "err:E130",
         """import std/json
import std/str
_wrap(line str, f Fn(str) bool):
 json.obj_each(line, |k, v| { if k == "ts": _ = f(v); true })
f() uint uses alloc:
 use b = str.buf_from("{\\"ts\\":\\"42\\"}")
 raw = ""
 _wrap(b.as_str(), |v| { raw = v; true })
 b.push("x")
 raw.len
""", selfhost_strict=True),
    # Deref borrow-owner precision
    Case("deref_param_inherited_for_e130", "temporal", "check", "err:E130",
         _HDR + """_f(vs *vec.Vec<str>, b const *str.Buf) uint uses alloc:
 vs.push(b.as_str())
 p = &(*vs)[0]
 for i..64: vs.push("y")
 (*p).len
""", selfhost_strict=True),
    Case("deref_param_q_alias_e130", "temporal", "check", "err:E130",
         _HDR + """_f(vs *vec.Vec<str>, b const *str.Buf) uint uses alloc:
 vs.push(b.as_str())
 q = vs
 p = &(*q)[0]
 vs.push("y")
 (*p).len
""", selfhost_strict=True),
    Case("deref_param_cond_rebind_e130", "temporal", "check", "err:E130",
         _HDR + """_f(vs *vec.Vec<str>, cond bool) uint uses alloc:
 loc = vec.new<str>(); loc.push("a")
 q = vs
 if cond: q = &loc
 p = &(*q)[0]
 vs.push("y")
 (*p).len
""", selfhost_strict=True),
    Case("deref_local_rebind_ok", "temporal", "check", "pass",
         "_f() uint:\n x = 1; y = 2; q = &x; p = &(*q); q = &y; *p\n",
         selfhost_strict=True),
    # LockGuard.as_mut() nested field and free-fn mutation
    Case("f022_lockguard_nested_and_freefn_runtime", "temporal", "run", "pass",
         """import std/par
import std/owned_map
struct State: m owned_map.OwnedStrMap<uint>, n uint
_inc(s *State): s.n += 1
main() uses alloc sync:
 lk = par.shared_lock(State{m = owned_map.new<uint>() n = 0})
 g = lk.lock()
 g.as_mut().m.set("a", 1)
 _inc(g.as_mut())
 st = g.as_mut()
 st.m.set("b", 2)
 _inc(st)
 assert(st.n == 2 && st.m.len() == 2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("f022_lockguard_sibling_inval_e130", "temporal", "check", "err:E130",
         """import std/par
import std/str
struct State: b str.Buf
f() uint uses alloc sync:
 lk = par.shared_lock(State{b = str.buf_from("hi")})
 g = lk.lock()
 s = g.as_mut().b.as_str()
 g.as_mut().b.push("!")
 s.len
""", selfhost_strict=True),
    # Sorting mutable slices of borrowed views
    Case("f066_sort_str_views_runtime", "temporal", "run", "pass",
         "import std/sort\n" + _HDR + """struct Box: vs vec.Vec<str>
main() uses alloc:
 a = str.buf_from("b"); b = str.buf_from("a")
 views = vec.new<str>()
 views.push(a.as_str()); views.push(b.as_str())
 sort.sort_str(views[..])
 assert(views[0] == "a" && views[1] == "b")
 s = views[..]
 sort.sort_str(s)
 vp = &views
 sort.sort_str((*vp)[..])
 box = Box{vs = vec.new<str>()}
 box.vs.push(a.as_str()); box.vs.push(b.as_str())
 bp = &box
 sort.sort_str(bp.vs[..])
 assert(box.vs[0] == "a")
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("f066_sort_str_elem_ptr_e130", "temporal", "check", "err:E130",
         "import std/sort\n" + _HDR + """f() uint uses alloc:
 a = str.buf_from("b"); b = str.buf_from("a")
 views = vec.new<str>(); views.push(a.as_str()); views.push(b.as_str())
 p = &views[0]
 sort.sort_str(views[..])
 (*p).len
""", selfhost_strict=True),
    Case("f066_sort_str_backing_mut_e130", "temporal", "check", "err:E130",
         "import std/sort\n" + _HDR + """f() uint uses alloc:
 a = str.buf_from("b"); b = str.buf_from("a")
 views = vec.new<str>(); views.push(a.as_str()); views.push(b.as_str())
 sort.sort_str(views[..])
 a.push("!")
 views[0].len
""", selfhost_strict=True),
    # Disjoint self fields across method receiver and sliced buffer view
    Case("f069_disjoint_self_field_runtime", "temporal", "run", "pass",
         """import std/str
struct EvalState: out str.Buf, base str.Buf
EvalState.append_base(off, n uint) uses alloc: out.push(base.as_str()[off..off + n])
main() uses alloc:
 st = EvalState{out = str.buf_new() base = str.buf_from("hello")}
 st.append_base(1, 3)
 assert(st.out.as_str() == "ell")
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("f069_same_self_field_e132", "temporal", "check", "err:E132",
         """import std/str
struct EvalState: out str.Buf, base str.Buf
EvalState.append_self(off, n uint) uses alloc: out.push(out.as_str()[off..off + n])
""", selfhost_strict=True),
    # Box<T> ownership, const-match readonly payloads, view invalidation, Send boundary
    Case("f052_box_recursive_runtime", "temporal", "run", "pass",
         """import std/box
struct BinOp: left Expr, right Expr
enum Expr:
 Lit(int)
 Add(box.Box<BinOp>)
eval(e const *Expr) int:
 match e:
  .Lit(n): n
  .Add(op): { b = op.as_ref(); eval(&b.left) + eval(&b.right) }
inc(e const *Expr) Expr uses alloc:
 match e:
  .Lit(n): Expr.Lit(n + 1)
  .Add(op): { b = op.as_ref(); Expr.Add(box.new(BinOp{inc(&b.left) inc(&b.right)})) }
main() uses alloc:
 t = Expr.Add(box.new(BinOp{Expr.Lit(10) Expr.Lit(32)}))
 t2 = inc(&t)
 assert(eval(&t) == 42 && eval(&t2) == 44)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("f052_box_par_send_runtime", "temporal", "run", "pass",
         """import std/box
import std/par
worker(b box.Box<int>) int uses alloc: b.get() + 1
main() uses alloc sync panic:
 h = par.go(worker, box.new(41 as int)) !_: trap()
 assert(h.join() == 42)
""", profiles=ALL_RT_PROFILES, selfhost_strict=True),
    Case("f052_box_const_as_mut_e114", "temporal", "check", "err:E114",
         "import std/box\nf(b const *box.Box<int>) *int: b.as_mut()\n", selfhost_strict=True),
    Case("f052_box_const_set_e114", "temporal", "check", "err:E114",
         "import std/box\nf(b const *box.Box<int>): b.set(1)\n", selfhost_strict=True),
    Case("f052_box_const_take_e114", "temporal", "check", "err:E114",
         "import std/box\nf(b const *box.Box<int>) int uses alloc: b.take()\n", selfhost_strict=True),
    Case("f052_box_const_close_e114", "temporal", "check", "err:E114",
         "import std/box\nf(b const *box.Box<int>) uses alloc: b.close()\n", selfhost_strict=True),
    Case("f052_box_get_owning_e116", "temporal", "check", "err:E116",
         "import std/box\n" + _HDR + "f(b const *box.Box<str.Buf>) str.Buf: b.get()\n", selfhost_strict=True),
    Case("f052_box_no_empty_e105", "temporal", "check", "err:E105",
         "import std/box\nf() box.Box<int>: box.Box<int>{}\n", allow_extra=("E133",), selfhost_strict=True),
    Case("f052_box_no_eq_e116", "temporal", "check", "err:E116",
         "import std/box\nf(a, b const *box.Box<int>) bool: *a == *b\n", selfhost_strict=True),
    Case("f052_box_str_ret_e122", "temporal", "check", "err:E122",
         "import std/box\n" + _HDR + "f() box.Box<str> uses alloc { s = str.buf_from(\"hi\"); box.new(s.as_str()) }\n", selfhost_strict=True),
    Case("f052_box_str_inval_e130", "temporal", "check", "err:E130",
         "import std/box\n" + _HDR + "f() uint uses alloc { s = str.buf_from(\"hi\"); b = box.new(s.as_str()); s.push(\"!\"); b.get().len }\n", selfhost_strict=True),
    Case("f052_box_take_str_ret_e122", "temporal", "check", "err:E122",
         "import std/box\n" + _HDR + "f() str uses alloc { s = str.buf_from(\"hi\"); b = box.new(s.as_str()); b.take() }\n", selfhost_strict=True),
    Case("f052_box_take_str_inval_e130", "temporal", "check", "err:E130",
         "import std/box\n" + _HDR + "f() uint uses alloc { s = str.buf_from(\"hi\"); b = box.new(s.as_str()); v = b.take(); s.push(\"!\"); v.len }\n", selfhost_strict=True),
    Case("f052_box_replace_str_inval_e130", "temporal", "check", "err:E130",
         "import std/box\n" + _HDR + "f() uint uses alloc { s = str.buf_from(\"hi\"); b = box.new(s.as_str()); old = b.replace(\"ok\"); s.push(\"!\"); old.len }\n", selfhost_strict=True),
    Case("f052_box_ref_after_close_e130", "temporal", "check", "err:E130",
         "import std/box\nf() int uses alloc { b = box.new(1 as int); p = b.as_ref(); b.close(); *p }\n", selfhost_strict=True),
    Case("f052_box_ref_after_take_e130", "temporal", "check", "err:E130",
         "import std/box\nf() int uses alloc { b = box.new(1 as int); p = b.as_ref(); _ = b.take(); *p }\n", selfhost_strict=True),
    Case("f052_box_par_nonsend_e134", "temporal", "check", "err:E134",
         "import std/box\nimport std/par\nw(b box.Box<str>) uint uses alloc: b.get().len\nf(s str) uint uses alloc sync panic { h = par.go(w, box.new(s)) !_: trap(); h.join() }\n", selfhost_strict=True),
    Case("f052_const_enum_box_as_mut_e114", "temporal", "check", "err:E114",
         "import std/box\nenum E: A(box.Box<int>), B\nf(e const *E) { match e { .A(b): *b.as_mut() = 1, .B: return } }\n", selfhost_strict=True),
    Case("f052_const_enum_box_take_e114", "temporal", "check", "err:E114",
         "import std/box\nenum E: A(box.Box<int>), B\nf(e const *E) uses alloc { match e { .A(b): _ = b.take(), .B: return } }\n", selfhost_strict=True),
    Case("f052_const_enum_box_addrof_e114", "temporal", "check", "err:E114",
         "import std/box\nenum E: A(box.Box<int>), B\nf(e const *E) { match e { .A(b): { p = &b; _ = *p.as_ref() }, .B: return } }\n", selfhost_strict=True),
    Case("f052_const_enum_mixed_ptr_e114", "temporal", "check", "err:E114",
         "import std/box\nstruct M: b box.Box<int>, p *int\nenum E: A(M), B\nf(e const *E) { match e { .A(m): { q = m.p; *q = 1 }, .B: return } }\n", selfhost_strict=True),
    Case("f052_const_enum_raw_ptr_e114", "temporal", "check", "err:E114",
         "enum E: Raw(*int), B\nf(e const *E) { match e { .Raw(p): _ = *p, .B: return } }\n", selfhost_strict=True),
    # Error tag binding `as e` in catch/! handlers + actionable E108 hint on `!e:`
    Case("f043_catch_tag_bind_runtime", "temporal", "run", "pass",
         """import std/str
boom(k uint) uint!bad_a|bad_b|bad_c:
 if k == 0: fail bad_a
 if k == 1: fail bad_b
 if k == 2: fail bad_c
 9
pick(k uint) str:
 _ = boom(k) !bad_a|bad_b as e: return e !_ as e: return e
 "ok"
pick_blk(k uint) str:
 _ = boom(k) catch { bad_a as e: return e, _ as e: return e }
 "ok"
pick_one(k uint) str:
 _ = boom(k) catch _ as e: return e
 "ok"
main() uses alloc:
 assert(pick(0) == "bad_a" && pick(1) == "bad_b" && pick(2) == "bad_c" && pick(3) == "ok")
 assert(pick_blk(0) == "bad_a" && pick_blk(1) == "bad_b" && pick_blk(2) == "bad_c")
 assert(pick_one(1) == "bad_b" && pick_one(2) == "bad_c")
 s = f"err={boom(1) !bad_a|bad_b as e: e.len !_ as e: e.len}"
 assert(s.as_str() == "err=5")
 _ = boom(0) !_ as e:
  cl Fn() uint = || e.len
  assert(cl() == 5 && f"failed with {e}".as_str() == "failed with bad_a")
  return
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("f043_catch_filter_hint_e108", "cap", "check", "err:E108",
         "import std/str\nboom() uint!bad_a|bad_b: fail bad_a\nmain() uses io alloc:\n _ = boom() !e:\n  puts(f\"failed with {e}\")\n  return\n",
         must_contain=("!_ as e:", "filters error tag 'e'"), selfhost_strict=True),
    # Indented ':' in braced closures, 'is none', and disjoint nested calls
    Case("f080_colon_indent_in_brace_closure_e010", "cap", "check", "err:E010",
         """import std/vec
main() uses alloc:
 xs = vec.new<uint>(); xs.push(2); xs.push(1)
 xs.sort_by(|a const *uint, b const *uint| {
  for k..1:
   s = *a
   if s < *b:
    return -1
  return 0
 })
""", must_contain=("indented ':' blocks are not allowed inside '{ ... }'",),
         must_not_contain_re=r"\bE108\b", selfhost_strict=True),
    Case("f080_inline_colon_in_brace_closure_runtime", "cap", "run", "pass",
         """import std/vec
main() uses alloc:
 xs = vec.new<uint>(); xs.push(3); xs.push(1); xs.push(2)
 xs.sort_by(|a const *uint, b const *uint| {
  s = 0
  for i..2: s += i
  if *a < *b: return -1
  if *a > *b: return 1
  return 0
 })
 assert(xs[0] == 1 && xs[1] == 2 && xs[2] == 3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("f082_is_none_hint_e010", "cap", "check", "err:E010",
         """f(x ?uint) uint:
 if x is none: return 1
 if x is not none: return 2
 0
""", min_count=2, must_contain=("use '== none' or '!= none' instead of 'is none'",),
         must_not_contain_re=r"expected ':' or '\{'", selfhost_strict=True),
    Case("f069_disjoint_nested_call_runtime", "temporal", "run", "pass",
         _HDR + """struct Cell: off, len uint
struct Table: pool str.Buf, cells vec.Vec<uint>, rows vec.Vec<Cell>
Table.add_str(s str) uint uses alloc:
 off = self.pool.len
 self.pool.push(s)
 return off
Table.push_cell(s str) Cell uses alloc:
 off = self.pool.len
 self.pool.push(s)
 Cell{off = off len = s.len}
Table.record(s str) uses alloc:
 self.cells.push(self.add_str(s))
 rows.push(push_cell(s))
_add_via_ptr(p *Table, src *str.Buf) uses alloc:
 p.cells.push(p.add_str("ptr"))
 p.rows.push(p.push_cell(src.as_str()))
main() uses alloc:
 t = Table{pool = str.buf_new() cells = vec.new<uint>() rows = vec.new<Cell>()}
 t.cells.push(t.add_str("hello"))
 t.rows.push(t.push_cell("world"))
 t.record("!")
 b = str.buf_from("buf")
 _add_via_ptr(&t, &b)
 assert(t.cells.len == 3 && t.rows.len == 3 && t.pool.as_str() == "helloworld!!ptrbuf")
 assert(t.cells[0] == 0 && t.cells[1] == 10 && t.rows[2].off == 15 && t.rows[2].len == 3)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("f069_same_field_nested_call_e132", "temporal", "check", "err:E132",
         _HDR + """struct Table: pool str.Buf, cells vec.Vec<uint>
Table.mutate_cells() uint uses alloc { self.cells.push(99); 1 }
Table.replace_whole() uint uses alloc { *self = Table{pool = str.buf_new() cells = vec.new<uint>()}; 1 }
Table.close_cells() uint uses alloc { self.cells.close(); 1 }
f1() uses alloc { t = Table{pool = str.buf_new() cells = vec.new<uint>()}; t.cells.push(t.mutate_cells()) }
f2(p *Table) uses alloc: p.cells.push(p.mutate_cells())
f3() uses alloc { t = Table{pool = str.buf_new() cells = vec.new<uint>()}; t.cells.push(t.replace_whole()) }
f4() uses alloc { t = Table{pool = str.buf_new() cells = vec.new<uint>()}; t.cells.push(t.close_cells()) }
""", min_count=4, allow_extra=("E123",), selfhost_strict=True),
]
