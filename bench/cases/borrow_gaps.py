"""Regression cases for nested drop globals, self-field aliasing, param-holder borrows, and temp-view out-params."""

from . import ALL_RT_INTERP_PROFILES, Case

CASES: list[Case] = [
    # Gap 1: Nested synthetic drop global-mutation propagation.
    Case("nested_drop_glob_err", "temporal", "check", "err:E130", """import std/vec
mut G = vec.new<uint>()
struct Inner: x uint
Inner.close() uses alloc state: for i..200: G.push(i)
struct Outer: i Inner
helper() uses alloc state { o = Outer{i=Inner{x=1}}; _ = o.i.x }
main() uses io alloc state { G.push(42); s = G[..]; helper(); print_u(s[0]) }
""", selfhost_strict=True),

    # Gap 2: Assignment replacement drop global-mutation check.
    Case("assign_replace_drop_glob_err", "temporal", "check", "err:E130", """import std/vec
mut G = vec.new<uint>()
struct Bomb: x uint
Bomb.close() uses alloc state: for i..200: G.push(i)
main() uses io alloc state { G.push(42); b = Bomb{x=1}; s = G[..]; b = Bomb{x=2}; print_u(s[0]) }
""", selfhost_strict=True),

    # Gap 3: self + self.field transitive holder aliasing.
    Case("self_field_holder_alias_err", "temporal", "check", "err:E132", """import std/vec
struct Box: v vec.Vec<uint>
struct Holder: p const *uint
make_h(v const *vec.Vec<uint>) Holder: Holder{p=&(*v)[0]}
boom(h const *Holder, b *Box) uint uses alloc { for i..200: b.v.push(i); *h.p }
Box.trigger() uint uses alloc { h = make_h(&v); boom(&h, self) }
main() uses io alloc { use b = Box{v=vec.new<uint>()}; b.v.push(42); print_u(b.trigger()) }
""", selfhost_strict=True),

    # Gap 4: Closure / direct param-holder transitive aliasing (Vec and owning wrapper).
    Case("param_holder_closure_alias_err", "temporal", "check", "err:E132", """import std/vec
struct Holder: p const *uint
make_h(v const *vec.Vec<uint>) Holder: Holder{p=&(*v)[0]}
apply(f Fn() uint, v *vec.Vec<uint>) uint uses alloc { for i..200: v.push(i); f() }
run_boom(v *vec.Vec<uint>) uint uses alloc { h = make_h(v); f = || *h.p; apply(f, v) }
main() uses io alloc { use v = vec.new<uint>(); v.push(42); print_u(run_boom(&v)) }
""", selfhost_strict=True),

    Case("param_holder_direct_alias_err", "temporal", "check", "err:E132", """import std/vec
import std/str
struct Holder: p const *uint
struct SView: s str
make_v(v const *vec.Vec<uint>) Holder: Holder{p=&(*v)[0]}
make_b(b const *str.Buf) SView: SView{s=b.as_str()}
boom_v(h const *Holder, v *vec.Vec<uint>) uint uses alloc { for i..200: v.push(i); *h.p }
boom_b(h const *SView, b *str.Buf) uint uses alloc { for i..200: b.push("x"); h.s.len }
run_v(v *vec.Vec<uint>) uint uses alloc { h = make_v(v); boom_v(&h, v) }
run_b(b *str.Buf) uint uses alloc { h = make_b(b); boom_b(&h, b) }
""", min_count=2, selfhost_strict=True),

    Case("param_holder_mut_after_err", "temporal", "check", "err:E130", """import std/vec
struct Holder: p const *uint
make_v(v const *vec.Vec<uint>) Holder: Holder{p=&(*v)[0]}
run_v(v *vec.Vec<uint>) uint uses alloc { h = make_v(v); for i..200: v.push(i); *h.p }
""", selfhost_strict=True),

    # Gap 5: Out-param pointer store escaping inner scope or temporary owner.
    Case("out_param_escape_block_err", "temporal", "check", "err:E130", """import std/vec
struct H: p const *uint
set_p(h *H, p const *uint): h.p = p
main() uses io alloc:
 x uint = 1; h = H{p=&x}
 if true { use v = vec.new<uint>(); v.push(999); set_p(&h, &v[0]) }
 print_u(*h.p)
""", selfhost_strict=True),

    Case("out_param_temp_view_err", "temporal", "check", "err:E122", """import std/vec
import std/str
struct HP: p const *uint
struct HS: s const []uint
struct HB: s str
set_p(h *HP, p const *uint): h.p = p
set_s(h *HS, s const []uint): h.s = s
set_b(h *HB, s str): h.s = s
mk_v() vec.Vec<uint> uses alloc { v = vec.new<uint>(); v.push(999); v }
mk_b() str.Buf uses alloc: str.buf_from("hello")
f1() uses alloc { x uint = 1; h = HP{p=&x}; set_p(&h, &mk_v()[0]); _ = *h.p }
f2() uses alloc { a = [1]; h = HS{s=a[..]}; set_s(&h, mk_v()[..]); _ = h.s[0] }
f3() uses alloc { h = HB{s="ok"}; set_b(&h, mk_b().as_str()); _ = h.s.len }
f4() uses alloc { a = [1]; h = HS{s=a[..]}; h.s = mk_v()[..]; _ = h.s[0] }
""", min_count=4, selfhost_strict=True),

    Case("retaining_call_origin_reordered", "temporal", "check", "err:E122", """remember(x []str,y bytes): x[0]=y as str
run(dst []str):
 local byte[4]
 remember(
  y=local[..]
  x=dst[..])
""",
         must_contain=(":4:2: error[E122]: cannot store reference to local stack variable "
                       "into dereferenced parameter (dangling pointer)",
                       ":5:5: note: reference to local data comes from here"),
         selfhost_strict=True),

    Case("retaining_call_origin_positional", "temporal", "check", "err:E122", """keep(dst **uint,x *uint): *dst=x
f(dst **uint):
 n=1
 keep(
  dst,
  &n)
""",
         must_contain=(":4:2: error[E122]: cannot store reference to local stack variable "
                       "into dereferenced parameter (dangling pointer)",
                       ":6:3: note: reference to local data comes from here"),
         selfhost_strict=True),

    Case("retaining_call_origin_repeated_source", "temporal", "check", "err:E122", """remember(dst1,dst2 []str,x bytes) { dst1[0]=x as str; dst2[0]=x as str }
run(first,second []str):
 a byte[4]
 remember(
  dst1=first[..]
  dst2=second[..]
  x=a[..])
""",
         must_contain=(":7:5: note: reference to local data comes from here",),
         selfhost_strict=True),

    Case("retaining_call_origin_local_destination", "temporal", "check", "err:E122", """remember(dst1,dst2 []str,x,y bytes) { dst1[0]=x as str; dst2[0]=y as str }
run(out []str):
 a byte[4]
 b byte[4]
 local str[1]
 remember(
  dst1=out[..]
  dst2=local[..]
  x=a[..]
  y=b[..])
""",
         must_contain=(":9:5: note: reference to local data comes from here",),
         selfhost_strict=True),

    Case("retaining_call_origin_method_argument", "temporal", "check", "err:E122", """struct Record: p ?*uint
Record.remember(p *uint): self.p=p
run(dst *Record):
 local=1
 dst.remember(
  &local)
""",
         must_contain=(":6:3: note: reference to local data comes from here",),
         selfhost_strict=True),

    Case("retaining_call_origin_method_receiver", "temporal", "check", "err:E122", """struct Record: n uint
Record.remember(dst **uint): *dst=&n
run(dst **uint):
 local=Record{n=1}
 (local
  ).remember(dst)
""",
         must_contain=(":5:3: note: reference to local data comes from here",),
         selfhost_strict=True),

    Case("retaining_call_origin_ambiguous", "temporal", "check", "err:E122", """remember(dst1,dst2 []str,x,y bytes) { dst1[0]=x as str; dst2[0]=y as str }
run(first,second []str):
 a byte[4]
 b byte[4]
 remember(
  dst1=first[..]
  dst2=second[..]
  x=a[..]
  y=b[..])
""",
         must_not_contain_re=r"reference to local data comes from here|(?s:error\[E122\].*error\[E122\])",
         selfhost_strict=True),

    Case("retaining_call_origin_ambiguous_method", "temporal", "check", "err:E122", """struct Record: p ?*uint
Record.remember(dst **uint, x *uint, y *uint) { self.p=x; *dst=y }
run(h *Record,dst **uint):
 n=1
 m=2
 h.remember(
  dst=dst
  x=&n
  y=&m)
""",
         must_not_contain_re=r"reference to local data comes from here|(?s:error\[E122\].*error\[E122\])",
         selfhost_strict=True),

    Case("retaining_call_origin_ambiguous_loop", "temporal", "check", "err:E122", """remember(dst1,dst2 []str,x,y bytes) { dst1[0]=x as str; dst2[0]=y as str }
run(first,second []str, backing bytes):
 a byte[4]
 b byte[4]
 b_view = backing
 for i..2:
  remember(
   dst1=first[..]
   dst2=second[..]
   x=a[..]
   y=b_view)
  b_view=b[..]
""",
         must_not_contain_re=r"reference to local data comes from here|(?s:error\[E122\].*error\[E122\])",
         allow_extra=("E132",), selfhost_strict=True),

    Case("retaining_call_origin_ambiguous_defer", "temporal", "check", "err:E122", """keep(a,b **uint,x,y *uint) { *a=x; *b=y }
run(first,second **uint, backing *uint, fast bool):
 n=1
 m=2
 y_view=backing
 defer:
  keep(
   a=first
   b=second
   x=&n
   y=y_view)
 if fast: return
 y_view=&m
""",
         must_not_contain_re=r"reference to local data comes from here|(?s:error\[E122\].*error\[E122\])",
         selfhost_strict=True),

    Case("retaining_call_origin_known_global", "temporal", "check", "err:E122", """mut Saved ?*uint
keep(dst **uint,x *uint) uses state { *dst=x; Saved=x }
f(dst **uint) uses state:
 n=1
 keep(
  dst=dst
  x=&n)
""",
         must_contain=("call may store a local reference in a global", ":7:5: note: argument 2 borrows local data"),
         selfhost_strict=True),

    # Gap 6: Identity-cast receiver mutates in place without copying and invalidates borrows.
    Case("identity_cast_recv_mut_ok", "temporal", "run", "pass", """import std/vec
struct Box: v vec.Vec<uint>
main() uses alloc:
 use v = vec.new<uint>()
 (v as vec.Vec<uint>).push(10)
 ((v as vec.Vec<uint>) as vec.Vec<uint>).push(20)
 assert(v.len == 2 && v[0] == 10 && v[1] == 20)
 assert(&(v as vec.Vec<uint>) == &v)
 use b = Box{v=vec.new<uint>()}
 (b.v as vec.Vec<uint>).push(42)
 assert(b.v.len == 1 && b.v[0] == 42)
 x uint = 1
 p = &(x as uint)
 trust { *p = 99 }
 assert(x == 99)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),

    Case("identity_cast_recv_borrow_err", "temporal", "check", "err:E130", """import std/vec
main() uses io alloc:
 use v = vec.new<uint>()
 v.push(1)
 s = v.as_slice()
 (v as vec.Vec<uint>).push(2)
 print_u(s[0])
""", selfhost_strict=True),

    # Gap 7: Optional `?` on non-fresh owning places must reject without temp-copying.
    Case("opt_try_non_fresh_place_err", "temporal", "check", "err:E123", """import std/vec
struct Box: v ?vec.Vec<uint>
struct Pair: a uint, v vec.Vec<uint>
f1() ?uint uses alloc { o ?vec.Vec<uint> = vec.new<uint>(); o?.push(1); o?.push(2); 1 }
f2() ?uint uses alloc { b = Box{v=vec.new<uint>()}; b.v?.push(1); 1 }
f3() ?uint uses alloc { use w = vec.new<?vec.Vec<uint>>(); w.push(vec.new<uint>()); w[0]?.push(1); 1 }
f4() ?uint uses alloc { o ?Pair = Pair{a=1 v=vec.new<uint>()}; o?.a = 2; 1 }
f5() ?uint uses alloc { o ?vec.Vec<uint> = vec.new<uint>(); o?.close(); 1 }
f6() ?uint uses alloc { o ?Pair = Pair{a=1 v=vec.new<uint>()}; o?.v.close(); 1 }
""", min_count=7, allow_extra=("E114",), must_contain=("cannot assign to non-place expression",), selfhost_strict=True),

    Case("opt_try_move_and_fresh_ok", "temporal", "run", "pass", """import std/vec
mk_opt() ?vec.Vec<uint> uses alloc { v = vec.new<uint>(); v.push(7); v }
mk_err() vec.Vec<uint>!bad uses alloc { v = vec.new<uint>(); v.push(7); v }
f_move() ?uint uses alloc:
 o ?vec.Vec<uint> = vec.new<uint>()
 x = o?
 x.push(3)
 x.len
f_stmt() ?uint uses alloc:
 o ?vec.Vec<uint> = vec.new<uint>()
 o?
 5
f_fresh_opt() ?uint uses alloc:
 mk_opt()?.push(9)
 2
f_fresh_err() uint!bad uses alloc:
 mk_err()?.push(9)
 mk_err()?.len
main() uses alloc:
 assert((f_move() ?? 0) == 1 && (f_stmt() ?? 0) == 5 && (f_fresh_opt() ?? 0) == 2 && (f_fresh_err() !bad: 0) == 1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),

    # Gap 8: Intra-aggregate self-borrow field invalidation (struct/method/tuple/array/arena/with/vec).
    Case("intra_struct_self_borrow_err", "temporal", "check", "err:E130", """import std/str
import std/vec
import std/mem
struct S: b str.Buf, view str, other str
S.bind(): view = b.as_str()
S.grow() uses alloc: b.reserve(65536)
S.first() uint: view[0] as uint
struct A: ar mem.Arena, view str
struct V: v vec.Vec<uint>, view const []uint
f_buf() uses alloc { s = S{b=str.repeat("AAAA", 16) view="" other="ok"}; s.view = s.b.as_str(); s.b.reserve(65536); _ = s.view[0] }
f_reass() uses alloc { s = S{b=str.repeat("AAAA", 16) view="" other="ok"}; s.view = s.b.as_str(); s.b = str.buf_new(); _ = s.view[0] }
f_method() uses alloc { s = S{b=str.repeat("AAAA", 16) view="" other="ok"}; s.bind(); s.grow(); _ = s.view[0] }
f_tuple() uses alloc { t = (str.repeat("AAAA", 16), ""); t.1 = t.0.as_str(); t.0.reserve(65536); _ = t.1[0] }
f_array() uses alloc { a = [S{b=str.repeat("AAAA", 16) view="" other=""}, S{b=str.buf_new() view="" other=""}]; a[0].view = a[0].b.as_str(); a[0].b.reserve(65536); _ = a[0].view[0] }
f_arena() uses alloc { a = A{ar=mem.arena_new(64) view=""}; a.view = a.ar.dup("AAAA") ?? ""; a.ar.reset(); _ = a.view[0] }
f_with() uses alloc { s = S{b=str.repeat("AAAA", 16) view="" other=""}; with &s; view = b.as_str(); b.reserve(65536); _ = view[0] }
f_vec() uses alloc { x = V{v=vec.new<uint>() view=[]}; x.v.push(1); x.view = x.v.as_slice(); x.v.reserve(4096); _ = x.view[0] }
f_alias() uses alloc { s = S{b=str.repeat("AAAA", 16) view="" other=""}; s.view = s.b.as_str(); p = &s; p.b.reserve(65536); _ = s.view[0] }
struct Inner: pad uint, b str.Buf
Inner.grow() uses alloc: b.reserve(65536)
Inner.view() str: b.as_str()
struct Outer: sub Inner, v str
Outer.bind(): v = sub.b.as_str()
Outer.grow_sub() uses alloc: sub.grow()
f_nested_mut() uses alloc { o = Outer{sub=Inner{pad=0 b=str.repeat("AAAA", 16)} v=""}; o.bind(); o.grow_sub(); _ = o.v[0] }
f_nested_view() uses alloc { o = Outer{sub=Inner{pad=0 b=str.repeat("AAAA", 16)} v=""}; o.v = o.sub.view(); o.sub.b.reserve(65536); _ = o.v[0] }
""", min_count=11, selfhost_strict=True),

    Case("intra_struct_sibling_ok", "temporal", "check", "pass", """import std/str
import std/mem
struct S: b str.Buf, view str, other str
S.bind(): view = b.as_str()
S.grow() uses alloc: b.reserve(65536)
struct A: ar mem.Arena, view str, other str
main() uses alloc:
 s = S{b=str.repeat("AAAA", 16) view="" other="ok"}
 s.view = s.b.as_str()
 s.b.reserve(65536)
 _ = s.other[0]
 s.view = s.b.as_str()
 _ = s.view[0]
 s.bind()
 s.grow()
 _ = s.other[0]
 s.bind()
 _ = s.view[0]
 a = A{ar=mem.arena_new(64) view="" other="hi"}
 a.view = a.ar.dup("AAAA") ?? ""
 _ = a.ar.dup("BBBB")
 _ = a.view[0]
 a.ar.reset()
 _ = a.other[0]
""", selfhost_strict=True),

    # Gap 8b: Intra-aggregate hardening (whole-struct moves/assigns, nested temps,
    # sub-struct offset overlap, method/by-val/by-ptr calls, Vec elements, and return escape).
    Case("intra_hardening_err", "temporal", "check", "err:E130", """import std/str
import std/vec
struct S: b str.Buf, v str
S.bind(): v = b.as_str()
S.mutate() uses alloc: b.reserve(65536)
S.show() uint: v.len
use_val(s S) uses alloc { s.b.reserve(65536); _ = s.v[0] }
use_ptr(s *S) uses alloc { s.b.reserve(65536); _ = s.v[0] }
struct InnerB: b str.Buf
struct OuterV: inn InnerB, v str
struct InnerPadV: pad uint, v str
struct OuterRead: b str.Buf, inn InnerPadV
f_move_decl() uses alloc { s = S{b=str.repeat("AAAA", 16) v=""}; s.v = s.b.as_str(); s2 = s; s2.b.reserve(65536); _ = s2.v[0] }
f_move_assign() uses alloc { s = S{b=str.repeat("AAAA", 16) v=""}; s.v = s.b.as_str(); s2 = S{b=str.buf_new() v=""}; s2 = s; s2.b.reserve(65536); _ = s2.v[0] }
f_temp_nested_field() uses alloc { s = OuterV{inn=InnerB{b=str.repeat("AAAA", 16)} v=""}; tmp = s.inn.b.as_str(); s.v = tmp; s.inn.b.reserve(65536); _ = s.v[0] }
f_pass_by_val() uses alloc { s = S{b=str.repeat("AAAA", 16) v=""}; s.v = s.b.as_str(); use_val(s) }
f_pass_by_ptr() uses alloc { s = S{b=str.repeat("AAAA", 16) v=""}; s.v = s.b.as_str(); use_ptr(&s) }
f_read_substruct_pad() uses alloc { s = OuterRead{b=str.repeat("AAAA", 16) inn=InnerPadV{pad=0 v=""}}; s.inn.v = s.b.as_str(); s.b.reserve(65536); x = s.inn; _ = x.v[0] }
f_read_whole_method() uses alloc { s = S{b=str.repeat("AAAA", 16) v=""}; s.v = s.b.as_str(); s.b.reserve(65536); _ = s.show() }
f_same_fn_method() uses alloc { s = S{b=str.repeat("AAAA", 16) v=""}; s.bind(); s.mutate(); _ = s.show() }
f_vec_elem() uses alloc { xs = vec.new<S>(); xs.push(S{b=str.repeat("AAAA", 16) v=""}); xs[0].v = xs[0].b.as_str(); xs[0].b.reserve(65536); _ = xs[0].v[0] }
f_vec_elem_ptr() uses alloc { xs = vec.new<S>(); xs.push(S{b=str.repeat("AAAA", 16) v=""}); xs[0].v = xs[0].b.as_str(); use_ptr(&xs[0]) }
""", min_count=10, selfhost_strict=True),

    Case("intra_hardening_return_err", "temporal", "check", "err:E122", """import std/str
struct S: b str.Buf, v str
struct W: pad uint, s S
S.bind(): v = b.as_str()
make_direct() S uses alloc { s = S{b=str.repeat("AAAA", 16) v=""}; s.bind(); s }
make_wrapped() W uses alloc { s = S{b=str.repeat("AAAA", 16) v=""}; s.bind(); W{pad=0 s=s} }
""", min_count=2, selfhost_strict=True),

    Case("intra_hardening_ok", "temporal", "check", "pass", """import std/str
struct S: b str.Buf, v str, other str
S.bind(): v = b.as_str()
S.grow() uses alloc: b.reserve(65536)
S.show() uint: v.len
struct InnerPadB: pad uint, b str.Buf
struct OuterV: inn InnerPadB, v str, other str
make_rebound() S uses alloc:
 s = S{b=str.repeat("AAAA", 16) v="" other="ok"}
 s.bind()
 s.v = "safe"
 s
main() uses alloc:
 s = make_rebound()
 s.bind()
 s.grow()
 s.bind()
 _ = s.show()
 o = OuterV{inn=InnerPadB{pad=0 b=str.repeat("AAAA", 16)} v="" other="ok"}
 tmp = o.inn.b.as_str()
 o.v = tmp
 o.inn.pad = 7
 _ = o.v[0]
 o.inn.b.reserve(65536)
 _ = o.other[0]
""", selfhost_strict=True),

    # Gap 8c: Ordered callee summaries, returned/aliased owner pointers, self-copy,
    # early returns, loops, defers, interfaces, and closures.
    Case("intra_ordered_and_owner_err", "temporal", "check", "err:E130", """import std/vec
struct Row: b vec.Vec<byte>, v []byte, v2 []byte
struct Inner: b vec.Vec<byte>
struct Wrap: i Inner, v []byte
iface Mut:
 bad_if() uses alloc
Row.bad_if() uses alloc { v = b.as_slice(); b.reserve(65536) }
Row.bad_m() uses alloc { v = b.as_slice(); b.reserve(65536) }
Row.buf() *vec.Vec<byte>: &b
owner(r *Row) *vec.Vec<byte>: &r.b
wrap_owner(r *Row) *vec.Vec<byte>: owner(r)
maybe_owner(r *Row) ?*vec.Vec<byte>: &r.b
get_inner(w *Wrap) *Inner: &w.i
cache_bad(r *Row) uses alloc { r.v = r.b.as_slice(); r.b.reserve(65536) }
fwd_bad(r *Row) uses alloc: cache_bad(r)
branch_bad(r *Row, m bool) uses alloc { r.v = r.b.as_slice(); if m: r.b.reserve(65536) }
early_ret_bad(r *Row, e bool) uses alloc { r.v = r.b.as_slice(); r.b.reserve(65536); if e: return; r.v = r.b.as_slice() }
loop_bad(r *Row) uses alloc { for i..2 { if i == 1: r.b.reserve(65536); if i == 0: r.v = r.b.as_slice() } }
defer_bad(r *Row) uses alloc { defer: r.b.reserve(65536); r.v = r.b.as_slice() }
alias_callee_bad(r *Row) uses alloc { p = r; p.v = r.b.as_slice(); p.b.reserve(65536) }
inner_callee_bad(w *Wrap) uses alloc { w.v = w.i.b.as_slice(); get_inner(w).b.reserve(65536) }
copy_field(r *Row) { r.v = r.b.as_slice(); r.v2 = r.v }
run_if(m Mut) uses alloc: m.bad_if()
f_self_copy() uses alloc { r = Row{}; r.b.push(65); r.v = r.b.as_slice(); r.v = r.v; r.b.reserve(65536); _ = r.v[0] }
f_ret_owner() uses alloc { r = Row{}; r.b.push(65); r.v = r.b.as_slice(); owner(&r).reserve(65536); _ = r.v[0] }
f_ret_method() uses alloc { r = Row{}; r.b.push(65); r.v = r.b.as_slice(); r.buf().reserve(65536); _ = r.v[0] }
f_ret_2hop() uses alloc { r = Row{}; r.b.push(65); r.v = r.b.as_slice(); wrap_owner(&r).reserve(65536); _ = r.v[0] }
f_ret_opt() uses alloc { r = Row{}; r.b.push(65); r.v = r.b.as_slice(); if p = maybe_owner(&r) { p.reserve(65536) }; _ = r.v[0] }
f_pb_assign() uses alloc { r = Row{}; r.b.push(65); r.v = r.b.as_slice(); pb = &r.b; *pb = vec.zeros<byte>(64); _ = r.v[0] }
f_callee_grow() uses alloc { r = Row{}; r.b.push(65); cache_bad(&r); _ = r.v[0] }
f_callee_fwd() uses alloc { r = Row{}; r.b.push(65); fwd_bad(&r); _ = r.v[0] }
f_callee_meth() uses alloc { r = Row{}; r.b.push(65); r.bad_m(); _ = r.v[0] }
f_callee_br() uses alloc { r = Row{}; r.b.push(65); branch_bad(&r, true); _ = r.v[0] }
f_callee_ret() uses alloc { r = Row{}; r.b.push(65); early_ret_bad(&r, true); _ = r.v[0] }
f_callee_loop() uses alloc { r = Row{}; r.b.push(65); loop_bad(&r); _ = r.v[0] }
f_callee_defer() uses alloc { r = Row{}; r.b.push(65); defer_bad(&r); _ = r.v[0] }
f_callee_alias() uses alloc { r = Row{}; r.b.push(65); alias_callee_bad(&r); _ = r.v[0] }
f_callee_inner() uses alloc { w = Wrap{}; w.i.b.push(65); inner_callee_bad(&w); _ = w.v[0] }
f_callee_copy() uses alloc { r = Row{}; r.b.push(65); copy_field(&r); r.b.reserve(65536); _ = r.v2[0] }
f_callee_iface() uses alloc { r = Row{}; r.b.push(65); run_if(&r); _ = r.v[0] }
f_closure_cap() uses alloc { r = Row{}; r.b.push(65); r.v = r.b.as_slice(); f = || r.b.reserve(65536); f(); _ = r.v[0] }
""", min_count=18, selfhost_strict=True),

    Case("intra_ordered_and_owner_ok", "temporal", "run", "pass", """import std/vec
struct Row: b vec.Vec<byte>, v []byte, n uint
prepare(r *Row) uses alloc { r.b.reserve(65536); r.v = r.b.as_slice() }
refresh(r *Row) uses alloc { r.v = r.b.as_slice(); r.b.reserve(65536); r.v = r.b.as_slice() }
forward(r *Row) uses alloc: prepare(r)
Row.bind(): v = b.as_slice()
Row.grow() uses alloc: b.reserve(131072)
number(r *Row) *uint: &r.n
view(r *Row) []byte: r.v
main() uses alloc:
 r = Row{}
 r.b.push(65)
 p = &r
 p.v = r.b.as_slice()
 assert(r.v[0] == 65)
 r.b.reserve(65536)
 r.n = 7
 assert(r.n == 7)
 r.v = r.b.as_slice()
 assert(r.v[0] == 65)
 r.bind()
 r.grow()
 assert(r.n == 7)
 r.bind()
 assert(r.v[0] == 65)
 *number(&r) = 8
 view(&r)[0] = 66
 assert(r.v[0] == 66 && r.n == 8)
 refresh(&r)
 assert(r.v[0] == 66)
 r.v = []
 s = r
 forward(&s)
 assert(s.v[0] == 66)
 s.v = []
 t = s
 assert(t.b[0] == 66)
""", selfhost_strict=True),

    # Gap 9: const *Struct with interior-mutable Cell field compiles cleanly under C11.
    Case("const_struct_cell_field_ok", "temporal", "run", "pass", """import std/cell
struct Ctx: n cell.Cell<uint>
bump(p const *Ctx) uint { p.n.set(p.n.get() + 1); p.n.get() }
main():
 c = Ctx{n=cell.new(1 as uint)}
 assert(bump(&c) == 2 && bump(&c) == 3)
""", selfhost_strict=True),

    # Gap 10: Temporary owning projection on Cell.replace / cell.into_inner drops cleanly.
    Case("cell_temp_projection_ok", "temporal", "run", "pass", """import std/cell
import std/str
main() uses alloc:
 cb = cell.new(str.repeat("ab", 4))
 ln = cb.replace(str.repeat("cd", 6)).len
 assert(ln == 8)
 assert(cell.into_inner(cb).len == 12)
""", selfhost_strict=True),

    # Gap 11: Address of unplanned owning temporary (struct literal, call, branch, field, mut-ptr arg, fallible close).
    Case("temp_owner_addrof_err", "temporal", "check", "err:E123", """import std/vec
import std/str
struct S: b str.Buf, n uint
grow(v *vec.Vec<uint>) uses alloc: v.push(1)
peek(s const *S) uint: s.b.len
finish(b *str.Buf, n uint) uses alloc { b.close(); _ = n }
gate(ok bool) uint!bad { ok else bad; 1 }
f1() uses alloc { b = str.buf_from("hi"); p = &S{b=b n=1}; _ = p.n }
f2() uses alloc { p = &S{b=str.buf_from("hi") n=2}; _ = p.n }
f3() uses alloc { p = &vec.new<uint>(); _ = p.len }
f4() uses alloc { p = &S{b=str.buf_from("hi") n=3}.n; _ = *p }
f5(c bool) uses alloc { a = vec.new<uint>(); b = vec.new<uint>(); p = &(if c: a else: b); p.push(1) }
f6() uses alloc { grow(&vec.new<uint>()) }
f7() uses alloc { b = str.buf_from("hi"); _ = peek(&S{b=b n=4}); _ = b.len }
f8(ok bool)!bad uses alloc { finish(&str.buf_from("hi"), gate(ok)?) }
""", min_count=8, selfhost_strict=True),

    Case("temp_owner_addrof_planned_ok", "temporal", "run", "pass", """import std/str
import std/vec
mut CLOSES = 0
struct Track: b str.Buf, tag uint
Track.close() uses alloc state { b.close(); CLOSES += tag }
peek_v(v const *vec.Vec<uint>) uint: v.len
peek2(a, b const *Track) uint: a.b.len + b.b.len
finish(t *Track) uses alloc state: t.close()
main() uses alloc state panic:
 assert(peek_v(&vec.new<uint>()) == 0)
 assert(peek2(&Track{b=str.buf_from("ab") tag=1}, &Track{b=str.buf_from("cde") tag=2}) == 5)
 assert(CLOSES == 3)
 finish(&Track{b=str.buf_from("z") tag=10})
 assert(CLOSES == 13)
 moved=str.buf_from("ab")
 assert(peek2(&Track{b=moved tag=4}, &Track{b=str.buf_new() tag=8})==2 && CLOSES==25)
 b = str.buf_new()
 b.push_buf(&f"n={42}")
 assert(b.as_str() == "n=42")
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),

    # Gap 12: Branch / fallback / projected temporary receivers, close, with, and PushFStr parity.
    Case("temp_branch_recv_err", "temporal", "check", "err:E123", """import std/vec
struct R: n uint
struct W: v vec.Vec<uint>, n uint
W.bump() R uses alloc { v.push(1); R{n=v.len} }
mk_v(ok bool) vec.Vec<str>!bad uses alloc { ok else bad; vec.new<str>() }
f1(c bool, s str) uses alloc { a = vec.new<str>(); b = vec.new<str>(); (if c: a else: b).push(s) }
f2(ok bool, s str) uses alloc { a = vec.new<str>(); (mk_v(ok) !bad: a).push(s) }
f3(c bool, s str) uses alloc { (if c: vec.new<str>() else: vec.new<str>()).push(s) }
f4(c bool) uses alloc { a = W{v=vec.new<uint>() n=0}; b = W{v=vec.new<uint>() n=0}; _ = (if c: a else: b).bump() }
f5(c bool) uses alloc { a = W{v=vec.new<uint>() n=0}; b = W{v=vec.new<uint>() n=0}; (if c: a else: b).v.push(1) }
f6(c bool) uses alloc { a = [vec.new<uint>()]; b = [vec.new<uint>()]; (if c: a else: b)[0].push(1) }
f7(c bool) uses alloc { a = vec.new<uint>(); b = vec.new<uint>(); (if c: a else: b).close() }
f8(c bool) uses alloc { a = vec.new<uint>(); b = vec.new<uint>(); drop_val(&(if c: a else: b)) }
f9(c bool) uses alloc { a = W{v=vec.new<uint>() n=0}; b = W{v=vec.new<uint>() n=0}; with (if c: a else: b); _ = n }
""", min_count=9, selfhost_strict=True),

    Case("temp_branch_push_fstr_use_after_err", "temporal", "check", "err:E123", """import std/str
f(c bool, n uint) uint uses alloc:
 a = str.buf_from("a"); b = str.buf_from("b")
 (if c: a else: b).push(f"n={n}")
 a.len
""", selfhost_strict=True),

    Case("temp_branch_recv_planned_ok", "temporal", "run", "pass", """import std/vec
import std/str
mut CLOSES = 0
struct Box: v vec.Vec<uint>, tag uint
Box.close() uses alloc state { v.close(); CLOSES += tag }
Box.add(x uint) uses alloc: v.push(x)
mk(ok bool) Box!bad uses alloc { ok else bad; b = Box{v=vec.new<uint>() tag=100}; b.v.push(1); b }
run_if(c bool) uses alloc state:
 a = Box{v=vec.new<uint>() tag=1}; a.v.push(10)
 b = Box{v=vec.new<uint>() tag=2}; b.v.push(20)
 (if c: a else: b).add(30)
run_catch(ok bool) uses alloc state:
 a = Box{v=vec.new<uint>() tag=10}; a.v.push(5)
 (mk(ok) !bad: a).add(6)
run_fstr(c bool, n uint) uses alloc:
 a = str.buf_from("a"); b = str.buf_from("b")
 (if c: a else: b).push(f"n={n}")
main() uses alloc state panic:
 run_if(true); run_if(false)
 assert(CLOSES == 6)
 run_catch(true); run_catch(false)
 assert(CLOSES == 126)
 (if true: vec.new<uint>() else: vec.new<uint>()).push(1)
 run_fstr(true, 1); run_fstr(false, 2)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),

    # Gap 13: Public view fields of owning structs borrow their owner (#35).
    Case("owning_field_view_close_and_reassign_err", "temporal", "check", "err:E130", """import std/http
import std/fs
import std/str
import std/mem
struct Wrap: r http.Req
struct Span: t str
struct Box: b str.Buf, s str, os ?str, sp Span
Box.close() uses alloc: b.close()
Box.bad_self() uses alloc io { x = s; close(); puts(x) }
bad_with(b *Box) uses alloc io { with b; x = s; b.close(); puts(x) }
f1() !badhttp|limit uses alloc io { r = http.parse_req_buf(str.buf_from("GET /a HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n"), 1024)?; m = r.method(); r.close(); puts(m) }
f2() !badhttp|limit uses alloc io { r = http.parse_req_buf(str.buf_from("GET /a HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n"), 1024)?; p = r.path(); r = http.parse_req_buf(str.buf_from("GET /b HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n"), 1024)?; puts(p) }
f3() !badhttp|limit uses alloc io { r1 = http.parse_req_buf(str.buf_from("GET /a HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n"), 1024)?; w = Wrap{r=r1}; m = w.r.method(); r2 = http.parse_req_buf(str.buf_from("GET /b HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n"), 1024)?; w.r = r2; puts(m) }
f4(p *http.Req) uses alloc io { m = p.method(); p.close(); puts(m) }
f5() !io uses alloc io { d = fs.list_dir(".")?; nm = d.name(0); d.close(); puts(nm) }
f6() !open|read|limit uses alloc io { l = fs.read_lines("Cargo.toml")?; ln = l.get(0); l.close(); puts(ln) }
f7() uses alloc io { x = Box{b=str.buf_from("hi") s="a" os="b" sp=Span{t="c"}}; v = x.os; sp = x.sp; x.close(); if v != none: puts(sp.t) }
f8() uses alloc io { a = mem.arena_new(64); s = a.dup("hello") ?? ""; a = mem.arena_new(64); puts(s) }
""", min_count=10, selfhost_strict=True),

    Case("owning_field_view_return_err", "temporal", "check", "err:E122", """import std/http
import std/str
struct Wrap: r http.Req
f1() str!badhttp|limit uses alloc { r = http.parse_req_buf(str.buf_from("GET /a HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n"), 1024)?; r.method() }
f2() str!badhttp|limit uses alloc { r1 = http.parse_req_buf(str.buf_from("GET /a HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n"), 1024)?; w = Wrap{r=r1}; w.r.method() }
""", min_count=2, allow_extra=("E123",), selfhost_strict=True),

    Case("owning_field_view_param_and_sibling_ok", "temporal", "check", "pass", """import std/http
import std/str
struct Wrap: r http.Req
struct Box: b str.Buf, tag str, n uint
f1(r const *http.Req) str: r.method()
f2(w const *Wrap) str: w.r.method()
f3() uses alloc io { x = Box{b=str.buf_from("hi") tag="ok" n=0}; t = x.tag; x.n = 1; puts(t) }
""", selfhost_strict=True),

    # Gap 14: Arena field self-reference invalidation across direct/method/container stores.
    Case("arena_field_self_ref_inval_err", "temporal", "check", "err:E130", """import std/mem
import std/vec
import std/map
struct Cache: ar mem.Arena, names vec.Vec<str>, idx map.StrMap, view str
Cache.add(s str) uses alloc { if d = ar.dup(s): names.push(d) }
Cache.wipe() uses alloc: ar.reset()
f_replace() byte uses alloc:
 c = Cache{ar=mem.arena_new(64) names=vec.new<str>() idx=map.str_new() view=""}
 c.names.push(c.ar.dup("hello") ?? "")
 c.ar = mem.arena_new(64)
 c.names[0][0]
f_reset() byte uses alloc:
 c = Cache{ar=mem.arena_new(64) names=vec.new<str>() idx=map.str_new() view=""}
 if s = c.ar.dup("hello"): c.names.push(s)
 c.ar.reset()
 c.names[0][0]
f_method() byte uses alloc:
 c = Cache{ar=mem.arena_new(64) names=vec.new<str>() idx=map.str_new() view=""}
 c.add("hello")
 c.wipe()
 c.names[0][0]
f_map() bool uses alloc:
 c = Cache{ar=mem.arena_new(64) names=vec.new<str>() idx=map.str_new() view=""}
 if s = c.ar.dup("key"): c.idx.set(s, 1)
 c.ar.reset()
 c.idx.has("key")
f_field_view() byte uses alloc:
 c = Cache{ar=mem.arena_new(64) names=vec.new<str>() idx=map.str_new() view=""}
 c.view = c.ar.dup("hi") ?? ""
 c.ar.reset()
 c.view[0]
""", min_count=5, selfhost_strict=True),

    Case("arena_field_clear_before_reset_ok", "temporal", "check", "pass", """import std/mem
import std/vec
struct Cache: ar mem.Arena, names vec.Vec<str>
Cache.add(s str) uses alloc { if d = ar.dup(s): names.push(d) }
Cache.clear_and_reset() uses alloc { names.clear(); ar.reset() }
main() uses alloc:
 c = Cache{ar=mem.arena_new(64) names=vec.new<str>()}
 c.add("hello")
 c.clear_and_reset()
 c.add("world")
 assert(c.names.len == 1 && c.names[0] == "world")
""", selfhost_strict=True),

    # Gap 15: Chained temporary-owner scalar/optional field projections drop root owner cleanly.
    Case("chained_temp_projection_ok", "temporal", "run", "pass", """import std/str
mut closed_inner = 0
mut closed_outer = 0
struct Inner: a str.Buf, b str.Buf, tag uint, opt_tag ?uint
Inner.close() uses alloc state { closed_inner++; a.close(); b.close() }
struct Outer: inner Inner, extra str.Buf, id uint
Outer.close() uses alloc state { closed_outer++; inner.close(); extra.close() }
mk_inner() Inner uses alloc: Inner{a=str.buf_from("alpha") b=str.buf_from("beta") tag=42 opt_tag=77}
mk_outer() Outer uses alloc: Outer{inner=mk_inner() extra=str.buf_from("gamma") id=99}
main() uses alloc state:
 assert(mk_outer().inner.tag == 42)
 assert(mk_outer().inner.opt_tag != none)
 assert(mk_outer().inner.a.len == 5)
 assert(mk_outer().inner.b.len == 4)
 assert(Outer{inner=Inner{a=str.buf_from("x") b=str.buf_from("yy") tag=7 opt_tag=none} extra=str.buf_from("zzz") id=1}.inner.b.len == 2)
 assert(closed_outer == 5 && closed_inner == 5)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),

    Case("chained_temp_projection_no_warn", "temporal", "check", "pass", """import std/str
struct Inner: a str.Buf, tag uint
struct Outer: inner Inner, extra str.Buf
mk_inner() Inner uses alloc: Inner{a=str.buf_from("alpha") tag=42}
mk_outer() Outer uses alloc: Outer{inner=mk_inner() extra=str.buf_from("gamma")}
read() uint uses alloc: mk_outer().inner.tag + mk_outer().inner.a.len
""", check_flags=("--warn-leaks",), must_not_contain_re=r"\bE131\b", selfhost_strict=True),

    Case("chained_temp_field_view_err", "temporal", "check", "err:E122", """import std/str
struct Wrap: inner str.Buf
mk_wrap() Wrap uses alloc: Wrap{inner=str.buf_from("hello")}
read() uint uses alloc:
 s = mk_wrap().inner.as_str()
 s[0] as uint
""", selfhost_strict=True),

    Case("chained_temp_array_field_view_err", "temporal", "check", "err:E122", """import std/str
struct Leaf: b str.Buf
struct Wrap: arr Leaf[1]
mk_wrap() Wrap uses alloc: Wrap{arr=[Leaf{b=str.buf_from("hello")}]}
read() uint uses alloc:
 s = mk_wrap().arr[0].b.as_str()
 s[0] as uint
""", selfhost_strict=True),

    # Gap 16: Indirect-call boundaries (iface dispatch, zero-impl iface, unboxed iface, Fn/OwnedFn closures).
    Case("indirect_call_intra_inval_err", "temporal", "check", "err:E130", """import std/str
struct Pair: b str.Buf, view str
iface Mutator:
 poke() void uses alloc
struct RealMut: target *Pair
RealMut.poke() uses alloc: target.b.push("0123456789abcdef0123456789abcdef")
iface Zero:
 read(p const *Pair) byte
iface ZeroMut:
 touch() void uses alloc
struct ZPair: b str.Buf, view str, z ZeroMut
run_cb(f Fn() void uses alloc) void uses alloc: f()
struct CbWrap: cb Fn() void uses alloc
run_wrap(w CbWrap) void uses alloc: w.cb()
f_iface_ptr() byte uses alloc:
 p = Pair{b=str.buf_from("hi") view=""}
 p.view = p.b.as_str()
 rm = RealMut{target=&p}
 z Mutator = &rm
 z.poke()
 p.view[0]
f_zero_read(z Zero, p *Pair) byte uses alloc:
 p.view = p.b.as_str()
 p.b.push("0123456789abcdef0123456789abcdef")
 z.read(p)
f_zero_mut(z ZeroMut) byte uses alloc:
 p = ZPair{b=str.buf_from("hi") view="" z=z}
 p.view = p.b.as_str()
 p.z.touch()
 p.view[0]
f_fn_closure() byte uses alloc:
 p = Pair{b=str.buf_from("hi") view=""}
 p.view = p.b.as_str()
 cb = || { p.b.push("0123456789abcdef0123456789abcdef") }
 run_cb(cb)
 p.view[0]
f_wrap_closure() byte uses alloc:
 p = Pair{b=str.buf_from("hi") view=""}
 p.view = p.b.as_str()
 w = CbWrap{cb=|| { p.b.push("0123456789abcdef0123456789abcdef") }}
 run_wrap(w)
 p.view[0]
""", min_count=5, selfhost_strict=True),

    Case("indirect_call_unboxed_iface_err", "temporal", "check", "err:E130", """import std/str
struct Pair: b str.Buf, view str
iface Worker:
 work(p *Pair) void uses alloc
struct Impl: tag uint
Impl.work(p *Pair) uses alloc: p.b.push("0123456789abcdef0123456789abcdef")
f(w Worker, p *Pair) byte uses alloc:
 p.view = p.b.as_str()
 w.work(p)
 p.view[0]
""", selfhost_strict=True),

    # Safety precision: reused container .clear() + Vec.get and loop pointer auto-deref.
    Case("t06_reused_strset_and_clear_ok", "temporal", "run", "pass", """import std/collections
import std/str
import std/vec
check_lines(text str) bool uses alloc:
 toks = vec.new<str>()
 seen = collections.str_set()
 for _ in 0..2:
  toks.clear()
  toks.push(text)
  seen.clear()
  for i in 0..toks.len:
   t = toks.get(i)
   if seen.has(t): return false
   seen.add(t)
 return true
reuse_buf() bool uses alloc:
 buf = str.buf_from("abc")
 seen = collections.str_set()
 for _ in 0..2:
  seen.clear()
  buf.clear()
  buf.push("def")
  if seen.has(buf.as_str()): return false
  seen.add(buf.as_str())
 return true
main() uses alloc panic:
 assert(check_lines("abc") && reuse_buf())
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),

    Case("t06_reused_strset_clear_controls_err", "temporal", "check", "err:E130", """import std/collections
import std/str
omit_clear() bool uses alloc:
 buf = str.buf_from("abc")
 seen = collections.str_set()
 for _ in 0..2:
  buf.clear()
  buf.push("def")
  if seen.has(buf.as_str()): return false
  seen.add(buf.as_str())
 return true
cond_clear(c bool) bool uses alloc:
 buf = str.buf_from("abc")
 seen = collections.str_set()
 seen.add(buf.as_str())
 if c: seen.clear()
 buf.clear()
 return seen.has("abc")
clear_after_mut() bool uses alloc:
 buf = str.buf_from("abc")
 seen = collections.str_set()
 seen.add(buf.as_str())
 buf.clear()
 seen.clear()
 return seen.has("abc")
""", min_count=3, selfhost_strict=True),

    Case("t06_loop_ptr_autoderef_ok", "temporal", "run", "pass", """import std/str
import std/vec
struct Row: name str.Buf
collect_names(rows const *vec.Vec<Row>) uint uses alloc:
 out = vec.new<str>()
 for i in 0..rows.len:
  if r = rows.at(i):
   out.push(r.name.as_str())
 return out.len
collect_bufs(rows const *vec.Vec<str.Buf>) uint uses alloc:
 out = vec.new<str>()
 for i in 0..rows.len:
  if r = rows.at(i):
   out.push(r.as_str())
 return out.len
main() uses alloc panic:
 rows = vec.new<Row>()
 rows.push(Row{name = str.buf_from("a")})
 bufs = vec.new<str.Buf>()
 bufs.push(str.buf_from("b"))
 assert(collect_names(&rows) == 1 && collect_bufs(&bufs) == 1)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),

    Case("t06_loop_ptr_escape_controls_err", "temporal", "check", "err:E122", """import std/vec
struct Row: buf [4]byte
addr_of_r(rows const *vec.Vec<Row>) uint uses alloc:
 out = vec.new<const *const *Row>()
 for i in 0..rows.len:
  if r = rows.at(i):
   out.push(&r)
 return out.len
local_arr_ptr() uint uses alloc:
 out = vec.new<const []byte>()
 for i in 0..2:
  row = Row{buf = [1, 2, 3, 4]}
  r = &row
  out.push(r.buf[..])
 return out.len
""", min_count=2, allow_extra=("E132",), selfhost_strict=True),

    Case("t06_loop_ptr_mut_inval_controls_err", "temporal", "check", "err:E130", """import std/str
import std/vec
struct Row: name str.Buf
mutate_rows(rows *vec.Vec<Row>) uint uses alloc:
 out = vec.new<str>()
 for i in 0..rows.len:
  if r = rows.at(i):
   out.push(r.name.as_str())
 rows.push(Row{name = str.buf_from("b")})
 return out.len
local_buf_ptr() uint uses alloc:
 out = vec.new<str>()
 for i in 0..2:
  row = Row{name = str.buf_from("a")}
  r = &row
  out.push(r.name.as_str())
 return out.len
""", min_count=2, selfhost_strict=True),

    Case("arena_vec_transitive_err", "temporal", "check", "err:E130", """import std/mem
import std/vec
f_get() uses alloc { a=mem.arena_new(256); v=vec.new<str>(); v.push(a.dup("hi") ?? ""); s=v.get(0); a.close(); _=s.len }
f_last() uses alloc { a=mem.arena_new(256); v=vec.new<str>(); v.push(a.dup("hi") ?? ""); s=v.last() ?? ""; a.close(); _=s.len }
f_pop() uses alloc { a=mem.arena_new(256); v=vec.new<str>(); v.push(a.dup("hi") ?? ""); s=v.pop() ?? ""; a.close(); _=s.len }
f_swap() uses alloc { a=mem.arena_new(256); v=vec.new<str>(); v.push(a.dup("hi") ?? ""); s=v.swap_remove(0); a.close(); _=s.len }
f_slice() uses alloc { a=mem.arena_new(256); v=vec.new<str>(); v.push(a.dup("hi") ?? ""); sl=v.as_slice(); a.close(); _=sl[0].len }
f_from() uses alloc { a=mem.arena_new(256); arr=[a.dup("hi") ?? ""]; v=vec.from<str>(arr[..]); s=v.get(0); a.close(); _=s.len }
f_ptr() uses alloc { a=mem.arena_new(256); v=vec.new<str>(); p=&v; p.push(a.dup("hi") ?? ""); s=p.get(0); a.close(); _=s.len }
f_slset() uses alloc { a=mem.arena_new(256); v=vec.new<str>(); v.push("x"); sl=v.as_slice(); sl[0]=a.dup("hi") ?? ""; a.close(); _=v[0].len }
""", min_count=8, selfhost_strict=True),

    Case("arena_std_parsers_transitive_err", "temporal", "check", "err:E130", """import std/mem
import std/bytes
import std/json
import std/xml
import std/cookies
import std/multipart
import std/csv
import std/tar
f_bytes() uses alloc { a=mem.arena_new(256); s=a.dup("hello") ?? ""; r=bytes.reader(s as const []byte); b=r.take(3) !_: return; a.close(); _=b.len }
f_json() uses alloc { a=mem.arena_new(256); s=a.dup("\\"hi\\"") ?? ""; p=json.parser(s); v=p.parse_raw_str() ?? ""; a.close(); _=v.len }
f_xml() uses alloc { a=mem.arena_new(256); s=a.dup("<a>hi</a>") ?? ""; sc=xml.scanner(s); t=sc.next() !_: return; a.close(); _=t.name.len }
f_cookies() uses alloc { a=mem.arena_new(256); s=a.dup("a=1") ?? ""; r=cookies.reader(s); p=r.next() !_: return; a.close(); if x=p: _=x.value.len }
f_mp() uses alloc { a=mem.arena_new(256); s=a.dup("--b\\r\\nContent-Disposition: form-data; name=\\"x\\"\\r\\n\\r\\nhi\\r\\n--b--") ?? ""; r=multipart.reader(s, "multipart/form-data; boundary=b") !_: return; p=r.next() !_: return; a.close(); if x=p: _=x.data.len }
f_csv() uses alloc { a=mem.arena_new(256); s=a.dup("a,b\\n1,2\\n") ?? ""; t=csv.parse_all(s) !_: return; v=t.get(0, 0); a.close(); _=v.len }
f_tar() uses alloc { a=mem.arena_new(256); s=a.dup("0123456789") ?? ""; ar=tar.parse_str(s, 16, 4096) !_: return; d=ar.entry_data(0); a.close(); _=d.len }
""", min_count=7, selfhost_strict=True),

    Case("arena_vec_transitive_ok", "temporal", "check", "pass", """import std/mem
import std/vec
main() uses alloc:
 a=mem.arena_new(256); v=vec.new<str>(); v.push(a.dup("hi") ?? "")
 _=v.get(0).len
 if s=v.last(): _=s.len
 v.clear(); a.reset(); v.push("safe"); _=v[0].len
 a.close()
""", selfhost_strict=True),

    Case("cell_view_free_err", "temporal", "check", "err:E134", """import std/cell
import std/str
struct W: s str
f_clos() uses alloc { c=cell.new<str>("init"); f=|| c.get(); b=str.buf_from("dyn"); c.set(b.as_str()); b.push("x"); _=f().len }
f_alias() uses alloc { c=cell.new<str>("init"); p const *cell.Cell<str>=&c; b=str.buf_from("dyn"); c.set(b.as_str()); s=p.get(); b.push("x"); _=s.len }
f_struct() { c=cell.new<W>(W{s="a"}); _=c.get().s.len }
""", min_count=3, selfhost_strict=True),

    # Wave 1A nested view payloads retain Arena origins through generic containers.
    Case("arena_vec_nested_view_join_e130", "temporal", "check", "err:E130", """import std/mem
import std/vec
struct NameView: label str, bytes const []byte
struct Row: id uint, inner NameView
f(use_right bool) uint uses alloc:
 ar_left=mem.arena_new(128)
 ar_right=mem.arena_new(128)
 rows=vec.new<Row>()
 if use_right:
  if s=ar_right.dup("right"): rows.push(Row{id=2 inner=NameView{label=s bytes=s as const []byte}})
 else:
  if s=ar_left.dup("left"): rows.push(Row{id=1 inner=NameView{label=s bytes=s as const []byte}})
 ar_right.reset()
 rows[0].inner.bytes[0] as uint
""", selfhost_strict=True),

    Case("arena_cell_nested_view_join_e134", "temporal", "check", "err:E134", """import std/cell
import std/mem
struct NameView: label str, bytes const []byte
f(use_right bool) uint uses alloc:
 ar_left=mem.arena_new(128)
 ar_right=mem.arena_new(128)
 if s=ar_left.dup("initial"):
  c=cell.new(NameView{label=s bytes=s as const []byte})
  if use_right:
   if t=ar_right.dup("right"): c.set(NameView{label=t bytes=t as const []byte})
  ar_right.reset()
  return c.get().bytes[0] as uint
 else: return 0
""", allow_extra=("E130",), selfhost_strict=True),

    Case("arena_vec_nested_static_view_after_reset_ok", "temporal", "check", "pass", """import std/mem
import std/vec
struct NameView: label str, bytes const []byte
struct Row: id uint, inner NameView
f() uint uses alloc:
 ar=mem.arena_new(128)
 rows=vec.new<Row>()
 rows.push(Row{id=1 inner=NameView{label="static" bytes="static" as const []byte}})
 ar.reset()
 rows[0].inner.bytes[0] as uint
""", selfhost_strict=True),

    Case("arena_vec_helper_return_loop_e130", "temporal", "check", "err:E130", """import std/mem
import std/vec
struct NameView: label str, bytes const []byte
struct Row: id uint, inner NameView
make_row(ar *mem.Arena, id uint) ?Row uses alloc:
 if s=ar.dup("helper"):
  return Row{id=id inner=NameView{label=s bytes=s as const []byte}}
 none
f(n uint) uint uses alloc:
 ar=mem.arena_new(256)
 rows=vec.new<Row>()
 i=0
 while i<n:
  if r=make_row(&ar,i): rows.push(r)
  i+=1
 ar.reset()
 rows[0].inner.bytes[0] as uint
""", selfhost_strict=True),

    Case("arena_closure_reset_reuse_e130", "temporal", "check", "err:E130", """import std/mem
f() uint uses alloc:
 a=mem.arena_new(128)
 s=a.dup("hello") ?? ""
 cb=|| { a.reset(); t=a.dup("WORLD") ?? ""; s[0] as uint }
 cb()
main() uses io alloc: print_u(f())
""", must_contain=("use of 's' invalidated by mutation of 'a'",), selfhost_strict=True),

    # Closure thunks retain ordinary Buf-to-view provenance when the owner is
    # grown before the captured view is read.
    Case("closure_buf_view_grow_e130", "temporal", "check", "err:E130", """import std/str
f() uint uses alloc:
 b=str.buf_from("hello")
 s=b.as_str()
 cb=|| { b.clear(); for _..24: b.push("ZZZZZZZZZZZZZZZZ"); s[0] as uint }
 cb()
main() uses io alloc: print_u(f())
""", must_contain=("use of 's' invalidated by mutation of 'b'",), selfhost_strict=True),

    # Closure capture retains intra-aggregate owner-to-view edges.
    Case("closure_pair_buf_view_e130", "temporal", "check", "err:E130", """import std/str
struct Pair: b str.Buf, s str
f() uint uses alloc:
 p=Pair{b=str.buf_from("hello") s=""}
 p.s=p.b.as_str()
 cb=|| { p.b.push("012345678901234567890123456789"); p.s[0] as uint }
 cb()
main() uses alloc: f()
""", must_contain=("use of field in 'p' invalidated by mutation of 'p'",), selfhost_strict=True),

    Case("closure_pair_arena_view_e130", "temporal", "check", "err:E130", """import std/mem
struct Pair: a mem.Arena, s str
f() uint uses alloc:
 p=Pair{a=mem.arena_new(64) s=""}
 p.s=p.a.dup("hello") ?? ""
 cb=|| { p.a.reset(); p.s[0] as uint }
 cb()
main() uses alloc: f()
""", must_contain=("use of field in 'p' invalidated by mutation of 'p'",), selfhost_strict=True),

    Case("closure_ptr_pair_buf_view_e130", "temporal", "check", "err:E130", """import std/str
struct Pair: b str.Buf, s str
f() uint uses alloc:
 p=Pair{b=str.buf_from("hello") s=""}
 p.s=p.b.as_str()
 q=&p
 cb=|| { q.b.push("012345678901234567890123456789"); q.s[0] as uint }
 cb()
main() uses alloc: f()
""", must_contain=("use of field in 'q' invalidated by mutation of 'q'",), selfhost_strict=True),

    Case("closure_cap_owner_and_ptr_e130", "temporal", "check", "err:E130", """import std/str
f() uint uses alloc:
 b=str.buf_from("hello_world_1234567890")
 p=&b
 s=b.as_str()
 cb=|| { _=b.len; p.push("012345678901234567890123456789"); s[0] as uint }
 cb()
main() uses alloc: f()
""", must_contain=("use of 's' invalidated by mutation of 'p'",), selfhost_strict=True),

    Case("closure_captures_closure_e130", "temporal", "check", "err:E130", """import std/str
f() uint uses alloc:
 b=str.buf_from("hello_world_1234567890")
 p=&b
 s=b.as_str()
 c1=|| s[0] as uint
 c2=|| { p.push("012345678901234567890123456789"); c1() }
 c2()
main() uses alloc: f()
""", must_contain=("use of 'c1' invalidated by mutation of 'p'",), selfhost_strict=True),

    # Slice copy overlap is rejected at safe call sites with a shared root.
    Case("copy_slice_overlap_same_root_e132", "temporal", "check", "err:E132", """import std/bytes
main():
 a byte[8]
 _=bytes.copy_slice(a[1..],a[..])
""", selfhost_strict=True),

    # Value-receiver methods that export self's own storage pin the receiver across mutation and scope exit.
    Case("val_recv_export_str_uaf_e130", "temporal", "check", "err:E130", """import std/str
struct W: b str.Buf
W.export_str(out *str): *out = b.as_str()
main() uses alloc:
 w = W{b=str.buf_from("hello_world_0123456789")}
 saved = "lit"
 w.export_str(&saved)
 w.b.clear()
 for _..24: w.b.push("ZZZZZZZZZZZZZZZZ")
 _ = saved[0]
""", selfhost_strict=True),

    Case("val_recv_method_cb_uaf_e130", "temporal", "check", "err:E130", """import std/str
struct W: b str.Buf
W.with_str(f Fn(str)): f(b.as_str())
main() uses alloc:
 w = W{b=str.buf_from("hello_world_0123456789")}
 saved = "lit"
 w.with_str(|s| { saved = s })
 w.b.clear()
 for _..24: w.b.push("ZZZZZZZZZZZZZZZZ")
 _ = saved[0]
""", selfhost_strict=True),

    Case("val_recv_box_scope_uaf_e130", "temporal", "check", "err:E130", """import std/box
import std/str
struct W: bx box.Box<str.Buf>
W.with_str(f Fn(str)): f(bx.as_ref().as_str())
main() uses alloc:
 saved = "lit"
 if true:
  w = W{bx=box.new(str.buf_from("hello_box_wrapper_0123456789"))}
  w.with_str(|s| { saved = s })
 _ = saved[0]
""", selfhost_strict=True),

    Case("val_recv_vec_find_sort_cb_uaf_e130", "temporal", "check", "err:E130", """import std/str
import std/vec
f_find() uses alloc:
 v = vec.new<str.Buf>()
 v.push(str.buf_from("hello_vec_find_by_0123456789"))
 saved = "lit"
 _ = v.find_by(|e const *str.Buf| { saved = e.as_str(); true })
 v.clear()
 _ = saved[0]
f_sort() uses alloc:
 v = vec.new<str.Buf>()
 v.push(str.buf_from("hello_vec_sort_by_0123456789"))
 v.push(str.buf_from("second_element_0123456789"))
 saved = "lit"
 v.sort_by_key(|e const *str.Buf| { saved = e.as_str(); e.len })
 v.clear()
 _ = saved[0]
""", min_count=2, selfhost_strict=True),

    Case("val_recv_sharedlock_mutate_uaf_e130", "temporal", "check", "err:E130", """import std/par
import std/str
f_str() uses alloc sync panic:
 lk = par.shared_lock(str.buf_from("hello_shared_lock_0123456789"))
 saved = "lit"
 lk.mutate(|b *str.Buf| { saved = b.as_str() })
 lk.set(str.buf_from("replacement_payload_0123456789"))
 _ = saved[0]
f_ptr() uses alloc sync panic:
 lk = par.shared_lock(str.buf_from("hello_shared_lock_0123456789"))
 p ?*str.Buf = none
 lk.mutate(|b *str.Buf| { p = b })
 lk.close()
 if bp = p: _ = bp.as_str()[0]
""", min_count=2, selfhost_strict=True),

    Case("sharedlock_with_ret_view_e134", "temporal", "check", "err:E134", """import std/par
import std/str
struct Wrap: s str
f_str() uses alloc sync panic:
 lk = par.shared_lock(str.buf_from("hello"))
 _ = lk.with(|b| b.as_str())
f_ptr() uses alloc sync panic:
 lk = par.shared_lock(str.buf_from("hello"))
 _ = lk.with(|b| b)
f_wrap() uses alloc sync panic:
 lk = par.shared_lock(str.buf_from("hello"))
 _ = lk.with(|b| Wrap{s=b.as_str()})
""", min_count=3, selfhost_strict=True),

    Case("sharedlock_callback_escape_e130", "temporal", "check", "err:E130", """import std/par
import std/str
import std/vec
f_clone() uses alloc sync panic:
 lk = par.shared_lock(str.buf_from("hello"))
 lk2 = lk.clone()
 saved = "lit"
 lk.mutate(
  |b| { saved = b.as_str() })
 lk2.mutate(|b| { b.push("world") })
 _ = saved[0]
f_with() uses alloc sync panic:
 lk = par.shared_lock(str.buf_from("hello"))
 saved = "lit"
 _ = lk.with(|b| { saved = b.as_str(); b.len })
 _ = saved.len
f_wait() uses alloc sync panic:
 lk = par.shared_lock(str.buf_from("hello"))
 saved = "lit"
 lk.wait_while(|b| { saved = b.as_str(); false })
 _ = saved.len
f_vec() uses alloc sync panic:
 lk = par.shared_lock(str.buf_from("hello"))
 v = vec.new<str>()
 lk.with_mut(|b| { v.push(b.as_str()); b.len })
 _ = v.len
f_var() uses alloc sync panic:
 lk = par.shared_lock(str.buf_from("hello"))
 saved = "lit"
 cb Fn(*str.Buf) uses alloc = |b| { saved = b.as_str() }
 lk.mutate(cb)
 _ = saved.len
f_nested() uses alloc sync panic:
 lk = par.shared_lock(str.buf_from("hello"))
 saved = "lit"
 lk.mutate(|b| { inner = |s str| { saved = s }; inner(b.as_str()) })
 _ = saved.len
""", min_count=6, must_contain=(":9:3: note: Read the value or make an owned copy inside this callback.",), selfhost_strict=True),

    Case("sharedlock_callback_safe_ok", "temporal", "check", "pass", """import std/par
import std/str
f() uint uses alloc sync panic:
 lk = par.shared_lock(str.buf_from("hello"))
 local = "world"
 lk.mutate(|b| { b.push(local) })
 n = lk.with_mut(|b| b.len)
 copy = lk.with(|b| str.buf_from(b.as_str()))
 lk.wait_while(|b| b.len == 0)
 n + copy.len
""", selfhost_strict=True),

    Case("val_recv_helper_self_forward_uaf_e130", "temporal", "check", "err:E130", """import std/str
struct W: b str.Buf
W.with_via_fn(f Fn(str)): helper(self, f)
helper(w const *W, f Fn(str)): f(w.b.as_str())
main() uses alloc:
 w = W{b=str.buf_from("hello_world_0123456789")}
 saved = "lit"
 w.with_via_fn(|s| { saved = s })
 w.b.clear()
 for _..24: w.b.push("ZZZZZZZZZZZZZZZZ")
 _ = saved[0]
""", selfhost_strict=True),

    Case("val_recv_view_field_forward_ok", "temporal", "check", "pass", """import std/str
struct ViewCursor: text str, pos uint
ViewCursor.step(out *str) bool:
 if pos >= text.len: return false
 *out = text[pos..pos + 1]
 pos += 1
 true
main() uses alloc:
 b = str.buf_from("abcd")
 cur = ViewCursor{text=b.as_str() pos=0}
 ch = ""
 while cur.step(&ch):
  _ = ch.len
""", selfhost_strict=True),

    # Stores into a slice or subslice argument propagate borrowed origins to the backing container.
    Case("slice_arg_helper_arena_store_e130", "temporal", "check", "err:E130", """import std/mem
import std/vec
save(dst []str, value str): dst[0] = value
forward(dst []str, value str): save(dst, value)
main() uses alloc:
 a = mem.arena_new(256)
 v = vec.from(["a", "b"])
 s = v.as_slice()
 forward(s[1..], a.dup("hi") ?? "")
 a.reset()
 _ = v[1].len
""", selfhost_strict=True),

    Case("slice_arg_helper_arena_param_store_e130", "temporal", "check", "err:E130", """import std/mem
import std/vec
save(dst []str, a *mem.Arena) uses alloc:
 if value = a.dup("hi"): dst[0] = value
main() uses alloc:
 a = mem.arena_new(256)
 v = vec.from(["a", "b"])
 s = v.as_slice()
 save(s[1..], &a)
 a.reset()
 _ = v[1].len
""", selfhost_strict=True),

    # Negative soundness controls: cursor views cast to str or returned via helper
    # still invalidate if the cursor's own backing buffer mutates or closes.
    Case("cursor_cast_buffer_mutation_e130", "temporal", "check", "err:E130", """import std/str
struct BufReader:
 src str.Buf
 pos uint
BufReader.take(n uint) const []byte!short:
 if n > src.len - pos: fail short
 lo = pos
 pos += n
 src.as_str()[lo..pos]
BufReader.take_str(n uint) str!short: take(n)? as str
BufReader.grow() uses alloc: src.push("ZZZZZZZZZZZZZZZZ")
main() uses alloc:
 r = BufReader{src=str.buf_from("abcdefgh") pos=0}
 p = r.take_str(4) !short: return
 r.grow()
 _ = p.len
""", selfhost_strict=True),

    Case("reader_cast_then_source_rebind_e130", "temporal", "check", "err:E130", """import std/bytes
import std/str
main() uses alloc:
 b = str.buf_from("ABCD12345678")
 r = bytes.reader(b.as_str())
 p = (r.take(4) !short: return) as str
 b.clear()
 for _..8: b.push("ZZZZZZZZZZZZZZZZ")
 _ = p.len
""", selfhost_strict=True),

    Case("reader_helper_mutates_source_e130", "temporal", "check", "err:E130", """import std/str
struct BadReader:
 src str.Buf
 pos uint
BadReader.mutate_and_take(n uint) str!short uses alloc:
 src.push("XXXXXXXXXXXXXXXX")
 if n > src.len - pos: fail short
 lo = pos
 pos += n
 src.as_str()[lo..pos]
BadReader.wrap(n uint) str!short uses alloc: mutate_and_take(n)?
main() uses alloc:
 r = BadReader{src=str.buf_from("abcdefgh") pos=0}
 p = r.wrap(4) !short: return
 _ = r.wrap(4) !short: return
 _ = p.len
""", selfhost_strict=True),

    Case("str_reader_local_buffer_escape_e122", "temporal", "check", "err:E122", """import std/str
struct StrReader:
 src str
 pos uint
StrReader.take_str(n uint) str!short:
 if n > src.len - pos: fail short
 lo = pos
 pos += n
 src[lo..pos]
bad() str!short uses alloc:
 b = str.buf_from("abcdefgh")
 r = StrReader{src=b.as_str() pos=0}
 r.take_str(4)?
main() uses alloc:
 _ = bad() !short: return
""", selfhost_strict=True),

    # Cursor and directory-list views still reject mutation, escape, and reassignment.
    Case("bytes_reader_loop_source_mutation_e130", "temporal", "check", "err:E130", """import std/bytes
import std/str
import std/vec
main() uses alloc:
 raw = str.buf_from("ABCD")
 out = vec.new<str>()
 for _..2:
  br = bytes.reader(raw.as_str())
  s = br.take_str(2) !short: return
  out.push(s)
 raw.push("ZZZZZZZZZZZZZZZZ")
 _ = out[0].len
""", selfhost_strict=True),

    Case("bytes_reader_loop_local_buffer_escape_e130", "temporal", "check", "err:E130", """import std/bytes
import std/str
import std/vec
main() uses alloc:
 out = vec.new<str>()
 for _..2:
  raw = str.buf_from("ABCD")
  br = bytes.reader(raw.as_str())
  s = br.take_str(2) !short: return
  out.push(s)
 _ = out[0].len
""", selfhost_strict=True),

    Case("bytes_reader_local_buffer_escape_e122", "temporal", "check", "err:E122", """import std/bytes
import std/str
bad() str!short uses alloc:
 raw = str.buf_from("ABCD")
 br = bytes.reader(raw.as_str())
 br.take_str(2)?
main() uses alloc:
 _ = bad() !short: return
""", selfhost_strict=True),

    Case("dirlist_sort_invalidates_iteration_view_e130", "temporal", "check", "err:E130", """import std/fs
import std/vec
main() uses io alloc:
 walked = fs.list_dir(".") !io: return
 rels = vec.new<str>()
 for name, _ in walked:
  rels.push(name)
 walked.sort_names()
 _ = rels[0].len
""", selfhost_strict=True),

    Case("dirlist_iteration_result_escape_e122", "temporal", "check", "err:E122", """import std/fs
import std/vec
bad() Vec<str>!io uses io alloc:
 walked = fs.list_dir(".")?
 rels = vec.new<str>()
 for name, _ in walked:
  rels.push(name)
 rels
main() uses io alloc:
 _ = bad() !io: return
""", selfhost_strict=True),

    Case("cursor_helper_mutates_source_e130", "temporal", "check", "err:E130", """struct EvilCursor:
 src const []byte
 pos uint
EvilCursor.sneaky() uint:
 src = "ZZZZZZZZ"
 src.len - pos
EvilCursor.take_str(n uint) str!short:
 if n > sneaky(): fail short
 out = src[pos..pos+n]
 pos += n
 out as str
main():
 cur = EvilCursor{src="ABCDEFGH" pos=0}
 a = cur.take_str(2) !short: return
 _ = cur.take_str(2) !short: return
 _ = a.len
""", selfhost_strict=True),

    Case("cursor_return_then_source_mutation_e130", "temporal", "check", "err:E130", """import std/str
struct BufCursor:
 b str.Buf
 pos uint
struct Rec:
 a str
 c str
BufCursor.take_str(n uint) str!short:
 if pos > b.len || n > b.len - pos: fail short
 out = b.as_str()[pos..pos+n]
 pos += n
 out
BufCursor.next_rec() ?Rec!short:
 if pos >= b.len: return none
 a = take_str(2)?
 c = take_str(2)?
 Rec{=a =c}
BufCursor.bad_self() !short uses alloc:
 r1 = next_rec()?
 b.push("ZZZZZZZZZZZZZZZZ")
 if x = r1: _ = x.a.len
main() uses alloc:
 cur = BufCursor{b=str.buf_from("ABCDEFGH") pos=0}
 cur.bad_self() !short: return
""", selfhost_strict=True),

    Case("cursor_struct_mixed_source_fields_e130", "temporal", "check", "err:E130", """import std/str
struct TwoBuf:
 b1 str.Buf
 b2 str.Buf
 pos uint
struct Rec:
 a str
 b str
TwoBuf.take1(n uint) str!short:
 if pos > b1.len || n > b1.len - pos: fail short
 out = b1.as_str()[pos..pos+n]
 pos += n
 out
TwoBuf.next_rec() ?Rec!short:
 if pos >= b1.len: return none
 a = take1(2)?
 b = b2.as_str()
 Rec{=a =b}
TwoBuf.grow2() uses alloc: b2.push("ZZZZZZZZZZZZZZZZ")
main() uses alloc:
 cur = TwoBuf{b1=str.buf_from("ABCDEFGH") b2=str.buf_from("XY") pos=0}
 r1 = cur.next_rec() !short: return
 cur.grow2()
 if x = r1: _ = x.b.len
""", selfhost_strict=True),

    Case("cursor_struct_local_buffer_escape_e122", "temporal", "check", "err:E122", """import std/str
struct BufCursor:
 b str.Buf
 pos uint
struct Rec:
 a str
 c str
BufCursor.take_str(n uint) str!short:
 if pos > b.len || n > b.len - pos: fail short
 out = b.as_str()[pos..pos+n]
 pos += n
 out
BufCursor.next_rec() ?Rec!short:
 if pos >= b.len: return none
 a = take_str(2)?
 c = take_str(2)?
 Rec{=a =c}
bad() ?Rec!short uses alloc:
 cur = BufCursor{b=str.buf_from("ABCDEFGH") pos=0}
 cur.next_rec()?
main() uses alloc:
 _ = bad() !short: return
""", selfhost_strict=True),

    Case("owner_temporary_optional_cast_address_e123", "temporal", "check", "err:E123", """import std/str
import std/vec
mut _b str.Buf = str.Buf{}
direct() uses state:
 p=&(_b as ?str.Buf)
 _=p
identity() uses state:
 p=&((_b as ?str.Buf) as ?str.Buf)
 _=p
widen_after_identity() uses state:
 p=&(((_b as str.Buf) as ?str.Buf) as ?str.Buf)
 _=p
nested_widen() uses alloc mem state:
 p=&(_b as ? ?str.Buf)
 _=p
nested_optional_source() uses alloc mem state:
 p=&((_b as ?str.Buf) as ? ?str.Buf)
 _=p
consume(p *?str.Buf):
 _=p
source() ?str.Buf uses alloc:
 return str.Buf{}
try_widen() ?str.Buf uses alloc mem:
 consume(&(source()? as ?str.Buf))
 return str.Buf{}
vector_widen() uses alloc mem:
 v=vec.new<uint>()
 p=&(v as ?vec.Vec<uint>)
 _=p
""", must_contain=("cannot take address of a temporary owner",), min_count=7, selfhost_strict=True),

    Case("scalar_temporary_optional_cast_address_allowed", "temporal", "check", "pass", """mut _i int=1
scalar_addr() uses state:
 p=&(_i as ?int)
 _=p
""", selfhost_strict=True),

    Case("tuple_swap_invalidates_field_borrow_e130", "temporal", "check", "err:E130", """import std/str
struct PairBuf:
 a str.Buf
 b str.Buf
main() uses alloc:
 s = PairBuf{a=str.buf_from("AAAA") b=str.buf_from("BBBB")}
 x = s.a.as_str()
 y = s.b.as_str()
 x, y = (y, x)
 for _..20: s.a.push("ZZZZZZZZZZZZZZZZ")
 _ = y.len
""", selfhost_strict=True),

    Case("default_close_const_read", "temporal", "check", "pass", """struct Item: n uint
Item.close(marker uint=0) uint: n+marker
add(a uint,b const *uint) uint: a+*b
check(p const *Item) uint: add(p.close(),&p.n)+p.close(marker=2)
""", selfhost_strict=True),

    Case("default_close_const_write", "temporal", "check", "err:E114", """struct Item: n uint
Item.close(marker uint=0): n=marker
omitted(p const *Item): p.close()
explicit(p const *Item): p.close(marker=2)
""", min_count=2, selfhost_strict=True),

    Case("default_close_preserves_cleanup", "temporal", "run", "pass", """mut dropped uint=0
mut observed uint=0
struct Leaf: n uint
Leaf.close() uses state: dropped+=n
struct Holder: leaf Leaf
Holder.close(marker uint=0) uint: marker
owner() uint uses state:
 h=Holder{Leaf{17}}
 assert(h.close()==0)
 assert(h.close(marker=4)==4)
 h.leaf.n
struct Item: n uint
Item.close(marker uint=1) uses state: observed=n+marker
rebind() uses state:
 a=Item{3}
 b=Item{7}
 p=&a
 defer p.close()
 p=&b
main() int uses state:
 if owner()!=17 || dropped!=17: return 1
 rebind()
 if observed!=8: return 2
 0
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
]
