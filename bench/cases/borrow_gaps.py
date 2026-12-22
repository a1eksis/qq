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
""", min_count=7, selfhost_strict=True),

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
]
