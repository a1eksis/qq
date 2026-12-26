#!/usr/bin/env python3
"""Verify pointer-field borrow tracking across holder structs, aliases, and shorthand roots."""

import argparse
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Case:
    name: str
    source: str
    codes: tuple[str, ...] = ()
    old_passed: bool = False


CASES = (
    Case(
        "param_holder_alias_view_mut_field",
        """import io
import str

struct Holder:
    p *str.Buf

bad(h *Holder) uses alloc io:
    q = h.p
    s = q.as_str()
    h.p.push(" world")
    io.println(s)

main() uses alloc io:
    use v = str.buf_new()
    v.push("hello")
    h = Holder{ p = &v }
    bad(&h)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "param_holder_field_view_mut_alias",
        """import io
import str

struct Holder:
    p *str.Buf

bad(h *Holder) uses alloc io:
    q = h.p
    s = h.p.as_str()
    q.push(" world")
    io.println(s)

main() uses alloc io:
    use v = str.buf_new()
    v.push("hello")
    h = Holder{ p = &v }
    bad(&h)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "param_holder_alias_both_mut_call",
        """import str

struct Holder:
    p *str.Buf

both(a, b *str.Buf) uses alloc:
    a.push("a")
    b.push("b")

bad(h *Holder) uses alloc:
    q = h.p
    both(h.p, q)

main() uses alloc:
    use v = str.buf_new()
    h = Holder{ p = &v }
    bad(&h)
""",
        ("E132",),
        old_passed=True,
    ),
    Case(
        "param_holder_same_field_both_mut_call",
        """import str

struct Holder:
    p *str.Buf

both(a, b *str.Buf) uses alloc:
    a.push("a")
    b.push("b")

bad(h *Holder) uses alloc:
    both(h.p, h.p)

main() uses alloc:
    use v = str.buf_new()
    h = Holder{ p = &v }
    bad(&h)
""",
        ("E132",),
        old_passed=True,
    ),
    Case(
        "param_holder_root_and_alias_call_conflict",
        """import str

struct Holder:
    p *str.Buf

both(h *Holder, b *str.Buf) uses alloc:
    h.p.push("a")
    b.push("b")

bad(h *Holder) uses alloc:
    q = h.p
    both(h, q)

main() uses alloc:
    use v = str.buf_new()
    h = Holder{ p = &v }
    bad(&h)
""",
        ("E132",),
        old_passed=True,
    ),
    Case(
        "param_holder_alias_view_mut_via_holder_call",
        """import io
import str

struct Holder:
    p *str.Buf

grow(h *Holder) uses alloc:
    h.p.push(" world")

bad(h *Holder) uses alloc io:
    q = h.p
    s = q.as_str()
    grow(h)
    io.println(s)

main() uses alloc io:
    use v = str.buf_new()
    v.push("hello")
    h = Holder{ p = &v }
    bad(&h)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "method_shorthand_field_view_mut_alias",
        """import io
import str

struct Holder:
    p *str.Buf

Holder.bad() uses alloc io:
    q = p
    s = p.as_str()
    q.push(" world")
    io.println(s)

main() uses alloc io:
    use v = str.buf_new()
    v.push("hello")
    h = Holder{ p = &v }
    h.bad()
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "method_shorthand_both_mut_call",
        """import str

struct Holder:
    p *str.Buf

both(a, b *str.Buf) uses alloc:
    a.push("a")
    b.push("b")

Holder.bad() uses alloc:
    q = p
    both(p, q)

main() uses alloc:
    use v = str.buf_new()
    h = Holder{ p = &v }
    h.bad()
""",
        ("E132",),
        old_passed=True,
    ),
    Case(
        "with_ptr_shorthand_field_view_mut_alias",
        """import io
import str

struct Holder:
    p *str.Buf

bad(h *Holder) uses alloc io:
    with h
    q = p
    s = p.as_str()
    q.push(" world")
    io.println(s)

main() uses alloc io:
    use v = str.buf_new()
    v.push("hello")
    h = Holder{ p = &v }
    bad(&h)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "with_ptr_shorthand_both_mut_call",
        """import str

struct Holder:
    p *str.Buf

both(a, b *str.Buf) uses alloc:
    a.push("a")
    b.push("b")

bad(h *Holder) uses alloc:
    with h
    q = p
    both(p, q)

main() uses alloc:
    use v = str.buf_new()
    h = Holder{ p = &v }
    bad(&h)
""",
        ("E132",),
        old_passed=True,
    ),
    Case(
        "with_local_ptr_field_reassign_mut_target",
        """import io
import str

struct Holder:
    p *str.Buf

main() uses alloc io:
    use v1 = str.buf_new()
    v1.push("a")
    use v2 = str.buf_new()
    v2.push("b")
    h = Holder{ p = &v1 }
    with &h
    p = &v2
    s = p.as_str()
    v2.push("c")
    io.println(s)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "nested_param_ptr_field_view_mut_alias",
        """import io
import str

struct Inner:
    p *str.Buf

struct Outer:
    inner Inner

bad(o *Outer) uses alloc io:
    q = o.inner.p
    s = o.inner.p.as_str()
    q.push(" world")
    io.println(s)

main() uses alloc io:
    use v = str.buf_new()
    v.push("hello")
    o = Outer{ inner = Inner{ p = &v } }
    bad(&o)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "by_value_param_holder_view_mut_alias",
        """import io
import str

struct Holder:
    p *str.Buf

bad(h Holder) uses alloc io:
    q = h.p
    s = h.p.as_str()
    q.push(" world")
    io.println(s)

main() uses alloc io:
    use v = str.buf_new()
    v.push("hello")
    h = Holder{ p = &v }
    bad(h)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "param_vec_ptr_field_slice_mut_alias",
        """import io
import vec

struct Holder:
    p *Vec<uint>

bad(h *Holder) uses alloc io:
    q = h.p
    sl = h.p[..]
    q.push(99)
    io.println(f"{sl[0]}")

main() uses alloc io:
    use v = vec.new<uint>()
    v.push(1)
    h = Holder{ p = &v }
    bad(&h)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "param_vec_ptr_field_iter_mut_alias",
        """import vec

struct Holder:
    p *Vec<uint>

bad(h *Holder) uses alloc:
    q = h.p
    for x in *h.p:
        q.push(x)

main() uses alloc:
    use v = vec.new<uint>()
    v.push(1)
    h = Holder{ p = &v }
    bad(&h)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "param_vec_alias_iter_mut_field",
        """import vec

struct Holder:
    p *Vec<uint>

bad(h *Holder) uses alloc:
    q = h.p
    for x in *q:
        h.p.push(x)

main() uses alloc:
    use v = vec.new<uint>()
    v.push(1)
    h = Holder{ p = &v }
    bad(&h)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "local_holder_view_mut_owner",
        """import io
import str

struct Holder:
    p *str.Buf

main() uses alloc io:
    use v = str.buf_new()
    v.push("hello")
    h = Holder{ p = &v }
    s = h.p.as_str()
    v.push(" world")
    io.println(s)
""",
        ("E130",),
    ),
    Case(
        "local_holder_alias_mut_owner_view",
        """import io
import str

struct Holder:
    p *str.Buf

main() uses alloc io:
    use v = str.buf_new()
    v.push("hello")
    h = Holder{ p = &v }
    q = h.p
    s = v.as_str()
    q.push(" world")
    io.println(s)
""",
        ("E130",),
    ),
    Case(
        "local_holder_close_alias_use_view",
        """import io
import str

struct Holder:
    p *str.Buf

main() uses alloc io:
    v = str.buf_new()
    v.push("hello")
    h = Holder{ p = &v }
    q = h.p
    s = h.p.as_str()
    q.close()
    io.println(s)
""",
        ("E130",),
    ),
    Case(
        "local_holder_reassigned_ptr_mut_new_target",
        """import io
import str

struct Holder:
    p *str.Buf

main() uses alloc io:
    use v1 = str.buf_new()
    v1.push("a")
    use v2 = str.buf_new()
    v2.push("b")
    h = Holder{ p = &v1 }
    h.p = &v2
    q = h.p
    s = q.as_str()
    v2.push("c")
    io.println(s)
""",
        ("E130",),
    ),
    Case(
        "local_holder_both_mut_call",
        """import str

struct Holder:
    p *str.Buf

both(a, b *str.Buf) uses alloc:
    a.push("a")
    b.push("b")

main() uses alloc:
    use v = str.buf_new()
    h = Holder{ p = &v }
    q = h.p
    both(h.p, q)
""",
        ("E132",),
    ),
    Case(
        "positive_disjoint_sibling_fields",
        """import io
import vec

struct State:
    items Vec<uint>

struct Ctx:
    sm *State
    other Vec<uint>
    flag bool

commit(other *Vec<uint>, sm *State) uses alloc:
    other.push(sm.items.len)

ok(sc *Ctx) uses alloc io:
    sm = sc.sm
    sc.flag = false
    commit(&sc.other, sm)
    io.println(f"{sc.other.len}")

main() uses alloc io:
    use st = State{ items = vec.new<uint>() }
    st.items.push(7)
    use sc = Ctx{ sm = &st, other = vec.new<uint>(), flag = true }
    ok(&sc)
""",
        (),
    ),
    Case(
        "positive_disjoint_ptr_fields_both_call",
        """import str

struct Pair:
    a *str.Buf
    b *str.Buf

both(x, y *str.Buf) uses alloc:
    x.push("a")
    y.push("b")

ok(p *Pair) uses alloc:
    qa = p.a
    qb = p.b
    both(qa, qb)

main() uses alloc:
    use va = str.buf_new()
    use vb = str.buf_new()
    pair = Pair{ a = &va, b = &vb }
    ok(&pair)
""",
        (),
    ),
    Case(
        "positive_view_used_before_mutation",
        """import io
import str

struct Holder:
    p *str.Buf

ok(h *Holder) uses alloc io:
    q = h.p
    s = h.p.as_str()
    io.println(s)
    q.push(" done")

main() uses alloc io:
    use v = str.buf_new()
    v.push("ok")
    h = Holder{ p = &v }
    ok(&h)
""",
        (),
    ),
    Case(
        "wrapped_struct_field_view_mut_alias",
        """import io
import str

struct Wrap:
    buf str.Buf

struct Ref:
    p *Wrap

bad(r *Ref) uses alloc io:
    q = r.p
    s = r.p.buf.as_str()
    q.buf.push(" world")
    io.println(s)

main() uses alloc io:
    use w = Wrap{ buf = str.buf_from("hello") }
    r = Ref{ p = &w }
    bad(&r)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "wrapped_struct_alias_view_mut_field",
        """import io
import str

struct Wrap:
    buf str.Buf

struct Ref:
    p *Wrap

bad(r *Ref) uses alloc io:
    q = r.p
    s = q.buf.as_str()
    r.p.buf.push(" world")
    io.println(s)

main() uses alloc io:
    use w = Wrap{ buf = str.buf_from("hello") }
    r = Ref{ p = &w }
    bad(&r)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "wrapped_struct_both_mut_call",
        """import io
import str

struct Wrap:
    buf str.Buf

struct Ref:
    p *Wrap

use_both(a, b *Wrap) uses alloc io:
    s = a.buf.as_str()
    b.buf.push(" world")
    io.println(s)

bad(r *Ref) uses alloc io:
    q = r.p
    use_both(r.p, q)

main() uses alloc io:
    use w = Wrap{ buf = str.buf_from("hello") }
    r = Ref{ p = &w }
    bad(&r)
""",
        ("E132",),
        old_passed=True,
    ),
    Case(
        "wrapped_struct_same_field_both_mut_call",
        """import io
import str

struct Wrap:
    buf str.Buf

struct Ref:
    p *Wrap

use_both(a, b *Wrap) uses alloc io:
    s = a.buf.as_str()
    b.buf.push(" world")
    io.println(s)

bad(r *Ref) uses alloc io:
    use_both(r.p, r.p)

main() uses alloc io:
    use w = Wrap{ buf = str.buf_from("hello") }
    r = Ref{ p = &w }
    bad(&r)
""",
        ("E132",),
        old_passed=True,
    ),
    Case(
        "wrapped_struct_addrof_field_and_alias_call",
        """import str

struct Wrap:
    buf str.Buf

struct Ref:
    p *Wrap

both(a, b *str.Buf) uses alloc:
    a.push("a")
    b.push("b")

bad(r *Ref) uses alloc:
    q = r.p
    both(&r.p.buf, &q.buf)

main() uses alloc:
    use w = Wrap{ buf = str.buf_from("hello") }
    r = Ref{ p = &w }
    bad(&r)
""",
        ("E132",),
        old_passed=True,
    ),
    Case(
        "wrapped_struct_method_recv_alias_field_arg_conflict",
        """import str

struct Wrap:
    buf str.Buf

struct Ref:
    p *Wrap

bad(r *Ref) uses alloc:
    q = r.p
    q.buf.push(r.p.buf.as_str())

main() uses alloc:
    use w = Wrap{ buf = str.buf_from("hello") }
    r = Ref{ p = &w }
    bad(&r)
""",
        ("E132",),
        old_passed=True,
    ),
    Case(
        "wrapped_struct_two_level_holder_call",
        """import io
import str

struct Inner:
    buf str.Buf

struct Outer:
    inner Inner

struct Ref:
    p *Outer

grow(o *Outer) uses alloc:
    o.inner.buf.push(" world")

bad(r *Ref) uses alloc io:
    q = r.p
    s = q.inner.buf.as_str()
    grow(r.p)
    io.println(s)

main() uses alloc io:
    use o = Outer{ inner = Inner{ buf = str.buf_from("hello") } }
    r = Ref{ p = &o }
    bad(&r)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "wrapped_struct_method_shorthand_mut_alias",
        """import io
import str

struct Wrap:
    buf str.Buf

struct Ref:
    p *Wrap

Ref.bad() uses alloc io:
    q = p
    s = p.buf.as_str()
    q.buf.push(" world")
    io.println(s)

main() uses alloc io:
    use w = Wrap{ buf = str.buf_from("hello") }
    r = Ref{ p = &w }
    r.bad()
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "wrapped_struct_with_shorthand_mut_alias",
        """import io
import str

struct Wrap:
    buf str.Buf

struct Ref:
    p *Wrap

bad(r *Ref) uses alloc io:
    with r
    q = p
    s = p.buf.as_str()
    q.buf.push(" world")
    io.println(s)

main() uses alloc io:
    use w = Wrap{ buf = str.buf_from("hello") }
    r = Ref{ p = &w }
    bad(&r)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "wrapped_struct_vec_iter_mut_alias",
        """import vec

struct Wrap:
    items Vec<uint>

struct Ref:
    p *Wrap

bad(r *Ref) uses alloc:
    q = r.p
    for x in r.p.items:
        q.items.push(x)

main() uses alloc:
    use w = Wrap{ items = vec.new<uint>() }
    w.items.push(1)
    r = Ref{ p = &w }
    bad(&r)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "box_ptr_field_as_ref_set_alias",
        """import box
import io
import str

struct Ref:
    p *box.Box<str.Buf>

bad(r *Ref) uses alloc io:
    q = r.p
    s = r.p.as_ref().as_str()
    q.set(str.buf_from("replaced"))
    io.println(s)

main() uses alloc io:
    use b = box.new(str.buf_from("hello"))
    r = Ref{ p = &b }
    bad(&r)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "box_ptr_field_int_take_alias",
        """import box
import io

struct Ref:
    p *box.Box<int>

bad(r *Ref) uses alloc io:
    q = r.p
    v = r.p.as_ref()
    _ = q.take()
    io.println(f"{*v}")

main() uses alloc io:
    use b = box.new(42 as int)
    r = Ref{ p = &b }
    bad(&r)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "box_ptr_field_both_mut_call",
        """import box
import io
import str

struct Wrap:
    buf str.Buf

struct Ref:
    p *box.Box<Wrap>

use_both(a, b *box.Box<Wrap>) uses alloc io:
    s = a.as_ref().buf.as_str()
    b.set(Wrap{ buf = str.buf_from("replaced") })
    io.println(s)

bad(r *Ref) uses alloc io:
    q = r.p
    use_both(r.p, q)

main() uses alloc io:
    use b = box.new(Wrap{ buf = str.buf_from("hello") })
    r = Ref{ p = &b }
    bad(&r)
""",
        ("E132",),
        old_passed=True,
    ),
    Case(
        "box_holder_struct_ptr_field_set_alias",
        """import box
import io
import str

struct Wrap:
    buf str.Buf

struct Holder:
    b box.Box<Wrap>

struct Ref:
    p *Holder

bad(r *Ref) uses alloc io:
    q = r.p
    s = r.p.b.as_ref().buf.as_str()
    q.b.set(Wrap{ buf = str.buf_from("replaced") })
    io.println(s)

main() uses alloc io:
    use h = Holder{ b = box.new(Wrap{ buf = str.buf_from("hello") }) }
    r = Ref{ p = &h }
    bad(&r)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "map_ptr_field_get_ref_set_alias",
        """import io
import map
import str

struct Ref:
    p *map.Map<int, str.Buf>

bad(r *Ref) uses alloc io:
    q = r.p
    if v = r.p.get_ref(1):
        s = v.as_str()
        q.set(1, str.buf_from("replaced"))
        io.println(s)

main() uses alloc io:
    use m = map.new<int, str.Buf>()
    m.set(1, str.buf_from("hello"))
    r = Ref{ p = &m }
    bad(&r)
""",
        ("E130",),
        old_passed=True,
    ),
    Case(
        "positive_disjoint_wrapped_ptr_fields",
        """import str

struct Wrap:
    buf str.Buf

struct Pair:
    a *Wrap
    b *Wrap

both(x, y *Wrap) uses alloc:
    x.buf.push("a")
    y.buf.push("b")

ok(p *Pair) uses alloc:
    qa = p.a
    qb = p.b
    both(qa, qb)

main() uses alloc:
    use wa = Wrap{ buf = str.buf_from("left") }
    use wb = Wrap{ buf = str.buf_from("right") }
    pair = Pair{ a = &wa, b = &wb }
    ok(&pair)
""",
        (),
    ),
    Case(
        "positive_disjoint_wrapped_inner_fields_via_alias",
        """import str

struct Two:
    a str.Buf
    b str.Buf

struct Ref:
    p *Two

both(x, y *str.Buf) uses alloc:
    x.push("x")
    y.push("y")

ok(r *Ref) uses alloc:
    q = r.p
    both(&r.p.a, &q.b)

main() uses alloc:
    use t = Two{ a = str.buf_from("1"), b = str.buf_from("2") }
    r = Ref{ p = &t }
    ok(&r)
""",
        (),
    ),
    Case(
        "positive_disjoint_sibling_and_alias_field_addr",
        """import vec

struct State:
    items Vec<uint>

struct Ctx:
    sm *State
    other Vec<uint>

commit(other *Vec<uint>, items *Vec<uint>) uses alloc:
    other.push(items.len)

ok(sc *Ctx) uses alloc:
    sm = sc.sm
    commit(&sc.other, &sm.items)

main() uses alloc:
    use st = State{ items = vec.new<uint>() }
    st.items.push(7)
    use sc = Ctx{ sm = &st, other = vec.new<uint>() }
    ok(&sc)
""",
        (),
    ),
    Case(
        "positive_disjoint_local_targets",
        """import io
import str

struct Holder:
    p *str.Buf

main() uses alloc io:
    use v1 = str.buf_new()
    v1.push("one")
    use v2 = str.buf_new()
    v2.push("two")
    h = Holder{ p = &v1 }
    s = h.p.as_str()
    v2.push("!")
    io.println(s)
    io.println(v2.as_str())
""",
        (),
    ),
)

RUNTIME_POSITIVE = """import box
import map
import str
import vec

struct Inner:
    items Vec<uint>

struct Ctx:
    sm *Inner
    other Vec<uint>
    flag bool

struct Holder:
    p *str.Buf

struct Pair:
    a *str.Buf
    b *str.Buf

struct Two:
    a str.Buf
    b str.Buf

struct TwoRef:
    p *Two

struct BoxPair:
    a *box.Box<str.Buf>
    b *box.Box<str.Buf>

commit(other *Vec<uint>, sm *Inner) uses alloc:
    other.push(sm.items.len)

step_ctx(sc *Ctx) uses alloc:
    sm = sc.sm
    sc.flag = false
    commit(&sc.other, sm)

both_buf(x, y *str.Buf) uses alloc:
    x.push("_x")
    y.push("_y")

use_pair(p *Pair) uses alloc:
    qa = p.a
    qb = p.b
    sa = qa.as_str()
    assert(sa == "left")
    both_buf(qa, qb)

Pair.bump_second() uses alloc:
    s = a.as_str()
    assert(s == "left_x")
    b.push("!")

bump_two(r *TwoRef) uses alloc:
    q = r.p
    both_buf(&r.p.a, &q.b)

swap_boxes(bp *BoxPair) uses alloc:
    qa = bp.a
    qb = bp.b
    qa.as_mut().push("1")
    qb.as_mut().push("2")

main() uses alloc:
    use st = Inner{ items = vec.new<uint>() }
    st.items.push(10)
    st.items.push(20)
    use sc = Ctx{ sm = &st, other = vec.new<uint>(), flag = true }
    step_ctx(&sc)
    assert(!sc.flag && sc.other.len == 1 && sc.other[0] == 2)

    use va = str.buf_from("left")
    use vb = str.buf_from("right")
    pair = Pair{ a = &va, b = &vb }
    use_pair(&pair)
    pair.bump_second()
    assert(va.as_str() == "left_x" && vb.as_str() == "right_y!")

    use two = Two{ a = str.buf_from("L"), b = str.buf_from("R") }
    tref = TwoRef{ p = &two }
    bump_two(&tref)
    assert(two.a.as_str() == "L_x" && two.b.as_str() == "R_y")

    use ba = box.new(str.buf_from("a"))
    use bb = box.new(str.buf_from("b"))
    bp = BoxPair{ a = &ba, b = &bb }
    swap_boxes(&bp)
    assert(ba.as_ref().as_str() == "a1" && bb.as_ref().as_str() == "b2")

    use m = map.new<int, str.Buf>()
    m.set(1, str.buf_from("hi"))
    if mv = m.get_ref(1):
        assert(mv.as_str() == "hi")
    m.set(1, str.buf_from("bye"))
    if mv = m.get_ref(1):
        assert(mv.as_str() == "bye")

    use v1 = str.buf_from("one")
    use v2 = str.buf_from("two")
    h = Holder{ p = &v1 }
    s1 = h.p.as_str()
    v2.push("_more")
    assert(s1 == "one" && v2.as_str() == "two_more")
"""


def run_check(compiler: Path, std_dir: Path, path: Path) -> tuple[int, list[str]]:
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    res = subprocess.run(
        [str(compiler), "check", "--json", str(path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    report = json.loads(res.stdout)
    codes = [diag["code"] for diag in report.get("errors", [])]
    return res.returncode, codes


def verify_interp_strict(compiler: Path, std_dir: Path, src: Path, tag: str) -> None:
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    res = subprocess.run(
        [str(compiler), "run", "-t", "interp", "--strict-borrows", str(src)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, (tag, res.returncode, res.stdout, res.stderr)


def verify_runtime_sanitizers(compiler: Path, std_dir: Path, work: Path, tag: str, run_interp: bool) -> None:
    src = work / f"runtime_positive_{tag}.qq"
    src.write_text(RUNTIME_POSITIVE, encoding="utf-8")
    if run_interp:
        verify_interp_strict(compiler, std_dir, src, f"interp_{tag}")
    clang = shutil.which("clang")
    if not clang:
        return
    c_file = work / f"runtime_positive_{tag}.c"
    exe = work / f"runtime_positive_{tag}.asan"
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    subprocess.run(
        [str(compiler), "build", "-t", "c11", str(src), "-o", str(c_file)],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    subprocess.run(
        [
            clang,
            "-O1",
            "-g",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            str(c_file),
            "-lm",
            "-lpthread",
            "-o",
            str(exe),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    asan_env = dict(
        os.environ,
        ASAN_OPTIONS="detect_stack_use_after_return=1:detect_leaks=1",
    )
    res = subprocess.run(
        [str(exe)],
        env=asan_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, (tag, res.returncode, res.stdout, res.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--std", type=Path, default=ROOT / "std")
    parser.add_argument("--old-stage0", type=Path, default=None)
    parser.add_argument("--old-selfhost", type=Path, default=None)
    parser.add_argument("--old-std", type=Path, default=None)
    args = parser.parse_args()

    stage0 = args.stage0.resolve()
    selfhost = args.selfhost.resolve()
    std_dir = args.std.resolve()

    with tempfile.TemporaryDirectory(prefix="qq-ptr-field-borrow-") as tmp:
        work = Path(tmp)
        for case in CASES:
            path = work / f"{case.name}.qq"
            path.write_text(case.source, encoding="utf-8")
            s0_rc, s0_codes = run_check(stage0, std_dir, path)
            sh_rc, sh_codes = run_check(selfhost, std_dir, path)
            assert (s0_rc, s0_codes) == (sh_rc, sh_codes), (
                f"Stage 0 / Selfhost mismatch on {case.name}: "
                f"stage0={(s0_rc, s0_codes)} selfhost={(sh_rc, sh_codes)}"
            )
            assert Counter(s0_codes) == Counter(case.codes), (
                f"Unexpected codes on {case.name}: got {s0_codes}, want {case.codes}"
            )
            if case.old_passed and args.old_stage0 is not None:
                old_std = (args.old_std or std_dir).resolve()
                old_s0_rc, _ = run_check(args.old_stage0.resolve(), old_std, path)
                assert old_s0_rc == 0, f"Expected old stage0 to accept {case.name}"
            if case.old_passed and args.old_selfhost is not None:
                old_std = (args.old_std or std_dir).resolve()
                old_sh_rc, _ = run_check(args.old_selfhost.resolve(), old_std, path)
                assert old_sh_rc == 0, f"Expected old selfhost to accept {case.name}"
            print(f"PASS {case.name}")

        verify_runtime_sanitizers(stage0, std_dir, work, "s0", run_interp=False)
        verify_runtime_sanitizers(selfhost, std_dir, work, "sh", run_interp=(selfhost != stage0))
        print("PASS runtime_interp_strict_and_asan_ubsan_lsan")

    print(json.dumps({"ok": True, "cases": len(CASES), "runtime_sanitizers": True}))


if __name__ == "__main__":
    main()
