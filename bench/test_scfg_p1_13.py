#!/usr/bin/env python3
"""Standalone disjoint verification harness for RFC P1-13 SCFG boundaries.

Tests both Stage 0 (qqc --safety-cfg-shadow) and Selfhost (bin/qq --safety-cfg-shadow)
without touching bench/safety_matrix.py.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from safety_cfg_parity import compare

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class P113Case:
    name: str
    group: str
    expect_scfg: tuple[str, ...]
    source: str
    xfail_baseline: bool = False
    note: str = ""


def _overflow_stores():
    # The named relay swaps both candidate sources and moves the destination.
    for call, stored, pads in (("keep", "x", 61), ("keep", "x", 62), ("relay", "y", 255)):
        names = ",".join(f"a{i}" for i in range(pads))
        params = f"{names} uint, d *Slot, x,y str"
        for changed in ("x", "y"):
            want = ("E130",) if changed == stored else ()
            yield P113Case(f"overflow_store_{pads}_{call}_{changed}", "overflow", want, f"""import std/str
struct Slot: text str
keep({params}): d.text=x
relay({params}): keep({names}, y=x, d=d, x=y)
f() uint uses alloc:
 s=Slot{{"init"}}
 x=str.buf_from("left")
 y=str.buf_from("right")
 {call}({"0," * pads}&s,x.as_str(),y.as_str())
 {changed}.push("grow")
 s.text.len
""")


def _overflow_fnptr_stores():
    # Store-edge joins must keep every high destination and source slot distinct.
    for pads in (62, 255):
        names = ",".join(f"a{i}" for i in range(pads))
        params = f"{names} uint, d *Slot, x,y str"
        types = f"{'uint,' * pads}*Slot,str,str"
        args = f"{'0,' * pads}&s,b.as_str(),\"keep\""
        yield P113Case(f"overflow_fnptr_store_{pads}", "overflow", ("E130",), f"""import std/str
struct Slot: text str
ignore_view({params}): _=x.len
store_view({params}): d.text=x
f(flag bool) uint uses alloc:
 s=Slot{{"init"}}
 b=str.buf_from("owner")
 cb fn({types})=ignore_view
 if flag: cb=store_view
 cb({args})
 b.push("grow")
 s.text.len
""")


def _closure_forward_cases():
    pad_params = ",".join(f"a{i} uint" for i in range(62))
    pad_types = ",".join("uint" for _ in range(62))
    args = ",".join([*("0" for _ in range(62)), "cb"])
    yield P113Case("closure_fnptr_high_slot_invoke_e130", "closures", ("E130",), f"""import std/str
invoke(outer_cb Fn({pad_types}, Fn() uint uses alloc) uint uses alloc, cb Fn() uint uses alloc) uint uses alloc: outer_cb({args})
f() uint uses alloc:
 b=str.buf_from("owner")
 v=b.as_str()
 guard=0
 outer=|{pad_params}, cb Fn() uint uses alloc| {{ _=guard; cb() }}
 hit=|| {{ b.push("realloc_1234567890_abcdefghijklmnopqrstuvwxyz"); b.len }}
 _=invoke(outer,hit)
 v.len
""")


CASES: tuple[P113Case, ...] = (
    *_overflow_stores(),
    *_overflow_fnptr_stores(),
    *_closure_forward_cases(),
    # 1. Closed-world iface multi-impl join
    P113Case(
        name="iface_closed_read_disjoint_ok",
        group="iface_closed",
        expect_scfg=(),
        source="""import std/str
iface Inspector:
 peek(b const *str.Buf) uint
struct LenA: n uint
LenA.peek(b const *str.Buf) uint: b.len + n
struct LenB: n uint
LenB.peek(b const *str.Buf) uint: b.len
f(flag bool) uint uses alloc:
 b = str.buf_from("hello_iface_safe")
 v = b.as_str()
 a = LenA{1}
 c = LenB{2}
 p Inspector = if flag: &a else: &c
 _ = p.peek(&b)
 v.len
""",
    ),
    P113Case(
        name="iface_closed_mut_impl_e130",
        group="iface_closed",
        expect_scfg=("E130",),
        source="""import std/str
iface Worker:
 act(b *str.Buf) uint uses alloc
struct ReadImpl: n uint
ReadImpl.act(b *str.Buf) uint uses alloc: b.len + n
struct MutImpl: n uint
MutImpl.act(b *str.Buf) uint uses alloc:
 b.push("x")
 b.len
f(flag bool) uint uses alloc:
 b = str.buf_from("hello_iface_mut")
 v = b.as_str()
 r = ReadImpl{1}
 m = MutImpl{2}
 p Worker = if flag: &r else: &m
 _ = p.act(&b)
 v.len
""",
    ),
    P113Case(
        name="iface_closed_store_edge_e130",
        group="iface_closed",
        expect_scfg=("E130",),
        source="""import std/str
struct Slot: text str
iface Sink:
 put(v str)
Slot.put(v str): text = v
f() uint uses alloc:
 s = Slot{"init"}
 use b = str.buf_from("stored_view")
 p Sink = &s
 p.put(b.as_str())
 b.push("grow")
 s.text.len
""",
    ),
    # 2. Closed-world fnptr and Fn multi-target join
    P113Case(
        name="fnptr_closed_const_ok",
        group="fnptr_closed",
        expect_scfg=(),
        source="""import std/str
read_a(b const *str.Buf) uint: b.len
read_b(b const *str.Buf) uint: b.len + 1
f(flag bool) uint uses alloc:
 b = str.buf_from("hello_fnptr_ok")
 v = b.as_str()
 cb fn(const *str.Buf) uint = read_a
 if flag: cb = read_b
 _ = cb(&b)
 v.len
""",
    ),
    P113Case(
        name="fnptr_closed_mut_join_e130",
        group="fnptr_closed",
        expect_scfg=("E130",),
        source="""import std/str
read_buf(b *str.Buf) uint: b.len
mut_buf(b *str.Buf) uint uses alloc:
 b.push("!")
 b.len
f(flag bool) uint uses alloc:
 b = str.buf_from("hello_fnptr_mut")
 v = b.as_str()
 cb fn(*str.Buf) uint = read_buf
 if flag: cb = mut_buf
 _ = cb(&b)
 v.len
""",
    ),
    P113Case(
        name="fnptr_closed_store_join_e130",
        group="fnptr_closed",
        expect_scfg=("E130",),
        xfail_baseline=True,
        note="Requires fnptr_stores closed-world StoreEdge join in Tier 1 patch",
        source="""import std/str
struct Slot: text str
ignore_view(d *Slot, v str): _ = v.len
store_view(d *Slot, v str): d.text = v
f(flag bool) uint uses alloc:
 s = Slot{"init"}
 use b = str.buf_from("hello_fnptr_store")
 cb fn(*Slot, str) = ignore_view
 if flag: cb = store_view
 cb(&s, b.as_str())
 b.push("grow")
 s.text.len
""",
    ),
    P113Case(
        name="closure_fn_safe_read_ok",
        group="fnptr_closed",
        expect_scfg=(),
        source="""import std/str
apply(x str, f Fn(str) uint) uint: f(x)
f() uint uses alloc:
 b = str.buf_from("hello_closure_safe")
 apply(b.as_str(), |s| { s.len })
""",
    ),
    # 3. Open iface and open fnptr fallback precision (const *T vs *T)
    P113Case(
        name="open_fnptr_const_preserves_view_ok",
        group="open_boundary",
        expect_scfg=(),
        source="""import std/str
f(p const *str.Buf, cb fn(const *str.Buf) uint) uint:
 v = p.as_str()
 _ = cb(p)
 v.len
""",
    ),
    P113Case(
        name="open_fnptr_mut_invalidates_e130",
        group="open_boundary",
        expect_scfg=("E130",),
        source="""import std/str
f(p *str.Buf, cb fn(*str.Buf) uint) uint:
 v = p.as_str()
 _ = cb(p)
 v.len
""",
    ),
    P113Case(
        name="open_fnptr_const_cell_conservative_e130",
        group="open_boundary",
        expect_scfg=("E130",),
        source="""import std/cell
struct Boxed: c cell.Cell<uint>, data uint[2]
f(p const *Boxed, cb fn(const *Boxed)) uint:
 v = p.data[:]
 cb(p)
 v[0]
""",
    ),
    P113Case(
        name="open_iface_const_preserves_view_ok",
        group="open_boundary",
        expect_scfg=(),
        xfail_baseline=True,
        note="Open iface fallback sets mut_p=~0 without const-ptr refinement on baseline",
        source="""import std/str
iface OpenReader:
 measure(p const *str.Buf) uint
f(r OpenReader, p const *str.Buf) uint:
 v = p.as_str()
 _ = r.measure(p)
 v.len
""",
    ),
    P113Case(
        name="open_iface_mut_invalidates_e130",
        group="open_boundary",
        expect_scfg=("E130",),
        source="""import std/str
iface OpenWriter:
 touch(p *str.Buf) uint
f(w OpenWriter, p *str.Buf) uint:
 v = p.as_str()
 _ = w.touch(p)
 v.len
""",
    ),
    # 4. Extern FFI pointer and view aliasing (P1-13 Section 3.3 soundness gap)
    P113Case(
        name="extern_mut_ptr_invalidates_view_e130",
        group="extern_ffi",
        expect_scfg=("E130",),
        xfail_baseline=True,
        note="Red on c9166cd due to RK_EXTERN zero summary, green with unknown_extern_summary",
        source="""struct Buf: data byte[16]
extern "c_mut_buf" c_mut_buf(p *Buf) uses mem
f(p *Buf) uint uses mem:
 v = p.data[..]
 c_mut_buf(p)
 v.len
""",
    ),
    P113Case(
        name="extern_ret_view_borrows_arg_e130",
        group="extern_ffi",
        expect_scfg=("E130",),
        xfail_baseline=True,
        note="Red on c9166cd due to RK_EXTERN zero summary, green with unknown_extern_summary",
        source="""struct Buf: data byte[16]
extern "c_slice_of" c_slice_of(p const *Buf) str uses mem
f(p *Buf) uint uses mem:
 v = c_slice_of(p)
 p.data[0]=0
 v.len
""",
    ),
    P113Case(
        name="extern_const_ptr_preserves_view_ok",
        group="extern_ffi",
        expect_scfg=(),
        source="""struct Buf: data byte[16]
extern "c_peek_buf" c_peek_buf(p const *Buf) uint uses mem
f(p const *Buf) uint uses mem:
 v = p.data[..]
 _ = c_peek_buf(p)
 v.len
""",
    ),
    P113Case(
        name="extern_global_escape_local_ptr_e122",
        group="extern_ffi",
        expect_scfg=("E122",),
        xfail_baseline=True,
        note="Red on c9166cd due to RK_EXTERN zero summary, green with unknown_extern_summary",
        source="""extern "c_register" c_register(p const *uint) uses mem state
f() uses mem state:
 x uint = 7
 c_register(&x)
""",
    ),
    # 5. Callback and closure capture lifetime soundness
    P113Case(
        name="callback_safe_local_capture_ok",
        group="callbacks",
        expect_scfg=(),
        source="""import std/str
run_cb(f Fn() uint) uint: f()
f() uint uses alloc:
 b = str.buf_from("safe_capture")
 run_cb(|| { b.len })
""",
    ),
    P113Case(
        name="callback_escaping_capture_e122",
        group="callbacks",
        expect_scfg=("E122",),
        source="""f() Fn() uint:
 x uint = 42
 || { x }
""",
    ),
    P113Case(
        name="callback_invalidated_capture_e130",
        group="callbacks",
        expect_scfg=("E130", "E132"),
        source="""import std/str
gate(keep Fn() uint, n uint) uint: keep()
f() uint uses alloc mem:
 b = str.buf_from("stale_capture")
 gate(|| b.len, trust { b.close(); 0 })
""",
    ),
    P113Case("closure_direct_capture_mut_e130", "closures", ("E130",), """import std/str
main() int uses io alloc:
 b=str.buf_from("hello")
 v=b.as_str()
 cb=|| { b.push(" world_realloc_1234567890_aaaaaaaaaaaaaaaaaaaaaa") }
 cb()
 puts(v)
 0
"""),
    P113Case("closure_direct_capture_close_e130", "closures", ("E123", "E130"), """import std/str
main() int uses io alloc:
 b=str.buf_from("hello")
 v=b.as_str()
 cb=|| { b.close() }
 cb()
 puts(v)
 0
"""),
    P113Case("closure_high_slot_invoke_precision", "closures", ("E130",), f"""import std/str
apply({','.join(f'a{i}' for i in range(62))} uint, hit Fn() uint uses alloc, miss Fn() uint uses alloc) uint uses alloc: hit()
f() uint uses alloc:
 a=str.buf_from("first")
 va=a.as_str()
 b=str.buf_from("second")
 vb=b.as_str()
 hit=|| {{ a.push(" world_realloc_1234567890_aaaaaaaaaaaaaaaaaaaaaa"); a.len }}
 miss=|| {{ b.push(" world_realloc_1234567890_aaaaaaaaaaaaaaaaaaaaaa"); b.len }}
 _=apply({"0," * 62}hit,miss)
 va.len
 vb.len
"""),
    P113Case("closure_callback_summary_invoke_e130", "closures", ("E130",), """import std/str
invoke(outer_cb Fn(Fn() uint uses alloc) uint uses alloc, cb Fn() uint uses alloc) uint uses alloc: outer_cb(cb)
f() uint uses alloc:
 b=str.buf_from("owner")
 v=b.as_str()
 guard=0
 outer=|cb Fn() uint uses alloc| { _=guard; cb() }
 hit=|| { b.push("realloc_1234567890_abcdefghijklmnopqrstuvwxyz"); b.len }
 _=invoke(outer,hit)
 v.len
"""),
    # 6. Closure parameters, projected stores, and conservative environment aliases
    P113Case("closure_forward_const_read_ok", "closures", (), """import std/str
apply(cb Fn(const *str.Buf) uint, p const *str.Buf) uint: cb(p)
f(p const *str.Buf, cb Fn(const *str.Buf) uint) uint:
 v = p.as_str()
 _ = apply(cb, p)
 v.len
"""),
    P113Case("closure_const_capture_alias_e132_e130", "closures", ("E130", "E132"), """import std/str
f() uint uses alloc:
 b = str.buf_from("owner")
 v = b.as_str()
 ptr = &b
 cb Fn(const *str.Buf) uint uses alloc = |p| { ptr.push("x"); p.len }
 _ = cb(&b)
 v.len
"""),
    P113Case("closure_const_cell_e130", "closures", ("E130",), """import std/cell
struct Boxed: c cell.Cell<uint>, data uint[2]
f(p const *Boxed, cb Fn(const *Boxed)) uint:
 v = p.data[:]
 cb(p)
 v[0]
"""),
    P113Case("closure_store_direct_e130", "closures", ("E130",), """import std/str
struct Slot: text str
f() uint uses alloc:
 s = Slot{"init"}
 b = str.buf_from("owner")
 cb Fn(*Slot, str) = |d,v| { d.text = v }
 cb(&s, b.as_str())
 b.push("x")
 s.text.len
"""),
    P113Case("closure_store_forward_join_e130", "closures", ("E130",), """import std/str
struct Slot: text str
apply(d *Slot, v str, cb Fn(*Slot, str)): cb(d, v)
f(flag bool) uint uses alloc:
 s = Slot{"init"}
 b = str.buf_from("owner")
 cb Fn(*Slot, str) = |d,v| { _ = v.len }
 if flag: cb = |d,v| { d.text = v }
 apply(&s, b.as_str(), cb)
 b.push("x")
 s.text.len
"""),
    P113Case("closure_open_stack_escape_e122", "closures", ("E122",), """import std/str
f(cb Fn(const *str.Buf) uint) uint uses alloc:
 b = str.buf_from("owner")
 cb(&b)
"""),
    P113Case("closure_overflow_return_e130", "closures", ("E130",), f"""import std/str
f(p *str.Buf, cb Fn({"uint, " * 63}const *str.Buf) str) uint uses alloc:
 v = cb({"0, " * 63}p)
 p.push("grow")
 v.len
"""),
    P113Case("closure_overflow_global_e122", "closures", ("E122",), f"""import std/str
mut count = 0
f(cb Fn({"uint, " * 63}const *str.Buf) uint uses state) uint uses alloc state:
 b = str.buf_from("owner")
 cb({"0, " * 63}&b)
"""),
    P113Case("closure_overflow_mutation_e130", "closures", ("E130",), f"""import std/str
f(p *str.Buf, q const *str.Buf, cb Fn({"uint, " * 62}const *str.Buf, *str.Buf) uint) uint:
 v = p.as_str()
 _ = cb({"0, " * 62}q, p)
 v.len
"""),
    *(P113Case(f"closure_slice_{name}", "closures", expected, f"""import std/str
f(p {qual}[]str.Buf, cb Fn({qual}[]str.Buf) uint) uint:
 v = p[0].as_str()
 _ = cb(p)
 v.len
""") for name, qual, expected in (("mutable_e130", "", ("E130",)), ("readonly_ok", "const ", ()))),
    # 7. Deep reverse-order call chains (summary fixpoint convergence)
    P113Case("summary_chain_depth8_mut_e130", "summary_chain", ("E130",), """import std/str
f0(b *str.Buf) uses alloc: f1(b)
f1(b *str.Buf) uses alloc: f2(b)
f2(b *str.Buf) uses alloc: f3(b)
f3(b *str.Buf) uses alloc: f4(b)
f4(b *str.Buf) uses alloc: f5(b)
f5(b *str.Buf) uses alloc: f6(b)
f6(b *str.Buf) uses alloc: f7(b)
f7(b *str.Buf) uses alloc: b.push("grow")
f() uint uses alloc:
 b = str.buf_from("init")
 s = b.as_str()
 f0(&b)
 s.len
"""),
    P113Case("summary_chain_depth8_read_ok", "summary_chain", (), """import std/str
r0(b const *str.Buf) uint: r1(b)
r1(b const *str.Buf) uint: r2(b)
r2(b const *str.Buf) uint: r3(b)
r3(b const *str.Buf) uint: r4(b)
r4(b const *str.Buf) uint: r5(b)
r5(b const *str.Buf) uint: r6(b)
r6(b const *str.Buf) uint: r7(b)
r7(b const *str.Buf) uint: b.len
f() uint uses alloc:
 b = str.buf_from("init")
 s = b.as_str()
 _ = r0(&b)
 s.len
"""),
    # 8. Owning if/elif/match bindings scope-exit drops
    P113Case("branch_if_opt_owner_escape_e130", "branch_drops", ("E130",), """import std/str
make_opt(flag bool) ?str.Buf uses alloc: if flag: str.buf_from("owned") else: none
f(flag bool) uint uses alloc:
 s = "init"
 if b = make_opt(flag): s = b.as_str()
 s.len
"""),
    P113Case("branch_elif_opt_owner_escape_e130", "branch_drops", ("E130",), """import std/str
make_opt(flag bool) ?str.Buf uses alloc: if flag: str.buf_from("owned") else: none
f(a, c bool) uint uses alloc:
 s = "init"
 if a: _ = 0
 elif b = make_opt(c): s = b.as_str()
 s.len
"""),
    P113Case("branch_match_opt_owner_escape_e130", "branch_drops", ("E130",), """import std/str
enum OptBuf: None, Some(b str.Buf)
make_opt(flag bool) OptBuf uses alloc: if flag: OptBuf.Some(str.buf_from("owned")) else: OptBuf.None
f(flag bool) uint uses alloc:
 s = "init"
 match make_opt(flag):
  OptBuf.Some(b): s = b.as_str()
  OptBuf.None: _ = 0
 s.len
"""),
    P113Case("branch_if_opt_const_ptr_borrow_ok", "branch_drops", (), """import std/str
f(p const *?str.Buf) uint:
 s = "init"
 if b = *p: s = b.as_str()
 s.len
"""),
    P113Case("branch_match_ptr_enum_borrow_ok", "branch_drops", (), """import std/str
enum Holder: Owned(b str.Buf), Empty
f(h const *Holder) uint:
 s = "init"
 match h:
  Holder.Owned(b): s = b.as_str()
  Holder.Empty: _ = 0
 s.len
"""),
    # 9. Owning tuple unpack moves and view invalidation
    P113Case("unpack_owning_tuple_use_after_move_e123", "tuple_unpack", ("E123", "E130"), """import std/str
f() uint uses alloc:
 p = (str.buf_from("first"), 1)
 a, _ = p
 _ = a.len
 p.0.as_str().len
"""),
    P113Case("unpack_owning_tuple_view_inval_e130", "tuple_unpack", ("E130",), """import std/str
f() uint uses alloc:
 p = (str.buf_from("first"), 1)
 s = p.0.as_str()
 a, _ = p
 a.push("grow")
 s.len
"""),
    P113Case("unpack_owning_tuple_valid_ok", "tuple_unpack", (), """import std/str
f() uint uses alloc:
 p = (str.buf_from("first"), str.buf_from("second"))
 a, b = p
 a.len + b.len
"""),
    # 10. Call-returned pointers and slices (stores, field mutations, closes)
    P113Case("call_ptr_box_assign_escape_e130", "call_returned_ptr", ("E130",), """import std/box
import std/str
f() uint uses alloc:
 bx = box.new("init")
 if true:
  b = str.buf_from("temp")
  *bx.as_mut() = b.as_str()
 bx.get().len
"""),
    P113Case("call_ptr_struct_field_assign_escape_e130", "call_returned_ptr", ("E130",), """import std/str
struct Holder: s str
id_ptr(h *Holder) *Holder: h
f() uint uses alloc:
 h = Holder{"init"}
 if true:
  b = str.buf_from("temp")
  id_ptr(&h).s = b.as_str()
 h.s.len
"""),
    P113Case("call_ptr_vec_push_escape_e130", "call_returned_ptr", ("E130",), """import std/box
import std/str
import std/vec
f() uint uses alloc:
 bx = box.new(vec.new<str>())
 if true:
  b = str.buf_from("temp")
  bx.as_mut().push(b.as_str())
 bx.as_ref()[0].len
"""),
    P113Case("call_slice_index_assign_escape_e130", "call_returned_ptr", ("E130",), """import std/str
import std/vec
get_sl(v *Vec<str>) []str: v.as_slice()
f() uint uses alloc:
 v = vec.new<str>()
 v.push("init")
 if true:
  b = str.buf_from("temp")
  get_sl(&v)[0] = b.as_str()
 v[0].len
"""),
    P113Case("call_ptr_direct_close_e130", "call_returned_ptr", ("E130",), """import std/str
id_buf(b *str.Buf) *str.Buf: b
f() uint uses alloc:
 b = str.buf_from("hello")
 s = b.as_str()
 id_buf(&b).close()
 s.len
"""),
    P113Case("call_ptr_nested_field_mut_e130", "call_returned_ptr", ("E130",), """import std/str
struct Wrap: b str.Buf
id_wrap(w *Wrap) *Wrap: w
f() uint uses alloc:
 w = Wrap{str.buf_from("hello")}
 s = w.b.as_str()
 id_wrap(&w).b.push("grow")
 s.len
"""),
    P113Case("call_ptr_read_const_ok", "call_returned_ptr", (), """import std/str
struct Wrap: b str.Buf
id_const(w const *Wrap) const *Wrap: w
f() uint uses alloc:
 w = Wrap{str.buf_from("hello")}
 s = w.b.as_str()
 n = id_const(&w).b.len
 n + s.len
"""),
    # 11. Owning container metadata writes (Vec/str.Buf clear, truncate, pop)
    P113Case("container_vec_clear_view_e130", "container_meta", ("E130",), """import std/str
import std/vec
f() uint uses alloc:
 v = vec.new<str.Buf>()
 v.push(str.buf_from("one"))
 s = v[0].as_str()
 v.clear()
 s.len
"""),
    P113Case("container_vec_truncate_view_e130", "container_meta", ("E130",), """import std/str
import std/vec
f() uint uses alloc:
 v = vec.new<str.Buf>()
 v.push(str.buf_from("one"))
 v.push(str.buf_from("two"))
 s = v[1].as_str()
 v.truncate(1)
 s.len
"""),
    P113Case("container_vec_pop_view_e130", "container_meta", ("E130",), """import std/str
import std/vec
f() uint uses alloc:
 v = vec.new<str.Buf>()
 v.push(str.buf_from("one"))
 s = v[0].as_str()
 if p = v.pop(): p.close()
 s.len
"""),
    P113Case("container_buf_clear_view_e130", "container_meta", ("E130",), """import std/str
f() uint uses alloc:
 b = str.buf_from("hello")
 s = b.as_str()
 b.clear()
 s.len
"""),
    P113Case("container_buf_truncate_view_e130", "container_meta", ("E130",), """import std/str
f() uint uses alloc:
 b = str.buf_from("hello")
 s = b.as_str()
 b.truncate(2)
 s.len
"""),
    P113Case("container_vec_clear_then_repush_ok", "container_meta", (), """import std/str
import std/vec
f() uint uses alloc:
 v = vec.new<str>()
 if true:
  b = str.buf_from("temp")
  v.push(b.as_str())
  v.clear()
 v.push("lit")
 v[0].len
"""),
)


def run_shadow(binary: Path, src: Path, env: dict[str, str]) -> tuple[dict, str]:
    cp = subprocess.run(
        [str(binary), "check", "--json", "--safety-cfg-shadow", str(src)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if cp.returncode < 0:
        return {}, f"crash rc={cp.returncode}: {cp.stderr}"
    try:
        data = json.loads(cp.stdout)
    except json.JSONDecodeError as exc:
        return {}, f"bad json: {exc}: {cp.stdout[:200]}"
    shadow = data.get("safety_cfg_shadow")
    if not isinstance(shadow, dict) or not shadow.get("ok"):
        return {}, f"shadow failed: {shadow}"
    return shadow, ""


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    ap.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    ap.add_argument("--strict", action="store_true", help="Fail on baseline xfail cases too")
    ap.add_argument("-k", "--filter", default="", help="Substring filter on case name")
    args = ap.parse_args(argv)

    s0 = args.stage0.resolve()
    sh = args.selfhost.resolve()
    for label, path in (("stage0", s0), ("selfhost", sh)):
        if not path.is_file():
            print(f"error: {label} binary not found: {path}", file=sys.stderr)
            return 2

    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    selected = [c for c in CASES if args.filter in c.name]
    passed = failed = xfailed = xpassed = 0

    with tempfile.TemporaryDirectory(prefix="qq_p1_13_") as td:
        for case in selected:
            src = Path(td) / f"{case.name}.qq"
            src.write_text(case.source, encoding="utf-8")
            r0, err0 = run_shadow(s0, src, env)
            r1, err1 = run_shadow(sh, src, env)
            c0, c1 = (sorted({f["code"] for f in report.get("findings", [])}) for report in (r0, r1))
            want = sorted(case.expect_scfg)
            parity = bool(r0 and r1)
            if parity:
                try:
                    compare(r0, r1)
                    assert not r0["fns_widened"], "widened function"
                except AssertionError as error:
                    parity, err0 = False, str(error)
            matched = parity and c0 == want
            if matched:
                if case.xfail_baseline and not args.strict:
                    xpassed += 1
                    status = "XPASS"
                else:
                    passed += 1
                    status = "PASS"
            elif case.xfail_baseline and not args.strict and parity:
                xfailed += 1
                status = "XFAIL"
            else:
                failed += 1
                status = "FAIL"
            detail = ""
            if not parity:
                detail = f" [PARITY MISMATCH s0={c0} sh={c1} {err0} {err1}]"
            elif status in ("FAIL", "XFAIL"):
                detail = f" [want={want} got={c0}]"
            print(f"{status:5s} {case.group:14s} {case.name}{detail}")

    print(f"\nSummary: {passed} PASS, {xpassed} XPASS, {xfailed} XFAIL, {failed} FAIL (total={len(selected)}, strict={args.strict})")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
