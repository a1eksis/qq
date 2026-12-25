#!/usr/bin/env python3
"""Verify element-field cleanup diagnostics across Stage 0 and Selfhost."""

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
    old_stage0_fail: bool = False
    old_selfhost_fail: bool = False
    old_selfhost_trap: bool = False


CASES = (
    # Slice parameter element pointer field close and direct close
    Case(
        "slice_param_elem_field_close",
        "struct Boxed:\n"
        " v int\n"
        "Boxed.close():\n"
        " _ = v\n"
        "struct Holder:\n"
        " b Boxed\n"
        "f(xs []Holder):\n"
        " p = &xs[0]\n"
        " p.b.close()\n"
        "main():\n"
        " arr = [Holder{b=Boxed{v=1}}]\n"
        " f(arr[..])\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
        old_selfhost_trap=True,
    ),
    Case(
        "slice_param_elem_ptr_close",
        "struct Boxed:\n"
        " v int\n"
        "Boxed.close():\n"
        " _ = v\n"
        "f(xs []Boxed):\n"
        " p = &xs[0]\n"
        " p.close()\n"
        "main():\n"
        " arr = [Boxed{v=1}]\n"
        " f(arr[..])\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "slice_param_subslice_field_close",
        "import std/vec\n"
        "struct Holder:\n"
        " buf vec.Vec<int>\n"
        "f(xs []Holder) uses alloc:\n"
        " s = xs[..]\n"
        " p = &s[0]\n"
        " p.buf.close()\n"
        "main() uses alloc:\n"
        " use v = vec.new<Holder>()\n"
        " b = vec.new<int>()\n"
        " b.push(7)\n"
        " v.push(Holder{buf=b})\n"
        " f(v[..])\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
        old_selfhost_trap=True,
    ),
    Case(
        "slice_param_nested_field_close",
        "struct Boxed:\n"
        " v int\n"
        "Boxed.close():\n"
        " _ = v\n"
        "struct Inner:\n"
        " b Boxed\n"
        "struct Outer:\n"
        " inner Inner\n"
        "f(xs []Outer):\n"
        " p = &xs[0]\n"
        " p.inner.b.close()\n"
        "main():\n"
        " arr = [Outer{inner=Inner{b=Boxed{v=1}}}]\n"
        " f(arr[..])\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
        old_selfhost_trap=True,
    ),
    Case(
        "slice_param_wrapper_field_close",
        "struct Boxed:\n"
        " v int\n"
        "Boxed.close():\n"
        " _ = v\n"
        "struct Holder:\n"
        " b Boxed\n"
        "struct Link:\n"
        " p *Holder\n"
        "f(xs []Holder):\n"
        " h = Link{p=&xs[0]}\n"
        " h.p.b.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    # Slice derived from use Vec element pointer field close
    Case(
        "use_vec_slice_elem_field_close_view",
        "import std/vec\n"
        "import std/io\n"
        "struct Holder:\n"
        " buf vec.Vec<int>\n"
        "main() uses alloc io:\n"
        " use v = vec.new<Holder>()\n"
        " b = vec.new<int>()\n"
        " b.push(123456789)\n"
        " v.push(Holder{buf=b})\n"
        " s = v[..]\n"
        " p = &s[0]\n"
        " view = p.buf[..]\n"
        " p.buf.close()\n"
        ' io.println(f"view={view[0]}")\n',
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "use_vec_slice_elem_field_close_no_view",
        "import std/vec\n"
        "struct Holder:\n"
        " buf vec.Vec<int>\n"
        "main() uses alloc:\n"
        " use v = vec.new<Holder>()\n"
        " b = vec.new<int>()\n"
        " b.push(1)\n"
        " v.push(Holder{buf=b})\n"
        " s = v[..]\n"
        " p = &s[0]\n"
        " p.buf.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "use_vec_slice_wrapper_field_close",
        "import std/vec\n"
        "struct Holder:\n"
        " buf vec.Vec<int>\n"
        "struct Link:\n"
        " p *Holder\n"
        "main() uses alloc:\n"
        " use v = vec.new<Holder>()\n"
        " b = vec.new<int>()\n"
        " b.push(1)\n"
        " v.push(Holder{buf=b})\n"
        " s = v[..]\n"
        " h = Link{p=&s[0]}\n"
        " h.p.buf.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "use_vec_direct_elem_ptr_buf_close",
        "import std/vec\n"
        "struct Holder:\n"
        " buf vec.Vec<int>\n"
        "main() uses alloc:\n"
        " use v = vec.new<Holder>()\n"
        " b = vec.new<int>()\n"
        " b.push(1)\n"
        " v.push(Holder{buf=b})\n"
        " p = &v[0]\n"
        " p.buf.close()\n",
        ("E123",),
    ),
    Case(
        "use_vec_direct_elem_ptr_custom_close",
        "import std/vec\n"
        "struct Boxed:\n"
        " v int\n"
        "Boxed.close():\n"
        " _ = v\n"
        "struct Holder:\n"
        " b Boxed\n"
        "main() uses alloc:\n"
        " use v = vec.new<Holder>()\n"
        " v.push(Holder{b=Boxed{v=1}})\n"
        " p = &v[0]\n"
        " p.b.close()\n",
        ("E123",),
    ),
    Case(
        "vec_param_elem_ptr_field_close",
        "import std/vec\n"
        "struct Holder:\n"
        " buf vec.Vec<int>\n"
        "f(v *vec.Vec<Holder>) uses alloc:\n"
        " p = &v[0]\n"
        " p.buf.close()\n"
        "main() uses alloc:\n"
        " use v = vec.new<Holder>()\n"
        " b = vec.new<int>()\n"
        " b.push(1)\n"
        " v.push(Holder{buf=b})\n"
        " f(&v)\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "vec_param_indexed_elem_field_close",
        "import std/vec\n"
        "struct Boxed:\n"
        " v int\n"
        "Boxed.close():\n"
        " _ = v\n"
        "struct Holder:\n"
        " b Boxed\n"
        "f(v *vec.Vec<Holder>):\n"
        " v[0].b.close()\n"
        "main() uses alloc:\n"
        " use v = vec.new<Holder>()\n"
        " v.push(Holder{b=Boxed{v=1}})\n"
        " f(&v)\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "global_vec_indexed_elem_field_close",
        "import std/vec\n"
        "struct Boxed:\n"
        " v int\n"
        "Boxed.close():\n"
        " _ = v\n"
        "struct Holder:\n"
        " b Boxed\n"
        "mut g = vec.new<Holder>()\n"
        "main() uses alloc state:\n"
        " g.push(Holder{b=Boxed{v=1}})\n"
        " g[0].b.close()\n"
        " g.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "array_slice_elem_field_close",
        "struct Boxed:\n"
        " v int\n"
        "Boxed.close():\n"
        " _ = v\n"
        "struct Holder:\n"
        " b Boxed\n"
        "main():\n"
        " arr = [Holder{b=Boxed{v=1}}]\n"
        " s = arr[..]\n"
        " p = &s[0]\n"
        " p.b.close()\n",
        ("E123",),
    ),
    # Mutable global container and struct field pointer close
    Case(
        "global_vec_elem_field_close_view",
        "import std/vec\n"
        "import std/io\n"
        "struct Holder:\n"
        " buf vec.Vec<int>\n"
        "mut g = vec.new<Holder>()\n"
        "main() uses alloc io state:\n"
        " b = vec.new<int>()\n"
        " b.push(424242)\n"
        " g.push(Holder{buf=b})\n"
        " p = &g[0]\n"
        " view = p.buf[..]\n"
        " p.buf.close()\n"
        ' io.println(f"view={view[0]}")\n',
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
        old_selfhost_trap=True,
    ),
    Case(
        "global_vec_slice_elem_field_close",
        "import std/vec\n"
        "struct Holder:\n"
        " buf vec.Vec<int>\n"
        "mut g = vec.new<Holder>()\n"
        "main() uses alloc state:\n"
        " b = vec.new<int>()\n"
        " b.push(1)\n"
        " g.push(Holder{buf=b})\n"
        " s = g[..]\n"
        " p = &s[0]\n"
        " p.buf.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
        old_selfhost_trap=True,
    ),
    Case(
        "global_vec_wrapper_elem_field_close",
        "import std/vec\n"
        "struct Holder:\n"
        " buf vec.Vec<int>\n"
        "struct Link:\n"
        " p *Holder\n"
        "mut g = vec.new<Holder>()\n"
        "main() uses alloc state:\n"
        " b = vec.new<int>()\n"
        " b.push(1)\n"
        " g.push(Holder{buf=b})\n"
        " h = Link{p=&g[0]}\n"
        " h.p.buf.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "global_array_elem_field_close",
        "struct Boxed:\n"
        " v int\n"
        "Boxed.close():\n"
        " _ = v\n"
        "struct Holder:\n"
        " b Boxed\n"
        "mut ga = [Holder{b=Boxed{v=1}}]\n"
        "main() uses state:\n"
        " p = &ga[0]\n"
        " p.b.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
        old_selfhost_trap=True,
    ),
    Case(
        "global_struct_ptr_field_close_view",
        "import std/vec\n"
        "import std/io\n"
        "struct Holder:\n"
        " buf vec.Vec<int>\n"
        "mut gs = Holder{buf=vec.new<int>()}\n"
        "main() uses alloc io state:\n"
        " gs.buf.push(99)\n"
        " p = &gs\n"
        " view = p.buf[..]\n"
        " p.buf.close()\n"
        ' io.println(f"view={view[0]}")\n',
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
        old_selfhost_trap=True,
    ),
    Case(
        "global_struct_wrapper_field_close",
        "import std/vec\n"
        "struct Holder:\n"
        " buf vec.Vec<int>\n"
        "struct Link:\n"
        " p *Holder\n"
        "mut gs = Holder{buf=vec.new<int>()}\n"
        "main() uses alloc state:\n"
        " gs.buf.push(5)\n"
        " h = Link{p=&gs}\n"
        " h.p.buf.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "vec_param_elem_field_addr_close",
        "import std/str\n"
        "import std/vec\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "f(v *vec.Vec<Holder>) uses alloc:\n"
        " p = &v[0].b\n"
        " p.close()\n"
        "main() uses alloc:\n"
        " use v = vec.new<Holder>()\n"
        " v.push(Holder{b=str.buf_from(\"hi\")})\n"
        " f(&v)\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "vec_param_nested_elem_field_addr_close",
        "import std/str\n"
        "import std/vec\n"
        "struct Inner:\n"
        " b str.Buf\n"
        "struct Outer:\n"
        " inn Inner\n"
        "f(v *vec.Vec<Outer>) uses alloc:\n"
        " p = &v[0].inn.b\n"
        " p.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "vec_param_elem_field_addr_wrapper_close",
        "import std/str\n"
        "import std/vec\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "struct Link:\n"
        " p *str.Buf\n"
        "f(v *vec.Vec<Holder>) uses alloc:\n"
        " lk = Link{p=&v[0].b}\n"
        " lk.p.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "vec_param_elem_nested_addr_then_field_close",
        "import std/str\n"
        "import std/vec\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "struct Mid:\n"
        " h Holder\n"
        "struct Top:\n"
        " m Mid\n"
        "f(v *vec.Vec<Top>) uses alloc:\n"
        " p = &v[0].m\n"
        " p.h.b.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "vec_param_elem_nested_addr_wrapper_field_close",
        "import std/str\n"
        "import std/vec\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "struct Mid:\n"
        " h Holder\n"
        "struct Top:\n"
        " m Mid\n"
        "struct Link:\n"
        " p *Mid\n"
        "f(v *vec.Vec<Top>) uses alloc:\n"
        " lk = Link{p=&v[0].m}\n"
        " lk.p.h.b.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "vec_param_elem_field_addr_defer_close",
        "import std/str\n"
        "import std/vec\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "f(v *vec.Vec<Holder>) uses alloc:\n"
        " p = &v[0].b\n"
        " defer p.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "vec_param_elem_field_addr_drop_val",
        "import std/str\n"
        "import std/vec\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "f(v *vec.Vec<Holder>) uses alloc:\n"
        " p = &v[0].b\n"
        " drop_val(p)\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "vec_param_elem_field_addr_helper_close",
        "import std/str\n"
        "import std/vec\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "retire(b *str.Buf) uses alloc:\n"
        " b.close()\n"
        "f(v *vec.Vec<Holder>) uses alloc:\n"
        " p = &v[0].b\n"
        " retire(p)\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "vec_param_elem_field_addr_deref_close",
        "import std/str\n"
        "import std/vec\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "f(v *vec.Vec<Holder>) uses alloc:\n"
        " p = &v[0].b\n"
        " (*p).close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "vec_param_elem_field_addr_getter_close",
        "import std/str\n"
        "import std/vec\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "get_buf(h *Holder) *str.Buf:\n"
        " &h.b\n"
        "f(v *vec.Vec<Holder>) uses alloc:\n"
        " p = get_buf(&v[0])\n"
        " p.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "vec_param_elem_field_addr_two_step_close",
        "import std/str\n"
        "import std/vec\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "f(v *vec.Vec<Holder>) uses alloc:\n"
        " p = &v[0]\n"
        " q = &p.b\n"
        " q.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "vec_param_recursive_children_field_addr_close",
        "import std/vec\n"
        "struct Node:\n"
        " children vec.Vec<Node>\n"
        "f(v *vec.Vec<Node>) uses alloc:\n"
        " p = &v[0].children\n"
        " p.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "vec_double_ptr_param_elem_field_addr_close",
        "import std/str\n"
        "import std/vec\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "f(v **vec.Vec<Holder>) uses alloc:\n"
        " p = &(*v)[0].b\n"
        " p.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "box_param_as_mut_field_addr_close",
        "import std/str\n"
        "import std/box\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "f(bx *box.Box<Holder>) uses alloc:\n"
        " h = bx.as_mut()\n"
        " p = &h.b\n"
        " p.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "box_param_as_mut_wrapper_field_addr_close",
        "import std/str\n"
        "import std/box\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "struct Link:\n"
        " p *str.Buf\n"
        "f(bx *box.Box<Holder>) uses alloc:\n"
        " h = bx.as_mut()\n"
        " lk = Link{p=&h.b}\n"
        " lk.p.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "map_param_get_mut_field_addr_close",
        "import std/str\n"
        "import std/map\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "f(m *map.Map<int, Holder>) uses alloc:\n"
        " if h = m.get_mut(1):\n"
        "  p = &h.b\n"
        "  p.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "map_param_entry_field_addr_close",
        "import std/str\n"
        "import std/map\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "f(m *map.Map<int, Holder>) uses alloc:\n"
        " h = m.entry(1)\n"
        " p = &h.b\n"
        " p.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "owned_map_param_val_mut_at_field_addr_close",
        "import std/str\n"
        "import std/owned_map\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "f(m *owned_map.OwnedStrMap<Holder>) uses alloc:\n"
        " h = m.val_mut_at(0)\n"
        " p = &h.b\n"
        " p.close()\n",
        ("E123",),
        old_stage0_fail=True,
        old_selfhost_fail=True,
    ),
    Case(
        "slice_param_elem_field_addr_close",
        "import std/str\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "f(xs []Holder) uses alloc:\n"
        " p = &xs[0].b\n"
        " p.close()\n",
        ("E123",),
    ),
    Case(
        "local_vec_elem_field_addr_close",
        "import std/str\n"
        "import std/vec\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "main() uses alloc:\n"
        " use v = vec.new<Holder>()\n"
        " v.push(Holder{b=str.buf_from(\"hi\")})\n"
        " p = &v[0].b\n"
        " p.close()\n",
        ("E123",),
    ),
    Case(
        "global_vec_elem_field_addr_close",
        "import std/str\n"
        "import std/vec\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "mut g = vec.new<Holder>()\n"
        "main() uses alloc state:\n"
        " g.push(Holder{b=str.buf_from(\"hi\")})\n"
        " p = &g[0].b\n"
        " p.close()\n"
        " g.close()\n",
        ("E123",),
    ),
    # Positive controls
    Case(
        "ok_param_struct_field_ptr_close",
        "import std/str\n"
        "struct Pair:\n"
        " a str.Buf\n"
        " b str.Buf\n"
        "f(h *Pair) uses alloc:\n"
        " p = &h.a\n"
        " p.close()\n"
        " _ = h.b.len\n",
        (),
    ),
    Case(
        "ok_param_struct_vec_field_whole_ptr_close",
        "import std/vec\n"
        "struct Wrap:\n"
        " items vec.Vec<int>\n"
        " other vec.Vec<int>\n"
        "f(w *Wrap) uses alloc:\n"
        " p = &w.items\n"
        " p.close()\n"
        " _ = w.other.len\n",
        (),
    ),
    Case(
        "ok_param_vec_direct_ptr_close",
        "import std/str\n"
        "import std/vec\n"
        "f(v *vec.Vec<str.Buf>) uses alloc:\n"
        " p = v\n"
        " p.close()\n",
        (),
    ),
    Case(
        "ok_param_recursive_vec_whole_close",
        "import std/vec\n"
        "struct Node:\n"
        " children vec.Vec<Node>\n"
        "f(v *vec.Vec<Node>) uses alloc:\n"
        " p = v\n"
        " p.close()\n"
        "g(n *Node) uses alloc:\n"
        " p = &n.children\n"
        " p.close()\n",
        (),
    ),
    Case(
        "ok_local_struct_field_ptr_reinit",
        "import std/str\n"
        "struct Pair:\n"
        " a str.Buf\n"
        " b str.Buf\n"
        "main() uses alloc:\n"
        " h = Pair{a=str.buf_from(\"x\") b=str.buf_from(\"y\")}\n"
        " p = &h.a\n"
        " p.close()\n"
        " h.a = str.buf_from(\"z\")\n",
        (),
    ),
    Case(
        "ok_trust_vec_param_elem_field_addr_close",
        "import std/str\n"
        "import std/vec\n"
        "struct Holder:\n"
        " b str.Buf\n"
        "f(v *vec.Vec<Holder>) uses alloc:\n"
        " trust { p = &v[0].b; p.close() }\n",
        (),
    ),
    Case(
        "ok_slice_elem_non_owning_mutation",
        "import std/vec\n"
        "struct Holder:\n"
        " tag int\n"
        " buf vec.Vec<int>\n"
        "bump(xs []Holder):\n"
        " p = &xs[0]\n"
        " p.tag += 1\n"
        "main() uses alloc:\n"
        " use v = vec.new<Holder>()\n"
        " b = vec.new<int>()\n"
        " b.push(10)\n"
        " v.push(Holder{tag=1 buf=b})\n"
        " bump(v[..])\n"
        " assert(v[0].tag == 2)\n",
        (),
    ),
    Case(
        "ok_global_elem_non_owning_mutation",
        "import std/vec\n"
        "struct Holder:\n"
        " tag int\n"
        " buf vec.Vec<int>\n"
        "mut g = vec.new<Holder>()\n"
        "main() uses alloc state:\n"
        " b = vec.new<int>()\n"
        " b.push(10)\n"
        " g.push(Holder{tag=1 buf=b})\n"
        " p = &g[0]\n"
        " p.tag += 5\n"
        " p.buf.push(20)\n"
        " assert(g[0].tag == 6 && g[0].buf.len == 2)\n"
        " g.close()\n",
        (),
    ),
    Case(
        "ok_vec_pop_and_close",
        "import std/vec\n"
        "struct Holder:\n"
        " buf vec.Vec<int>\n"
        "Holder.close() uses alloc:\n"
        " buf.close()\n"
        "main() uses alloc:\n"
        " use v = vec.new<Holder>()\n"
        " b = vec.new<int>()\n"
        " b.push(42)\n"
        " v.push(Holder{buf=b})\n"
        " if item = v.pop():\n"
        "  assert(item.buf[0] == 42)\n"
        "  item.close()\n",
        (),
    ),
    Case(
        "ok_vec_swap_remove_and_close",
        "import std/vec\n"
        "struct Holder:\n"
        " buf vec.Vec<int>\n"
        "Holder.close() uses alloc:\n"
        " buf.close()\n"
        "main() uses alloc:\n"
        " use v = vec.new<Holder>()\n"
        " b1 = vec.new<int>()\n"
        " b1.push(1)\n"
        " b2 = vec.new<int>()\n"
        " b2.push(2)\n"
        " v.push(Holder{buf=b1})\n"
        " v.push(Holder{buf=b2})\n"
        " dead = v.swap_remove(0)\n"
        " dead.close()\n"
        " assert(v.len == 1 && v[0].buf[0] == 2)\n",
        (),
    ),
    Case(
        "ok_vec_close_after_view_dead",
        "import std/vec\n"
        "struct Holder:\n"
        " buf vec.Vec<int>\n"
        "main() uses alloc:\n"
        " v = vec.new<Holder>()\n"
        " b = vec.new<int>()\n"
        " b.push(77)\n"
        " v.push(Holder{buf=b})\n"
        " s = v[..]\n"
        " p = &s[0]\n"
        " view = p.buf[..]\n"
        " assert(view[0] == 77)\n"
        " v.close()\n",
        (),
    ),
    Case(
        "ok_global_whole_close_via_ptr",
        "import std/vec\n"
        "mut g = vec.new<int>()\n"
        "main() uses alloc state:\n"
        " g.push(11)\n"
        " p = &g\n"
        " p.close()\n"
        " g.push(22)\n"
        " assert(g[0] == 22)\n"
        " g.close()\n",
        (),
    ),
    Case(
        "ok_mix_slice_and_unrelated_ptr_close",
        "struct Boxed:\n"
        " v int\n"
        "Boxed.close():\n"
        " _ = v\n"
        "struct Mix:\n"
        " s []uint\n"
        " p *Boxed\n"
        "f(xs []uint, b *Boxed):\n"
        " m = Mix{s=xs p=b}\n"
        " m.p.close()\n"
        "main():\n"
        " nums = [1, 2]\n"
        " b = Boxed{v=9}\n"
        " m = Mix{s=nums[..] p=&b}\n"
        " m.p.close()\n",
        (),
    ),
)


RUNTIME_POSITIVE = """import std/vec

struct Boxed:
 v int

Boxed.close():
 _ = v

struct Holder:
 tag int
 buf vec.Vec<int>

Holder.close() uses alloc:
 buf.close()

struct Mix:
 s []uint
 p *Boxed

mut g = vec.new<Holder>()
mut g_nums = vec.new<int>()

bump(xs []Holder):
 p = &xs[0]
 p.tag += 3

main() uses alloc state:
 use v = vec.new<Holder>()
 b1 = vec.new<int>()
 b1.push(10)
 b2 = vec.new<int>()
 b2.push(20)
 v.push(Holder{tag=1 buf=b1})
 v.push(Holder{tag=2 buf=b2})
 bump(v[..])
 assert(v[0].tag == 4)
 s = v[..]
 p = &s[0]
 view = p.buf[..]
 assert(view[0] == 10)
 dead = v.swap_remove(0)
 dead.close()
 if popped = v.pop():
  assert(popped.buf[0] == 20)
  popped.close()
 assert(v.len == 0)

 gb = vec.new<int>()
 gb.push(55)
 g.push(Holder{tag=7 buf=gb})
 gp = &g[0]
 gp.tag += 2
 gp.buf.push(66)
 assert(g[0].tag == 9 && g[0].buf.len == 2)
 g.close()

 g_nums.push(100)
 gn = &g_nums
 gn.close()
 g_nums.push(200)
 assert(g_nums[0] == 200)
 g_nums.close()

 nums = [1, 2, 3]
 bx = Boxed{v=5}
 m = Mix{s=nums[..] p=&bx}
 m.p.close()
"""


def run_check(compiler: Path, std_dir: Path, path: Path) -> tuple[int, list[str], str, str]:
    env = dict(os.environ, QQ_STD=str(std_dir), QQ_NO_CACHE="1")
    res = subprocess.run(
        [str(compiler), "check", "--json", str(path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    codes: list[str] = []
    if res.stdout.strip().startswith("{"):
        report = json.loads(res.stdout)
        codes = [diag["code"] for diag in report.get("errors", [])]
    return res.returncode, codes, res.stdout, res.stderr


def verify_runtime_sanitizers(compiler: Path, std_dir: Path, work: Path, tag: str) -> None:
    clang = shutil.which("clang")
    if not clang:
        return
    src = work / f"runtime_positive_{tag}.qq"
    c_file = work / f"runtime_positive_{tag}.c"
    exe = work / f"runtime_positive_{tag}.asan"
    src.write_text(RUNTIME_POSITIVE, encoding="utf-8")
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

    old_verified = 0
    with tempfile.TemporaryDirectory(prefix="qq-elem-field-close-") as tmp:
        work = Path(tmp)
        for case in CASES:
            path = work / f"{case.name}.qq"
            path.write_text(case.source, encoding="utf-8")
            s0_rc, s0_codes, s0_out, s0_err = run_check(stage0, std_dir, path)
            sh_rc, sh_codes, sh_out, sh_err = run_check(selfhost, std_dir, path)
            assert "qq trap" not in sh_out and "qq trap" not in sh_err, (
                f"Selfhost trapped on {case.name}: out={sh_out!r} err={sh_err!r}"
            )
            assert (s0_rc, s0_codes) == (sh_rc, sh_codes), (
                f"Stage 0 / Selfhost mismatch on {case.name}: "
                f"stage0={(s0_rc, s0_codes)} selfhost={(sh_rc, sh_codes)}"
            )
            assert Counter(s0_codes) == Counter(case.codes), (
                f"Unexpected codes on {case.name}: got {s0_codes}, want {case.codes}"
            )
            if case.old_stage0_fail and args.old_stage0 is not None:
                old_std = (args.old_std or std_dir).resolve()
                old_s0_rc, _, _, _ = run_check(args.old_stage0.resolve(), old_std, path)
                assert old_s0_rc == 0, f"Expected baseline stage0 to accept {case.name}"
                old_verified += 1
            if case.old_selfhost_fail and args.old_selfhost is not None:
                old_std = (args.old_std or std_dir).resolve()
                old_sh_rc, old_sh_codes, old_sh_out, old_sh_err = run_check(
                    args.old_selfhost.resolve(), old_std, path
                )
                if case.old_selfhost_trap:
                    assert old_sh_rc != 0 and (
                        "qq trap" in old_sh_out or "qq trap" in old_sh_err
                    ), f"Expected baseline selfhost trap on {case.name}, got rc={old_sh_rc}"
                else:
                    assert old_sh_rc == 0 and not old_sh_codes, (
                        f"Expected baseline selfhost to accept {case.name}, got {(old_sh_rc, old_sh_codes)}"
                    )
                old_verified += 1
            print(f"PASS {case.name}")

        verify_runtime_sanitizers(stage0, std_dir, work, "s0")
        verify_runtime_sanitizers(selfhost, std_dir, work, "sh")
        print("PASS runtime_asan_ubsan_lsan")

    print(
        json.dumps(
            {
                "ok": True,
                "cases": len(CASES),
                "old_verified": old_verified,
                "runtime_sanitizers": True,
            }
        )
    )


if __name__ == "__main__":
    main()
