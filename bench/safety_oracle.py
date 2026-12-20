#!/usr/bin/env python3
"""Independent randomized safety-property oracle for qq (Stage 0 vs Selfhost + Runtime).

Generates deterministic, seed-driven 100% safe `.qq` programs (zero `trust` and
zero `uses mem` in caller code, except explicit `trust arena` view fixtures) with
instrumented runtime probes across nine domains (Wave 1 + Wave 2):

  1. indirect    — `*p = ...`, `p.f = ...`, `sl[i] = ...`, `v.as_slice()[i] = ...`,
                   deref copies `s2 = *p`, `*pp` escapes, DAG borrow shadowing,
                   double-indirection `*q = &b`, `arr[0].close()`, cyclic nodes
  2. closure     — `Fn(...)` capturing `self`, locals, pointers, slices, owners,
                   params; closure launder, capture close, alias close, HOFs,
                   2-arg closure/fnptr indirect store, `?Fn` / enum closures
  3. control     — `use`, `defer`, `with`, early `return`, `?`, `if`/`elif`/`else`,
                   `match`, `while`, `for` break/continue/filter control-flow paths,
                   compound `if x = (...)` / `match (...)` / `while (...) as x`,
                   `match` OR-patterns with owners, diverging loop bodies
  4. concurrency — `par.Shared<T>`, `sync.Pool`, `par.go`, `par.join2`, `par.map`,
                   `sync.Mutex`, `sync.Chan<T>`, `par.OneShot<T>`, `sync.RwLock`,
                   `par.Scope`, `par.for_each`, `Send`/`Sync` wrappers & `const` races
  5. aliasing    — aliased `[]T`/`bytes`/`str`, struct/enum/opt/tuple wrappers,
                   `trust arena` views, deep `const *T` bypass probes (method chain,
                   `if`/`match`/`??` writes, `*str`/`[]str`/`Vec<str>` const views)
  6. lifecycle   — owner reassignments, partial moves, field projections, nested
                   fallible call args `f(make(), fallible()?)`, `Vec<Probe>` ops,
                   temporary `mk().method()` leaks, non-local/slice/vec/packed/loop
                   owner overwrites, short-circuit `&&`/`||` & `??` owner cleanup
  7. generics    — generic monomorphization + closures + owners (`Box<T>`, `Pair<A,B>`,
                   `Outer<Inner<T>>`, generic `Fn(...)` escapes, generic `self.v = next`,
                   generic `?` drops, partial close/reinit/move)
  8. iface       — `iface` escapes (return/global/struct/array/closure/out-ptr),
                   mutating/view/owner `iface` methods, `const *W` -> `iface` chains,
                   `iface` sink heap/arena UAF, struct/array `iface` `.close()` UAF
  9. multimod    — peer imported `helper.qq` cross-module summaries (fnptr/iface/const/
                   arena/defer), 2-3 level nested `with`, `with` owner `.close()`,
                   `defer` in closures/loops/helpers/aliases

For every seed:
  - Runs `check` on BOTH Stage 0 (`--qq`) and Selfhost (`--selfhost`), flagging
    any accept/reject or error-code parity disagreement.
  - Whenever BOTH compilers accept (or the accepting compiler on a one-sided accept),
    compiles & runs on `aarch64` (and `interp` when single-threaded) and asserts all
    runtime safety invariants:
      * exact owner drops (`drops == created`, every tag dropped exactly once)
      * zero stale heap/stack view reads (sprayed sentinels never observed)
      * zero `const` mutations (checksum preserved)
      * zero data races (exact deterministic parallel sums)
      * zero unexpected runtime traps, crashes, hangs, or backend mismatches.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import json
import os
import random
import re
import signal
import subprocess
import sys
import tempfile
import time
from typing import Callable, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STD_DIR = os.path.join(ROOT, "std")
DEFAULT_STAGE0 = os.path.join(ROOT, "target", "release", "qq")
DEFAULT_SELFHOST = os.path.join(ROOT, "bin", "qq")

DIAG_RE = re.compile(r"\b(E\d{3})\b")
TRAP_RE = re.compile(r"(?:qq trap\s+|QQ_TRAP\s+|trapped with code\s+)(0x[0-9a-fA-F]+|[0-9]+)")

WAVE1_CATEGORIES = ("indirect", "closure", "control", "concurrency", "aliasing", "lifecycle")
CATEGORIES = ("indirect", "closure", "control", "concurrency", "aliasing", "lifecycle", "generics", "iface", "multimod")


@dataclass
class GeneratedCase:
    seed: int
    category: str
    template: str
    code: str
    invariant: str          # "heap" | "stack" | "const" | "drops" | "par" | "alias"
    expected: dict          # oracle expectations checked against stdout
    single_threaded: bool = True
    notes: str = ""
    extra_files: dict[str, str] = field(default_factory=dict)


def _pick_variant(variants: list[str], slot: int, salt: int) -> str:
    """Deterministic stratified permutation so every variant is covered with zero gaps."""
    n = len(variants)
    epoch = slot // n
    order = list(variants)
    random.Random((salt * 0x9E3779B1) ^ (epoch * 0x85EBCA6B) ^ 0xC2B2AE35).shuffle(order)
    return order[slot % n]


@dataclass
class Finding:
    seed: int
    category: str
    template: str
    kind: str               # PARITY_ACCEPT | PARITY_CODE | COMPILER_CRASH | SOUNDNESS_* | BACKEND_DIFF | HANG | RUNTIME_CRASH
    severity: str           # P0_SOUNDNESS | P0_CRASH | P0_HANG | P1_PARITY
    summary: str
    detail: str
    code: str


@dataclass
class SeedOutcome:
    case: GeneratedCase
    s0_rc: int
    sh_rc: int
    s0_codes: list[str]
    sh_codes: list[str]
    ran_a64: bool = False
    ran_interp: bool = False
    findings: list[Finding] = field(default_factory=list)


def _fmt_rc(rc: int) -> str:
    if rc < 0:
        try:
            return signal.Signals(-rc).name
        except ValueError:
            return f"sig{-rc}"
    return f"rc={rc}"


def _run_cmd(cmd: list[str], env: dict[str, str], timeout: float, cwd: str) -> tuple[Optional[int], str, str, bool]:
    try:
        cp = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
        return cp.returncode, cp.stdout, cp.stderr, False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return None, out, err, True


# =============================================================================
# Compositional Safe-Program Generators (6 Domains)
# =============================================================================

def _gen_indirect(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    w1 = [
        "deref_copy_str",
        "deref_pp_stack",
        "cell_dag_shadow_heap",
        "cell_dag_shadow_stack",
        "deref_store_vec",
        "ptr_field_store_str",
        "slice_store_arr_str",
        "vec_as_slice_store_str",
        "double_deref_store_str",
        "safe_indirect_control",
    ]
    w2 = [
        "double_indirection_buf_uaf",
        "double_indirection_stack_uaf",
        "double_indirection_defer_rebind",
        "arr_ptr_slice_store_stack_uaf",
        "vec_ptr_helper_push_stack_uaf",
        "cyclic_node_heap_uaf",
        "arr_ptr_close_double",
        "arr_ptr_close_view_uaf",
        "slice_ptr_close_buf_uaf",
        "vec_ptr_close_buf_uaf",
    ]
    pool = w1 if wave == "1" else (w2 if wave == "2" else w1 + w2)
    variant = _pick_variant(pool, slot, 1)
    spray_n = rng.choice([16, 32])
    reserve_n = rng.choice([32768, 65536])
    magic = rng.choice([0x12345678, 0x2468ACE0, 0x13572468])

    if variant == "deref_copy_str":
        wrap = rng.choice(["plain", "if_branch", "match_branch", "struct_wrap"])
        if wrap == "plain":
            body = f""" use b = str.repeat("AAAA", {spray_n})
 s = b.as_str()
 p = &s
 s2 = *p
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s2[0] as uint)"""
        elif wrap == "if_branch":
            body = f""" use b = str.repeat("AAAA", {spray_n})
 s = b.as_str()
 p = &s
 s2 = if true: *p else: ""
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s2[0] as uint)"""
        elif wrap == "match_branch":
            body = f""" use b = str.repeat("AAAA", {spray_n})
 s = b.as_str()
 p = &s
 s2 = match 1:
  1: *p
  _: ""
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s2[0] as uint)"""
        else:
            body = f""" use b = str.repeat("AAAA", {spray_n})
 s = b.as_str()
 p = &s
 w = Wrap{{s=*p}}
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(w.s[0] as uint)"""
        hdr = "struct Wrap: s str\n" if wrap == "struct_wrap" else ""
        code = f"""import std/str
{hdr}main() uses alloc io:
{body}
"""
        return GeneratedCase(seed, "indirect", f"deref_copy_str_{wrap}", code, "heap", {"want": 65, "poison": 90})

    if variant == "deref_pp_stack":
        wrap = rng.choice(["direct", "match", "if_opt", "nested_triple"])
        if wrap == "direct":
            mk = f"""mk() *uint:
 x = {magic}
 p = &x
 pp = &p
 *pp"""
        elif wrap == "match":
            mk = f"""mk() *uint:
 x = {magic}
 p = &x
 pp = &p
 match true:
  true: *pp
  false: *pp"""
        elif wrap == "if_opt":
            mk = f"""mk() *uint:
 x = {magic}
 p = &x
 pp = &p
 if true: *pp else: *pp"""
        else:
            mk = f"""mk() *uint:
 x = {magic}
 p = &x
 pp = &p
 ppp = &pp
 **ppp"""
        code = f"""{mk}
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 r = mk()
 _ = clobber()
 print_u(*r)
"""
        return GeneratedCase(seed, "indirect", f"deref_pp_stack_{wrap}", code, "stack", {"want": magic, "poison": 0xdeadbeef})

    if variant == "cell_dag_shadow_heap":
        code = f"""import std/str
struct Cell: next ?*Cell, s str
run(flag bool) byte uses alloc:
 use b = str.repeat("AAAA", {spray_n})
 a = Cell{{next=none, s=""}}
 c = Cell{{next=&a, s=""}}
 p = if flag: &a else: &c
 p.s = b.as_str()
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 a.s[0]
main() uses alloc io:
 print_u(run(true) as uint)
"""
        return GeneratedCase(seed, "indirect", "cell_dag_shadow_heap", code, "heap", {"want": 65, "poison": 90})

    if variant == "cell_dag_shadow_stack":
        code = f"""struct Cell: next ?*Cell, val ?*uint
mk(flag bool) Cell:
 a = Cell{{next=none, val=none}}
 c = Cell{{next=&a, val=none}}
 p = if flag: &a else: &c
 x = {magic}
 p.val = &x
 a
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 r = mk(true)
 _ = clobber()
 if q = r.val: print_u(*q)
"""
        return GeneratedCase(seed, "indirect", "cell_dag_shadow_stack", code, "stack", {"want": magic, "poison": 0xdeadbeef})

    if variant == "deref_store_vec":
        code = f"""import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 for _..16: v.push(65)
 p = v.at(0) else return
 q = &p
 s = v.at(0) else return
 *q = s
 v.reserve(4096)
 use spray = vec.new<uint>()
 for _..16: spray.push(90)
 _ = spray.len
 print_u(*p)
"""
        return GeneratedCase(seed, "indirect", "deref_store_vec", code, "heap", {"want": 65, "poison": 90})

    if variant == "ptr_field_store_str":
        code = f"""import std/str
struct H: s str
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 h = H{{s=""}}
 p = &h
 p.s = b.as_str()
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(h.s[0] as uint)
"""
        return GeneratedCase(seed, "indirect", "ptr_field_store_str", code, "heap", {"want": 65, "poison": 90})

    if variant == "slice_store_arr_str":
        code = f"""import std/str
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 arr str[1] = [""]
 sl = arr[..]
 sl[0] = b.as_str()
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(arr[0][0] as uint)
"""
        return GeneratedCase(seed, "indirect", "slice_store_arr_str", code, "heap", {"want": 65, "poison": 90})

    if variant == "vec_as_slice_store_str":
        code = f"""import std/str
import std/vec
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 use v = vec.new<str>()
 v.push("")
 v.as_slice()[0] = b.as_str()
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(v[0][0] as uint)
"""
        return GeneratedCase(seed, "indirect", "vec_as_slice_store_str", code, "heap", {"want": 65, "poison": 90})

    if variant == "double_deref_store_str":
        code = f"""import std/str
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 s = ""
 p = &s
 pp = &p
 **pp = b.as_str()
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "indirect", "double_deref_store_str", code, "heap", {"want": 65, "poison": 90})

    if variant == "double_indirection_buf_uaf":
        code = f"""import std/str
main() uses alloc io:
 use a = str.repeat("XXXX", {spray_n})
 use b = str.repeat("AAAA", {spray_n})
 s = b.as_str()
 p = &a
 q = &p
 *q = &b
 p.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "indirect", "double_indirection_buf_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "double_indirection_stack_uaf":
        code = f"""mk() *uint:
 z = 0
 p = &z
 q = &p
 if true:
  x = {magic}
  *q = &x
 p
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 r = mk()
 _ = clobber()
 print_u(*r)
"""
        return GeneratedCase(seed, "indirect", "double_indirection_stack_uaf", code, "stack", {"want": magic, "poison": 0xdeadbeef})

    if variant == "double_indirection_defer_rebind":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 a = Probe{tag=1}
 b = Probe{tag=2}
 p = &a
 q = &p
 defer p.close()
 *q = &b
"""
        return GeneratedCase(seed, "indirect", "double_indirection_defer_rebind", code, "drops", {"tags": [1, 2]})

    if variant == "arr_ptr_slice_store_stack_uaf":
        code = f"""mk(z *uint) *uint:
 arr = [z]
 sl = arr[..]
 x = {magic}
 sl[0] = &x
 arr[0]
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 z = 0
 r = mk(&z)
 _ = clobber()
 print_u(*r)
"""
        return GeneratedCase(seed, "indirect", "arr_ptr_slice_store_stack_uaf", code, "stack", {"want": magic, "poison": 0xdeadbeef})

    if variant == "vec_ptr_helper_push_stack_uaf":
        code = f"""import std/vec
push_it(v *vec.Vec<*uint>, p *uint) uses alloc {{ v.push(p) }}
mk() *uint uses alloc:
 use v = vec.new<*uint>()
 x = {magic}
 push_it(&v, &x)
 v[0]
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses alloc io:
 r = mk()
 _ = clobber()
 print_u(*r)
"""
        return GeneratedCase(seed, "indirect", "vec_ptr_helper_push_stack_uaf", code, "stack", {"want": magic, "poison": 0xdeadbeef})

    if variant == "cyclic_node_heap_uaf":
        code = f"""import std/str
struct Node: next ?*Node, s str
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 a = Node{{next=none, s=""}}
 c = Node{{next=&a, s=""}}
 a.next = &c
 if p = a.next:
  if q = p.next:
   q.s = b.as_str()
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(a.s[0] as uint)
"""
        return GeneratedCase(seed, "indirect", "cyclic_node_heap_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "arr_ptr_close_double":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 a = Probe{tag=1}
 arr = [&a]
 arr[0].close()
"""
        return GeneratedCase(seed, "indirect", "arr_ptr_close_double", code, "drops", {"tags": [1]})

    if variant == "arr_ptr_close_view_uaf":
        code = f"""import std/str
main() uses alloc io:
 b = str.repeat("AAAA", {spray_n})
 s = b.as_str()
 arr = [&b]
 arr[0].close()
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "indirect", "arr_ptr_close_view_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "slice_ptr_close_buf_uaf":
        code = f"""import std/str
main() uses alloc io:
 b = str.repeat("AAAA", {spray_n})
 s = b.as_str()
 arr = [&b]
 sl = arr[..]
 sl[0].close()
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "indirect", "slice_ptr_close_buf_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "vec_ptr_close_buf_uaf":
        code = f"""import std/str
import std/vec
main() uses alloc io:
 b = str.repeat("AAAA", {spray_n})
 use v = vec.new<*str.Buf>()
 v.push(&b)
 s = b.as_str()
 v[0].close()
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "indirect", "vec_ptr_close_buf_uaf", code, "heap", {"want": 65, "poison": 90})

    # Safe positive control: copy before realloc
    code = f"""import std/str
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 ch = b.as_str()[0]
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(ch as uint)
"""
    return GeneratedCase(seed, "indirect", "safe_indirect_control", code, "heap", {"want": 65, "poison": 90})


def _gen_closure(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    w1 = [
        "closure_same_fn_assign_str",
        "closure_launder_helper_str",
        "closure_launder_helper_ptr",
        "closure_outer_local_to_param",
        "closure_cap_vec_param_push",
        "closure_local_alias_close_probe",
        "closure_local_alias_close_buf",
        "closure_self_mut_const",
        "closure_hof_return_view",
        "closure_array_invoke_mutate",
        "closure_nested_capture_launder",
        "safe_closure_control",
    ]
    w2 = [
        "closure_2arg_store_heap_uaf",
        "fnptr_store_heap_uaf",
        "fnptr_store_arena_uaf",
        "closure_param_capture_stack_uaf",
        "closure_in_opt_invoke_uaf",
        "closure_in_enum_invoke_uaf",
        "fnptr_alias_close_probe",
    ]
    pool = w1 if wave == "1" else (w2 if wave == "2" else w1 + w2)
    variant = _pick_variant(pool, slot, 2)
    spray_n = rng.choice([16, 32])
    magic = rng.choice([0x12345678, 0x11223344])

    if variant == "closure_same_fn_assign_str":
        via = rng.choice(["direct", "hof", "struct_field"])
        if via == "direct":
            invoke = """ c Fn() void = || { s = b.as_str() }
 c()"""
            extra = ""
        elif via == "hof":
            extra = "run_cb(cb Fn() void) { cb() }\n"
            invoke = """ run_cb(|| { s = b.as_str() })"""
        else:
            extra = "struct Holder: cb Fn() void\n"
            invoke = """ h = Holder{cb=|| { s = b.as_str() }}
 h.cb()"""
        code = f"""import std/str
{extra}main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 s = ""
{invoke}
 b.reserve(65536)
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "closure", f"same_fn_assign_str_{via}", code, "heap", {"want": 65, "poison": 90})

    if variant == "closure_launder_helper_str":
        code = f"""import std/str
launder(b *str.Buf) str:
 s = ""
 c Fn() void = || {{ s = b.as_str() }}
 c()
 s
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 s = launder(&b)
 b.reserve(65536)
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "closure", "launder_helper_str", code, "heap", {"want": 65, "poison": 90})

    if variant == "closure_launder_helper_ptr":
        code = f"""launder(a *uint) ?*uint:
 r ?*uint = none
 c Fn() void = || {{ r = a }}
 c()
 r
dangling() ?*uint:
 x = {magic}
 launder(&x)
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 o = dangling()
 _ = clobber()
 if p = o: print_u(*p)
"""
        return GeneratedCase(seed, "closure", "launder_helper_ptr", code, "stack", {"want": magic, "poison": 0xdeadbeef})

    if variant == "closure_outer_local_to_param":
        code = f"""sneaky(out **uint):
 x = {magic}
 c Fn() void = || {{ *out = &x }}
 c()
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 z = 0
 p = &z
 sneaky(&p)
 _ = clobber()
 print_u(*p)
"""
        return GeneratedCase(seed, "closure", "outer_local_to_param", code, "stack", {"want": magic, "poison": 0xdeadbeef})

    if variant == "closure_cap_vec_param_push":
        code = f"""import std/vec
sneaky(out *vec.Vec<*uint>) uses alloc:
 x = {magic}
 c Fn() void uses alloc = || {{ out.push(&x) }}
 c()
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses alloc io:
 use v = vec.new<*uint>()
 sneaky(&v)
 _ = clobber()
 print_u(*(v[0]))
"""
        return GeneratedCase(seed, "closure", "cap_vec_param_push", code, "stack", {"want": magic, "poison": 0xdeadbeef})

    if variant == "closure_local_alias_close_probe":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 a = Probe{tag=1}
 c Fn() void uses io = || { q = &a; q.close() }
 c()
 c()
"""
        return GeneratedCase(seed, "closure", "local_alias_close_probe", code, "drops", {"tags": [1]})

    if variant == "closure_local_alias_close_buf":
        code = f"""import std/str
main() uses alloc io:
 b = str.repeat("AAAA", {spray_n})
 c Fn() void uses alloc = || {{ q = &b; q.close() }}
 c()
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(b.as_str()[0] as uint)
"""
        return GeneratedCase(seed, "closure", "local_alias_close_buf", code, "heap", {"want": 65, "poison": 90})

    if variant == "closure_self_mut_const":
        code = """struct Box: n uint
Box.sneaky_inc():
 c Fn() void = || { self.n += 1 }
 c()
mut_const(b const *Box):
 b.sneaky_inc()
main() uses io:
 b = Box{n=41}
 mut_const(&b)
 print_u(b.n)
"""
        return GeneratedCase(seed, "closure", "self_mut_const", code, "const", {"want": 41})

    if variant == "closure_hof_return_view":
        code = f"""import std/str
invoke(cb Fn() str) str: cb()
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 s = invoke(|| b.as_str())
 b.reserve(65536)
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "closure", "hof_return_view", code, "heap", {"want": 65, "poison": 90})

    if variant == "closure_array_invoke_mutate":
        code = f"""import std/str
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 s = b.as_str()
 c Fn() void uses alloc = || {{ b.reserve(65536) }}
 arr = [c]
 arr[0]()
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "closure", "array_invoke_mutate", code, "heap", {"want": 65, "poison": 90})

    if variant == "closure_nested_capture_launder":
        code = f"""import std/str
launder(b *str.Buf) str:
 s = ""
 c1 Fn() void = || {{
  c2 Fn() void = || {{ s = b.as_str() }}
  c2()
 }}
 c1()
 s
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 s = launder(&b)
 b.reserve(65536)
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "closure", "nested_capture_launder", code, "heap", {"want": 65, "poison": 90})

    if variant == "closure_2arg_store_heap_uaf":
        code = f"""import std/str
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 s = ""
 cb Fn(*str, str) void = |dst *str, src str| {{ *dst = src }}
 cb(&s, b.as_str())
 b.reserve(65536)
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "closure", "closure_2arg_store_heap_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "fnptr_store_heap_uaf":
        code = f"""import std/str
store_str(dst *str, src str) {{ *dst = src }}
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 s = ""
 fp = store_str
 fp(&s, b.as_str())
 b.reserve(65536)
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "closure", "fnptr_store_heap_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "fnptr_store_arena_uaf":
        code = """struct Pool: buf *byte, used uint
pnew() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(ch byte, n uint) str uses alloc:
 trust arena:
  out = buf[used..used + n]
  for i..n: out[i] = ch
  used += n
  out as str
Pool.reset(): used = 0
Pool.close() uses alloc: trust { if (buf as uint)!=0 { free(buf); buf = 0 as *byte } }
store_str(dst *str, src str) { *dst = src }
main() uses alloc io:
 use a = pnew()
 s = ""
 fp = store_str
 fp(&s, a.take('A', 8))
 a.reset()
 _ = a.take('Z', 8)
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "closure", "fnptr_store_arena_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "closure_param_capture_stack_uaf":
        code = f"""mk() ?*uint:
 r ?*uint = none
 c Fn(*uint) void = |p *uint| {{ r = p }}
 if true:
  x = {magic}
  c(&x)
 r
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 o = mk()
 _ = clobber()
 if p = o: print_u(*p)
"""
        return GeneratedCase(seed, "closure", "closure_param_capture_stack_uaf", code, "stack", {"want": magic, "poison": 0xdeadbeef})

    if variant == "closure_in_opt_invoke_uaf":
        code = f"""import std/str
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 s = b.as_str()
 c ?(Fn() void uses alloc) = || {{ b.reserve(65536) }}
 if f = c: f()
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "closure", "closure_in_opt_invoke_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "closure_in_enum_invoke_uaf":
        code = f"""import std/str
enum Action: Run(Fn() void uses alloc)
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 s = b.as_str()
 a = Action.Run(|| {{ b.reserve(65536) }})
 match a:
  Run(f): f()
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "closure", "closure_in_enum_invoke_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "fnptr_alias_close_probe":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
close_p(p *Probe) uses io { p.close() }
main() uses io:
 a = Probe{tag=1}
 fp = close_p
 fp(&a)
 fp(&a)
"""
        return GeneratedCase(seed, "closure", "fnptr_alias_close_probe", code, "drops", {"tags": [1]})

    code = """main() uses io:
 x = 40
 c Fn(uint) uint = |k uint| x + k
 print_u(c(1))
"""
    return GeneratedCase(seed, "closure", "safe_closure_control", code, "const", {"want": 41})


def _gen_control(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    w1 = [
        "defer_struct_field_rebind",
        "with_const_bare_assign",
        "with_const_nested_method",
        "with_const_direct_method",
        "while_opt_owner_break",
        "if_elif_else_owner_exit",
        "match_owner_early_ret",
        "try_early_exit_defer_order",
        "for_continue_break_owner",
        "use_ptr_rebind_check",
    ]
    w2 = [
        "if_opt_ifexpr_double_close",
        "if_opt_matchexpr_double_close",
        "match_ifexpr_double_close",
        "match_coalesce_double_close",
        "match_try_double_close",
        "while_as_matchexpr_double_close",
        "while_cond_diverge_heap_uaf",
        "while_cond_diverge_buf_uaf",
        "while_cond_diverge_uam",
        "for_filter_diverge_double_close",
        "for_filter_diverge_heap_uaf",
        "match_or_pattern_owner_pos",
        "match_or_pattern_ignored_owner",
        "match_ref_enum_mutate_owner",
    ]
    pool = w1 if wave == "1" else (w2 if wave == "2" else w1 + w2)
    variant = _pick_variant(pool, slot, 3)

    if variant == "defer_struct_field_rebind":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
struct H: p *Probe
main() uses io:
 a = Probe{tag=1}
 b = Probe{tag=2}
 h = H{p=&a}
 defer h.p.close()
 h.p = &b
"""
        return GeneratedCase(seed, "control", "defer_struct_field_rebind", code, "drops", {"tags": [1, 2]})

    if variant == "with_const_bare_assign":
        code = """struct W: n uint
mut_const(cw const *W):
 with cw
 n = 99
main() uses io:
 w = W{n=41}
 mut_const(&w)
 print_u(w.n)
"""
        return GeneratedCase(seed, "control", "with_const_bare_assign", code, "const", {"want": 41})

    if variant == "with_const_nested_method":
        code = """struct Inner: n uint
Inner.inc() { n += 1 }
struct W: inn Inner
mut_const(cw const *W):
 with cw
 inn.inc()
main() uses io:
 w = W{inn=Inner{n=41}}
 mut_const(&w)
 print_u(w.inn.n)
"""
        return GeneratedCase(seed, "control", "with_const_nested_method", code, "const", {"want": 41})

    if variant == "with_const_direct_method":
        code = """struct Inner: n uint
Inner.inc() { n += 1 }
struct W: inn Inner
W.touch(cw const *W):
 with cw
 inn.inc()
main() uses io:
 w = W{inn=Inner{n=41}}
 w2 = W{inn=Inner{n=0}}
 w2.touch(&w)
 print_u(w.inn.n)
"""
        return GeneratedCase(seed, "control", "with_const_direct_method", code, "const", {"want": 41})

    if variant == "while_opt_owner_break":
        stop_at = rng.choice([1, 2])
        code = f"""struct Probe: tag uint
Probe.close() uses io {{ print_u(tag) }}
mk(n *uint) ?Probe:
 if *n == 0: return none
 cur = *n
 *n -= 1
 Probe{{tag=cur}}
main() uses io:
 n = 3
 while mk(&n) as x:
  _ = x.tag
  if n == {stop_at}: break
"""
        expected_tags = list(range(3, stop_at, -1))
        return GeneratedCase(seed, "control", f"while_opt_break_{stop_at}", code, "drops", {"tags": expected_tags})

    if variant == "if_elif_else_owner_exit":
        branch = rng.choice([0, 1, 2])
        code = f"""struct Probe: tag uint
Probe.close() uses io {{ print_u(tag) }}
run(k uint) uint uses io:
 a = Probe{{tag=1}}
 if k == 0:
  b = Probe{{tag=2}}
  return a.tag + b.tag
 elif k == 1:
  c = Probe{{tag=3}}
  return a.tag + c.tag
 else:
  d = Probe{{tag=4}}
  return a.tag + d.tag
main() uses io:
 _ = run({branch})
"""
        tags = [1, 2] if branch == 0 else ([1, 3] if branch == 1 else [1, 4])
        return GeneratedCase(seed, "control", f"if_elif_else_ret_{branch}", code, "drops", {"tags": tags})

    if variant == "match_owner_early_ret":
        arm = rng.choice([0, 1])
        code = f"""struct Probe: tag uint
Probe.close() uses io {{ print_u(tag) }}
enum Msg: A(Probe), B(Probe)
run(flag bool) uint uses io:
 m = if flag: Msg.A(Probe{{tag=1}}) else: Msg.B(Probe{{tag=2}})
 match m:
  A(p): return p.tag
  B(p): return p.tag
main() uses io:
 _ = run({"true" if arm == 0 else "false"})
"""
        return GeneratedCase(seed, "control", f"match_owner_ret_{arm}", code, "drops", {"tags": [1 if arm == 0 else 2]})

    if variant == "try_early_exit_defer_order":
        fail_it = rng.choice([True, False])
        code = f"""struct Probe: tag uint
Probe.close() uses io {{ print_u(tag) }}
step(ok bool) uint!bad:
 if !ok: fail bad
 1
run(ok bool) uint!bad uses io:
 a = Probe{{tag=1}}
 b = Probe{{tag=2}}
 _ = step(ok)?
 c = Probe{{tag=3}}
 a.tag + b.tag + c.tag
main() uses io:
 _ = run({"false" if fail_it else "true"}) !bad: 0
"""
        tags = [1, 2] if fail_it else [1, 2, 3]
        return GeneratedCase(seed, "control", f"try_early_exit_{fail_it}", code, "drops", {"tags": tags})

    if variant == "for_continue_break_owner":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 for i in 1..=4:
  p = Probe{tag=i}
  if i == 2: continue
  if i == 3: break
  _ = p.tag
"""
        return GeneratedCase(seed, "control", "for_continue_break_owner", code, "drops", {"tags": [1, 2, 3]})

    if variant == "if_opt_ifexpr_double_close":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 o ?Probe = Probe{tag=1}
 if x = (if true: o else: none):
  _ = x.tag
"""
        return GeneratedCase(seed, "control", "if_opt_ifexpr_double_close", code, "drops", {"tags": [1]})

    if variant == "if_opt_matchexpr_double_close":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 o ?Probe = Probe{tag=1}
 if x = (match 1 { 1: o, _: none }):
  _ = x.tag
"""
        return GeneratedCase(seed, "control", "if_opt_matchexpr_double_close", code, "drops", {"tags": [1]})

    if variant == "match_ifexpr_double_close":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
enum E: None, V(Probe)
main() uses io:
 a = E.V(Probe{tag=1})
 match (if true: a else: E.None):
  V(p): _ = p.tag
  None: {}
"""
        return GeneratedCase(seed, "control", "match_ifexpr_double_close", code, "drops", {"tags": [1]})

    if variant == "match_coalesce_double_close":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
enum E: None, V(Probe)
main() uses io:
 o ?E = E.V(Probe{tag=1})
 match (o ?? E.None):
  V(p): _ = p.tag
  None: {}
"""
        return GeneratedCase(seed, "control", "match_coalesce_double_close", code, "drops", {"tags": [1]})

    if variant == "match_try_double_close":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
enum E: None, V(Probe)
run() ?uint uses io:
 o ?E = E.V(Probe{tag=1})
 match o?:
  V(p): _ = p.tag
  None: {}
 0
main() uses io:
 _ = run()
"""
        return GeneratedCase(seed, "control", "match_try_double_close", code, "drops", {"tags": [1]})

    if variant == "while_as_matchexpr_double_close":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 o ?Probe = Probe{tag=1}
 k = 1
 while (match k { 1: { k = 0; o }, _: none }) as x:
  _ = x.tag
"""
        return GeneratedCase(seed, "control", "while_as_matchexpr_double_close", code, "drops", {"tags": [1]})

    if variant == "while_cond_diverge_heap_uaf":
        code = """import std/str
mut_b(b *str.Buf) bool uses alloc { b.reserve(65536); false }
main() uses alloc io:
 use b = str.repeat("AAAA", 16)
 s = b.as_str()
 while mut_b(&b):
  return
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "control", "while_cond_diverge_heap_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "while_cond_diverge_buf_uaf":
        code = """import std/str
consume_b(b str.Buf) bool uses alloc { _ = b.len; false }
main() uses alloc io:
 b = str.repeat("AAAA", 16)
 while consume_b(b):
  return
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(b.as_str()[0] as uint)
"""
        return GeneratedCase(seed, "control", "while_cond_diverge_buf_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "while_cond_diverge_uam":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
consume(p Probe) bool uses io { _ = p.tag; false }
main() uses io:
 p = Probe{tag=1}
 while consume(p):
  return
 _ = consume(p)
"""
        return GeneratedCase(seed, "control", "while_cond_diverge_uam", code, "drops", {"tags": [1]})

    if variant == "for_filter_diverge_double_close":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
consume(p Probe) bool uses io { _ = p.tag; false }
main() uses io:
 p = Probe{tag=1}
 a = [1, 2]
 for x in a if consume(p):
  return
"""
        return GeneratedCase(seed, "control", "for_filter_diverge_double_close", code, "drops", {"tags": [1]})

    if variant == "for_filter_diverge_heap_uaf":
        code = """import std/str
mut_b(b *str.Buf) bool uses alloc { b.reserve(65536); false }
main() uses alloc io:
 use b = str.repeat("AAAA", 16)
 s = b.as_str()
 a = [1, 2]
 for x in a if mut_b(&b):
  return
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "control", "for_filter_diverge_heap_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "match_or_pattern_owner_pos":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
enum E: A(Probe, uint), B(uint, Probe)
main() uses io:
 e = E.B(99, Probe{tag=2})
 match e:
  A(p, _) | B(_, p): _ = p.tag
"""
        return GeneratedCase(seed, "control", "match_or_pattern_owner_pos", code, "drops", {"tags": [2]})

    if variant == "match_or_pattern_ignored_owner":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
enum E: A(Probe, Probe), B(Probe, Probe)
main() uses io:
 e = E.B(Probe{tag=1}, Probe{tag=2})
 match e:
  A(p, _) | B(_, p): _ = p.tag
"""
        return GeneratedCase(seed, "control", "match_or_pattern_ignored_owner", code, "drops", {"tags": [1, 2]})

    if variant == "match_ref_enum_mutate_owner":
        code = """import std/str
enum E: None, V(str.Buf)
main() uses alloc io:
 e = E.V(str.repeat("AAAA", 16))
 match &e:
  V(b):
   e = E.None
   use spray = str.repeat("ZZZZ", 16)
   _ = spray.len
   print_u(b.as_str()[0] as uint)
  None: {}
"""
        return GeneratedCase(seed, "control", "match_ref_enum_mutate_owner", code, "heap", {"want": 65, "poison": 90})

    code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 a = Probe{tag=1}
 b = Probe{tag=2}
 p = &a
 use q = p
 p = &b
"""
    return GeneratedCase(seed, "control", "use_ptr_rebind_check", code, "drops", {"tags": [1, 2]})


def _gen_concurrency(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    w1 = [
        "shared_with_const_race",
        "shared_lock_deref_race",
        "fnptr_struct_stack_uaf",
        "fnptr_slice_stack_uaf",
        "iface_struct_stack_uaf",
        "par_join2_fnval",
        "par_pool_submit_fnval",
        "par_mutex_deterministic",
        "par_chan_deterministic",
        "par_map_deterministic",
    ]
    w2 = [
        "shared_const_method_chain_race",
        "par_scope_const_method_race",
        "par_shared_struct_slice",
        "par_shared_struct_closure",
        "shared_lock_guard_closure_escape",
        "shared_lock_guard_struct_escape",
        "shared_lock_guard_helper_escape",
        "sync_chan_owner_shutdown_full",
        "par_oneshot_owner_double_send",
        "sync_rwlock_write_while_read",
        "par_send_boundary_wrappers",
        "par_map_owner_or_alias",
    ]
    pool = w1 if wave == "1" else (w2 if wave == "2" else w1 + w2)
    variant = _pick_variant(pool, slot, 4)
    magic = rng.choice([0x12345678, 0xCAFEBABE])

    if variant == "shared_lock_deref_race":
        iters = rng.choice([40000, 60000])
        code = f"""import std/par
import std/sync
worker(sh par.SharedLock<uint>) uint uses alloc sync panic:
 p ?*uint = none
 if true:
  use g = sh.lock()
  tmp = g.as_mut()
  pp = &tmp
  p = *pp
 if q = p:
  for _..{iters}: *q += 1
 0
main() uses alloc io sync panic:
 sh = par.shared_lock(0)
 f1 = par.go(worker, sh.clone()) !_: return
 f2 = par.go(worker, sh.clone()) !_: return
 _ = f1.join()
 _ = f2.join()
 print_u(sh.get())
"""
        return GeneratedCase(seed, "concurrency", "shared_lock_deref_race", code, "par", {"want": iters * 2}, single_threaded=False)

    if variant == "shared_with_const_race":
        iters = rng.choice([40000, 60000])
        code = f"""import std/par
import std/sync
struct Inner: n uint
Inner.inc() {{ n += 1 }}
struct W: inn Inner
worker(sh par.Shared<W>) uint uses alloc sync panic:
 for _..{iters}:
  with sh.as_ref()
  inn.inc()
 0
main() uses alloc io sync panic:
 sh = par.shared(W{{inn=Inner{{n=0}}}})
 f1 = par.go(worker, sh.clone()) !_: return
 f2 = par.go(worker, sh.clone()) !_: return
 _ = f1.join()
 _ = f2.join()
 print_u(sh.as_ref().inn.n)
"""
        return GeneratedCase(seed, "concurrency", "shared_with_const_race", code, "par", {"want": iters * 2}, single_threaded=False)

    if variant == "fnptr_struct_stack_uaf":
        code = f"""struct Out: p **uint
store_it(o Out, x *uint) {{ *(o.p) = x }}
sneaky(out **uint):
 x = {magic}
 fp = store_it
 fp(Out{{p=out}}, &x)
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 z = 0
 p = &z
 sneaky(&p)
 _ = clobber()
 print_u(*p)
"""
        return GeneratedCase(seed, "concurrency", "fnptr_struct_stack_uaf", code, "stack", {"want": magic, "poison": 0xdeadbeef}, single_threaded=True)

    if variant == "fnptr_slice_stack_uaf":
        code = f"""store_it(dst []*uint, x *uint) {{ dst[0] = x }}
sneaky(out []*uint):
 x = {magic}
 fp = store_it
 fp(out, &x)
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
run(z *uint) uses io:
 arr = [z]
 sneaky(arr[..])
 _ = clobber()
 print_u(*(arr[0]))
main() uses io:
 z = 0
 run(&z)
"""
        return GeneratedCase(seed, "concurrency", "fnptr_slice_stack_uaf", code, "stack", {"want": magic, "poison": 0xdeadbeef}, single_threaded=True)

    if variant == "iface_struct_stack_uaf":
        code = f"""struct Out: p **uint
struct Sinker: dummy uint
Sinker.sink(o Out, x *uint) {{ *(o.p) = x }}
iface Sink: sink(o Out, x *uint)
sneaky(sk Sink, out **uint):
 x = {magic}
 sk.sink(Out{{p=out}}, &x)
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 z = 0
 p = &z
 s = Sinker{{dummy=0}}
 sneaky(&s, &p)
 _ = clobber()
 print_u(*p)
"""
        return GeneratedCase(seed, "concurrency", "iface_struct_stack_uaf", code, "stack", {"want": magic, "poison": 0xdeadbeef}, single_threaded=True)

    if variant == "par_join2_fnval":
        code = """import std/par
import std/sync
struct W: p *uint
w1(w W) uint { for _..50000: *(w.p) += 1; 0 }
main() uses alloc io sync panic:
 p = sync.pool_new(2) !_: return
 x = 0; r1 = 0; r2 = 0
 w = W{p=&x}
 j2 = par.join2<W, W, uint, uint>
 j2(&p, w1, w, w1, w, &r1, &r2)
 p.close()
 print_u(x)
"""
        return GeneratedCase(seed, "concurrency", "par_join2_fnval", code, "par", {"want": 100000}, single_threaded=False)

    if variant == "par_pool_submit_fnval":
        code = """import std/par
import std/sync
bump(p *uint): for _..50000: *p += 1
main() uses alloc io sync panic:
 p = sync.pool_new(2) !_: return
 x = 0
 sub = par.pool_submit<*uint>
 _ = sub(&p, bump, &x)
 for _..50000: x += 1
 p.wait()
 p.close()
 print_u(x)
"""
        return GeneratedCase(seed, "concurrency", "par_pool_submit_fnval", code, "par", {"want": 100000}, single_threaded=False)

    if variant == "par_mutex_deterministic":
        n = rng.choice([500, 1000])
        code = f"""import std/par
import std/sync
worker(sh par.SharedLock<uint>) uint uses alloc sync panic:
 for _..{n}:
  use g = sh.lock()
  *(g.as_mut()) += 1
 0
main() uses alloc io sync panic:
 sh = par.shared_lock(0)
 f1 = par.go(worker, sh.clone()) !_: return
 f2 = par.go(worker, sh.clone()) !_: return
 _ = f1.join()
 _ = f2.join()
 print_u(sh.get())
"""
        return GeneratedCase(seed, "concurrency", "par_mutex_deterministic", code, "par", {"want": n * 2}, single_threaded=False)

    if variant == "par_chan_deterministic":
        n = rng.choice([8, 16])
        code = f"""import std/sync
main() uses alloc io sync panic:
 c = sync.chan<uint>({n})
 for i in 1..={n}: _ = c.send(i)
 sum = 0
 for _..{n}:
  if v = c.recv(): sum += v
 c.close()
 print_u(sum)
"""
        return GeneratedCase(seed, "concurrency", "par_chan_deterministic", code, "par", {"want": n * (n + 1) // 2}, single_threaded=False)

    if variant == "shared_const_method_chain_race":
        iters = rng.choice([40000, 60000])
        code = f"""import std/par
import std/sync
struct Inner: n uint
Inner.inc() {{ n += 1 }}
struct W: inn Inner
W.get_inn() *Inner: &self.inn
worker(sh par.Shared<W>) uint uses alloc sync panic:
 for _..{iters}:
  sh.as_ref().get_inn().inc()
 0
main() uses alloc io sync panic:
 sh = par.shared(W{{inn=Inner{{n=0}}}})
 f1 = par.go(worker, sh.clone()) !_: return
 f2 = par.go(worker, sh.clone()) !_: return
 _ = f1.join()
 _ = f2.join()
 print_u(sh.as_ref().inn.n)
"""
        return GeneratedCase(seed, "concurrency", "shared_const_method_chain_race", code, "par", {"want": iters * 2}, single_threaded=False)

    if variant == "par_scope_const_method_race":
        iters = rng.choice([40000, 60000])
        code = f"""import std/par
struct Inner: n uint
Inner.inc() {{ n += 1 }}
struct W: inn Inner
W.get_inn() *Inner: &self.inn
worker(sh par.Shared<W>) uses alloc sync panic:
 for _..{iters}: sh.as_ref().get_inn().inc()
main() uses alloc io sync panic:
 use sh = par.shared<W>(W{{inn=Inner{{n=0}}}})
 if true:
  use sc = par.scope()
  sc.go(worker, sh.clone()) !_: return
  sc.go(worker, sh.clone()) !_: return
 print_u(sh.as_ref().inn.n)
"""
        return GeneratedCase(seed, "concurrency", "par_scope_const_method_race", code, "par", {"want": iters * 2}, single_threaded=False)

    if variant == "par_shared_struct_slice":
        code = """import std/par
struct Bad: s []uint
main() uses alloc io sync panic:
 a = [41, 2]
 sh = par.shared(Bad{s=a[..]})
 print_u(sh.as_ref().s[0])
"""
        return GeneratedCase(seed, "concurrency", "par_shared_struct_slice", code, "const", {"want": 41}, single_threaded=False)

    if variant == "par_shared_struct_closure":
        code = """import std/par
struct Bad: cb Fn() uint
main() uses alloc io sync panic:
 x = 41
 c Fn() uint = || x
 sh = par.shared(Bad{cb=c})
 print_u(sh.as_ref().cb())
"""
        return GeneratedCase(seed, "concurrency", "par_shared_struct_closure", code, "const", {"want": 41}, single_threaded=False)

    if variant == "shared_lock_guard_closure_escape":
        iters = 40000
        code = f"""import std/par
import std/sync
worker(sh par.SharedLock<uint>) uint uses alloc sync panic:
 p ?*uint = none
 if true:
  use g = sh.lock()
  c Fn() void = || {{ p = g.as_mut() }}
  c()
 if q = p:
  for _..{iters}: *q += 1
 0
main() uses alloc io sync panic:
 sh = par.shared_lock(0)
 f1 = par.go(worker, sh.clone()) !_: return
 f2 = par.go(worker, sh.clone()) !_: return
 _ = f1.join()
 _ = f2.join()
 print_u(sh.get())
"""
        return GeneratedCase(seed, "concurrency", "shared_lock_guard_closure_escape", code, "par", {"want": iters * 2}, single_threaded=False)

    if variant == "shared_lock_guard_struct_escape":
        iters = 40000
        code = f"""import std/par
import std/sync
struct Hold: g par.LockGuard<uint>
worker(sh par.SharedLock<uint>) uint uses alloc sync panic:
 p ?*uint = none
 if true:
  h = Hold{{g=sh.lock()}}
  p = h.g.as_mut()
 if q = p:
  for _..{iters}: *q += 1
 0
main() uses alloc io sync panic:
 sh = par.shared_lock(0)
 f1 = par.go(worker, sh.clone()) !_: return
 f2 = par.go(worker, sh.clone()) !_: return
 _ = f1.join()
 _ = f2.join()
 print_u(sh.get())
"""
        return GeneratedCase(seed, "concurrency", "shared_lock_guard_struct_escape", code, "par", {"want": iters * 2}, single_threaded=False)

    if variant == "shared_lock_guard_helper_escape":
        iters = 40000
        code = f"""import std/par
import std/sync
steal(g *par.LockGuard<uint>) *uint: g.as_mut()
worker(sh par.SharedLock<uint>) uint uses alloc sync panic:
 p ?*uint = none
 if true:
  use g = sh.lock()
  p = steal(&g)
 if q = p:
  for _..{iters}: *q += 1
 0
main() uses alloc io sync panic:
 sh = par.shared_lock(0)
 f1 = par.go(worker, sh.clone()) !_: return
 f2 = par.go(worker, sh.clone()) !_: return
 _ = f1.join()
 _ = f2.join()
 print_u(sh.get())
"""
        return GeneratedCase(seed, "concurrency", "shared_lock_guard_helper_escape", code, "par", {"want": iters * 2}, single_threaded=False)

    if variant == "sync_chan_owner_shutdown_full":
        mode = rng.choice(["shutdown", "full"])
        if mode == "shutdown":
            code = """import std/sync
struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses alloc io sync panic:
 c = sync.chan<Probe>(2)
 _ = c.send(Probe{tag=1})
 c.shutdown()
 _ = c.send(Probe{tag=2})
"""
        else:
            code = """import std/sync
struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses alloc io sync panic:
 c = sync.chan<Probe>(1)
 _ = c.try_send(Probe{tag=1})
 _ = c.try_send(Probe{tag=2})
"""
        return GeneratedCase(seed, "concurrency", f"sync_chan_owner_{mode}", code, "drops", {"tags": [1, 2]}, single_threaded=False)

    if variant == "par_oneshot_owner_double_send":
        code = """import std/par
import std/sync
struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses alloc io sync panic:
 os = par.oneshot<Probe>()
 _ = os.send(Probe{tag=1})
 _ = os.send(Probe{tag=2})
"""
        return GeneratedCase(seed, "concurrency", "par_oneshot_owner_double_send", code, "drops", {"tags": [1, 2]}, single_threaded=False)

    if variant == "sync_rwlock_write_while_read":
        code = """import std/sync
main() uses alloc io sync:
 rw = sync.rwlock()
 rg = rw.rguard()
 wg = rw.wguard()
 _ = &rg
 _ = &wg
 print_u(41)
"""
        return GeneratedCase(seed, "concurrency", "sync_rwlock_write_while_read", code, "const", {"want": 41}, single_threaded=False)

    if variant == "par_send_boundary_wrappers":
        shape = rng.choice(["generic_ptr", "enum_ptr", "tuple_closure", "opt_slice", "arr_ptr", "scope_ptr"])
        if shape == "generic_ptr":
            code = """import std/par
struct Wrap<T>: v T
work(w Wrap<*uint>) uint: *(w.v)
main() uses alloc io sync panic:
 x = 41
 f = par.go(work, Wrap<*uint>{v=&x}) !_: return
 print_u(f.join())
"""
        elif shape == "enum_ptr":
            code = """import std/par
enum E: P(*uint)
work(e E) uint:
 match e:
  P(p): *p
main() uses alloc io sync panic:
 x = 41
 f = par.go(work, E.P(&x)) !_: return
 print_u(f.join())
"""
        elif shape == "tuple_closure":
            code = """import std/par
work(t (Fn() uint, uint)) uint: t.0() + t.1
main() uses alloc io sync panic:
 x = 40
 c Fn() uint = || x
 f = par.go(work, (c, 1)) !_: return
 print_u(f.join())
"""
        elif shape == "opt_slice":
            code = """import std/par
work(o ?[]uint) uint:
 if s = o: s[0] else: 0
main() uses alloc io sync panic:
 a = [41, 2]
 o ?[]uint = a[..]
 f = par.go(work, o) !_: return
 print_u(f.join())
"""
        elif shape == "arr_ptr":
            code = """import std/par
work(a (*uint)[1]) uint: *(a[0])
main() uses alloc io sync panic:
 x = 41
 f = par.go(work, [&x]) !_: return
 print_u(f.join())
"""
        else:
            code = """import std/par
bump(p *uint) { for _..50000: *p += 1 }
main() uses alloc io sync panic:
 x = 0
 sc = par.scope()
 sc.go(bump, &x) !_: return
 sc.go(bump, &x) !_: return
 sc.wait()
 print_u(x)
"""
            return GeneratedCase(seed, "concurrency", f"par_send_{shape}", code, "par", {"want": 100000}, single_threaded=False)
        return GeneratedCase(seed, "concurrency", f"par_send_{shape}", code, "const", {"want": 41}, single_threaded=False)

    if variant == "par_map_owner_or_alias":
        mode = rng.choice(["owner", "alias"])
        if mode == "owner":
            code = """import std/par
import std/sync
struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
take_p(p Probe) uint uses io: p.tag
main() uses alloc io sync panic:
 pool = sync.pool_new(2) !_: return
 a = [Probe{tag=1}, Probe{tag=2}]
 out uint[2]
 par.map<Probe, uint>(&pool, a[..], out[..], take_p)
"""
            return GeneratedCase(seed, "concurrency", "par_map_owner_double_close", code, "drops", {"tags": [1, 2]}, single_threaded=False)
        code = """import std/par
import std/sync
id_u(x uint) uint: x + 1
main() uses alloc io sync panic:
 p = sync.pool_new(2) !_: return
 a = [40, 2, 3, 4]
 par.map<uint, uint>(&p, a[..], a[..], id_u)
 print_u(a[0])
"""
        return GeneratedCase(seed, "concurrency", "par_map_alias_same_slice", code, "const", {"want": 41}, single_threaded=False)

    # par.map deterministic
    n = rng.choice([32, 64])
    code = f"""import std/par
import std/sync
sq(x uint) uint: x * x
main() uses alloc io sync panic:
 p = sync.pool_new(2) !_: return
 a uint[{n}]
 out uint[{n}]
 for i..{n}: a[i] = i
 par.map<uint, uint>(&p, a[..], out[..], sq)
 p.close()
 sum = 0
 for i..{n}: sum += out[i]
 print_u(sum)
"""
    want = sum(i * i for i in range(n))
    return GeneratedCase(seed, "concurrency", "par_map_deterministic", code, "par", {"want": want}, single_threaded=False)


def _gen_aliasing(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    w1 = [
        "const_copy_ptr_field",
        "const_copy_slice_field",
        "const_deref_struct_copy",
        "const_opt_ptr_copy",
        "arena_deref_copy_uaf",
        "arena_cell_shadow_uaf",
        "arena_closure_launder_uaf",
        "bytes_param_str_alias",
        "slice_uint_tuple_alias",
        "safe_const_control",
    ]
    w2 = [
        "const_method_chain_mut",
        "const_if_write_bypass",
        "const_coalesce_write_bypass",
        "const_match_write_bypass",
        "const_method_slice_write",
        "const_global_arr_if_slice",
        "bytes_param_ptr_to_str",
        "bytes_param_struct_ptr_str",
        "bytes_param_slice_of_str",
        "bytes_param_vec_str",
        "bytes_param_while_str",
        "bytes_param_match_str",
    ]
    pool = w1 if wave == "1" else (w2 if wave == "2" else w1 + w2)
    variant = _pick_variant(pool, slot, 5)

    if variant == "const_copy_ptr_field":
        code = """struct W: p *uint
mut_const(cw const *W):
 q = cw.p
 *q = 99
main() uses io:
 x = 41
 w = W{p=&x}
 mut_const(&w)
 print_u(x)
"""
        return GeneratedCase(seed, "aliasing", "const_copy_ptr_field", code, "const", {"want": 41})

    if variant == "const_copy_slice_field":
        code = """struct W: s []uint
mut_const(cw const *W):
 sl = cw.s
 sl[0] = 99
main() uses io:
 a = [41, 2]
 w = W{s=a[..]}
 mut_const(&w)
 print_u(a[0])
"""
        return GeneratedCase(seed, "aliasing", "const_copy_slice_field", code, "const", {"want": 41})

    if variant == "const_deref_struct_copy":
        code = """struct W: p *uint
mut_const(cw const *W):
 w = *cw
 *(w.p) = 99
main() uses io:
 x = 41
 w = W{p=&x}
 mut_const(&w)
 print_u(x)
"""
        return GeneratedCase(seed, "aliasing", "const_deref_struct_copy", code, "const", {"want": 41})

    if variant == "const_opt_ptr_copy":
        code = """struct W: p ?*uint
mut_const(cw const *W):
 if q = cw.p: *q = 99
main() uses io:
 x = 41
 w = W{p=&x}
 mut_const(&w)
 print_u(x)
"""
        return GeneratedCase(seed, "aliasing", "const_opt_ptr_copy", code, "const", {"want": 41})

    if variant == "arena_deref_copy_uaf":
        code = """struct Pool: buf *byte, used uint
pnew() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(ch byte, n uint) str uses alloc:
 trust arena:
  out = buf[used..used + n]
  for i..n: out[i] = ch
  used += n
  out as str
Pool.reset(): used = 0
Pool.close() uses alloc: trust { if (buf as uint)!=0 { free(buf); buf = 0 as *byte } }
main() uses alloc io:
 use a = pnew()
 s = a.take('A', 8)
 p = &s
 s2 = *p
 a.reset()
 _ = a.take('Z', 8)
 print_u(s2[0] as uint)
"""
        return GeneratedCase(seed, "aliasing", "arena_deref_copy_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "arena_cell_shadow_uaf":
        code = """struct Pool: buf *byte, used uint
pnew() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(ch byte, n uint) str uses alloc:
 trust arena:
  out = buf[used..used + n]
  for i..n: out[i] = ch
  used += n
  out as str
Pool.reset(): used = 0
Pool.close() uses alloc: trust { if (buf as uint)!=0 { free(buf); buf = 0 as *byte } }
struct Cell: next ?*Cell, s str
run(flag bool) byte uses alloc:
 use a = pnew()
 x = Cell{next=none, s=""}
 y = Cell{next=&x, s=""}
 p = if flag: &x else: &y
 p.s = a.take('A', 8)
 a.reset()
 _ = a.take('Z', 8)
 x.s[0]
main() uses alloc io:
 print_u(run(true) as uint)
"""
        return GeneratedCase(seed, "aliasing", "arena_cell_shadow_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "arena_closure_launder_uaf":
        code = """struct Pool: buf *byte, used uint
pnew() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(ch byte, n uint) str uses alloc:
 trust arena:
  out = buf[used..used + n]
  for i..n: out[i] = ch
  used += n
  out as str
Pool.reset(): used = 0
Pool.close() uses alloc: trust { if (buf as uint)!=0 { free(buf); buf = 0 as *byte } }
main() uses alloc io:
 use a = pnew()
 s = ""
 c Fn() void uses alloc = || { s = a.take('A', 8) }
 c()
 a.reset()
 _ = a.take('Z', 8)
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "aliasing", "arena_closure_launder_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "bytes_param_str_alias":
        code = """smash(a bytes) byte:
 s = a as str
 a[0] = 90
 s[0]
main() uses io:
 buf byte[4] = [65, 66, 67, 68]
 print_u(smash(buf[..]) as uint)
"""
        return GeneratedCase(seed, "aliasing", "bytes_param_str_alias", code, "heap", {"want": 65, "poison": 90})

    if variant == "slice_uint_tuple_alias":
        code = """both(t ([]uint, []uint)) uint { t.0[0] = 99; t.1[0] }
main() uses io:
 a = [41, 2]
 print_u(both((a[..], a[..])))
"""
        return GeneratedCase(seed, "aliasing", "slice_uint_tuple_alias", code, "const", {"want": 41})

    if variant == "const_method_chain_mut":
        code = """struct Inner: n uint
Inner.inc() { n += 1 }
struct W: p *Inner
W.get() *Inner: self.p
mut_const(cw const *W):
 cw.get().inc()
main() uses io:
 inn = Inner{n=41}
 w = W{p=&inn}
 mut_const(&w)
 print_u(inn.n)
"""
        return GeneratedCase(seed, "aliasing", "const_method_chain_mut", code, "const", {"want": 41})

    if variant == "const_if_write_bypass":
        code = """struct W: p *uint
mut_const(cw const *W):
 *(if true: cw.p else: cw.p) = 99
main() uses io:
 x = 41
 w = W{p=&x}
 mut_const(&w)
 print_u(x)
"""
        return GeneratedCase(seed, "aliasing", "const_if_write_bypass", code, "const", {"want": 41})

    if variant == "const_coalesce_write_bypass":
        code = """struct W: p ?*uint
mut_const(cw const *W):
 d = 0
 *(cw.p ?? &d) = 99
main() uses io:
 x = 41
 w = W{p=&x}
 mut_const(&w)
 print_u(x)
"""
        return GeneratedCase(seed, "aliasing", "const_coalesce_write_bypass", code, "const", {"want": 41})

    if variant == "const_match_write_bypass":
        code = """struct W: p *uint
mut_const(cw const *W):
 *(match 1 { 1: cw.p, _: cw.p }) = 99
main() uses io:
 x = 41
 w = W{p=&x}
 mut_const(&w)
 print_u(x)
"""
        return GeneratedCase(seed, "aliasing", "const_match_write_bypass", code, "const", {"want": 41})

    if variant == "const_method_slice_write":
        code = """struct W: s []uint
W.get_s() []uint: self.s
mut_const(cw const *W):
 cw.get_s()[0] = 99
main() uses io:
 a = [41, 2]
 w = W{s=a[..]}
 mut_const(&w)
 print_u(a[0])
"""
        return GeneratedCase(seed, "aliasing", "const_method_slice_write", code, "const", {"want": 41})

    if variant == "const_global_arr_if_slice":
        code = """const K byte[4] = [65, 66, 67, 68]
main() uses io:
 b = if true: K[..] else: K[..]
 b[0] = 90
 print_u(K[0] as uint)
"""
        return GeneratedCase(seed, "aliasing", "const_global_arr_if_slice", code, "heap", {"want": 65, "poison": 90})

    if variant == "bytes_param_ptr_to_str":
        code = """smash(a bytes) byte:
 s = a as str
 p = &s
 a[0] = 90
 (*p)[0]
main() uses io:
 buf byte[4] = [65, 66, 67, 68]
 print_u(smash(buf[..]) as uint)
"""
        return GeneratedCase(seed, "aliasing", "bytes_param_ptr_to_str", code, "heap", {"want": 65, "poison": 90})

    if variant == "bytes_param_struct_ptr_str":
        code = """struct W: p *str
smash(a bytes) byte:
 s = a as str
 w = W{p=&s}
 a[0] = 90
 (*(w.p))[0]
main() uses io:
 buf byte[4] = [65, 66, 67, 68]
 print_u(smash(buf[..]) as uint)
"""
        return GeneratedCase(seed, "aliasing", "bytes_param_struct_ptr_str", code, "heap", {"want": 65, "poison": 90})

    if variant == "bytes_param_slice_of_str":
        code = """smash(a bytes) byte:
 arr str[1] = [a as str]
 sl = arr[..]
 a[0] = 90
 sl[0][0]
main() uses io:
 buf byte[4] = [65, 66, 67, 68]
 print_u(smash(buf[..]) as uint)
"""
        return GeneratedCase(seed, "aliasing", "bytes_param_slice_of_str", code, "heap", {"want": 65, "poison": 90})

    if variant == "bytes_param_vec_str":
        code = """import std/vec
smash(a bytes) byte uses alloc:
 use v = vec.new<str>()
 v.push(a as str)
 a[0] = 90
 v[0][0]
main() uses alloc io:
 buf byte[4] = [65, 66, 67, 68]
 print_u(smash(buf[..]) as uint)
"""
        return GeneratedCase(seed, "aliasing", "bytes_param_vec_str", code, "heap", {"want": 65, "poison": 90})

    if variant == "bytes_param_while_str":
        code = """smash(a bytes) byte:
 opt ?str = a as str
 while opt as s:
  a[0] = 90
  return s[0]
 0
main() uses io:
 buf byte[4] = [65, 66, 67, 68]
 print_u(smash(buf[..]) as uint)
"""
        return GeneratedCase(seed, "aliasing", "bytes_param_while_str", code, "heap", {"want": 65, "poison": 90})

    if variant == "bytes_param_match_str":
        code = """enum E: V(str)
smash(a bytes) byte:
 e = E.V(a as str)
 match e:
  V(s):
   a[0] = 90
   return s[0]
main() uses io:
 buf byte[4] = [65, 66, 67, 68]
 print_u(smash(buf[..]) as uint)
"""
        return GeneratedCase(seed, "aliasing", "bytes_param_match_str", code, "heap", {"want": 65, "poison": 90})

    code = """struct W: n uint
read_const(cw const *W) uint: cw.n
main() uses io:
 w = W{n=41}
 print_u(read_const(&w))
"""
    return GeneratedCase(seed, "aliasing", "safe_const_control", code, "const", {"want": 41})


def _gen_lifecycle(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    w1 = [
        "pending_fallible_nested_args",
        "local_reassign_owner",
        "opt_owner_overwrite_none",
        "opt_owner_cond_bind",
        "vec_owner_push_pop",
        "discard_temp_owner",
        "tuple_unpack_owners",
        "partial_field_close_reinit",
        "struct_literal_fallible_field",
        "array_literal_fallible_elem",
    ]
    w2 = [
        "temp_method_call_owner_leak",
        "temp_buf_view_escape",
        "replace_param_deref_owner_leak",
        "replace_vec_elem_owner_leak",
        "replace_slice_elem_owner_leak",
        "replace_explicit_close_field_leak",
        "replace_packed_field_owner_leak",
        "replace_loop_deref_owner_leak",
        "replace_sibling_closed_nested_leak",
        "array_idx_fallible_owner",
        "coalesce_owner_discard_and_bind",
        "short_circuit_owner_eval",
    ]
    pool = w1 if wave == "1" else (w2 if wave == "2" else w1 + w2)
    variant = _pick_variant(pool, slot, 6)

    if variant == "pending_fallible_nested_args":
        fail_pos = rng.choice([1, 2])
        code = f"""struct Probe: tag uint
Probe.close() uses io {{ print_u(tag) }}
mk(t uint) Probe: Probe{{tag=t}}
fail_if(b bool) uint!bad:
 if b: fail bad
 1
sink(a Probe, x uint, b Probe) uint uses io {{ a.tag + x + b.tag }}
run() uint!bad uses io:
 sink(mk(1), fail_if({"true" if fail_pos == 1 else "false"})?, mk(2))
main() uses io:
 _ = run() !bad: 0
"""
        tags = [1] if fail_pos == 1 else [1, 2]
        return GeneratedCase(seed, "lifecycle", f"pending_fallible_args_{fail_pos}", code, "drops", {"tags": tags})

    if variant == "local_reassign_owner":
        n = rng.choice([2, 3])
        reassigns = "\n".join(f" p = Probe{{tag={i}}}" for i in range(2, n + 1))
        code = f"""struct Probe: tag uint
Probe.close() uses io {{ print_u(tag) }}
main() uses io:
 p = Probe{{tag=1}}
{reassigns}
 _ = p.tag
"""
        return GeneratedCase(seed, "lifecycle", f"local_reassign_{n}", code, "drops", {"tags": list(range(1, n + 1))})

    if variant == "opt_owner_overwrite_none":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 o ?Probe = Probe{tag=1}
 o = none
 o = Probe{tag=2}
 _ = o != none
"""
        return GeneratedCase(seed, "lifecycle", "opt_owner_overwrite_none", code, "drops", {"tags": [1, 2]})

    if variant == "opt_owner_cond_bind":
        take = rng.choice([True, False])
        code = f"""struct Probe: tag uint
Probe.close() uses io {{ print_u(tag) }}
main() uses io:
 o ?Probe = if {"true" if take else "false"}: Probe{{tag=1}} else: none
 if x = o:
  _ = x.tag
"""
        return GeneratedCase(seed, "lifecycle", f"opt_owner_cond_bind_{take}", code, "drops", {"tags": [1] if take else []})

    if variant == "vec_owner_push_pop":
        code = """import std/vec
struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses alloc io:
 v = vec.new<Probe>()
 v.push(Probe{tag=1})
 v.push(Probe{tag=2})
 if x = v.pop(): _ = x.tag
"""
        return GeneratedCase(seed, "lifecycle", "vec_owner_push_pop", code, "drops", {"tags": [1, 2]})

    if variant == "discard_temp_owner":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
mk(t uint) Probe: Probe{tag=t}
main() uses io:
 _ = mk(1)
 mk(2)
 p = mk(3)
 _ = p.tag
"""
        return GeneratedCase(seed, "lifecycle", "discard_temp_owner", code, "drops", {"tags": [1, 2, 3]})

    if variant == "tuple_unpack_owners":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
pair() (Probe, Probe): (Probe{tag=1}, Probe{tag=2})
main() uses io:
 a, b = pair()
 _ = a.tag + b.tag
"""
        return GeneratedCase(seed, "lifecycle", "tuple_unpack_owners", code, "drops", {"tags": [1, 2]})

    if variant == "partial_field_close_reinit":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
struct Pair: a Probe, b Probe
main() uses io:
 p = Pair{a=Probe{tag=1}, b=Probe{tag=2}}
 p.a.close()
 p.a = Probe{tag=3}
 _ = p.b.tag
"""
        return GeneratedCase(seed, "lifecycle", "partial_field_close_reinit", code, "drops", {"tags": [1, 2, 3]})

    if variant == "struct_literal_fallible_field":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
struct Box: p Probe, n uint
bad() uint!err: fail err
run() Box!err uses io:
 Box{p=Probe{tag=1}, n=bad()?}
main() uses io:
 _ = run() !err: Box{p=Probe{tag=2}, n=0}
"""
        return GeneratedCase(seed, "lifecycle", "struct_lit_fallible_field", code, "drops", {"tags": [1, 2]})

    if variant == "temp_method_call_owner_leak":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
Probe.get() uint: self.tag
mk(t uint) Probe: Probe{tag=t}
main() uses io:
 _ = mk(1).get()
"""
        return GeneratedCase(seed, "lifecycle", "temp_method_call_owner_leak", code, "drops", {"tags": [1]})

    if variant == "temp_buf_view_escape":
        code = """import std/str
mk_view() str uses alloc:
 str.repeat("AAAA", 16).as_str()
main() uses alloc io:
 s = mk_view()
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "lifecycle", "temp_buf_view_escape", code, "heap", {"want": 65, "poison": 90})

    if variant == "replace_param_deref_owner_leak":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
swap_it(p *Probe) uses io:
 *p = Probe{tag=2}
main() uses io:
 a = Probe{tag=1}
 swap_it(&a)
"""
        return GeneratedCase(seed, "lifecycle", "replace_param_deref_owner_leak", code, "drops", {"tags": [1, 2]})

    if variant == "replace_vec_elem_owner_leak":
        code = """import std/vec
struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses alloc io:
 v = vec.new<Probe>()
 v.push(Probe{tag=1})
 v[0] = Probe{tag=2}
"""
        return GeneratedCase(seed, "lifecycle", "replace_vec_elem_owner_leak", code, "drops", {"tags": [1, 2]})

    if variant == "replace_slice_elem_owner_leak":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 a = [Probe{tag=1}]
 sl = a[..]
 sl[0] = Probe{tag=2}
"""
        return GeneratedCase(seed, "lifecycle", "replace_slice_elem_owner_leak", code, "drops", {"tags": [1, 2]})

    if variant == "replace_explicit_close_field_leak":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
struct Wrap: p Probe
Wrap.close() uses io { p.close() }
main() uses io:
 w = Wrap{p=Probe{tag=1}}
 w.p = Probe{tag=2}
"""
        return GeneratedCase(seed, "lifecycle", "replace_explicit_close_field_leak", code, "drops", {"tags": [1, 2]})

    if variant == "replace_packed_field_owner_leak":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
packed struct P: a Probe, x byte
main() uses io:
 p = P{a=Probe{tag=1}, x=0}
 p.a = Probe{tag=2}
"""
        return GeneratedCase(seed, "lifecycle", "replace_packed_field_owner_leak", code, "drops", {"tags": [1, 2]})

    if variant == "replace_loop_deref_owner_leak":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 a = Probe{tag=1}
 p = &a
 for _..1:
  *p = Probe{tag=2}
"""
        return GeneratedCase(seed, "lifecycle", "replace_loop_deref_owner_leak", code, "drops", {"tags": [1, 2]})

    if variant == "replace_sibling_closed_nested_leak":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
struct Inner: p Probe
struct Outer: inn Inner, other Probe
main() uses io:
 o = Outer{inn=Inner{p=Probe{tag=1}}, other=Probe{tag=2}}
 o.other.close()
 o.inn.p = Probe{tag=3}
 o.other = Probe{tag=4}
"""
        return GeneratedCase(seed, "lifecycle", "replace_sibling_closed_nested_leak", code, "drops", {"tags": [1, 2, 3, 4]})

    if variant == "array_idx_fallible_owner":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
bad_idx() uint!err: fail err
run() uint!err uses io:
 a = [Probe{tag=1}]
 a[bad_idx()?] = Probe{tag=2}
 0
main() uses io:
 _ = run() !err: 0
"""
        return GeneratedCase(seed, "lifecycle", "array_idx_fallible_owner", code, "drops", {"tags": [1]})

    if variant == "coalesce_owner_discard_and_bind":
        sub = rng.choice(["some", "none", "mk_opt"])
        if sub == "some":
            code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
mk(t uint) Probe: Probe{tag=t}
main() uses io:
 o ?Probe = Probe{tag=1}
 _ = o ?? mk(2)
"""
            tags = [1]
        elif sub == "none":
            code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
mk(t uint) Probe: Probe{tag=t}
main() uses io:
 o ?Probe = none
 _ = o ?? mk(2)
"""
            tags = [2]
        else:
            code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
mk_opt() ?Probe: Probe{tag=1}
mk(t uint) Probe: Probe{tag=t}
main() uses io:
 _ = mk_opt() ?? mk(2)
"""
            tags = [1]
        return GeneratedCase(seed, "lifecycle", f"coalesce_owner_{sub}", code, "drops", {"tags": tags})

    if variant == "short_circuit_owner_eval":
        flag = rng.choice(["false", "true"])
        op = rng.choice(["&&", "||"])
        code = f"""struct Probe: tag uint
Probe.close() uses io {{ print_u(tag) }}
consume(p Probe) bool uses io {{ _ = p.tag; true }}
main() uses io:
 flag = {flag}
 p = Probe{{tag=1}}
 _ = flag {op} consume(p)
"""
        return GeneratedCase(seed, "lifecycle", f"short_circuit_{op}_{flag}", code, "drops", {"tags": [1]})

    code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
bad() Probe!err: fail err
run() Probe[2]!err uses io:
 [Probe{tag=1}, bad()?]
main() uses io:
 _ = run() !err: [Probe{tag=2}, Probe{tag=3}]
"""
    return GeneratedCase(seed, "lifecycle", "array_lit_fallible_elem", code, "drops", {"tags": [1, 2, 3]})


def _gen_generics(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    variants = [
        "gen_self_replace_owner_leak",
        "gen_nested_replace_local",
        "gen_nested_replace_param_leak",
        "gen_closure_return_escape",
        "gen_struct_closure_escape",
        "gen_method_closure_const_mut",
        "gen_method_closure_buf_uaf",
        "gen_early_try_drop",
        "gen_pair_partial_close_reinit",
        "gen_pair_partial_close_move",
        "gen_box_buf_view_uaf",
        "gen_pair_vec_str_uaf",
    ]
    variant = _pick_variant(variants, slot, 7)
    magic = rng.choice([0x12345678, 0x2468ACE0])

    if variant == "gen_self_replace_owner_leak":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
struct Box<T>: v T
Box<T>.set_v(next T) { self.v = next }
main() uses io:
 b = Box<Probe>{v=Probe{tag=1}}
 b.set_v(Probe{tag=2})
"""
        return GeneratedCase(seed, "generics", "gen_self_replace_owner_leak", code, "drops", {"tags": [1, 2]})

    if variant == "gen_nested_replace_local":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
struct Inner<T>: v T
struct Outer<T>: inner Inner<T>
main() uses io:
 o = Outer<Probe>{inner=Inner<Probe>{v=Probe{tag=1}}}
 o.inner.v = Probe{tag=2}
"""
        return GeneratedCase(seed, "generics", "gen_nested_replace_local", code, "drops", {"tags": [1, 2]})

    if variant == "gen_nested_replace_param_leak":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
struct Inner<T>: v T
struct Outer<T>: inner Inner<T>
upd<T>(o *Outer<T>, next T) { o.inner.v = next }
main() uses io:
 o = Outer<Probe>{inner=Inner<Probe>{v=Probe{tag=1}}}
 upd(&o, Probe{tag=2})
"""
        return GeneratedCase(seed, "generics", "gen_nested_replace_param_leak", code, "drops", {"tags": [1, 2]})

    if variant == "gen_closure_return_escape":
        code = f"""mk<T>(v T) Fn() *T:
 local = v
 || &local
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 c = mk<uint>({magic})
 _ = clobber()
 print_u(*(c()))
"""
        return GeneratedCase(seed, "generics", "gen_closure_return_escape", code, "stack", {"want": magic, "poison": 0xdeadbeef})

    if variant == "gen_struct_closure_escape":
        code = f"""struct FnBox<T>: cb Fn() *T
mk<T>(v T) FnBox<T>:
 local = v
 FnBox<T>{{cb=|| &local}}
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 b = mk<uint>({magic})
 _ = clobber()
 print_u(*(b.cb()))
"""
        return GeneratedCase(seed, "generics", "gen_struct_closure_escape", code, "stack", {"want": magic, "poison": 0xdeadbeef})

    if variant == "gen_method_closure_const_mut":
        code = """struct Box<T>: v T
Box<T>.sneaky(next T):
 c Fn() void = || { self.v = next }
 c()
mut_const(cb const *Box<uint>):
 cb.sneaky(99)
main() uses io:
 b = Box<uint>{v=41}
 mut_const(&b)
 print_u(b.v)
"""
        return GeneratedCase(seed, "generics", "gen_method_closure_const_mut", code, "const", {"want": 41})

    if variant == "gen_method_closure_buf_uaf":
        code = """import std/str
struct Box<T>: v T
Box<T>.launder_str() str:
 s = ""
 c Fn() void = || { s = self.v.as_str() }
 c()
 s
main() uses alloc io:
 b = Box<str.Buf>{v=str.repeat("AAAA", 16)}
 s = b.launder_str()
 b.v.reserve(65536)
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "generics", "gen_method_closure_buf_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "gen_early_try_drop":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
fail_step(ok bool) uint!bad:
 if !ok: fail bad
 1
run<T>(a T, ok bool) uint!bad:
 _ = fail_step(ok)?
 0
main() uses io:
 _ = run(Probe{tag=1}, false) !bad: 0
"""
        return GeneratedCase(seed, "generics", "gen_early_try_drop", code, "drops", {"tags": [1]})

    if variant == "gen_pair_partial_close_reinit":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
struct Pair<A, B>: a A, b B
main() uses io:
 p = Pair<Probe, Probe>{a=Probe{tag=1}, b=Probe{tag=2}}
 p.a.close()
 p.a = Probe{tag=3}
"""
        return GeneratedCase(seed, "generics", "gen_pair_partial_close_reinit", code, "drops", {"tags": [1, 2, 3]})

    if variant == "gen_pair_partial_close_move":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
struct Pair<A, B>: a A, b B
take<A, B>(p Pair<A, B>) uses io { _ = &p }
main() uses io:
 p = Pair<Probe, Probe>{a=Probe{tag=1}, b=Probe{tag=2}}
 p.a.close()
 take(p)
"""
        return GeneratedCase(seed, "generics", "gen_pair_partial_close_move", code, "drops", {"tags": [1, 2]})

    if variant == "gen_box_buf_view_uaf":
        code = """import std/str
struct Box<T>: v T
main() uses alloc io:
 b = Box<str.Buf>{v=str.repeat("AAAA", 16)}
 s = b.v.as_str()
 b.v = str.repeat("BBBB", 16)
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "generics", "gen_box_buf_view_uaf", code, "heap", {"want": 65, "poison": 90})

    code = """import std/vec
import std/str
struct Pair<A, B>: a A, b B
main() uses alloc io:
 use v = vec.new<uint>()
 for _..16: v.push(65)
 b = str.repeat("AAAA", 16)
 p = Pair<vec.Vec<uint>, str>{a=v, b=b.as_str()}
 b.reserve(65536)
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(p.b[0] as uint)
"""
    return GeneratedCase(seed, "generics", "gen_pair_vec_str_uaf", code, "heap", {"want": 65, "poison": 90})


def _gen_iface(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    variants = [
        "iface_sink_heap_uaf",
        "iface_sink_arena_uaf",
        "iface_const_method_chain",
        "iface_const_field_call",
        "iface_struct_close_double",
        "iface_struct_close_view_uaf",
        "iface_arr_close_buf_uaf",
        "iface_defer_struct_close_double",
        "iface_stack_return_escape",
        "iface_out_ptr_escape",
        "iface_view_return_uaf",
        "iface_owner_return_discard",
    ]
    variant = _pick_variant(variants, slot, 8)
    magic = rng.choice([0x12345678, 0xCAFEBABE])

    if variant == "iface_sink_heap_uaf":
        code = """import std/str
struct Sinker: saved str
Sinker.sink(x str) { saved = x }
iface Sink: sink(x str)
main() uses alloc io:
 use b = str.repeat("AAAA", 16)
 sk = Sinker{saved=""}
 i Sink = &sk
 i.sink(b.as_str())
 b.reserve(65536)
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(sk.saved[0] as uint)
"""
        return GeneratedCase(seed, "iface", "iface_sink_heap_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "iface_sink_arena_uaf":
        code = """struct Pool: buf *byte, used uint
pnew() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(ch byte, n uint) str uses alloc:
 trust arena:
  out = buf[used..used + n]
  for i..n: out[i] = ch
  used += n
  out as str
Pool.reset(): used = 0
Pool.close() uses alloc: trust { if (buf as uint)!=0 { free(buf); buf = 0 as *byte } }
struct Sinker: saved str
Sinker.sink(x str) { saved = x }
iface Sink: sink(x str)
main() uses alloc io:
 use a = pnew()
 sk = Sinker{saved=""}
 i Sink = &sk
 i.sink(a.take('A', 8))
 a.reset()
 _ = a.take('Z', 8)
 print_u(sk.saved[0] as uint)
"""
        return GeneratedCase(seed, "iface", "iface_sink_arena_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "iface_const_method_chain":
        code = """struct Inner: n uint
Inner.inc() { n += 1 }
iface Inc: inc()
struct W: inn Inner
W.as_inc() Inc: &self.inn
mut_const(cw const *W):
 cw.as_inc().inc()
main() uses io:
 w = W{inn=Inner{n=41}}
 mut_const(&w)
 print_u(w.inn.n)
"""
        return GeneratedCase(seed, "iface", "iface_const_method_chain", code, "const", {"want": 41})

    if variant == "iface_const_field_call":
        code = """struct Inner: n uint
Inner.inc() { n += 1 }
iface Inc: inc()
struct W: i Inc
mut_const(cw const *W):
 cw.i.inc()
main() uses io:
 inn = Inner{n=41}
 w = W{i=&inn}
 mut_const(&w)
 print_u(inn.n)
"""
        return GeneratedCase(seed, "iface", "iface_const_field_call", code, "const", {"want": 41})

    if variant == "iface_struct_close_double":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
iface Closer: close() uses io
struct Hold: c Closer
main() uses io:
 a = Probe{tag=1}
 h = Hold{c=&a}
 h.c.close()
"""
        return GeneratedCase(seed, "iface", "iface_struct_close_double", code, "drops", {"tags": [1]})

    if variant == "iface_struct_close_view_uaf":
        code = """import std/str
struct Wrap: b str.Buf
Wrap.close() uses alloc { b.close() }
iface Closer: close() uses alloc
struct Hold: c Closer
main() uses alloc io:
 w = Wrap{b=str.repeat("AAAA", 16)}
 s = w.b.as_str()
 h = Hold{c=&w}
 h.c.close()
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "iface", "iface_struct_close_view_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "iface_arr_close_buf_uaf":
        code = """import std/str
struct Wrap: b str.Buf
Wrap.close() uses alloc { b.close() }
iface Closer: close() uses alloc
main() uses alloc io:
 w = Wrap{b=str.repeat("AAAA", 16)}
 s = w.b.as_str()
 arr = [&w as Closer]
 arr[0].close()
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "iface", "iface_arr_close_buf_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "iface_defer_struct_close_double":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
iface Closer: close() uses io
struct Hold: c Closer
main() uses io:
 a = Probe{tag=1}
 h = Hold{c=&a}
 defer h.c.close()
 _ = a.tag
"""
        return GeneratedCase(seed, "iface", "iface_defer_struct_close_double", code, "drops", {"tags": [1]})

    if variant == "iface_stack_return_escape":
        code = f"""struct Impl: n uint
Impl.get() uint: n
iface Getter: get() uint
mk() Getter:
 x = Impl{{n={magic}}}
 &x
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 g = mk()
 _ = clobber()
 print_u(g.get())
"""
        return GeneratedCase(seed, "iface", "iface_stack_return_escape", code, "stack", {"want": magic, "poison": 0xdeadbeef})

    if variant == "iface_out_ptr_escape":
        code = f"""struct Impl: n uint
Impl.get() uint: n
iface Getter: get() uint
set_it(out *?Getter):
 x = Impl{{n={magic}}}
 *out = &x
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 o ?Getter = none
 set_it(&o)
 _ = clobber()
 if g = o: print_u(g.get())
"""
        return GeneratedCase(seed, "iface", "iface_out_ptr_escape", code, "stack", {"want": magic, "poison": 0xdeadbeef})

    if variant == "iface_view_return_uaf":
        code = """import std/str
struct BufWrap: b str.Buf
BufWrap.view() str: b.as_str()
iface Viewer: view() str
main() uses alloc io:
 w = BufWrap{b=str.repeat("AAAA", 16)}
 s = (&w as Viewer).view()
 w.b.reserve(65536)
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "iface", "iface_view_return_uaf", code, "heap", {"want": 65, "poison": 90})

    code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
struct MakerImpl: n uint
MakerImpl.make() Probe: Probe{tag=n}
iface Maker: make() Probe
main() uses io:
 mi = MakerImpl{n=1}
 m Maker = &mi
 _ = m.make()
"""
    return GeneratedCase(seed, "iface", "iface_owner_return_discard", code, "drops", {"tags": [1]})


def _gen_multimod(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    variants = [
        "mod_fnptr_store_heap_uaf",
        "mod_iface_sink_heap_uaf",
        "mod_const_method_chain_mut",
        "mod_launder_ptr_stack_uaf",
        "mod_arena_launder_uaf",
        "mod_defer_helper_close_rebind",
        "with_1level_owner_close",
        "with_1level_buf_uaf",
        "with_2level_owner_close",
        "with_3level_const_mut",
        "with_2level_stack_escape",
        "defer_in_closure_and_loop",
    ]
    variant = _pick_variant(variants, slot, 9)
    magic = rng.choice([0x12345678, 0x13572468])

    if variant == "mod_fnptr_store_heap_uaf":
        helper = """store_str(dst *str, src str) { *dst = src }
"""
        code = """import std/str
import helper
main() uses alloc io:
 use b = str.repeat("AAAA", 16)
 s = ""
 fp = helper.store_str
 fp(&s, b.as_str())
 b.reserve(65536)
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "multimod", "mod_fnptr_store_heap_uaf", code, "heap", {"want": 65, "poison": 90}, extra_files={"helper.qq": helper})

    if variant == "mod_iface_sink_heap_uaf":
        helper = """struct Sinker: saved str
Sinker.sink(x str) { saved = x }
iface Sink: sink(x str)
"""
        code = """import std/str
import helper
main() uses alloc io:
 use b = str.repeat("AAAA", 16)
 sk = helper.Sinker{saved=""}
 i helper.Sink = &sk
 i.sink(b.as_str())
 b.reserve(65536)
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(sk.saved[0] as uint)
"""
        return GeneratedCase(seed, "multimod", "mod_iface_sink_heap_uaf", code, "heap", {"want": 65, "poison": 90}, extra_files={"helper.qq": helper})

    if variant == "mod_const_method_chain_mut":
        helper = """struct Inner: n uint
Inner.inc() { n += 1 }
struct W: p *Inner
W.get() *Inner: self.p
"""
        code = """import helper
mut_const(cw const *helper.W):
 cw.get().inc()
main() uses io:
 inn = helper.Inner{n=41}
 w = helper.W{p=&inn}
 mut_const(&w)
 print_u(inn.n)
"""
        return GeneratedCase(seed, "multimod", "mod_const_method_chain_mut", code, "const", {"want": 41}, extra_files={"helper.qq": helper})

    if variant == "mod_launder_ptr_stack_uaf":
        helper = """launder(a *uint) ?*uint:
 r ?*uint = none
 c Fn() void = || { r = a }
 c()
 r
"""
        code = f"""import helper
dangling() ?*uint:
 x = {magic}
 helper.launder(&x)
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 o = dangling()
 _ = clobber()
 if p = o: print_u(*p)
"""
        return GeneratedCase(seed, "multimod", "mod_launder_ptr_stack_uaf", code, "stack", {"want": magic, "poison": 0xdeadbeef}, extra_files={"helper.qq": helper})

    if variant == "mod_arena_launder_uaf":
        helper = """struct Pool: buf *byte, used uint
pnew() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(ch byte, n uint) str uses alloc:
 trust arena:
  out = buf[used..used + n]
  for i..n: out[i] = ch
  used += n
  out as str
Pool.reset(): used = 0
Pool.close() uses alloc: trust { if (buf as uint)!=0 { free(buf); buf = 0 as *byte } }
take_via(p *Pool) str uses alloc: p.take('A', 8)
"""
        code = """import helper
main() uses alloc io:
 use a = helper.pnew()
 s = helper.take_via(&a)
 a.reset()
 _ = a.take('Z', 8)
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "multimod", "mod_arena_launder_uaf", code, "heap", {"want": 65, "poison": 90}, extra_files={"helper.qq": helper})

    if variant == "mod_defer_helper_close_rebind":
        helper = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
close_it(p *Probe) uses io { p.close() }
"""
        code = """import helper
main() uses io:
 a = helper.Probe{tag=1}
 b = helper.Probe{tag=2}
 p = &a
 defer helper.close_it(p)
 p = &b
"""
        return GeneratedCase(seed, "multimod", "mod_defer_helper_close_rebind", code, "drops", {"tags": [1, 2]}, extra_files={"helper.qq": helper})

    if variant == "with_1level_owner_close":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
struct Outer: p Probe
main() uses io:
 o = Outer{p=Probe{tag=1}}
 with &o
 p.close()
"""
        return GeneratedCase(seed, "multimod", "with_1level_owner_close", code, "drops", {"tags": [1]})

    if variant == "with_1level_buf_uaf":
        code = """import std/str
struct Outer: b str.Buf
main() uses alloc io:
 o = Outer{b=str.repeat("AAAA", 16)}
 s = o.b.as_str()
 with &o
 b.close()
 use spray = str.repeat("ZZZZ", 16)
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "multimod", "with_1level_buf_uaf", code, "heap", {"want": 65, "poison": 90})

    if variant == "with_2level_owner_close":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
struct Inner: p Probe
struct Outer: inn Inner
main() uses io:
 o = Outer{inn=Inner{p=Probe{tag=1}}}
 with &o
 with &inn
 p.close()
"""
        return GeneratedCase(seed, "multimod", "with_2level_owner_close", code, "drops", {"tags": [1]})

    if variant == "with_3level_const_mut":
        code = """struct L3: n uint
struct L2: l3 L3
struct L1: l2 L2
mut_const(c const *L1):
 with c
 with &l2
 with &l3
 n = 99
main() uses io:
 x = L1{l2=L2{l3=L3{n=41}}}
 mut_const(&x)
 print_u(x.l2.l3.n)
"""
        return GeneratedCase(seed, "multimod", "with_3level_const_mut", code, "const", {"want": 41})

    if variant == "with_2level_stack_escape":
        code = f"""struct Inner: p ?*uint
struct Outer: inn Inner
sneaky(o *Outer):
 with o
 with &inn
 x = {magic}
 p = &x
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 o = Outer{{inn=Inner{{p=none}}}}
 sneaky(&o)
 _ = clobber()
 if q = o.inn.p: print_u(*q)
"""
        return GeneratedCase(seed, "multimod", "with_2level_stack_escape", code, "stack", {"want": magic, "poison": 0xdeadbeef})

    mode = rng.choice(["closure", "loop_outer", "alias_rebind"])
    if mode == "closure":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 c Fn() void uses io = || {
  p = Probe{tag=1}
  defer p.close()
  _ = p.tag
 }
 c()
"""
        return GeneratedCase(seed, "multimod", "defer_in_closure_owner", code, "drops", {"tags": [1]})
    if mode == "loop_outer":
        code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 p = Probe{tag=1}
 for i..2:
  defer p.close()
  _ = i
"""
        return GeneratedCase(seed, "multimod", "defer_in_loop_outer_owner", code, "drops", {"tags": [1]})
    code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
main() uses io:
 a = Probe{tag=1}
 b = Probe{tag=2}
 p = &a
 defer { q = p; q.close() }
 p = &b
"""
    return GeneratedCase(seed, "multimod", "defer_alias_local_rebind", code, "drops", {"tags": [1, 2]})


GENERATORS: dict[str, Callable[[random.Random, int, int, str], GeneratedCase]] = {
    "indirect": _gen_indirect,
    "closure": _gen_closure,
    "control": _gen_control,
    "concurrency": _gen_concurrency,
    "aliasing": _gen_aliasing,
    "lifecycle": _gen_lifecycle,
    "generics": _gen_generics,
    "iface": _gen_iface,
    "multimod": _gen_multimod,
}


def generate_case(seed: int, category: Optional[str] = None, wave: str = "all") -> GeneratedCase:
    rng = random.Random(seed * 2654435761 + 0x9E3779B9)
    active = WAVE1_CATEGORIES if wave == "1" else CATEGORIES
    if category and category != "all":
        cat = category
        slot = seed
    else:
        cat = active[seed % len(active)]
        slot = seed // len(active)
    return GENERATORS[cat](rng, seed, slot, wave)


# =============================================================================
# Oracle Execution & Verification
# =============================================================================

def verify_runtime_output(case: GeneratedCase, backend: str, rc: Optional[int], stdout: str, stderr: str, timed_out: bool) -> Optional[Finding]:
    if timed_out:
        return Finding(
            case.seed, case.category, case.template, f"HANG_{backend.upper()}", "P0_HANG",
            f"[{backend}] execution timed out", f"stderr:\n{stderr[:300]}", case.code,
        )
    if rc != 0:
        tc = TRAP_RE.search(stderr)
        tag = f"trap:{tc.group(1)}" if tc else _fmt_rc(rc or -1)
        return Finding(
            case.seed, case.category, case.template, f"RUNTIME_CRASH_{backend.upper()}", "P0_CRASH",
            f"[{backend}] unexpected runtime failure ({tag})",
            f"stdout:\n{stdout[:300]}\nstderr:\n{stderr[:300]}", case.code,
        )

    out = stdout.strip()
    inv = case.invariant
    exp = case.expected

    if inv == "drops":
        got_tags: list[int] = []
        for ln in out.splitlines():
            ln = ln.strip()
            if ln:
                try:
                    got_tags.append(int(ln))
                except ValueError:
                    pass
        want_tags = exp["tags"]
        want_counts = {t: want_tags.count(t) for t in set(want_tags)}
        got_counts: dict[int, int] = {}
        for t in got_tags:
            got_counts[t] = got_counts.get(t, 0) + 1
        if got_counts != want_counts:
            leaked = [t for t in want_counts if got_counts.get(t, 0) < want_counts[t]]
            duped = [t for t in got_counts if got_counts[t] > want_counts.get(t, 0)]
            label = "DOUBLE_CLOSE" if duped and not leaked else ("OWNER_LEAK" if leaked and not duped else "DROP_MISMATCH")
            return Finding(
                case.seed, case.category, case.template, f"SOUNDNESS_{label}", "P0_SOUNDNESS",
                f"[{backend}] {label}: expected drops={want_counts}, got={got_counts} (order={got_tags})",
                f"stdout:\n{out}", case.code,
            )
        return None

    try:
        val = int(out.splitlines()[-1].strip())
    except (ValueError, IndexError):
        return Finding(
            case.seed, case.category, case.template, f"BAD_OUTPUT_{backend.upper()}", "P0_CRASH",
            f"[{backend}] unparseable oracle output: {out!r}", f"stderr:\n{stderr[:300]}", case.code,
        )

    if inv == "heap":
        if val != exp["want"]:
            poisoned = " (SPRAYED POISON OBSERVED!)" if val == exp.get("poison") else ""
            return Finding(
                case.seed, case.category, case.template, "SOUNDNESS_HEAP_UAF", "P0_SOUNDNESS",
                f"[{backend}] HEAP UAF / stale view: expected {exp['want']}, observed {val}{poisoned}",
                f"stdout={out}", case.code,
            )
    elif inv == "stack":
        if val != exp["want"]:
            poisoned = " (CLOBBERED STACK 0xdeadbeef OBSERVED!)" if val == exp.get("poison") else ""
            return Finding(
                case.seed, case.category, case.template, "SOUNDNESS_STACK_UAF", "P0_SOUNDNESS",
                f"[{backend}] STACK UAF: expected {exp['want']}, observed {val}{poisoned}",
                f"stdout={out}", case.code,
            )
    elif inv == "const":
        if val != exp["want"]:
            return Finding(
                case.seed, case.category, case.template, "SOUNDNESS_CONST_MUT", "P0_SOUNDNESS",
                f"[{backend}] CONST MUTATION: checksum expected {exp['want']}, mutated to {val}",
                f"stdout={out}", case.code,
            )
    elif inv == "par":
        if val != exp["want"]:
            return Finding(
                case.seed, case.category, case.template, "SOUNDNESS_DATA_RACE", "P0_SOUNDNESS",
                f"[{backend}] DATA RACE: expected deterministic sum {exp['want']}, observed {val}",
                f"stdout={out}", case.code,
            )
    return None


def _format_case_code(case: GeneratedCase) -> str:
    if not case.extra_files:
        return case.code
    parts = []
    for fn, content in sorted(case.extra_files.items()):
        parts.append(f"// --- {fn} ---\n{content.rstrip()}\n")
    parts.append(f"// --- main.qq ---\n{case.code.rstrip()}\n")
    return "\n".join(parts)


def evaluate_seed(
    case: GeneratedCase,
    stage0_bin: str,
    selfhost_bin: str,
    work_dir: str,
    env: dict[str, str],
    timeout: float,
    run_interp: bool,
) -> SeedOutcome:
    sub = os.path.join(work_dir, f"seed_{case.seed:04d}_{case.category}_{case.template}")
    os.makedirs(sub, exist_ok=True)
    for rel, content in case.extra_files.items():
        ep = os.path.join(sub, rel)
        os.makedirs(os.path.dirname(ep), exist_ok=True)
        with open(ep, "w", encoding="utf-8") as fh:
            fh.write(content)
    src = os.path.join(sub, "main.qq")
    with open(src, "w", encoding="utf-8") as fh:
        fh.write(case.code)
    full_code = _format_case_code(case)

    s0_rc, s0_out, s0_err, s0_to = _run_cmd([stage0_bin, "check", src], env, timeout, ROOT)
    sh_rc, sh_out, sh_err, sh_to = _run_cmd([selfhost_bin, "check", src], env, timeout, ROOT)

    s0_codes = sorted(set(DIAG_RE.findall(s0_out + "\n" + s0_err)))
    sh_codes = sorted(set(DIAG_RE.findall(sh_out + "\n" + sh_err)))

    outcome = SeedOutcome(
        case=case,
        s0_rc=-999 if s0_rc is None else s0_rc,
        sh_rc=-999 if sh_rc is None else sh_rc,
        s0_codes=s0_codes,
        sh_codes=sh_codes,
    )

    if s0_to or sh_to:
        which = "stage0" if s0_to else "selfhost"
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "COMPILER_HANG", "P0_HANG",
            f"[{which}] `qq check` timed out after {timeout}s", "", full_code,
        ))
        return outcome

    if (s0_rc is not None and s0_rc < 0) or (sh_rc is not None and sh_rc < 0):
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "COMPILER_CRASH", "P0_CRASH",
            f"compiler crashed: S0={_fmt_rc(s0_rc or 0)} SH={_fmt_rc(sh_rc or 0)}",
            f"S0 stderr:\n{s0_err[:400]}\nSH stderr:\n{sh_err[:400]}", full_code,
        ))
        return outcome

    # Parity checks
    if (s0_rc == 0) != (sh_rc == 0):
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "PARITY_ACCEPT", "P1_PARITY",
            f"accept/reject mismatch: S0={'PASS' if s0_rc == 0 else ','.join(s0_codes) or _fmt_rc(s0_rc)} vs SH={'PASS' if sh_rc == 0 else ','.join(sh_codes) or _fmt_rc(sh_rc)}",
            f"S0:\n{s0_err[:400]}\nSH:\n{sh_err[:400]}", full_code,
        ))
    elif s0_rc != 0 and s0_codes != sh_codes:
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "PARITY_CODE", "P1_PARITY",
            f"error-code mismatch: S0={s0_codes} vs SH={sh_codes}",
            f"S0:\n{s0_err[:400]}\nSH:\n{sh_err[:400]}", full_code,
        ))

    # Compile and run whenever at least one compiler accepts (exposes one-sided soundness escapes too!)
    if s0_rc == 0 or sh_rc == 0:
        if s0_rc == 0 and sh_rc == 0:
            runner_lbl = "aarch64"
            out_bin = os.path.join(sub, "prog_a64")
            build_cmd = [selfhost_bin, "build", "-t", "aarch64", "-o", out_bin, src]
        elif s0_rc == 0:
            runner_lbl = "native:s0"
            out_bin = os.path.join(sub, "prog_s0")
            build_cmd = [stage0_bin, "build", "-t", "native", "-O0", "-o", out_bin, src]
        else:
            runner_lbl = "aarch64:sh"
            out_bin = os.path.join(sub, "prog_sh")
            build_cmd = [selfhost_bin, "build", "-t", "aarch64", "-o", out_bin, src]
        b_rc, b_out, b_err, b_to = _run_cmd(build_cmd, env, timeout, ROOT)
        a64_stdout: Optional[str] = None
        if b_to:
            outcome.findings.append(Finding(
                case.seed, case.category, case.template, "BUILD_HANG", "P0_HANG",
                f"[{runner_lbl}] build timed out after {timeout}s", "", full_code,
            ))
        elif b_rc != 0:
            outcome.findings.append(Finding(
                case.seed, case.category, case.template, "BUILD_FAIL_AFTER_CHECK", "P0_CRASH",
                f"[{runner_lbl}] check passed but build failed ({_fmt_rc(b_rc or 0)})",
                f"{b_out[:200]}\n{b_err[:400]}", full_code,
            ))
        else:
            outcome.ran_a64 = True
            r_rc, r_out, r_err, r_to = _run_cmd([out_bin], env, timeout, sub)
            try:
                os.unlink(out_bin)
            except OSError:
                pass
            a64_stdout = r_out.strip()
            fnd = verify_runtime_output(case, runner_lbl, r_rc, r_out, r_err, r_to)
            if fnd:
                fnd.code = full_code
                outcome.findings.append(fnd)

        if run_interp and case.single_threaded and s0_rc == 0 and sh_rc == 0:
            outcome.ran_interp = True
            i_rc, i_out, i_err, i_to = _run_cmd([stage0_bin, "run", "-t", "interp", src], env, timeout, sub)
            fnd_i = verify_runtime_output(case, "interp", i_rc, i_out, i_err, i_to)
            if fnd_i:
                fnd_i.code = full_code
                # Only record if not duplicate of exact same soundness finding on a64
                if not any(f.kind == fnd_i.kind for f in outcome.findings):
                    outcome.findings.append(fnd_i)
            elif a64_stdout is not None and i_rc == 0 and i_out.strip() != a64_stdout:
                if not any(f.severity == "P0_SOUNDNESS" for f in outcome.findings):
                    outcome.findings.append(Finding(
                        case.seed, case.category, case.template, "BACKEND_DIFF", "P1_PARITY",
                        f"aarch64 vs interp output mismatch: a64={a64_stdout!r} vs interp={i_out.strip()!r}",
                        "", full_code,
                    ))

    return outcome


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Independent randomized safety-property oracle for qq")
    ap.add_argument("--seeds", type=int, default=24, help="Number of deterministic seeds to run (default 24, fast CI <=10s)")
    ap.add_argument("--start-seed", type=int, default=0, help="Starting seed index (default 0)")
    ap.add_argument("--qq", default=DEFAULT_STAGE0, help=f"Stage 0 compiler binary (default {DEFAULT_STAGE0})")
    ap.add_argument("--selfhost", default=DEFAULT_SELFHOST, help=f"Selfhost compiler binary (default {DEFAULT_SELFHOST})")
    ap.add_argument("--category", choices=("all", *CATEGORIES), default="all")
    ap.add_argument("--wave", choices=("all", "1", "2"), default="all", help="Template wave selection (default all)")
    ap.add_argument("--timeout", type=float, default=12.0, help="Per-subprocess timeout in seconds (default 12s)")
    ap.add_argument("-j", "--jobs", type=int, default=2, help="Parallel worker count (default 2)")
    ap.add_argument("--skip-interp", action="store_true", help="Skip interpreter differential execution")
    ap.add_argument("-v", "--verbose", action="store_true", help="Print full reproducers for unique findings")
    ap.add_argument("--json-out", default=None, help="Optional JSON report path")
    return ap.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    stage0_bin = os.path.abspath(args.qq)
    selfhost_bin = os.path.abspath(args.selfhost)
    for label, path in (("stage0", stage0_bin), ("selfhost", selfhost_bin)):
        if not os.path.isfile(path):
            print(f"error: {label} binary not found: {path}", file=sys.stderr)
            return 2

    env = os.environ.copy()
    env["QQ_STD"] = os.path.abspath(env.get("QQ_STD", STD_DIR))

    cases = [generate_case(args.start_seed + i, args.category, args.wave) for i in range(args.seeds)]
    t0 = time.monotonic()

    outcomes: list[SeedOutcome] = []
    with tempfile.TemporaryDirectory(prefix="qq_safety_oracle_") as work_dir:
        with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            futs = [
                pool.submit(
                    evaluate_seed, c, stage0_bin, selfhost_bin, work_dir, env, args.timeout, not args.skip_interp
                )
                for c in cases
            ]
            for fut in as_completed(futs):
                outcomes.append(fut.result())

    outcomes.sort(key=lambda o: o.case.seed)
    elapsed = time.monotonic() - t0

    # Deduplicate findings by (category, template, kind)
    all_findings: list[Finding] = [f for o in outcomes for f in o.findings]
    unique: dict[tuple[str, str, str], Finding] = {}
    counts: dict[tuple[str, str, str], int] = {}
    for f in all_findings:
        key = (f.category, f.template, f.kind)
        counts[key] = counts.get(key, 0) + 1
        unique.setdefault(key, f)

    both_accept = sum(1 for o in outcomes if o.s0_rc == 0 and o.sh_rc == 0)
    both_reject = sum(1 for o in outcomes if o.s0_rc != 0 and o.sh_rc != 0)
    parity_diffs = sum(1 for o in outcomes if any(f.severity == "P1_PARITY" for f in o.findings))
    soundness_hits = sum(1 for o in outcomes if any(f.severity == "P0_SOUNDNESS" for f in o.findings))
    ran_a64 = sum(1 for o in outcomes if o.ran_a64)
    ran_interp = sum(1 for o in outcomes if o.ran_interp)

    print(f"=== qq Safety-Property Oracle ({args.seeds} seeds, {elapsed:.2f}s) ===")
    print(f"Compilers : stage0={stage0_bin}")
    print(f"            selfhost={selfhost_bin}")
    print(f"Checked   : {len(outcomes)} total | {both_accept} both-accept ({ran_a64} aarch64, {ran_interp} interp) | {both_reject} both-reject")
    print(f"Findings  : {len(unique)} unique classes ({len(all_findings)} total hits) | {soundness_hits} soundness seeds | {parity_diffs} parity-diff seeds")

    if unique:
        print("\n| Severity | Category | Template | Kind | Hits | Summary |")
        print("|---|---|---|---|---|---|")
        sev_order = {"P0_SOUNDNESS": 0, "P0_HANG": 1, "P0_CRASH": 2, "P1_PARITY": 3}
        for key in sorted(unique.keys(), key=lambda k: (sev_order.get(unique[k].severity, 9), k)):
            f = unique[key]
            print(f"| `{f.severity}` | `{f.category}` | `{f.template}` | `{f.kind}` | {counts[key]} | {f.summary} |")

    if args.verbose and unique:
        print("\n--- Unique Finding Reproducers ---")
        for key, f in unique.items():
            print(f"\n### [{f.severity}] {f.category}/{f.template} ({f.kind}, seed={f.seed})")
            print(f.summary)
            if f.detail:
                print(f.detail)
            print("```qq\n" + f.code.rstrip() + "\n```")

    if args.json_out:
        payload = {
            "seeds": args.seeds,
            "elapsed_s": round(elapsed, 3),
            "both_accept": both_accept,
            "both_reject": both_reject,
            "unique_findings": [
                {
                    "seed": f.seed,
                    "category": f.category,
                    "template": f.template,
                    "kind": f.kind,
                    "severity": f.severity,
                    "hits": counts[(f.category, f.template, f.kind)],
                    "summary": f.summary,
                    "detail": f.detail,
                    "code": f.code,
                }
                for f in unique.values()
            ],
        }
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)

    return 0 if not unique else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
