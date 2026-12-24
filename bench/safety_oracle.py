#!/usr/bin/env python3
"""Independent randomized safety-property oracle for qq (Stage 0 vs Selfhost + Runtime).

Generators produce deterministic, seed-driven 100% safe `.qq` programs (zero `trust` and
zero `uses mem` in caller code, except explicit `trust arena` view fixtures, global-alias
probes, and Wave 4 scalar pointer-offset fixtures) with instrumented runtime probes across
seventeen domains (Wave 1 + Wave 2 + Wave 3 + Wave 4):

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
 10. slice_const — (Wave 3) `const []T` immutable typed slices: direct/compound/field
                   writes, `&cs[0]` escapes, `const []T -> []T` coercion/cast/generic/
                   callback/re-slice/method/deep-const/closure/owning-elem/invalidation/
                   aliasing/escape/non-Send checks + positive precision & C11/AArch64/
                   Interp iteration & NLL release tests
 11. twophase    — (Wave 3) two-phase scalar arguments & receiver cleanup: local/param
                   reservation, indexed scalar inputs, fallible receiver/owner cleanup,
                   view/slice/ptr/conflicting-mut/indirect/aliased rejection + parity
 12. fstr_view   — (Wave 3) method / fallible / optional `f"..." -> str` views & early-exit
                   temp cleanup: zero-leak verification across AArch64 + C11 + Interp on
                   success & `?` error paths + dangling return/store/indirect/closure/
                   iface/trust/cross-module retention rejection
 13. cursor_proj      — (Wave 3) copied cursor / aliasing projections & `const *Cursor` local
                        copies: valid local scratch/copy mutations vs provenance-loss UAF
                        across copies/branches/loops/containers/helpers & indirect const writes
 14. slice_split      — (Wave 4) named adjacent disjoint scalar slice splits (`a[..m], a[m..]`,
                        `a[m..a.len]`, deferred reads, interior-empty, re-splits, array/slice/Vec)
                        vs adversarial pivot mutation (direct/branch/loop/defer/closure/global),
                        overlapping bounds, base rebind, Vec growth, non-scalar & escape probes
 15. ptr_offset_alias — (Wave 4) scalar pointer-offset writes (`put(p + n)` / `put(p - 1)`) vs
                        buffer growth/close/view invalidation, RHS-growth offset UAF, owning
                        element slots, local escape, aliased growth, const/mem boundaries
 16. num_cmp_exact    — (Wave 4) exact numeric comparisons (`const X byte = 1 < 256`, `i8`/`byte`/
                        `i64::MIN`/`u64::MAX` edges, chained bounds, `==` vs singleton `in`,
                        `f"..."` eq/ne zero-leak, nested `if`/`match` in call args with owning
                        arms) vs strict narrowing & incompatible comparison rejection
 17. ownership_query  — (Wave 4) `qq ownership <Name> --json` schema, CLI vs `serve` parity,
                        human-mode checks, error diagnostics, and Stage 0 ↔ Selfhost behavioral
                        summary cross-checks across pure/borrow/own/mut/fallible/arena/wide fns

For every seed:
  - Runs `check` on BOTH Stage 0 (`--qq`) and Selfhost (`--selfhost`), flagging
    any accept/reject or error-code parity disagreement.
  - Whenever BOTH compilers accept (or the accepting compiler on a one-sided accept),
    builds and runs on a supported host target (plus C11 for Wave 3/4 and `interp` when
    single-threaded) and asserts all runtime safety invariants:
      * exact owner drops (`drops == created`, every tag dropped exactly once)
      * zero heap leaks (verified via `leaks --atExit` on macOS for Wave 3 alloc cases)
      * zero stale heap/stack view reads (sprayed sentinels never observed)
      * zero `const` mutations (checksum preserved)
      * zero data races (exact deterministic parallel sums)
      * zero unexpected runtime traps, crashes, hangs, or backend mismatches.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Callable, Optional

if __package__:
    from .direct_host import direct_runner
else:
    from direct_host import direct_runner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STD_DIR = os.path.join(ROOT, "std")
DEFAULT_STAGE0 = os.path.join(ROOT, "target", "release", "qq")
DEFAULT_SELFHOST = os.path.join(ROOT, "bin", "qq")

DIAG_RE = re.compile(r"\b(E\d{3})\b")
TRAP_RE = re.compile(r"(?:qq trap\s+|QQ_TRAP\s+|trapped with code\s+)(0x[0-9a-fA-F]+|[0-9]+)")

WAVE1_CATEGORIES = ("indirect", "closure", "control", "concurrency", "aliasing", "lifecycle")
WAVE2_CATEGORIES = ("indirect", "closure", "control", "concurrency", "aliasing", "lifecycle", "generics", "iface", "multimod")
WAVE3_CATEGORIES = ("slice_const", "twophase", "fstr_view", "cursor_proj")
WAVE4_CATEGORIES = ("slice_split", "ptr_offset_alias", "num_cmp_exact", "ownership_query")
CATEGORIES = WAVE2_CATEGORIES + WAVE3_CATEGORIES + WAVE4_CATEGORIES

HAS_MACOS_LEAKS = sys.platform == "darwin" and shutil.which("leaks") is not None


def _runtime() -> tuple[str, tuple[str, ...]]:
    """Keep AArch64 coverage on Linux when the native host or QEMU can run it."""
    for target in ("aarch64", "aarch64-linux", "x86_64-linux"):
        runner = direct_runner(target, Path(ROOT))
        if runner is not None:
            return target, runner
    return "native", ()


TARGET, RUNNER = _runtime()


@dataclass
class GeneratedCase:
    seed: int
    category: str
    template: str
    code: str
    invariant: str          # "heap" | "stack" | "const" | "drops" | "par" | "alias" | "value"
    expected: dict          # oracle expectations checked against stdout
    single_threaded: bool = True
    notes: str = ""
    extra_files: dict[str, str] = field(default_factory=dict)
    expect_accept: Optional[bool] = None   # True=must accept, False=must reject, None=legacy W1/W2
    check_c11: bool = False                # also verify C11 (-t native) execution & backend parity
    check_leaks: bool = False              # also verify zero heap leaks via macOS `leaks --atExit`
    ownership_query: Optional[dict] = None # Wave 4 `qq ownership <Name> --json` differential oracle spec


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
    runtime: str = ""
    ran_c11: bool = False
    ran_interp: bool = False
    ran_leaks: bool = False
    ran_ownership: bool = False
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
work(a *uint[1]) uint: *(a[0])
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


# =============================================================================
# Wave 3 Generators (v0.8.0: const []T, two-phase scalar args, f"..." views,
# copied cursors & aliasing projections)
# =============================================================================

def _gen_slice_const(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    variants = [
        # Must REJECT (21 templates)
        "cs_elem_direct_write",
        "cs_addr_mut_bypass",
        "cs_coerce_to_mut_slice",
        "cs_reslice_mut_or_coerce",
        "cs_mut_method_on_elem",
        "cs_const_arr_slice_mut",
        "cs_mixed_branch_mut",
        "cs_cast_to_mut_slice",
        "cs_deep_ptr_or_slice_mut",
        "cs_for_elem_mut",
        "cs_direct_fn_closure_mut",
        "cs_vec_grow_clear_close_inval",
        "cs_str_buf_bytes_inval",
        "cs_alias_mut_overlap",
        "cs_dangling_return_escape",
        "cs_out_param_escape",
        "cs_indirect_wrap_inval",
        "cs_owning_move_or_close",
        "cs_closure_capture_inval_or_mut",
        "cs_cb_contravariant_reverse_or_retain",
        "cs_send_sync_non_send",
        # Must ACCEPT (7 templates)
        "cs_accept_coercion_and_multi_view",
        "cs_accept_disjoint_const_field",
        "cs_accept_reslice_and_choice",
        "cs_accept_for_iter_and_indexed",
        "cs_accept_nll_release_then_mut",
        "cs_accept_caller_backed_struct_view",
        "cs_accept_contravariant_callback",
    ]
    variant = _pick_variant(variants, slot, 10)
    spray_n = rng.choice([16, 32])
    reserve_n = rng.choice([32768, 65536])
    magic = rng.choice([0x12345678, 0x2468ACE0, 0x13572468])

    if variant == "cs_elem_direct_write":
        mode = rng.choice(["set", "compound", "inc", "field", "struct_holder"])
        if mode == "set":
            code = """f(cs const []uint): cs[0] = 99
main() uses io { a = [41, 2]; f(a); print_u(a[0]) }
"""
        elif mode == "compound":
            code = """f(cs const []uint): cs[0] += 1
main() uses io { a = [41, 2]; f(a); print_u(a[0]) }
"""
        elif mode == "inc":
            code = """f(cs const []uint): cs[0]++
main() uses io { a = [41, 2]; f(a); print_u(a[0]) }
"""
        elif mode == "field":
            code = """struct Pt: x uint, y uint
f(cs const []Pt): cs[0].x = 99
main() uses io { a = [Pt{x=41, y=2}]; f(a); print_u(a[0].x) }
"""
        else:
            code = """struct W: s const []uint
f(w *W): w.s[0] = 99
main() uses io { a = [41, 2]; w = W{s=a}; f(&w); print_u(a[0]) }
"""
        return GeneratedCase(seed, "slice_const", f"cs_elem_write_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "cs_addr_mut_bypass":
        mode = rng.choice(["mut_param", "deref_write", "ret_mut_ptr", "with_elem"])
        if mode == "mut_param":
            code = """bump(p *uint): *p = 99
f(cs const []uint): bump(&cs[0])
main() uses io { a = [41, 2]; f(a); print_u(a[0]) }
"""
        elif mode == "deref_write":
            code = """f(cs const []uint) { p = &cs[0]; *p = 99 }
main() uses io { a = [41, 2]; f(a); print_u(a[0]) }
"""
        elif mode == "ret_mut_ptr":
            code = """grab(cs const []uint) *uint: &cs[0]
main() uses io { a = [41, 2]; p = grab(a); *p = 99; print_u(a[0]) }
"""
        else:
            code = """struct Pt: x uint
f(cs const []Pt):
 with &cs[0]
 x = 99
main() uses io { a = [Pt{x=41}]; f(a); print_u(a[0].x) }
"""
        return GeneratedCase(seed, "slice_const", f"cs_addr_mut_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "cs_coerce_to_mut_slice":
        mode = rng.choice(["arg", "struct_field", "assign", "return", "tuple", "enum", "opt", "array", "generic", "iface", "to_bytes"])
        if mode == "arg":
            code = """take(s []uint): s[0] = 99
f(cs const []uint): take(cs)
main() uses io { a = [41, 2]; f(a); print_u(a[0]) }
"""
        elif mode == "struct_field":
            code = """struct H: s []uint
f(cs const []uint) { h = H{s=cs}; h.s[0] = 99 }
main() uses io { a = [41, 2]; f(a); print_u(a[0]) }
"""
        elif mode == "assign":
            code = """f(cs const []uint) { m []uint = cs; m[0] = 99 }
main() uses io { a = [41, 2]; f(a); print_u(a[0]) }
"""
        elif mode == "return":
            code = """leak(cs const []uint) []uint: cs
main() uses io { a = [41, 2]; m = leak(a); m[0] = 99; print_u(a[0]) }
"""
        elif mode == "tuple":
            code = """f(cs const []uint) { t ([]uint, uint) = (cs, 1); t.0[0] = 99 }
main() uses io { a = [41, 2]; f(a); print_u(a[0]) }
"""
        elif mode == "enum":
            code = """enum E: V([]uint)
f(cs const []uint) { e = E.V(cs); match e { V(s): s[0] = 99 } }
main() uses io { a = [41, 2]; f(a); print_u(a[0]) }
"""
        elif mode == "opt":
            code = """f(cs const []uint) { o ?[]uint = cs; if s = o: s[0] = 99 }
main() uses io { a = [41, 2]; f(a); print_u(a[0]) }
"""
        elif mode == "array":
            code = """f(cs const []uint) { arr []uint[1] = [cs]; arr[0][0] = 99 }
main() uses io { a = [41, 2]; f(a); print_u(a[0]) }
"""
        elif mode == "generic":
            code = """take<T>(s []T): s[0] = s[1]
f(cs const []uint): take(cs)
main() uses io { a = [41, 99]; f(a); print_u(a[0]) }
"""
        elif mode == "iface":
            code = """struct Imp: n uint
Imp.take(s []uint): s[0] = 99
iface Taker: take(s []uint)
f(t Taker, cs const []uint): t.take(cs)
main() uses io { imp = Imp{n=0}; a = [41, 2]; f(&imp, a); print_u(a[0]) }
"""
        else:
            code = """to_b(cs const []byte) bytes: cs
main() uses io { a byte[2] = [41, 2]; b = to_b(a); b[0] = 99; print_u(a[0] as uint) }
"""
        return GeneratedCase(seed, "slice_const", f"cs_coerce_mut_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "cs_reslice_mut_or_coerce":
        mode = rng.choice(["write", "coerce_ret", "coerce_arg", "generic_id"])
        if mode == "write":
            code = """f(cs const []uint):
 sub = cs[1..3]
 sub[0] = 99
main() uses io { a = [1, 41, 3]; f(a); print_u(a[1]) }
"""
        elif mode == "coerce_ret":
            code = """sub(cs const []uint) []uint: cs[1..]
main() uses io { a = [1, 41, 3]; m = sub(a); m[0] = 99; print_u(a[1]) }
"""
        elif mode == "coerce_arg":
            code = """take(s []uint): s[0] = 99
f(cs const []uint): take(cs[1..])
main() uses io { a = [1, 41, 3]; f(a); print_u(a[1]) }
"""
        else:
            code = """id<T>(x T) T: x
f(cs const []uint):
 s = id(cs[1..])
 s[0] = 99
main() uses io { a = [1, 41, 3]; f(a); print_u(a[1]) }
"""
        return GeneratedCase(seed, "slice_const", f"cs_reslice_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "cs_mut_method_on_elem":
        mode = rng.choice(["struct_bump", "vec_push", "generic_struct_mut"])
        if mode == "struct_bump":
            code = """struct Pt: x uint
Pt.bump(): x = 99
f(cs const []Pt): cs[0].bump()
main() uses io { a = [Pt{x=41}]; f(a); print_u(a[0].x) }
"""
        elif mode == "vec_push":
            code = """import std/vec
f(cs const []vec.Vec<uint>) uses alloc: cs[0].push(99)
main() uses alloc io:
 v = vec.new<uint>()
 v.push(41)
 a = [v]
 f(a)
 print_u(a[0].len)
"""
            return GeneratedCase(seed, "slice_const", "cs_mut_method_vec_push", code, "const", {"want": 1}, expect_accept=False)
        else:
            code = """struct Box<T>: s const []T
Box<T>.bad(v T): s[0] = v
main() uses io { a = [41, 2]; b = Box<uint>{s=a}; b.bad(99); print_u(a[0]) }
"""
        return GeneratedCase(seed, "slice_const", f"cs_mut_method_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "cs_const_arr_slice_mut":
        mode = rng.choice(["inferred", "explicit_mut", "if_slice", "match_slice", "if_then_slice"])
        if mode == "inferred":
            code = """const DATA uint[2] = [41, 2]
main() uses io:
 s = DATA[..]
 s[0] = 99
 print_u(DATA[0])
"""
        elif mode == "explicit_mut":
            code = """const DATA uint[2] = [41, 2]
main() uses io:
 s []uint = DATA[..]
 s[0] = 99
 print_u(DATA[0])
"""
        elif mode == "if_slice":
            code = """const DATA uint[2] = [41, 2]
run(c bool, a uint[2]):
 s = if c: DATA[..] else: a[..]
 s[0] = 99
main() uses io { a = [1, 2]; run(true, a); print_u(DATA[0]) }
"""
        elif mode == "match_slice":
            code = """const DATA uint[2] = [41, 2]
run(k uint, a uint[2]):
 s = match k:
  1: DATA[..]
  _: a[..]
 s[0] = 99
main() uses io { a = [1, 2]; run(1, a); print_u(DATA[0]) }
"""
        else:
            code = """const DATA uint[2] = [41, 2]
run(c bool, a uint[2]):
 s = (if c: DATA else: a)[0..2]
 s[0] = 99
main() uses io { a = [1, 2]; run(true, a); print_u(DATA[0]) }
"""
        return GeneratedCase(seed, "slice_const", f"cs_const_arr_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "cs_mixed_branch_mut":
        mode = rng.choice(["if_mix", "match_mix", "coalesce_opt", "loop_rebind", "str_bytes_if"])
        if mode == "if_mix":
            code = """f(cs const []uint, ms []uint, c bool):
 s = if c: cs else: ms
 s[0] = 99
main() uses io { a = [41, 2]; b = [1, 2]; f(a, b, true); print_u(a[0]) }
"""
        elif mode == "match_mix":
            code = """f(cs const []uint, ms []uint, k uint):
 s = match k:
  1: cs
  _: ms
 s[0] = 99
main() uses io { a = [41, 2]; b = [1, 2]; f(a, b, 1); print_u(a[0]) }
"""
        elif mode == "coalesce_opt":
            code = """f(o ?const []uint, ms []uint):
 s = o ?? ms
 s[0] = 99
main() uses io { a = [41, 2]; b = [1, 2]; f(a, b); print_u(a[0]) }
"""
        elif mode == "loop_rebind":
            code = """f(cs const []uint, ms []uint):
 s = ms
 for i..2:
  if i == 1: s = cs
  s[0] = 99
main() uses io { a = [41, 2]; b = [1, 2]; f(a, b); print_u(a[0]) }
"""
        else:
            code = """f(c bool, b bytes):
 s = if c: "AAAA" else: b
 s[0] = 90
main() uses io { b byte[4] = [65, 66, 67, 68]; f(true, b[..]); print_u(b[0] as uint) }
"""
            return GeneratedCase(seed, "slice_const", "cs_mixed_str_bytes_if", code, "const", {"want": 65}, expect_accept=False)
        return GeneratedCase(seed, "slice_const", f"cs_mixed_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "cs_cast_to_mut_slice":
        mode = rng.choice(["slice_cast", "bytes_cast"])
        if mode == "slice_cast":
            code = """f(cs const []uint):
 m = cs as []uint
 m[0] = 99
main() uses io { a = [41, 2]; f(a); print_u(a[0]) }
"""
        else:
            code = """f(cs const []byte):
 m = cs as bytes
 m[0] = 99
main() uses io { a byte[2] = [41, 2]; f(a); print_u(a[0] as uint) }
"""
        return GeneratedCase(seed, "slice_const", f"cs_cast_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "cs_deep_ptr_or_slice_mut":
        mode = rng.choice(["ptr_deref", "ptr_copy", "nested_slice", "struct_slice", "struct_ptr", "iface_elem", "method_chain", "tuple_wrap", "enum_wrap"])
        if mode == "ptr_deref":
            code = """f(cs const []*uint): *(cs[0]) = 99
main() uses io { x = 41; a = [&x]; f(a); print_u(x) }
"""
        elif mode == "ptr_copy":
            code = """f(cs const []*uint) { p = cs[0]; *p = 99 }
main() uses io { x = 41; a = [&x]; f(a); print_u(x) }
"""
        elif mode == "nested_slice":
            code = """f(cs const [][]uint): cs[0][0] = 99
main() uses io { d = [41, 2]; a = [d[..]]; f(a); print_u(d[0]) }
"""
        elif mode == "struct_slice":
            code = """struct View: data []uint
f(cs const []View) { v = cs[0].data; v[0] = 99 }
main() uses io { d = [41, 2]; a = [View{data=d[..]}]; f(a); print_u(d[0]) }
"""
        elif mode == "struct_ptr":
            code = """struct W: p *uint
f(cs const []W) { q = cs[0].p; *q = 99 }
main() uses io { x = 41; a = [W{p=&x}]; f(a); print_u(x) }
"""
        elif mode == "iface_elem":
            code = """struct C: n uint
C.inc(): n += 1
iface Inc: inc()
f(cs const []Inc): cs[0].inc()
main() uses io { c = C{n=41}; a = [&c as Inc]; f(a); print_u(c.n) }
"""
        elif mode == "method_chain":
            code = """struct Inner: n uint
Inner.inc(): n += 1
struct W: p *Inner
W.get() *Inner: self.p
f(cs const []W): cs[0].get().inc()
main() uses io { inn = Inner{n=41}; a = [W{p=&inn}]; f(a); print_u(inn.n) }
"""
        elif mode == "tuple_wrap":
            code = """struct W: p *uint
f(cs const []W) { t = (cs[0].p, 1); *(t.0) = 99 }
main() uses io { x = 41; a = [W{p=&x}]; f(a); print_u(x) }
"""
        else:
            code = """enum E: P(*uint)
struct W: p *uint
f(cs const []W):
 e = E.P(cs[0].p)
 match e:
  P(q): *q = 99
main() uses io { x = 41; a = [W{p=&x}]; f(a); print_u(x) }
"""
        return GeneratedCase(seed, "slice_const", f"cs_deep_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "cs_for_elem_mut":
        mode = rng.choice(["for_ptr", "for_indexed_ptr", "for_slice", "for_struct_iface", "for_if_slice"])
        if mode == "for_ptr":
            code = """f(cs const []*uint):
 for p in cs: *p = 99
main() uses io { x = 41; a = [&x]; f(a); print_u(x) }
"""
        elif mode == "for_indexed_ptr":
            code = """f(cs const []*uint):
 for i, p in cs:
  _ = i
  *p = 99
main() uses io { x = 41; a = [&x]; f(a); print_u(x) }
"""
        elif mode == "for_slice":
            code = """f(cs const [][]uint):
 for s in cs: s[0] = 99
main() uses io { d = [41, 2]; a = [d[..]]; f(a); print_u(d[0]) }
"""
        elif mode == "for_struct_iface":
            code = """struct C: n uint
C.inc(): n += 1
iface Inc: inc()
struct W: i Inc
f(cs const []W):
 for w in cs: w.i.inc()
main() uses io { c = C{n=41}; a = [W{i=&c}]; f(a); print_u(c.n) }
"""
        else:
            code = """f(cs const []*uint):
 for p in (if true: cs else: cs): *p = 99
main() uses io { x = 41; a = [&x]; f(a); print_u(x) }
"""
        return GeneratedCase(seed, "slice_const", f"cs_for_mut_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "cs_direct_fn_closure_mut":
        # Direct Fn invocation through const []T / const []Struct (deep-const mutability probe)
        mode = rng.choice(["elem_call", "struct_field_call", "nested_field_call", "if_call", "match_call", "coalesce_call"])
        if mode == "elem_call":
            code = """f(cs const []Fn() void): cs[0]()
main() uses io:
 x = 41
 c Fn() void = || { x = 99 }
 a = [c]
 f(a)
 print_u(x)
"""
        elif mode == "struct_field_call":
            code = """struct W: cb Fn() void
f(cs const []W): cs[0].cb()
main() uses io:
 x = 41
 a = [W{cb=|| { x = 99 }}]
 f(a)
 print_u(x)
"""
        elif mode == "nested_field_call":
            code = """struct Inner: cb Fn() void
struct Outer: inn Inner
f(cs const []Outer): cs[0].inn.cb()
main() uses io:
 x = 41
 a = [Outer{inn=Inner{cb=|| { x = 99 }}}]
 f(a)
 print_u(x)
"""
        elif mode == "if_call":
            code = """struct W: cb Fn() void
f(cs const []W): (if true: cs[0].cb else: cs[0].cb)()
main() uses io:
 x = 41
 a = [W{cb=|| { x = 99 }}]
 f(a)
 print_u(x)
"""
        elif mode == "match_call":
            code = """struct W: cb Fn() void
f(cs const []W): (match 1 { 1: cs[0].cb, _: cs[0].cb })()
main() uses io:
 x = 41
 a = [W{cb=|| { x = 99 }}]
 f(a)
 print_u(x)
"""
        else:
            code = """struct W: cb ?Fn() void
f(cs const []W):
 d Fn() void = || {}
 (cs[0].cb ?? d)()
main() uses io:
 x = 41
 a = [W{cb=|| { x = 99 }}]
 f(a)
 print_u(x)
"""
        return GeneratedCase(seed, "slice_const", f"cs_direct_fn_mut_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "cs_vec_grow_clear_close_inval":
        mode = rng.choice(["reserve", "reslice_reserve", "close", "clear", "reassign", "move", "defer_use"])
        if mode == "reserve":
            code = f"""import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 cs const []uint = v.as_slice()
 v.reserve({reserve_n})
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(cs[0])
"""
        elif mode == "reslice_reserve":
            code = f"""import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 cs const []uint = v.as_slice()
 sub = cs[1..4]
 v.reserve({reserve_n})
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(sub[0])
"""
        elif mode == "close":
            code = f"""import std/vec
main() uses alloc io:
 v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 cs const []uint = v.as_slice()
 v.close()
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(cs[0])
"""
        elif mode == "clear":
            code = f"""import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 cs const []uint = v.as_slice()
 v.clear()
 v.push(90)
 print_u(cs[0])
"""
        elif mode == "reassign":
            code = f"""import std/vec
main() uses alloc io:
 v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 cs const []uint = v.as_slice()
 v = vec.new<uint>()
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(cs[0])
"""
        elif mode == "move":
            code = f"""import std/vec
consume(v vec.Vec<uint>) uses alloc {{ _ = v.len }}
main() uses alloc io:
 v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 cs const []uint = v.as_slice()
 consume(v)
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(cs[0])
"""
        else:
            code = f"""import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 cs const []uint = v.as_slice()
 defer print_u(cs[0])
 v.reserve({reserve_n})
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
"""
        return GeneratedCase(seed, "slice_const", f"cs_vec_inval_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "cs_str_buf_bytes_inval":
        code = f"""import std/str
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 cs const []byte = b.as_str()
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(cs[0] as uint)
"""
        return GeneratedCase(seed, "slice_const", "cs_str_buf_bytes_inval", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "cs_alias_mut_overlap":
        mode = rng.choice(["direct_arr_mut", "helper_mut", "call_overlap", "fnptr_overlap", "vec_call_overlap", "str_buf_overlap"])
        if mode == "direct_arr_mut":
            code = """main() uses io:
 a = [41, 2]
 cs const []uint = a
 a[0] = 99
 print_u(cs[0])
"""
            return GeneratedCase(seed, "slice_const", "cs_alias_direct_arr", code, "const", {"want": 41}, expect_accept=False)
        if mode == "helper_mut":
            code = """smash(s []uint): s[0] = 99
main() uses io:
 a = [41, 2]
 cs const []uint = a
 smash(a)
 print_u(cs[0])
"""
            return GeneratedCase(seed, "slice_const", "cs_alias_helper_mut", code, "const", {"want": 41}, expect_accept=False)
        if mode == "call_overlap":
            code = """copy(x []uint, y const []uint): x[0] = y[1]
main() uses io:
 a = [41, 99]
 copy(a, a)
 print_u(a[0])
"""
            return GeneratedCase(seed, "slice_const", "cs_alias_call_overlap", code, "const", {"want": 41}, expect_accept=False)
        if mode == "fnptr_overlap":
            code = """copy(x []uint, y const []uint): x[0] = y[1]
main() uses io:
 a = [41, 99]
 fp = copy
 fp(a, a)
 print_u(a[0])
"""
            return GeneratedCase(seed, "slice_const", "cs_alias_fnptr_overlap", code, "const", {"want": 41}, expect_accept=False)
        if mode == "vec_call_overlap":
            code = f"""import std/vec
copy(v *vec.Vec<uint>, cs const []uint) uint uses alloc {{ v.reserve({reserve_n}); cs[0] }}
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 print_u(copy(&v, v.as_slice()))
"""
            return GeneratedCase(seed, "slice_const", "cs_alias_vec_overlap", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)
        code = f"""import std/str
copy(b *str.Buf, cs const []byte) byte uses alloc {{ b.reserve({reserve_n}); cs[0] }}
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 print_u(copy(&b, b.as_str()) as uint)
"""
        return GeneratedCase(seed, "slice_const", "cs_alias_buf_overlap", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "cs_dangling_return_escape":
        mode = rng.choice(["local_arr", "local_vec", "local_buf", "struct_wrap_arr"])
        if mode == "local_arr":
            code = f"""mk() const []uint:
 a = [{magic}, 2, 3]
 a[0..2]
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 cs = mk()
 _ = clobber()
 print_u(cs[0])
"""
            return GeneratedCase(seed, "slice_const", "cs_escape_local_arr", code, "stack", {"want": magic, "poison": 0xdeadbeef}, expect_accept=False)
        if mode == "struct_wrap_arr":
            code = f"""struct View: s const []uint
mk() View:
 a = [{magic}, 2, 3]
 View{{s=a[0..2]}}
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 vw = mk()
 _ = clobber()
 print_u(vw.s[0])
"""
            return GeneratedCase(seed, "slice_const", "cs_escape_struct_arr", code, "stack", {"want": magic, "poison": 0xdeadbeef}, expect_accept=False)
        if mode == "local_vec":
            code = f"""import std/vec
mk() const []uint uses alloc:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 v.as_slice()
main() uses alloc io:
 cs = mk()
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(cs[0])
"""
            return GeneratedCase(seed, "slice_const", "cs_escape_local_vec", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)
        code = f"""import std/str
mk() const []byte uses alloc:
 use b = str.repeat("AAAA", {spray_n})
 b.as_str()
main() uses alloc io:
 cs = mk()
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(cs[0] as uint)
"""
        return GeneratedCase(seed, "slice_const", "cs_escape_local_buf", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "cs_out_param_escape":
        code = f"""save(out *?const []uint):
 a = [{magic}, 2, 3]
 *out = a[0..2]
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 o ?const []uint = none
 save(&o)
 _ = clobber()
 if cs = o: print_u(cs[0])
"""
        return GeneratedCase(seed, "slice_const", "cs_out_param_escape", code, "stack", {"want": magic, "poison": 0xdeadbeef}, expect_accept=False)

    if variant == "cs_indirect_wrap_inval":
        mode = rng.choice(["struct", "tuple", "opt", "enum", "vec_views", "deref_copy", "ptr_store", "generic_box"])
        if mode == "struct":
            code = f"""import std/vec
struct View: s const []uint
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 vw = View{{s=v.as_slice()}}
 v.reserve({reserve_n})
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(vw.s[0])
"""
        elif mode == "tuple":
            code = f"""import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 t (const []uint, uint) = (v.as_slice(), 0)
 v.reserve({reserve_n})
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(t.0[0])
"""
        elif mode == "opt":
            code = f"""import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 o ?const []uint = v.as_slice()
 v.reserve({reserve_n})
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 if cs = o: print_u(cs[0])
"""
        elif mode == "enum":
            code = f"""import std/vec
enum E: S(const []uint)
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 e = E.S(v.as_slice())
 match e:
  S(cs):
   v.reserve({reserve_n})
   use spray = vec.new<uint>()
   for _..{spray_n}: spray.push(90)
   _ = spray.len
   print_u(cs[0])
"""
        elif mode == "vec_views":
            code = f"""import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 use views = vec.new<const []uint>()
 views.push(v.as_slice())
 v.reserve({reserve_n})
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(views[0][0])
"""
        elif mode == "deref_copy":
            code = f"""import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 cs const []uint = v.as_slice()
 p = &cs
 cs2 = *p
 v.reserve({reserve_n})
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(cs2[0])
"""
        elif mode == "ptr_store":
            code = f"""import std/vec
struct H: s const []uint
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 a = [1, 2]
 h = H{{s=a}}
 p = &h
 p.s = v.as_slice()
 v.reserve({reserve_n})
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(h.s[0])
"""
        else:
            code = f"""import std/vec
struct Box<T>: s const []T
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 b = Box<uint>{{s=v.as_slice()}}
 v.reserve({reserve_n})
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(b.s[0])
"""
        return GeneratedCase(seed, "slice_const", f"cs_wrap_inval_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "cs_owning_move_or_close":
        mode = rng.choice(["move_probe", "close_probe", "drop_val_probe", "close_via_ptr_elem"])
        if mode == "move_probe":
            code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
f(cs const []Probe) uses io { x = cs[0]; _ = x.tag }
main() uses io { a = [Probe{tag=1}]; f(a) }
"""
        elif mode == "close_probe":
            code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
f(cs const []Probe) uses io { cs[0].close() }
main() uses io { a = [Probe{tag=1}]; f(a) }
"""
        elif mode == "drop_val_probe":
            code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
f(cs const []Probe) uses io { drop_val(&cs[0]) }
main() uses io { a = [Probe{tag=1}]; f(a) }
"""
        else:
            code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
close_it(p *Probe) uses io { p.close() }
f(cs const []*Probe) uses io: close_it(cs[0])
main() uses io { a = Probe{tag=1}; arr = [&a]; f(arr) }
"""
        return GeneratedCase(seed, "slice_const", f"cs_owning_{mode}", code, "drops", {"tags": [1]}, expect_accept=False)

    if variant == "cs_closure_capture_inval_or_mut":
        mode = rng.choice(["cap_inval", "cap_close", "cap_mut"])
        if mode == "cap_inval":
            code = f"""import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 cs const []uint = v.as_slice()
 cb Fn() uint = || cs[0]
 v.reserve({reserve_n})
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(cb())
"""
            return GeneratedCase(seed, "slice_const", "cs_closure_cap_inval", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)
        if mode == "cap_close":
            code = f"""import std/vec
main() uses alloc io:
 v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 cs const []uint = v.as_slice()
 cb Fn() uint = || cs[0]
 v.close()
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(cb())
"""
            return GeneratedCase(seed, "slice_const", "cs_closure_cap_close", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)
        code = """f(cs const []uint):
 cb Fn() void = || { cs[0] = 99 }
 cb()
main() uses io { a = [41, 2]; f(a); print_u(a[0]) }
"""
        return GeneratedCase(seed, "slice_const", "cs_closure_cap_mut", code, "const", {"want": 41}, expect_accept=False)

    if variant == "cs_cb_contravariant_reverse_or_retain":
        mode = rng.choice(["reverse_fn", "reverse_closure", "retain_local", "retain_heap"])
        if mode == "reverse_fn":
            code = """g(s []uint): s[0] = 99
main() uses io:
 a = [41, 2]
 p fn(const []uint) = g
 p(a)
 print_u(a[0])
"""
            return GeneratedCase(seed, "slice_const", "cs_cb_reverse_fn", code, "const", {"want": 41}, expect_accept=False)
        if mode == "reverse_closure":
            code = """take(f Fn(const []uint) void):
 a = [41, 2]
 f(a)
main() uses io:
 g Fn([]uint) void = |s []uint| { s[0] = 99 }
 take(g)
 print_u(41)
"""
            return GeneratedCase(seed, "slice_const", "cs_cb_reverse_closure", code, "const", {"want": 41}, expect_accept=False)
        if mode == "retain_local":
            code = f"""id(s const []byte) str: s
mk() str:
 p fn(bytes) str = id
 b byte[4] = [65, 66, 67, 68]
 p(b)
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 s = mk()
 _ = clobber()
 print_u(s[0] as uint)
"""
            return GeneratedCase(seed, "slice_const", "cs_cb_retain_local", code, "stack", {"want": 65, "poison": 0xef}, expect_accept=False)
        code = f"""import std/str
struct Slot: text str
keep(d *Slot, s const []byte): d.text = s
peek(d *Slot, s bytes): _ = s.len
run(flag bool) byte uses alloc:
 slot = Slot{{text=""}}
 use b = str.repeat("AAAA", {spray_n})
 p fn(*Slot, bytes) = peek
 if flag: p = keep
 p(&slot, b[..])
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 slot.text[0]
main() uses alloc io: print_u(run(true) as uint)
"""
        return GeneratedCase(seed, "slice_const", "cs_cb_retain_heap", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "cs_send_sync_non_send":
        mode = rng.choice(["shared", "mutex", "chan"])
        if mode == "shared":
            code = """import std/par
struct W: cs const []uint
main() uses alloc io:
 a = [41, 2]
 sh = par.shared_new(W{cs=a})
 print_u(sh.as_ref().cs[0])
"""
        elif mode == "mutex":
            code = """import std/sync
main() uses alloc io:
 a = [41, 2]
 cs const []uint = a
 m = sync.mutex_new<const []uint>(cs)
 _ = m
 print_u(a[0])
"""
        else:
            code = """import std/sync
main() uses alloc io:
 a = [41, 2]
 cs const []uint = a
 use ch = sync.chan_new<const []uint>(2)
 ch.send(cs)
 print_u(a[0])
"""
        return GeneratedCase(seed, "slice_const", f"cs_non_send_{mode}", code, "const", {"want": 41}, single_threaded=False, expect_accept=False)

    # --- Must ACCEPT (Precision + Runtime/C11/Interp/Leak Verification) ---
    if variant == "cs_accept_coercion_and_multi_view":
        x0, x1, x2 = rng.choice([(3, 7, 11), (5, 13, 19), (2, 8, 14)])
        want = (x0 + x1 + x2) * 2 + (x0 + x1) * 2 + (2 + 5 + 9)
        code = f"""const DATA uint[_] = [2, 5, 9]
sum(s const []uint) uint:
 n = 0
 for x in s: n += x
 n
both(a, b const []uint) uint: a[0] + b[1]
main() uses io:
 a = [{x0}, {x1}, {x2}]
 m []uint = a
 v const []uint = m
 print_u(sum(v) + sum(m) + both(v, v) + both(a, a) + sum(DATA))
"""
        return GeneratedCase(seed, "slice_const", "cs_accept_coercion_multi_view", code, "value", {"want": want}, expect_accept=True, check_c11=True)

    if variant == "cs_accept_disjoint_const_field":
        k = rng.choice([10, 20, 30])
        bval = rng.choice([77, 88, 99])
        code = f"""struct S: a const []uint, b uint
main() uses io:
 arr = [{k}, {k + 5}]
 st = S{{a=arr, b=1}}
 cs = st.a
 st.b = {bval}
 print_u(cs[0] + cs[1] + st.b)
"""
        return GeneratedCase(seed, "slice_const", "cs_accept_disjoint_const_field", code, "value", {"want": 2 * k + 5 + bval}, expect_accept=True, check_c11=True)

    if variant == "cs_accept_reslice_and_choice":
        cflag = rng.choice([True, False])
        want = (3 + 4 + 2) if cflag else (3 + 4 + 5)
        code = f"""tail(s const []uint) const []uint: s[1..]
choose(s const []uint, ok bool) ?const []uint:
 if ok: return s
 none
sel(a, b const []uint, c bool) const []uint: if c: a else: b
main() uses io:
 a = [2, 3, 4]
 b = [5, 6, 7]
 x []uint = a
 y const []uint = b
 p = if {"true" if cflag else "false"}: x else: y
 t = tail(x)
 r = if v = choose(t, true): v[0] + v[1] else: 0
 print_u(r + sel(p, y, true)[0])
"""
        return GeneratedCase(seed, "slice_const", f"cs_accept_reslice_choice_{cflag}", code, "value", {"want": want}, expect_accept=True, check_c11=True)

    if variant == "cs_accept_for_iter_and_indexed":
        vals = rng.choice([(2, 3, 5, 7), (1, 4, 6, 9), (3, 5, 8, 11)])
        want = sum((i + 1) * v for i, v in enumerate(vals)) + sum(vals)
        code = f"""struct Pair: a uint, b uint
sum_u(cs const []uint) uint:
 acc = 0
 for i, x in cs: acc += (i + 1) * x
 for x in cs: acc += x
 acc
main() uses io:
 a = [{vals[0]}, {vals[1]}, {vals[2]}, {vals[3]}]
 cs const []uint = a
 print_u(sum_u(cs))
"""
        return GeneratedCase(seed, "slice_const", "cs_accept_for_iter", code, "value", {"want": want}, expect_accept=True, check_c11=True)

    if variant == "cs_accept_nll_release_then_mut":
        k = rng.choice([10, 25, 40])
        code = f"""import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 v.push({k})
 v.push({k + 5})
 cs const []uint = v.as_slice()
 s = cs[0] + cs[1]
 v.reserve(256)
 v.push({k + 10})
 print_u(s + v[2])
"""
        return GeneratedCase(seed, "slice_const", "cs_accept_nll_release", code, "value", {"want": 3 * k + 15}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "cs_accept_caller_backed_struct_view":
        code = """struct View: s const []uint
make_view(cs const []uint) View: View{s=cs[1..]}
text(s const []byte) str: s
main() uses io:
 a = [10, 20, 30]
 vw = make_view(a)
 bs const []byte = "abcd"
 print_u(vw.s[0] + vw.s[1] + text(bs[1..]).len)
"""
        return GeneratedCase(seed, "slice_const", "cs_accept_struct_view", code, "value", {"want": 53}, expect_accept=True, check_c11=True)

    code = """head(s const []uint) uint: s[0]
read(s const []byte) str: s
apply(f fn([]uint) uint) uint:
 a = [5, 9]
 f(a)
main() uses io:
 f fn(bytes) str = read
 b byte[2] = [81, 81]
 print_u(apply(head) + apply(|s const []uint| s[1]) + f(b).len)
"""
    return GeneratedCase(seed, "slice_const", "cs_accept_contravariant_cb", code, "value", {"want": 16}, expect_accept=True, check_c11=True)


def _gen_twophase(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    variants = [
        # Must ACCEPT (6 templates)
        "tp_accept_scalar_field_and_method",
        "tp_accept_local_vec_push_issue_idx",
        "tp_accept_nested_record_and_named",
        "tp_accept_fallible_receiver_owner_cleanup",
        "tp_accept_cross_module_bump",
        "tp_accept_local_ctor_factory",
        # Must REJECT (8 templates)
        "tp_reject_view_arg_str_inval",
        "tp_reject_view_arg_const_slice_inval",
        "tp_reject_ptr_arg_inval",
        "tp_reject_conflicting_mut_arg",
        "tp_reject_indirect_or_closure_reserve",
        "tp_reject_aliased_or_ptr_field_reserve",
        "tp_reject_nonscalar_or_global_idx",
        "tp_reject_implicit_self_conflicts",
        # Differential Parity Probes (2 templates)
        "tp_parity_self_explicit_reserve",
        "tp_parity_glob_alias_local_reserve",
    ]
    variant = _pick_variant(variants, slot, 11)
    spray_n = rng.choice([16, 32])
    reserve_n = rng.choice([32768, 65536])

    if variant == "tp_accept_scalar_field_and_method":
        c0 = rng.choice([3, 7, 11])
        code = f"""struct St: count uint, total uint
St.read() uint: count
St.add(n uint): total += n
helper(st *St, n uint): st.total += n
main() uses io:
 st = St{{count={c0}, total=10}}
 st.add(st.count)
 st.add(st.read())
 helper(&st, st.count)
 print_u(st.total)
"""
        return GeneratedCase(seed, "twophase", "tp_accept_scalar_reads", code, "value", {"want": 10 + 3 * c0}, expect_accept=True, check_c11=True)

    if variant == "tp_accept_local_vec_push_issue_idx":
        mode = rng.choice(["local", "param"])
        if mode == "local":
            code = """import std/vec
struct Bag: ids vec.Vec<uint>, seq uint
Bag.issue(step uint) uint { seq += step; seq }
has(b *Bag, k uint) bool: b.seq == k
advance(b *Bag, k uint) uint { b.seq += k; b.seq }
main() uses alloc io:
 use b = Bag{ids=vec.new<uint>(), seq=1}
 _ = has(&b, b.issue(1))
 _ = has(&b, advance(&b, 2))
 b.ids.push(b.issue(1))
 i = 0
 b.ids.push(b.issue(b.ids[i]))
 print_u(b.ids[0] * 100 + b.ids[1])
"""
            want = 510
        else:
            code = """import std/vec
struct Bag: ids vec.Vec<uint>, seq uint
Bag.issue(step uint) uint { seq += step; seq }
run(b *Bag, i uint) uses alloc:
 b.ids.push(b.issue(b.ids[i]))
main() uses alloc io:
 use b = Bag{ids=vec.new<uint>(), seq=1}
 b.ids.push(5)
 run(&b, 0)
 print_u(b.ids[0] * 100 + b.ids[1])
"""
            want = 506
        return GeneratedCase(seed, "twophase", f"tp_accept_vec_push_{mode}", code, "value", {"want": want}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "tp_accept_nested_record_and_named":
        mode = rng.choice(["nested", "generic", "named"])
        if mode == "nested":
            code = """struct Counter: value uint
struct Box: slot Counter, seq uint
struct Record: state Box
Counter.put(v uint): value = v
next(r *Record) uint { r.state.seq++; r.state.seq }
assign(r *Record): r.state.slot.put(next(r))
main() uses io:
 r = Record{state=Box{slot=Counter{value=0}, seq=4}}
 assign(&r)
 print_u(r.state.slot.value * 10 + r.state.seq)
"""
            want = 55
        elif mode == "generic":
            code = """bump(p *uint) uint { *p += 1; *p }
take<T>(p *T, v T): *p = v
main() uses io:
 x = 3
 take(&x, bump(&x))
 print_u(x)
"""
            want = 4
        else:
            code = """struct Counter: value uint
struct Box: slot Counter, seq uint
read(b *Box, n, key uint) uint { if n == 0 { b.seq = 7 }; b.seq + key }
write(b *Box, n, key, v uint): b.slot.value = 100 * b.seq + n + key + v
call(b *Box, a, c uint, t *Counter): write(b, key=t.value, v=read(b, key=t.value, n=c), n=a)
main() uses io:
 b = Box{slot=Counter{value=0}, seq=0}
 t = Counter{value=5}
 call(&b, 1, 0, &t)
 print_u(b.slot.value)
"""
            want = 718
        return GeneratedCase(seed, "twophase", f"tp_accept_{mode}", code, "value", {"want": want}, expect_accept=True, check_c11=True)

    if variant == "tp_accept_fallible_receiver_owner_cleanup":
        ok = rng.choice([True, False])
        code = f"""struct Probe: tag uint
Probe.close() uses io {{ print_u(tag) }}
struct Box: n uint
Box.close() uses io {{ print_u(n) }}
Box.consume(p Probe, k uint) uint uses io {{ p.tag + k + n }}
mk(t uint) Box: Box{{n=t}}
gate(ok bool) uint!bad {{ if !ok: fail bad; 1 }}
run(ok bool) uint!bad uses io:
 mk(1).consume(Probe{{tag=2}}, gate(ok)?)
main() uses io:
 _ = run({"true" if ok else "false"}) !bad: 0
"""
        return GeneratedCase(seed, "twophase", f"tp_accept_fallible_recv_{ok}", code, "drops", {"tags": [1, 2]}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "tp_accept_cross_module_bump":
        helper = """bump(p *uint) uint { *p += 1; *p }
take(p *uint, n uint): *p += n
"""
        code = """import helper
main() uses io:
 x = 3
 helper.take(&x, helper.bump(&x))
 print_u(x)
"""
        return GeneratedCase(seed, "twophase", "tp_accept_cross_mod", code, "value", {"want": 8}, extra_files={"helper.qq": helper}, expect_accept=True, check_c11=True)

    if variant == "tp_accept_local_ctor_factory":
        code = """struct Leaf: n uint
Leaf.close() uses io { print_u(n) }
Leaf.get() uint: n
prepared(k uint) Leaf:
 x = Leaf{n=k}
 x.n++
 x.n += k
 x
explicit(k uint) Leaf:
 x Leaf = Leaf{n=0}
 x.n = k
 return x
main() uses io:
 _ = prepared(1).get()
 _ = explicit(4).n
"""
        return GeneratedCase(seed, "twophase", "tp_accept_local_ctor", code, "drops", {"tags": [3, 4]}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "tp_reject_view_arg_str_inval":
        code = f"""import std/str
struct Buf: b str.Buf
Buf.push_view(s str) uses alloc {{ b.reserve({reserve_n}); b.push(s) }}
Buf.view() str: b.as_str()
main() uses alloc io:
 use st = Buf{{b=str.repeat("AAAA", {spray_n})}}
 st.push_view(st.view())
 print_u(st.b.as_str()[0] as uint)
"""
        return GeneratedCase(seed, "twophase", "tp_reject_view_str", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "tp_reject_view_arg_const_slice_inval":
        mode = rng.choice(["method_cslice", "free_cslice_grow"])
        if mode == "method_cslice":
            code = f"""import std/vec
struct Bag: v vec.Vec<uint>
Bag.mut_with(cs const []uint) uint uses alloc {{ v.reserve({reserve_n}); cs[0] }}
Bag.cslice() const []uint: v.as_slice()
main() uses alloc io:
 use b = Bag{{v=vec.new<uint>()}}
 for _..{spray_n}: b.v.push(65)
 print_u(b.mut_with(b.cslice()))
"""
        else:
            code = f"""import std/vec
read_both(cs const []uint, n uint) uint: cs[0] + n
grow(v *vec.Vec<uint>) uint uses alloc {{ v.reserve({reserve_n}); 0 }}
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 print_u(read_both(v.as_slice(), grow(&v)))
"""
        return GeneratedCase(seed, "twophase", f"tp_reject_cslice_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "tp_reject_ptr_arg_inval":
        mode = rng.choice(["elem_ref_grow", "vec_push_ret_ptr", "read_get_ptr"])
        if mode == "elem_ref_grow":
            code = f"""import std/vec
take(p *uint, n uint): *p += n
grow(v *vec.Vec<uint>) uint uses alloc {{ v.reserve({reserve_n}); 1 }}
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 take(&v[0], grow(&v))
 print_u(v[0])
"""
        elif mode == "vec_push_ret_ptr":
            code = """import std/vec
struct Bag: ids vec.Vec<*uint>, seq uint
Bag.get_ptr() *uint { seq += 1; &seq }
main() uses alloc io:
 use b = Bag{ids=vec.new<*uint>(), seq=65}
 b.ids.push(b.get_ptr())
 print_u(*(b.ids[0]))
"""
        else:
            code = """struct Box: seq uint
read(b *Box, p *uint): b.seq = *p
get(b *Box) *uint { b.seq++; &b.seq }
main() uses io:
 b = Box{seq=65}
 read(&b, get(&b))
 print_u(b.seq)
"""
        return GeneratedCase(seed, "twophase", f"tp_reject_ptr_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "tp_reject_conflicting_mut_arg":
        mode = rng.choice(["set_bump", "vec_grow", "vec_wipe", "idx_grow", "helper_grow"])
        if mode == "set_bump":
            code = f"""import std/vec
struct Bag: v vec.Vec<uint>
Bag.set0(x uint) uses alloc {{ v.reserve({reserve_n}); v[0] = x }}
Bag.bump_get() uint uses alloc {{ v.reserve({reserve_n}); v.push(90); v[0] }}
main() uses alloc io:
 use b = Bag{{v=vec.new<uint>()}}
 b.v.push(65)
 b.set0(b.bump_get())
 print_u(b.v[0])
"""
        elif mode == "vec_grow":
            code = f"""import std/vec
struct Bag: v vec.Vec<uint>
Bag.grow_get() uint uses alloc {{ v.reserve({reserve_n}); 90 }}
main() uses alloc io:
 use b = Bag{{v=vec.new<uint>()}}
 b.v.push(65)
 b.v.push(b.grow_get())
 print_u(b.v[0])
"""
        elif mode == "vec_wipe":
            code = """import std/vec
struct Bag: v vec.Vec<uint>
Bag.wipe() uint uses alloc { v.close(); 90 }
main() uses alloc io:
 b = Bag{v=vec.new<uint>()}
 b.v.push(65)
 b.v.push(b.wipe())
 print_u(b.v[0])
"""
        elif mode == "idx_grow":
            code = f"""import std/vec
struct Bag: ids vec.Vec<uint>, seq uint
Bag.grow() uint uses alloc {{ ids.reserve({reserve_n}); 90 }}
main() uses alloc io:
 use b = Bag{{ids=vec.new<uint>(), seq=1}}
 b.ids.push(65)
 b.ids[0] = b.grow()
 print_u(b.ids[0])
"""
        else:
            code = f"""import std/vec
struct Bag: ids vec.Vec<uint>, seq uint
grow(v *vec.Vec<uint>) uses alloc {{ v.reserve({reserve_n}) }}
Bag.issue(step uint) uint uses alloc {{ grow(&ids); seq += step; seq }}
main() uses alloc io:
 use b = Bag{{ids=vec.new<uint>(), seq=1}}
 b.ids.push(65)
 b.ids.push(b.issue(1))
 print_u(b.ids[0])
"""
        return GeneratedCase(seed, "twophase", f"tp_reject_conflict_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "tp_reject_indirect_or_closure_reserve":
        mode = rng.choice(["closure", "fnptr", "expr_wrap"])
        if mode == "closure":
            code = """take(p *uint, n uint): *p += n
main() uses io:
 x = 41
 cb Fn(*uint) uint = |q *uint| { *q += 1; *q }
 take(&x, cb(&x))
 print_u(x)
"""
        elif mode == "fnptr":
            code = """bump(p *uint) uint { *p += 1; *p }
take(p *uint, n uint): *p += n
main() uses io:
 x = 41
 fp fn(*uint) uint = bump
 take(&x, fp(&x))
 print_u(x)
"""
        else:
            code = """bump(p *uint) uint { *p += 1; *p }
take(p *uint, n uint): *p += n
main() uses io:
 x = 41
 take(&x, bump(&x) + 1)
 print_u(x)
"""
        return GeneratedCase(seed, "twophase", f"tp_reject_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "tp_reject_aliased_or_ptr_field_reserve":
        mode = rng.choice(["ptr_field", "aliased_local", "self_ptr_node"])
        if mode == "ptr_field":
            code = """struct Counter: value uint
Counter.put(v uint): value = v
struct Box: slot *Counter, seq uint
next(b *Box) uint { b.seq += 1; b.slot.value += 10; b.seq }
main() uses io:
 c = Counter{value=41}
 b = Box{slot=&c, seq=0}
 b.slot.put(next(&b))
 print_u(c.value)
"""
        elif mode == "aliased_local":
            code = f"""import std/vec
struct Bag: ids vec.Vec<uint>, seq uint
bump(b *Bag) uint uses alloc {{ b.ids.reserve({reserve_n}); 90 }}
main() uses alloc io:
 use b = Bag{{ids=vec.new<uint>(), seq=1}}
 p = &b
 b.ids.push(bump(p))
 print_u(b.ids[0])
"""
            return GeneratedCase(seed, "twophase", "tp_reject_aliased_local", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)
        else:
            code = """struct Node: v uint, p ?*Node
bump(n *Node) uint { if q = n.p: q.v += 10; n.v += 1; n.v }
put(n *Node, x uint): n.v += x
main() uses io:
 a = Node{v=41, p=none}
 a.p = &a
 put(&a, bump(&a))
 print_u(a.v)
"""
        return GeneratedCase(seed, "twophase", f"tp_reject_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "tp_reject_nonscalar_or_global_idx":
        mode = rng.choice(["method_idx", "global_idx"])
        if mode == "method_idx":
            code = f"""import std/vec
struct Bag: ids vec.Vec<uint>, seq uint
Bag.issue(step uint) uint {{ seq += step; seq }}
Bag.bad_idx() uint uses alloc {{ ids.reserve({reserve_n}); 0 }}
main() uses alloc io:
 use b = Bag{{ids=vec.new<uint>(), seq=1}}
 b.ids.push(65)
 b.ids.push(b.issue(b.ids[b.bad_idx()]))
 print_u(b.ids[0])
"""
        else:
            code = """import std/vec
mut gi uint = 0
struct Bag: ids vec.Vec<uint>, seq uint
Bag.issue(step uint) uint { seq += step; seq }
main() uses alloc state io:
 use b = Bag{ids=vec.new<uint>(), seq=1}
 b.ids.push(65)
 b.ids.push(b.issue(b.ids[gi]))
 print_u(b.ids[0])
"""
        return GeneratedCase(seed, "twophase", f"tp_reject_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "tp_reject_implicit_self_conflicts":
        mode = rng.choice(["save_add", "push_clear", "idx_add", "write_elem_add"])
        if mode == "save_add":
            code = """import std/vec
struct Box: data vec.Vec<uint>
Box.add() uint uses alloc { data.push(90); 90 }
Box.save(v uint) uses alloc: data.push(v)
Box.run() uses alloc: save(add())
main() uses alloc io:
 use b = Box{data=vec.new<uint>()}
 b.data.push(65)
 b.run()
 print_u(b.data[0])
"""
        elif mode == "push_clear":
            code = """import std/vec
struct Box: data vec.Vec<uint>
Box.clear() uint uses alloc { data.close(); 90 }
Box.run() uses alloc: data.push(clear())
main() uses alloc io:
 b = Box{data=vec.new<uint>()}
 b.data.push(65)
 b.run()
 print_u(b.data[0])
"""
        elif mode == "idx_add":
            code = """import std/vec
struct Box: data vec.Vec<uint>
Box.add() uint uses alloc { data.push(90); 90 }
Box.run() uses alloc: data[0] = add()
main() uses alloc io:
 use b = Box{data=vec.new<uint>()}
 b.data.push(65)
 b.run()
 print_u(b.data[0])
"""
        else:
            code = """import std/vec
struct Box: data vec.Vec<uint>
Box.add() uint uses alloc { data.push(90); 90 }
write(p *uint, v uint): *p = v
Box.run() uses alloc: write(&data[0], add())
main() uses alloc io:
 use b = Box{data=vec.new<uint>()}
 b.data.push(65)
 b.run()
 print_u(b.data[0])
"""
        return GeneratedCase(seed, "twophase", f"tp_reject_self_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "tp_parity_self_explicit_reserve":
        # Differential parity probe: explicit `self` in two-phase reservation
        mode = rng.choice(["free_take_bump", "vec_push_free_bump", "free_take_method_bump", "method_take_free_bump"])
        if mode == "free_take_bump":
            code = """struct Box: n uint
bump(b *Box) uint { b.n += 1; b.n }
take(b *Box, k uint): b.n += k
Box.run(): take(self, bump(self))
main() uses io:
 b = Box{n=3}
 b.run()
 print_u(b.n)
"""
            want = 8
        elif mode == "vec_push_free_bump":
            code = """import std/vec
struct Bag: ids vec.Vec<uint>, seq uint
bump(b *Bag) uint { b.seq += 1; b.seq }
Bag.run() uses alloc: self.ids.push(bump(self))
main() uses alloc io:
 use b = Bag{ids=vec.new<uint>(), seq=1}
 b.run()
 print_u(b.ids[0])
"""
            want = 2
        elif mode == "free_take_method_bump":
            code = """struct Box: n uint
Box.bump() uint { self.n += 1; self.n }
take(b *Box, k uint): b.n += k
Box.run(): take(self, self.bump())
main() uses io:
 b = Box{n=3}
 b.run()
 print_u(b.n)
"""
            want = 8
        else:
            code = """struct Box: n uint
bump(b *Box) uint { b.n += 1; b.n }
Box.take(k uint): self.n += k
Box.run(): self.take(bump(self))
main() uses io:
 b = Box{n=3}
 b.run()
 print_u(b.n)
"""
            want = 8
        return GeneratedCase(seed, "twophase", f"tp_parity_self_{mode}", code, "value", {"want": want}, expect_accept=True, check_c11=True)

    # tp_parity_glob_alias_local_reserve: local initialized from mutable global
    code = """mut g uint = 3
bump(p *uint) uint { *p += 1; *p }
take(p *uint, n uint): *p += n
main() uses state io:
 x = g
 take(&x, bump(&x))
 print_u(x)
"""
    return GeneratedCase(seed, "twophase", "tp_parity_glob_alias_local", code, "value", {"want": 8}, expect_accept=True, check_c11=True)


def _gen_fstr_view(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    variants = [
        # Must ACCEPT + Zero-Leak Runtime Verification (8 templates)
        "fv_accept_method_and_generic",
        "fv_accept_fallible_both_paths",
        "fv_accept_optional_both_paths",
        "fv_accept_chained_temp_recv_fallible",
        "fv_accept_multi_fstr_fallible_mid",
        "fv_accept_named_reordered_fallible",
        "fv_accept_nested_fstr_and_defer_fail",
        "fv_accept_static_plus_fstr_and_local_ctor",
        # Must REJECT (10 templates)
        "fv_reject_return_id_dangling",
        "fv_reject_method_echo_hold",
        "fv_reject_struct_field_or_out_param",
        "fv_reject_method_self_retain",
        "fv_reject_indirect_ptr_or_global_retain",
        "fv_reject_closure_iface_fnptr_retain",
        "fv_reject_opaque_trust_retain",
        "fv_reject_generic_and_fake_buf_retain",
        "fv_reject_cross_module_retain_or_trust",
        "fv_reject_unplanned_temp_recv_and_interp_mut",
    ]
    variant = _pick_variant(variants, slot, 12)
    spray_n = rng.choice([16, 32])
    nval = rng.choice([42, 77, 123])

    if variant == "fv_accept_method_and_generic":
        mode = rng.choice(["method", "generic_struct", "short_circuit"])
        if mode == "method":
            s_len = len(f"value_long_buf={nval}")
            code = f"""struct Obj: tag uint
Obj.take(s str) uint: tag + s.len
main() uses alloc io:
 o = Obj{{tag=10}}
 print_u(o.take(f"value_long_buf={{{nval}}}"))
"""
            want = 10 + s_len
        elif mode == "generic_struct":
            s_len = len(f"gen_long_buf={nval}")
            code = f"""struct Box<T>: v T
Box<T>.take(s str) uint: s.len
main() uses alloc io:
 b = Box<uint>{{v=5}}
 print_u(b.take(f"gen_long_buf={{{nval}}}") + b.v)
"""
            want = 5 + s_len
        else:
            code = f"""struct Obj: n uint
Obj.matches(s str) bool: s.len > n
main() uses alloc io:
 o = Obj{{n=4}}
 a = true && o.matches(f"short_circuit_long_{{{nval}}}")
 b = false && o.matches(f"skipped_long_{{{nval}}}")
 c = false || o.matches(f"or_taken_long_{{{nval}}}")
 print_u((if a: 1 else: 0) + (if b: 2 else: 0) + (if c: 4 else: 0))
"""
            want = 5
        return GeneratedCase(seed, "fstr_view", f"fv_accept_{mode}", code, "value", {"want": want}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "fv_accept_fallible_both_paths":
        s_len = len(f"fallible_long_buf={nval}")
        code = f"""try_take(s str, ok bool) uint!bad {{ if !ok: fail bad; s.len }}
run(ok bool) uint!bad uses alloc: try_take(f"fallible_long_buf={{{nval}}}", ok)?
main() uses alloc io:
 a = run(true) !bad: 0
 b = run(false) !bad: 9
 print_u(a * 10 + b)
"""
        return GeneratedCase(seed, "fstr_view", "fv_accept_fallible_both", code, "value", {"want": s_len * 10 + 9}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "fv_accept_optional_both_paths":
        mode = rng.choice(["free_opt", "temp_recv_opt"])
        if mode == "free_opt":
            s_len = len(f"opt_long_buf={nval}")
            code = f"""opt_take(s str, ok bool) ?uint: if ok: s.len else: none
main() uses alloc io:
 a = opt_take(f"opt_long_buf={{{nval}}}", true) ?? 0
 b = opt_take(f"opt_long_buf={{{nval}}}", false) ?? 9
 print_u(a * 10 + b)
"""
            return GeneratedCase(seed, "fstr_view", "fv_accept_opt_free", code, "value", {"want": s_len * 10 + 9}, expect_accept=True, check_c11=True, check_leaks=True)
        code = """struct Leaf: n uint
Leaf.close() uses io { print_u(n) }
Leaf.peek(s str) ?uint: if s == "v=1": n + s.len else: none
mk(t uint) Leaf: Leaf{n=t}
read(k uint) ?uint uses alloc io: mk(k).peek(f"v={k}")?
main() uses alloc io:
 _ = read(1) ?? 0
 _ = read(2) ?? 0
"""
        return GeneratedCase(seed, "fstr_view", "fv_accept_opt_temp_recv", code, "drops", {"tags": [1, 2]}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "fv_accept_chained_temp_recv_fallible":
        code = f"""struct Obj: tag uint
Obj.close() uses io {{ print_u(tag) }}
Obj.take(s str, ok bool) uint!bad {{ if !ok: fail bad; tag + s.len }}
mk(t uint) Obj: Obj{{tag=t}}
run(ok bool) uint!bad uses alloc io: mk(1).take(f"chained_long_string_{{{nval}}}", ok)?
main() uses alloc io:
 _ = run(true) !bad: 0
 _ = run(false) !bad: 0
"""
        return GeneratedCase(seed, "fstr_view", "fv_accept_chained_fallible", code, "drops", {"tags": [1, 1]}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "fv_accept_multi_fstr_fallible_mid":
        mode = rng.choice(["free_pair", "method_pair"])
        if mode == "free_pair":
            la = len(f"alpha_long_buf={nval}")
            lb = len(f"beta_long_buf={nval + 1}")
            code = f"""pair(a str, b str, k uint) uint: a.len + b.len + k
gate(ok bool) uint!bad {{ if !ok: fail bad; 1 }}
run(ok bool) uint!bad uses alloc: pair(f"alpha_long_buf={{{nval}}}", f"beta_long_buf={{{nval + 1}}}", gate(ok)?)
main() uses alloc io:
 x = run(true) !bad: 0
 y = run(false) !bad: 0
 print_u(x * 10 + y)
"""
            return GeneratedCase(seed, "fstr_view", "fv_accept_multi_free", code, "value", {"want": (la + lb + 1) * 10}, expect_accept=True, check_c11=True, check_leaks=True)
        code = f"""struct Leaf: n uint
Leaf.close() uses io {{ print_u(n) }}
Leaf.take(a str, b str, c uint) uint!bad {{ n + a.len + b.len + c }}
mk(t uint) Leaf: Leaf{{n=t}}
gate(ok bool) uint!bad {{ if !ok: fail bad; 1 }}
run(ok bool) uint!bad uses alloc io:
 mk(1).take(f"first_long_buffer_{{{nval}}}", f"second_long_buffer_{{{nval + 1}}}", gate(ok)?)?
main() uses alloc io:
 _ = run(true) !bad: 0
 _ = run(false) !bad: 0
"""
        return GeneratedCase(seed, "fstr_view", "fv_accept_multi_method", code, "drops", {"tags": [1, 1]}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "fv_accept_named_reordered_fallible":
        code = f"""struct Leaf: n uint
Leaf.close() uses io {{ print_u(n) }}
Leaf.take(a str, b str, c uint) uint!bad {{ n + a.len + b.len + c }}
mk(t uint) Leaf: Leaf{{n=t}}
gate(ok bool) uint!bad {{ if !ok: fail bad; 1 }}
run(ok1 bool, ok2 bool) uint!bad uses alloc io:
 mk(1).take(b=f"second_long_{{gate(ok1)?}}", a=f"first_long_{{{nval}}}", c=gate(ok2)?)?
main() uses alloc io:
 _ = run(true, true) !bad: 0
 _ = run(true, false) !bad: 0
 _ = run(false, true) !bad: 0
"""
        return GeneratedCase(seed, "fstr_view", "fv_accept_named_reordered", code, "drops", {"tags": [1, 1, 1]}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "fv_accept_nested_fstr_and_defer_fail":
        mode = rng.choice(["nested_fallible", "defer_on_fail"])
        if mode == "nested_fallible":
            code = """struct Leaf: n uint
Leaf.close() uses io { print_u(n) }
Leaf.take(s str) uint: n + s.len
mk(t uint) Leaf: Leaf{n=t}
gate(ok bool) uint!bad { if !ok: fail bad; 7 }
run(ok bool) uint!bad uses alloc io:
 mk(1).take(f"outer_long_{mk(2).take(f"mid_long_{gate(ok)?}")}")
main() uses alloc io:
 _ = run(true) !bad: 0
 _ = run(false) !bad: 0
"""
            return GeneratedCase(seed, "fstr_view", "fv_accept_nested_fallible", code, "drops", {"tags": [1, 2, 1, 2]}, expect_accept=True, check_c11=True, check_leaks=True)
        s_len = len(f"defer_on_fail_long_{nval}")
        code = f"""struct Obj: tag uint
Obj.take(s str) uses io: print_u(tag + s.len)
gate(ok bool) uint!bad {{ if !ok: fail bad; 1 }}
run(ok bool) uint!bad uses alloc io:
 o = Obj{{tag=10}}
 defer o.take(f"defer_on_fail_long_{{{nval}}}")
 gate(ok)?
main() uses alloc io:
 _ = run(false) !bad: 0
"""
        return GeneratedCase(seed, "fstr_view", "fv_accept_defer_on_fail", code, "value", {"want": 10 + s_len}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "fv_accept_static_plus_fstr_and_local_ctor":
        mode = rng.choice(["static_plus_fstr", "local_ctor", "cross_mod"])
        if mode == "static_plus_fstr":
            code = f"""struct Label: text str, n uint
Label.close() uses io {{ print_u(n) }}
Label.put(key str, value str) uint {{ text = key; value.len }}
main() uses alloc io:
 _ = Label{{text="", n=1}}.put("ok", f"static_plus_fstr_long_{{{nval}}}")
"""
            return GeneratedCase(seed, "fstr_view", "fv_accept_static_plus_fstr", code, "drops", {"tags": [1]}, expect_accept=True, check_c11=True, check_leaks=True)
        if mode == "local_ctor":
            code = f"""struct Leaf: n uint
Leaf.close() uses io {{ print_u(n) }}
Leaf.take(s str) uint: n + s.len
prepared(k uint) Leaf:
 x = Leaf{{n=k}}
 x.n += 2
 x
main() uses alloc io:
 _ = prepared(1).take(f"local_ctor_long_{{{nval}}}")
"""
            return GeneratedCase(seed, "fstr_view", "fv_accept_local_ctor", code, "drops", {"tags": [3]}, expect_accept=True, check_c11=True, check_leaks=True)
        s_len = len(f"cross_mod_long_{nval}")
        helper = """struct Holder: n uint
Holder.take(s str) uint: n + s.len
"""
        code = f"""import helper
main() uses alloc io:
 h = helper.Holder{{n=10}}
 print_u(h.take(f"cross_mod_long_{{{nval}}}"))
"""
        return GeneratedCase(seed, "fstr_view", "fv_accept_cross_mod", code, "value", {"want": 10 + s_len}, extra_files={"helper.qq": helper}, expect_accept=True, check_c11=True, check_leaks=True)

    # --- Must REJECT (10 templates) ---
    if variant == "fv_reject_return_id_dangling":
        mode = rng.choice(["ret_id", "bind_id", "opt_id"])
        if mode == "ret_id":
            code = f"""import std/str
id(s str) str: s
mk(n uint) str uses alloc: id(f"AAAA{{n}}")
main() uses alloc io:
 s = mk(1234567890123456789)
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        elif mode == "bind_id":
            code = f"""import std/str
id(s str) str: s
main() uses alloc io:
 s = id(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        else:
            code = f"""import std/str
echo(s str) ?str: s
main() uses alloc io:
 o = echo(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 if s = o: print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "fstr_view", f"fv_reject_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "fv_reject_method_echo_hold":
        mode = rng.choice(["plain", "opt", "fallible"])
        if mode == "plain":
            code = f"""import std/str
struct Obj: tag uint
Obj.echo(s str) str: s
main() uses alloc io:
 o = Obj{{tag=1}}
 s = o.echo(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        elif mode == "opt":
            code = f"""import std/str
struct Obj: tag uint
Obj.echo(s str) ?str: s
main() uses alloc io:
 o = Obj{{tag=1}}
 o2 = o.echo(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 if s = o2: print_u(s[0] as uint)
"""
        else:
            code = f"""import std/str
struct Obj: tag uint
Obj.echo(s str, ok bool) str!bad {{ if !ok: fail bad; s }}
main() uses alloc io:
 o = Obj{{tag=1}}
 s = o.echo(f"AAAA{{1234567890123456789}}", true) !bad: ""
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "fstr_view", f"fv_reject_echo_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "fv_reject_struct_field_or_out_param":
        mode = rng.choice(["field_assign", "out_param", "out_str"])
        if mode == "field_assign":
            code = f"""import std/str
struct St: s str
main() uses alloc io:
 st = St{{s=""}}
 st.s = f"AAAA{{1234567890123456789}}"
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(st.s[0] as uint)
"""
        elif mode == "out_param":
            code = f"""import std/str
struct St: s str
save(st *St, v str): st.s = v
main() uses alloc io:
 st = St{{s=""}}
 save(&st, f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(st.s[0] as uint)
"""
        else:
            code = f"""import std/str
store(dst *str, v str): *dst = v
main() uses alloc io:
 saved = ""
 store(&saved, f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(saved[0] as uint)
"""
        return GeneratedCase(seed, "fstr_view", f"fv_reject_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "fv_reject_method_self_retain":
        mode = rng.choice(["field", "vec", "slice", "opt", "const_bytes", "with_self", "defer_self", "recursive", "before_fail"])
        if mode == "field":
            code = f"""import std/str
struct Obj: a str, b str
Obj.put(x str, y str) {{ a = x; b = y }}
main() uses alloc io:
 o = Obj{{a="", b=""}}
 o.put("ok", f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(o.b[0] as uint)
"""
        elif mode == "vec":
            code = f"""import std/str
import std/vec
struct Holder: items vec.Vec<str>
Holder.put(s str) uses alloc: items.push(s)
main() uses alloc io:
 use h = Holder{{items=vec.new<str>()}}
 h.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(h.items[0][0] as uint)
"""
        elif mode == "slice":
            code = f"""import std/str
struct Holder: items []str
Holder.put(s str): items[0] = s
main() uses alloc io:
 arr str[1] = [""]
 h = Holder{{items=arr[..]}}
 h.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(arr[0][0] as uint)
"""
        elif mode == "opt":
            code = f"""import std/str
struct Holder: saved ?str
Holder.put(s str): saved = s
main() uses alloc io:
 h = Holder{{saved=none}}
 h.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 if v = h.saved: print_u(v[0] as uint)
"""
        elif mode == "const_bytes":
            code = f"""import std/str
struct Holder: saved const []byte
Holder.put(s str): saved = s
main() uses alloc io:
 h = Holder{{saved=""}}
 h.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(h.saved[0] as uint)
"""
        elif mode == "with_self":
            code = f"""import std/str
struct Obj: saved str
Obj.put(s str):
 with self
 saved = s
main() uses alloc io:
 o = Obj{{saved=""}}
 o.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(o.saved[0] as uint)
"""
        elif mode == "defer_self":
            code = f"""import std/str
struct Obj: saved str
Obj.put(s str):
 defer {{ self.saved = s }}
 _ = s.len
main() uses alloc io:
 o = Obj{{saved=""}}
 o.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(o.saved[0] as uint)
"""
        elif mode == "recursive":
            code = f"""import std/str
struct Obj: saved str
Obj.put(s str, d uint):
 if d == 0 {{ self.saved = s; return }}
 self.put(s, d - 1)
main() uses alloc io:
 o = Obj{{saved=""}}
 o.put(f"AAAA{{1234567890123456789}}", 2)
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(o.saved[0] as uint)
"""
        else:
            code = f"""import std/str
struct Obj: saved str
Obj.put(s str, ok bool) uint!bad {{ saved = s; if !ok: fail bad; s.len }}
main() uses alloc io:
 o = Obj{{saved=""}}
 _ = o.put(f"AAAA{{1234567890123456789}}", false) !bad: 0
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(o.saved[0] as uint)
"""
        return GeneratedCase(seed, "fstr_view", f"fv_reject_self_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "fv_reject_indirect_ptr_or_global_retain":
        mode = rng.choice(["ptr_field", "dst_slot", "free_global", "method_global", "cursor_global"])
        if mode == "ptr_field":
            code = f"""import std/str
struct Label: text *str
Label.put(v str): *text = v
main() uses alloc io:
 saved = ""
 l = Label{{text=&saved}}
 l.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(saved[0] as uint)
"""
        elif mode == "dst_slot":
            code = f"""import std/str
struct Slot: s str
struct Obj: dst *Slot
Obj.put(v str): dst.s = v
main() uses alloc io:
 sl = Slot{{s=""}}
 o = Obj{{dst=&sl}}
 o.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(sl.s[0] as uint)
"""
        elif mode == "free_global":
            code = f"""import std/str
mut saved = ""
save(s str)!bad uses state {{ s.len > 0 else bad; saved = s }}
main() uses alloc state io:
 save(f"AAAA{{1234567890123456789}}") !bad: return
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(saved[0] as uint)
"""
        elif mode == "method_global":
            code = f"""import std/str
mut saved = ""
struct Obj: n uint
Obj.put(v str) uses state: saved = v
main() uses alloc state io:
 o = Obj{{n=0}}
 o.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(saved[0] as uint)
"""
        else:
            code = f"""import std/str
struct Cur: s str
mut saved = ""
Cur.leak() uses state: saved = s
run(s str) ?uint uses state:
 c = Cur{{s=s}}
 c.leak()
 s.len
main() uses alloc state io:
 _ = run(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(saved[0] as uint)
"""
        return GeneratedCase(seed, "fstr_view", f"fv_reject_indirect_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "fv_reject_closure_iface_fnptr_retain":
        mode = rng.choice(["closure_field", "iface_field", "fnptr_field", "local_closure", "direct_iface", "direct_closure"])
        if mode == "closure_field":
            code = f"""import std/str
struct Holder: cb Fn(str) void
Holder.put(s str): cb(s)
main() uses alloc io:
 saved = ""
 h = Holder{{cb=|x str| {{ saved = x }}}}
 h.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(saved[0] as uint)
"""
        elif mode == "iface_field":
            code = f"""import std/str
struct Sinker: saved str
Sinker.keep(s str): saved = s
iface Sink: keep(s str)
struct Holder: sk Sink
Holder.put(s str): sk.keep(s)
main() uses alloc io:
 sk = Sinker{{saved=""}}
 h = Holder{{sk=&sk}}
 h.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(sk.saved[0] as uint)
"""
        elif mode == "fnptr_field":
            code = f"""import std/str
struct Sinker: saved str
keep(sk *Sinker, s str): sk.saved = s
struct Holder: sk *Sinker, cb fn(*Sinker, str)
Holder.put(s str): cb(sk, s)
main() uses alloc io:
 sk = Sinker{{saved=""}}
 h = Holder{{sk=&sk, cb=keep}}
 h.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(sk.saved[0] as uint)
"""
        elif mode == "local_closure":
            code = f"""import std/str
struct Holder: saved str
Holder.put(s str):
 c Fn() void = || {{ self.saved = s }}
 c()
main() uses alloc io:
 h = Holder{{saved=""}}
 h.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(h.saved[0] as uint)
"""
        elif mode == "direct_iface":
            code = f"""import std/str
struct Sinker: saved str
Sinker.keep(s str): saved = s
iface Sink: keep(s str)
main() uses alloc io:
 sk = Sinker{{saved=""}}
 i Sink = &sk
 i.keep(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(sk.saved[0] as uint)
"""
        else:
            code = f"""import std/str
main() uses alloc io:
 saved = ""
 cb Fn(str) void = |s str| {{ saved = s }}
 cb(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(saved[0] as uint)
"""
        return GeneratedCase(seed, "fstr_view", f"fv_reject_cb_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "fv_reject_opaque_trust_retain":
        mode = rng.choice(["method_trust", "cursor_trust", "helper_trust"])
        if mode == "method_trust":
            code = """struct Buf: n uint
Buf.write(s str): push(s)
Buf.push(s str): trust { n = s.len }
main() uses alloc io:
 b = Buf{n=0}
 b.write(f"AAAA{1234}")
 print_u(b.n)
"""
        elif mode == "cursor_trust":
            code = """struct Cursor: src str
Cursor.size() uint: trust { src.len }
read(s str) ?uint { c = Cursor{src=s}; c.size() }
main() uses alloc io:
 print_u(read(f"AAAA{1234}") ?? 0)
"""
        else:
            code = f"""import std/str
mut saved = ""
stash(s str) uses state: trust {{ saved = s }}
mid(s str) uint uses state {{ stash(s); s.len }}
main() uses alloc state io:
 _ = mid(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(saved[0] as uint)
"""
        return GeneratedCase(seed, "fstr_view", f"fv_reject_opaque_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "fv_reject_generic_and_fake_buf_retain":
        mode = rng.choice(["generic_box", "generic_helper", "fake_buf_push"])
        if mode == "generic_box":
            code = f"""import std/str
struct Box<T>: v T
Box<T>.put(x T): self.v = x
main() uses alloc io:
 b = Box<str>{{v=""}}
 b.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(b.v[0] as uint)
"""
        elif mode == "generic_helper":
            code = f"""import std/str
struct Holder: saved str
put_gen<T>(dst *T, v T): *dst = v
Holder.put(s str): put_gen(&self.saved, s)
main() uses alloc io:
 h = Holder{{saved=""}}
 h.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(h.saved[0] as uint)
"""
        else:
            code = f"""import std/str
struct FakeBuf: saved str
FakeBuf.push(s str): saved = s
struct Obj: fb FakeBuf
Obj.put(s str): fb.push(s)
main() uses alloc io:
 o = Obj{{fb=FakeBuf{{saved=""}}}}
 o.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(o.fb.saved[0] as uint)
"""
        return GeneratedCase(seed, "fstr_view", f"fv_reject_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "fv_reject_cross_module_retain_or_trust":
        mode = rng.choice(["retain", "trust"])
        if mode == "retain":
            helper = """struct Holder: saved str
Holder.put(s str): saved = s
"""
            code = f"""import std/str
import helper
main() uses alloc io:
 h = helper.Holder{{saved=""}}
 h.put(f"AAAA{{1234567890123456789}}")
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(h.saved[0] as uint)
"""
        else:
            helper = """struct Holder: n uint
Holder.put(s str): trust { n = s.len }
"""
            code = """import helper
main() uses alloc io:
 h = helper.Holder{n=0}
 h.put(f"AAAA{1234567890123456789}")
 print_u(h.n)
"""
        return GeneratedCase(seed, "fstr_view", f"fv_reject_mod_{mode}", code, "heap", {"want": 65, "poison": 90}, extra_files={"helper.qq": helper}, expect_accept=False)

    # fv_reject_unplanned_temp_recv_and_interp_mut
    mode = rng.choice(["unplanned_recv", "interp_vec_grow", "if_fstr_arg"])
    if mode == "unplanned_recv":
        code = """struct Label: text str, n uint
Label.close() uses io { print_u(n) }
Label.put(key str, value str) uint { text = key; value.len }
run(k str) uint uses alloc io: Label{text="", n=1}.put(k, f"v={42}")
main() uses alloc io: _ = run("ok")
"""
        return GeneratedCase(seed, "fstr_view", "fv_reject_unplanned_recv", code, "drops", {"tags": [1]}, expect_accept=False)
    if mode == "interp_vec_grow":
        code = """import std/vec
struct Obj: v vec.Vec<uint>
Obj.grow() uint uses alloc { v.reserve(65536); v.len }
Obj.take(s str) uint: v[0] + s.len
main() uses alloc io:
 use o = Obj{v=vec.new<uint>()}
 o.v.push(65)
 print_u(o.take(f"v={o.grow()}"))
"""
        return GeneratedCase(seed, "fstr_view", "fv_reject_interp_grow", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)
    code = """struct Obj: n uint
Obj.take(s str) uint: n + s.len
main() uses alloc io:
 o = Obj{n=1}
 print_u(o.take(if true: f"v={1}" else: "ok"))
"""
    return GeneratedCase(seed, "fstr_view", "fv_reject_if_fstr_arg", code, "const", {"want": 41}, expect_accept=False)


def _gen_cursor_proj(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    variants = [
        # Must ACCEPT (4 templates)
        "cur_accept_const_cursor_copy",
        "cur_accept_const_scratch_local_mut",
        "cur_accept_const_slice_cursor_copy",
        "cur_accept_scalar_sibling_mut",
        # Must REJECT (10 templates)
        "cur_reject_str_copy_uaf",
        "cur_reject_str_field_or_method_copy_uaf",
        "cur_reject_const_slice_copy_uaf",
        "cur_reject_branch_copy_uaf",
        "cur_reject_loop_copy_uaf",
        "cur_reject_deref_or_container_copy_uaf",
        "cur_reject_cross_module_clone_uaf",
        "cur_reject_const_alias_or_indirect_mut",
        "cur_reject_const_copy_inner_mut",
        "cur_reject_const_ptr_direct_closure_mut",
    ]
    variant = _pick_variant(variants, slot, 13)
    spray_n = rng.choice([16, 32])
    reserve_n = rng.choice([32768, 65536])

    if variant == "cur_accept_const_cursor_copy":
        mode = rng.choice(["struct_copy", "deref_self"])
        pos0 = rng.choice([1, 2, 3])
        if mode == "struct_copy":
            copy_line = "c = Cursor{src=self.src, pos=self.pos}"
        else:
            copy_line = "c = *self"
        code = f"""struct Cursor: src str, pos uint
Cursor.next() uint:
 {copy_line}
 c.pos++
 c.pos
check(p const *Cursor) uint: p.next()
main() uses io:
 c = Cursor{{src="abcdef", pos={pos0}}}
 print_u(check(&c) * 10 + c.pos)
"""
        return GeneratedCase(seed, "cursor_proj", f"cur_accept_const_{mode}", code, "value", {"want": (pos0 + 1) * 10 + pos0}, expect_accept=True, check_c11=True)

    if variant == "cur_accept_const_scratch_local_mut":
        op, delta = rng.choice([
            ("c.pos = c.pos + 1", 1),
            ("c.pos += 2", 2),
            ("c.pos++", 1),
            ("c.pair[0]++", 0),
        ])
        code = f"""struct Cursor: src str, pos uint
struct Scratch: src str, pos uint, counter *uint, pair uint[2]
Cursor.next() uint:
 n = 1
 c = Scratch{{src=self.src, pos=self.pos, counter=&n, pair=[1, 2]}}
 {op}
 c.pos + c.pair[0]
check(p const *Cursor) uint: p.next()
main() uses io:
 c = Cursor{{src="abcd", pos=3}}
 print_u(check(&c) * 10 + c.pos)
"""
        want = (3 + delta + (2 if "pair" in op else 1)) * 10 + 3
        return GeneratedCase(seed, "cursor_proj", "cur_accept_const_scratch", code, "value", {"want": want}, expect_accept=True, check_c11=True)

    if variant == "cur_accept_const_slice_cursor_copy":
        code = """struct Cur: xs const []uint, pos uint
Cur.next() uint:
 c = Cur{xs=self.xs, pos=self.pos}
 c.pos += 1
 c.xs[c.pos]
check(p const *Cur) uint: p.next()
main() uses io:
 a = [10, 20, 30]
 c = Cur{xs=a, pos=0}
 print_u(check(&c) * 10 + c.pos)
"""
        return GeneratedCase(seed, "cursor_proj", "cur_accept_cslice_copy", code, "value", {"want": 200}, expect_accept=True, check_c11=True)

    if variant == "cur_accept_scalar_sibling_mut":
        a0, b0 = rng.choice([(10, 99), (25, 75), (42, 58)])
        code = f"""struct State: a uint, b uint
main() uses io:
 st = State{{a={a0}, b=1}}
 idx = st.a
 st.b = {b0}
 print_u(idx + st.b)
"""
        return GeneratedCase(seed, "cursor_proj", "cur_accept_sibling", code, "value", {"want": a0 + b0}, expect_accept=True, check_c11=True)

    # --- Must REJECT (10 templates) ---
    if variant == "cur_reject_str_copy_uaf":
        mode = rng.choice(["reserve", "close"])
        if mode == "reserve":
            code = f"""import std/str
struct Cursor: s str, pos uint
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 c = Cursor{{s=b.as_str(), pos=0}}
 c2 = c
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(c2.s[0] as uint)
"""
        else:
            code = f"""import std/str
struct Cursor: s str, pos uint
main() uses alloc io:
 b = str.repeat("AAAA", {spray_n})
 c = Cursor{{s=b.as_str(), pos=0}}
 c2 = c
 b.close()
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(c2.s[0] as uint)
"""
        return GeneratedCase(seed, "cursor_proj", f"cur_reject_str_copy_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "cur_reject_str_field_or_method_copy_uaf":
        mode = rng.choice(["field_copy", "method_clone", "fn_id"])
        if mode == "field_copy":
            code = f"""import std/str
struct Cursor: s str, pos uint
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 c = Cursor{{s=b.as_str(), pos=0}}
 c2 = Cursor{{s=c.s, pos=1}}
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(c2.s[0] as uint)
"""
        elif mode == "method_clone":
            code = f"""import std/str
struct Cursor: s str, pos uint
Cursor.clone_cur() Cursor: Cursor{{s=self.s, pos=self.pos}}
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 c = Cursor{{s=b.as_str(), pos=0}}
 c2 = c.clone_cur()
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(c2.s[0] as uint)
"""
        else:
            code = f"""import std/str
struct Cursor: s str, pos uint
id_cur(c Cursor) Cursor: c
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 c = Cursor{{s=b.as_str(), pos=0}}
 c2 = id_cur(c)
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(c2.s[0] as uint)
"""
        return GeneratedCase(seed, "cursor_proj", f"cur_reject_{mode}_uaf", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "cur_reject_const_slice_copy_uaf":
        mode = rng.choice(["direct_copy", "reslice_copy"])
        if mode == "direct_copy":
            code = f"""import std/vec
struct SliceCur: xs const []uint, i uint
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 c = SliceCur{{xs=v.as_slice(), i=0}}
 c2 = c
 v.reserve({reserve_n})
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(c2.xs[0])
"""
        else:
            code = f"""import std/vec
struct SliceCur: xs const []uint, i uint
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 c = SliceCur{{xs=v.as_slice(), i=0}}
 c2 = SliceCur{{xs=c.xs[1..], i=1}}
 v.reserve({reserve_n})
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(c2.xs[0])
"""
        return GeneratedCase(seed, "cursor_proj", f"cur_reject_cslice_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "cur_reject_branch_copy_uaf":
        mode = rng.choice(["if_branch", "match_branch", "opt_wrap"])
        if mode == "if_branch":
            code = f"""import std/str
struct Cursor: s str, pos uint
run(cond bool) byte uses alloc:
 use b = str.repeat("AAAA", {spray_n})
 c = Cursor{{s=b.as_str(), pos=0}}
 c2 = Cursor{{s="X", pos=0}}
 if cond: c2 = c
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 c2.s[0]
main() uses alloc io: print_u(run(true) as uint)
"""
        elif mode == "match_branch":
            code = f"""import std/str
struct Cursor: s str, pos uint
run(k uint) byte uses alloc:
 use b = str.repeat("AAAA", {spray_n})
 c = Cursor{{s=b.as_str(), pos=0}}
 c2 = match k:
  1: c
  _: Cursor{{s="X", pos=0}}
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 c2.s[0]
main() uses alloc io: print_u(run(1) as uint)
"""
        else:
            code = f"""import std/str
struct Cursor: s str, pos uint
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 c = Cursor{{s=b.as_str(), pos=0}}
 o ?Cursor = c
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 if c2 = o: print_u(c2.s[0] as uint)
"""
        return GeneratedCase(seed, "cursor_proj", f"cur_reject_{mode}_uaf", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "cur_reject_loop_copy_uaf":
        code = f"""import std/str
struct Cursor: s str, pos uint
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 c = Cursor{{s=b.as_str(), pos=0}}
 c2 = Cursor{{s="X", pos=0}}
 for _..2:
  c2 = c
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(c2.s[0] as uint)
"""
        return GeneratedCase(seed, "cursor_proj", "cur_reject_loop_copy_uaf", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "cur_reject_deref_or_container_copy_uaf":
        mode = rng.choice(["deref", "array", "vec", "closure"])
        if mode == "deref":
            code = f"""import std/str
struct Cursor: s str, pos uint
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 c = Cursor{{s=b.as_str(), pos=0}}
 p = &c
 c2 = *p
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(c2.s[0] as uint)
"""
        elif mode == "array":
            code = f"""import std/str
struct Cursor: s str, pos uint
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 c = Cursor{{s=b.as_str(), pos=0}}
 arr = [c]
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(arr[0].s[0] as uint)
"""
        elif mode == "vec":
            code = f"""import std/str
import std/vec
struct Cursor: s str, pos uint
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 use v = vec.new<Cursor>()
 c = Cursor{{s=b.as_str(), pos=0}}
 v.push(c)
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(v[0].s[0] as uint)
"""
        else:
            code = f"""import std/str
struct Cursor: s str, pos uint
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 c = Cursor{{s=b.as_str(), pos=0}}
 c2 = c
 cb Fn() byte = || c2.s[0]
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(cb() as uint)
"""
        return GeneratedCase(seed, "cursor_proj", f"cur_reject_{mode}_copy_uaf", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "cur_reject_cross_module_clone_uaf":
        helper = """struct Cursor: s str, pos uint
clone_cur(c Cursor) Cursor: Cursor{s=c.s, pos=c.pos}
"""
        code = f"""import std/str
import helper
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 c = helper.Cursor{{s=b.as_str(), pos=0}}
 c2 = helper.clone_cur(c)
 b.reserve({reserve_n})
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(c2.s[0] as uint)
"""
        return GeneratedCase(seed, "cursor_proj", "cur_reject_mod_clone_uaf", code, "heap", {"want": 65, "poison": 90}, extra_files={"helper.qq": helper}, expect_accept=False)

    if variant == "cur_reject_const_alias_or_indirect_mut":
        mode = rng.choice(["alias_self", "scratch_self_ptr", "with_self", "closure_self"])
        if mode == "alias_self":
            code = """struct Cursor: src str, pos uint
Cursor.next() uint { c = self; c.pos++; c.pos }
check(p const *Cursor) uint: p.next()
main() uses io { c = Cursor{src="abcd", pos=41}; _ = check(&c); print_u(c.pos) }
"""
        elif mode == "scratch_self_ptr":
            code = """struct Cursor: src str, pos uint
struct Scratch: p *Cursor
Cursor.next() uint { c = Scratch{p=self}; c.p.pos++; c.p.pos }
check(p const *Cursor) uint: p.next()
main() uses io { c = Cursor{src="abcd", pos=41}; _ = check(&c); print_u(c.pos) }
"""
        elif mode == "with_self":
            code = """struct Cursor: src str, pos uint
Cursor.next() uint:
 with self
 pos += 1
 pos
check(p const *Cursor) uint: p.next()
main() uses io { c = Cursor{src="abcd", pos=41}; _ = check(&c); print_u(c.pos) }
"""
        else:
            code = """struct Cursor: src str, pos uint
Cursor.next() uint:
 cb Fn() void = || { self.pos += 1 }
 cb()
 self.pos
check(p const *Cursor) uint: p.next()
main() uses io { c = Cursor{src="abcd", pos=41}; _ = check(&c); print_u(c.pos) }
"""
        return GeneratedCase(seed, "cursor_proj", f"cur_reject_const_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "cur_reject_const_copy_inner_mut":
        mode = rng.choice(["slice", "deref_ptr", "method_chain", "iface", "tuple_ptr", "opt_ptr", "enum_ptr", "const_slice_elem"])
        if mode == "slice":
            code = """struct Cur: data []uint, pos uint
Cur.next() uint { c = Cur{data=self.data, pos=self.pos}; c.data[0] = 99; c.pos }
check(p const *Cur) uint: p.next()
main() uses io { a = [41, 2]; c = Cur{data=a[..], pos=1}; _ = check(&c); print_u(a[0]) }
"""
        elif mode == "deref_ptr":
            code = """struct Cur: p *uint, pos uint
Cur.next() uint { c = *self; *(c.p) = 99; c.pos }
check(p const *Cur) uint: p.next()
main() uses io { x = 41; c = Cur{p=&x, pos=0}; _ = check(&c); print_u(x) }
"""
        elif mode == "method_chain":
            code = """struct Inner: n uint
Inner.inc(): n += 1
struct Cur: inn *Inner, pos uint
Cur.next() uint { c = Cur{inn=self.inn, pos=self.pos}; c.inn.inc(); c.pos }
check(p const *Cur) uint: p.next()
main() uses io { inn = Inner{n=41}; c = Cur{inn=&inn, pos=0}; _ = check(&c); print_u(inn.n) }
"""
        elif mode == "iface":
            code = """struct Inner: n uint
Inner.inc(): n += 1
iface Inc: inc()
struct Cur: inc Inc, pos uint
Cur.next() uint { c = Cur{inc=self.inc, pos=self.pos}; c.inc.inc(); c.pos }
check(p const *Cur) uint: p.next()
main() uses io { inn = Inner{n=41}; c = Cur{inc=&inn, pos=0}; _ = check(&c); print_u(inn.n) }
"""
        elif mode == "tuple_ptr":
            code = """struct Cur: t (*uint, uint), pos uint
Cur.next() uint { c = Cur{t=self.t, pos=self.pos}; *(c.t.0) = 99; c.pos }
check(p const *Cur) uint: p.next()
main() uses io { x = 41; c = Cur{t=(&x, 1), pos=0}; _ = check(&c); print_u(x) }
"""
        elif mode == "opt_ptr":
            code = """struct Cur: p ?*uint, pos uint
Cur.next() uint { c = Cur{p=self.p, pos=self.pos}; if q = c.p: *q = 99; c.pos }
check(p const *Cur) uint: p.next()
main() uses io { x = 41; c = Cur{p=&x, pos=0}; _ = check(&c); print_u(x) }
"""
        elif mode == "enum_ptr":
            code = """enum Ref: P(*uint)
struct Cur: r Ref, pos uint
Cur.next() uint:
 c = Cur{r=self.r, pos=self.pos}
 match c.r:
  P(q): *q = 99
 c.pos
check(p const *Cur) uint: p.next()
main() uses io { x = 41; c = Cur{r=Ref.P(&x), pos=0}; _ = check(&c); print_u(x) }
"""
        else:
            code = """struct Cur: xs const []uint, pos uint
Cur.next() uint { c = Cur{xs=self.xs, pos=self.pos}; c.xs[0] = 99; c.pos }
check(p const *Cur) uint: p.next()
main() uses io { a = [41, 2]; c = Cur{xs=a, pos=0}; _ = check(&c); print_u(a[0]) }
"""
        return GeneratedCase(seed, "cursor_proj", f"cur_reject_copy_inner_{mode}", code, "const", {"want": 41}, expect_accept=False)

    # cur_reject_const_ptr_direct_closure_mut (direct Fn call on const *Cur)
    code = """struct Cur: cb Fn() void, pos uint
check(p const *Cur): p.cb()
main() uses io:
 x = 41
 c = Cur{cb=|| { x = 99 }, pos=0}
 check(&c)
 print_u(x)
"""
    return GeneratedCase(seed, "cursor_proj", "cur_reject_const_ptr_fn_call", code, "const", {"want": 41}, expect_accept=False)


# =============================================================================
# Wave 4 Generators (slice_split, ptr_offset_alias, num_cmp_exact, ownership_query)
# =============================================================================

def _gen_slice_split(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    variants = [
        # Must ACCEPT (15 templates)
        "sp_accept_named_split_mut_read_both",
        "sp_accept_2arg_direct_and_named",
        "sp_accept_const_and_mut_pair",
        "sp_accept_empty_and_boundary",
        "sp_accept_reslice_lo_split",
        "sp_accept_param_array_vec",
        "sp_accept_nonconflicting_mut_read_both",
        "sp_accept_deferred_reuse",
        "sp_accept_correlated_branch_join",
        "sp_accept_correlated_loop_join",
        "sp_accept_nested_const_reborrow",
        "sp_accept_branch_scope_reborrow",
        "sp_accept_correlated_multiarg_method",
        "sp_accept_correlated_loop_method",
        "sp_accept_correlated_deferred_method",
        # Must REJECT (13 templates)
        "sp_reject_mut_pivot_direct",
        "sp_reject_mut_pivot_branch_loop",
        "sp_reject_mut_pivot_closure",
        "sp_reject_overlapping_bounds",
        "sp_reject_base_rebind_or_mut",
        "sp_reject_vec_grow_invalidate",
        "sp_reject_nonscalar_elems",
        "sp_reject_indirect_wrapper_or_closure",
        "sp_reject_retain_or_escape",
        "sp_reject_global_pivot",
        "sp_reject_const_overlap",
        "sp_reject_correlated_partial_join",
        "sp_reject_correlated_reslice",
        # Differential Parity Probe (1 template)
        "sp_parity_default_arg_3rd",
    ]
    variant = _pick_variant(variants, slot, 14)
    spray_n = rng.choice([16, 32])
    reserve_n = rng.choice([32768, 65536])

    if variant == "sp_accept_named_split_mut_read_both":
        mode = rng.choice(["uint_open", "uint_len", "bytes_open", "bytes_len"])
        m = rng.choice([1, 2, 3])
        if mode == "uint_open":
            code = f"""main() uses io:
 a = [1, 2, 3, 4, 5, 6]
 m = {m}
 lo = a[..m]
 hi = a[m..]
 lo[0] = 11
 hi[0] = 22
 print_u(lo[0] + hi[0])
"""
            want = 33
        elif mode == "uint_len":
            code = f"""main() uses io:
 a = [1, 2, 3, 4, 5, 6]
 m = {m}
 lo = a[0..m]
 hi = a[m..a.len]
 lo[0] = 14
 hi[0] = 27
 print_u(lo[0] + hi[0])
"""
            want = 41
        elif mode == "bytes_open":
            code = f"""main() uses io:
 a byte[6] = [1, 2, 3, 4, 5, 6]
 m = {m}
 lo = a[..m]
 hi = a[m..]
 lo[0] = 17
 hi[0] = 29
 print_u(lo[0] as uint + hi[0] as uint)
"""
            want = 46
        else:
            code = f"""main() uses io:
 a byte[6] = [1, 2, 3, 4, 5, 6]
 m = {m}
 lo = a[..m]
 hi = a[m..a.len]
 lo[0] = 19
 hi[0] = 31
 print_u(lo[0] as uint + hi[0] as uint)
"""
            want = 50
        return GeneratedCase(seed, "slice_split", f"sp_accept_named_{mode}", code, "value", {"want": want}, expect_accept=True, check_c11=True)

    if variant == "sp_accept_2arg_direct_and_named":
        mode = rng.choice(["direct", "named", "reversed", "mixed", "named_args"])
        m = rng.choice([2, 3])
        if mode == "direct":
            call = "f(a[..m], a[m..])\n print_u(a[0] + a[m])"
            want = 30
        elif mode == "named":
            call = "lo = a[..m]\n hi = a[m..]\n f(lo, hi)\n print_u(lo[0] + hi[0])"
            want = 30
        elif mode == "reversed":
            call = "lo = a[..m]\n hi = a[m..]\n f(hi, lo)\n print_u(lo[0] + hi[0])"
            want = 30
        elif mode == "mixed":
            call = "lo = a[..m]\n f(lo, a[m..])\n print_u(lo[0] + a[m])"
            want = 30
        else:
            call = "lo = a[..m]\n hi = a[m..]\n f(y=hi, x=lo)\n print_u(lo[0] + hi[0])"
            want = 30
        code = f"""f(x, y []uint) {{ x[0] = 10; y[0] = 20 }}
main() uses io:
 a = [1, 2, 3, 4, 5, 6]
 m = {m}
 {call}
"""
        return GeneratedCase(seed, "slice_split", f"sp_accept_2arg_{mode}", code, "value", {"want": want}, expect_accept=True, check_c11=True)

    if variant == "sp_accept_const_and_mut_pair":
        mode = rng.choice(["mut_and_const", "const_bounds_3arg"])
        if mode == "mut_and_const":
            code = """pair(x []uint, y const []uint): x[0] += y[0]
main() uses io:
 a = [1, 2, 3, 4, 5, 6]
 m = 3
 lo = a[..m]
 hi const []uint = a[m..]
 pair(lo, hi)
 lo[0] += 10
 print_u(lo[0] + hi[0])
"""
            want = 19
        else:
            code = """const MID = 2
three(x, y []uint, k uint) { x[0] = k; y[0] = k + 5 }
main() uses io:
 a = [1, 2, 3, 4]
 three(a[..MID], a[MID..], 10)
 print_u(a[0] + a[2])
"""
            want = 25
        return GeneratedCase(seed, "slice_split", f"sp_accept_{mode}", code, "value", {"want": want}, expect_accept=True, check_c11=True)

    if variant == "sp_accept_empty_and_boundary":
        mode = rng.choice(["m_zero", "m_end", "interior_empty", "defer_split"])
        if mode == "m_zero":
            code = """write(x, y []uint):
 if x.len > 0: x[0] = 7
 if y.len > 0: y[0] = 42
main() uses io:
 a = [1, 2, 3, 4]
 m = 0
 lo = a[..m]
 hi = a[m..]
 write(lo, hi)
 hi[1] = 10
 print_u(lo.len + hi[0] + hi[1])
"""
            want = 52
        elif mode == "m_end":
            code = """write(x, y []uint):
 if x.len > 0: x[0] = 55
 if y.len > 0: y[0] = 9
main() uses io:
 a = [1, 2, 3, 4]
 m = a.len
 lo = a[..m]
 hi = a[m..]
 write(lo, hi)
 lo[1] = 5
 print_u(lo[0] + lo[1] + hi.len)
"""
            want = 60
        elif mode == "interior_empty":
            code = """write(x, y []uint):
 if x.len > 0: x[0] = 1
 if y.len > 0: y[0] = 77
main() uses io:
 a = [1, 2, 3, 4]
 m = 2
 mid = a[m..m]
 all = a[..]
 write(mid, all)
 all[1] = 3
 print_u(all[0] + all[1] + mid.len)
"""
            want = 80
        else:
            code = """write(x, y []uint) { x[0] = 13; y[0] = 29 }
deferred(s []uint, m uint):
 lo = s[..m]
 hi = s[m..]
 defer write(lo, hi)
main() uses io:
 a = [1, 2, 3, 4]
 deferred(a, 2)
 print_u(a[0] + a[2])
"""
            want = 42
        return GeneratedCase(seed, "slice_split", f"sp_accept_boundary_{mode}", code, "value", {"want": want}, expect_accept=True, check_c11=True)

    if variant == "sp_accept_reslice_lo_split":
        code = """f(x, y []uint) { x[0] = 11; y[0] = 22 }
main() uses io:
 a = [1, 2, 3, 4, 5, 6]
 m = 4
 lo = a[..m]
 k = 2
 lo1 = lo[..k]
 lo2 = lo[k..]
 f(lo1, lo2)
 lo1[1] = 33
 lo2[1] = 44
 print_u(lo1[0] + lo1[1] + lo2[0] + lo2[1])
"""
        return GeneratedCase(seed, "slice_split", "sp_accept_reslice_lo", code, "value", {"want": 110}, expect_accept=True, check_c11=True)

    if variant == "sp_accept_param_array_vec":
        mode = rng.choice(["param", "array", "vec"])
        if mode == "param":
            code = """swap_add(x, y []uint) { t = x[0]; x[0] = y[0] + 10; y[0] = t + 20 }
run(a []uint, m uint) uint:
 lo = a[..m]
 hi = a[m..a.len]
 swap_add(lo, hi)
 lo[0] + hi[0]
main() uses io:
 a = [1, 2, 3, 4, 5, 6]
 print_u(run(a, 3))
"""
            return GeneratedCase(seed, "slice_split", "sp_accept_param", code, "value", {"want": 35}, expect_accept=True, check_c11=True)
        if mode == "array":
            code = """f(x, y []uint) { x[0] += 10; y[0] += 20 }
main() uses io:
 a uint[6] = [1, 2, 3, 4, 5, 6]
 m = 3
 lo = a[..m]
 hi = a[m..a.len]
 f(lo, hi)
 print_u(lo[0] + hi[0])
"""
            return GeneratedCase(seed, "slice_split", "sp_accept_array", code, "value", {"want": 35}, expect_accept=True, check_c11=True)
        code = """import std/vec
f(x, y []uint) { x[0] += 10; y[0] += 20 }
main() uses alloc io:
 use v = vec.new<uint>()
 for i..6: v.push(i + 1)
 s = v.as_slice()
 m = 3
 lo = s[..m]
 hi = s[m..]
 f(lo, hi)
 lo[1] = 100
 hi[1] = 200
 print_u(lo[0] + lo[1] + hi[0] + hi[1])
"""
        return GeneratedCase(seed, "slice_split", "sp_accept_vec", code, "value", {"want": 335}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "sp_accept_nonconflicting_mut_read_both":
        mode = rng.choice(["unrelated_local", "helper_one_half", "loop_splits"])
        if mode == "unrelated_local":
            code = """main() uses io:
 a = [1, 2, 3, 4]
 other = 5
 m = 2
 lo = a[..m]
 hi = a[m..]
 lo[0] = 10
 hi[0] = 20
 other = 99
 print_u(lo[0] + hi[0] + other)
"""
            want = 129
        elif mode == "helper_one_half":
            code = """bump(x []uint): x[0] = 77
main() uses io:
 a = [1, 2, 3, 4]
 m = 2
 lo = a[..m]
 hi = a[m..]
 bump(lo)
 print_u(lo[0] + hi[0])
"""
            want = 80
        else:
            code = """f(x, y []uint):
 if x.len > 0: x[0] += 1
 if y.len > 0: y[0] += 2
main() uses io:
 a = [1, 2, 3, 4]
 for m in [0, 1, 2, 4]:
  lo = a[..m]
  hi = a[m..]
  f(lo, hi)
 print_u(a[0] + a[1] + a[2] + a[3])
"""
            # Each side is nonempty at three of the four split points.
            want = sum((1, 2, 3, 4)) + 3 * 1 + 3 * 2
        return GeneratedCase(seed, "slice_split", f"sp_accept_nonconflict_{mode}", code, "value", {"want": want}, expect_accept=True, check_c11=True)

    if variant == "sp_accept_deferred_reuse":
        code = """write(x, y bytes) { x[0] = y[0] + 1 }
main() uses io:
 a byte[4] = [1, 2, 3, 4]
 m = 2
 lo = a[..m]
 if m == 2:
  hi = a[m..]
  write(hi, lo)
  write(lo, hi)
  print_u(lo[0] as uint + hi[0] as uint)
"""
        return GeneratedCase(seed, "slice_split", "sp_accept_reuse", code, "value", {"want": 5}, expect_accept=True, check_c11=True)

    if variant == "sp_accept_correlated_branch_join":
        code = """mix(dst []uint, src const []uint): dst[0] += src[0]
run(a, b []uint, m uint, c bool) uint:
 left = a[..m]
 right = a[m..]
 if c { left = b[..m]; right = b[m..] }
 mix(left, right)
 left[0] + right[0]
main() uses io:
 a = [1, 2, 3, 4]
 b = [5, 6, 7, 8]
 print_u(run(a, b, 2, false) + run(a, b, 2, true))
"""
        return GeneratedCase(seed, "slice_split", "sp_accept_correlated_branch_join", code, "value", {"want": 26}, expect_accept=True, check_c11=True)

    if variant == "sp_accept_correlated_loop_join":
        code = """mix(dst []uint, src const []uint): dst[0] += src[0]
run(a, b []uint, m uint, c bool, k uint) uint:
 left = a[..m]
 right = a[m..]
 for i..k:
  if c { left = b[..m]; right = b[m..] }
 mix(left, right)
 left[0] + right[0]
main() uses io:
 a = [1, 2, 3, 4]
 b = [5, 6, 7, 8]
 print_u(run(a, b, 2, false, 0) + run(a, b, 2, true, 1))
"""
        return GeneratedCase(seed, "slice_split", "sp_accept_correlated_loop_join", code, "value", {"want": 26}, expect_accept=True, check_c11=True)

    if variant == "sp_accept_nested_const_reborrow":
        code = """mix(dst []uint, src const []uint): dst[0] += src[0]
run(a []uint, m uint) uint:
 left = a[..m]
 right const []uint = a[m..]
 tail const []uint = right[..]
 deep const []uint = tail[..]
 mix(left, deep)
 left[0] + deep[0]
main() uses io:
 a = [1, 2, 3, 4]
 print_u(run(a, 2))
"""
        return GeneratedCase(seed, "slice_split", "sp_accept_nested_const_reborrow", code, "value", {"want": 7}, expect_accept=True, check_c11=True)

    if variant == "sp_accept_branch_scope_reborrow":
        code = """mix(dst []uint, src const []uint): dst[0] += src[0]
run(a, b []uint, m uint, c bool) uint:
 left = a[..m]
 right = a[m..]
 if c {
  left = b[..m]
  temp = b[m..]
  right = temp[..]
 }
 mix(left, right)
 left[0] + right[0]
main() uses io:
 a = [1, 2, 3, 4]
 b = [5, 6, 7, 8]
 print_u(run(a, b, 2, false) + run(a, b, 2, true))
"""
        return GeneratedCase(seed, "slice_split", "sp_accept_branch_scope_reborrow", code, "value", {"want": 26}, expect_accept=True, check_c11=True)

    if variant == "sp_accept_correlated_multiarg_method":
        code = """struct Mixer: n uint
Mixer.mix(dst []uint, src const []uint, k uint):
 n++
 dst[0] += src[k] + n
run(a, b []uint, m uint, c bool) uint:
 left = a[..m]
 right = a[m..]
 if c { left = b[..m]; right = b[m..] }
 mixer = Mixer{}
 mixer.mix(dst=left, k=0, src=right)
 left[0] + right[0]
main() uses io:
 a = [1, 2, 3, 4]
 b = [5, 6, 7, 8]
 print_u(run(a, b, 2, false) + run(a, b, 2, true))
"""
        return GeneratedCase(seed, "slice_split", "sp_accept_correlated_multiarg_method", code, "value", {"want": 28}, expect_accept=True, check_c11=True)

    if variant == "sp_accept_correlated_loop_method":
        code = """struct Mixer: n uint
Mixer.mix(dst []uint, src const []uint):
 n++
 dst[0] += src[0]
run(a, b []uint, m uint, c bool, k uint) uint:
 left = a[..m]
 right = a[m..]
 for i..k:
  if c { left = b[..m]; right = b[m..] }
 mixer = Mixer{}
 mixer.mix(left, right)
 left[0] + right[0]
main() uses io:
 a = [1, 2, 3, 4]
 b = [5, 6, 7, 8]
 print_u(run(a, b, 2, false, 0) + run(a, b, 2, true, 1))
"""
        return GeneratedCase(seed, "slice_split", "sp_accept_correlated_loop_method", code, "value", {"want": 26}, expect_accept=True, check_c11=True)

    if variant == "sp_accept_correlated_deferred_method":
        code = """struct Mixer: n uint
Mixer.mix(dst []uint, src const []uint):
 n++
 dst[0] += src[0]
run(a, b []uint, m uint, c bool):
 left = a[..m]
 right = a[m..]
 if c { left = b[..m]; right = b[m..] }
 mixer = Mixer{}
 defer mixer.mix(left, right)
main() uses io:
 a = [1, 2, 3, 4]
 b = [5, 6, 7, 8]
 run(a, b, 2, false)
 run(a, b, 2, true)
 print_u(a[0] + a[2] + b[0] + b[2])
"""
        return GeneratedCase(seed, "slice_split", "sp_accept_correlated_deferred_method", code, "value", {"want": 26}, expect_accept=True, check_c11=True)

    if variant == "sp_reject_correlated_partial_join":
        code = """write(dst []uint, src const []uint):
 dst[0] = 41
 dst[0] += src[0]
run(a, b []uint, m uint, c bool):
 left = a[..m]
 right = a[m..]
 if c: left = b[..m]
 write(left, right)
main() uses io:
 a = [1, 2, 3, 4]
 b = [5, 6, 7, 8]
 run(a, b, 2, true)
 print_u(a[0])
"""
        return GeneratedCase(seed, "slice_split", "sp_reject_correlated_partial_join", code, "const", {"want": 41}, expect_accept=False)

    if variant == "sp_reject_correlated_reslice":
        code = """write(dst []uint, src const []uint):
 dst[0] = 41
 dst[0] += src[0]
run(a, b []uint, m uint, c bool):
 left = a[..m]
 right = a[m..]
 if c { left = b[..m]; right = b[m..] }
 write(left, right[..])
main() uses io:
 a = [1, 2, 3, 4]
 b = [5, 6, 7, 8]
 run(a, b, 2, true)
 print_u(a[0])
"""
        return GeneratedCase(seed, "slice_split", "sp_reject_correlated_reslice", code, "const", {"want": 41}, expect_accept=False)

    # --- Must REJECT (13 templates) ---
    if variant == "sp_reject_mut_pivot_direct":
        mode = rng.choice(["set_zero", "add_assign", "sub_assign", "dec", "addr_bump", "rebind_other", "unpack"])
        if mode == "set_zero":
            mut = "m = 0"
        elif mode == "add_assign":
            mut = "m += 1"
        elif mode == "sub_assign":
            mut = "m -= 1"
        elif mode == "dec":
            mut = "m--"
        elif mode == "addr_bump":
            mut = "bump(&m)"
        elif mode == "rebind_other":
            mut = "other = 0\n m = other"
        else:
            mut = "m, k = pair()\n _ = k"
        hdr = "bump(p *uint): *p = 0\n" if mode == "addr_bump" else ("pair() (uint, uint): (0, 1)\n" if mode == "unpack" else "")
        code = f"""{hdr}f(x, y []uint) uint {{ x[0] = 41; y[0] = 99; x[0] }}
main() uses io:
 a = [1, 2, 3, 4]
 m = 2
 lo = a[..m]
 {mut}
 hi = a[m..]
 print_u(f(lo, hi))
"""
        return GeneratedCase(seed, "slice_split", f"sp_reject_pivot_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "sp_reject_mut_pivot_branch_loop":
        mode = rng.choice(["if_branch", "match_branch", "for_loop", "defer_pivot"])
        if mode == "if_branch":
            code = """f(x, y []uint) uint { x[0] = 41; y[0] = 99; x[0] }
run(a []uint, m uint, c bool) uint:
 lo = a[..m]
 if c { m = 0 }
 hi = a[m..]
 f(lo, hi)
main() uses io:
 a = [1, 2, 3, 4]
 print_u(run(a, 2, true))
"""
        elif mode == "match_branch":
            code = """f(x, y []uint) uint { x[0] = 41; y[0] = 99; x[0] }
run(a []uint, m, k uint) uint:
 lo = a[..m]
 match k:
  1: m = 0
  _: _ = 0
 hi = a[m..]
 f(lo, hi)
main() uses io:
 a = [1, 2, 3, 4]
 print_u(run(a, 2, 1))
"""
        elif mode == "for_loop":
            code = """f(x, y []uint) uint { x[0] = 41; y[0] = 99; x[0] }
run(a []uint, m uint) uint:
 lo = a[..m]
 r = 41
 for _..2:
  hi = a[m..]
  r = f(lo, hi)
  m = 0
 r
main() uses io:
 a = [1, 2, 3, 4]
 print_u(run(a, 2))
"""
        else:
            code = """f(x, y []uint) { x[0] = 41; y[0] = 99 }
run(a []uint, m uint):
 lo = a[..m]
 defer f(lo, a[m..])
 m = 0
main() uses io:
 a = [1, 2, 3, 4]
 run(a, 2)
 print_u(a[0])
"""
        return GeneratedCase(seed, "slice_split", f"sp_reject_pivot_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "sp_reject_mut_pivot_closure":
        mode = rng.choice(["const_slice_viol", "two_arg_alias", "hof_closure", "closure_before_lo", "defer_closure"])
        if mode == "const_slice_viol":
            code = """main() uses io:
 a = [41, 2, 3, 4]
 m = 2
 lo = a[..m]
 c Fn() void = || { m = 0 }
 c()
 hi const []uint = a[m..]
 lo[0] = 99
 print_u(hi[0])
"""
        elif mode == "two_arg_alias":
            code = """f(x, y []uint) uint { x[0] = 41; y[0] = 99; x[0] }
main() uses io:
 a = [1, 2, 3, 4]
 m = 2
 lo = a[..m]
 c Fn() void = || { m = 0 }
 c()
 hi = a[m..]
 print_u(f(lo, hi))
"""
        elif mode == "hof_closure":
            code = """run_cb(cb Fn() void): cb()
f(x, y []uint) uint { x[0] = 41; y[0] = 99; x[0] }
main() uses io:
 a = [1, 2, 3, 4]
 m = 2
 lo = a[..m]
 run_cb(|| { m = 0 })
 hi = a[m..]
 print_u(f(lo, hi))
"""
        elif mode == "closure_before_lo":
            code = """f(x, y []uint) uint { x[0] = 41; y[0] = 99; x[0] }
main() uses io:
 a = [1, 2, 3, 4]
 m = 2
 c Fn() void = || { m = 0 }
 lo = a[..m]
 c()
 hi = a[m..]
 print_u(f(lo, hi))
"""
        else:
            code = """f(x, y []uint) { x[0] = 41; y[0] = 99 }
run(a []uint, m uint):
 lo = a[..m]
 c Fn() void = || { m = 0 }
 defer f(lo, a[m..])
 c()
main() uses io:
 a = [1, 2, 3, 4]
 run(a, 2)
 print_u(a[0])
"""
        return GeneratedCase(seed, "slice_split", f"sp_reject_pivot_closure_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "sp_reject_overlapping_bounds":
        mode = rng.choice(["plus_one", "minus_one", "same_lo", "same_hi", "distinct_var", "full_len"])
        if mode == "plus_one":
            body = "lo = a[..m + 1]\n hi = a[m..]\n f(lo, hi)"
        elif mode == "minus_one":
            body = "lo = a[..m]\n hi = a[m - 1..]\n f(lo, hi)"
        elif mode == "same_lo":
            body = "lo = a[0..m]\n hi = a[0..m]\n f(lo, hi)"
        elif mode == "same_hi":
            body = "lo = a[m..]\n hi = a[m..]\n f(lo, hi)"
        elif mode == "distinct_var":
            body = "k = 3\n lo = a[..k]\n hi = a[m..]\n f(lo, hi)"
        else:
            body = "lo = a[..a.len]\n hi = a[m..a.len]\n f(lo, hi)"
        code = f"""f(x, y []uint) uint {{ x[0] = 41; y[0] = 99; x[0] }}
main() uses io:
 a = [1, 2, 3, 4]
 m = 2
 {body}
 print_u(a[0])
"""
        return GeneratedCase(seed, "slice_split", f"sp_reject_overlap_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "sp_reject_base_rebind_or_mut":
        mode = rng.choice(["rebind_base", "offset_base", "direct_a_write", "full_slice_stale"])
        if mode == "rebind_base":
            code = """f(x, y []uint) uint { x[0] = 41; y[0] = 99; x[0] }
run(a []uint, m uint) uint:
 s = a[1..]
 lo = s[..m]
 s = a
 hi = s[m..]
 f(lo, hi)
main() uses io:
 a = [1, 2, 3, 4, 5]
 print_u(run(a, 1))
"""
        elif mode == "offset_base":
            code = """f(x, y []uint) uint { x[0] = 41; y[0] = 99; x[0] }
main() uses io:
 a = [1, 2, 3, 4, 5]
 s = a[1..]
 m = 2
 lo = s[..m]
 hi = a[m..]
 print_u(f(lo, hi))
"""
        elif mode == "direct_a_write":
            code = """main() uses io:
 a = [1, 2, 41, 4]
 m = 2
 lo = a[..m]
 hi = a[m..]
 lo[0] = 10
 a[2] = 99
 print_u(hi[0])
"""
        else:
            code = """main() uses io:
 a = [41, 2, 3, 4]
 m = 2
 lo = a[..m]
 hi = a[m..]
 full = a[..]
 lo[0] = 99
 _ = hi.len
 print_u(full[0])
"""
        return GeneratedCase(seed, "slice_split", f"sp_reject_base_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "sp_reject_vec_grow_invalidate":
        code = f"""import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 s = v.as_slice()
 m = 4
 lo = s[..m]
 hi = s[m..]
 lo[0] = 65
 v.reserve({reserve_n})
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(hi[0])
"""
        return GeneratedCase(seed, "slice_split", "sp_reject_vec_grow", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "sp_reject_nonscalar_elems":
        mode = rng.choice(["ptr_elem", "buf_elem", "leaf_elem", "box_ptr_elem", "box_slice_elem"])
        if mode == "ptr_elem":
            code = """f(x, y []*uint) { *(x[0]) = 41; *(y[0]) = 99 }
main() uses io:
 v = 1
 a = [&v, &v, &v, &v]
 m = 2
 lo = a[..m]
 hi = a[m..]
 f(lo, hi)
 print_u(v)
"""
        elif mode == "buf_elem":
            code = f"""import std/str
f(x, y []str.Buf) uses alloc {{ x[0].reserve({reserve_n}); y[0].reserve({reserve_n}) }}
main() uses alloc io:
 use a = [str.repeat("A", 4), str.repeat("B", 4), str.repeat("C", 4), str.repeat("D", 4)]
 m = 2
 lo = a[..m]
 hi = a[m..]
 f(lo, hi)
 print_u(a[0].len)
"""
            return GeneratedCase(seed, "slice_split", "sp_reject_nonscalar_buf", code, "value", {"want": 4}, expect_accept=False)
        elif mode == "leaf_elem":
            code = """struct Leaf: tag uint
Leaf.close() uses io { print_u(tag) }
f(x, y []Leaf) { x[0].tag = 10; y[0].tag = 20 }
main() uses io:
 a = [Leaf{1}, Leaf{2}, Leaf{3}, Leaf{4}]
 m = 2
 lo = a[..m]
 hi = a[m..]
 f(lo, hi)
"""
            return GeneratedCase(seed, "slice_split", "sp_reject_nonscalar_leaf", code, "drops", {"tags": [10, 2, 20, 4]}, expect_accept=False)
        elif mode == "box_ptr_elem":
            code = """struct Box: p *uint
f(x, y []Box) { *(x[0].p) = 41; *(y[0].p) = 99 }
main() uses io:
 v = 1
 a = [Box{p=&v}, Box{p=&v}, Box{p=&v}, Box{p=&v}]
 m = 2
 lo = a[..m]
 hi = a[m..]
 f(lo, hi)
 print_u(v)
"""
        else:
            code = """struct Box: s []uint
f(x, y []Box) { x[0].s[0] = 41; y[0].s[0] = 99 }
main() uses io:
 backing = [1, 2]
 a = [Box{s=backing[..]}, Box{s=backing[..]}, Box{s=backing[..]}, Box{s=backing[..]}]
 m = 2
 lo = a[..m]
 hi = a[m..]
 f(lo, hi)
 print_u(backing[0])
"""
        return GeneratedCase(seed, "slice_split", f"sp_reject_nonscalar_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "sp_reject_indirect_wrapper_or_closure":
        mode = rng.choice(["struct_hold", "tuple_hold", "opt_hold", "closure_cap", "ptr_rebind_hi"])
        if mode == "struct_hold":
            code = """struct Hold: s []uint
main() uses io:
 a = [41, 2, 3, 4]
 m = 2
 lo = a[..m]
 h = Hold{s=lo}
 hi = a[m..]
 hi[0] = 99
 print_u(h.s[0])
"""
        elif mode == "tuple_hold":
            code = """main() uses io:
 a = [41, 2, 3, 4]
 m = 2
 lo = a[..m]
 t = (lo, 1)
 a[0] = 99
 print_u(t.0[0])
"""
        elif mode == "opt_hold":
            code = """main() uses io:
 a = [41, 2, 3, 4]
 m = 2
 lo = a[..m]
 o ?[]uint = lo
 a[0] = 99
 if s = o: print_u(s[0])
"""
        elif mode == "closure_cap":
            code = """main() uses io:
 a = [41, 2, 3, 4]
 m = 2
 lo = a[..m]
 hi = a[m..]
 cb Fn() uint = || lo[0]
 a[0] = 99
 _ = hi.len
 print_u(cb())
"""
        else:
            code = """f(x, y []uint) uint { x[0] = 41; y[0] = 99; x[0] }
main() uses io:
 a = [1, 2, 3, 4]
 m = 2
 lo = a[..m]
 hi = a[m..]
 p = &hi
 *p = lo
 print_u(f(lo, hi))
"""
        return GeneratedCase(seed, "slice_split", f"sp_reject_indirect_{mode}", code, "const", {"want": 41}, expect_accept=False)

    if variant == "sp_reject_retain_or_escape":
        mode = rng.choice(["retain_return", "retain_out_param", "return_local_arr", "return_local_vec"])
        if mode == "retain_return":
            code = """keep(x, y []uint) []uint { x[0] = 41; y[0] = 99; x }
main() uses io:
 a = [1, 2, 3, 4]
 m = 2
 lo = a[..m]
 hi = a[m..]
 r = keep(lo, hi)
 print_u(r[0])
"""
            return GeneratedCase(seed, "slice_split", "sp_reject_retain_return", code, "const", {"want": 41}, expect_accept=False)
        if mode == "retain_out_param":
            code = """struct Slot: s []uint
save(dst *Slot, x, y []uint) { dst.s = x; y[0] = 99 }
main() uses io:
 a = [41, 2, 3, 4]
 sl = Slot{s=a[..0]}
 m = 2
 lo = a[..m]
 hi = a[m..]
 save(&sl, lo, hi)
 print_u(sl.s[0])
"""
            return GeneratedCase(seed, "slice_split", "sp_reject_retain_out", code, "const", {"want": 41}, expect_accept=False)
        if mode == "return_local_arr":
            code = """mk() []uint:
 a = [0x12345678, 2, 3, 4]
 m = 2
 lo = a[..m]
 lo
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses io:
 r = mk()
 _ = clobber()
 print_u(r[0])
"""
            return GeneratedCase(seed, "slice_split", "sp_reject_ret_local_arr", code, "stack", {"want": 0x12345678, "poison": 0xdeadbeef}, expect_accept=False)
        code = f"""import std/vec
mk() []uint uses alloc:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 s = v.as_slice()
 m = 4
 s[..m]
main() uses alloc io:
 r = mk()
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(r[0])
"""
        return GeneratedCase(seed, "slice_split", "sp_reject_ret_local_vec", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "sp_reject_global_pivot":
        code = """mut gm uint = 2
f(x, y []uint) uint { x[0] = 41; y[0] = 99; x[0] }
clobber() uses state: gm = 0
main() uses state io:
 a = [1, 2, 3, 4]
 lo = a[..gm]
 clobber()
 hi = a[gm..]
 print_u(f(lo, hi))
"""
        return GeneratedCase(seed, "slice_split", "sp_reject_global_pivot", code, "const", {"want": 41}, expect_accept=False)

    if variant == "sp_reject_const_overlap":
        mode = rng.choice(["call_overlap", "direct_write"])
        if mode == "call_overlap":
            code = """mix(x []uint, y const []uint) uint { x[0] = 99; y[0] }
main() uses io:
 a = [41, 2, 3, 4]
 m = 2
 lo = a[..m]
 hi const []uint = a[..m]
 print_u(mix(lo, hi))
"""
        else:
            code = """main() uses io:
 a = [41, 2, 3, 4]
 m = 2
 lo = a[..m]
 hi const []uint = a[..m]
 lo[0] = 99
 print_u(hi[0])
"""
        return GeneratedCase(seed, "slice_split", f"sp_reject_const_{mode}", code, "const", {"want": 41}, expect_accept=False)

    # sp_parity_default_arg_3rd: Stage 0 vs Selfhost parity probe on default 3rd arg
    mode = rng.choice(["named", "direct"])
    if mode == "named":
        body = "lo = a[..m]\n hi = a[m..]\n f(lo, hi)"
    else:
        body = "f(a[..m], a[m..])"
    code = f"""f(x, y []uint, k uint = 10) {{ x[0] = k; y[0] = k + 5 }}
main() uses io:
 a = [1, 2, 3, 4]
 m = 2
 {body}
 print_u(a[0] + a[2])
"""
    return GeneratedCase(seed, "slice_split", f"sp_parity_default_3rd_{mode}", code, "value", {"want": 25}, expect_accept=None, check_c11=True)


def _gen_ptr_offset_alias(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    variants = [
        # Must ACCEPT (5 templates)
        "po_accept_buf_trust_offset",
        "po_accept_arr_mem_offset",
        "po_accept_vec_elem_offset",
        "po_accept_loop_offset_writes",
        "po_accept_nll_then_grow",
        # Must REJECT (9 templates)
        "po_reject_grow_then_offset_write",
        "po_reject_close_then_offset_write",
        "po_reject_str_view_with_offset_write",
        "po_reject_grow_in_offset_expr",
        "po_reject_owning_elem_offset",
        "po_reject_return_local_offset",
        "po_reject_aliased_buf_and_offset",
        "po_reject_const_ptr_or_no_mem",
        "po_reject_copied_offset_after_grow",
    ]
    variant = _pick_variant(variants, slot, 15)
    spray_n = rng.choice([16, 32])
    reserve_n = rng.choice([32768, 65536])

    if variant == "po_accept_buf_trust_offset":
        n = rng.choice([1, 2])
        code = f"""import std/str
put(p *byte) uses mem: *p = 'Q'
main() uses alloc io:
 use b = str.repeat("x", 5)
 p0 = 0
 trust:
  p = b.ptr
  put(p + {n})
  p[0] = '!'
  p0 = p[0] as uint
  q = p + 4
  put(q - 1)
  q[0] = '.'
  _ = q[0]
 s = b.as_str()
 print_u(p0 + s[{n}] as uint + s[3] as uint + s[4] as uint)
"""
        want = ord('!') + ord('Q') + ord('Q') + ord('.')
        return GeneratedCase(seed, "ptr_offset_alias", f"po_accept_buf_n{n}", code, "value", {"want": want}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "po_accept_arr_mem_offset":
        mode = rng.choice(["byte", "uint", "f64_bool"])
        if mode == "byte":
            code = """put(p *byte) uses mem: *p = 'Z'
main() uses mem io:
 a byte[5] = [65, 66, 67, 68, 69]
 p = &a[0]
 put(p + 2)
 p[0] = '!'
 first = *p as uint
 q = p + 4
 put(q - 1)
 last = *q as uint
 print_u(first + a[2] as uint + a[3] as uint + last)
"""
            want = ord('!') + ord('Z') + ord('Z') + 69
        elif mode == "uint":
            code = """put(p *uint) uses mem: *p = 42
main() uses mem io:
 a = [1, 2, 3, 4, 5]
 p = &a[0]
 put(p + 16)
 p[0] = 10
 first = *p
 q = p + 32
 put(q - 8)
 last = *q
 print_u(first + a[2] + a[3] + last)
"""
            want = 10 + 42 + 42 + 5
        else:
            code = """put_f(p *f64) uses mem: *p = 2.5
put_b(p *bool) uses mem: *p = true
main() uses mem io:
 fs = [1.0, 2.0, 3.0]
 bs = [false, false, false]
 pf = &fs[0]
 pb = &bs[0]
 put_f(pf + 8)
 put_b(pb + 2)
 print_u(if *pf == 1.0 && fs[1] == 2.5 && !(*pb) && bs[2]: 1 else: 0)
"""
            want = 1
        return GeneratedCase(seed, "ptr_offset_alias", f"po_accept_arr_{mode}", code, "value", {"want": want}, expect_accept=True, check_c11=True)

    if variant == "po_accept_vec_elem_offset":
        code = """import std/vec
put(p *uint) uses mem: *p = 77
main() uses alloc mem io:
 use v = vec.new<uint>()
 for i..5: v.push(i + 1)
 p = &v[0]
 put(p + 16)
 p[0] = 11
 print_u(*p + v[2] + v[4])
"""
        return GeneratedCase(seed, "ptr_offset_alias", "po_accept_vec_offset", code, "value", {"want": 93}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "po_accept_loop_offset_writes":
        code = """import std/str
put(p *byte, c byte) uses mem: *p = c
main() uses alloc io:
 use b = str.repeat("a", 6)
 trust:
  p = b.ptr
  for i..6: put(p + i, (65 + i) as byte)
  _ = p[0]
 s = b.as_str()
 print_u(s[0] as uint + s[5] as uint)
"""
        return GeneratedCase(seed, "ptr_offset_alias", "po_accept_loop_offset", code, "value", {"want": 65 + 70}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "po_accept_nll_then_grow":
        code = f"""import std/str
put(p *byte) uses mem: *p = 'Q'
main() uses alloc io:
 use b = str.repeat("x", 6)
 trust:
  p = b.ptr
  put(p + 2)
  p[0] = '!'
 b.reserve({reserve_n})
 b.push("tail")
 s = b.as_str()
 print_u(s[0] as uint + s[2] as uint + s.len)
"""
        return GeneratedCase(seed, "ptr_offset_alias", "po_accept_nll_grow", code, "value", {"want": ord('!') + ord('Q') + 10}, expect_accept=True, check_c11=True, check_leaks=True)

    # --- Must REJECT (9 templates) ---
    if variant == "po_reject_grow_then_offset_write":
        mode = rng.choice(["push", "reserve", "helper_grow"])
        if mode == "push":
            grow = 'b.push("more_bytes_here_0123456789")'
        elif mode == "reserve":
            grow = f"b.reserve({reserve_n})"
        else:
            grow = "grow(&b)"
        hdr = f"grow(b *str.Buf) uses alloc {{ b.reserve({reserve_n}) }}\n" if mode == "helper_grow" else ""
        code = f"""import std/str
put(p *byte) uses mem: *p = 'Q'
{hdr}main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 trust:
  p = b.ptr
  put(p + 1)
  {grow}
  put(p + 2)
 print_u(b.as_str()[0] as uint)
"""
        return GeneratedCase(seed, "ptr_offset_alias", f"po_reject_grow_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "po_reject_close_then_offset_write":
        mode = rng.choice(["direct_close", "helper_close", "str_after_close"])
        if mode == "direct_close":
            code = f"""import std/str
put(p *byte) uses mem: *p = 'Q'
main() uses alloc io:
 b = str.repeat("AAAA", {spray_n})
 trust:
  p = b.ptr
  b.close()
  put(p + 1)
"""
        elif mode == "helper_close":
            code = f"""import std/str
put(p *byte) uses mem: *p = 'Q'
kill(b *str.Buf) uses alloc: b.close()
main() uses alloc io:
 b = str.repeat("AAAA", {spray_n})
 trust:
  p = b.ptr
  kill(&b)
  put(p + 1)
"""
        else:
            code = f"""import std/str
kill(b *str.Buf) uses alloc: b.close()
main() uses alloc io:
 b = str.repeat("AAAA", {spray_n})
 s = b.as_str()
 kill(&b)
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "ptr_offset_alias", f"po_reject_close_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "po_reject_str_view_with_offset_write":
        mode = rng.choice(["trust", "uses_mem"])
        if mode == "trust":
            code = f"""import std/str
put(p *byte) uses mem: *p = 'Q'
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 s = b.as_str()
 trust:
  p = b.ptr
  put(p + 1)
 print_u(s[0] as uint)
"""
        else:
            code = f"""import std/str
put(p *byte) uses mem: *p = 'Q'
main() uses alloc mem io:
 use b = str.repeat("AAAA", {spray_n})
 s = b.as_str()
 p = b.ptr
 put(p + 1)
 print_u(s[0] as uint)
"""
        return GeneratedCase(seed, "ptr_offset_alias", f"po_reject_str_view_{mode}", code, "const", {"want": 65}, expect_accept=False)

    if variant == "po_reject_grow_in_offset_expr":
        mode = rng.choice(["buf_add_read", "buf_sub_read", "vec_add_read", "buf_add_put_trust"])
        if mode == "buf_add_read":
            code = f"""import std/str
grow(b *str.Buf) uint uses alloc {{ b.reserve({reserve_n}); 0 }}
main() uses alloc mem io:
 use b = str.repeat("AAAA", {spray_n})
 p = b.ptr
 q = p + grow(&b)
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(*q as uint)
"""
            return GeneratedCase(seed, "ptr_offset_alias", "po_reject_rhs_grow_buf_add", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)
        if mode == "buf_sub_read":
            code = f"""import std/str
grow(b *str.Buf) uint uses alloc {{ b.reserve({reserve_n}); 1 }}
main() uses alloc mem io:
 use b = str.repeat("AAAA", {spray_n})
 p = b.ptr
 q = p + 1
 r = q - grow(&b)
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(*r as uint)
"""
            return GeneratedCase(seed, "ptr_offset_alias", "po_reject_rhs_grow_buf_sub", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)
        if mode == "vec_add_read":
            code = f"""import std/vec
grow(v *vec.Vec<uint>) uint uses alloc {{ v.reserve({reserve_n}); 0 }}
main() uses alloc mem io:
 use v = vec.new<uint>()
 for _..{spray_n}: v.push(65)
 p = &v[0]
 q = p + grow(&v)
 use spray = vec.new<uint>()
 for _..{spray_n}: spray.push(90)
 _ = spray.len
 print_u(*q)
"""
            return GeneratedCase(seed, "ptr_offset_alias", "po_reject_rhs_grow_vec_add", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)
        code = f"""import std/str
put(p *byte) uses mem: *p = 'Q'
grow(b *str.Buf) uint uses alloc {{ b.reserve({reserve_n}); 0 }}
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 trust:
  p = b.ptr
  put(p + grow(&b))
 print_u(b.as_str()[0] as uint)
"""
        return GeneratedCase(seed, "ptr_offset_alias", "po_reject_rhs_grow_put_trust", code, "heap", {"want": 81, "poison": 65}, expect_accept=False)

    if variant == "po_reject_owning_elem_offset":
        mode = rng.choice(["vec_buf", "vec_leaf"])
        if mode == "vec_buf":
            code = """import std/str
import std/vec
overwrite(p *str.Buf) uses alloc mem { *p = str.repeat("Z", 8) }
main() uses alloc mem io:
 use v = vec.new<str.Buf>()
 v.push(str.repeat("A", 8))
 v.push(str.repeat("B", 8))
 p = &v[0]
 overwrite(p + 1)
 print_u(p[0].len)
"""
        else:
            code = """import std/vec
struct Leaf: tag uint
Leaf.close() uses io: print_u(tag)
touch(p *Leaf) uses mem: p.tag = 99
main() uses alloc mem io:
 use v = vec.new<Leaf>()
 v.push(Leaf{1})
 v.push(Leaf{2})
 p = &v[0]
 touch(p + 1)
 print_u(p[0].tag)
"""
        return GeneratedCase(seed, "ptr_offset_alias", f"po_reject_owning_{mode}", code, "value", {"want": 8 if mode == "vec_buf" else 1}, expect_accept=False)

    if variant == "po_reject_return_local_offset":
        mode = rng.choice(["direct_arr", "helper_arr", "local_buf"])
        if mode == "direct_arr":
            code = """mk() *uint uses mem:
 a = [1, 0x12345678, 3, 4]
 p = &a[0]
 p + 1
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses mem io:
 q = mk()
 _ = clobber()
 print_u(*q)
"""
            return GeneratedCase(seed, "ptr_offset_alias", "po_reject_ret_local_arr", code, "stack", {"want": 0x12345678, "poison": 0xdeadbeef}, expect_accept=False)
        if mode == "helper_arr":
            code = """id_p(p *uint) *uint uses mem: p
mk() *uint uses mem:
 a = [1, 0x12345678, 3, 4]
 p = &a[0]
 id_p(p + 1)
clobber() uint:
 buf uint[64]
 for i..64: buf[i] = 0xdeadbeef
 buf[63]
main() uses mem io:
 q = mk()
 _ = clobber()
 print_u(*q)
"""
            return GeneratedCase(seed, "ptr_offset_alias", "po_reject_ret_helper_arr", code, "stack", {"want": 0x12345678, "poison": 0xdeadbeef}, expect_accept=False)
        code = f"""import std/str
mk() *byte uses alloc mem:
 use b = str.repeat("AAAA", {spray_n})
 p = b.ptr
 p + 1
main() uses alloc mem io:
 q = mk()
 use spray = str.repeat("ZZZZ", {spray_n})
 _ = spray.len
 print_u(*q as uint)
"""
        return GeneratedCase(seed, "ptr_offset_alias", "po_reject_ret_local_buf", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)

    if variant == "po_reject_aliased_buf_and_offset":
        code = f"""import std/str
mut_both(p *byte, b *str.Buf) uses alloc mem {{ b.reserve({reserve_n}); *p = 'Q' }}
main() uses alloc mem io:
 use b = str.repeat("AAAA", {spray_n})
 p = b.ptr
 mut_both(p + 1, &b)
 print_u(b.as_str()[1] as uint)
"""
        return GeneratedCase(seed, "ptr_offset_alias", "po_reject_aliased_grow", code, "heap", {"want": 81, "poison": 65}, expect_accept=False)

    if variant == "po_reject_const_ptr_or_no_mem":
        mode = rng.choice(["const_slice_ptr", "no_mem_offset"])
        if mode == "const_slice_ptr":
            code = """put(p *byte) uses mem: *p = 'Q'
run(s const []byte) uses mem:
 p = &s[0]
 put(p + 1)
main() uses mem io:
 a byte[4] = [65, 66, 67, 68]
 run(a)
 print_u(a[1] as uint)
"""
        else:
            code = """main() uses io:
 a byte[4] = [65, 66, 67, 68]
 p = &a[0]
 q = p + 1
 print_u(*q as uint)
"""
        return GeneratedCase(seed, "ptr_offset_alias", f"po_reject_{mode}", code, "const", {"want": 66}, expect_accept=False)

    # po_reject_copied_offset_after_grow
    mode = rng.choice(["grow_then_sub", "alias_q_after_put"])
    if mode == "grow_then_sub":
        code = f"""import std/str
put(p *byte) uses mem: *p = 'Q'
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 trust:
  p = b.ptr
  q = p + 1
  b.reserve({reserve_n})
  put(q - 1)
 print_u(b.as_str()[0] as uint)
"""
    else:
        code = f"""import std/str
put(p *byte) uses mem: *p = 'Q'
main() uses alloc io:
 use b = str.repeat("AAAA", {spray_n})
 trust:
  p = b.ptr
  q = p + 1
  put(p + 1)
  print_u(q[0] as uint)
"""
    return GeneratedCase(seed, "ptr_offset_alias", f"po_reject_copied_{mode}", code, "heap", {"want": 65, "poison": 90}, expect_accept=False)


def _gen_num_cmp_exact(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    variants = [
        # Must ACCEPT (9 templates, AArch64 == C11 == Interp parity)
        "nc_accept_mixed_const_byte_i8",
        "nc_accept_signed_unsigned_edges",
        "nc_accept_chained_exact_bounds",
        "nc_accept_eq_vs_singleton_in",
        "nc_accept_fstr_eq_ne_zero_leak",
        "nc_accept_nested_if_in_call_args",
        "nc_accept_nested_if_match_owning_arms",
        "nc_accept_byte_views_and_bounded_narrow",
        "nc_accept_buf_content_eq",
        # Must REJECT (5 templates)
        "nc_reject_narrow_lit_and_const",
        "nc_reject_narrow_arith_and_signedness",
        "nc_reject_signed_unsigned_cmp",
        "nc_reject_str_int_and_buf_cmp",
        "nc_reject_nonbyte_slice_cmp",
        # Same-type equality is valid for comparable values.
        "nc_float_int_and_opt_cmp",
        "nc_struct_cmp",
        "nc_agg_or_ptr_cmp",
    ]
    variant = _pick_variant(variants, slot, 17)

    if variant == "nc_accept_mixed_const_byte_i8":
        bx = rng.choice([0, 1, 127, 255])
        sy = rng.choice([-128, -1, 0, 127])
        code = f"""const X byte = 1
const Y i8 = -1
const C1 = X < 256
const C2 = Y < 200
const C3 = X == 256
const C4 = Y == -129
main() uses io:
 x byte = {bx}
 y i8 = {sy}
 ok = C1 && C2 && !C3 && !C4
 ok = ok && (X < 256) && !(X == 256) && (X != 256) && !(X > 256) && (X > -1)
 ok = ok && (Y < 200) && !(Y == 200) && (Y != 200) && (Y > -200)
 ok = ok && !(x == 256) && (x != 256) && (x < 256) && !(x > 256) && (x > -1)
 ok = ok && (y < 200) && !(y == 200) && (y != 200) && (y > -200) && !(y == -129)
 print_u(if ok: 1 else: 0)
"""
        return GeneratedCase(seed, "num_cmp_exact", "nc_accept_const_byte_i8", code, "value", {"want": 1}, expect_accept=True, check_c11=True)

    if variant == "nc_accept_signed_unsigned_edges":
        code = """const U64MAX = 0xffff_ffff_ffff_ffff
const I64MIN_MAG = 0x8000_0000_0000_0000
main() uses io:
 b0 byte = 0
 b255 byte = 255
 h half = 65535
 w word = 4294967295
 s8lo i8 = -128
 s8hi i8 = 127
 s16 i16 = -32768
 s32 i32 = -2147483648
 i64min int = -I64MIN_MAG
 u64max uint = U64MAX
 ok = (b0 < 256) && (b255 < 256) && (b255 < U64MAX) && (b0 > -1) && (b0 > -9223372036854775808)
 ok = ok && (h < 65536) && !(h == 65536) && (w < 4294967296) && !(w == 4294967296)
 ok = ok && (s8lo == -128) && (s8lo > -129) && (s8hi < 128) && (s8lo > -9223372036854775808)
 ok = ok && (s16 > -32769) && (s16 < 32768) && (s32 > -2147483649) && (s32 < 2147483648)
 ok = ok && (i64min < 0) && (i64min == -9223372036854775808) && (u64max > 0) && (u64max == 18446744073709551615)
 print_u(if ok: 1 else: 0)
"""
        return GeneratedCase(seed, "num_cmp_exact", "nc_accept_edges", code, "value", {"want": 1}, expect_accept=True, check_c11=True)

    if variant == "nc_accept_chained_exact_bounds":
        b = rng.choice([0, 42, 255])
        s = rng.choice([-128, 0, 127])
        code = f"""const X byte = 1
const Y i8 = -1
const N = -1
const M = 0xffff_ffff_ffff_ffff
main() uses io:
 b byte = {b}
 s i8 = {s}
 u uint = M
 ok = (-1 < b < 256) && (-9223372036854775808 < b < M) && (M > b > -1)
 ok = ok && (-200 < s < 200) && (-129 < s < 128) && (-1 < X < 256) && (-200 < Y < 200)
 ok = ok && (N < -N < u)
 print_u(if ok: 1 else: 0)
"""
        return GeneratedCase(seed, "num_cmp_exact", "nc_accept_chained", code, "value", {"want": 1}, expect_accept=True, check_c11=True)

    if variant == "nc_accept_eq_vs_singleton_in":
        v = rng.choice([0, 5, 127])
        code = f"""enum Color: Red, Green, Blue
main() uses io:
 u8v byte = {v}
 u16v half = {v}
 u32v word = {v}
 u64v uint = {v}
 i8v i8 = -{v}
 i16v i16 = -{v}
 i32v i32 = -{v}
 i64v int = -{v}
 c = Color.Green
 ok = (u8v == {v}) == (u8v in {v}) && (u16v == {v}) == (u16v in {v})
 ok = ok && (u32v == {v}) == (u32v in {v}) && (u64v == {v}) == (u64v in {v})
 ok = ok && (i8v == -{v}) == (i8v in -{v}) && (i16v == -{v}) == (i16v in -{v})
 ok = ok && (i32v == -{v}) == (i32v in -{v}) && (i64v == -{v}) == (i64v in -{v})
 ok = ok && (u8v == 256) == (u8v in 256) && (i8v == 200) == (i8v in 200) && (u8v == -1) == (u8v in -1)
 ok = ok && (u8v in 256, {v}) && (i8v in 200, -{v}) && !(256 in u8v) && !(-1 in u8v)
 ok = ok && (c == Color.Green) && (c != Color.Red) && (c in Color.Red, Color.Green)
 print_u(if ok: 1 else: 0)
"""
        return GeneratedCase(seed, "num_cmp_exact", "nc_accept_eq_vs_in", code, "value", {"want": 1}, expect_accept=True, check_c11=True)

    if variant == "nc_accept_fstr_eq_ne_zero_leak":
        k = rng.choice([1, 2, 5])
        want_s = "10" if k in (1, 2) else "30"
        code = f"""main() uses alloc io:
 s = "hello_long_buffer_string_123456"
 k = {k}
 a = s == f"{{s}}"
 b = s != f"{{s}}"
 c = f"{{s}}" == s
 d = f"{{s}}" != "other_long_buffer_string"
 e = f"{{s}}" == f"{{s}}"
 g = "val={want_s}" == f"val={{if k in 1,2: 10 else: 30}}"
 print_u(if a && !b && c && d && e && g: 1 else: 0)
"""
        return GeneratedCase(seed, "num_cmp_exact", "nc_accept_fstr_eq_ne", code, "value", {"want": 1}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "nc_accept_nested_if_in_call_args":
        k = rng.choice([1, 2, 3, 4, 5])
        want_pick = (10 if k in (1, 2) else (20 if k in (3, 4) else 30)) + 5
        want_m = (7 if k in (2, 4) else 0) + 3
        fstr_len = len(f"nested_long_buf_{k}")
        want = want_pick + want_m + fstr_len
        code = f"""sum(a, b uint) uint: a + b
take(a uint, s str) uint: a + s.len
main() uses alloc io:
 k = {k}
 x = sum(if k in 1,2: 10 elif k in 3,4: 20 else: 30, 5)
 y = sum(match k in 2,4 {{ true: 7, false: 0 }}, 3)
 z = take(0, f"nested_long_buf_{{k}}")
 print_u(x + y + z)
"""
        return GeneratedCase(seed, "num_cmp_exact", f"nc_accept_nested_args_k{k}", code, "value", {"want": want}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "nc_accept_nested_if_match_owning_arms":
        mode = rng.choice(["if_buf", "if_fstr", "match_buf"])
        k = rng.choice([2, 5])
        if mode == "if_buf":
            want = (32 if k in (1, 2) else 16) + 5
            code = f"""import std/str
take(b str.Buf, n uint) uint uses alloc: b.len + n
main() uses alloc io:
 k = {k}
 r = take(if k in 1,2: str.repeat("abcd", 8) else: str.repeat("xy", 8), 5)
 print_u(r)
"""
        elif mode == "if_fstr":
            want = len(f"left_long_buf_{k}" if k in (1, 2) else f"right_long_buf_{k}") + 5
            code = f"""import std/str
take(b str.Buf, n uint) uint uses alloc: b.len + n
main() uses alloc io:
 k = {k}
 r = take(if k in 1,2: f"left_long_buf_{{k}}" else: f"right_long_buf_{{k}}", 5)
 print_u(r)
"""
        else:
            want = (32 if k in (1, 2) else 16) + 5
            code = f"""import std/str
take(b str.Buf, n uint) uint uses alloc: b.len + n
main() uses alloc io:
 k = {k}
 r = take(match k in 1,2 {{ true: str.repeat("abcd", 8), false: str.repeat("xy", 8) }}, 5)
 print_u(r)
"""
        return GeneratedCase(seed, "num_cmp_exact", f"nc_accept_owning_{mode}", code, "value", {"want": want}, expect_accept=True, check_c11=True, check_leaks=True)

    if variant == "nc_accept_byte_views_and_bounded_narrow":
        code = r"""const MASK = 255
same(s str, b bytes, v []byte, r const []byte) bool:
 s == b && b == v && v == r && r == s && r != "ab" && (s in "no", v) && (b in r, "no") && !(r in "no", "ab")
main() uses div io:
 a byte[3] = [97, 0, 98]
 b byte[3] = [97, 0, 98]
 x uint = 0x80ab_cdef_1234_56ff
 lo byte = x & MASK
 hi byte = x >> 56
 rm byte = x % 256
 ok = same("a\x00b", a, b, "a\x00b") && lo == 255 && hi == 128 && rm == 255
 print_u(if ok: 1 else: 0)
"""
        return GeneratedCase(seed, "num_cmp_exact", "nc_accept_views_bounded", code, "value", {"want": 1}, expect_accept=True, check_c11=True)

    if variant == "nc_accept_buf_content_eq":
        code = '''import std/str
main() uses alloc io:
 use a = str.repeat("a", 2)
 use same = str.repeat("aa", 1)
 use other = str.repeat("ab", 1)
 ok = a == "aa" && "aa" == a && a == same && same == a
 ok = ok && a != "ab" && "ab" != a && a != other && other != a && a != "a"
 a.push("b")
 ok = ok && a == "aab" && "aab" == a
 print_u(if ok: 1 else: 0)
'''
        return GeneratedCase(seed, "num_cmp_exact", "nc_accept_buf_content_eq", code, "value", {"want": 1}, expect_accept=True, check_c11=True, check_leaks=True)

    # --- Must REJECT (5 templates) ---
    if variant == "nc_reject_narrow_lit_and_const":
        mode = rng.choice(["byte_256", "const_256", "const_folded_256", "i8_neg129", "typed_const_u64"])
        if mode == "byte_256":
            code = "main() uses io:\n b byte = 256\n print_u(b as uint)\n"
        elif mode == "const_256":
            code = "const K = 256\nmain() uses io:\n b byte = K\n print_u(b as uint)\n"
        elif mode == "const_folded_256":
            code = "const K = 255 + 1\nmain() uses io:\n b byte = K\n print_u(b as uint)\n"
        elif mode == "i8_neg129":
            code = "main() uses io:\n x i8 = -129\n print_u(if x < 0: 1 else: 0)\n"
        else:
            code = "const K uint = 1\nmain() uses io:\n b byte = K\n print_u(b as uint)\n"
        return GeneratedCase(seed, "num_cmp_exact", f"nc_reject_narrow_{mode}", code, "value", {"want": 0}, expect_accept=False)

    if variant == "nc_reject_narrow_arith_and_signedness":
        mode = rng.choice(["byte_add_300", "int_to_uint", "uint_to_int", "widened_mask_add", "mask_256"])
        if mode == "byte_add_300":
            code = "main() uses io:\n x byte = 1\n y byte = x + 300\n print_u(y as uint)\n"
        elif mode == "int_to_uint":
            code = "main() uses io:\n x int = 0\n y uint = x\n print_u(y)\n"
        elif mode == "uint_to_int":
            code = "main() uses io:\n x uint = 0\n y int = x\n print_u(if y == 0: 1 else: 0)\n"
        elif mode == "widened_mask_add":
            code = "main() uses io:\n x uint = 1\n b byte = (x & 255) + 1\n print_u(b as uint)\n"
        else:
            code = "main() uses io:\n x uint = 1\n b byte = x & 256\n print_u(b as uint)\n"
        return GeneratedCase(seed, "num_cmp_exact", f"nc_reject_arith_{mode}", code, "value", {"want": 0}, expect_accept=False)

    if variant == "nc_reject_signed_unsigned_cmp":
        mode = rng.choice(["u_eq_i", "u_in_i", "i8_in_byte", "u_eq_neg1", "neg1_in_u", "i8_lt_u64hi", "chain_sign"])
        if mode == "u_eq_i":
            code = "main() uses io:\n u uint = 1\n i int = 1\n print_u(if u == i: 1 else: 0)\n"
        elif mode == "u_in_i":
            code = "main() uses io:\n u uint = 1\n i int = 1\n print_u(if u in i: 1 else: 0)\n"
        elif mode == "i8_in_byte":
            code = "main() uses io:\n x i8 = 1\n y byte = 1\n print_u(if x in y: 1 else: 0)\n"
        elif mode == "u_eq_neg1":
            code = "main() uses io:\n u uint = 1\n print_u(if u == -1: 1 else: 0)\n"
        elif mode == "neg1_in_u":
            code = "main() uses io:\n u uint = 1\n print_u(if -1 in u: 1 else: 0)\n"
        elif mode == "i8_lt_u64hi":
            code = "main() uses io:\n x i8 = -1\n print_u(if x < 0x8000_0000_0000_0000: 1 else: 0)\n"
        else:
            code = "main() uses io:\n x byte = 1\n print_u(if x < -1 < 0xffff_ffff_ffff_ffff: 1 else: 0)\n"
        return GeneratedCase(seed, "num_cmp_exact", f"nc_reject_sign_{mode}", code, "value", {"want": 0}, expect_accept=False)

    if variant == "nc_reject_str_int_and_buf_cmp":
        mode = rng.choice(["str_eq_int", "int_ne_bytes", "str_lt_str", "str_chain"])
        if mode == "str_eq_int":
            code = 'main() uses io:\n s = "a"\n print_u(if s == 1: 1 else: 0)\n'
        elif mode == "int_ne_bytes":
            code = "main() uses io:\n a byte[1] = [65]\n b bytes = a\n print_u(if 0 != b: 1 else: 0)\n"
        elif mode == "str_lt_str":
            code = 'main() uses io:\n s = "a"\n print_u(if s < "z": 1 else: 0)\n'
        else:
            code = 'main() uses io:\n s = "a"\n print_u(if "a" == s == "a": 1 else: 0)\n'
        return GeneratedCase(seed, "num_cmp_exact", f"nc_reject_view_{mode}", code, "value", {"want": 0}, expect_accept=False)

    if variant == "nc_reject_nonbyte_slice_cmp":
        mode = rng.choice(["slice_eq_slice", "slice_eq_cslice", "slice_in_slice", "int_slice_eq"])
        if mode == "slice_eq_slice":
            code = "main() uses io:\n a = [1, 2]\n b = [1, 2]\n x []uint = a\n y []uint = b\n print_u(if x == y: 1 else: 0)\n"
        elif mode == "slice_eq_cslice":
            code = "main() uses io:\n a = [1, 2]\n x []uint = a\n y const []uint = a\n print_u(if x == y: 1 else: 0)\n"
        elif mode == "slice_in_slice":
            code = "main() uses io:\n a = [1, 2]\n x []uint = a\n y []uint = a\n print_u(if x in y: 1 else: 0)\n"
        else:
            code = "main() uses io:\n a int[2] = [1, 2]\n b int[2] = [1, 2]\n x []int = a\n y []int = b\n print_u(if x == y: 1 else: 0)\n"
        return GeneratedCase(seed, "num_cmp_exact", f"nc_reject_slice_{mode}", code, "value", {"want": 0}, expect_accept=False)

    def equal_pair(mode: str, code: str) -> GeneratedCase:
        return GeneratedCase(seed, "num_cmp_exact", f"nc_accept_{mode}", code, "value", {"want": 1}, expect_accept=True, check_c11=True)

    if variant == "nc_float_int_and_opt_cmp":
        mode = rng.choice(["f64_eq_uint", "opt_eq_opt", "opt_lt_none", "nonopt_eq_none"])
        if mode == "f64_eq_uint":
            code = "main() uses io:\n f f64 = 1.0\n n uint = 1\n print_u(if f == n: 1 else: 0)\n"
        elif mode == "opt_eq_opt":
            code = "main() uses io:\n a ?uint = 1\n b ?uint = 1\n print_u(if a == b: 1 else: 0)\n"
            return equal_pair(mode, code)
        elif mode == "opt_lt_none":
            code = "main() uses io:\n a ?uint = 1\n print_u(if a < none: 1 else: 0)\n"
        else:
            code = "main() uses io:\n x uint = 1\n print_u(if x == none: 1 else: 0)\n"
        return GeneratedCase(seed, "num_cmp_exact", f"nc_reject_fopt_{mode}", code, "value", {"want": 0}, expect_accept=False)

    if variant == "nc_struct_cmp":
        mode = rng.choice(["struct_eq_int", "struct_lt_int", "struct_in_int", "struct_eq_other", "struct_eq_same"])
        if mode == "struct_eq_int":
            code = "struct S: x uint\nmain() uses io:\n s = S{x=1}\n print_u(if s == 1: 1 else: 0)\n"
        elif mode == "struct_lt_int":
            code = "struct S: x uint\nmain() uses io:\n s = S{x=1}\n print_u(if s < 2: 1 else: 0)\n"
        elif mode == "struct_in_int":
            code = "struct S: x uint\nmain() uses io:\n s = S{x=1}\n print_u(if s in 1, 2: 1 else: 0)\n"
        elif mode == "struct_eq_other":
            code = "struct A: x uint\nstruct B: x uint\nmain() uses io:\n a = A{x=1}\n b = B{x=1}\n print_u(if a == b: 1 else: 0)\n"
        else:
            code = "struct S: x uint, y uint\nmain() uses io:\n a = S{x=1, y=2}\n b = S{x=1, y=2}\n print_u(if a == b: 1 else: 0)\n"
            return equal_pair(mode, code)
        return GeneratedCase(seed, "num_cmp_exact", f"nc_reject_{mode}", code, "value", {"want": 0}, expect_accept=False)

    # nc_agg_or_ptr_cmp
    mode = rng.choice(["arr_eq_int", "arr_eq_arr", "tuple_eq_int", "enum_payload_eq_int", "ptr_eq_int"])
    if mode == "arr_eq_int":
        code = "main() uses io:\n a = [1, 2]\n print_u(if a == 1: 1 else: 0)\n"
    elif mode == "arr_eq_arr":
        code = "main() uses io:\n a = [1, 2]\n b = [1, 2]\n print_u(if a == b: 1 else: 0)\n"
        return equal_pair(mode, code)
    elif mode == "tuple_eq_int":
        code = "main() uses io:\n t = (1, 2)\n print_u(if t == 1: 1 else: 0)\n"
    elif mode == "enum_payload_eq_int":
        code = "enum E: A, B(uint)\nmain() uses io:\n e = E.B(1)\n print_u(if e == 1: 1 else: 0)\n"
    else:
        code = "main() uses io:\n x = 1\n p = &x\n print_u(if p == 1: 1 else: 0)\n"
    return GeneratedCase(seed, "num_cmp_exact", f"nc_reject_{mode}", code, "value", {"want": 0}, expect_accept=False)


def _gen_ownership_query(rng: random.Random, seed: int, slot: int = 0, wave: str = "all") -> GeneratedCase:
    variants = [
        # Positive schema + serve parity + Stage 0/Selfhost behavioral cross-checks (12 templates)
        "oq_pure_scalar",
        "oq_borrow_str_and_cslice",
        "oq_borrow_multi_branch",
        "oq_borrow_opt_tuple_enum",
        "oq_return_owning_buf_vec_leaf",
        "oq_method_mut_vs_readonly_self",
        "oq_mut_ptr_slice_offset_and_closure",
        "oq_fallible_owning_and_borrow",
        "oq_enum_method_and_with_self",
        "oq_arena_view_and_stdlib",
        "oq_recursive_and_transitive",
        "oq_wide_63_params_boundary",
        # Clean error-handling checks (4 templates)
        "oq_error_missing_symbol",
        "oq_error_ambiguous_symbol",
        "oq_error_generic_symbol",
        "oq_error_over63_and_compile_err",
    ]
    variant = _pick_variant(variants, slot, 17)

    if variant == "oq_pure_scalar":
        code = "pure_add(a, b uint) uint: a + b\n"
        oq = {
            "symbol": "pure_add",
            "expect_ok": True,
            "expect_json": {"ok": True, "name": "main.pure_add", "params": ["a", "b"], "return_owning": False, "return_from": [], "arena_from": [], "may_mutate": []},
            "human_expect": "main.pure_add params=[a,b] return_owning=false return_from=[] arena_from=[] may_mutate=[]",
            "behavior_code": "main() uses io: print_u(pure_add(20, 22))\n",
            "behavior_expect_accept": True,
        }
        return GeneratedCase(seed, "ownership_query", "oq_pure_scalar", code, "value", {"want": 42}, ownership_query=oq)

    if variant == "oq_borrow_str_and_cslice":
        mode = rng.choice(["str", "cslice"])
        if mode == "str":
            code = "borrow_str(s str) str: s\n"
            beh = """import std/str
main() uses alloc io:
 use b = str.repeat("AAAA", 16)
 r = borrow_str(b.as_str())
 b.reserve(65536)
 print_u(r[0] as uint)
"""
            oq = {
                "symbol": "borrow_str",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.borrow_str", "params": ["s"], "return_owning": False, "return_from": ["s"], "arena_from": [], "may_mutate": []},
                "human_expect": "return_from=[s]",
                "behavior_code": beh,
                "behavior_expect_accept": False,
            }
        else:
            code = "tail(xs const []uint) const []uint: xs[1..]\n"
            beh = """import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 v.push(1); v.push(65)
 r = tail(v.as_slice())
 v.reserve(65536)
 print_u(r[0])
"""
            oq = {
                "symbol": "tail",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.tail", "params": ["xs"], "return_owning": False, "return_from": ["xs"], "arena_from": [], "may_mutate": []},
                "human_expect": "return_from=[xs]",
                "behavior_code": beh,
                "behavior_expect_accept": False,
            }
        return GeneratedCase(seed, "ownership_query", f"oq_borrow_{mode}", code, "heap", {"want": 65, "poison": 90}, ownership_query=oq)

    if variant == "oq_borrow_multi_branch":
        mode = rng.choice(["both_params", "literal_independent"])
        if mode == "both_params":
            code = "pick(a, b str, c bool) str: if c: a else: b\n"
            beh = """import std/str
main() uses alloc io:
 use x = str.repeat("AAAA", 16)
 use y = str.repeat("BBBB", 16)
 r = pick(x.as_str(), y.as_str(), false)
 y.reserve(65536)
 print_u(r[0] as uint)
"""
            oq = {
                "symbol": "pick",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.pick", "params": ["a", "b", "c"], "return_owning": False, "return_from": ["a", "b"], "arena_from": [], "may_mutate": []},
                "human_expect": "return_from=[a,b]",
                "behavior_code": beh,
                "behavior_expect_accept": False,
            }
        else:
            code = 'fixed(s str) str { _ = s.len; "literal" }\n'
            beh = """import std/str
main() uses alloc io:
 use b = str.repeat("AAAA", 16)
 r = fixed(b.as_str())
 b.reserve(65536)
 print_u(r.len)
"""
            oq = {
                "symbol": "fixed",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.fixed", "params": ["s"], "return_owning": False, "return_from": [], "arena_from": [], "may_mutate": []},
                "human_expect": "return_from=[]",
                "behavior_code": beh,
                "behavior_expect_accept": True,
            }
        return GeneratedCase(seed, "ownership_query", f"oq_branch_{mode}", code, "value", {"want": 7}, ownership_query=oq)

    if variant == "oq_borrow_opt_tuple_enum":
        mode = rng.choice(["opt", "tuple", "enum"])
        if mode == "opt":
            code = "struct View: s str, n uint\nwrap(x str, ok bool) ?View: if ok: View{x, 1} else: none\n"
            oq = {
                "symbol": "wrap",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.wrap", "params": ["x", "ok"], "return_owning": False, "return_from": ["x"], "arena_from": [], "may_mutate": []},
                "human_expect": "return_from=[x]",
            }
        elif mode == "tuple":
            code = "pair(a, b str) (str, uint): (a, b.len)\n"
            oq = {
                "symbol": "pair",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.pair", "params": ["a", "b"], "return_owning": False, "return_from": ["a"], "arena_from": [], "may_mutate": []},
                "human_expect": "return_from=[a]",
            }
        else:
            code = "enum Res: Ok(str), Err(uint)\nmk(s str, ok bool) Res: if ok: Res.Ok(s) else: Res.Err(1)\n"
            oq = {
                "symbol": "mk",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.mk", "params": ["s", "ok"], "return_owning": False, "return_from": ["s"], "arena_from": [], "may_mutate": []},
                "human_expect": "return_from=[s]",
            }
        return GeneratedCase(seed, "ownership_query", f"oq_wrap_{mode}", code, "value", {"want": 0}, ownership_query=oq)

    if variant == "oq_return_owning_buf_vec_leaf":
        mode = rng.choice(["buf", "vec", "leaf", "own_with_borrow"])
        if mode == "buf":
            code = 'import std/str\nmk(n uint) str.Buf uses alloc: str.repeat("a", n)\n'
            oq = {
                "symbol": "mk",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.mk", "params": ["n"], "return_owning": True, "return_from": [], "arena_from": [], "may_mutate": []},
                "human_expect": "return_owning=true",
            }
        elif mode == "vec":
            code = "import std/vec\nmk() vec.Vec<uint> uses alloc: vec.new<uint>()\n"
            oq = {
                "symbol": "mk",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.mk", "params": [], "return_owning": True, "return_from": [], "arena_from": [], "may_mutate": []},
                "human_expect": "return_owning=true",
            }
        elif mode == "leaf":
            code = "struct Leaf: tag uint\nLeaf.close() uses io: print_u(tag)\nmk(t uint) Leaf: Leaf{t}\n"
            oq = {
                "symbol": "mk",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.mk", "params": ["t"], "return_owning": True, "return_from": [], "arena_from": [], "may_mutate": []},
                "human_expect": "return_owning=true",
            }
        else:
            code = "struct OwnView: tag uint, s str\nOwnView.close() uses io: print_u(tag)\nmk(s str) OwnView: OwnView{1, s}\n"
            oq = {
                "symbol": "mk",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.mk", "params": ["s"], "return_owning": True, "return_from": ["s"], "arena_from": [], "may_mutate": []},
                "human_expect": "return_owning=true return_from=[s]",
            }
        return GeneratedCase(seed, "ownership_query", f"oq_own_{mode}", code, "value", {"want": 0}, ownership_query=oq)

    if variant == "oq_method_mut_vs_readonly_self":
        mode = rng.choice(["mut_self", "readonly_self", "copied_self_readonly"])
        if mode == "mut_self":
            code = "struct View: src str, n uint\nView.pick(other str, b bool) str:\n n++\n if b: src else: other\n"
            beh = 'call_const(v const *View) str: v.pick("x", true)\n'
            oq = {
                "symbol": "View.pick",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.View.pick", "params": ["self", "other", "b"], "return_owning": False, "return_from": ["self", "other"], "arena_from": [], "may_mutate": ["self"], "scalar_only": ["self"]},
                "human_expect": "may_mutate=[self]",
                "behavior_code": beh,
                "behavior_expect_accept": False,
            }
        elif mode == "readonly_self":
            code = "struct View: src str, n uint\nView.read() uint: n\n"
            beh = "call_const(v const *View) uint: v.read()\n"
            oq = {
                "symbol": "View.read",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.View.read", "params": ["self"], "return_owning": False, "return_from": [], "arena_from": [], "may_mutate": []},
                "human_expect": "may_mutate=[]",
                "behavior_code": beh,
                "behavior_expect_accept": True,
            }
        else:
            code = "struct S: n uint\nS.peek() uint:\n c = *self\n c.n += 1\n c.n\n"
            beh = "call_const(s const *S) uint: s.peek()\n"
            oq = {
                "symbol": "S.peek",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.S.peek", "params": ["self"], "return_owning": False, "return_from": [], "arena_from": [], "may_mutate": []},
                "human_expect": "may_mutate=[]",
                "behavior_code": beh,
                "behavior_expect_accept": True,
            }
        return GeneratedCase(seed, "ownership_query", f"oq_method_{mode}", code, "value", {"want": 0}, ownership_query=oq)

    if variant == "oq_mut_ptr_slice_offset_and_closure":
        mode = rng.choice(["ptr", "slice", "split", "offset", "closure", "defer", "read_const"])
        if mode == "ptr":
            code = "run(p *uint, k uint): *p += k\n"
            expect = {"ok": True, "name": "main.run", "params": ["p", "k"], "return_owning": False, "return_from": [], "arena_from": [], "may_mutate": ["p"]}
        elif mode == "slice":
            code = "run(xs []uint): xs[0] = 1\n"
            expect = {"ok": True, "name": "main.run", "params": ["xs"], "return_owning": False, "return_from": [], "arena_from": [], "may_mutate": ["xs"]}
        elif mode == "split":
            code = "run(xs []uint, m uint) { lo = xs[..m]; lo[0] = 1 }\n"
            expect = {"ok": True, "name": "main.run", "params": ["xs", "m"], "return_owning": False, "return_from": [], "arena_from": [], "may_mutate": ["xs"]}
        elif mode == "offset":
            code = "put(p *byte) uses mem: *p = 'Q'\nrun(p *byte, n uint) uses mem: put(p + n)\n"
            expect = {"ok": True, "name": "main.run", "params": ["p", "n"], "return_owning": False, "return_from": [], "arena_from": [], "may_mutate": ["p"]}
        elif mode == "closure":
            code = "run(p *uint):\n c Fn() void = || { *p += 1 }\n c()\n"
            expect = {"ok": True, "name": "main.run", "params": ["p"], "return_owning": False, "return_from": [], "arena_from": [], "may_mutate": ["p"]}
        elif mode == "defer":
            code = "run(p *uint):\n defer { *p += 1 }\n"
            expect = {"ok": True, "name": "main.run", "params": ["p"], "return_owning": False, "return_from": [], "arena_from": [], "may_mutate": ["p"]}
        else:
            code = "run(p const *uint) uint: *p\n"
            expect = {"ok": True, "name": "main.run", "params": ["p"], "return_owning": False, "return_from": [], "arena_from": [], "may_mutate": []}
        oq = {"symbol": "run", "expect_ok": True, "expect_json": expect, "human_expect": "main.run"}
        return GeneratedCase(seed, "ownership_query", f"oq_mut_{mode}", code, "value", {"want": 0}, ownership_query=oq)

    if variant == "oq_fallible_owning_and_borrow":
        mode = rng.choice(["own", "borrow", "arena"])
        if mode == "own":
            code = "struct Leaf: tag uint\nLeaf.close() uses io: print_u(tag)\nrun(x Leaf, ok bool) Leaf!bad uses io:\n if !ok: fail bad\n x\n"
            expect = {"ok": True, "name": "main.run", "params": ["x", "ok"], "return_owning": True, "return_from": [], "arena_from": [], "may_mutate": [], "takes_ownership": ["x"]}
        elif mode == "borrow":
            code = "run(s str, ok bool) str!bad:\n if !ok: fail bad\n s\n"
            expect = {"ok": True, "name": "main.run", "params": ["s", "ok"], "return_owning": False, "return_from": ["s"], "arena_from": [], "may_mutate": []}
        else:
            code = "import std/mem\nrun(a *mem.Arena, s str, ok bool) str!bad uses alloc:\n if !ok: fail bad\n r = a.dup(s) else fail bad\n r\n"
            expect = {"ok": True, "name": "main.run", "params": ["a", "s", "ok"], "return_owning": False, "return_from": [], "arena_from": ["a"], "may_mutate": ["a"]}
        oq = {"symbol": "run", "expect_ok": True, "expect_json": expect, "human_expect": "main.run"}
        return GeneratedCase(seed, "ownership_query", f"oq_fallible_{mode}", code, "value", {"want": 0}, ownership_query=oq)

    if variant == "oq_enum_method_and_with_self":
        mode = rng.choice(["enum_recv", "with_self"])
        if mode == "enum_recv":
            code = 'enum Tag: Empty, Held(str)\nTag.get() str:\n match self:\n  Empty: ""\n  Held(s): s\n'
            oq = {
                "symbol": "Tag.get",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.Tag.get", "params": ["self"], "return_owning": False, "return_from": ["self"], "arena_from": [], "may_mutate": []},
                "human_expect": "main.Tag.get",
            }
        else:
            code = "struct S: n uint\nS.inc():\n with self\n n += 1\n"
            oq = {
                "symbol": "S.inc",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.S.inc", "params": ["self"], "return_owning": False, "return_from": [], "arena_from": [], "may_mutate": ["self"]},
                "human_expect": "may_mutate=[self]",
            }
        return GeneratedCase(seed, "ownership_query", f"oq_{mode}", code, "value", {"want": 0}, ownership_query=oq)

    if variant == "oq_arena_view_and_stdlib":
        mode = rng.choice(["arena_wrapper", "std_arena_dup", "std_buf_as_str", "std_buf_push"])
        if mode == "arena_wrapper":
            code = "import std/mem\narena_dup(a *mem.Arena, s str) ?str uses alloc: a.dup(s)\n"
            beh = """escape(s str) ?str uses alloc:
 use ar = mem.arena_new(1024)
 arena_dup(&ar, s)
"""
            oq = {
                "symbol": "arena_dup",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.arena_dup", "params": ["a", "s"], "return_owning": False, "return_from": [], "arena_from": ["a"], "may_mutate": ["a"]},
                "human_expect": "arena_from=[a]",
                "behavior_code": beh,
                "behavior_expect_accept": False,
            }
        elif mode == "std_arena_dup":
            code = "import std/mem\nuse_it(a *mem.Arena, s str) ?str uses alloc: a.dup(s)\n"
            oq = {
                "symbol": "mem.Arena.dup",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "mem.Arena.dup", "params": ["self", "s"], "return_owning": False, "return_from": [], "arena_from": ["self"], "may_mutate": ["self"]},
                "human_expect": "arena_from=[self]",
            }
        elif mode == "std_buf_as_str":
            code = 'import std/str\nuse_it() str uses alloc { use b = str.repeat("a", 2); _ = b.as_str(); "" }\n'
            oq = {
                "symbol": "str.Buf.as_str",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "str.Buf.as_str", "params": ["self"], "return_owning": False, "return_from": ["self"], "arena_from": [], "may_mutate": []},
                "human_expect": "return_from=[self]",
            }
        else:
            code = 'import std/str\nuse_it() uses alloc { use b = str.buf_new(); b.push("a") }\n'
            oq = {
                "symbol": "str.Buf.push",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "str.Buf.push", "params": ["self", "s"], "return_owning": False, "return_from": [], "arena_from": [], "may_mutate": ["self"]},
                "human_expect": "may_mutate=[self]",
            }
        return GeneratedCase(seed, "ownership_query", f"oq_{mode}", code, "value", {"want": 0}, ownership_query=oq)

    if variant == "oq_recursive_and_transitive":
        mode = rng.choice(["direct_rec", "mutual_rec", "cross_mod"])
        if mode == "direct_rec":
            code = "rec(a, b str, n uint) str: if n == 0: a else: rec(b, a, n - 1)\n"
            oq = {
                "symbol": "rec",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.rec", "params": ["a", "b", "n"], "return_owning": False, "return_from": ["a", "b"], "arena_from": [], "may_mutate": []},
                "human_expect": "return_from=[a,b]",
            }
            return GeneratedCase(seed, "ownership_query", "oq_rec_direct", code, "value", {"want": 0}, ownership_query=oq)
        if mode == "mutual_rec":
            code = "f(a, b str, n uint) str: if n == 0: a else: g(b, a, n - 1)\ng(x, y str, n uint) str: if n == 0: x else: f(y, x, n - 1)\n"
            oq = {
                "symbol": "f",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.f", "params": ["a", "b", "n"], "return_owning": False, "return_from": ["a", "b"], "arena_from": [], "may_mutate": []},
                "human_expect": "return_from=[a,b]",
            }
            return GeneratedCase(seed, "ownership_query", "oq_rec_mutual", code, "value", {"want": 0}, ownership_query=oq)
        helper = "echo(s str) str: s\n"
        code = "import helper\nvia(s str) str: helper.echo(s)\n"
        oq = {
            "symbol": "via",
            "expect_ok": True,
            "expect_json": {"ok": True, "name": "main.via", "params": ["s"], "return_owning": False, "return_from": ["s"], "arena_from": [], "may_mutate": []},
            "human_expect": "return_from=[s]",
        }
        return GeneratedCase(seed, "ownership_query", "oq_cross_mod", code, "value", {"want": 0}, extra_files={"helper.qq": helper}, ownership_query=oq)

    if variant == "oq_wide_63_params_boundary":
        mode = rng.choice(["free_63", "method_63"])
        p63 = [f"s{i}" for i in range(63)]
        args = ",".join(p63)
        if mode == "free_63":
            code = f"wide({args} str) str: s62\n"
            oq = {
                "symbol": "wide",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.wide", "params": p63, "return_owning": False, "return_from": ["s62"], "arena_from": [], "may_mutate": []},
                "human_expect": "return_from=[s62]",
            }
        else:
            code = f"struct S: x uint\nS.m({args} str) str: s62\n"
            oq = {
                "symbol": "S.m",
                "expect_ok": True,
                "expect_json": {"ok": True, "name": "main.S.m", "params": ["self", *p63], "return_owning": False, "return_from": ["s62"], "arena_from": [], "may_mutate": []},
                "human_expect": "return_from=[s62]",
            }
        return GeneratedCase(seed, "ownership_query", f"oq_wide_{mode}", code, "value", {"want": 0}, ownership_query=oq)

    if variant == "oq_error_missing_symbol":
        code = "present(x uint) uint: x\n"
        oq = {"symbol": "nonexistent_fn", "expect_ok": False, "expect_err_substr": "not found"}
        return GeneratedCase(seed, "ownership_query", "oq_err_missing", code, "value", {"want": 0}, ownership_query=oq)

    if variant == "oq_error_ambiguous_symbol":
        code = "import a\nimport b\nmain(): _ = a.dup() + b.dup()\n"
        extras = {"a.qq": "dup() uint: 1\n", "b.qq": "dup() uint: 2\n"}
        oq = {"symbol": "dup", "expect_ok": False, "expect_err_substr": "ambiguous"}
        return GeneratedCase(seed, "ownership_query", "oq_err_ambiguous", code, "value", {"want": 0}, extra_files=extras, ownership_query=oq)

    if variant == "oq_error_generic_symbol":
        mode = rng.choice(["fn", "method"])
        if mode == "fn":
            code = "alias<T>(x T) T: x\n"
            sym = "alias"
        else:
            code = "struct Box<T>: v T\nBox<T>.get() T: v\n"
            sym = "Box.get"
        oq = {"symbol": sym, "expect_ok": False, "expect_err_substr": "generic"}
        return GeneratedCase(seed, "ownership_query", f"oq_err_generic_{mode}", code, "value", {"want": 0}, ownership_query=oq)

    # oq_error_over63_and_compile_err
    mode = rng.choice(["over63", "compile_err"])
    if mode == "over63":
        args = ",".join(f"s{i}" for i in range(64))
        code = f"wide({args} str) str: s63\n"
        oq = {"symbol": "wide", "expect_ok": False, "expect_err_substr": "at most 63"}
    else:
        code = "f(x uint) uint: missing_var\n"
        oq = {"symbol": "f", "expect_ok": False, "expect_compile_err": "E108"}
    return GeneratedCase(seed, "ownership_query", f"oq_err_{mode}", code, "value", {"want": 0}, ownership_query=oq)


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
    "slice_const": _gen_slice_const,
    "twophase": _gen_twophase,
    "fstr_view": _gen_fstr_view,
    "cursor_proj": _gen_cursor_proj,
    "slice_split": _gen_slice_split,
    "ptr_offset_alias": _gen_ptr_offset_alias,
    "num_cmp_exact": _gen_num_cmp_exact,
    "ownership_query": _gen_ownership_query,
}


def generate_case(seed: int, category: Optional[str] = None, wave: str = "all") -> GeneratedCase:
    rng = random.Random(seed * 2654435761 + 0x9E3779B9)
    if wave == "1":
        active = WAVE1_CATEGORIES
    elif wave == "2":
        active = WAVE2_CATEGORIES
    elif wave == "3":
        active = WAVE3_CATEGORIES
    elif wave == "4":
        active = WAVE4_CATEGORIES
    else:
        active = CATEGORIES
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
    elif inv == "value":
        if val != exp["want"]:
            return Finding(
                case.seed, case.category, case.template, f"WRONG_VALUE_{backend.upper()}", "P0_SOUNDNESS",
                f"[{backend}] wrong runtime value: expected {exp['want']}, observed {val}",
                f"stdout={out}", case.code,
            )
    return None


def _run_leak_check(case: GeneratedCase, backend: str, bin_path: str, env: dict[str, str], timeout: float, cwd: str, full_code: str) -> Optional[Finding]:
    l_rc, l_out, l_err, l_to = _run_cmd(["leaks", "--atExit", "--", bin_path], env, timeout, cwd)
    if l_to:
        return Finding(
            case.seed, case.category, case.template, f"LEAK_CHECK_HANG_{backend.upper()}", "P0_HANG",
            f"[{backend}] `leaks --atExit` timed out after {timeout}s", "", full_code,
        )
    if l_rc != 0:
        combined = l_out + "\n" + l_err
        leak_lines = [ln.strip() for ln in combined.splitlines() if "ROOT LEAK" in ln or "leaks for" in ln]
        if leak_lines:
            return Finding(
                case.seed, case.category, case.template, f"SOUNDNESS_HEAP_LEAK_{backend.upper()}", "P0_SOUNDNESS",
                f"[{backend}] heap leak detected: {leak_lines[0][:120]}",
                "\n".join(leak_lines[:6]), full_code,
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


def _run_cmd_input(cmd: list[str], env: dict[str, str], timeout: float, cwd: str, stdin_data: str) -> tuple[Optional[int], str, str, bool]:
    try:
        cp = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            input=stdin_data,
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


def _merge_qq_imports(base_code: str, extra_code: str) -> str:
    imports: list[str] = []
    body: list[str] = []
    for chunk in (base_code, extra_code):
        for ln in chunk.splitlines():
            if ln.startswith("import "):
                if ln not in imports:
                    imports.append(ln)
            else:
                body.append(ln)
    return "\n".join(imports + body) + "\n"


def _evaluate_ownership_query(
    case: GeneratedCase,
    stage0_bin: str,
    selfhost_bin: str,
    sub: str,
    env: dict[str, str],
    timeout: float,
    full_code: str,
) -> SeedOutcome:
    oq = case.ownership_query
    assert oq is not None
    sym = oq["symbol"]
    expect_ok = bool(oq["expect_ok"])

    # 1. Selfhost `qq ownership <sym> --json main.qq`
    sh_rc, sh_out, sh_err, sh_to = _run_cmd([selfhost_bin, "ownership", sym, "--json", "main.qq"], env, timeout, sub)
    outcome = SeedOutcome(
        case=case,
        s0_rc=0 if expect_ok else 1,
        sh_rc=-999 if sh_rc is None else sh_rc,
        s0_codes=[],
        sh_codes=[],
        ran_ownership=True,
    )
    if sh_to:
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "OWNERSHIP_HANG", "P0_HANG",
            f"[selfhost] `qq ownership {sym} --json` timed out after {timeout}s", "", full_code,
        ))
        return outcome
    if sh_rc is not None and sh_rc < 0:
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "COMPILER_CRASH", "P0_CRASH",
            f"[selfhost] `qq ownership {sym} --json` crashed ({_fmt_rc(sh_rc)})", sh_err[:400], full_code,
        ))
        return outcome

    try:
        cli_json = json.loads(sh_out)
    except json.JSONDecodeError as exc:
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "OWNERSHIP_BAD_JSON", "P1_PARITY",
            f"[selfhost] invalid JSON from `qq ownership {sym} --json`: {exc}",
            f"rc={sh_rc}\nstdout={sh_out[:300]}\nstderr={sh_err[:300]}", full_code,
        ))
        return outcome

    if (sh_rc == 0) != expect_ok or cli_json.get("ok") != expect_ok:
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "OWNERSHIP_STATUS_MISMATCH", "P1_PARITY",
            f"`qq ownership {sym} --json` expected ok={expect_ok}, got rc={sh_rc} ok={cli_json.get('ok')}",
            f"json={sh_out[:400]}\nstderr={sh_err[:300]}", full_code,
        ))

    if expect_ok:
        want_json = oq["expect_json"]
        if cli_json != want_json:
            outcome.findings.append(Finding(
                case.seed, case.category, case.template, "OWNERSHIP_SCHEMA_DIFF", "P1_PARITY",
                f"`qq ownership {sym} --json` summary mismatch",
                f"want={json.dumps(want_json)}\ngot ={json.dumps(cli_json)}", full_code,
            ))
    else:
        if "expect_err_substr" in oq:
            sub_s = oq["expect_err_substr"]
            got_err = str(cli_json.get("err", ""))
            if sub_s not in got_err or cli_json.get("query") != sym:
                outcome.findings.append(Finding(
                    case.seed, case.category, case.template, "OWNERSHIP_ERR_DIFF", "P1_PARITY",
                    f"`qq ownership {sym} --json` error payload mismatch",
                    f"want err~={sub_s!r}, query={sym!r}; got={json.dumps(cli_json)}", full_code,
                ))
        if "expect_compile_err" in oq:
            want_code = oq["expect_compile_err"]
            got_codes = [e.get("code") for e in cli_json.get("errors", []) if isinstance(e, dict)]
            if want_code not in got_codes:
                outcome.findings.append(Finding(
                    case.seed, case.category, case.template, "OWNERSHIP_ERR_DIFF", "P1_PARITY",
                    f"`qq ownership {sym} --json` missing expected compile error {want_code}",
                    f"got={json.dumps(cli_json)}", full_code,
                ))

    # 2. Selfhost `qq serve main.qq` live vs fresh CLI exact JSON parity
    sv_rc, sv_out, sv_err, sv_to = _run_cmd_input([selfhost_bin, "serve", "main.qq"], env, timeout, sub, f"ownership {sym}\n")
    if sv_to:
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "OWNERSHIP_SERVE_HANG", "P0_HANG",
            f"[selfhost] `qq serve` timed out on `ownership {sym}`", "", full_code,
        ))
    elif sv_rc != 0 or sv_err:
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "OWNERSHIP_SERVE_FAIL", "P1_PARITY",
            f"[selfhost] `qq serve` failed (rc={sv_rc}) on `ownership {sym}`",
            f"stdout={sv_out[:300]}\nstderr={sv_err[:300]}", full_code,
        ))
    else:
        try:
            sv_json = json.loads(sv_out.strip())
            if sv_json != cli_json:
                outcome.findings.append(Finding(
                    case.seed, case.category, case.template, "OWNERSHIP_SERVE_PARITY", "P1_PARITY",
                    f"`qq serve` vs CLI `ownership {sym} --json` mismatch",
                    f"cli  ={json.dumps(cli_json)}\nserve={json.dumps(sv_json)}", full_code,
                ))
        except json.JSONDecodeError as exc:
            outcome.findings.append(Finding(
                case.seed, case.category, case.template, "OWNERSHIP_SERVE_BAD_JSON", "P1_PARITY",
                f"[selfhost] `qq serve` returned invalid JSON for `ownership {sym}`: {exc}",
                f"stdout={sv_out[:300]}", full_code,
            ))

    # 3. Human-mode `qq ownership <sym> main.qq`
    hm_rc, hm_out, hm_err, hm_to = _run_cmd([selfhost_bin, "ownership", sym, "main.qq"], env, timeout, sub)
    if not hm_to and ((hm_rc == 0) != expect_ok):
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "OWNERSHIP_HUMAN_RC", "P1_PARITY",
            f"`qq ownership {sym}` human rc={hm_rc} disagreed with expect_ok={expect_ok}",
            f"stdout={hm_out[:200]}\nstderr={hm_err[:200]}", full_code,
        ))
    elif not hm_to and expect_ok and oq.get("human_expect") and oq["human_expect"] not in hm_out:
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "OWNERSHIP_HUMAN_OUT", "P1_PARITY",
            f"`qq ownership {sym}` human output missing {oq['human_expect']!r}",
            f"stdout={hm_out[:300]}", full_code,
        ))

    # 4. Stage 0 `qq ownership <sym> --json main.qq` (when Stage 0 can execute/delegate `ownership`)
    s0o_rc, s0o_out, s0o_err, s0o_to = _run_cmd([stage0_bin, "ownership", sym, "--json", "main.qq"], env, timeout, sub)
    if s0o_to:
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "OWNERSHIP_STAGE0_HANG", "P0_HANG",
            f"[stage0] `qq ownership {sym} --json` timed out", "", full_code,
        ))
    elif s0o_rc is not None and s0o_rc < 0:
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "COMPILER_CRASH", "P0_CRASH",
            f"[stage0] `qq ownership {sym} --json` crashed ({_fmt_rc(s0o_rc)})", s0o_err[:400], full_code,
        ))
    elif s0o_out.strip().startswith("{"):
        try:
            s0_json = json.loads(s0o_out)
            if (s0o_rc == 0) != (sh_rc == 0) or s0_json != cli_json:
                outcome.findings.append(Finding(
                    case.seed, case.category, case.template, "OWNERSHIP_S0_SH_DIFF", "P1_PARITY",
                    f"Stage 0 vs Selfhost `ownership {sym} --json` mismatch",
                    f"S0(rc={s0o_rc})={json.dumps(s0_json)}\nSH(rc={sh_rc})={json.dumps(cli_json)}", full_code,
                ))
        except json.JSONDecodeError:
            pass

    # 5. Stage 0 <-> Selfhost `check` parity on `main.qq` AND optional behavioral contract cross-check
    check_file = os.path.join(sub, "main.qq")
    expect_chk_ok = "expect_compile_err" not in oq
    if oq.get("behavior_code"):
        check_file = os.path.join(sub, "behavior.qq")
        beh_src = _merge_qq_imports(case.code, oq["behavior_code"])
        with open(check_file, "w", encoding="utf-8") as fh:
            fh.write(beh_src)
        expect_chk_ok = bool(oq.get("behavior_expect_accept", True))
    c0_rc, c0_out, c0_err, c0_to = _run_cmd([stage0_bin, "check", check_file], env, timeout, ROOT)
    c1_rc, c1_out, c1_err, c1_to = _run_cmd([selfhost_bin, "check", check_file], env, timeout, ROOT)
    c0_codes = sorted(set(DIAG_RE.findall(c0_out + "\n" + c0_err)))
    c1_codes = sorted(set(DIAG_RE.findall(c1_out + "\n" + c1_err)))
    outcome.s0_rc = -999 if c0_rc is None else c0_rc
    outcome.sh_rc = -999 if c1_rc is None else c1_rc
    outcome.s0_codes = c0_codes
    outcome.sh_codes = c1_codes
    if c0_to or c1_to:
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "COMPILER_HANG", "P0_HANG",
            "ownership behavioral `qq check` timed out", "", full_code,
        ))
    elif (c0_rc == 0) != (c1_rc == 0):
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "PARITY_ACCEPT", "P1_PARITY",
            f"ownership behavioral check mismatch: S0={'PASS' if c0_rc == 0 else ','.join(c0_codes)} vs SH={'PASS' if c1_rc == 0 else ','.join(c1_codes)}",
            f"S0:\n{c0_err[:300]}\nSH:\n{c1_err[:300]}", full_code,
        ))
    elif c0_rc != 0 and c0_codes != c1_codes:
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "PARITY_CODE", "P1_PARITY",
            f"ownership behavioral error-code mismatch: S0={c0_codes} vs SH={c1_codes}",
            f"S0:\n{c0_err[:300]}\nSH:\n{c1_err[:300]}", full_code,
        ))
    elif (c0_rc == 0) != expect_chk_ok:
        kind = "FALSE_POSITIVE_REJECT" if expect_chk_ok else "SOUNDNESS_UNEXPECTED_ACCEPT"
        sev = "P1_PARITY" if expect_chk_ok else "P0_SOUNDNESS"
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, kind, sev,
            f"ownership behavioral cross-check expected accept={expect_chk_ok}, got S0={c0_rc} SH={c1_rc}",
            f"S0:\n{c0_err[:300]}\nSH:\n{c1_err[:300]}", full_code,
        ))

    return outcome


def evaluate_seed(
    case: GeneratedCase,
    stage0_bin: str,
    selfhost_bin: str,
    work_dir: str,
    env: dict[str, str],
    timeout: float,
    run_interp: bool,
    run_c11: bool = True,
    run_leaks: bool = True,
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

    if case.ownership_query is not None:
        return _evaluate_ownership_query(case, stage0_bin, selfhost_bin, sub, env, timeout, full_code)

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

    # Precision check for explicit Must-ACCEPT templates
    if case.expect_accept is True and (s0_rc != 0 or sh_rc != 0):
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "FALSE_POSITIVE_REJECT", "P1_PARITY",
            f"expected ACCEPT, got S0={'PASS' if s0_rc == 0 else ','.join(s0_codes) or _fmt_rc(s0_rc)} SH={'PASS' if sh_rc == 0 else ','.join(sh_codes) or _fmt_rc(sh_rc)}",
            f"S0:\n{s0_err[:400]}\nSH:\n{sh_err[:400]}", full_code,
        ))

    # Compile and run whenever at least one compiler accepts (exposes one-sided soundness escapes too!)
    if s0_rc == 0 or sh_rc == 0:
        out_bin = os.path.join(sub, "prog")
        if sh_rc == 0:
            runner_lbl = TARGET if s0_rc == 0 else f"{TARGET}:sh"
            runner = RUNNER
            build_cmd = [selfhost_bin, "build", "-t", TARGET, "-o", out_bin, src]
        else:
            runner_lbl = "native:s0"
            runner = ()
            build_cmd = [stage0_bin, "build", "-t", "native", "-O0", "-o", out_bin, src]
        b_rc, b_out, b_err, b_to = _run_cmd(build_cmd, env, timeout, ROOT)
        runtime_stdout: Optional[str] = None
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
            outcome.runtime = runner_lbl
            r_rc, r_out, r_err, r_to = _run_cmd([*runner, out_bin], env, timeout, sub)
            runtime_stdout = r_out.strip()
            fnd = verify_runtime_output(case, runner_lbl, r_rc, r_out, r_err, r_to)
            if fnd:
                fnd.code = full_code
                outcome.findings.append(fnd)
            elif run_leaks and case.check_leaks and HAS_MACOS_LEAKS and not runner and s0_rc == 0 and sh_rc == 0 and r_rc == 0:
                outcome.ran_leaks = True
                lfnd = _run_leak_check(case, runner_lbl, out_bin, env, timeout, sub, full_code)
                if lfnd:
                    outcome.findings.append(lfnd)
            try:
                os.unlink(out_bin)
            except OSError:
                pass

        # C11 (-t native) differential & leak verification when requested
        if run_c11 and case.check_c11 and s0_rc == 0 and sh_rc == 0:
            out_c11 = os.path.join(sub, "prog_c11")
            cb_rc, cb_out, cb_err, cb_to = _run_cmd([stage0_bin, "build", "-t", "native", "-O0", "-o", out_c11, src], env, timeout, ROOT)
            if cb_to:
                outcome.findings.append(Finding(
                    case.seed, case.category, case.template, "BUILD_HANG_C11", "P0_HANG",
                    f"[c11] build timed out after {timeout}s", "", full_code,
                ))
            elif cb_rc != 0:
                outcome.findings.append(Finding(
                    case.seed, case.category, case.template, "BUILD_FAIL_C11", "P0_CRASH",
                    f"[c11] check passed but build failed ({_fmt_rc(cb_rc or 0)})",
                    f"{cb_out[:200]}\n{cb_err[:400]}", full_code,
                ))
            else:
                outcome.ran_c11 = True
                cr_rc, cr_out, cr_err, cr_to = _run_cmd([out_c11], env, timeout, sub)
                fnd_c = verify_runtime_output(case, "c11", cr_rc, cr_out, cr_err, cr_to)
                if fnd_c:
                    fnd_c.code = full_code
                    if not any(f.kind == fnd_c.kind for f in outcome.findings):
                        outcome.findings.append(fnd_c)
                else:
                    if runtime_stdout is not None and cr_rc == 0 and cr_out.strip() != runtime_stdout:
                        if not any(f.severity == "P0_SOUNDNESS" for f in outcome.findings):
                            outcome.findings.append(Finding(
                                case.seed, case.category, case.template, "BACKEND_DIFF_C11", "P1_PARITY",
                                f"{runner_lbl} vs c11 output mismatch: {runner_lbl}={runtime_stdout!r} vs c11={cr_out.strip()!r}",
                                "", full_code,
                            ))
                    if run_leaks and case.check_leaks and HAS_MACOS_LEAKS and cr_rc == 0:
                        outcome.ran_leaks = True
                        lfnd_c = _run_leak_check(case, "c11", out_c11, env, timeout, sub, full_code)
                        if lfnd_c:
                            outcome.findings.append(lfnd_c)
                try:
                    os.unlink(out_c11)
                except OSError:
                    pass

        if run_interp and case.single_threaded and s0_rc == 0 and sh_rc == 0:
            outcome.ran_interp = True
            i_rc, i_out, i_err, i_to = _run_cmd([stage0_bin, "run", "-t", "interp", src], env, timeout, sub)
            fnd_i = verify_runtime_output(case, "interp", i_rc, i_out, i_err, i_to)
            if fnd_i:
                fnd_i.code = full_code
                # Only record if not duplicate of exact same finding on the first backend
                if not any(f.kind == fnd_i.kind for f in outcome.findings):
                    outcome.findings.append(fnd_i)
            elif runtime_stdout is not None and i_rc == 0 and i_out.strip() != runtime_stdout:
                if not any(f.severity == "P0_SOUNDNESS" for f in outcome.findings):
                    outcome.findings.append(Finding(
                        case.seed, case.category, case.template, "BACKEND_DIFF", "P1_PARITY",
                        f"{runner_lbl} vs interp output mismatch: {runner_lbl}={runtime_stdout!r} vs interp={i_out.strip()!r}",
                        "", full_code,
                    ))

        # Explicit Must-REJECT soundness guard: flag unexpected accept even if runtime didn't visibly corrupt memory
        if case.expect_accept is False and s0_rc == 0 and sh_rc == 0:
            if not any(f.severity in ("P0_SOUNDNESS", "P0_CRASH", "P0_HANG") for f in outcome.findings):
                outcome.findings.append(Finding(
                    case.seed, case.category, case.template, "SOUNDNESS_UNEXPECTED_ACCEPT", "P0_SOUNDNESS",
                    "both compilers accepted an invalid program that must be rejected",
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
    ap.add_argument("--wave", choices=("all", "1", "2", "3", "4"), default="all", help="Template wave selection (default all)")
    ap.add_argument("--timeout", type=float, default=12.0, help="Per-subprocess timeout in seconds (default 12s)")
    ap.add_argument("-j", "--jobs", type=int, default=min(len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else (os.cpu_count() or 2), 4), help="Parallel worker count (default min(cpus, 4))")
    ap.add_argument("--skip-interp", action="store_true", help="Skip interpreter differential execution")
    ap.add_argument("--skip-c11", action="store_true", help="Skip C11 (-t native) differential execution on Wave 3/4 accepted cases")
    ap.add_argument("--skip-leaks", action="store_true", help="Skip macOS `leaks --atExit` heap-leak verification")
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
                    evaluate_seed,
                    c, stage0_bin, selfhost_bin, work_dir, env, args.timeout,
                    not args.skip_interp, not args.skip_c11, not args.skip_leaks,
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
    runtimes = Counter(o.runtime for o in outcomes if o.runtime)
    runs = "".join(f"{runtimes[name]} {name}, " for name in sorted(runtimes))
    ran_c11 = sum(1 for o in outcomes if o.ran_c11)
    ran_interp = sum(1 for o in outcomes if o.ran_interp)
    ran_leaks = sum(1 for o in outcomes if o.ran_leaks)
    ran_ownership = sum(1 for o in outcomes if o.ran_ownership)

    print(f"=== qq Safety-Property Oracle ({args.seeds} seeds, wave={args.wave}, {elapsed:.2f}s) ===")
    print(f"Compilers : stage0={stage0_bin}")
    print(f"            selfhost={selfhost_bin}")
    if RUNNER and runtimes[TARGET] + runtimes[f"{TARGET}:sh"]:
        print(f"Runner    : {TARGET} via {RUNNER[0]}")
    own_str = f", {ran_ownership} ownership-queried" if ran_ownership else ""
    print(f"Checked   : {len(outcomes)} total | {both_accept} both-accept ({runs}{ran_c11} c11, {ran_interp} interp, {ran_leaks} leak-checked{own_str}) | {both_reject} both-reject")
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
            "runtimes": runtimes,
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
