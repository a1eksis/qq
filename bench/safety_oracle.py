#!/usr/bin/env python3
"""Independent randomized safety-property oracle for qq (Stage 0 vs Selfhost + Runtime).

Generates deterministic, seed-driven 100% safe `.qq` programs (zero `trust` and
zero `uses mem` in caller code, except explicit `trust arena` view fixtures) with
instrumented runtime probes across six domains:

  1. indirect    — `*p = ...`, `p.f = ...`, `sl[i] = ...`, `v.as_slice()[i] = ...`,
                   deref copies `s2 = *p`, `*pp` escapes, DAG borrow shadowing
  2. closure     — `Fn(...)` capturing `self`, locals, pointers, slices, owners,
                   params; closure launder, capture close, alias close, HOFs
  3. control     — `use`, `defer`, `with`, early `return`, `?`, `if`/`elif`/`else`,
                   `match`, `while`, `for` break/continue control-flow paths
  4. concurrency — `par.Shared<T>`, `sync.Pool`, `par.go`, `par.join2`, `par.map`,
                   `sync.Mutex`, `sync.Chan<T>`, fn-values & generic fn-values
  5. aliasing    — aliased `[]T`/`bytes`/`str`, struct/enum/opt/tuple wrappers,
                   `trust arena` views, deep `const *T` bypass probes
  6. lifecycle   — owner reassignments, partial moves, field projections, nested
                   fallible call args `f(make(), fallible()?)`, `Vec<Probe>` ops

For every seed:
  - Runs `check` on BOTH Stage 0 (`--qq`) and Selfhost (`--selfhost`), flagging
    any accept/reject or error-code parity disagreement.
  - Whenever BOTH compilers accept, compiles & runs on `aarch64` (and `interp`
    when single-threaded) and asserts all runtime safety invariants:
      * exact owner drops (`drops == created`, every tag dropped exactly once)
      * zero stale heap/stack view reads (sprayed sentinels never observed)
      * zero `const` mutations (checksum preserved)
      * zero data races (exact deterministic parallel sums)
      * zero unexpected runtime traps, crashes, hangs, or backend mismatches.

Excludes the 3 deferred nested-owner overwrite probes (`o.inn.b = ...`,
`*p = ...`, `a[0] = ...`).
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

CATEGORIES = ("indirect", "closure", "control", "concurrency", "aliasing", "lifecycle")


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

def _gen_indirect(rng: random.Random, seed: int) -> GeneratedCase:
    variant = rng.choice([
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
    ])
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


def _gen_closure(rng: random.Random, seed: int) -> GeneratedCase:
    variant = rng.choice([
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
    ])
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

    code = """main() uses io:
 x = 40
 c Fn(uint) uint = |k uint| x + k
 print_u(c(1))
"""
    return GeneratedCase(seed, "closure", "safe_closure_control", code, "const", {"want": 41})


def _gen_control(rng: random.Random, seed: int) -> GeneratedCase:
    variant = rng.choice([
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
    ])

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


def _gen_concurrency(rng: random.Random, seed: int) -> GeneratedCase:
    variant = rng.choice([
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
    ])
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


def _gen_aliasing(rng: random.Random, seed: int) -> GeneratedCase:
    variant = rng.choice([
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
    ])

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

    code = """struct W: n uint
read_const(cw const *W) uint: cw.n
main() uses io:
 w = W{n=41}
 print_u(read_const(&w))
"""
    return GeneratedCase(seed, "aliasing", "safe_const_control", code, "const", {"want": 41})


def _gen_lifecycle(rng: random.Random, seed: int) -> GeneratedCase:
    variant = rng.choice([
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
    ])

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

    code = """struct Probe: tag uint
Probe.close() uses io { print_u(tag) }
bad() Probe!err: fail err
run() Probe[2]!err uses io:
 [Probe{tag=1}, bad()?]
main() uses io:
 _ = run() !err: [Probe{tag=2}, Probe{tag=3}]
"""
    return GeneratedCase(seed, "lifecycle", "array_lit_fallible_elem", code, "drops", {"tags": [1, 2, 3]})


GENERATORS: dict[str, Callable[[random.Random, int], GeneratedCase]] = {
    "indirect": _gen_indirect,
    "closure": _gen_closure,
    "control": _gen_control,
    "concurrency": _gen_concurrency,
    "aliasing": _gen_aliasing,
    "lifecycle": _gen_lifecycle,
}


def generate_case(seed: int, category: Optional[str] = None) -> GeneratedCase:
    rng = random.Random(seed * 2654435761 + 0x9E3779B9)
    cat = category if category and category != "all" else CATEGORIES[seed % len(CATEGORIES)]
    return GENERATORS[cat](rng, seed)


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
    src = os.path.join(sub, "main.qq")
    with open(src, "w", encoding="utf-8") as fh:
        fh.write(case.code)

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
            f"[{which}] `qq check` timed out after {timeout}s", "", case.code,
        ))
        return outcome

    if (s0_rc is not None and s0_rc < 0) or (sh_rc is not None and sh_rc < 0):
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "COMPILER_CRASH", "P0_CRASH",
            f"compiler crashed: S0={_fmt_rc(s0_rc or 0)} SH={_fmt_rc(sh_rc or 0)}",
            f"S0 stderr:\n{s0_err[:400]}\nSH stderr:\n{sh_err[:400]}", case.code,
        ))
        return outcome

    # Parity checks
    if (s0_rc == 0) != (sh_rc == 0):
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "PARITY_ACCEPT", "P1_PARITY",
            f"accept/reject mismatch: S0={'PASS' if s0_rc == 0 else ','.join(s0_codes) or _fmt_rc(s0_rc)} vs SH={'PASS' if sh_rc == 0 else ','.join(sh_codes) or _fmt_rc(sh_rc)}",
            f"S0:\n{s0_err[:400]}\nSH:\n{sh_err[:400]}", case.code,
        ))
    elif s0_rc != 0 and s0_codes != sh_codes:
        outcome.findings.append(Finding(
            case.seed, case.category, case.template, "PARITY_CODE", "P1_PARITY",
            f"error-code mismatch: S0={s0_codes} vs SH={sh_codes}",
            f"S0:\n{s0_err[:400]}\nSH:\n{sh_err[:400]}", case.code,
        ))

    # If BOTH accept, compile and run on aarch64 (+ interp if single-threaded)
    if s0_rc == 0 and sh_rc == 0:
        out_bin = os.path.join(sub, "prog_a64")
        b_rc, b_out, b_err, b_to = _run_cmd([stage0_bin, "build", "-t", "aarch64", "-o", out_bin, src], env, timeout, ROOT)
        a64_stdout: Optional[str] = None
        if b_to:
            outcome.findings.append(Finding(
                case.seed, case.category, case.template, "BUILD_HANG", "P0_HANG",
                f"[aarch64] build timed out after {timeout}s", "", case.code,
            ))
        elif b_rc != 0:
            outcome.findings.append(Finding(
                case.seed, case.category, case.template, "BUILD_FAIL_AFTER_CHECK", "P0_CRASH",
                f"[aarch64] check passed but build failed ({_fmt_rc(b_rc or 0)})",
                f"{b_out[:200]}\n{b_err[:400]}", case.code,
            ))
        else:
            outcome.ran_a64 = True
            r_rc, r_out, r_err, r_to = _run_cmd([out_bin], env, timeout, sub)
            try:
                os.unlink(out_bin)
            except OSError:
                pass
            a64_stdout = r_out.strip()
            fnd = verify_runtime_output(case, "aarch64", r_rc, r_out, r_err, r_to)
            if fnd:
                outcome.findings.append(fnd)

        if run_interp and case.single_threaded:
            outcome.ran_interp = True
            i_rc, i_out, i_err, i_to = _run_cmd([stage0_bin, "run", "-t", "interp", src], env, timeout, sub)
            fnd_i = verify_runtime_output(case, "interp", i_rc, i_out, i_err, i_to)
            if fnd_i:
                # Only record if not duplicate of exact same soundness finding on a64
                if not any(f.kind == fnd_i.kind for f in outcome.findings):
                    outcome.findings.append(fnd_i)
            elif a64_stdout is not None and i_rc == 0 and i_out.strip() != a64_stdout:
                if not any(f.severity == "P0_SOUNDNESS" for f in outcome.findings):
                    outcome.findings.append(Finding(
                        case.seed, case.category, case.template, "BACKEND_DIFF", "P1_PARITY",
                        f"aarch64 vs interp output mismatch: a64={a64_stdout!r} vs interp={i_out.strip()!r}",
                        "", case.code,
                    ))

    return outcome


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Independent randomized safety-property oracle for qq")
    ap.add_argument("--seeds", type=int, default=24, help="Number of deterministic seeds to run (default 24, fast CI <=15s)")
    ap.add_argument("--start-seed", type=int, default=0, help="Starting seed index (default 0)")
    ap.add_argument("--qq", default=DEFAULT_STAGE0, help=f"Stage 0 compiler binary (default {DEFAULT_STAGE0})")
    ap.add_argument("--selfhost", default=DEFAULT_SELFHOST, help=f"Selfhost compiler binary (default {DEFAULT_SELFHOST})")
    ap.add_argument("--category", choices=("all", *CATEGORIES), default="all")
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

    cases = [generate_case(args.start_seed + i, args.category) for i in range(args.seeds)]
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
