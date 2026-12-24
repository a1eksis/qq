#!/usr/bin/env python3
"""30-Core Continuous Full-Grammar Soundness Fuzzer for `qq` (`bench/fuzz_soundness.py`).

Generates deterministic, seed-driven, 0-trust, 0-`uses mem`, 0-`extern` safe `qq`
programs exercising temporal/aliasing/lifetime corners across structs, views,
owners, pointers, `use`, closures (`Fn`, `OwnedFn`), `iface`, `fn(...)` pointers,
`Cell`, `Arena`, `Vec`, `Buf`, `OwnedStrMap`, `StrMap`, optionals, enums, tuples,
arrays/slices/casts, `defer`, `with`, `?`/`catch`/`!`, loops, and rebindings.

Dual-oracle pipeline:
  Step A: Check every program with BOTH Stage 0 (`target/release/qqc check --json`)
          and Selfhost (`bin/qq check --json`). Record any accept/reject or
          diagnostic-code parity mismatch or compiler crash.
  Step B: For every program accepted by either compiler (0 `trust`), run it under:
            1. `bin/qq run -t interp --strict-borrows` (catches Tree-Borrows
               aliasing/provenance/UAF traps `0x20`/`0x27`/`0x28`, etc.)
            2. Clang C11 with `-fsanitize=address,undefined -fno-sanitize-recover=all`
               and `ASAN_OPTIONS=detect_leaks=1:detect_stack_use_after_return=1:...`
               (batch-compiled in groups with automatic binary isolation on failure!)
  Step C: Any runtime sanitizer error, leak, strict-borrow trap, or compiler crash
          on an accepted 0-`trust` program is automatically line-minimized and saved
          into `--hits-dir` with seed metadata and standalone repro `.qq` file.

Usage:
  QQ_STD=std python3 bench/fuzz_soundness.py --quick
  QQ_STD=std python3 bench/fuzz_soundness.py --count 3000 --jobs 24 --seed 1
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
import threading
import time
from typing import Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
STD_DIR = ROOT / "std"
DEFAULT_STAGE0 = ROOT / "target" / "release" / "qqc"
DEFAULT_SELFHOST = ROOT / "bin" / "qq"
DEFAULT_HITS_DIR = Path(tempfile.gettempdir()) / "qq_fuzz_soundness_hits"

CLANG_BIN = shutil.which("clang") or "/usr/bin/clang"
CLANG_SAN_FLAGS = [
    "-std=c11",
    "-O0",
    "-gline-tables-only",
    "-fno-omit-frame-pointer",
    "-fno-strict-aliasing",
    "-ffp-contract=off",
    "-fsanitize=address,undefined",
    "-fno-sanitize-recover=all",
]

ASAN_OPTIONS = (
    "detect_leaks=1:"
    "detect_stack_use_after_return=1:"
    "strict_string_checks=1:"
    "check_initialization_order=1:"
    "strict_init_order=1:"
    "abort_on_error=1"
)
UBSAN_OPTIONS = "print_stacktrace=1:halt_on_error=1"

DIAG_RE = re.compile(r"\b(E\d{3})\b")
TRAP_RE = re.compile(r"qq trap\s+(0x[0-9a-fA-F]+|\d+)")
ALIAS_RE = re.compile(r"\[interp\]\s+ALIAS VIOLATION[^\n]*")

# Trap codes from selfhost/src/interp_rt.qq that indicate memory/soundness bugs in 0-trust code.
SOUNDNESS_TRAP_CODES = {
    0x20,  # TRAP_MEM (UAF / OOB / invalid memory / double-free)
    0x23,  # TRAP_CALL (bad indirect call / vtable corruption)
    0x25,  # TRAP_RACE
    0x27,  # TRAP_ALIAS (strict-borrows Tree-Borrows violation)
    0x28,  # TRAP_UNINIT (uninitialized read)
}
# Benign traps (e.g. TRAP_ASSERT=1, TRAP_BOUNDS=5, TRAP_DIV0=16, TRAP_UNHANDLED=17) can still
# happen only if generated logic trips an assertion; we design generator to avoid them and flag
# unexpected traps separately if desired, while strictly flagging all soundness traps + sanitizers.


def _avail_cpus() -> int:
    try:
        return len(os.sched_getaffinity(0))
    except AttributeError:
        return os.cpu_count() or 1


def _base_env(std_dir: Path) -> Dict[str, str]:
    env = os.environ.copy()
    env["QQ_STD"] = str(std_dir)
    env["ASAN_OPTIONS"] = ASAN_OPTIONS
    env["UBSAN_OPTIONS"] = UBSAN_OPTIONS
    env["DEBUGINFOD_URLS"] = ""
    return env


def _parse_trap_code(text: str) -> Optional[int]:
    m = TRAP_RE.search(text)
    if not m:
        return None
    raw = m.group(1)
    try:
        return int(raw, 16) if raw.startswith("0x") or raw.startswith("0X") else int(raw)
    except ValueError:
        return None


def _run_cmd(
    cmd: Sequence[str],
    env: Dict[str, str],
    cwd: str,
    timeout_s: float = 15.0,
) -> Tuple[int, str, str, bool]:
    try:
        cp = subprocess.run(
            list(cmd),
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout_s,
        )
        return cp.returncode, cp.stdout, cp.stderr, False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return -999, out, err, True


# =============================================================================
# 1. Rich Safe-qq Program Generator (0 trust, 0 uses mem, 0 extern)
# =============================================================================
#
# Architecture:
#   Every generated case has a shared header of domain types/helpers (optional
#   per-module prefix so batches can combine accepted cases cleanly via unique
#   function prefix `_c<seed>_`) PLUS randomized safe-qq bodies drawn from a
#   full-grammar AST/statement synthesizer AND structured adversarial feature
#   mixers covering every required construct:
#     - Nested structs & mixed owner+view structs (`Buf`, `Vec<uint>`, `Vec<str>`,
#       `mem.Arena`, `Cell<uint>`, `Cell<str.Buf>`, `OwnedStrMap`, `StrMap`, `?str`,
#       `?Buf`, `str[2]`, `byte[4]`)
#     - Pointer aliases (`p = &x`, `q = &p.f`), mutable params (`use`), helper
#       functions returning views/owners, closures (`Fn`, `OwnedFn`), `iface`
#       methods, `fn(...)` pointers
#     - Control flow & sugar: `if`/`elif`/`else`, `if x = opt`, `while`, `for`,
#       `match`, `??`, `?`, `catch`, `defer`, `with`, tuple unpacks,
#       array-to-view conversions & casts (`a as const []byte`), `Cell.swap`,
#       `Vec.push`/`clear`/`pop`/`extend_slice`, `Buf.push`/`clear`, `.close()`,
#       rebinding/reassignment, loop-carried views
#
# To make every case batch-composable into a single C11/interp TU when accepted,
# each generated program exposes a canonical module layout:
#   - Standard imports (`std/str`, `std/vec`, `std/cell`, `std/mem`, `std/map`, `std/owned_map`)
#   - Common prefix types + helpers (identical across cases in a batch)
#   - Unique per-seed types/helpers/entry `_entry_<seed>() uint uses alloc`
#   - Standalone `main() uses alloc: _ = _entry_<seed>()`

SHARED_PRELUDE = """import std/box
import std/str
import std/vec
import std/cell
import std/mem
import std/map
import std/owned_map

struct FzInner:
 b str.Buf
 nums Vec<uint>
 tag uint

struct FzOuter:
 inn FzInner
 note str
 pair str[2]
 raw byte[4]

struct FzMix:
 b str.Buf
 vs Vec<str>
 cu cell.Cell<uint>
 opt_s ?str
 opt_b ?str.Buf
 om owned_map.OwnedStrMap<str.Buf>
 sm map.StrMap
 ar mem.Arena

struct FzView:
 s str
 alt str
 tag uint

enum FzItem:
 Empty
 View(str)
 Own(str.Buf)
 Both(str, str.Buf)
 Pair(str[2], uint)

iface FzReader:
 fz_score() uint
 fz_peek() str

iface FzMut:
 fz_mutate() uint uses alloc

FzInner.fz_score() uint: b.len + nums.len + tag
FzInner.fz_peek() str: b.as_str()
FzInner.fz_mutate() uint uses alloc:
 b.clear()
 for _..20: b.push("MMMMMMMMMMMMMMMM")
 nums.push(tag + 1)
 tag += 1
 b.len + nums.len

FzView.fz_score() uint: s.len + alt.len + tag
FzView.fz_peek() str: if s.len > 0: s else: alt

_fz_bump_buf(b *str.Buf) uses alloc:
 b.clear()
 for _..24: b.push("ZZZZZZZZZZZZZZZZ")

_fz_grow_vec_u(v *Vec<uint>) uses alloc:
 for i..24: v.push(0x4141 + i)

_fz_grow_vec_s(v *Vec<str>, s str) uses alloc:
 for _..16: v.push(s)

_fz_touch_str(s str) uint:
 if s.len == 0: return 0
 (s[0] as uint) + (s[s.len - 1] as uint) + s.len

_fz_touch_bytes(bs const []byte) uint:
 if bs.len == 0: return 0
 (bs[0] as uint) + (bs[bs.len - 1] as uint) + bs.len

_fz_id_str(s str) str: s
_fz_pick_str(a, b str, left bool) str: if left: a else: b
_fz_mk_buf(k uint) str.Buf uses alloc:
 b = str.buf_new()
 b.push("payload_")
 for _..(k % 4 + 1): b.push("abcdefgh12345678")
 b

_fz_opt_buf(flag bool, k uint) ?str.Buf uses alloc:
 if !flag: return none
 _fz_mk_buf(k)

_fz_fallible_str(s str, k uint) str!e1|e2:
 if k == 0: fail e1
 if k == 1: fail e2
 s

_fz_fallible_buf(k uint) str.Buf!e1|e2 uses alloc:
 if k == 0: fail e1
 if k == 1: fail e2
 _fz_mk_buf(k)

_fz_use_inner(use inn *FzInner, extra str) uint uses alloc:
 b.push(extra)
 nums.push(tag)
 tag += 1
 b.len + nums.len + tag

_fz_use_outer_mut(use o *FzOuter) uint uses alloc:
 _fz_bump_buf(&inn.b)
 inn.nums.push(7)
 inn.b.len + note.len

_fz_call_fn(f Fn(uint) uint, x uint) uint: f(x)
_fz_call_fn_s(f Fn() str uses alloc) str uses alloc: f()
_fz_call_ofn(f OwnedFn(uint) uint, x uint) uint: f(x)
_fz_call_fp_s(f fn(str) str, s str) str: f(s)
_fz_call_fp_m(f fn(*str.Buf), b *str.Buf) uses alloc: f(b)
_fz_read_iface(r FzReader) uint: _fz_touch_str(r.fz_peek()) + r.fz_score()
_fz_mut_iface(m FzMut) uint uses alloc: m.fz_mutate()
_fz_swap_cells_u(a const *cell.Cell<uint>, b const *cell.Cell<uint>): a.swap(b)
_fz_swap_cells_b(a const *cell.Cell<str.Buf>, b const *cell.Cell<str.Buf>): a.swap(b)
_fz_pair_str(a, b str) (str, str): (a, b)
_fz_wrap_view(s str, tag uint) FzView: FzView{=s alt="lit" tag=tag}
_fz_buf_view(b const *str.Buf) str: b.as_str()
_fz_inner_view(inn const *FzInner) str: inn.b.as_str()
_fz_arr_view(a const *byte[4]) const []byte: (*a) as const []byte
_fz_rebind_buf(dst *str.Buf, k uint) uses alloc:
 nb = _fz_mk_buf(k)
 drop_val(dst)
 *dst = nb
"""


@dataclass
class VarInfo:
    name: str
    ty: str  # "buf" | "vec_u" | "vec_s" | "arena" | "cell_b" | "cell_u" | "omap" | "smap"
             # | "str" | "opt_s" | "opt_b" | "str2" | "byte4" | "inner" | "outer" | "view"
             # | "item" | "uint" | "p_buf" | "cp_buf" | "p_inner" | "p_outer" | "p_cell_u"
             # | "p_cell_b" | "fn_s" | "ofn" | "iface_r" | "iface_m" | "cbytes"
    live: bool = True
    is_param: bool = False
    is_const: bool = False


class GrammarProgramBuilder:
    """Typed, stochastic safe-qq generator that builds arbitrary statement DAGs
    mixing owners, views, aliases, control flow, closures, interfaces, and stdlib
    containers to stress both static safety checkers and dynamic sanitizers.
    """

    def __init__(self, seed: int) -> None:
        self.seed = seed
        self.rng = random.Random(seed * 0x9E3779B185EBCA87 + 0xC2B2AE3D27D4EB4F)
        self.vars: List[VarInfo] = []
        self.vid = 0
        self.lines: List[str] = []
        self.helpers: List[str] = []
        self.hid = 0
        self.family = ""
        # Bias factor controlling how aggressively we emit mutation-after-view / aliasing
        # sequences so the fuzzer produces a healthy balance (~25-45% accepted programs
        # plus dense boundary/near-valid stress tests that probe soundness holes).
        self.aggression = self.rng.choice([0.25, 0.45, 0.65, 0.85])

    def fresh(self, prefix: str) -> str:
        self.vid += 1
        return f"{prefix}{self.vid}"

    def add_var(self, name: str, ty: str, is_const: bool = False) -> VarInfo:
        v = VarInfo(name=name, ty=ty, is_const=is_const)
        self.vars.append(v)
        return v

    def by_ty(self, *tys: str) -> List[VarInfo]:
        return [v for v in self.vars if v.live and v.ty in tys]

    def pick(self, items: Sequence) -> Optional[object]:
        if not items:
            return None
        return self.rng.choice(items)

    def emit(self, line: str, indent: int = 1) -> None:
        self.lines.append(" " * indent + line)

    # --- Expression producers (always well-typed!) ---

    def expr_uint(self) -> str:
        cands = [str(self.rng.randint(0, 12))]
        for v in self.by_ty("uint"):
            cands.append(v.name)
        for v in self.by_ty("cell_u"):
            cands.append(f"{v.name}.get()")
        for v in self.by_ty("buf"):
            cands.append(f"{v.name}.len")
        for v in self.by_ty("vec_u", "vec_s"):
            cands.append(f"{v.name}.len")
        return self.rng.choice(cands)

    def expr_str(self, prefer_borrow: bool = True) -> str:
        cands: List[str] = []
        for v in self.by_ty("buf"):
            cands.append(f"{v.name}.as_str()")
            cands.append(f"_fz_buf_view(&{v.name})")
        for v in self.by_ty("p_buf", "cp_buf"):
            cands.append(f"{v.name}.as_str()")
        for v in self.by_ty("inner"):
            cands.append(f"{v.name}.b.as_str()")
            cands.append(f"_fz_inner_view(&{v.name})")
        for v in self.by_ty("p_inner"):
            cands.append(f"{v.name}.b.as_str()")
        for v in self.by_ty("outer"):
            cands.append(f"{v.name}.inn.b.as_str()")
            cands.append(f"{v.name}.note")
            cands.append(f"{v.name}.pair[0]")
        for v in self.by_ty("p_outer"):
            cands.append(f"{v.name}.inn.b.as_str()")
            cands.append(f"{v.name}.note")
        for v in self.by_ty("str"):
            cands.append(v.name)
            cands.append(f"_fz_id_str({v.name})")
        for v in self.by_ty("view"):
            cands.append(f"{v.name}.s")
            cands.append(f"{v.name}.alt")
        for v in self.by_ty("opt_s"):
            cands.append(f"({v.name} ?? \"fallback\")")
        for v in self.by_ty("str2"):
            cands.append(f"{v.name}[{self.rng.randint(0, 1)}]")
        for v in self.by_ty("arena"):
            cands.append(f"({v.name}.dup(\"arena_payload_1234\") ?? \"lit\")")
        for v in self.by_ty("vec_s"):
            cands.append(f"({v.name}.last() ?? \"empty\")")
            cands.append(f"(if {v.name}.len > 0: {v.name}.get(0) else: \"empty\")")
        for v in self.by_ty("box_b"):
            cands.append(f"{v.name}.as_ref().as_str()")
        for v in self.by_ty("box_s"):
            cands.append(f"{v.name}.get()")
        for v in self.by_ty("omap"):
            cands.append(f"(if {v.name}.len() > 0: {v.name}.key_at(0) else: \"none\")")
        for v in self.by_ty("iface_r"):
            cands.append(f"{v.name}.fz_peek()")
        for v in self.by_ty("fn_s"):
            cands.append(f"{v.name}()")
        if not cands or (not prefer_borrow and self.rng.random() < 0.25):
            cands.append(self.rng.choice(['"static_alpha"', '"beta_str"', '"k1"']))
        return self.rng.choice(cands)

    def expr_buf_owner(self) -> str:
        k = self.rng.randint(1, 6)
        choice = self.rng.randint(0, 3)
        if choice == 0:
            return f"_fz_mk_buf({k})"
        if choice == 1:
            return f"str.repeat(\"ab\", {k + 4})"
        if choice == 2:
            return f"(_fz_opt_buf({self.rng.choice(['true', 'false'])}, {k}) ?? _fz_mk_buf({k + 1}))"
        return f"(_fz_fallible_buf({k + 2}) !_: _fz_mk_buf(1))"

    # --- Initial setup: create rich mix of owners & containers ---

    def setup_owners(self) -> None:
        # Always allocate at least 1-2 heap owners so temporal bugs actually hit ASan/interp!
        n_bufs = self.rng.randint(1, 2)
        for _ in range(n_bufs):
            bn = self.fresh("b")
            self.emit(f"{bn} = _fz_mk_buf({self.rng.randint(1, 4)})")
            self.add_var(bn, "buf")

        pool = [
            "vec_u", "vec_s", "arena", "cell_b", "cell_u", "omap", "smap",
            "inner", "outer", "opt_s", "opt_b", "str2", "byte4", "view", "item",
            "box_b", "box_s",
        ]
        self.rng.shuffle(pool)
        count = self.rng.randint(3, 6)
        for kind in pool[:count]:
            self.spawn_var(kind)

    def spawn_var(self, kind: str, indent: int = 1) -> Optional[VarInfo]:
        if kind == "buf":
            n = self.fresh("b")
            self.emit(f"{n} = {self.expr_buf_owner()}", indent)
            return self.add_var(n, "buf")
        if kind == "vec_u":
            n = self.fresh("vu")
            self.emit(f"{n} = vec.new<uint>()", indent)
            self.emit(f"{n}.push({self.rng.randint(1, 9)}); {n}.push({self.rng.randint(10, 99)})", indent)
            return self.add_var(n, "vec_u")
        if kind == "vec_s":
            n = self.fresh("vs")
            s = self.expr_str()
            self.emit(f"{n} = vec.new<str>()", indent)
            self.emit(f"{n}.push({s})", indent)
            return self.add_var(n, "vec_s")
        if kind == "arena":
            n = self.fresh("ar")
            self.emit(f"{n} = mem.arena_new({self.rng.choice([32, 64, 128])})", indent)
            return self.add_var(n, "arena")
        if kind == "cell_b":
            n = self.fresh("cb")
            self.emit(f"{n} = cell.new({self.expr_buf_owner()})", indent)
            return self.add_var(n, "cell_b")
        if kind == "cell_u":
            n = self.fresh("cu")
            self.emit(f"{n} = cell.new({self.rng.randint(1, 50)} as uint)", indent)
            return self.add_var(n, "cell_u")
        if kind == "omap":
            n = self.fresh("om")
            self.emit(f"{n} = owned_map.new<str.Buf>()", indent)
            self.emit(f"{n}.set(\"k1\", _fz_mk_buf(2))", indent)
            return self.add_var(n, "omap")
        if kind == "smap":
            n = self.fresh("sm")
            s = self.expr_str()
            self.emit(f"{n} = map.str_new()", indent)
            self.emit(f"{n}.set({s}, 7)", indent)
            return self.add_var(n, "smap")
        if kind == "inner":
            n = self.fresh("inn")
            self.emit(f"{n} = FzInner{{b=_fz_mk_buf(2) nums=vec.new<uint>() tag={self.rng.randint(1, 9)}}}", indent)
            self.emit(f"{n}.nums.push(11)", indent)
            return self.add_var(n, "inner")
        if kind == "outer":
            n = self.fresh("out")
            s1 = self.expr_str()
            s2 = self.expr_str()
            self.emit(
                f"{n} = FzOuter{{inn=FzInner{{b=_fz_mk_buf(2) nums=vec.new<uint>() tag=3}} "
                f"note={s1} pair=[{s2}, \"p2\"] raw=[65, 66, 67, 68]}}",
                indent,
            )
            return self.add_var(n, "outer")
        if kind == "opt_s":
            n = self.fresh("os")
            s = self.expr_str()
            if self.rng.random() < 0.8:
                self.emit(f"{n} ?str = {s}", indent)
            else:
                self.emit(f"{n} ?str = none", indent)
            return self.add_var(n, "opt_s")
        if kind == "opt_b":
            n = self.fresh("ob")
            if self.rng.random() < 0.75:
                self.emit(f"{n} ?str.Buf = _fz_mk_buf(2)", indent)
            else:
                self.emit(f"{n} ?str.Buf = none", indent)
            return self.add_var(n, "opt_b")
        if kind == "str2":
            n = self.fresh("sa")
            s1 = self.expr_str()
            s2 = self.expr_str()
            self.emit(f"{n} str[2] = [{s1}, {s2}]", indent)
            return self.add_var(n, "str2")
        if kind == "byte4":
            n = self.fresh("ba")
            self.emit(f"{n} byte[4] = [10, 20, 30, 40]", indent)
            return self.add_var(n, "byte4")
        if kind == "view":
            n = self.fresh("vw")
            s1 = self.expr_str()
            s2 = self.expr_str()
            self.emit(f"{n} = FzView{{s={s1} alt={s2} tag=1}}", indent)
            return self.add_var(n, "view")
        if kind == "item":
            n = self.fresh("it")
            ch = self.rng.randint(0, 3)
            if ch == 0:
                self.emit(f"{n} = FzItem.View({self.expr_str()})", indent)
            elif ch == 1:
                self.emit(f"{n} = FzItem.Own(_fz_mk_buf(2))", indent)
            elif ch == 2:
                self.emit(f"{n} = FzItem.Both({self.expr_str()}, _fz_mk_buf(1))", indent)
            else:
                self.emit(f"{n} = FzItem.Pair([{self.expr_str()}, \"q\"], 4)", indent)
            return self.add_var(n, "item")
        if kind == "box_b":
            n = self.fresh("xb")
            self.emit(f"{n} = box.new(_fz_mk_buf({self.rng.randint(1, 3)}))", indent)
            return self.add_var(n, "box_b")
        if kind == "box_s":
            n = self.fresh("xs")
            self.emit(f"{n} = box.new({self.expr_str()})", indent)
            return self.add_var(n, "box_s")
        return None

    # --- Statement generators (rich grammar) ---

    def emit_alias_or_view(self, indent: int = 1, register_var: bool = True) -> bool:
        ops = ["str_view", "ptr_alias", "cbytes_cast", "tuple_unpack", "closure_view", "iface_bind", "owned_fn", "cell_alias", "fn_ptr"]
        op = self.rng.choice(ops)
        before = len(self.lines)
        if op == "str_view":
            n = self.fresh("s")
            src = self.expr_str()
            style = self.rng.randint(0, 3)
            if style == 0:
                self.emit(f"{n} = {src}", indent)
            elif style == 1:
                self.emit(f"{n} = _fz_pick_str({src}, \"fallback\", {self.rng.choice(['true', 'false'])})", indent)
            elif style == 2:
                self.emit(f"{n} = _fz_fallible_str({src}, {self.rng.choice([2, 3])}) !_: \"err\"", indent)
            else:
                self.emit(f"{n} = _fz_call_fp_s(_fz_id_str, {src})", indent)
            if register_var:
                self.add_var(n, "str")
        elif op == "ptr_alias":
            cands = self.by_ty("buf", "inner", "outer", "cell_u", "cell_b")
            v = self.pick(cands)
            if v is None:
                return False
            if v.ty == "buf":
                n = self.fresh("pb")
                if self.rng.random() < 0.5:
                    self.emit(f"{n} *str.Buf = &{v.name}", indent)
                    if register_var:
                        self.add_var(n, "p_buf")
                else:
                    self.emit(f"{n} const *str.Buf = &{v.name}", indent)
                    if register_var:
                        self.add_var(n, "cp_buf", is_const=True)
            elif v.ty == "inner":
                if self.rng.random() < 0.5:
                    n = self.fresh("pi")
                    self.emit(f"{n} *FzInner = &{v.name}", indent)
                    if register_var:
                        self.add_var(n, "p_inner")
                else:
                    n = self.fresh("pb")
                    self.emit(f"{n} *str.Buf = &{v.name}.b", indent)
                    if register_var:
                        self.add_var(n, "p_buf")
            elif v.ty == "outer":
                ch = self.rng.randint(0, 2)
                if ch == 0:
                    n = self.fresh("po")
                    self.emit(f"{n} *FzOuter = &{v.name}", indent)
                    if register_var:
                        self.add_var(n, "p_outer")
                elif ch == 1:
                    n = self.fresh("pi")
                    self.emit(f"{n} *FzInner = &{v.name}.inn", indent)
                    if register_var:
                        self.add_var(n, "p_inner")
                else:
                    n = self.fresh("pb")
                    self.emit(f"{n} *str.Buf = &{v.name}.inn.b", indent)
                    if register_var:
                        self.add_var(n, "p_buf")
            elif v.ty == "cell_u":
                n = self.fresh("pcu")
                self.emit(f"{n} const *cell.Cell<uint> = &{v.name}", indent)
                if register_var:
                    self.add_var(n, "p_cell_u", is_const=True)
            elif v.ty == "cell_b":
                n = self.fresh("pcb")
                self.emit(f"{n} const *cell.Cell<str.Buf> = &{v.name}", indent)
                if register_var:
                    self.add_var(n, "p_cell_b", is_const=True)
        elif op == "cbytes_cast":
            ba = self.pick(self.by_ty("byte4"))
            out = self.pick(self.by_ty("outer"))
            if ba is not None:
                n = self.fresh("cb")
                if self.rng.random() < 0.5:
                    self.emit(f"{n} = {ba.name} as const []byte", indent)
                else:
                    self.emit(f"{n} = _fz_arr_view(&{ba.name})", indent)
                if register_var:
                    self.add_var(n, "cbytes")
            elif out is not None:
                n = self.fresh("cb")
                self.emit(f"{n} = {out.name}.raw as const []byte", indent)
                if register_var:
                    self.add_var(n, "cbytes")
        elif op == "tuple_unpack":
            n1 = self.fresh("ts")
            n2 = self.fresh("tu")
            s1 = self.expr_str()
            s2 = self.expr_str()
            self.emit(f"{n1}, {n2} = _fz_pair_str({s1}, {s2})", indent)
            if register_var:
                self.add_var(n1, "str")
                self.add_var(n2, "str")
        elif op == "closure_view":
            n = self.fresh("cl")
            s = self.expr_str()
            self.emit(f"{n} = || {{ {s} }}", indent)
            if register_var:
                self.add_var(n, "fn_s")
        elif op == "owned_fn":
            n = self.fresh("ofn")
            k = self.rng.randint(1, 5)
            self.emit(f"{n} = _fz_mk_ofn_{self.seed}({k})", indent)
            if register_var:
                self.add_var(n, "ofn")
        elif op == "iface_bind":
            inn = self.pick(self.by_ty("inner"))
            vw = self.pick(self.by_ty("view"))
            if inn is not None and self.rng.random() < 0.5:
                n = self.fresh("im")
                self.emit(f"{n} FzMut = &{inn.name}", indent)
                if register_var:
                    self.add_var(n, "iface_m")
            elif inn is not None:
                n = self.fresh("ir")
                self.emit(f"{n} FzReader = &{inn.name}", indent)
                if register_var:
                    self.add_var(n, "iface_r")
            elif vw is not None:
                n = self.fresh("ir")
                self.emit(f"{n} FzReader = &{vw.name}", indent)
                if register_var:
                    self.add_var(n, "iface_r")
        elif op == "cell_alias":
            cb_list = self.by_ty("cell_b")
            cu_list = self.by_ty("cell_u")
            if len(cb_list) >= 2:
                a, b = self.rng.sample(cb_list, 2)
                if self.rng.random() < 0.5:
                    self.emit(f"{a.name}.swap(&{b.name})", indent)
                else:
                    self.emit(f"_fz_swap_cells_b(&{a.name}, &{b.name})", indent)
            elif len(cu_list) >= 2:
                a, b = self.rng.sample(cu_list, 2)
                if self.rng.random() < 0.5:
                    self.emit(f"{a.name}.swap(&{b.name})", indent)
                else:
                    self.emit(f"_fz_swap_cells_u(&{a.name}, &{b.name})", indent)
            elif len(cb_list) == 1:
                a = cb_list[0]
                n = self.fresh("oldb")
                self.emit(f"{n} = {a.name}.replace({self.expr_buf_owner()})", indent)
                if register_var:
                    self.add_var(n, "buf")
            elif len(cu_list) == 1:
                a = cu_list[0]
                self.emit(f"{a.name}.set({self.rng.randint(1, 99)} as uint)", indent)
        elif op == "fn_ptr":
            s = self.expr_str()
            n = self.fresh("fps")
            self.emit(f"fp_{n} fn(str) str = _fz_id_str", indent)
            self.emit(f"{n} = fp_{n}({s})", indent)
            if register_var:
                self.add_var(n, "str")
        return len(self.lines) > before

    def emit_mutation(self, indent: int = 1) -> None:
        cands = self.by_ty(
            "buf", "p_buf", "vec_u", "vec_s", "arena", "cell_u", "p_cell_u", "cell_b", "p_cell_b",
            "omap", "smap", "inner", "p_inner", "outer", "p_outer",
            "byte4", "str2", "iface_m", "opt_b", "view", "str", "box_b", "box_s",
        )
        if not cands:
            return
        v = self.rng.choice(cands)
        if v.ty == "buf":
            ch = self.rng.randint(0, 5)
            if ch == 0:
                self.emit(f"_fz_bump_buf(&{v.name})", indent)
            elif ch == 1:
                self.emit(f"{v.name}.clear(); {v.name}.push(\"cleared_and_reallocated_0123456789\")", indent)
            elif ch == 2:
                self.emit(f"for _..12: {v.name}.push(\"GROW_BUF_DATA_!\")", indent)
            elif ch == 3:
                self.emit(f"{v.name} = _fz_mk_buf({self.rng.randint(1, 5)})", indent)
            elif ch == 4:
                self.emit(f"_fz_call_fp_m(_fz_bump_buf, &{v.name})", indent)
            else:
                self.emit(f"{v.name}.close()", indent)
                v.live = False
        elif v.ty == "p_buf":
            ch = self.rng.randint(0, 2)
            if ch == 0:
                self.emit(f"_fz_bump_buf({v.name})", indent)
            elif ch == 1:
                self.emit(f"{v.name}.clear(); {v.name}.push(\"ptr_mut_0123456789abcdef\")", indent)
            else:
                self.emit(f"_fz_rebind_buf({v.name}, {self.rng.randint(1, 4)})", indent)
        elif v.ty == "vec_u":
            ch = self.rng.randint(0, 4)
            if ch == 0:
                self.emit(f"_fz_grow_vec_u(&{v.name})", indent)
            elif ch == 1:
                self.emit(f"{v.name}.clear()", indent)
                self.emit(f"{v.name}.push(42)", indent)
            elif ch == 2:
                self.emit(f"_ = {v.name}.pop()", indent)
            elif ch == 3:
                pn = self.fresh("am")
                self.emit(f"if {pn} = {v.name}.at_mut(0): *{pn} += 1", indent)
            else:
                en = self.fresh("ext")
                self.emit(f"{en} uint[3] = [1, 2, 3]", indent)
                self.emit(f"{v.name}.extend_slice({en}[..])", indent)
        elif v.ty == "vec_s":
            ch = self.rng.randint(0, 4)
            if ch == 0:
                self.emit(f"_fz_grow_vec_s(&{v.name}, {self.expr_str()})", indent)
            elif ch == 1:
                self.emit(f"{v.name}.clear()", indent)
            elif ch == 2:
                self.emit(f"_ = {v.name}.pop()", indent)
            elif ch == 3:
                pn = self.fresh("am")
                self.emit(f"if {pn} = {v.name}.at_mut(0): *{pn} = {self.expr_str()}", indent)
            else:
                sa = self.pick(self.by_ty("str2"))
                if sa is not None:
                    self.emit(f"{v.name}.extend_slice({sa.name}[..])", indent)
                else:
                    self.emit(f"{v.name}.push({self.expr_str()})", indent)
        elif v.ty == "arena":
            ch = self.rng.randint(0, 2)
            if ch == 0:
                self.emit(f"{v.name}.reset(); _ = {v.name}.dup(\"OVERWRITTEN_ARENA_BYTES\")", indent)
            elif ch == 1:
                self.emit(f"{v.name}.close()", indent)
                v.live = False
            else:
                self.emit(f"{v.name} = mem.arena_new(64)", indent)
        elif v.ty in ("cell_u", "p_cell_u"):
            cu_list = self.by_ty("cell_u")
            if cu_list and self.rng.random() < 0.5:
                other = self.rng.choice(cu_list)
                self.emit(f"{v.name}.swap(&{other.name})", indent)
            else:
                self.emit(f"{v.name}.set({self.rng.randint(1, 99)} as uint)", indent)
        elif v.ty in ("cell_b", "p_cell_b"):
            cb_list = self.by_ty("cell_b")
            if cb_list and self.rng.random() < 0.5:
                other = self.rng.choice(cb_list)
                self.emit(f"{v.name}.swap(&{other.name})", indent)
            else:
                self.emit(f"_ = {v.name}.replace({self.expr_buf_owner()})", indent)
        elif v.ty == "omap":
            ch = self.rng.randint(0, 2)
            if ch == 0:
                self.emit(f"for j..10: {v.name}.set(f\"k{{j}}\", _fz_mk_buf(1))", indent)
            elif ch == 1:
                self.emit(f"_ = {v.name}.remove(\"k1\")", indent)
            else:
                self.emit(f"{v.name}.clear()", indent)
        elif v.ty == "smap":
            ch = self.rng.randint(0, 2)
            if ch == 0:
                self.emit(f"{v.name}.set({self.expr_str()}, 99)", indent)
            elif ch == 1:
                self.emit(f"_ = {v.name}.remove(\"k1\")", indent)
            else:
                self.emit(f"{v.name}.clear()", indent)
        elif v.ty == "inner":
            ch = self.rng.randint(0, 2)
            if ch == 0:
                self.emit(f"_ = _fz_use_inner(&{v.name}, \"more_data_for_realloc\")", indent)
            elif ch == 1:
                self.emit(f"_fz_bump_buf(&{v.name}.b)", indent)
            else:
                self.emit(f"_ = {v.name}.fz_mutate()", indent)
        elif v.ty == "p_inner":
            self.emit(f"_ = _fz_use_inner({v.name}, \"more_data_via_ptr\")", indent)
        elif v.ty == "outer":
            ch = self.rng.randint(0, 2)
            if ch == 0:
                self.emit(f"_ = _fz_use_outer_mut(&{v.name})", indent)
            elif ch == 1:
                self.emit(f"{v.name}.note = {self.expr_str()}; {v.name}.raw[0] = 99", indent)
            else:
                self.emit(f"_fz_bump_buf(&{v.name}.inn.b)", indent)
        elif v.ty == "p_outer":
            self.emit(f"_ = _fz_use_outer_mut({v.name})", indent)
        elif v.ty == "byte4":
            self.emit(f"{v.name}[0] = 0x7f; {v.name}[3] = 0x55", indent)
        elif v.ty == "str2":
            self.emit(f"{v.name}[0] = {self.expr_str()}", indent)
        elif v.ty == "iface_m":
            self.emit(f"_ = _fz_mut_iface({v.name})", indent)
        elif v.ty == "opt_b":
            self.emit(f"{v.name} = _fz_opt_buf({self.rng.choice(['true', 'false'])}, 3)", indent)
        elif v.ty == "view":
            self.emit(f"{v.name}.s = {self.expr_str()}; {v.name}.tag += 1", indent)
        elif v.ty == "str":
            self.emit(f"{v.name} = {self.expr_str()}", indent)
        elif v.ty == "box_b":
            ch = self.rng.randint(0, 4)
            if ch == 0:
                self.emit(f"_fz_bump_buf({v.name}.as_mut())", indent)
            elif ch == 1:
                self.emit(f"{v.name}.set(_fz_mk_buf(3))", indent)
            elif ch == 2:
                self.emit(f"_ = {v.name}.replace(_fz_mk_buf(2))", indent)
            elif ch == 3:
                self.emit(f"_ = {v.name}.take()", indent)
                v.live = False
            else:
                self.emit(f"{v.name}.close()", indent)
                v.live = False
        elif v.ty == "box_s":
            ch = self.rng.randint(0, 2)
            if ch == 0:
                self.emit(f"{v.name}.set({self.expr_str()})", indent)
            elif ch == 1:
                self.emit(f"*{v.name}.as_mut() = {self.expr_str()}", indent)
            else:
                self.emit(f"_ = {v.name}.replace({self.expr_str()})", indent)

    def emit_read(self, indent: int = 1) -> None:
        cands = self.by_ty(
            "str", "cbytes", "view", "cell_u", "p_cell_u", "cell_b", "p_cell_b", "opt_s", "opt_b",
            "str2", "vec_s", "vec_u", "omap", "smap", "fn_s", "ofn",
            "iface_r", "item", "inner", "outer", "buf", "p_buf", "cp_buf",
            "box_b", "box_s",
        )
        if not cands:
            return
        v = self.rng.choice(cands)
        if v.ty == "str":
            self.emit(f"acc += _fz_touch_str({v.name})", indent)
        elif v.ty == "cbytes":
            self.emit(f"acc += _fz_touch_bytes({v.name})", indent)
        elif v.ty == "view":
            if self.rng.random() < 0.4:
                self.emit(f"if true {{ with({v.name}); acc += _fz_touch_str(s) + _fz_touch_str(alt) + tag }}", indent)
            else:
                self.emit(f"acc += _fz_touch_str({v.name}.s) + _fz_touch_str({v.name}.alt)", indent)
        elif v.ty in ("cell_u", "p_cell_u"):
            self.emit(f"acc += {v.name}.get()", indent)
        elif v.ty in ("cell_b", "p_cell_b"):
            rn = self.fresh("cbv")
            self.emit(f"{rn} = {v.name}.replace({self.expr_buf_owner()})", indent)
            self.emit(f"acc += _fz_touch_str({rn}.as_str())", indent)
        elif v.ty == "opt_s":
            if self.rng.random() < 0.5:
                xn = self.fresh("x")
                self.emit(f"if {xn} = {v.name}: acc += _fz_touch_str({xn})", indent)
            else:
                self.emit(f"acc += _fz_touch_str({v.name} ?? \"def\")", indent)
        elif v.ty == "opt_b":
            xn = self.fresh("x")
            self.emit(f"if {xn} = {v.name}: acc += _fz_touch_str({xn}.as_str())", indent)
            v.live = False
        elif v.ty == "str2":
            self.emit(f"acc += _fz_touch_str({v.name}[0]) + _fz_touch_str({v.name}[1])", indent)
        elif v.ty == "vec_s":
            xn = self.fresh("x")
            self.emit(f"for {xn} in {v.name}.as_slice(): acc += _fz_touch_str({xn})", indent)
        elif v.ty == "vec_u":
            xn = self.fresh("x")
            self.emit(f"for {xn} in {v.name}.as_slice(): acc += {xn}", indent)
        elif v.ty == "omap":
            pn = self.fresh("p")
            self.emit(f"if {pn} = {v.name}.get_ref(\"k1\"): acc += _fz_touch_str({pn}.as_str())", indent)
        elif v.ty == "smap":
            self.emit(f"acc += {v.name}.get(\"k1\") ?? 0", indent)
        elif v.ty == "fn_s":
            self.emit(f"acc += _fz_touch_str(_fz_call_fn_s({v.name}))", indent)
        elif v.ty == "ofn":
            self.emit(f"acc += _fz_call_ofn({v.name}, 3)", indent)
            v.live = False
        elif v.ty == "iface_r":
            self.emit(f"acc += _fz_read_iface({v.name})", indent)
        elif v.ty == "item":
            self.emit(
                f"acc += match {v.name} {{ .Empty: 1, .View(ms): _fz_touch_str(ms), "
                f".Own(mb): _fz_touch_str(mb.as_str()), .Both(ms, mb): _fz_touch_str(ms) + mb.len, "
                f".Pair(pa, u): _fz_touch_str(pa[0]) + u }}",
                indent,
            )
            v.live = False
        elif v.ty == "inner":
            self.emit(f"acc += _fz_touch_str({v.name}.b.as_str()) + {v.name}.nums.len", indent)
        elif v.ty == "outer":
            self.emit(f"acc += _fz_touch_str({v.name}.inn.b.as_str()) + _fz_touch_str({v.name}.note) + _fz_touch_str({v.name}.pair[0])", indent)
        elif v.ty in ("buf", "p_buf", "cp_buf"):
            self.emit(f"acc += _fz_touch_str({v.name}.as_str())", indent)
        elif v.ty == "box_b":
            self.emit(f"acc += _fz_touch_str({v.name}.as_ref().as_str())", indent)
        elif v.ty == "box_s":
            self.emit(f"acc += _fz_touch_str({v.name}.get())", indent)

    def emit_control_block(self, indent: int = 1) -> None:
        kind = self.rng.choice(["if_elif", "for_loop", "while_loop", "defer_blk", "if_opt", "catch_blk", "with_blk"])
        if kind == "if_elif":
            c = self.rng.randint(0, 2)
            self.emit(f"if (acc & 3) == {c}:", indent)
            self.emit_step(indent + 1, allow_ctrl=False)
            self.emit(f"elif (acc & 1) == 0:", indent)
            self.emit_step(indent + 1, allow_ctrl=False)
            self.emit("else:", indent)
            self.emit_step(indent + 1, allow_ctrl=False)
        elif kind == "for_loop":
            lp = self.fresh("i")
            n = self.rng.randint(2, 4)
            # Loop-carried view stress!
            lv = self.fresh("lv")
            self.emit(f"{lv} = \"seed_str\"", indent)
            self.emit(f"for {lp}..{n}:", indent)
            self.emit(f" if {lp} == 1: {lv} = {self.expr_str()}", indent)
            if self.rng.random() < self.aggression:
                self.emit_mutation(indent + 1)
            self.emit(f" acc += _fz_touch_str({lv})", indent)
        elif kind == "while_loop":
            wc = self.fresh("wc")
            self.emit(f"{wc} = 0", indent)
            self.emit(f"while {wc} < 2:", indent)
            self.emit(f" {wc} += 1", indent)
            self.emit_step(indent + 1, allow_ctrl=False)
        elif kind == "defer_blk":
            s_cands = self.by_ty("str", "cbytes", "view", "cell_u")
            if s_cands and self.rng.random() < 0.65:
                sv = self.rng.choice(s_cands)
                if sv.ty == "str":
                    self.emit(f"defer {{ _ = _fz_touch_str({sv.name}) }}", indent)
                elif sv.ty == "cbytes":
                    self.emit(f"defer {{ _ = _fz_touch_bytes({sv.name}) }}", indent)
                elif sv.ty == "view":
                    self.emit(f"defer {{ _ = _fz_touch_str({sv.name}.s) }}", indent)
                elif sv.ty == "cell_u":
                    self.emit(f"defer {{ _ = {sv.name}.get() }}", indent)
            else:
                b = self.pick(self.by_ty("buf"))
                if b is not None:
                    self.emit(f"defer {{ _fz_bump_buf(&{b.name}) }}", indent)
        elif kind == "if_opt":
            os_v = self.pick(self.by_ty("opt_s"))
            if os_v is not None:
                vn = self.fresh("ov")
                self.emit(f"if {vn} = {os_v.name}:", indent)
                self.emit(f" acc += _fz_touch_str({vn})", indent)
        elif kind == "catch_blk":
            s = self.expr_str()
            k = self.rng.randint(0, 3)
            cn = self.fresh("cs")
            self.emit(f"{cn} = _fz_fallible_str({s}, {k}) catch {{ e1: \"e1\", e2: \"e2\" }}", indent)
            self.emit(f"acc += _fz_touch_str({cn})", indent)
        elif kind == "with_blk":
            inn = self.pick(self.by_ty("inner"))
            vw = self.pick(self.by_ty("view"))
            if inn is not None:
                self.emit("if true:", indent)
                self.emit(f" with({inn.name})", indent)
                self.emit(" acc += _fz_touch_str(b.as_str()) + tag", indent)
            elif vw is not None:
                self.emit("if true:", indent)
                self.emit(f" with({vw.name})", indent)
                self.emit(" acc += _fz_touch_str(s) + _fz_touch_str(alt)", indent)

    def emit_step(self, indent: int = 1, allow_ctrl: bool = True) -> None:
        before = len(self.lines)
        reg = indent == 1
        r = self.rng.random()
        if r < 0.30:
            self.emit_alias_or_view(indent, register_var=reg)
        elif r < 0.30 + 0.35 * self.aggression:
            self.emit_mutation(indent)
        elif r < 0.78 or not allow_ctrl:
            self.emit_read(indent)
        else:
            self.emit_control_block(indent)
        if len(self.lines) == before:
            self.emit("acc += 1", indent)

    def build_random_grammar(self) -> str:
        self.family = "grammar_dag"
        self.helpers.append(
            f"_fz_mk_ofn_{self.seed}(k uint) (OwnedFn(uint) uint) uses alloc:\n"
            f" b = _fz_mk_buf(k)\n"
            f" move |x| {{ _fz_touch_str(b.as_str()) + x + k }}\n"
        )
        self.lines.append(f"_entry_{self.seed}() uint uses alloc:")
        self.emit("acc = 0")
        self.setup_owners()
        steps = self.rng.randint(6, 13)
        for _ in range(steps):
            self.emit_step(1, allow_ctrl=True)
        # Always finish with 1-2 reads of surviving views/owners to maximize UAF observability
        for _ in range(2):
            self.emit_read(1)
        self.emit("acc")
        return "\n".join(self.helpers) + "\n" + "\n".join(self.lines) + "\n"


# =============================================================================
# 2. Targeted Deep Adversarial Combinators (Corner-Case Soundness Hunters)
# =============================================================================
#
# While `GrammarProgramBuilder` explores arbitrary DAGs across the full grammar,
# these 12 parameterized combinators systematically combine subtle language
# features (closures + defer + Cell + Arena + OwnedFn + iface + nested structs +
# loops + partial moves + fallible `?` + `with` + `use` + slices/casts) in ways
# that specifically target the nastiest temporal/aliasing/drop corner cases.


def gen_targeted_combinator(seed: int) -> Tuple[str, str]:
    rng = random.Random(seed * 0xBF58476D1CE4E5B9 + 0x94D049BB133111EB)
    fam_idx = rng.randint(0, 25)
    s = seed

    if fam_idx == 0:
        # Family 0: Cell<str> / Cell<Buf> / Cell<OwnedFn> aliasing & swap + const* helpers
        mode = rng.randint(0, 4)
        body = [f"_entry_{s}() uint uses alloc:"]
        body.append(" acc = 0")
        body.append(" b = _fz_mk_buf(2)")
        body.append(" b2 = _fz_mk_buf(3)")
        if mode == 0:
            body += [
                " c1 = cell.new(b.as_str())",
                " c2 = cell.new(b2.as_str())",
                " p1 const *cell.Cell<str> = &c1",
                " p2 const *cell.Cell<str> = &c2",
                " p1.swap(p2)",
                " if true: _fz_bump_buf(&b)" if rng.random() < 0.5 else " _fz_bump_buf(&b2)",
                " acc += _fz_touch_str(p1.get()) + _fz_touch_str(p2.get())",
            ]
        elif mode == 1:
            body += [
                " cb = cell.new(_fz_mk_buf(2))",
                " p const *cell.Cell<str.Buf> = &cb",
                " q const *cell.Cell<str.Buf> = &cb",
                " old = p.replace(_fz_mk_buf(3))",
                " sv = old.as_str()",
                " q.set(_fz_mk_buf(4))",
                " if true: old.clear()" if rng.random() < 0.4 else " acc += _fz_touch_str(sv)",
                " fin = cell.into_inner(cb)",
                " acc += _fz_touch_str(fin.as_str())",
            ]
        elif mode == 2:
            # Nested struct holding Cell<str> mutated through const pointer in closure
            body += [
                " c1 = cell.new(\"init\")",
                " p const *cell.Cell<str> = &c1",
                " cl = || { p.set(b.as_str()); 1 as uint }",
                " acc += _fz_call_fn(|_| { cl() }, 0)",
                " _fz_bump_buf(&b)" if rng.random() < 0.6 else " b.push(\"x\")",
                " acc += _fz_touch_str(c1.get())",
            ]
        elif mode == 3:
            # Cell<str> in loop swapping back and forth across iterations
            body += [
                " c1 = cell.new(b.as_str())",
                " c2 = cell.new(\"lit\")",
                " for i..3:",
                "  c1.swap(&c2)",
                "  if i == 1: _fz_bump_buf(&b)" if rng.random() < 0.5 else "  acc += _fz_touch_str(c1.get())",
                "  acc += _fz_touch_str(c2.get())",
            ]
        else:
            # Cell<OwnedFn> capturing Buf + replace + call
            body += [
                f" c = cell.new(_fz_ofn_c_{s}(1))",
                " p const *cell.Cell<OwnedFn(uint) uint> = &c",
                " q const *cell.Cell<OwnedFn(uint) uint> = &c",
                f" old = p.replace(_fz_ofn_c_{s}(2))",
                " acc += old(5)",
                " fin = cell.into_inner(c)",
                " acc += fin(7)",
            ]
            helper = (
                f"_fz_ofn_c_{s}(k uint) (OwnedFn(uint) uint) uses alloc:\n"
                f" lb = _fz_mk_buf(k)\n"
                f" move |x| {{ _fz_touch_str(lb.as_str()) + x }}\n"
            )
            body.append(" acc")
            return "comb_cell_interior", helper + "\n".join(body) + "\n"
        body.append(" acc")
        return "comb_cell_interior", "\n".join(body) + "\n"

    if fam_idx == 1:
        # Family 1: Arena views flowing through structs/enums/optionals/tuples/closures/defer + reset/close
        mode = rng.randint(0, 4)
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0", " ar = mem.arena_new(128)"]
        if mode == 0:
            body += [
                " s = ar.dup(\"arena_secret_payload\") ?? \"\"",
                " vw = FzView{s=s alt=\"x\" tag=1}",
                " p = &vw",
                " if true: ar.reset()" if rng.random() < 0.55 else " _ = ar.dup(\"more\")",
                " acc += _fz_touch_str(p.s)",
            ]
        elif mode == 1:
            body += [
                " it = FzItem.View(ar.dup(\"enum_arena_view\") ?? \"\")",
                " ar.reset(); _ = ar.dup(\"SCRIBBLED_BYTES_12345\")" if rng.random() < 0.55 else " _ = ar.dup(\"ok\")",
                " acc += match it { .Empty: 0, .View(v): _fz_touch_str(v), .Own(ob): ob.len, .Both(v, ob): v.len + ob.len, .Pair(pa, u): pa[0].len + u }",
            ]
        elif mode == 2:
            body += [
                " os ?str = ar.dup(\"opt_arena_str\")",
                " defer { if s = os: _ = _fz_touch_str(s) }",
                " if true: ar.reset()" if rng.random() < 0.55 else " _ = ar.dup(\"ok2\")",
            ]
        elif mode == 3:
            body += [
                " vs = vec.new<str>()",
                " for i..3: vs.push(ar.dup(f\"k{{i}}_arena\") ?? \"\")",
                " ar.reset(); _ = ar.dup(\"OVERWRITE_ARENA\")" if rng.random() < 0.5 else " acc += vs.len",
                " for x in vs.as_slice(): acc += _fz_touch_str(x)",
            ]
        else:
            body += [
                " s = ar.dup(\"closure_arena\") ?? \"\"",
                " cl = || { s }",
                " ar.close()" if rng.random() < 0.5 else " _ = ar.dup(\"keep\")",
                " acc += _fz_touch_str(_fz_call_fn_s(cl))",
            ]
        body.append(" acc")
        return "comb_arena_flow", "\n".join(body) + "\n"

    if fam_idx == 2:
        # Family 2: Pointer alias chains (`p = &x`, `q = &p.f`, `r = &o.inn.b`) + aliasing calls + `use`
        mode = rng.randint(0, 4)
        helper = (
            f"_fz_two_ptrs_{s}(a *str.Buf, b const *str.Buf) uint uses alloc:\n"
            f" s = b.as_str()\n"
            f" _fz_bump_buf(a)\n"
            f" _fz_touch_str(s)\n"
            f"_fz_two_mut_{s}(a *str.Buf, b *str.Buf) uint uses alloc:\n"
            f" _fz_bump_buf(a)\n"
            f" b.push(\"after\")\n"
            f" a.len + b.len\n"
            f"_fz_inner_and_buf_{s}(use inn *FzInner, bp *str.Buf) uint uses alloc:\n"
            f" s = b.as_str()\n"
            f" _fz_bump_buf(bp)\n"
            f" _fz_touch_str(s) + tag\n"
        )
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0"]
        body.append(" o = FzOuter{inn=FzInner{b=_fz_mk_buf(2) nums=vec.new<uint>() tag=5} note=\"n\" pair=[\"a\", \"b\"] raw=[1, 2, 3, 4]}")
        if mode == 0:
            body += [
                " p = &o",
                " q = &p.inn",
                " r = &q.b",
                " s = o.inn.b.as_str()",
                " _fz_bump_buf(r)" if rng.random() < 0.55 else " o.note = \"changed\"",
                " acc += _fz_touch_str(s)",
            ]
        elif mode == 1:
            body += [
                " p = &o.inn.b",
                " q const *str.Buf = &o.inn.b",
                f" acc += _fz_two_ptrs_{s}(p, q)" if rng.random() < 0.6 else f" b2 = _fz_mk_buf(1); acc += _fz_two_ptrs_{s}(p, &b2)",
            ]
        elif mode == 2:
            body += [
                " p = &o.inn",
                " r = &p.b",
                f" acc += _fz_inner_and_buf_{s}(p, r)" if rng.random() < 0.6 else f" b2 = _fz_mk_buf(1); acc += _fz_inner_and_buf_{s}(p, &b2)",
            ]
        elif mode == 3:
            body += [
                " b1 = _fz_mk_buf(2); b2 = _fz_mk_buf(2)",
                " p = &b1; q = &b2",
                " for i..3:",
                "  if i == 1: q = p" if rng.random() < 0.6 else "  if i == 1: p = &b1",
                f"  if i == 2: acc += _fz_two_mut_{s}(p, q)",
            ]
        else:
            body += [
                " p = &o",
                " q = &p.inn",
                " sv = q.b.as_str()",
                " _ = _fz_use_outer_mut(p)" if rng.random() < 0.55 else " q.tag += 1",
                " acc += _fz_touch_str(sv)",
            ]
        body.append(" acc")
        return "comb_ptr_alias_chain", helper + "\n".join(body) + "\n"

    if fam_idx == 3:
        # Family 3: `iface` dispatch aliasing, view escape via iface, mutating iface while holding view
        mode = rng.randint(0, 3)
        helper = (
            f"_fz_iface_alias_{s}(m FzMut, r FzReader) uint uses alloc:\n"
            f" s = r.fz_peek()\n"
            f" _ = m.fz_mutate()\n"
            f" _fz_touch_str(s)\n"
        )
        body = [
            f"_entry_{s}() uint uses alloc:",
            " acc = 0",
            " inn = FzInner{b=_fz_mk_buf(2) nums=vec.new<uint>() tag=2}",
            " inn2 = FzInner{b=_fz_mk_buf(2) nums=vec.new<uint>() tag=3}",
        ]
        if mode == 0:
            body += [
                " im FzMut = &inn",
                " ir FzReader = &inn" if rng.random() < 0.6 else " ir FzReader = &inn2",
                f" acc += _fz_iface_alias_{s}(im, ir)",
            ]
        elif mode == 1:
            body += [
                " ir FzReader = &inn",
                " s = ir.fz_peek()",
                " _fz_bump_buf(&inn.b)" if rng.random() < 0.55 else " inn.tag += 1",
                " acc += _fz_touch_str(s)",
            ]
        elif mode == 2:
            body += [
                " arr FzReader[2] = [&inn, &inn2]",
                " s = arr[0].fz_peek()",
                " im FzMut = &inn",
                " _ = im.fz_mutate()" if rng.random() < 0.55 else " inn2.tag += 1",
                " acc += _fz_touch_str(s) + arr[1].fz_score()",
            ]
        else:
            body += [
                " vw = FzView{s=inn.b.as_str() alt=\"x\" tag=1}",
                " ir FzReader = &vw",
                " _fz_bump_buf(&inn.b)" if rng.random() < 0.55 else " inn.tag += 2",
                " acc += _fz_read_iface(ir)",
            ]
        body.append(" acc")
        return "comb_iface_alias", helper + "\n".join(body) + "\n"

    if fam_idx == 4:
        # Family 4: Closures (`Fn` + `OwnedFn`) + `fn(...)` pointers capturing/mutating owners & views
        mode = rng.randint(0, 4)
        helper = (
            f"_fz_run2_{s}(f Fn() uint uses alloc, g Fn() str) uint uses alloc:\n"
            f" s = g()\n"
            f" n = f()\n"
            f" _fz_touch_str(s) + n\n"
            f"_fz_mk_ofn_h_{s}(b str.Buf) (OwnedFn(uint) uint):\n"
            f" move |x| {{ _fz_touch_str(b.as_str()) + x }}\n"
        )
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0", " b = _fz_mk_buf(2)"]
        if mode == 0:
            body += [
                " mut_cl = || { _fz_bump_buf(&b); b.len }",
                " rd_cl = || { b.as_str() }",
                f" acc += _fz_run2_{s}(mut_cl, rd_cl)" if rng.random() < 0.6 else " acc += _fz_touch_str(rd_cl())",
            ]
        elif mode == 1:
            body += [
                " s = b.as_str()",
                " cl = || { _fz_bump_buf(&b); 1 as uint }",
                " acc += cl()" if rng.random() < 0.55 else " acc += 1",
                " acc += _fz_touch_str(s)",
            ]
        elif mode == 2:
            body += [
                " v = vec.new<OwnedFn(uint) uint>()",
                f" for i..4: v.push(_fz_mk_ofn_h_{s}(_fz_mk_buf(i + 1)))",
                " for i..v.len: acc += v[i](i)",
                " if f = v.pop(): acc += f(9)",
                " v.clear()",
            ]
        elif mode == 3:
            body += [
                " fp fn(*str.Buf) = _fz_bump_buf",
                " s = b.as_str()",
                " fp(&b)" if rng.random() < 0.55 else " b2 = _fz_mk_buf(1); fp(&b2)",
                " acc += _fz_touch_str(s)",
            ]
        else:
            # Closure capturing pointer alias to buf
            body += [
                " p = &b",
                " s = b.as_str()",
                " cl = || { _fz_bump_buf(p); 2 as uint }",
                " acc += cl()" if rng.random() < 0.55 else " acc += 2",
                " acc += _fz_touch_str(s)",
            ]
        body.append(" acc")
        return "comb_closure_fnptr", helper + "\n".join(body) + "\n"

    if fam_idx == 5:
        # Family 5: `OwnedStrMap` & `StrMap` key/value lifetimes, `get_ref`/`get_mut`, compaction & rehash
        mode = rng.randint(0, 3)
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0"]
        if mode == 0:
            body += [
                " om = owned_map.new<str.Buf>()",
                " om.set(\"k0\", _fz_mk_buf(2))",
                " rp = om.get_ref(\"k0\")",
                " for j..20: om.set(f\"k{{j + 1}}\", _fz_mk_buf(1))" if rng.random() < 0.55 else " acc += om.len()",
                " if p = rp: acc += _fz_touch_str(p.as_str())",
            ]
        elif mode == 1:
            body += [
                " om = owned_map.new<str.Buf>()",
                " om.set(\"a\", _fz_mk_buf(2))",
                " k = om.key_at(0)",
                " for j..32: om.set(f\"long_key_name_{{j}}\", _fz_mk_buf(1))" if rng.random() < 0.55 else " acc += 1",
                " acc += _fz_touch_str(k)",
            ]
        elif mode == 2:
            body += [
                " b = _fz_mk_buf(2)",
                " sm = map.str_new()",
                " sm.set(b.as_str(), 42)",
                " _fz_bump_buf(&b)" if rng.random() < 0.55 else " acc += sm.len",
                " acc += sm.get(\"payload_abcdefgh12345678abcdefgh12345678\") ?? 0",
            ]
        else:
            body += [
                " om = owned_map.new<str.Buf>()",
                " b = _fz_mk_buf(2)",
                " om.set(b.as_str(), _fz_mk_buf(3))",
                " _fz_bump_buf(&b)",
                " for i..om.len(): acc += _fz_touch_str(om.key_at(i)) + om.val_at(i).len",
                " _ = om.remove(\"missing\")",
            ]
        body.append(" acc")
        return "comb_maps_lifetime", "\n".join(body) + "\n"

    if fam_idx == 6:
        # Family 6: Fallible `?`, `catch`, `!`, `??`, `defer`, and temporary/argument owner cleanup (leak hunt!)
        mode = rng.randint(0, 4)
        helper = (
            f"_fz_use2_{s}(a str.Buf, b str.Buf) uint: a.len + b.len\n"
            f"_fz_step_q_{s}(k uint) uint!e1|e2 uses alloc:\n"
            f" b1 = _fz_mk_buf(2)\n"
            f" defer {{ _ = _fz_touch_str(b1.as_str()) }}\n"
            f" n = _fz_use2_{s}(_fz_mk_buf(3), _fz_fallible_buf(k)?)\n"
            f" b2 = _fz_opt_buf(k > 2, 2) ?? _fz_mk_buf(1)\n"
            f" n + b1.len + b2.len\n"
        )
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0"]
        if mode == 0:
            body += [
                f" for k..4: acc += _fz_step_q_{s}(k) catch {{ e1: 11, e2: 22 }}",
            ]
        elif mode == 1:
            body += [
                " b = _fz_mk_buf(2)",
                " s = b.as_str()",
                " defer { _ = _fz_touch_str(s) }",
                " defer { _fz_bump_buf(&b) }" if rng.random() < 0.55 else " defer { _ = b.len }",
            ]
        elif mode == 2:
            # Nested owner replacement on fallible expression
            body += [
                " inn = FzInner{b=_fz_mk_buf(2) nums=vec.new<uint>() tag=1}",
                " for k..4:",
                "  inn.b = _fz_fallible_buf(k) !_: _fz_mk_buf(2)",
                "  acc += inn.b.len",
            ]
        elif mode == 3:
            # Short-circuit && / || with owning temporaries (checks leak-freedom)
            body += [
                " for k..4:",
                "  if (k & 1) == 0 && _fz_mk_buf(2).len > 0: acc += 1",
                "  if (k & 1) == 1 || _fz_mk_buf(3).len > 0: acc += 2",
            ]
        else:
            # Multiple defers + early return inside inner helper
            helper += (
                f"_fz_early_{s}(k uint) uint uses alloc:\n"
                f" b = _fz_mk_buf(2)\n"
                f" s = b.as_str()\n"
                f" defer {{ _ = _fz_touch_str(s) }}\n"
                f" if k == 0 {{ {'_fz_bump_buf(&b); ' if rng.random() < 0.55 else ''}return 7 }}\n"
                f" b.len\n"
            )
            body += [f" acc += _fz_early_{s}(0) + _fz_early_{s}(1)"]
        body.append(" acc")
        return "comb_fallible_defer_cleanup", helper + "\n".join(body) + "\n"

    if fam_idx == 7:
        # Family 7: Loop-carried views, back-edge origin propagation, break/continue/while/for
        mode = rng.randint(0, 3)
        body = [
            f"_entry_{s}() uint uses alloc:",
            " acc = 0",
            " b0 = _fz_mk_buf(2)",
            " b1 = _fz_mk_buf(2)",
        ]
        if mode == 0:
            # Multi-hop shift register of views across loop back-edge
            hops = rng.randint(2, 5)
            for h in range(hops):
                body.append(f" s{h} = \"init\"")
            body.append(f" for i..{hops + 2}:")
            body.append("  acc += _fz_touch_str(s0)")
            if rng.random() < 0.6:
                body.append(f"  if i == {hops}: _fz_bump_buf(&b0)")
            for h in range(hops - 1):
                body.append(f"  s{h} = s{h + 1}")
            body.append(f"  s{hops - 1} = if i == 0: b0.as_str() else: b1.as_str()")
        elif mode == 1:
            # View into loop-local owner escaping to outer binding
            body += [
                " out = \"seed\"",
                " for i..3:",
                "  lb = _fz_mk_buf(i + 1)",
                "  if i == 1: out = lb.as_str()" if rng.random() < 0.6 else "  acc += _fz_touch_str(lb.as_str())",
                " acc += _fz_touch_str(out)",
            ]
        elif mode == 2:
            # Container Vec<str> accumulating views of loop-local Buf
            body += [
                " vs = vec.new<str>()",
                " for i..3:",
                "  lb = _fz_mk_buf(i + 1)",
                "  vs.push(lb.as_str())" if rng.random() < 0.6 else "  vs.push(b0.as_str())",
                " for x in vs.as_slice(): acc += _fz_touch_str(x)",
            ]
        else:
            # `while` loop mutating Vec<uint> while holding slice/view
            body += [
                " v = vec.new<uint>()",
                " for j..4: v.push(j + 1)",
                " sl = v.as_slice()",
                " k = 0",
                " while k < 2:",
                "  k += 1",
                "  if k == 1: _fz_grow_vec_u(&v)" if rng.random() < 0.55 else "  acc += sl[0]",
                "  acc += sl[0]",
            ]
        body.append(" acc")
        return "comb_loop_carried", "\n".join(body) + "\n"

    if fam_idx == 8:
        # Family 8: Partial moves, field transfers, `with`, rebinding, `.close()`, `?Buf` / `enum` payloads
        mode = rng.randint(0, 3)
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0"]
        if mode == 0:
            body += [
                " o = FzOuter{inn=FzInner{b=_fz_mk_buf(2) nums=vec.new<uint>() tag=4} note=\"ok\" pair=[\"a\", \"b\"] raw=[1, 2, 3, 4]}",
                " moved_b = o.inn.b",
                " acc += _fz_touch_str(moved_b.as_str())",
                " acc += o.inn.b.len" if rng.random() < 0.55 else " acc += o.inn.tag",
            ]
        elif mode == 1:
            body += [
                " ob ?str.Buf = _fz_mk_buf(2)",
                " sv = if b = ob: b.as_str() else: \"none\"" if rng.random() < 0.55 else " sv = \"safe\"",
                " acc += _fz_touch_str(sv)",
            ]
        elif mode == 2:
            body += [
                " inn = FzInner{b=_fz_mk_buf(2) nums=vec.new<uint>() tag=9}",
                " if true:",
                "  with(inn)",
                "  sv = b.as_str()",
                "  b.close()" if rng.random() < 0.55 else "  tag += 1",
                "  acc += _fz_touch_str(sv)",
            ]
        else:
            body += [
                " it = FzItem.Both(\"tag\", _fz_mk_buf(2))",
                " s = match it { .Empty: \"\", .View(v): v, .Own(ob): ob.as_str(), .Both(v, ob): ob.as_str(), .Pair(pa, _): pa[0] }" if rng.random() < 0.55 else " s = \"ok\"",
                " acc += _fz_touch_str(s)",
            ]
        body.append(" acc")
        return "comb_partial_move_match", "\n".join(body) + "\n"

    if fam_idx == 9:
        # Family 9: Array-to-view conversions, `as const []byte`, `str[2]` slicing, stack-array escape & mutation
        mode = rng.randint(0, 3)
        helper = (
            f"_fz_ret_arr_view_{s}() const []byte:\n"
            f" a byte[4] = [1, 2, 3, 4]\n"
            f" a as const []byte\n"
            f"_fz_use_cbytes_{s}(cs const []byte, raw *byte[4]) uint:\n"
            f" (*raw)[0] = 99\n"
            f" _fz_touch_bytes(cs)\n"
        )
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0"]
        if mode == 0:
            body += [
                " a byte[4] = [11, 22, 33, 44]",
                " cs = a as const []byte",
                f" acc += _fz_use_cbytes_{s}(cs, &a)" if rng.random() < 0.6 else " acc += _fz_touch_bytes(cs)",
            ]
        elif mode == 1:
            # Returning view of local array (must be rejected) vs passing downward (safe)
            if rng.random() < 0.5:
                body += [f" cs = _fz_ret_arr_view_{s}()", " acc += _fz_touch_bytes(cs)"]
            else:
                helper = ""
                body += [
                    " a byte[4] = [5, 6, 7, 8]",
                    " cs = _fz_arr_view(&a)",
                    " acc += _fz_touch_bytes(cs)",
                    " a[0] = 77",
                ]
        elif mode == 2:
            helper = ""
            body += [
                " b = _fz_mk_buf(2)",
                " sa str[2] = [b.as_str(), \"static\"]",
                " sl = sa[..]",
                " _fz_bump_buf(&b)" if rng.random() < 0.55 else " acc += sl.len",
                " acc += _fz_touch_str(sl[0]) + _fz_touch_str(sl[1])",
            ]
        else:
            helper = ""
            body += [
                " b = _fz_mk_buf(2)",
                " vs = vec.new<str>()",
                " sa str[2] = [b.as_str(), \"s2\"]",
                " vs.extend_slice(sa[..])",
                " _fz_bump_buf(&b)" if rng.random() < 0.55 else " acc += vs.len",
                " for x in vs.as_slice(): acc += _fz_touch_str(x)",
            ]
        body.append(" acc")
        return "comb_array_view_cast", helper + "\n".join(body) + "\n"

    if fam_idx == 10:
        # Family 10: Nested Vec<Buf>, Vec<Vec<uint>>, Vec<FzInner> element refs + push/pop/swap_remove/clear
        mode = rng.randint(0, 3)
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0"]
        if mode == 0:
            body += [
                " vb = vec.new<str.Buf>()",
                " for i..3: vb.push(_fz_mk_buf(i + 1))",
                " p = vb.at(0)",
                " for i..12: vb.push(_fz_mk_buf(1))" if rng.random() < 0.55 else " acc += vb.len",
                " if bp = p: acc += _fz_touch_str(bp.as_str())",
            ]
        elif mode == 1:
            body += [
                " vb = vec.new<str.Buf>()",
                " for i..4: vb.push(_fz_mk_buf(i + 1))",
                " sv = vb[0].as_str()",
                " _ = vb.swap_remove(0)" if rng.random() < 0.55 else " acc += vb.len",
                " acc += _fz_touch_str(sv)",
            ]
        elif mode == 2:
            body += [
                " vi = vec.new<FzInner>()",
                " vi.push(FzInner{b=_fz_mk_buf(2) nums=vec.new<uint>() tag=1})",
                " vi.push(FzInner{b=_fz_mk_buf(2) nums=vec.new<uint>() tag=2})",
                " sv = vi[0].b.as_str()",
                " _ = vi.pop()" if rng.random() < 0.5 else " vi.clear()",
                " acc += _fz_touch_str(sv)",
            ]
        else:
            body += [
                " vb = vec.new<str.Buf>()",
                " for i..3: vb.push(_fz_mk_buf(i + 1))",
                " vb.set(0, _fz_mk_buf(4))",
                " popped = vb.pop()",
                " if pb = popped: acc += _fz_touch_str(pb.as_str())",
                " for i..vb.len: acc += vb[i].len",
            ]
        body.append(" acc")
        return "comb_nested_vec_owners", "\n".join(body) + "\n"

    # Family 11: Multi-layer tuple / struct / optional / helper chains returning views & owners
    mode = rng.randint(0, 3)
    helper = (
        f"_fz_split_ret_{s}(b const *str.Buf) (str, uint): (b.as_str(), b.len)\n"
        f"_fz_own_and_view_{s}(k uint) (str.Buf, str) uses alloc:\n"
        f" b = _fz_mk_buf(k)\n"
        f" (b, \"lit\")\n"
        f"_fz_opt_pair_{s}(b const *str.Buf, ok bool) ?(str, str):\n"
        f" if !ok: return none\n"
        f" (b.as_str(), \"ok\")\n"
    )
    body = [f"_entry_{s}() uint uses alloc:", " acc = 0"]
    if mode == 0:
        body += [
            " b = _fz_mk_buf(2)",
            f" sv, ln = _fz_split_ret_{s}(&b)",
            " _fz_bump_buf(&b)" if rng.random() < 0.55 else " acc += ln",
            " acc += _fz_touch_str(sv)",
        ]
    elif mode == 1:
        body += [
            f" b, lit = _fz_own_and_view_{s}(2)",
            " sv = b.as_str()",
            " acc += _fz_touch_str(sv) + _fz_touch_str(lit)",
            " _fz_bump_buf(&b)",
            " acc += _fz_touch_str(b.as_str())",
        ]
    elif mode == 2:
        body += [
            " b = _fz_mk_buf(2)",
            f" op = _fz_opt_pair_{s}(&b, true)",
            " _fz_bump_buf(&b)" if rng.random() < 0.55 else " acc += b.len",
            " if p = op { x, y = p; acc += _fz_touch_str(x) + _fz_touch_str(y) }",
        ]
    else:
        # Returning a view derived from a temporary owner created inside helper (dangling return check)
        if rng.random() < 0.55:
            helper += (
                f"_fz_bad_ret_{s}() str uses alloc:\n"
                f" b = _fz_mk_buf(2)\n"
                f" b.as_str()\n"
            )
            body += [f" acc += _fz_touch_str(_fz_bad_ret_{s}())"]
        else:
            body += [
                " b = _fz_mk_buf(2)",
                " vw = _fz_wrap_view(b.as_str(), 5)",
                " acc += _fz_touch_str(vw.s) + vw.tag",
            ]
    body.append(" acc")
    if fam_idx == 11:
        return "comb_tuple_helper_ret", helper + "\n".join(body) + "\n"

    if fam_idx == 12:
        # Family 12: Proposal D1 implicit view coercions (Buf->str, Vec<T>->const []T, Buf==str, in-list, for-iter)
        mode = rng.randint(0, 5)
        helper = (
            f"struct FzD1Box_{s}: text str, nums const []uint\n"
            f"_fz_d1_len_{s}(s str) uint: s.len\n"
            f"_fz_d1_sum_{s}(xs const []uint) uint {{ acc = 0; for x in xs: acc += x; acc }}\n"
            f"_fz_d1_opt_{s}(o ?str) uint: if x = o: x.len else: 0\n"
            f"_fz_d1_mix_{s}(b *str.Buf, s str) uint uses alloc {{ _fz_bump_buf(b); _fz_touch_str(s) }}\n"
        )
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0", " b = _fz_mk_buf(2)", " v = vec.new<uint>(); v.push(3); v.push(7)"]
        if mode == 0:
            body += [
                " s str = b",
                " xs const []uint = v",
                " _fz_bump_buf(&b)" if rng.random() < 0.5 else f" acc += _fz_d1_len_{s}(b) + _fz_d1_sum_{s}(v)",
                f" acc += _fz_touch_str(s) + _fz_d1_sum_{s}(xs)",
            ]
        elif mode == 1:
            body += [
                f" bx = FzD1Box_{s}{{b v}}",
                " arr str[2] = [b, \"lit\"]",
                " v.push(99)" if rng.random() < 0.5 else " acc += arr[0].len",
                f" acc += _fz_touch_str(bx.text) + _fz_d1_sum_{s}(bx.nums)",
            ]
        elif mode == 2:
            body += [
                " s str = if (acc & 1) == 0 { lb = _fz_mk_buf(2); lb } else: \"alt\"" if rng.random() < 0.5 else " s str = if (acc & 1) == 0: b else: \"alt\"",
                " q str = match 1 { 1: b, _: \"other\" }",
                " acc += _fz_touch_str(s) + _fz_touch_str(q)",
            ]
        elif mode == 3:
            body += [
                " b2 = _fz_mk_buf(2)",
                " if b == \"payload_abcdefgh12345678abcdefgh12345678\" || \"x\" == b: acc += 1",
                " if b == b2 && !(b != b2): acc += 2",
                " if (_fz_mk_buf(1) == \"tmp\" || \"tmp\" != _fz_mk_buf(1)): acc += 3",
                " if (b in \"a\", \"b\", _fz_mk_buf(2)): acc += 4",
                " if (_fz_mk_buf(1) in \"hit\", _fz_mk_buf(1)): acc += 5",
            ]
        elif mode == 4:
            body += [
                " for ln in str.lines(str.buf_from(\"aa\\nbbb\\nc\")): acc += ln.len",
                f" acc += _fz_d1_len_{s}(_fz_mk_buf(1)) + _fz_d1_opt_{s}(_fz_mk_buf(1))",
            ]
        else:
            body += [
                f" acc += _fz_d1_mix_{s}(&b, b)" if rng.random() < 0.55 else f" b2 = _fz_mk_buf(1); acc += _fz_d1_mix_{s}(&b, b2)",
            ]
        body.append(" acc")
        return "comb_d1_view_coerce", helper + "\n".join(body) + "\n"

    if fam_idx == 13:
        # Family 13: Proposal D5 direct for-in (.iter()) on OwnedStrMap, StrMap, Deque, DirList + Vec<T> literals
        mode = rng.randint(0, 4)
        body = [f"_entry_{s}() uint uses alloc io:", " acc = 0"]
        if mode == 0:
            body += [
                " om = owned_map.new<str.Buf>()",
                " om.set(\"k1\", _fz_mk_buf(1)); om.set(\"k2\", _fz_mk_buf(2))",
                " for k, pv in om:",
                "  om.set(\"k3\", _fz_mk_buf(1))" if rng.random() < 0.5 else "  acc += k.len + pv.len",
                "  acc += _fz_touch_str(k) + _fz_touch_str(pv.as_str())",
            ]
        elif mode == 1:
            body += [
                " sm = map.str_new(); sm.set(\"a\", 10); sm.set(\"b\", 20)",
                " for k, v in sm:",
                "  sm.set(\"c\", 30)" if rng.random() < 0.5 else "  acc += v",
                "  acc += _fz_touch_str(k) + v",
            ]
        elif mode == 2:
            body += [
                " dq = collections.deque_new<uint>()",
                " dq.push_back(4); dq.push_front(2); dq.push_back(6)",
                " for x in dq:",
                "  dq.push_back(9)" if rng.random() < 0.5 else "  acc += x",
                "  acc += x",
            ]
        elif mode == 3:
            body += [
                " if d = fs.list_dir(\".\") !io: return acc:",
                "  for name, kind in d:",
                "   acc += name.len + (kind as uint)",
                "   if acc > 64: break",
            ]
        else:
            body += [
                " b = _fz_mk_buf(2)",
                " xs Vec<str> = [b.as_str(), \"lit\"]",
                " _fz_bump_buf(&b)" if rng.random() < 0.55 else " acc += xs.len",
                " for x in xs: acc += _fz_touch_str(x)",
            ]
        body.append(" acc")
        return "comb_d5_for_iter", "\n".join(body) + "\n"

    if fam_idx == 14:
        # Family 14: Proposal D4 `opt?` in test blocks + safety gates in tests
        mode = rng.randint(0, 2)
        helper = (
            f"_fz_d4_opt_{s}(ok bool) ?str.Buf uses alloc:\n"
            f" if !ok: return none\n"
            f" _fz_mk_buf(2)\n"
            f"_fz_d4_view_{s}(b const *str.Buf, ok bool) ?str:\n"
            f" if !ok: return none\n"
            f" b.as_str()\n"
        )
        test_blk = [f"test \"fz_d4_{s}\":"]
        if mode == 0:
            test_blk += [
                f" b = _fz_d4_opt_{s}(true)?",
                f" sv = _fz_d4_view_{s}(&b, true)?",
                " _fz_bump_buf(&b)" if rng.random() < 0.5 else " assert(sv.len > 0)",
                " assert(_fz_touch_str(sv) > 0)",
            ]
        elif mode == 1:
            test_blk += [
                f" b = _fz_d4_opt_{s}(true)?",
                " s str = b",
                " assert(s.len == b.len)",
            ]
        else:
            test_blk += [
                " _ = par.shared(cell.new(1 as uint))" if rng.random() < 0.5 else f" b = _fz_d4_opt_{s}(true)?; assert(b.len > 0)",
            ]
        body = [f"_entry_{s}() uint uses alloc:", " 1"]
        return "comb_d4_opt_test", helper + "\n".join(test_blk) + "\n" + "\n".join(body) + "\n"

    if fam_idx == 15:
        # Family 15: mem.Arena + mem.Uninit<T> + sync.Pool (par.join / par.for_each / par.pool_spawn)
        mode = rng.randint(0, 3)
        helper = (
            f"_fz_pwork_{s}(x uint) uint: x * 3 + 1\n"
        )
        body = [f"_entry_{s}() uint uses alloc io sync panic:", " acc = 0"]
        if mode == 0:
            body += [
                " b = _fz_mk_buf(2)",
                " us = mem.uninit<str>()",
                " us.write(b)",
                " _fz_bump_buf(&b)" if rng.random() < 0.55 else " acc += b.len",
                " _ = us",
            ]
        elif mode == 1:
            body += [
                " ar = mem.arena_new(128)",
                " u = mem.init(ar.dup(\"arena_u\") ?? \"\")",
                " ar.reset()" if rng.random() < 0.55 else " acc += 1",
                " _ = u",
            ]
        elif mode == 2:
            body += [
                " p = sync.pool_new(2) !thread: return 0",
                f" r1, r2 = par.join(&p, _fz_pwork_{s}, 4 as uint, _fz_pwork_{s}, 5 as uint)",
                " acc += r1 + r2",
                " p.wait()",
            ]
        else:
            body += [
                " p = sync.pool_new(2) !thread: return 0",
                " lk = par.shared_lock(0 as uint)",
                " lk2 = lk.clone()",
                " _ = par.pool_spawn(&p, move || { g = lk2.lock(); g.set(g.get() + 7) })",
                " p.wait()",
                " g = lk.lock()",
                " acc += g.get()",
            ]
        body.append(" acc")
        return "comb_arena_pool_uninit", helper + "\n".join(body) + "\n"

    if fam_idx == 16:
        # Family 16: Nested generics + iface + OwnedFn
        mode = rng.randint(0, 2)
        helper = (
            f"struct FzPair_{s}<A, B>: first A, second B\n"
            f"struct FzBox_{s}<T>: val T, tag uint\n"
            f"FzBox_{s}<T>.fz_score() uint: tag + 1\n"
            f"FzBox_{s}<T>.fz_peek() str: \"gen_box\"\n"
            f"_fz_gen_ofn_{s}(b str.Buf) (OwnedFn(uint) uint):\n"
            f" move |x| {{ b.len + x }}\n"
        )
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0"]
        if mode == 0:
            body += [
                f" bx = FzBox_{s}<FzPair_{s}<str.Buf, Vec<uint>>>{{val=FzPair_{s}<str.Buf, Vec<uint>>{{first=_fz_mk_buf(2) second=vec.new<uint>()}} tag=5}}",
                " r FzReader = &bx",
                " sv = bx.val.first.as_str()",
                " _fz_bump_buf(&bx.val.first)" if rng.random() < 0.5 else " acc += _fz_read_iface(r)",
                " acc += _fz_touch_str(sv)",
            ]
        elif mode == 1:
            body += [
                f" v = vec.new<OwnedFn(uint) uint>()",
                f" for i..3: v.push(_fz_gen_ofn_{s}(_fz_mk_buf(i + 1)))",
                " for i..v.len: acc += v[i](i)",
                " v.clear()",
            ]
        else:
            body += [
                " b = _fz_mk_buf(2)",
                f" pr = FzPair_{s}<str, uint>{{first=b.as_str() second=7 as uint}}",
                " _fz_bump_buf(&b)" if rng.random() < 0.55 else " acc += pr.second",
                " acc += _fz_touch_str(pr.first)",
            ]
        body.append(" acc")
        return "comb_generic_iface_ofn", helper + "\n".join(body) + "\n"

    if fam_idx == 17:
        # Family 17: Multi-threaded par.go, Scope.go/spawn, Shared<T>, SharedLock<T>, sync.Chan<T>, Cell/NoSync/SyncCell
        mode = rng.randint(0, 5)
        helper = (
            f"_fz_mt_go_{s}(b str.Buf) uint: b.len\n"
            f"_fz_mt_chan_{s}(ch par.SharedLock<sync.Chan<str.Buf>>) uses alloc sync panic:\n"
            f" g = ch.lock()\n"
            f" _ = g.as_mut().try_send(_fz_mk_buf(1))\n"
            f" g.as_mut().shutdown()\n"
        )
        body = [f"_entry_{s}() uint uses alloc sync panic:", " acc = 0"]
        if mode == 0:
            body += [
                f" fut = par.go(_fz_mt_go_{s}, _fz_mk_buf(2)) !thread: return 0",
                " acc += fut.join()",
            ]
        elif mode == 1:
            body += [
                " sh = par.shared(_fz_mk_buf(2))",
                " lk = par.shared_lock(vec.new<uint>())",
                " sc = par.scope()",
                " sh2 = sh.clone()",
                " lk2 = lk.clone()",
                " sc.spawn(move || { g = lk2.lock(); g.as_mut().push(sh2.as_ref().len) }) !thread: return 0",
                " sc.wait()",
                " g = lk.lock()",
                " acc += g.as_mut().len",
            ]
        elif mode == 2:
            body += [
                " ch = par.shared_lock(sync.chan<str.Buf>(4))",
                " sc = par.scope()",
                f" sc.go(_fz_mt_chan_{s}, ch.clone()) !thread: return 0",
                " sc.wait()",
                " g = ch.lock()",
                " while true:",
                "  if b = g.as_mut().try_recv(): acc += b.len",
                "  else: break",
            ]
        elif mode == 3:
            # Negative E134 check: Cell / NoSync cannot be shared across threads
            body += [
                " _ = par.shared(cell.new(42 as uint))" if rng.random() < 0.6 else " _ = par.shared(cell.NoSync{})",
            ]
        elif mode == 4:
            # Negative E134 check: raw pointer to local Buf sent to par.go
            body += [
                " b = _fz_mk_buf(2)",
                " sc = par.scope()",
                " sc.go(|p *str.Buf| { _ = p.len }, &b) !thread: return 0" if rng.random() < 0.6 else " _ = par.shared(sync.chan<uint>(2))",
                " sc.wait()",
            ]
        else:
            # OneShot + Scope.spawn
            body += [
                " os = par.oneshot<str.Buf>()",
                " os2 = os.clone()",
                " sc = par.scope()",
                " sc.spawn(move || { _ = os2.send(_fz_mk_buf(2)) }) !thread: return 0",
                " if b = os.recv(): acc += b.len",
                " sc.wait()",
            ]
        body.append(" acc")
        return "comb_mt_concurrency", helper + "\n".join(body) + "\n"

    if fam_idx == 18:
        # Family 18: Box<T> lifecycle, moves, views, deref/mut borrow, nesting, closures, defer, and recursive enums
        mode = rng.randint(0, 6)
        helper = f"_fz_box_drop_{s}(x box.Box<str.Buf>) uses alloc: x.close()\n"
        if mode == 5:
            helper += (
                f"enum FzBNode_{s}:\n"
                f" Leaf(str.Buf)\n"
                f" Wrap(box.Box<FzBNode_{s}>)\n"
                f"_fz_bnode_len_{s}(n const *FzBNode_{s}) uint:\n"
                f" match n:\n"
                f"  .Leaf(b): _fz_touch_str(b.as_str())\n"
                f"  .Wrap(bx): _fz_bnode_len_{s}(bx.as_ref())\n"
            )
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0"]
        if mode == 0:
            mut_op = rng.choice([
                " bx.set(_fz_mk_buf(3))",
                " _ = bx.replace(_fz_mk_buf(3))",
                " _ = bx.take()",
                " bx.close()",
                " bx = box.new(_fz_mk_buf(3))",
                " acc += bx.as_ref().len",
            ])
            body += [
                " bx = box.new(_fz_mk_buf(2))",
                " sv = bx.as_ref().as_str()",
                mut_op,
                " acc += _fz_touch_str(sv)",
            ]
        elif mode == 1:
            store_op = rng.choice([
                " bx = box.new(b.as_str())",
                " bx = box.new(\"lit\")\n bx.set(b.as_str())",
                " bx = box.new(\"lit\")\n _ = bx.replace(b.as_str())",
                " bx = box.new(\"lit\")\n *bx.as_mut() = b.as_str()",
            ])
            body += [
                " b = _fz_mk_buf(2)",
                store_op,
                " _fz_bump_buf(&b)" if rng.random() < 0.6 else " acc += b.len",
                " acc += _fz_touch_str(bx.get())",
            ]
        elif mode == 2:
            if rng.random() < 0.5:
                body += [
                    " b = _fz_mk_buf(2)",
                    " bx = box.new(box.new(FzView{s=\"lit\" alt=\"a\" tag=1}))",
                    " bx.as_mut().as_mut().s = b.as_str()" if rng.random() < 0.5 else " bx.as_mut().as_mut().s = \"ok\"",
                    " _fz_bump_buf(&b)" if rng.random() < 0.5 else " acc += b.len",
                    " acc += _fz_touch_str(bx.as_ref().as_ref().s)",
                ]
            else:
                body += [
                    " v = vec.new<box.Box<str.Buf>>()",
                    " v.push(box.new(_fz_mk_buf(2)))",
                    " c = cell.new(box.new(_fz_mk_buf(2)))",
                    " sv = v[0].as_ref().as_str()",
                    " for _..16: v.push(box.new(_fz_mk_buf(1)))" if rng.random() < 0.55 else " acc += v.len",
                    " old = c.replace(box.new(_fz_mk_buf(3)))",
                    " acc += _fz_touch_str(sv) + old.as_ref().len",
                ]
        elif mode == 3:
            if rng.random() < 0.5:
                body += [
                    " bx = box.new(_fz_mk_buf(2))",
                    " p = bx.as_ref()",
                    f" _fz_box_drop_{s}(bx)" if rng.random() < 0.6 else " acc += p.len",
                    " acc += _fz_touch_str(p.as_str())",
                ]
            else:
                body += [
                    " bx = box.new(_fz_mk_buf(2))",
                    " sv = bx.as_ref().as_str()",
                    " cl = || { _ = bx.take(); 1 as uint }" if rng.random() < 0.55 else " cl = || { bx.as_ref().len }",
                    " acc += cl() + _fz_touch_str(sv)",
                ]
        elif mode == 4:
            body += [
                " bx = box.new(_fz_mk_buf(2))",
                " sv = bx.as_ref().as_str()",
                " defer { _ = _fz_touch_str(sv) }",
                rng.choice([" bx.close()", " _ = bx.take()", " bx = box.new(_fz_mk_buf(3))", " acc += bx.as_ref().len"]),
            ]
        elif mode == 5:
            body += [
                f" n = FzBNode_{s}.Wrap(box.new(FzBNode_{s}.Leaf(_fz_mk_buf(2))))",
                " p ?const *FzBNode_" + str(s) + " = &n",
                f" n = FzBNode_{s}.Leaf(_fz_mk_buf(1))" if rng.random() < 0.55 else " acc += 1",
                f" if np = p: acc += _fz_bnode_len_{s}(np)",
            ]
        else:
            body += [
                " b0 = _fz_mk_buf(1)",
                " bx = box.new(&b0 as const *str.Buf)",
                " if true:",
                "  bi = _fz_mk_buf(2)",
                "  bx.set(&bi as const *str.Buf)" if rng.random() < 0.6 else "  acc += bi.len",
                " acc += _fz_touch_str(bx.get().as_str())",
            ]
        body.append(" acc")
        return "comb_box_lifecycle", helper + "\n".join(body) + "\n"

    if fam_idx == 19:
        # Family 19: Vec.at_mut aliasing, invalidation across growth/clear/pop/swap_remove, and Vec view constructors
        mode = rng.randint(0, 5)
        helper = (
            f"_fz_two_buf_{s}(a *str.Buf, b *str.Buf) uint uses alloc:\n"
            f" sv = b.as_str()\n"
            f" _fz_bump_buf(a)\n"
            f" _fz_touch_str(sv)\n"
            f"struct FzRef_{s}: p *str.Buf\n"
        )
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0"]
        if mode == 0:
            mut_op = rng.choice([
                " for _..20: v.push(_fz_mk_buf(1))",
                " v.clear()",
                " _ = v.pop()",
                " _ = v.swap_remove(0)",
                " acc += v.len",
            ])
            body += [
                " v = vec.new<str.Buf>()",
                " v.push(_fz_mk_buf(2))",
                " p = v.at_mut(0)",
                mut_op,
                " if bp = p: acc += _fz_touch_str(bp.as_str())",
            ]
        elif mode == 1:
            body += [
                " v = vec.new<str.Buf>()",
                " v.push(_fz_mk_buf(2))",
                " v.push(_fz_mk_buf(3))",
                " if p = v.at_mut(0):",
                "  if q = v.at_mut(0):" if rng.random() < 0.6 else "  if q = v.at_mut(1):",
                f"   acc += _fz_two_buf_{s}(p, q)",
            ]
        elif mode == 2:
            body += [
                " v = vec.new<str.Buf>()",
                " v.push(_fz_mk_buf(2))",
                " if p = v.at_mut(0):",
                "  sv = p.as_str()",
                "  _fz_bump_buf(p)" if rng.random() < 0.55 else "  acc += p.len",
                "  acc += _fz_touch_str(sv)",
            ]
        elif mode == 3:
            body += [
                " b = _fz_mk_buf(2)",
                " v = vec.new<FzView>()",
                " v.push(FzView{s=\"lit\" alt=\"a\" tag=1})",
                " if p = v.at_mut(0): p.s = b.as_str()",
                " _fz_bump_buf(&b)" if rng.random() < 0.55 else " acc += v.len",
                " acc += _fz_touch_str(v.get(0).s)",
            ]
        elif mode == 4:
            ctor = rng.choice([
                " arr str[2] = [b.as_str(), \"lit\"]\n v = vec.from(arr[..])",
                " v = vec.filled(2, b.as_str())",
                " v = vec.new<str>()\n v.grow_fill(2, b.as_str())",
            ])
            pull = rng.choice([
                " sv = v.get(0)",
                " sv = v.last() ?? \"\"",
                " sv = v.pop() ?? \"\"",
                " sv = v.swap_remove(0)",
            ])
            body += [
                " b = _fz_mk_buf(2)",
                ctor,
                pull,
                " _fz_bump_buf(&b)" if rng.random() < 0.55 else " acc += b.len",
                " acc += _fz_touch_str(sv)",
            ]
        else:
            body += [
                " v = vec.new<str.Buf>()",
                " v.push(_fz_mk_buf(2))",
                " if p = v.at_mut(0):",
                f"  r = FzRef_{s}{{p=p}}",
                "  for _..20: v.push(_fz_mk_buf(1))" if rng.random() < 0.55 else "  acc += v.len",
                "  acc += _fz_touch_str(r.p.as_str())",
            ]
        body.append(" acc")
        return "comb_vec_at_mut_ops", helper + "\n".join(body) + "\n"

    if fam_idx == 20:
        # Family 20: const *Enum match payload borrows, owner mutation during arms, helper aliasing, and defer
        mode = rng.randint(0, 4)
        if mode == 4:
            helper = (
                f"enum FzEBox_{s}:\n"
                f" B(box.Box<str.Buf>)\n"
                f" C(cell.Cell<str>)\n"
                f" N\n"
            )
        else:
            helper = (
                f"enum FzEBox_{s}:\n"
                f" B(box.Box<str.Buf>)\n"
                f" N\n"
                f"_fz_e_alias_{s}(pe const *FzItem, dst *FzItem) uint uses alloc:\n"
                f" match pe:\n"
                f"  .Own(b):\n"
                f"   sv = b.as_str()\n"
                f"   *dst = FzItem.Empty\n"
                f"   _fz_touch_str(sv)\n"
                f"  _: 0\n"
            )
            if mode == 3:
                helper += (
                    f"_fz_e_store_{s}(pe const *FzItem, out *str):\n"
                    f" match pe:\n"
                    f"  .Own(b): *out = b.as_str()\n"
                    f"  .Both(_, b): *out = b.as_str()\n"
                    f"  .View(v): *out = v\n"
                    f"  .Pair(pa, _): *out = pa[0]\n"
                    f"  .Empty: *out = \"\"\n"
                )
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0"]
        if mode == 0:
            body += [
                " it = FzItem.Own(_fz_mk_buf(2))",
                " pe const *FzItem = &it",
                " match pe:",
                "  .Own(b):",
                "   sv = b.as_str()",
                "   it = FzItem.Empty" if rng.random() < 0.55 else "   acc += b.len",
                "   acc += _fz_touch_str(sv)",
                "  _: acc += 1",
            ]
        elif mode == 1:
            body += [
                f" eb = FzEBox_{s}.B(box.new(_fz_mk_buf(2)))",
                f" pe const *FzEBox_{s} = &eb",
                " p ?const *str.Buf = none",
                " match pe:",
                "  .B(bx): p = bx.as_ref()",
                "  _: p = none",
                f" eb = FzEBox_{s}.N" if rng.random() < 0.55 else " acc += 1",
                " if bp = p: acc += _fz_touch_str(bp.as_str())",
            ]
        elif mode == 2:
            if rng.random() < 0.5:
                body += [
                    " sv = \"lit\"",
                    " if true:",
                    "  it = FzItem.Own(_fz_mk_buf(2))",
                    "  pe const *FzItem = &it",
                    "  match pe:",
                    "   .Own(b): sv = b.as_str()",
                    "   _: sv = \"\"",
                    " acc += _fz_touch_str(sv)",
                ]
            else:
                body += [
                    " it = FzItem.Own(_fz_mk_buf(2))",
                    " pe const *FzItem = &it",
                    " match pe:",
                    "  .Own(b):",
                    "   defer { _ = _fz_touch_str(b.as_str()) }",
                    "   it = FzItem.Empty" if rng.random() < 0.55 else "   acc += b.len",
                    "  _: acc += 1",
                ]
        elif mode == 3:
            if rng.random() < 0.5:
                body += [
                    " it = FzItem.Own(_fz_mk_buf(2))",
                    " sv = \"lit\"",
                    f" _fz_e_store_{s}(&it, &sv)",
                    " it = FzItem.Empty" if rng.random() < 0.55 else " acc += sv.len",
                    " acc += _fz_touch_str(sv)",
                ]
            else:
                body += [
                    " it = FzItem.Own(_fz_mk_buf(2))",
                    " it2 = FzItem.Own(_fz_mk_buf(1))",
                    f" acc += _fz_e_alias_{s}(&it, &it)" if rng.random() < 0.55 else f" acc += _fz_e_alias_{s}(&it, &it2)",
                ]
        else:
            body += [
                " b = _fz_mk_buf(2)",
                f" eb = FzEBox_{s}.C(cell.new(\"lit\"))",
                f" pe const *FzEBox_{s} = &eb",
                " match pe:",
                "  .C(c): c.set(b.as_str())",
                "  _: acc += 1",
                " _fz_bump_buf(&b)" if rng.random() < 0.55 else " acc += b.len",
                " match pe:",
                "  .C(c): acc += _fz_touch_str(c.get())",
                "  _: acc += 1",
            ]
        body.append(" acc")
        return "comb_const_ptr_enum_match", helper + "\n".join(body) + "\n"

    if fam_idx == 21:
        # Family 21: catch, bang error-tag bindings, question mark propagation, defer, and partial drops
        mode = rng.randint(0, 4)
        helper = (
            f"_fz_tag_step_{s}(k uint) uint!e1|e2:\n"
            f" if k == 0: fail e1\n"
            f" if k == 1: fail e2\n"
            f" k + 10\n"
            f"_fz_box_q_{s}(k uint) uint!e1|e2 uses alloc:\n"
            f" bx = box.new(_fz_mk_buf(2))\n"
            f" defer {{ _ = bx.as_ref().len }}\n"
            f" b2 = _fz_fallible_buf(k)?\n"
            f" bx.as_ref().len + b2.len\n"
        )
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0"]
        if mode == 0:
            body += [
                " b = _fz_mk_buf(2)",
                " sv = b.as_str()",
                f" x = _fz_tag_step_{s}(0) !_ as e:",
                "  match e:",
                "   e1: _fz_bump_buf(&b)" if rng.random() < 0.55 else "   e1: acc += 1",
                "   e2: acc += 2",
                "  return acc + _fz_touch_str(sv)",
                " acc += x + _fz_touch_str(sv)",
            ]
        elif mode == 1:
            body += [
                " b = _fz_mk_buf(2)",
                " sv = b.as_str()",
                f" acc += _fz_tag_step_{s}(0) catch {{",
                "  e1: { _fz_bump_buf(&b); 1 as uint }," if rng.random() < 0.55 else "  e1: 1 as uint,",
                "  e2: 2 as uint",
                " }",
                " acc += _fz_touch_str(sv)",
            ]
        elif mode == 2:
            body += [
                f" for k..4: acc += _fz_box_q_{s}(k) catch {{ e1: 3, e2: 5 }}",
                " inn = FzInner{b=_fz_mk_buf(2) nums=vec.new<uint>() tag=1}",
                " moved = inn.b",
                " acc += moved.len + inn.tag",
            ]
        elif mode == 3:
            body += [
                " b = _fz_mk_buf(2)",
                " sv = _fz_fallible_str(b.as_str(), 2) catch { e1: \"e1\", e2: \"e2\" }",
                " _fz_bump_buf(&b)" if rng.random() < 0.55 else " acc += b.len",
                " acc += _fz_touch_str(sv)",
            ]
        else:
            body += [
                " bx = box.new(_fz_mk_buf(2))",
                " sv = bx.as_ref().as_str()",
                " defer { _ = _fz_touch_str(sv) }",
                " for k..3:",
                "  if k == 1: bx = box.new(_fz_fallible_buf(k) !e1: _fz_mk_buf(1) !e2: _fz_mk_buf(2))" if rng.random() < 0.55 else "  acc += k",
            ]
        body.append(" acc")
        return "comb_catch_tag_defer_partial", helper + "\n".join(body) + "\n"

    if fam_idx == 22:
        # Family 22: Arena + Box + Vec + Cell + zero-copy parser structs (bytes, json, xml, csv, tar, cookies, multipart)
        mode = rng.randint(0, 7)
        reset_op = rng.choice([
            " ar.reset()\n _ = ar.dup(\"OVERWRITTEN_ARENA_DATA_0123456789\")",
            " ar.close()",
            " acc += 1",
        ])
        body = [f"_entry_{s}() uint uses alloc mem:", " acc = 0", " ar = mem.arena_new(256)"]
        if mode == 0:
            body += [
                " s0 = ar.dup(\"hello_bytes_reader_0123456789\") ?? \"\"",
                " r = bytes.reader(s0)",
                reset_op,
                " bs = r.take(8) !_: \"\" as const []byte",
                " acc += _fz_touch_bytes(bs)",
            ]
        elif mode == 1:
            if rng.random() < 0.5:
                body += [
                    " s0 = ar.dup(\"\\\"hello_json_arena_0123456789\\\"\") ?? \"\"",
                    " p = json.parser(s0)",
                    reset_op,
                    " if v = p.parse_raw_str(): acc += _fz_touch_str(v)",
                ]
            else:
                body += [
                    " b = str.buf_from(\"{\\\"k\\\":\\\"hello_json_0123456789\\\"}\")",
                    " c = cell.new(\"lit\")",
                    " pc const *cell.Cell<str> = &c",
                    " _ = json.obj_each(b.as_str(), |k str, v str| { pc.set(v); true })" if rng.random() < 0.6 else " _ = json.obj_each(b.as_str(), |k str, v str| { c.set(v); true })",
                    " _fz_bump_buf(&b)" if rng.random() < 0.65 else " acc += b.len",
                    " acc += _fz_touch_str(c.get())",
                ]
        elif mode == 2:
            body += [
                " s0 = ar.dup(\"<a>hello_xml_payload</a>\") ?? \"\"",
                " sc = xml.scanner(s0)",
                reset_op,
                " tok = sc.next() !_: xml.Tok{kind=xml.TokKind.eof}",
                " acc += _fz_touch_str(tok.name) + _fz_touch_str(tok.raw)",
            ]
        elif mode == 3:
            body += [
                " s0 = ar.dup(\"hello_csv_0123456789,b\\n1,2\\n\") ?? \"\"",
                " r = csv.reader(s0)",
                " row = csv.row_new()",
                " _ = r.next_row(&row) !_: false",
                reset_op,
                " if col = row.at(0): acc += _fz_touch_str(col)",
            ]
        elif mode == 4:
            body += [
                " tb = tar.writer_new()",
                " tb.add_file(\"a.txt\", \"hello_tar_payload_0123456789\") !_: return acc",
                " raw = tb.finish()",
                " ar2 = mem.arena_new(raw.len + 64)",
                " dup = ar2.dup(raw.as_str()) ?? \"\"",
                " arch = tar.parse_str(dup, 16, 4096) !_: return acc",
                " ar2.reset()\n _ = ar2.dup(\"OVERWRITTEN_TAR_ARENA\")" if rng.random() < 0.55 else " acc += arch.len()",
                " acc += _fz_touch_str(arch.entry_data(0))",
            ]
        elif mode == 5:
            body += [
                " s0 = ar.dup(\"a=hello_cookie; b=world_cookie\") ?? \"\"",
                " r = cookies.reader(s0)",
                reset_op,
                " pair = r.next() !_: none",
                " if p = pair: acc += _fz_touch_str(p.value)",
            ]
        elif mode == 6:
            body += [
                " s0 = ar.dup(\"--x\\r\\nContent-Disposition: form-data; name=a\\r\\n\\r\\nhi_part\\r\\n--x--\") ?? \"\"",
                " r = multipart.reader(s0, \"multipart/form-data; boundary=x\") !_: return acc",
                reset_op,
                " part = r.next() !_: none",
                " if p = part: acc += _fz_touch_str(p.data)",
            ]
        else:
            body += [
                " s0 = ar.dup(\"hello_arena_container_0123456789\") ?? \"\"",
                " v = vec.new<str>()",
                " v.push(s0)",
                " bx = box.new(s0)",
                " c = cell.new(s0)",
                reset_op,
                " acc += _fz_touch_str(v.get(0)) + _fz_touch_str(bx.get()) + _fz_touch_str(c.get())",
            ]
        body.append(" acc")
        return "comb_arena_parsers_regress", "\n".join(body) + "\n"

    if fam_idx == 23:
        # Family 23: Cell<T> behind closures, const pointers, wrapper structs, Box<Cell>, arrays, and stack-UAR probes
        mode = rng.randint(0, 4)
        helper = (
            f"_fz_ccall_{s}(f Fn(str), sv str): f(sv)\n"
            f"_fz_ccall_b_{s}(f Fn(const []byte), bs const []byte): f(bs)\n"
            f"struct FzCHold_{s}: c cell.Cell<str>\n"
            f"FzCHold_{s}.put(sv str): c.set(sv)\n"
            f"_fz_cleak_{s}(out const *cell.Cell<const []byte>):\n"
            f" a byte[16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]\n"
            f" _fz_ccall_b_{s}(|x| {{ out.set(x) }}, a[..])\n"
        )
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0"]
        if mode == 0:
            body += [
                " c = cell.new(\"lit\")",
                " p const *cell.Cell<str> = &c",
                " b = _fz_mk_buf(2)",
                f" _fz_ccall_{s}(|x| {{ p.set(x) }}, b.as_str())" if rng.random() < 0.6 else f" _fz_ccall_{s}(|x| {{ c.set(x) }}, b.as_str())",
                " _fz_bump_buf(&b)" if rng.random() < 0.65 else " acc += b.len",
                " acc += _fz_touch_str(c.get())",
            ]
        elif mode == 1:
            body += [
                f" h = FzCHold_{s}{{c=cell.new(\"lit\")}}",
                f" ph const *FzCHold_{s} = &h",
                " b = _fz_mk_buf(2)",
                f" _fz_ccall_{s}(|x| {{ ph.put(x) }}, b.as_str())",
                " _fz_bump_buf(&b)" if rng.random() < 0.65 else " acc += b.len",
                " acc += _fz_touch_str(h.c.get())",
            ]
        elif mode == 2:
            body += [
                " bx = box.new(cell.new(\"lit\"))",
                " p = bx.as_ref()",
                " b = _fz_mk_buf(2)",
                f" _fz_ccall_{s}(|x| {{ p.set(x) }}, b.as_str())",
                " _fz_bump_buf(&b)" if rng.random() < 0.65 else " acc += b.len",
                " acc += _fz_touch_str(bx.as_ref().get())",
            ]
        elif mode == 3:
            body += [
                " c = cell.new(\"\" as const []byte)",
                f" _fz_cleak_{s}(&c)" if rng.random() < 0.6 else " acc += 1",
                " acc += _fz_touch_bytes(c.get())",
            ]
        else:
            body += [
                " cs cell.Cell<str>[2] = [cell.new(\"a\"), cell.new(\"b\")]",
                " p const *cell.Cell<str> = &cs[0]",
                " b = _fz_mk_buf(2)",
                f" _fz_ccall_{s}(|x| {{ p.set(x) }}, b.as_str())",
                " _fz_bump_buf(&b)" if rng.random() < 0.65 else " acc += b.len",
                " acc += _fz_touch_str(cs[0].get())",
            ]
        body.append(" acc")
        return "comb_cell_closure_ptr_alias", helper + "\n".join(body) + "\n"

    if fam_idx == 24:
        # Family 24: Value-receiver methods storing or passing self borrows into out-params and callbacks
        mode = rng.randint(0, 5)
        out_kind = rng.randint(0, 3) if mode == 3 else 0
        helper = (
            f"struct FzWrap_{s}: b str.Buf\n"
            f"FzWrap_{s}.with_str(f Fn(str)): f(b.as_str())\n"
            f"FzWrap_{s}.export_str(out *str): *out = b.as_str()\n"
            f"FzWrap_{s}.export_vec(out *Vec<str>) uses alloc: out.push(b.as_str())\n"
            f"FzWrap_{s}.export_sl(out []str): out[0] = b.as_str()\n"
            + (f"FzWrap_{s}.export_cell(out const *cell.Cell<str>): out.set(b.as_str())\n" if (mode == 3 and out_kind == 3) else "")
            + f"struct FzCbBox_{s}: f Fn(str)\n"
            f"FzWrap_{s}.with_box(cb FzCbBox_{s}): cb.f(b.as_str())\n"
            f"struct FzBoxWrap_{s}: bx box.Box<str.Buf>\n"
            f"FzBoxWrap_{s}.with_str(f Fn(str)): f(bx.as_ref().as_str())\n"
        )
        body = [f"_entry_{s}() uint uses alloc:", " acc = 0"]
        if mode == 0:
            hof = rng.choice([
                " _ = v.find_by(|e const *str.Buf| { saved = e.as_str(); true })",
                " _ = v.any(|e const *str.Buf| { saved = e.as_str(); true })",
                " _ = v.all(|e const *str.Buf| { saved = e.as_str(); true })",
            ])
            body += [
                " v = vec.new<str.Buf>()",
                " v.push(_fz_mk_buf(2))",
                " saved = \"lit\"",
                hof,
                " v.clear()" if rng.random() < 0.65 else " acc += v.len",
                " acc += _fz_touch_str(saved)",
            ]
        elif mode == 1:
            sort_op = (
                " v.sort_by(|a const *str.Buf, b const *str.Buf| { saved = a.as_str(); 0 })"
                if rng.random() < 0.5
                else " v.sort_by_key(|e const *str.Buf| { saved = e.as_str(); e.len })"
            )
            body += [
                " v = vec.new<str.Buf>()",
                " v.push(_fz_mk_buf(2))",
                " v.push(_fz_mk_buf(3))",
                " saved = \"lit\"",
                sort_op,
                " v.clear()" if rng.random() < 0.65 else " acc += v.len",
                " acc += _fz_touch_str(saved)",
            ]
        elif mode == 2:
            body += [
                f" w = FzWrap_{s}{{b=_fz_mk_buf(2)}}",
                " saved = \"lit\"",
                " w.with_str(|sv| { saved = sv })" if rng.random() < 0.5 else " cl = |sv str| { saved = sv }\n w.with_str(cl)",
                " _fz_bump_buf(&w.b)" if rng.random() < 0.65 else " acc += w.b.len",
                " acc += _fz_touch_str(saved)",
            ]
        elif mode == 3:
            body += [f" w = FzWrap_{s}{{b=_fz_mk_buf(2)}}"]
            if out_kind == 0:
                body += [
                    " saved = \"lit\"",
                    " w.export_str(&saved)",
                    " _fz_bump_buf(&w.b)" if rng.random() < 0.65 else " acc += w.b.len",
                    " acc += _fz_touch_str(saved)",
                ]
            elif out_kind == 1:
                body += [
                    " vs = vec.new<str>()",
                    " w.export_vec(&vs)",
                    " _fz_bump_buf(&w.b)" if rng.random() < 0.65 else " acc += w.b.len",
                    " acc += _fz_touch_str(vs.get(0))",
                ]
            elif out_kind == 2:
                body += [
                    " arr str[1] = [\"lit\"]",
                    " w.export_sl(arr[..])",
                    " _fz_bump_buf(&w.b)" if rng.random() < 0.65 else " acc += w.b.len",
                    " acc += _fz_touch_str(arr[0])",
                ]
            else:
                body += [
                    " c = cell.new(\"lit\")",
                    " w.export_cell(&c)",
                    " _fz_bump_buf(&w.b)" if rng.random() < 0.65 else " acc += w.b.len",
                    " acc += _fz_touch_str(c.get())",
                ]
        elif mode == 4:
            body += [
                f" w = FzWrap_{s}{{b=_fz_mk_buf(2)}}",
                " saved = \"lit\"",
                f" w.with_box(FzCbBox_{s}{{f=|sv| {{ saved = sv }}}})",
                " _fz_bump_buf(&w.b)" if rng.random() < 0.65 else " acc += w.b.len",
                " acc += _fz_touch_str(saved)",
            ]
        else:
            body += [
                " saved = \"lit\"",
                " if true:",
                f"  w = FzBoxWrap_{s}{{bx=box.new(_fz_mk_buf(2))}}",
                "  w.with_str(|sv| { saved = sv })",
                " acc += _fz_touch_str(saved)",
            ]
        body.append(" acc")
        return "comb_value_recv_hof_export", helper + "\n".join(body) + "\n"

    # Family 25: LockGuard, SharedLock, Locked, Shared clone/guard escapes, and F-069 disjoint nested-field calls
    mode = rng.randint(0, 5)
    helper = (
        f"struct FzTbl_{s}: pool str.Buf, cells Vec<uint>, c cell.Cell<uint>\n"
        f"FzTbl_{s}.add_str(sv str) uint uses alloc:\n"
        f" off = self.pool.len\n"
        f" self.pool.push(sv)\n"
        f" off\n"
        f"FzTbl_{s}.mut_cells() uint uses alloc:\n"
        f" self.cells.push(99)\n"
        f" 1\n"
    )
    body = [f"_entry_{s}() uint uses alloc sync panic:", " acc = 0"]
    if mode == 0:
        body += [
            " lk = par.shared_lock(_fz_mk_buf(2))",
            " lk2 = lk.clone()",
            " g = lk.lock()",
            " sv = g.as_mut().as_str()",
            " g.close()",
            " lk2.set(_fz_mk_buf(3))" if rng.random() < 0.65 else " acc += sv.len",
            " acc += _fz_touch_str(sv)",
        ]
    elif mode == 1:
        body += [
            " lk = par.shared_lock(_fz_mk_buf(2))",
            " lk2 = lk.clone()",
            " p ?*str.Buf = none",
            " if true:",
            "  g = lk.lock()",
            "  p = g.as_mut()",
            " lk2.set(_fz_mk_buf(3))" if rng.random() < 0.65 else " acc += 1",
            " if bp = p: acc += _fz_touch_str(bp.as_str())",
        ]
    elif mode == 2:
        body += [
            " lk = par.shared_lock(_fz_mk_buf(2))",
            " saved = \"lit\"",
            " lk.mutate(|b *str.Buf| { saved = b.as_str() })" if rng.random() < 0.5 else " _ = lk.with_mut(|b *str.Buf| { saved = b.as_str(); 1 as uint })",
            " lk.set(_fz_mk_buf(3))" if rng.random() < 0.65 else " acc += saved.len",
            " acc += _fz_touch_str(saved)",
        ]
    elif mode == 3:
        body += [
            " lk = par.shared_lock(_fz_mk_buf(2))",
            " sv = \"lit\"",
            " if true:",
            "  lk2 = lk.clone()",
            "  g = lk2.lock()",
            "  sv = g.as_mut().as_str()",
            " lk.close()" if rng.random() < 0.65 else " acc += sv.len",
            " acc += _fz_touch_str(sv)",
        ]
    elif mode == 4:
        body += [
            " lk = par.shared_lock(_fz_mk_buf(2))",
            " lk2 = lk.clone()",
            " g = lk.lock()",
            " sv = g.as_mut().as_str()",
            " g.close()",
            " g2 = lk2.lock()",
            " _fz_bump_buf(g2.as_mut())" if rng.random() < 0.65 else " acc += g2.as_mut().len",
            " g2.close()",
            " acc += _fz_touch_str(sv)",
        ]
    else:
        body += [
            f" t = FzTbl_{s}{{pool=_fz_mk_buf(2) cells=vec.new<uint>() c=cell.new(0 as uint)}}",
            " t.cells.push(t.mut_cells())" if rng.random() < 0.5 else " t.cells.push(t.add_str(\"hello\"))",
            " acc += t.cells[0] + t.pool.len",
        ]
    body.append(" acc")
    return "comb_lockguard_shared_flow", helper + "\n".join(body) + "\n"


MT_FAMILIES = {
    "comb_mt_concurrency",
    "comb_arena_pool_uninit",
    "comb_d5_for_iter",
    "comb_d4_opt_test",
    "comb_lockguard_shared_flow",
}
PARSER_FAMILIES = {"comb_arena_parsers_regress"}
SINGLE_ORACLE_FAMILIES = MT_FAMILIES | PARSER_FAMILIES
EXTRA_PRELUDE = """import std/collections
import std/fs
import std/par
import std/sync
"""
PARSER_PRELUDE = """import std/bytes
import std/json
import std/xml
import std/csv
import std/tar
import std/cookies
import std/multipart
"""


@dataclass
class GeneratedProgram:
    seed: int
    family: str
    body: str  # Helper defs + `_entry_<seed>() uint uses alloc...:`
    full_code: str  # Complete standalone `.qq` source
    is_mt: bool = False
    has_test: bool = False


def generate_program(seed: int) -> GeneratedProgram:
    # 35% full-grammar stochastic DAG generator, 65% targeted deep combinators (26 families)
    if (seed * 2654435761) % 100 < 35:
        builder = GrammarProgramBuilder(seed)
        body = builder.build_random_grammar()
        family = builder.family
    else:
        family, body = gen_targeted_combinator(seed)

    is_mt = family in ("comb_mt_concurrency", "comb_arena_pool_uninit")
    has_test = family == "comb_d4_opt_test"
    extra_imp = ""
    if family in MT_FAMILIES:
        extra_imp += EXTRA_PRELUDE
    if family in PARSER_FAMILIES:
        extra_imp += PARSER_PRELUDE
    if family in MT_FAMILIES:
        main_eff = "alloc io sync panic"
    elif family in PARSER_FAMILIES:
        main_eff = "alloc mem"
    else:
        main_eff = "alloc"
    full_code = (
        f"// fuzz_soundness seed={seed} family={family}\n"
        f"{SHARED_PRELUDE}{extra_imp}\n"
        f"{body}\n"
        f"main() uses {main_eff}:\n"
        f" _ = _entry_{seed}()\n"
    )
    return GeneratedProgram(seed=seed, family=family, body=body, full_code=full_code, is_mt=is_mt, has_test=has_test)


# =============================================================================
# 3. Dual-Oracle Verification Pipeline (Stage 0 vs Selfhost + Strict Interp + C11 ASan/UBSan/LSan)
# =============================================================================


@dataclass
class CheckOutcome:
    ok: bool
    rc: int
    codes: Tuple[str, ...]
    crashed: bool
    timed_out: bool
    detail: str


@dataclass
class SoundnessHit:
    seed: int
    family: str
    kind: str  # PARITY_ACCEPT | PARITY_CODE | COMPILER_CRASH | INTERP_ALIAS | INTERP_MEM | ASAN_UBSAN | LSAN_LEAK | C11_EMIT_ERR | CLANG_ERR | RUNTIME_CRASH | TIMEOUT
    severity: str  # P0_SOUNDNESS | P0_CRASH | P1_PARITY | P1_DIAG
    compiler_accepted: str  # "both" | "selfhost" | "stage0"
    summary: str
    detail: str
    code: str
    minimized_code: str = ""
    saved_path: str = ""


def _parse_check(rc: int, out: str, err: str, timed_out: bool) -> CheckOutcome:
    if timed_out:
        return CheckOutcome(False, rc, (), False, True, "check timed out")
    if rc < 0:
        try:
            sig = signal.Signals(-rc).name
        except ValueError:
            sig = f"sig{-rc}"
        return CheckOutcome(False, rc, (), True, False, f"compiler crashed ({sig}): {(out + err)[:400]}")
    combined = (out + "\n" + err).strip()
    codes: List[str] = []
    ok = False
    if out.strip().startswith("{"):
        try:
            data = json.loads(out)
            ok = bool(data.get("ok", False))
            for e in data.get("errors", []):
                c = e.get("code")
                if c:
                    codes.append(str(c))
        except json.JSONDecodeError:
            ok = rc == 0
    else:
        ok = rc == 0
    if not codes and not ok:
        codes = DIAG_RE.findall(combined)
    # Catch ICE / panic text even if rc > 0
    crashed = (not ok) and (
        "panicked at" in combined
        or "internal compiler error" in combined.lower()
        or "segmentation fault" in combined.lower()
        or "qq trap" in combined.lower()
    )
    return CheckOutcome(ok=ok, rc=rc, codes=tuple(sorted(set(codes))), crashed=crashed, timed_out=False, detail=combined[:600])


def check_dual(
    prog: GeneratedProgram,
    stage0_bin: str,
    selfhost_bin: str,
    env: Dict[str, str],
    work_dir: str,
) -> Tuple[CheckOutcome, CheckOutcome]:
    src_path = os.path.join(work_dir, f"case_{prog.seed}.qq")
    with open(src_path, "w", encoding="utf-8") as fh:
        fh.write(prog.full_code)
    rc0, out0, err0, to0 = _run_cmd([stage0_bin, "check", "--json", src_path], env, str(ROOT), timeout_s=15.0)
    rc1, out1, err1, to1 = _run_cmd([selfhost_bin, "check", "--json", src_path], env, str(ROOT), timeout_s=15.0)
    return _parse_check(rc0, out0, err0, to0), _parse_check(rc1, out1, err1, to1)


def _classify_interp_failure(rc: int, out: str, err: str, timed_out: bool) -> Optional[Tuple[str, str, str]]:
    if timed_out:
        return ("TIMEOUT", "P0_SOUNDNESS", "interp --strict-borrows timed out")
    combined = (out + "\n" + err).strip()
    if rc == 0:
        return None
    if rc < 0:
        return ("RUNTIME_CRASH", "P0_SOUNDNESS", f"interp crashed rc={rc}: {combined[:400]}")
    m_alias = ALIAS_RE.search(combined)
    trap_code = _parse_trap_code(combined)
    if m_alias or trap_code == 0x27:
        return ("INTERP_ALIAS", "P0_SOUNDNESS", f"strict-borrows trap ({trap_code}): {combined[:500]}")
    if trap_code in SOUNDNESS_TRAP_CODES:
        return ("INTERP_MEM", "P0_SOUNDNESS", f"interp soundness trap 0x{trap_code:x} ({trap_code}): {combined[:500]}")
    if trap_code is not None:
        return ("INTERP_TRAP", "P1_DIAG", f"interp non-memory trap 0x{trap_code:x} ({trap_code}): {combined[:400]}")
    return ("INTERP_ERR", "P0_SOUNDNESS", f"interp nonzero rc={rc}: {combined[:400]}")


def _classify_asan_failure(rc: int, out: str, err: str, timed_out: bool) -> Optional[Tuple[str, str, str]]:
    if timed_out:
        return ("TIMEOUT", "P0_SOUNDNESS", "ASan binary timed out")
    if rc == 0:
        return None
    combined = (out + "\n" + err).strip()
    if "LeakSanitizer" in combined:
        return ("LSAN_LEAK", "P0_SOUNDNESS", combined[:1200])
    if "AddressSanitizer" in combined or "UndefinedBehaviorSanitizer" in combined or "runtime error:" in combined:
        return ("ASAN_UBSAN", "P0_SOUNDNESS", combined[:1200])
    if rc < 0:
        return ("RUNTIME_CRASH", "P0_SOUNDNESS", f"ASan binary signal rc={rc}: {combined[:800]}")
    return ("ASAN_EXIT", "P1_DIAG", f"ASan binary nonzero rc={rc}: {combined[:600]}")


def run_single_oracles(
    prog: GeneratedProgram,
    accepted_by: str,
    stage0_bin: str,
    selfhost_bin: str,
    env: Dict[str, str],
    work_dir: str,
) -> List[SoundnessHit]:
    """Run both strict-borrows interp AND Clang ASan+UBSan+LSan on a single accepted program."""
    hits: List[SoundnessHit] = []
    src_path = os.path.join(work_dir, f"single_{prog.seed}.qq")
    c_path = os.path.join(work_dir, f"single_{prog.seed}.c")
    exe_path = os.path.join(work_dir, f"single_{prog.seed}.bin")
    with open(src_path, "w", encoding="utf-8") as fh:
        fh.write(prog.full_code)

    # 1. Strict-borrows interp (if Selfhost accepts; Stage 0 doesn't have --strict-borrows)
    if accepted_by in ("both", "selfhost"):
        interp_cmd = [selfhost_bin, "run", "-t", "interp", "--strict-borrows"]
        if prog.is_mt:
            interp_cmd.append("--interleave=8")
        interp_cmd.append(src_path)
        rc, out, err, to = _run_cmd(interp_cmd, env, str(ROOT), timeout_s=20.0)
        cls = _classify_interp_failure(rc, out, err, to)
        if cls is not None:
            kind, sev, detail = cls
            hits.append(SoundnessHit(
                seed=prog.seed, family=prog.family, kind=kind, severity=sev,
                compiler_accepted=accepted_by,
                summary=f"{kind} on accepted 0-trust seed {prog.seed} ({prog.family})",
                detail=detail, code=prog.full_code,
            ))
        if prog.has_test:
            rc_t, out_t, err_t, to_t = _run_cmd(
                [selfhost_bin, "test", "-t", "interp", "--strict-borrows", src_path],
                env, str(ROOT), timeout_s=20.0,
            )
            cls_t = _classify_interp_failure(rc_t, out_t, err_t, to_t)
            if cls_t is not None:
                kind, sev, detail = cls_t
                hits.append(SoundnessHit(
                    seed=prog.seed, family=prog.family, kind=kind, severity=sev,
                    compiler_accepted=accepted_by,
                    summary=f"{kind} (test) on accepted 0-trust seed {prog.seed} ({prog.family})",
                    detail=detail, code=prog.full_code,
                ))

    # 2. C11 emission + Clang ASan+UBSan+LSan (using whichever compiler accepted it)
    emit_bin = selfhost_bin if accepted_by in ("both", "selfhost") else stage0_bin
    rc, out, err, to = _run_cmd([emit_bin, "build", "-t", "c11", "-o", c_path, src_path], env, str(ROOT), timeout_s=15.0)
    if to or rc != 0:
        hits.append(SoundnessHit(
            seed=prog.seed, family=prog.family, kind="C11_EMIT_ERR", severity="P0_CRASH",
            compiler_accepted=accepted_by,
            summary=f"C11 emit failed on accepted seed {prog.seed}",
            detail=(out + "\n" + err)[:800], code=prog.full_code,
        ))
        return hits

    rc, out, err, to = _run_cmd(
        [CLANG_BIN, *CLANG_SAN_FLAGS, c_path, "-lm", "-lpthread", "-o", exe_path],
        env, str(ROOT), timeout_s=30.0,
    )
    if to or rc != 0:
        hits.append(SoundnessHit(
            seed=prog.seed, family=prog.family, kind="CLANG_ERR", severity="P0_CRASH",
            compiler_accepted=accepted_by,
            summary=f"Clang C11 compilation failed on accepted seed {prog.seed}",
            detail=(out + "\n" + err)[:800], code=prog.full_code,
        ))
        return hits

    rc, out, err, to = _run_cmd([exe_path], env, str(ROOT), timeout_s=15.0)
    cls = _classify_asan_failure(rc, out, err, to)
    if cls is not None:
        kind, sev, detail = cls
        hits.append(SoundnessHit(
            seed=prog.seed, family=prog.family, kind=kind, severity=sev,
            compiler_accepted=accepted_by,
            summary=f"{kind} on accepted 0-trust seed {prog.seed} ({prog.family})",
            detail=detail, code=prog.full_code,
        ))
    return hits


def run_batch_oracles(
    batch: Sequence[Tuple[GeneratedProgram, str]],
    stage0_bin: str,
    selfhost_bin: str,
    env: Dict[str, str],
    work_dir: str,
) -> List[SoundnessHit]:
    """Batch-compile & execute accepted programs together for ~10x speedup.
    If the batch fails either strict-borrows interp or ASan/UBSan/LSan, automatically
    binary-bisects down to the exact failing seed(s) and runs single-case verification.
    """
    if not batch:
        return []
    if len(batch) == 1:
        return run_single_oracles(batch[0][0], batch[0][1], stage0_bin, selfhost_bin, env, work_dir)

    # Only batch ST non-test cases with standard prelude together, run others individually
    sh_cases = [(p, acc) for p, acc in batch if acc in ("both", "selfhost") and not p.is_mt and not p.has_test and p.family not in SINGLE_ORACLE_FAMILIES]
    single_cases = [(p, acc) for p, acc in batch if acc == "stage0" or p.is_mt or p.has_test or p.family in SINGLE_ORACLE_FAMILIES]

    hits: List[SoundnessHit] = []
    for p, acc in single_cases:
        hits.extend(run_single_oracles(p, acc, stage0_bin, selfhost_bin, env, work_dir))

    if not sh_cases:
        return hits

    def _run_sh_group(group: Sequence[Tuple[GeneratedProgram, str]], tag: str) -> List[SoundnessHit]:
        if len(group) == 1:
            return run_single_oracles(group[0][0], group[0][1], stage0_bin, selfhost_bin, env, work_dir)

        calls = "\n".join(f" _ = _entry_{p.seed}()" for p, _ in group)
        bodies = "\n".join(p.body for p, _ in group)
        combined_src = f"{SHARED_PRELUDE}\n{bodies}\nmain() uses alloc:\n{calls}\n"
        src_path = os.path.join(work_dir, f"batch_{tag}.qq")
        c_path = os.path.join(work_dir, f"batch_{tag}.c")
        exe_path = os.path.join(work_dir, f"batch_{tag}.bin")
        with open(src_path, "w", encoding="utf-8") as fh:
            fh.write(combined_src)

        interp_fail = False
        rc, out, err, to = _run_cmd([selfhost_bin, "run", "-t", "interp", "--strict-borrows", src_path], env, str(ROOT), timeout_s=25.0)
        if _classify_interp_failure(rc, out, err, to) is not None:
            interp_fail = True

        asan_fail = False
        rc_c, out_c, err_c, to_c = _run_cmd([selfhost_bin, "build", "-t", "c11", "-o", c_path, src_path], env, str(ROOT), timeout_s=25.0)
        if to_c or rc_c != 0:
            asan_fail = True
        else:
            rc_cl, _, _, to_cl = _run_cmd(
                [CLANG_BIN, *CLANG_SAN_FLAGS, c_path, "-lm", "-lpthread", "-o", exe_path],
                env, str(ROOT), timeout_s=45.0,
            )
            if to_cl or rc_cl != 0:
                asan_fail = True
            else:
                rc_r, out_r, err_r, to_r = _run_cmd([exe_path], env, str(ROOT), timeout_s=25.0)
                if _classify_asan_failure(rc_r, out_r, err_r, to_r) is not None:
                    asan_fail = True

        if not interp_fail and not asan_fail:
            return []

        mid = len(group) // 2
        return _run_sh_group(group[:mid], f"{tag}_L") + _run_sh_group(group[mid:], f"{tag}_R")

    hits.extend(_run_sh_group(sh_cases, f"s{sh_cases[0][0].seed}_{len(sh_cases)}"))
    return hits


# =============================================================================
# 4. Automatic Repro Minimizer & Hit Persistence
# =============================================================================


def minimize_repro(
    hit: SoundnessHit,
    stage0_bin: str,
    selfhost_bin: str,
    env: Dict[str, str],
    work_dir: str,
) -> str:
    """Delta-minimize lines inside `_entry_<seed>()` while preserving the exact hit class."""
    if hit.kind not in ("INTERP_ALIAS", "INTERP_MEM", "ASAN_UBSAN", "LSAN_LEAK", "RUNTIME_CRASH", "C11_EMIT_ERR", "CLANG_ERR"):
        return hit.code

    m_entry = re.search(rf"_entry_{hit.seed}\(\) uint uses [^\n]+:\n", hit.code)
    m_main = re.search(r"\nmain\(\) uses [^\n]+:", hit.code)
    if not m_entry or not m_main or m_main.start() <= m_entry.end():
        return hit.code

    prefix = hit.code[: m_entry.end()]
    body_lines = hit.code[m_entry.end() : m_main.start()].splitlines()
    suffix = hit.code[m_main.start() :]
    if len(body_lines) <= 3:
        return hit.code

    def _still_reproduces(cand_body: List[str]) -> bool:
        code = prefix + "\n".join(cand_body) + suffix
        p = GeneratedProgram(seed=hit.seed, family=hit.family, body="", full_code=code)
        c0, c1 = check_dual(p, stage0_bin, selfhost_bin, env, work_dir)
        acc = "both" if (c0.ok and c1.ok) else ("selfhost" if c1.ok else ("stage0" if c0.ok else ""))
        if not acc:
            return False
        sub_hits = run_single_oracles(p, acc, stage0_bin, selfhost_bin, env, work_dir)
        return any(h.kind == hit.kind for h in sub_hits)

    # Greedy reverse single-line deletion (preserves the final ` acc` return line)
    cur = list(body_lines)
    for _pass in range(2):
        changed = False
        i = len(cur) - 2
        while i >= 0:
            if cur[i].strip() in ("acc = 0", "acc"):
                i -= 1
                continue
            cand = cur[:i] + cur[i + 1 :]
            if _still_reproduces(cand):
                cur = cand
                changed = True
            i -= 1
        if not changed:
            break
    return prefix + "\n".join(cur) + suffix


def save_hit(hit: SoundnessHit, hits_dir: Path) -> str:
    hits_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{hit.severity.lower()}_{hit.kind.lower()}_seed{hit.seed}_{hit.family}"
    qq_path = hits_dir / f"{stem}.qq"
    meta_path = hits_dir / f"{stem}.json"
    code_to_save = hit.minimized_code or hit.code
    qq_path.write_text(code_to_save, encoding="utf-8")
    meta = {
        "seed": hit.seed,
        "family": hit.family,
        "kind": hit.kind,
        "severity": hit.severity,
        "compiler_accepted": hit.compiler_accepted,
        "summary": hit.summary,
        "detail": hit.detail,
        "qq_file": str(qq_path),
    }
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    hit.saved_path = str(qq_path)
    return str(qq_path)


# =============================================================================
# 5. Parallel Campaign Orchestrator
# =============================================================================


@dataclass
class CampaignStats:
    total: int = 0
    both_ok: int = 0
    both_err: int = 0
    s0_only_ok: int = 0
    sh_only_ok: int = 0
    code_mismatch: int = 0
    compiler_crashes: int = 0
    runtime_tested: int = 0
    soundness_hits: int = 0
    diag_traps: int = 0
    elapsed_s: float = 0.0
    families: Counter = field(default_factory=Counter)
    error_codes: Counter = field(default_factory=Counter)
    hit_kinds: Counter = field(default_factory=Counter)


def _process_chunk(
    seeds: Sequence[int],
    stage0_bin: str,
    selfhost_bin: str,
    std_dir: Path,
    batch_size: int,
    minimize: bool,
    hits_dir: Optional[Path],
) -> Tuple[Dict[str, int], Counter, Counter, List[SoundnessHit]]:
    env = _base_env(std_dir)
    counts = {
        "total": 0, "both_ok": 0, "both_err": 0, "s0_only_ok": 0,
        "sh_only_ok": 0, "code_mismatch": 0, "compiler_crashes": 0,
        "runtime_tested": 0,
    }
    fams: Counter = Counter()
    codes: Counter = Counter()
    hits: List[SoundnessHit] = []
    accepted: List[Tuple[GeneratedProgram, str]] = []

    with tempfile.TemporaryDirectory(prefix="qq_fuzz_") as work_dir:
        for seed in seeds:
            prog = generate_program(seed)
            counts["total"] += 1
            fams[prog.family] += 1
            c0, c1 = check_dual(prog, stage0_bin, selfhost_bin, env, work_dir)

            if c0.crashed or c1.crashed:
                counts["compiler_crashes"] += 1
                who = "both" if (c0.crashed and c1.crashed) else ("stage0" if c0.crashed else "selfhost")
                hits.append(SoundnessHit(
                    seed=seed, family=prog.family, kind="COMPILER_CRASH", severity="P0_CRASH",
                    compiler_accepted="none",
                    summary=f"Compiler crash ({who}) on seed {seed}",
                    detail=f"S0(rc={c0.rc}): {c0.detail}\nSH(rc={c1.rc}): {c1.detail}",
                    code=prog.full_code,
                ))
                continue

            if c0.ok and c1.ok:
                counts["both_ok"] += 1
                accepted.append((prog, "both"))
            elif (not c0.ok) and (not c1.ok):
                counts["both_err"] += 1
                for code in c1.codes:
                    codes[code] += 1
                if c0.codes != c1.codes:
                    counts["code_mismatch"] += 1
                    hits.append(SoundnessHit(
                        seed=seed, family=prog.family, kind="PARITY_CODE", severity="P1_PARITY",
                        compiler_accepted="none",
                        summary=f"Error code mismatch seed {seed}: S0={c0.codes} vs SH={c1.codes}",
                        detail=f"S0: {c0.detail}\nSH: {c1.detail}",
                        code=prog.full_code,
                    ))
            elif c0.ok and not c1.ok:
                counts["s0_only_ok"] += 1
                accepted.append((prog, "stage0"))
                hits.append(SoundnessHit(
                    seed=seed, family=prog.family, kind="PARITY_ACCEPT", severity="P1_PARITY",
                    compiler_accepted="stage0",
                    summary=f"Stage 0 accepted while Selfhost rejected seed {seed} ({c1.codes})",
                    detail=f"SH: {c1.detail}",
                    code=prog.full_code,
                ))
            else:
                counts["sh_only_ok"] += 1
                accepted.append((prog, "selfhost"))
                hits.append(SoundnessHit(
                    seed=seed, family=prog.family, kind="PARITY_ACCEPT", severity="P1_PARITY",
                    compiler_accepted="selfhost",
                    summary=f"Selfhost accepted while Stage 0 rejected seed {seed} ({c0.codes})",
                    detail=f"S0: {c0.detail}",
                    code=prog.full_code,
                ))

            if len(accepted) >= batch_size:
                counts["runtime_tested"] += len(accepted)
                hits.extend(run_batch_oracles(accepted, stage0_bin, selfhost_bin, env, work_dir))
                accepted = []

        if accepted:
            counts["runtime_tested"] += len(accepted)
            hits.extend(run_batch_oracles(accepted, stage0_bin, selfhost_bin, env, work_dir))

        if hits_dir is not None:
            for h in hits:
                if h.severity in ("P0_SOUNDNESS", "P0_CRASH") or h.kind == "PARITY_ACCEPT":
                    if minimize and h.severity == "P0_SOUNDNESS":
                        h.minimized_code = minimize_repro(h, stage0_bin, selfhost_bin, env, work_dir)
                    save_hit(h, hits_dir)

    return counts, fams, codes, hits


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Continuous full-grammar memory-soundness fuzzer for qq.")
    ap.add_argument("--quick", action="store_true", help="Fast smoke run (100 programs across available cores).")
    ap.add_argument("--count", "--seeds", dest="count", type=int, default=500, help="Number of programs to generate and test (default: 500).")
    ap.add_argument("--seed", type=int, default=1, help="Starting seed (default: 1).")
    ap.add_argument("--jobs", type=int, default=min(24, max(1, _avail_cpus() - 2)), help="Parallel workers.")
    ap.add_argument("--batch-size", type=int, default=12, help="Accepted programs per C11/interp batch (default: 12).")
    ap.add_argument("--qqc", default=str(DEFAULT_STAGE0), help="Path to Stage 0 `qqc` binary.")
    ap.add_argument("--qq", default=str(DEFAULT_SELFHOST), help="Path to Selfhost `qq` binary.")
    ap.add_argument("--std", default=str(STD_DIR), help="Path to `std/` directory.")
    ap.add_argument("--hits-dir", default=str(DEFAULT_HITS_DIR), help="Directory to save minimized repros.")
    ap.add_argument("--no-minimize", action="store_true", help="Skip automatic repro minimization.")
    ap.add_argument("--emit-seed", type=int, default=None, help="Print generated program for a single seed and exit.")
    ap.add_argument("--json-out", default=None, help="Write JSON campaign summary to path.")
    args = ap.parse_args(argv)

    if args.emit_seed is not None:
        print(generate_program(args.emit_seed).full_code)
        return 0

    if args.quick:
        args.count = 100
        args.batch_size = min(args.batch_size, 8)

    stage0_bin = os.path.abspath(args.qqc)
    selfhost_bin = os.path.abspath(args.qq)
    std_dir = Path(args.std).resolve()
    hits_dir = Path(args.hits_dir) if args.hits_dir else None

    for label, path in [("Stage 0", stage0_bin), ("Selfhost", selfhost_bin)]:
        if not os.path.isfile(path):
            print(f"error: {label} binary not found at {path}", file=sys.stderr)
            return 2

    seeds = list(range(args.seed, args.seed + args.count))
    jobs = max(1, min(args.jobs, len(seeds)))
    # Split into fine-grained chunks (~24 seeds/worker chunk) for smooth load balancing
    chunk_sz = max(1, min(32, (len(seeds) + jobs * 2 - 1) // (jobs * 2)))
    chunks = [seeds[i : i + chunk_sz] for i in range(0, len(seeds), chunk_sz)]

    t0 = time.perf_counter()
    stats = CampaignStats()
    all_hits: List[SoundnessHit] = []
    print_lock = threading.Lock()

    print(
        f"[fuzz_soundness] starting count={args.count} seed={args.seed}..{args.seed + args.count - 1} "
        f"jobs={jobs} batch={args.batch_size} clang={CLANG_BIN}",
        flush=True,
    )

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futs = [
            pool.submit(
                _process_chunk,
                ch,
                stage0_bin,
                selfhost_bin,
                std_dir,
                args.batch_size,
                not args.no_minimize,
                hits_dir,
            )
            for ch in chunks
        ]
        done_chunks = 0
        for fut in as_completed(futs):
            counts, fams, codes, ch_hits = fut.result()
            done_chunks += 1
            stats.total += counts["total"]
            stats.both_ok += counts["both_ok"]
            stats.both_err += counts["both_err"]
            stats.s0_only_ok += counts["s0_only_ok"]
            stats.sh_only_ok += counts["sh_only_ok"]
            stats.code_mismatch += counts["code_mismatch"]
            stats.compiler_crashes += counts["compiler_crashes"]
            stats.runtime_tested += counts["runtime_tested"]
            stats.families.update(fams)
            stats.error_codes.update(codes)
            for h in ch_hits:
                all_hits.append(h)
                stats.hit_kinds[h.kind] += 1
                if h.severity in ("P0_SOUNDNESS", "P0_CRASH"):
                    stats.soundness_hits += 1
                    with print_lock:
                        print(f"  [HIT:{h.severity}:{h.kind}] seed={h.seed} fam={h.family} -> {h.summary} ({h.saved_path})", flush=True)
                elif h.kind == "PARITY_ACCEPT":
                    with print_lock:
                        print(f"  [PARITY_ACCEPT] seed={h.seed} fam={h.family} -> {h.summary}", flush=True)
                elif h.severity == "P1_DIAG":
                    stats.diag_traps += 1

    stats.elapsed_s = time.perf_counter() - t0
    rate = stats.total / max(stats.elapsed_s, 1e-6)
    acc_pct = 100.0 * (stats.both_ok + stats.s0_only_ok + stats.sh_only_ok) / max(stats.total, 1)
    parity_accept_n = stats.s0_only_ok + stats.sh_only_ok

    print("\n=== fuzz_soundness summary ===", flush=True)
    print(f"  programs      : {stats.total} in {stats.elapsed_s:.2f}s ({rate:.1f} prog/s)", flush=True)
    print(f"  both accepted : {stats.both_ok} ({acc_pct:.1f}% total accepted, runtime_tested={stats.runtime_tested})", flush=True)
    print(f"  both rejected : {stats.both_err} (top codes: {dict(stats.error_codes.most_common(8))})", flush=True)
    print(f"  parity accept : {parity_accept_n} (S0-only={stats.s0_only_ok}, SH-only={stats.sh_only_ok})", flush=True)
    print(f"  parity code   : {stats.code_mismatch}", flush=True)
    print(f"  P0 hits       : {stats.soundness_hits} (crashes={stats.compiler_crashes}, kinds={dict(stats.hit_kinds)})", flush=True)
    if stats.diag_traps:
        print(f"  non-mem traps : {stats.diag_traps}", flush=True)

    if args.json_out:
        payload = {
            "total": stats.total,
            "elapsed_s": round(stats.elapsed_s, 3),
            "prog_per_sec": round(rate, 2),
            "both_ok": stats.both_ok,
            "both_err": stats.both_err,
            "s0_only_ok": stats.s0_only_ok,
            "sh_only_ok": stats.sh_only_ok,
            "code_mismatch": stats.code_mismatch,
            "compiler_crashes": stats.compiler_crashes,
            "runtime_tested": stats.runtime_tested,
            "soundness_hits": stats.soundness_hits,
            "diag_traps": stats.diag_traps,
            "families": dict(stats.families),
            "error_codes": dict(stats.error_codes),
            "hit_kinds": dict(stats.hit_kinds),
            "p0_hits": [
                {
                    "seed": h.seed,
                    "family": h.family,
                    "kind": h.kind,
                    "severity": h.severity,
                    "compiler_accepted": h.compiler_accepted,
                    "summary": h.summary,
                    "detail": h.detail,
                    "saved_path": h.saved_path,
                }
                for h in all_hits
                if h.severity in ("P0_SOUNDNESS", "P0_CRASH") or h.kind == "PARITY_ACCEPT"
            ],
        }
        Path(args.json_out).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    return 1 if stats.soundness_hits > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
