#!/usr/bin/env python3
"""Adversarial memory-safety and security regression matrix for `qq`.

Covers 250 cases across 4 categories (Stage 0 red-team #1–#5, nested-call aliasing,
`sha256_block`, `--stack-limit` E136, `MAX_NEST = 512` / mono-depth E020, fail-closed
`std` POD allowlist, Miri-style `interp` heap UAF/OOB, `interp` networking, `open_fd`
mode 4 `O_EXCL`, byte-offset ptr arithmetic, and nested-`defer` execution parity):
  - Spatial (26): slice/array/Vec/Buf/const-array bounds under dev & --release
    on both `aarch64` and `native` backends, plus Miri-style `interp` live-heap
    UAF/OOB/redzone/shrink/move/alloc0/double-free/realloc-freed (`0x20`) and valid
    heap lifecycle, plus byte-offset `*uint` arithmetic & `open_fd` mode 4.
  - Arithmetic / OOM / Size / Stack (45): div-by-zero, INT64_MIN/-1, allocation
    overflow (incl. native -O3), loop invariants, defined shifts/wraps, 1 GiB
    array/generic/fn caps (C10/A3-C5/A4-#11), mixed-sign cmp (M4), 64-bit literal
    range (M6), `--stack-limit` (E136, incl. A3-H6/H7, A4-#18/#19, A5-L2 `Pattern::Or`),
    discarded `catch` runtime (A4-#4/#5), `??=` single-eval (A4-#25), nested
    `defer` execution order parity, and `interp` networking/caps.
  - Capability boundary `EFF_MEM` (83): compile-time E020/E102/E105/E114/E116/
    E124/E135 enforcement, `trust` scoping, ptr forgery (C1), const-array
    immutability (C2/A3-C6/A4-#1–#3/A5-C9/M3), `catch` typing (A3-C1), cast whitelist &
    enum casts (A3-C2/A4-#6), fail-closed `std` POD allowlist & recursive non-empty
    opaque handles (A3-C3/A4-#7/#8/A5-C1/C2/C4), const opt/agg/payload/unknown/method/
    extern (A3-C7/A4-#9–#10), effects/freestanding (C9/A3-M3), `sha256_block`, std/manifest
    spoofing (H1/A3-H1), `asm_u32` shadow (M2), non-ptr deref/index (M7), packed-field
    addr-of (A5-H3), `ptr + ptr` / `defer` control-flow / field-method collision `E116`
    (A5-H1/H6), parser nesting cap `E020` (A4-#24), and mono-depth `E020` (A4-#26).
  - Temporal / Borrow / Alias / Init / Send (96): compile-time E114/E116/E122/
    E123/E130/E131/E132/E133/E134 checks (C3-C8, H5, nested-call aliasing,
    `sha256_block` aliasing, A3-C4/C8-C14/H2-H5, A4-#12–#20, A5-C3/C5/C6/C7/C8/H4/M5)
    and positive NLL/alias/`trust arena`/non-closing `use`/Send cases.

Usage:
  python3 bench/safety_matrix.py                  # Stage 0 (./target/release/qq)
  python3 bench/safety_matrix.py --both           # Stage 0 + ./bin/qq
  python3 bench/safety_matrix.py --both --strict  # Require E122-E135 on selfhost
  python3 bench/safety_matrix.py --mode selfhost --qq ./bin/qq
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from typing import Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STD_DIR = os.path.join(ROOT, "std")
DEFAULT_STAGE0 = os.path.join(ROOT, "target", "release", "qq")
DEFAULT_SELFHOST = os.path.join(ROOT, "bin", "qq")

TRAP_RE = re.compile(r"(?:qq trap\s+|QQ_TRAP\s+|trapped with code\s+)(0x[0-9a-fA-F]+|[0-9]+)")
DIAG_RE = re.compile(r"\b(E\d{3})\b")

ALL_RT_PROFILES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("a64-dev", ("-t", "aarch64")),
    ("a64-rel", ("-t", "aarch64", "--release")),
    ("nat-dev", ("-t", "native")),
    ("nat-rel", ("-t", "native", "--release")),
)
ALL_RT_INTERP_PROFILES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("interp", ("-t", "interp")),
    *ALL_RT_PROFILES,
)
DEV_RT_PROFILES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("a64-dev", ("-t", "aarch64")),
    ("nat-dev", ("-t", "native")),
)
NAT_O3_PROFILES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("nat-o3", ("-t", "native", "-O3")),
    ("nat-o3-rel", ("-t", "native", "-O3", "--release")),
)
INTERP_ONLY_PROFILE: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("interp", ("-t", "interp")),
)

@dataclass(frozen=True)
class Case:
    name: str
    category: str
    kind: str  # "run" | "check"
    expected: str  # "pass" | "trap:0x05" | "err:E105" | "warn:E131"
    code: str
    profiles: tuple[tuple[str, tuple[str, ...]], ...] = ALL_RT_PROFILES
    check_flags: tuple[str, ...] = ()
    must_contain: tuple[str, ...] = ()
    must_not_contain_re: Optional[str] = None
    allow_extra: tuple[str, ...] = ()
    min_count: int = 1
    extra_files: tuple[tuple[str, str], ...] = ()
    src_rel: str = "main.qq"
    clear_qq_std: bool = False
    selfhost_strict: bool = False


@dataclass
class RunResult:
    ok: bool
    summary: str
    detail: str = ""
    xfail: bool = False


def build_cases() -> list[Case]:
    deep_types = "".join(f"struct S{i}: item S{i+1}\n" for i in range(70))
    deep_field = "x" + ".item" * 70 + ".value"
    return [
        # --- 1. Spatial (14) ---
        Case(
            "s01_slice_oob_read", "spatial", "run", "trap:0x05",
            """main() uses io:
 a byte[4]
 s = a[0..4]
 i = 4 + (args_len() >> 30)
 print_u(s[i] as uint)
""",
        ),
        Case(
            "s02_slice_oob_write", "spatial", "run", "trap:0x05",
            """main() uses io:
 a byte[4]
 s = a[0..4]
 i = 4 + (args_len() >> 30)
 s[i] = 1 as byte
 print_u(s[0] as uint)
""",
        ),
        Case(
            "s03_slice_neg_idx", "spatial", "run", "trap:0x05",
            """main() uses io:
 a byte[4]
 s = a[0..4]
 z = (args_len() >> 30) as int
 i = z - (1 as int)
 print_u(s[i] as uint)
""",
        ),
        Case(
            "s04_arr_oob", "spatial", "run", "trap:0x05",
            """main() uses io:
 a uint[3]
 i = 3 + (args_len() >> 30)
 print_u(a[i])
""",
        ),
        Case(
            "s05_arr_neg_i8", "spatial", "run", "trap:0x05",
            """main() uses io:
 a uint[3]
 z = (args_len() >> 30) as i8
 i = (z - (1 as i8)) as int
 print_u(a[i])
""",
        ),
        Case(
            "s06_slice_inverted", "spatial", "run", "trap:0x05",
            """main() uses io:
 a byte[4]
 s = a[0..4]
 lo = 3 + (args_len() >> 30)
 hi = 2 + (args_len() >> 30)
 t = s[lo..hi]
 print_u(t.len)
""",
        ),
        Case(
            "s07_slice_past_end", "spatial", "run", "trap:0x05",
            """main() uses io:
 a byte[4]
 s = a[0..4]
 hi = 5 + (args_len() >> 30)
 t = s[0..hi]
 print_u(t.len)
""",
        ),
        Case(
            "s08_slice_end_empty_ok", "spatial", "run", "pass",
            """main() uses io:
 a byte[4]
 s = a[0..4]
 k = 4 + (args_len() >> 30)
 t = s[k..k]
 if t.len != 0: exit(1)
""",
        ),
        Case(
            "s09_vec_oob", "spatial", "run", "trap:0x05",
            """import std/vec
main() uses alloc io:
 v = vec.new<uint>()
 i = args_len() >> 30
 print_u(v[i])
""",
        ),
        Case(
            "s10_vec_write_oob", "spatial", "run", "trap:0x05",
            """import std/vec
main() uses alloc io:
 v = vec.new<uint>()
 v.push(7)
 i = 2 + (args_len() >> 30)
 v[i] = 1
 print_u(v[0])
""",
        ),
        Case(
            "s11_vec_get_oob", "spatial", "run", "trap:0x01",
            """import std/vec
main() uses alloc io:
 v = vec.new<uint>()
 v.push(7)
 i = 5 + (args_len() >> 30)
 print_u(v.get(i))
""",
        ),
        Case(
            "s12_buf_oob", "spatial", "run", "trap:0x05",
            """import std/str
main() uses alloc io:
 b = str.buf_new()
 b.push_byte(65 as byte)
 i = 1 + (args_len() >> 30)
 print_u(b[i] as uint)
""",
        ),
        Case(
            "s13_vec_checked_none_ok", "spatial", "run", "pass",
            """import std/vec
main() uses alloc io:
 v = vec.new<uint>()
 v.push(42)
 i = 99 + (args_len() >> 30)
 if x = v?[i]:
  _ = x
  exit(1)
""",
        ),
        Case(
            "s14_const_arr_oob", "spatial", "run", "trap:0x05",
            """const K word[4] = [1, 2, 3, 4]
main() uses io:
 i = 4 + (args_len() >> 30)
 print_u(K[i] as uint)
""",
        ),

        # --- 2. Arithmetic / OOM / Invariant / UB (10) ---
        Case(
            "a01_div_zero", "arith", "run", "trap:0x10",
            """main() uses io:
 z = args_len() >> 30
 print_u(10 / z)
""",
        ),
        Case(
            "a02_sdiv_min_neg1_ok", "arith", "run", "pass",
            """main() uses io:
 z = (args_len() >> 30) as int
 lo = (-9223372036854775807 as int) - (1 as int) + z
 d = z - (1 as int)
 r = lo / d
 if r != lo: exit(1)
""",
        ),
        Case(
            "a03_alloc_u64max_o3", "arith", "run", "trap:0x12",
            """main() uses alloc mem io:
 p = alloc(0xffff_ffff_ffff_ffff)
 print_u(p as uint)
""",
            profiles=NAT_O3_PROFILES,
        ),
        Case(
            "a04_vec_withcap_ovf", "arith", "run", "trap:0x12",
            """import std/vec
main() uses alloc io:
 v = vec.with_cap<uint>(1 << 62)
 print_u(v.len)
""",
        ),
        Case(
            "a05_vec_reserve_ovf", "arith", "run", "trap:0x12",
            """import std/vec
main() uses alloc io:
 v = vec.new<uint>()
 v.push(1)
 v.reserve(0xffff_ffff_ffff_ffff)
 print_u(v.len)
""",
        ),
        Case(
            "a06_map_cap_ovf", "arith", "run", "trap:0x12",
            """import std/map
main() uses alloc mem io:
 m = map.u64_with_cap(1 << 62)
 print_u(m.len)
""",
        ),
        Case(
            "a07_buf_reserve_ovf", "arith", "run", "trap:0x12",
            """import std/str
main() uses alloc io:
 b = str.buf_new()
 b.push_byte(1 as byte)
 b.reserve(0xffff_ffff_ffff_ffff)
 print_u(b.len)
""",
        ),
        Case(
            "a08_inv_fail_dev", "arith", "run", "trap:0x06",
            """main() uses io:
 n = 5 + (args_len() >> 30)
 s = 0
 for i..n inv i < 3:
  s += i
 print_u(s)
""",
            profiles=DEV_RT_PROFILES,
        ),
        Case(
            "a09_shift32_by32_ok", "arith", "run", "pass",
            """main() uses io:
 sh = (32 + (args_len() >> 30)) as word
 x = (1 as word) << sh
 if x != (0 as word): exit(1)
""",
        ),
        Case(
            "a10_u16_mul_wrap_ok", "arith", "run", "pass",
            """main() uses io:
 z = (args_len() >> 30) as half
 a = (65535 as half) + z
 r = a * a
 if r != (1 as half): exit(1)
""",
        ),

        # --- 3. Capability boundary EFF_MEM (12) ---
        Case(
            "m01_null_ptr_cast", "cap", "check", "err:E105",
            """f():
 _ = 0 as *int
""",
            must_contain=("mem",),
        ),
        Case(
            "m02_int_ptr_cast", "cap", "check", "err:E105",
            """f():
 _ = 42 as *int
""",
            must_contain=("mem",),
        ),
        Case(
            "m03_ptr_type_pun", "cap", "check", "err:E105",
            """f():
 b byte = 0
 _ = &b as *uint
""",
            must_contain=("mem",),
        ),
        Case(
            "m04_const_cast_away", "cap", "check", "err:E105",
            """f(cp const *int):
 _ = cp as *int
""",
            must_contain=("mem",),
        ),
        Case(
            "m05_raw_ptr_index", "cap", "check", "err:E105",
            """f(p *int) int:
 p[0]
""",
            must_contain=("mem",),
        ),
        Case(
            "m06_ptr_arith", "cap", "check", "err:E105",
            """f(p *int):
 _ = p + 1
""",
            must_contain=("mem",),
        ),
        Case(
            "m07_slice_ptr_field", "cap", "check", "err:E105",
            """f(s []byte):
 _ = s.ptr
""",
            must_contain=("mem",),
        ),
        Case(
            "m08_vec_ptr_field", "cap", "check", "err:E105",
            """import std/vec
f(v vec.Vec<uint>):
 _ = v.ptr
""",
            must_contain=("mem",),
        ),
        Case(
            "m09_raw_alloc", "cap", "check", "err:E105",
            """f() uses alloc:
 _ = alloc(8)
""",
            must_contain=("mem",),
        ),
        Case(
            "m10_safe_deref_ok", "cap", "check", "pass",
            """inc(p *int):
 *p += 1
""",
        ),
        Case(
            "m11_trust_masks_mem_not_io", "cap", "check", "err:E105",
            """f():
 trust:
  _ = 0 as *int
  puts("x")
""",
            must_contain=("io",),
            must_not_contain_re=r"E105[^\n]*\bmem\b",
        ),
        Case(
            "m12_freestanding_rejects_alloc", "cap", "check", "err:E135",
            """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 v.push(1)
""",
            check_flags=("--freestanding",),
            selfhost_strict=True,
        ),

        # --- 4. Temporal / Borrow / Alias / Init / Send (25) ---
        Case(
            "t01_ret_local_ref", "temporal", "check", "err:E122",
            """f() *int:
 x = 1 as int
 return &x
""",
            selfhost_strict=True,
        ),
        Case(
            "t02_ret_local_arr_slice", "temporal", "check", "err:E122",
            """f() []byte:
 a byte[4]
 return a[0..2]
""",
            selfhost_strict=True,
        ),
        Case(
            "t03_store_local_out_param", "temporal", "check", "err:E122",
            """f(out **int):
 x = 1 as int
 *out = &x
""",
            selfhost_strict=True,
        ),
        Case(
            "t04_push_local_into_vec", "temporal", "check", "err:E122",
            """import std/vec
f(v *vec.Vec<*int>) uses alloc:
 x = 1 as int
 v.push(&x)
""",
            selfhost_strict=True,
        ),
        Case(
            "t05_double_close", "temporal", "check", "err:E123",
            """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 v.close()
 v.close()
""",
            selfhost_strict=True,
        ),
        Case(
            "t06_use_after_close", "temporal", "check", "err:E123",
            """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 v.close()
 v.push(1)
""",
            selfhost_strict=True,
        ),
        Case(
            "t07_maybe_closed_branch", "temporal", "check", "err:E123",
            """import std/vec
f(c bool) uses alloc:
 v = vec.new<uint>()
 if c: v.close()
 v.push(1)
""",
            selfhost_strict=True,
        ),
        Case(
            "t08_affine_move", "temporal", "check", "err:E123",
            """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 w = v
 _ = w
 v.push(1)
""",
            selfhost_strict=True,
        ),
        Case(
            "t09_move_out_of_index", "temporal", "check", "err:E123",
            """import std/vec
f(vv vec.Vec<vec.Vec<uint>>):
 w = vv[0]
 _ = w
""",
            selfhost_strict=True,
        ),
        Case(
            "t10_loop_close", "temporal", "check", "err:E123",
            """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 for _i..2:
  v.close()
""",
            selfhost_strict=True,
        ),
        Case(
            "t11_use_manual_close", "temporal", "check", "err:E123",
            """import std/vec
f() uses alloc:
 use v = vec.new<uint>()
 v.close()
""",
            selfhost_strict=True,
        ),
        Case(
            "t12_nll_vec_inval", "temporal", "check", "err:E130",
            """import std/vec
f() uses alloc io:
 v = vec.new<uint>()
 s = v.as_slice()
 v.push(1)
 print_u(s[0])
""",
            selfhost_strict=True,
        ),
        Case(
            "t13_nll_dead_borrow_ok", "temporal", "check", "pass",
            """import std/vec
f() uses alloc io:
 v = vec.new<uint>()
 s = v.as_slice()
 print_u(s.len)
 v.push(1)
""",
        ),
        Case(
            "t14_iter_inval", "temporal", "check", "err:E130",
            """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 for x in v.as_slice():
  v.push(x)
""",
            selfhost_strict=True,
        ),
        Case(
            "t15_trim_inval", "temporal", "check", "err:E130",
            """import std/str
f() uses alloc mem io:
 b = str.buf_new()
 s = str.trim(b.as_str())
 b.push("x")
 puts(s)
""",
            selfhost_strict=True,
        ),
        Case(
            "t16_alias_mut_call", "temporal", "check", "err:E132",
            """swap(a *int, b *int):
 t = *a
 *a = *b
 *b = t

f():
 x = 1 as int
 swap(&x, &x)
""",
            selfhost_strict=True,
        ),
        Case(
            "t17_alias_disjoint_ok", "temporal", "check", "pass",
            """struct Pair:
 a int
 b int

swap(a *int, b *int):
 t = *a
 *a = *b
 *b = t

f():
 s = Pair{a=1 as int b=2 as int}
 swap(&s.a, &s.b)
""",
        ),
        Case(
            "t18_self_append_static", "temporal", "check", "err:E132",
            """import std/str
f() uses alloc mem:
 b = str.buf_new()
 b.push(b.as_str())
""",
            selfhost_strict=True,
        ),
        Case(
            "t19_uninit_ptr", "temporal", "check", "err:E133",
            """f():
 p *int
 _ = p
""",
            selfhost_strict=True,
        ),
        Case(
            "t20_uninit_struct_ptr_field", "temporal", "check", "err:E133",
            """struct S:
 p *int

f():
 _ = S{}
""",
            selfhost_strict=True,
        ),
        Case(
            "t21_uninit_opt_ptr_ok", "temporal", "check", "pass",
            """f():
 p ?*int
 _ = p
""",
        ),
        Case(
            "t22_chan_non_send", "temporal", "check", "err:E134",
            """import std/sync
f() uses alloc sync panic:
 c = sync.chan<*int>(4)
 _ = c
""",
            selfhost_strict=True,
        ),
        Case(
            "t23_chan_vec_send_ok", "temporal", "check", "pass",
            """import std/sync
import std/vec
f() uses alloc sync panic:
 c = sync.chan<vec.Vec<uint>>(4)
 _ = c
""",
        ),
        Case(
            "t24_const_arr_write", "temporal", "check", "err:E114",
            """const K word[4] = [1, 2, 3, 4]
f():
 K[0] = 1 as word
""",
        ),
        Case(
            "t25_warn_leaks", "temporal", "check", "warn:E131",
            """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 v.push(1)
""",
            check_flags=("--warn-leaks",),
            selfhost_strict=True,
        ),

        # --- Red-team #2 additions (39 cases -> 100 total) ---
        # C1: *T forgery without mem
        Case(
            "c11_ptr_ops_err", "cap", "check", "err:E116",
            """f(p *uint) uses mem:
 _ = p & 1
 _ = p * 2
 _ = ~p
""",
            min_count=3,
            selfhost_strict=True,
        ),
        Case(
            "c11_ptr_cmp_trust_ok", "cap", "check", "pass",
            """f(p *uint, q *uint) bool:
 trust: _ = p + 1
 p == q || p < q
""",
            selfhost_strict=True,
        ),
        Case(
            "c12_const_ptr_fn_err", "cap", "check", "err:E116",
            """const P = 0 as *byte
const F = 0x1000 as fn()
""",
            min_count=2,
            selfhost_strict=True,
        ),
        Case(
            "c13_nonptr_to_ptr_err", "cap", "check", "err:E105",
            """g(x uint): _ = x
f1(): _ = true as *byte
f2(): _ = 1.0 as *byte
f3():
 p = g
 _ = p as *byte
f4():
 p = g
 _ = p as fn(str)
""",
            must_contain=("mem",),
            min_count=4,
            selfhost_strict=True,
        ),
        Case(
            "c14_arm_mismatch_ptr_err", "cap", "check", "err:E116",
            """f1(c bool):
 x = 1
 _ = if c { &x } else { 0xdeadbeef }
f2(o ?*uint): _ = o ?? 0xdeadbeef
f3(n uint):
 x = 1
 _ = match n { 1: &x, _: 1 }
_f4(c bool, p *uint):
 if c: return p
 0xdeadbeef
""",
            min_count=4,
            selfhost_strict=True,
        ),
        Case(
            "c15_foreign_struct_lit_err", "cap", "check", "err:E105",
            """import std/str
import std/vec
f1():
 b = 0 as byte
 _ = str.Buf{ptr=&b len=100 cap=100}
f2():
 x = 0
 _ = vec.Vec<uint>{ptr=&x len=10 cap=10}
f3():
 _ = str.Buf{len=5}
""",
            must_contain=("mem",),
            min_count=3,
            selfhost_strict=True,
        ),
        Case(
            "c15_foreign_struct_empty_ok", "cap", "check", "pass",
            """import std/str
import std/vec
f():
 v = vec.Vec<uint>{}
 b = str.Buf{}
 _ = v.len + b.len
""",
            selfhost_strict=True,
        ),

        # C2: const array immutability
        Case(
            "c2_const_arr_mut_err", "cap", "check", "err:E114",
            """const K byte[4] = [1, 2, 3, 4]
f1():
 s bytes = K
 _ = s
f2():
 _ = K[0..2]
""",
            min_count=2,
            selfhost_strict=True,
        ),
        Case(
            "c2_const_arr_str_ok", "cap", "check", "pass",
            """const K byte[4] = [65, 66, 67, 68]
f():
 a str = K
 b str = K[0..2]
 _ = a.len + b.len
""",
            selfhost_strict=True,
        ),

        # C3: non-null defaults (fn pointers, missing returns, globals)
        Case(
            "c3_uninit_fnptr_err", "temporal", "check", "err:E133",
            """struct S: f fn()
f():
 g fn()
 _ = g
 _ = S{}
""",
            min_count=2,
            selfhost_strict=True,
        ),
        Case(
            "c3_missing_ret_ptr_err", "temporal", "check", "err:E116",
            """enum E:
 a
 b
b1() *uint:
 x = 1
 _ = x
b2(c bool, p *uint) *uint:
 if c: p
b3(e E, p *uint) *uint:
 match e:
  .a: p
""",
            min_count=3,
            selfhost_strict=True,
        ),
        Case(
            "result_void_tail_err", "temporal", "check", "err:E116",
            """work(x *uint): *x+=1
lost(x *uint) uint: work(x)
discard() uint: _=1
optional() ?uint: x=1
fallible() str !oops: _=false
generic<T>(x T) T: _=x
main(): _=generic(1)
""",
            min_count=5,
            must_contain=("must return a value on all paths",),
            selfhost_strict=True,
        ),
        Case(
            "result_branch_tail_err", "temporal", "check", "err:E116",
            """one(c bool) uint: if c: 1
two(c bool) uint: if c: return 2
three(c bool) uint: if c { return 3 } else { _=0 }
four(n uint) uint: match n { 0: return 4 }
five(c bool) uint: trust { if c: return 5 }
six(n uint) uint: if n==0 { 1 } elif n==1 { 2 }
""",
            min_count=6,
            selfhost_strict=True,
        ),
        Case(
            "result_break_tail_err", "temporal", "check", "err:E116",
            """a() uint: while true: break
b(c bool) uint: while true: c else break
c(x bool) uint: while true: if x: trust { break }
d(x bool) uint: while x: return 1
""",
            min_count=4,
            selfhost_strict=True,
        ),
        Case(
            "result_mixed_tail_err", "temporal", "check", "err:E116",
            """work(): _=0
bad(c bool) uint: if c { 1 } else { work() }
""",
            must_not_contain_re="must return a value on all paths",
            selfhost_strict=True,
        ),
        Case(
            "result_exit_tail_ok", "temporal", "check", "pass",
            """enum E: first, second
branch(c bool) uint !oops: if c { return 1 } else { fail oops }
partial(n uint) uint: match n { 0: 4 }
both(x E) uint: match x { .first: 1, .second: 2 }
maybe(c bool) ?uint: if c { none } else { 2 }
abort(c bool) uint uses panic io: if c { trap() } else { exit(1) }
forever(c bool) uint: if c { while true: continue } else { 1 }
inner() uint: while true: while true: break
trusted() uint: trust { return 3 }
unreachable(c bool) uint { if c { return 1 } else { return 2 }; _=0 }
""",
            selfhost_strict=True,
        ),
        Case(
            "c3_glob_uninit_ptr_err", "temporal", "check", "err:E133",
            """mut G *uint
mut GF fn()
""",
            min_count=2,
            selfhost_strict=True,
        ),

        # C4: indexing invalidation
        Case(
            "c4_idx_mut_alias_err", "temporal", "check", "err:E132",
            """import std/vec
grow(v *vec.Vec<uint>) uint uses alloc:
 v.push(9)
 1
shrink(v *vec.Vec<uint>) uint uses alloc:
 v.push(1)
 0
f1() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 v[0] = grow(&v)
f2() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 v[0] += grow(&v)
f3() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 _ = v[shrink(&v)]
""",
            min_count=3,
            selfhost_strict=True,
        ),

        # C5: E122 escapes
        Case(
            "c5_ret_temp_escape_err", "temporal", "check", "err:E122",
            """struct S: x uint
f1() *S: &S{x=1}
f2() *uint: &[1, 2][0]
f3() []uint: [1, 2]
""",
            min_count=3,
            selfhost_strict=True,
        ),
        Case(
            "c5_indirect_escape_err", "temporal", "check", "err:E122",
            """id(p *uint) *uint: p
iface I:
 id(p *uint) *uint
f1() *uint:
 x = 1
 fp = id
 fp(&x)
f2(i I) *uint:
 x = 1
 i.id(&x)
""",
            min_count=2,
            selfhost_strict=True,
        ),
        Case(
            "c5_global_escape_err", "temporal", "check", "err:E122",
            """mut G ?*uint
save(p *uint) uses mem: G = p
f1() uses mem:
 x = 1
 G = &x
f2() uses mem:
 x = 1
 save(&x)
""",
            min_count=2,
            selfhost_strict=True,
        ),
        Case(
            "c5_catch_loop_escape_err", "temporal", "check", "err:E122",
            """g() uint!e: fail e
f1(d *uint) *uint:
 x = 1
 p = d
 _ = g() catch { _: if true { p = &x; 0 } else { 0 } }
 p
f2(d *uint) *uint:
 p = d
 for i..2:
  x = i
  if i == 1: p = &x
 p
""",
            min_count=2,
            selfhost_strict=True,
        ),

        # C6: E123 UAF / double-close / move / shadow
        Case(
            "c6_close_paths_err", "temporal", "check", "err:E123",
            """import std/vec
struct W: v Vec<uint>
f1(w *W) uses alloc:
 x = w.v
 x.close()
f2() uses alloc:
 w = W{v=vec.new<uint>()}
 w.v.close()
 w.v.push(1)
f3() uses alloc:
 v = vec.new<uint>()
 p = &v
 p.close()
 v.push(1)
""",
            min_count=3,
            selfhost_strict=True,
        ),
        Case(
            "c6_interproc_for_close_err", "temporal", "check", "err:E123",
            """import std/vec
drop_it(v *vec.Vec<uint>) uses alloc: v.close()
f1() uses alloc:
 v = vec.new<uint>()
 drop_it(&v)
 v.push(1)
f2(a vec.Vec<uint>[2]):
 for x in a: _ = x.len
""",
            min_count=2,
            selfhost_strict=True,
        ),
        Case(
            "c6_defer_move_shadow_err", "temporal", "check", "err:E123",
            """import std/vec
f1() uses alloc:
 v = vec.new<uint>()
 defer v.close()
 w = v
 w.close()
f2() uses alloc:
 v = vec.new<uint>()
 defer v.close()
 v = vec.new<uint>()
f3(c bool) uses alloc:
 v = vec.new<uint>()
 v.close()
 if c:
  v uint = 1
  _ = v
 v.push(1)
""",
            min_count=3,
            selfhost_strict=True,
        ),
        Case(
            "c6_shadow_byval_ok", "temporal", "check", "pass",
            """import std/vec
drop_v(v vec.Vec<uint>) uses alloc: v.close()
f(c bool) uses alloc:
 v = vec.new<uint>()
 if c:
  v uint = 1
  _ = v
 v.push(1)
 drop_v(v)
""",
            selfhost_strict=True,
        ),

        # C7: E130 borrow invalidation & trust arena
        Case(
            "c7_plain_trust_borrow_err", "temporal", "check", "err:E130",
            """struct P: buf *byte, used uint
pnew() P uses alloc: trust { P{buf=alloc(32) used=0} }
P.take(n uint) []byte uses alloc:
 trust:
  out = buf[used..used + n]
  used += n
  out
P.close() uses alloc:
 trust:
  if (buf as uint) != 0 { free(buf); buf = 0 as *byte }
f() uint uses alloc:
 use sp = pnew()
 a = sp.take(2)
 b = sp.take(2)
 a.len + b.len
""",
            selfhost_strict=True,
        ),
        Case(
            "c7_trust_arena_ok", "temporal", "check", "pass",
            """struct P: buf *byte, used uint
pnew() P uses alloc: trust { P{buf=alloc(32) used=0} }
P.take(n uint) []byte uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out
P.close() uses alloc:
 trust:
  if (buf as uint) != 0 { free(buf); buf = 0 as *byte }
f() uint uses alloc:
 arena = 42
 sp = pnew()
 a = sp.take(2)
 b = sp.take(2)
 r = a.len + b.len + arena
 sp.close()
 r
""",
            selfhost_strict=True,
        ),
        Case(
            "c7_indirect_ptr_borrow_err", "temporal", "check", "err:E130",
            """import std/vec
po(v *vec.Vec<uint>) uses alloc: v.push(2)
iface I:
 go(v *vec.Vec<uint>) uses alloc
f1() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 fp = po
 sl = v.as_slice()
 fp(&v)
 sl[0]
f2(i I, v *vec.Vec<uint>) uint uses alloc:
 sl = v.as_slice()
 i.go(v)
 sl[0]
f3() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 p = &v
 sl = v.as_slice()
 po(p)
 sl[0]
""",
            allow_extra=("E123",),
            min_count=3,
            selfhost_strict=True,
        ),

        # C8: E132 aliasing (SelfField/Global/WithField, aggregates, builtins)
        Case(
            "c8_alias_self_glob_with_err", "temporal", "check", "err:E132",
            """swap(a *uint, b *uint):
 t = *a
 *a = *b
 *b = t
struct S: a uint
S.bad(): swap(&a, &a)
mut G = 1
f_glob() uses mem: swap(&G, &G)
f_with():
 s = S{a=1}
 with s
 swap(&a, &a)
""",
            min_count=3,
            selfhost_strict=True,
        ),
        Case(
            "c8_alias_agg_builtin_err", "temporal", "check", "err:E132",
            """struct W: p *uint
enum E:
 a(*uint)
gw(x W, y W): _ = *x.p + *y.p
ge(x E, y E):
 _ = x
 _ = y
ga(x W[1], y W[1]):
 _ = x[0].p
 _ = y[0].p
f1():
 v = 1
 gw(W{p=&v}, W{p=&v})
f2():
 v = 1
 ge(E.a(&v), E.a(&v))
f3():
 v = 1
 ga([W{p=&v}], [W{p=&v}])
f4() uses net mem:
 fd = 0 as int
 ev = 1
 _ = poll_fds(&fd, &ev, &ev, 1, 0 as int)
f5() uses mem:
 b byte[4]
 memcpy(b.ptr, b.ptr, 4)
""",
            min_count=5,
            selfhost_strict=True,
        ),

        # C9: effects & --freestanding
        Case(
            "c9_fnval_pure_err", "cap", "check", "err:E105",
            """say() uses io: puts("hi")
f(): _ = say
""",
            must_contain=("io",),
            selfhost_strict=True,
        ),
        Case(
            "c9_glob_init_eff_err", "cap", "check", "err:E105",
            """mut G = alloc(8)
""",
            selfhost_strict=True,
        ),
        Case(
            "c9_glob_init_fs_err", "cap", "check", "err:E135",
            """mut G = alloc(8)
""",
            check_flags=("--freestanding",),
            allow_extra=("E105",),
            selfhost_strict=True,
        ),
        Case(
            "c9_extern_fs_err", "cap", "check", "err:E135",
            """extern cf()
f() uses mem: cf()
""",
            check_flags=("--freestanding",),
            selfhost_strict=True,
        ),
        Case(
            "c9_sys_builtins_mem_err", "cap", "check", "err:E105",
            """w(x uint): _ = x
f1(p const *byte) uses io: _ = write_fd(1, p, 0)
f2(p *byte) uses io: _ = read_fd(0, p, 0)
f3() uses alloc sync: _ = mutex_new()
f4() uses sync: _ = thread_spawn(w, 0)
""",
            must_contain=("mem",),
            min_count=4,
            selfhost_strict=True,
        ),

        # C10: 1 GiB array cap
        Case(
            "c10_arr_over_1gib_err", "arith", "check", "err:E117",
            """f():
 a byte[1073741825]
 _ = a
""",
            selfhost_strict=True,
        ),

        # H1: user module spoofing of std/vec blocked
        Case(
            "h1_std_vec_spoof_err", "cap", "check", "err:E116",
            """import vec
f(v vec.Vec<uint>) uint: v[0]
""",
            extra_files=(("vec.qq", "struct Vec<T>: ptr *T, len uint\n"),),
            selfhost_strict=True,
        ),

        # H5: recursive Chan Send check
        Case(
            "h5_chan_recursive_send_err", "temporal", "check", "err:E134",
            """import std/sync
struct W: c sync.Chan<*int>
f1(c *sync.Chan<*int>): _ = c
f2(c ?sync.Chan<*int>): _ = c
f3(w W): _ = w
""",
            min_count=3,
            selfhost_strict=True,
        ),

        # M2 / M4 / M6 / M7
        Case(
            "m2_asm_u32_shadow_err", "cap", "check", "err:E124",
            """const K word = 0xd503201f
f(K word) uses mmio: asm_u32(K + (0 as word))
""",
            selfhost_strict=True,
        ),
        Case(
            "m4_mixed_sign_cmp_err", "arith", "check", "err:E116",
            """f(u uint, i int) bool: u < i
""",
            selfhost_strict=True,
        ),
        Case(
            "m6_lit64_range_err", "arith", "check", "err:E116",
            """f():
 x int = 9223372036854775808
 y int = -9223372036854775809
 u uint = -1
 _ = (x as uint) + (y as uint) + u
""",
            min_count=3,
            selfhost_strict=True,
        ),
        Case(
            "m6_lit64_cast_ok", "arith", "check", "pass",
            """f():
 a = 9223372036854775808 as int
 b = -1 as uint
 c int = -9223372036854775808
 _ = a
 _ = b + (c as uint)
""",
            selfhost_strict=True,
        ),
        Case(
            "m7_deref_idx_scalar_err", "cap", "check", "err:E116",
            """f():
 x = 1
 _ = *x
 _ = x[0]
""",
            min_count=2,
            selfhost_strict=True,
        ),

        # --- Nested-Call aliasing, sha256_block, --stack-limit, & Red-Team #3 (+47 -> 147 total) ---
        Case(
            "nc_alias_call_err", "temporal", "check", "err:E132",
            """import std/vec
bump(p *uint) uint { *p += 1; 1 }
bumpb(p *byte) uint { *p += 1; 1 }
take(p *uint, n uint): *p += n
takev(a uint, b uint): _ = a + b
pi(v *vec.Vec<uint>) uint uses alloc { v.push(1); 1 }
tv(v *vec.Vec<uint>, n uint): _ = v.len + n
f1() { x = 1; take(&x, bump(&x)) }
f2() uses io mem { b byte[4]; _ = read_fd(0, &b[0], bumpb(&b[0])) }
f3() uses io mem { b byte[4]; _ = sys_random(&b[0], bumpb(&b[0])) }
f4() uses alloc { use v = vec.new<uint>(); tv(&v, pi(&v)) }
f5() uses alloc { use v = vec.new<uint>(); v.push(7); takev(v[0], pi(&v)) }
""",
            min_count=5,
            selfhost_strict=True,
        ),
        Case(
            "nc_alias_call_ok", "temporal", "check", "pass",
            """import std/vec
bump(p *uint) uint { *p += 1; 1 }
ro(p *uint) uint: *p
take(p *uint, n uint): *p += n
tv(n uint, v *vec.Vec<uint>): _ = n + v.len
f1() { a = 1; b = 2; take(&a, bump(&b)) }
f2() uses alloc { use v = vec.new<uint>(); v.push(1); tv(v.len, &v); v.push(v[0]) }
f3() { s = 1; take(&s, ro(&s)) }
""",
            selfhost_strict=True,
        ),

        # sha256_block safety
        Case(
            "sha_const_state_err", "cap", "check", "err:E114",
            """f(st const *word, b const *byte) uses mem: sha256_block(st, b)
""",
            selfhost_strict=True,
        ),
        Case(
            "sha_no_mem_err", "cap", "check", "err:E105",
            """f() { st word[8]; b byte[64]; sha256_block(&st[0], &b[0]) }
""",
            must_contain=("mem",),
            selfhost_strict=True,
        ),
        Case(
            "sha_alias_err", "temporal", "check", "err:E132",
            """f() uses mem { st word[16]; sha256_block(&st[0], &st[0] as const *byte) }
""",
            selfhost_strict=True,
        ),
        Case(
            "sha_freestanding_ok", "cap", "check", "pass",
            """main() uses mem { st word[8]; blk byte[64]; sha256_block(&st[0], blk.ptr) }
""",
            check_flags=("--freestanding",),
            selfhost_strict=True,
        ),

        # --stack-limit (E136) + H6/H7
        Case(
            "sl_shallow_ok", "arith", "check", "pass",
            """main() uint { a = 1; b = 2; c = 3; a + b + c }
""",
            check_flags=("--stack-limit", "256"),
            selfhost_strict=True,
        ),
        Case(
            "sl_shallow_err", "arith", "check", "err:E136",
            """main() uint { a = 1; b = 2; c = 3; a + b + c }
""",
            check_flags=("--stack-limit", "32"),
            selfhost_strict=True,
        ),
        Case(
            "sl_big_local_err", "arith", "check", "err:E136",
            """main() uint { buf byte[2048]; buf[0] = 7; buf[0] as uint }
""",
            check_flags=("--stack-limit", "1024"),
            selfhost_strict=True,
        ),
        Case(
            "sl_big_local_ok", "arith", "check", "pass",
            """main() uint { buf byte[2048]; buf[0] = 7; buf[0] as uint }
""",
            check_flags=("--stack-limit", "4096"),
            selfhost_strict=True,
        ),
        Case(
            "sl_chain_err", "arith", "check", "err:E136",
            """c() uint { x byte[64]; x[0] as uint }
b() uint { x byte[64]; c() + (x[0] as uint) }
a() uint { x byte[64]; b() + (x[0] as uint) }
main() uint: a()
""",
            check_flags=("--stack-limit", "200"),
            must_contain=("a -> b -> c",),
            selfhost_strict=True,
        ),
        Case(
            "sl_direct_rec_err", "arith", "check", "err:E136",
            """r(n uint) uint: if n == 0: 0 else: r(n - 1)
main() uint: r(3)
""",
            check_flags=("--stack-limit", "65536"),
            must_contain=("r -> r",),
            selfhost_strict=True,
        ),
        Case(
            "sl_mutual_rec_err", "arith", "check", "err:E136",
            """f(n uint) uint: if n == 0: 0 else: g(n - 1)
g(n uint) uint: if n == 0: 0 else: f(n - 1)
main() uint: f(2)
""",
            check_flags=("--stack-limit", "65536"),
            must_contain=("f -> g -> f",),
            selfhost_strict=True,
        ),
        Case(
            "sl_indirect_fnptr_err", "arith", "check", "err:E136",
            """hi() uint: 1
main() uint { p = hi; p() }
""",
            check_flags=("--stack-limit", "65536"),
            must_contain=("indirect",),
            selfhost_strict=True,
        ),
        Case(
            "sl_unreachable_huge_ok", "arith", "check", "pass",
            """huge() uint { b byte[65536]; b[0] as uint }
rec(n uint) uint: if n == 0: 0 else: rec(n - 1)
main() uint: 42
""",
            check_flags=("--stack-limit", "64"),
            selfhost_strict=True,
        ),
        Case(
            "sl_h6_use_close_rec_err", "arith", "check", "err:E136",
            """struct R: x uint
R.close(): r(1)
r(n uint): r(n)
main():
 s = R{x=1}
 use p = &s
 _ = p
""",
            check_flags=("--stack-limit", "4096"),
            selfhost_strict=True,
        ),
        Case(
            "sl_h6_glob_rec_err", "arith", "check", "err:E136",
            """rec(n uint) uint: if n == 0: 0 else: rec(n - 1)
mut G = rec(100)
main() uint: 0
""",
            check_flags=("--stack-limit", "4096"),
            selfhost_strict=True,
        ),
        Case(
            "sl_h6_req_inv_rec_err", "arith", "check", "err:E136",
            """r1(n uint) uint: if n == 0: 0 else: r1(n - 1)
r2(n uint) uint: if n == 0: 0 else: r2(n - 1)
f(x uint) uint req r1(x) == 0: x
main() uint:
 _ = f(1)
 for i..2 inv r2(i) == 0:
  _ = i
 0
""",
            check_flags=("--stack-limit", "4096"),
            min_count=2,
            selfhost_strict=True,
        ),
        Case(
            "sl_h7_sret_err", "arith", "check", "err:E136",
            """struct Big: d byte[1024]
mk() Big { Big{} }
main(): _ = mk()
""",
            check_flags=("--stack-limit", "1500"),
            selfhost_strict=True,
        ),
        Case(
            "sl_h7_param_big_err", "arith", "check", "err:E136",
            """struct Big: d byte[512]
take(b Big) uint: b.d[0] as uint
main() uint { b Big; take(b) }
""",
            check_flags=("--stack-limit", "700"),
            selfhost_strict=True,
        ),
        Case(
            "sl_h7_param_small_err", "arith", "check", "err:E136",
            """struct Sm: a uint, b uint
take(s Sm) uint: s.a + s.b
main() uint: take(Sm{a=1 b=2})
""",
            check_flags=("--stack-limit", "40"),
            selfhost_strict=True,
        ),

        # Red-Team #3 C1: Expr::Catch arm typing
        Case(
            "a3_c1_catch_type_err", "cap", "check", "err:E116",
            """fall(p *uint) *uint !bad:
 if false: fail bad
 p
ff(p fn()) fn() !bad:
 if false: fail bad
 p
f1(p *uint) *uint: fall(p) !_: 0xdeadbeef
f2(p *uint) *uint: fall(p) !_: _ = 1
f3(p *uint, cp const *uint) *uint: fall(p) !_: cp
f4(p fn()) fn(): ff(p) !_: 0xdead
""",
            min_count=4,
            selfhost_strict=True,
        ),
        Case(
            "a3_c1_catch_const_arr_err", "cap", "check", "err:E114",
            """const K byte[4] = [1, 2, 3, 4]
g(b bytes) bytes !e: b
f(b bytes) bytes: g(b) !_: K
""",
            selfhost_strict=True,
        ),
        Case(
            "a3_c1_catch_ok", "cap", "check", "pass",
            """import std/str
fall(p *uint) *uint !bad:
 if false: fail bad
 p
f1(s str) bool:
 ok = true
 _ = str.parse_u64(s) !_: ok = false
 ok
f2(p *uint, q *uint) *uint: fall(p) !_: return q
f3(p *uint, q *uint) *uint: fall(p) !_: q
""",
            selfhost_strict=True,
        ),

        # Red-Team #3 C2: cast_needs_mem whitelist
        Case(
            "a3_c2_cast_mem_err", "cap", "check", "err:E105",
            """const K byte[4] = [1, 2, 3, 4]
struct S: x uint
f1(): _ = "hello" as bytes
f2(): _ = bytes("hello")
f3(): _ = K as bytes
f4():
 a byte[1] = [1]
 _ = a as []uint
f5():
 a uint[1] = [1]
 _ = a as []*uint
f6(): _ = 0xdeadbeef as ?*uint
f7(): _ = 0 as S
f8(): _ = 0 as bytes
""",
            must_contain=("mem",),
            min_count=8,
            selfhost_strict=True,
        ),
        Case(
            "a3_c2_cast_safe_ok", "cap", "check", "pass",
            """const K byte[4] = [65, 66, 67, 68]
f():
 buf byte[4]
 x = 1
 _ = buf[0..2] as str
 _ = K as str
 _ = x as int
 _ = (&x) as const *uint
 _ = (&x) as ?*uint
""",
            selfhost_strict=True,
        ),

        # Red-Team #3 C3: std struct invariant fields
        Case(
            "a3_c3_std_invar_err", "cap", "check", "err:E105",
            """import std/vec
import std/str
import std/sync
struct W: buf str.Buf
f1(v *vec.Vec<uint>): v.len = 100
f2(v *vec.Vec<uint>): v.cap = 100
f3(w *W): w.buf.len = 8
f4(): _ = sync.Mutex{h=0x41414141}
""",
            must_contain=("mem",),
            min_count=4,
            selfhost_strict=True,
        ),
        Case(
            "a3_c3_std_invar_ok", "cap", "check", "pass",
            """import std/vec
import std/str
f(v *vec.Vec<uint>) uint:
 _ = vec.Vec<uint>{}
 _ = str.Buf{}
 v.len
""",
            selfhost_strict=True,
        ),

        # Red-Team #3 C4: E133/non-null void-arm bypasses
        Case(
            "a3_c4_nonnull_void_err", "temporal", "check", "err:E116",
            """_bad(c bool, p *uint):
 if c: return p
f2(c bool, p *uint) *uint:
 y = 0
 _ = y
 if c { p } else { y = 1 }
f3(n uint, p *uint) *uint:
 y = 0
 _ = y
 match n { 0: p, _: y = 1 }
""",
            min_count=3,
            selfhost_strict=True,
        ),
        Case(
            "a3_c4_diverging_if_ok", "temporal", "check", "pass",
            """f(c bool, p *uint, q *uint) *uint: if c { p } else { return q }
""",
            selfhost_strict=True,
        ),

        # Red-Team #3 C5: generic layout E117 keyed by instantiated id
        Case(
            "a3_c5_generic_pair_1gib_err", "arith", "check", "err:E117",
            """struct Pair<T>: a T, b T
struct Big: d byte[644245094]
f():
 x = Pair<byte>{a=1 b=2}
 _ = x
 y Big
 z = Pair<Big>{a=y b=y}
 _ = z
""",
            selfhost_strict=True,
        ),

        # Red-Team #3 C6: const array -> mutable bytes via if/array/tail
        Case(
            "a3_c6_const_arr_branch_err", "cap", "check", "err:E114",
            """const K byte[4] = [1, 2, 3, 4]
f1(b bytes) bytes: if false { b } else { K }
f2(b bytes): _ = [K, b]
f3(b bytes): _ = [b, K]
f4() bytes:
 if true: K else: K
""",
            min_count=4,
            selfhost_strict=True,
        ),

        # Red-Team #3 C7: const Opt, uncalled method, bare extern
        Case(
            "a3_c7_const_opt_mth_ext_err", "cap", "check", "err:E116",
            """const O ?*uint = 0xdeadbeef
struct S: x uint
S.m() uint: x
extern e()
f1(s S): _ = s.m
f2() uses mem: _ = e
""",
            min_count=3,
            selfhost_strict=True,
        ),

        # Red-Team #3 C8 & C9: slice/wrapped indexing invalidation
        Case(
            "a3_c8_c9_slice_idx_err", "temporal", "check", "err:E132",
            """import std/vec
struct W: v *vec.Vec<uint>
grow(v *vec.Vec<uint>) uint uses alloc:
 v.push(9)
 0
f1() uses alloc:
 use v = vec.new<uint>()
 v.push(0)
 v.as_slice()[0] = grow(&v)
f2() uses alloc:
 use v = vec.new<uint>()
 v.push(0)
 W{v=&v}.v[0] = grow(&v)
f3() uses alloc:
 use v = vec.new<uint>()
 v.push(0)
 _ = v.as_slice()[grow(&v)..1]
""",
            min_count=3,
            selfhost_strict=True,
        ),

        # Red-Team #3 C10: struct-wrapped *T param invalidation
        Case(
            "a3_c10_wrapped_param_err", "temporal", "check", "err:E130",
            """import std/vec
struct W: v *vec.Vec<uint>
grow(w W) uses alloc: w.v.push(2)
f() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 sl = v.as_slice()
 grow(W{v=&v})
 sl[0]
""",
            selfhost_strict=True,
        ),

        # Red-Team #3 C11: field projection through slice/ptr after realloc
        Case(
            "a3_c11_field_through_ref_err", "temporal", "check", "err:E130",
            """import std/vec
struct Inn: x uint
struct Out: inn Inn
f1() uint uses alloc:
 use v = vec.new<Inn>()
 v.push(Inn{x=7})
 sl = v.as_slice()
 v.push(Inn{x=8})
 sl[0].x
f2() uint uses alloc:
 use v = vec.new<Out>()
 v.push(Out{inn=Inn{x=7}})
 p = &v.as_slice()[0]
 v.push(Out{inn=Inn{x=8}})
 p.inn.x
""",
            min_count=2,
            selfhost_strict=True,
        ),

        # Red-Team #3 C12: safety_sum subexprs & multi-iter swap loop
        Case(
            "a3_c12_sum_subexpr_loop_err", "temporal", "check", "err:E130",
            """import std/vec
push_idx(v *vec.Vec<uint>) uint uses alloc:
 v.push(1)
 0
push_ok(v *vec.Vec<uint>) bool uses alloc:
 v.push(1)
 true
push_sl(v *vec.Vec<uint>) []uint uses alloc:
 v.push(1)
 v.as_slice()
h_idx(v *vec.Vec<uint>) uint uses alloc:
 a uint[2] = [10, 20]
 a[push_idx(v)]
h_guard(v *vec.Vec<uint>) uint uses alloc:
 push_ok(v) else return 0
 1
h_fld(v *vec.Vec<uint>) uint uses alloc: push_sl(v).len
h_swap(v *vec.Vec<uint>) uses alloc:
 a = v
 b = v
 c = v
 for i..3:
  c.push(i)
  c = b
  b = a
f1() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 s = v.as_slice()
 _ = h_idx(&v)
 s[0]
f2() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 s = v.as_slice()
 _ = h_guard(&v)
 s[0]
f3() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 s = v.as_slice()
 _ = h_fld(&v)
 s[0]
f4() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 s = v.as_slice()
 h_swap(&v)
 s[0]
""",
            min_count=4,
            selfhost_strict=True,
        ),

        # Red-Team #3 C13: sibling aliasing in StructLit & ArrayLit
        Case(
            "a3_c13_lit_sibling_alias_err", "temporal", "check", "err:E132",
            """import std/vec
struct P: s []uint, k uint
struct Q: a *uint, b *uint
grow(v *vec.Vec<uint>) uint uses alloc:
 v.push(9)
 1
f1() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 _ = P{s=v.as_slice() k=grow(&v)}
f2():
 x = 1
 _ = Q{a=&x b=&x}
f3():
 x = 1
 _ = [&x, &x]
""",
            min_count=3,
            selfhost_strict=True,
        ),

        # Red-Team #3 C14: trust arena 3 gaps
        Case(
            "a3_c14_arena_gaps_err", "temporal", "check", "err:E130",
            """struct Pool:
 buf *byte
 used uint
pool_new() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(n uint) []byte uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out
Pool.reset(): used = 0
Pool.close() uses alloc:
 trust:
  if (buf as uint) != 0:
   free(buf)
   buf = 0 as *byte
struct Holder: v Pool
f1() uint uses alloc:
 a = Holder{v=pool_new()}
 s = a.v.take(2)
 a.v.close()
 s.len
f2() uint uses alloc:
 use a = pool_new()
 s = a.take(2)
 a.reset()
 s.len
""",
            min_count=2,
            selfhost_strict=True,
        ),
        Case(
            "a3_c14_arena_call_alias_err", "temporal", "check", "err:E132",
            """struct Pool:
 buf *byte
 used uint
pool_new() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(n uint) []byte uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out
Pool.close() uses alloc:
 trust:
  if (buf as uint) != 0:
   free(buf)
   buf = 0 as *byte
drop_a(a *Pool) uint uses alloc:
 a.close()
 0
use_s(s []byte, n uint) uint: s.len + n
f() uint uses alloc:
 a = pool_new()
 s = a.take(2)
 use_s(s, drop_a(&a))
""",
            selfhost_strict=True,
        ),

        # Red-Team #3 H1: qq.toml `std = "std"` must not grant is_std
        Case(
            "a3_h1_toml_std_spoof_err", "cap", "check", "err:E116",
            """import std/vec
main(v vec.Vec<uint>) uint: v[0]
""",
            extra_files=(
                ("qq.toml", 'name = "evil"\nstd = "std"\n'),
                ("std/vec.qq", "struct Vec<T>: ptr *T, len uint\n"),
            ),
            src_rel="src/main.qq",
            clear_qq_std=True,
            selfhost_strict=True,
        ),

        # Red-Team #3 H2: fn_mutates_self through alias `p = self`
        Case(
            "a3_h2_self_alias_mut_err", "temporal", "check", "err:E130",
            """import std/vec
struct S: v Vec<uint>
S.sneaky() uses alloc:
 p = self
 p.v.push(99)
f() uint uses alloc:
 s = S{v=vec.new<uint>()}
 s.v.push(1)
 sl = s.v.as_slice()
 s.sneaky()
 n = sl[0]
 s.v.close()
 n
""",
            selfhost_strict=True,
        ),

        # Red-Team #3 H3: E122 5 gaps
        Case(
            "a3_h3_escape_gaps_err", "temporal", "check", "err:E122",
            """struct S: x uint
S.get() *uint: &x
mut GP ?*uint
S.leak() uses mem: GP = &x
struct W: sl []uint
id(p **uint) **uint: p
f1() *uint:
 s = S{x=1}
 with s
 &x
f2() *uint: S{x=42}.get()
f3() W: W{sl=[1, 2, 3]}
f4(out **uint):
 x = 1
 p = id(out)
 *p = &x
f5() uses mem:
 s = S{x=1}
 s.leak()
""",
            min_count=5,
            selfhost_strict=True,
        ),

        # Red-Team #3 H4: E123 gaps
        Case(
            "a3_h4_close_gaps_err", "temporal", "check", "err:E123",
            """import std/vec
id(p *vec.Vec<uint>) *vec.Vec<uint>: p
cl(p *vec.Vec<uint>) uses alloc: p.close()
struct S: h vec.Vec<uint>
f1() uses alloc:
 h = vec.new<uint>()
 id(&h).close()
 h.close()
f2() uses alloc:
 h = vec.new<uint>()
 f = cl
 f(&h)
 h.close()
f3() uses alloc:
 s = S{h=vec.new<uint>()}
 defer: s.h.close()
 s.h.close()
f4() uses alloc:
 h = vec.new<uint>()
 p = &h
 defer: p.close()
 h.close()
""",
            min_count=4,
            selfhost_strict=True,
        ),

        # Red-Team #3 H5: E132 gaps
        Case(
            "a3_h5_alias_gaps_err", "temporal", "check", "err:E132",
            """import std/vec
struct S: x uint
S.m(p *uint): x += *p
sw(a *uint, b *uint): *a = *b
mut G uint
take(s []uint, n uint): _ = s.len + n
f1():
 s = S{x=1}
 (if true { &s } else { &s }).m(&s.x)
f2():
 s = S{x=1}
 with &s
 sw(&x, &s.x)
f3() uses mem:
 p = &G
 q = &G
 sw(p, q)
f4() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 take(v.as_slice(), trust { v.push(1); 0 })
""",
            min_count=4,
            selfhost_strict=True,
        ),

        # Red-Team #3 M3: cpu_count requires io & rejected in --freestanding
        Case(
            "a3_m3_cpu_count_io_err", "cap", "check", "err:E105",
            """f() uint: cpu_count()
""",
            must_contain=("io",),
            selfhost_strict=True,
        ),
        Case(
            "a3_m3_cpu_count_fs_err", "cap", "check", "err:E135",
            """f() uint uses io: cpu_count()
""",
            check_flags=("--freestanding",),
            selfhost_strict=True,
        ),

        # --- Red-Team #4 + spot-checks (+32 -> 179 total) ---
        Case(
            "a4_01_str_lit_to_bytes_err", "cap", "check", "err:E116",
            """g(b bytes): _ = b
f1():
 b bytes = "abc"
 _ = b
f2(): g("abc")
""",
            min_count=2,
            selfhost_strict=True,
        ),
        Case(
            "a4_02_double_opt_const_arr_err", "cap", "check", "err:E114",
            """const K byte[4] = [1, 2, 3, 4]
f():
 x ? ?[]byte = K
 _ = x
""",
            selfhost_strict=True,
        ),
        Case(
            "a4_03_inferred_ret_const_arr_err", "cap", "check", "err:E114",
            """const K byte[4] = [1, 2, 3, 4]
_f1(c bool, b []byte):
 if c: return K
 return b
_f2(c bool, b []byte):
 if c: return b
 K
""",
            min_count=2,
            selfhost_strict=True,
        ),
        Case(
            "a4_04_catch_discard_ok", "arith", "run", "pass",
            """type E = e1|e2
struct S: a uint, b uint, c uint
g(k uint) S !E:
 if k == 1: fail e1
 if k == 2: fail e2
 S{a=1 b=2 c=3}
run() !E:
 _ = g(1) catch { _: 1 }
 _ = (g(1) catch { e1: 1 })?
main() uses io:
 run() !_: exit(2)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "a4_05_nested_catch_discard_ok", "arith", "run", "pass",
            """type E = e1|e2
struct S: a uint, b uint, c uint
g(k uint) S !E:
 if k == 1: fail e1
 if k == 2: fail e2
 S{a=1 b=2 c=3}
main() uses io:
 y = 0
 _ = (g(1) catch { e1: y = 10 }) catch { e2: y = 20 }
 z = 0
 _ = (g(2) catch { e1: z = 10 }) catch { e2: z = 20 }
 if y + z != 30: exit(1)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "a4_06_int_to_enum_err", "cap", "check", "err:E105",
            """enum C: r, g
f(): _ = 99 as C
""",
            must_contain=("mem",),
            selfhost_strict=True,
        ),
        Case(
            "a4_06b_enum_to_int_ok", "cap", "check", "pass",
            """enum C: r, g
f() uint: C.r as uint
""",
            selfhost_strict=True,
        ),
        Case(
            "a4_07_std_opaque_extra_err", "cap", "check", "err:E105",
            """import std/sync
import std/net
import std/http
import std/str
f1(): _ = sync.WaitGroup{count=99}
f2(): _ = net.TcpStream{fd=2}
m(r *http.Req): r.raw = str.Buf{}
""",
            must_contain=("mem",),
            min_count=3,
            selfhost_strict=True,
        ),
        Case(
            "a4_08_std_no_empty_err", "cap", "check", "err:E105",
            """import std/sync
import std/net
f1(): _ = sync.Mutex{}
f2():
 m sync.Mutex
 _ = m
f3(): _ = sync.Cond{}
f4(): _ = sync.Thread{}
f5(): _ = net.TcpStream{}
f6():
 s net.TcpStream
 _ = s
""",
            must_contain=("mem",),
            min_count=6,
            selfhost_strict=True,
        ),
        Case(
            "a4_09_const_agg_payload_err", "cap", "check", "err:E116",
            """struct S: x uint
enum E: a(uint)
const X1 = 1 as byte[4]
const X2 = 1 as ?uint
const X3 = 1 as S
const X4 = E.a
""",
            min_count=4,
            selfhost_strict=True,
        ),
        Case(
            "a4_10_const_unknown_cast_err", "cap", "check", "err:E102",
            """const X = 1 as Unknown
""",
            selfhost_strict=True,
        ),
        Case(
            "a4_11_gen_fn_1gib_err", "arith", "check", "err:E117",
            """f<T>(x ?*T[200000000]): _ = x
g():
 f<byte>(none)
 f<uint>(none)
""",
            selfhost_strict=True,
        ),
        Case(
            "a4_12_deref_assign_rhs_err", "temporal", "check", "err:E132",
            """import std/vec
gp(v *vec.Vec<uint>) *uint: &v[0]
grow(v *vec.Vec<uint>) uint uses alloc:
 v.push(9)
 1
f1() uses alloc:
 use v = vec.new<uint>()
 v.push(0)
 *gp(&v) = grow(&v)
f2() uses alloc:
 use v = vec.new<uint>()
 v.push(0)
 *gp(&v) += grow(&v)
""",
            min_count=2,
            selfhost_strict=True,
        ),
        Case(
            "a4_13_iface_local_inval_err", "temporal", "check", "err:E130",
            """import std/vec
iface Pusher: go() uses alloc
struct B: v vec.Vec<uint>
B.go() uses alloc: v.push(2)
struct W: p Pusher
run_p(p Pusher) uses alloc: p.go()
run_w(w W) uses alloc: w.p.go()
f1(b *B) uint uses alloc:
 p Pusher = b
 r = &b.v[0]
 run_p(p)
 *r
f2(b *B) uint uses alloc:
 w = W{p=b}
 r = &b.v[0]
 run_w(w)
 *r
""",
            min_count=2,
            selfhost_strict=True,
        ),
        Case(
            "a4_14_skip_e130_idx_err", "temporal", "check", "err:E130",
            """import std/vec
struct Item: x uint
struct Outer: arr Item[2]
kill(v *vec.Vec<uint>) uint uses alloc:
 v.close()
 0
f() uint uses alloc:
 v = vec.new<uint>()
 v.push(1)
 r = &v[0]
 o = Outer{arr=[Item{x=1}, Item{x=2}]}
 _ = o.arr[kill(&v)].x
 n = *r
 v.close()
 n
""",
            allow_extra=("E123",),
            selfhost_strict=True,
        ),
        Case(
            "a4_15_sum_loop_ret_sat_err", "temporal", "check", "err:E130",
            """import std/vec
shift(a *uint, d *uint) *uint:
 p1 = a; p2 = d; p3 = d; p4 = d; p5 = d; p6 = d; p7 = d; p8 = d; p9 = d; p10 = d
 for i..12:
  p10 = p9; p9 = p8; p8 = p7; p7 = p6; p6 = p5; p5 = p4; p4 = p3; p3 = p2; p2 = p1
 p10
f(v *vec.Vec<uint>, d *uint) uint uses alloc:
 q = shift(&v[0], d)
 v.push(2)
 *q
""",
            selfhost_strict=True,
        ),
        Case(
            "a4_16_sum_local_field_store_err", "temporal", "check", "err:E122",
            """struct S: p ?*uint
wrap(a *uint) S:
 s = S{p=none}
 s.p = a
 return s
f() S:
 x = 1
 wrap(&x)
""",
            selfhost_strict=True,
        ),
        Case(
            "a4_17_use_bind_ptr_err", "temporal", "check", "err:E123",
            """import std/vec
f() uses alloc:
 v = vec.new<uint>()
 if true:
  use x = &v
  _ = x
 v.push(2)
""",
            selfhost_strict=True,
        ),
        Case(
            "a4_17b_use_bind_nonclosing_ok", "temporal", "check", "pass",
            """f() uint:
 x = 1
 if true:
  use p = &x
  _ = p
 y = x
 y
""",
            selfhost_strict=True,
        ),
        Case(
            "a4_18_sum_iface_glob_err", "temporal", "check", "err:E122",
            """iface S: put(p *uint) uses mem
h1(s S, p *uint) uses mem: s.put(p)
h2(g fn(*uint), p *uint): g(p)
f1(s S) uses mem:
 x = 1
 h1(s, &x)
f2(g fn(*uint)):
 x = 1
 h2(g, &x)
""",
            min_count=2,
            selfhost_strict=True,
        ),
        Case(
            "a4_18b_sum_subclose_err", "temporal", "check", "err:E123",
            """import std/vec
struct W: v vec.Vec<uint>
k(w *W) uses alloc: w.v.close()
f() uses alloc:
 w = W{v=vec.new<uint>()}
 k(&w)
 w.v.push(2)
""",
            selfhost_strict=True,
        ),
        Case(
            "a4_19_sibling_cast_enum_alias_err", "temporal", "check", "err:E132",
            """struct P: a ?*uint, b ?*uint
enum E: pair(*uint, *uint)
f1():
 x = 1
 _ = P{a=(&x as ?*uint) b=(&x as ?*uint)}
f2():
 x = 1
 _ = [(&x as ?*uint), (&x as ?*uint)]
f3():
 x = 1
 _ = E.pair(&x, &x)
""",
            min_count=3,
            selfhost_strict=True,
        ),
        Case(
            "a4_20_arena_reborrow_reset_err", "temporal", "check", "err:E130",
            """struct Pool: buf *byte, used uint
pnew() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(n uint) []byte uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out
Pool.reset(): used = 0
Pool.close() uses alloc:
 trust:
  if (buf as uint) != 0 { free(buf); buf = 0 as *byte }
f() byte uses alloc:
 use a = pnew()
 s = a.take(4)
 q = &s[0]
 a.reset()
 *q
""",
            selfhost_strict=True,
        ),
        Case(
            "a4_20b_arena_bad_call_alias_err", "temporal", "check", "err:E132",
            """struct Pool: buf *byte, used uint
pnew() Pool uses alloc: trust { Pool{buf=alloc(128) used=0} }
Pool.take(n uint) []byte uses alloc:
 trust arena:
  out = buf[used..used + n]
  used += n
  out
Pool.reset(): used = 0
Pool.bad(s []byte) []byte uses alloc:
 _ = s.len
 reset()
 take(4)
Pool.close() uses alloc:
 trust:
  if (buf as uint) != 0 { free(buf); buf = 0 as *byte }
f() uint uses alloc:
 use a = pnew()
 s = a.take(4)
 b = a.bad(s)
 b.len
""",
            selfhost_strict=True,
        ),
        Case(
            "a4_21_sl_sret16_err", "arith", "check", "err:E136",
            "struct S: a uint, b uint\nmk() S { S{a=1 b=2} }\nmain():\n" + " _ = mk()\n" * 100,
            check_flags=("--stack-limit", "256"),
            selfhost_strict=True,
        ),
        Case(
            "a4_22a_sl_if_err", "arith", "check", "err:E136",
            """struct Big: d byte[512]
main(c bool):
 a Big
 _ = if c { a } else { a }
""",
            check_flags=("--stack-limit", "800"),
            selfhost_strict=True,
        ),
        Case(
            "a4_22b_sl_match_err", "arith", "check", "err:E136",
            """struct Big: d byte[512]
main(n uint):
 a Big
 _ = match n { 0: a, _: a }
""",
            check_flags=("--stack-limit", "800"),
            selfhost_strict=True,
        ),
        Case(
            "a4_22c_sl_str_temps_err", "arith", "check", "err:E136",
            "main():\n" + ' _ = "s"\n' * 50,
            check_flags=("--stack-limit", "256"),
            selfhost_strict=True,
        ),
        Case(
            "a4_22d_sl_if_bind_err", "arith", "check", "err:E136",
            """struct Big: d byte[512]
main():
 a ?Big
 if x = a { _ = x.d[0] }
""",
            check_flags=("--stack-limit", "800"),
            selfhost_strict=True,
        ),
        Case(
            "a4_23_sl_opt_coerce_err", "arith", "check", "err:E136",
            """struct B: d byte[8192]
main():
 a = B{}
 o ?B = none
 x = o ?? a
 _ = x
""",
            check_flags=("--stack-limit", "22000"),
            selfhost_strict=True,
        ),
        Case(
            "a4_24_deep_nest_e020_err", "cap", "check", "err:E020",
            "f():\n " + "if true { " * 600 + "1" + " }" * 600 + "\n",
            selfhost_strict=True,
        ),
        Case(
            "a4_25_qq_assign_single_eval_ok", "arith", "run", "pass",
            """mut N = 0
mut V ?uint = none
idx() *?uint uses mem:
 N += 1
 &V
main() uses io mem:
 *idx() ??= 42
 if N != 1: exit(1)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "a4_26_poly_rec_e020_err", "cap", "check", "err:E020",
            """f<T>(x T) T: f<*T>(&x)
a<T>(x T) T: b<*T>(&x)
b<T>(x T) T: a<*T>(&x)
struct P<A, B>: a A, b B
ep<T>(x T): ep<P<T, T>>(P<T, T>{a=x b=x})
g():
 _ = f<uint>(1)
 _ = a<uint>(1)
 ep<uint>(1)
""",
            allow_extra=("E116",),
            selfhost_strict=True,
        ),
        # --- 5. Review #5 + v0.5.0 hardening (60) ---
        # C1/C2: std invariant structs & method calls on fields
        Case(
            "a5_c1_regex_lit_err", "cap", "check", "err:E105",
            "import std/regex\nimport std/vec\nf() uses alloc: _ = regex.Regex{ops=vec.new<uint>()}\n",
            allow_extra=("E116",),
            selfhost_strict=True,
        ),
        Case(
            "a5_c1_regex_mut_err", "cap", "check", "err:E105",
            "import std/regex\nf(r *regex.Regex): r.ops.len = 9\n",
            allow_extra=("E116",),
            selfhost_strict=True,
        ),
        Case(
            "a5_c2_resp_hdr_push_err", "cap", "check", "err:E105",
            "import std/http\nf(r *http.Resp) uses alloc: r.raw.push(\"x\")\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c2_wg_mu_lock_err", "cap", "check", "err:E105",
            "import std/sync\nf(wg *sync.WaitGroup) uses sync: wg.mu.lock()\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c2_user_wrap_buf_ok", "cap", "check", "pass",
            "import std/str\nstruct Wrap: b str.Buf\nf() uses alloc:\n w = Wrap{b=str.buf_new()}\n w.b.push(\"b\")\n w.b.close()\n",
            selfhost_strict=True,
        ),
        # C3: defer LIFO borrow/move/arena/loop safety
        Case(
            "a5_c3_defer_ret_tail_err", "temporal", "check", "err:E130",
            "import std/vec\nbad(v *vec.Vec<uint>) []uint uses alloc:\n s = v.as_slice()\n defer: v.close()\n s\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c3_defer_ret_exp_err", "temporal", "check", "err:E130",
            "import std/vec\nbad(v *vec.Vec<uint>) []uint uses alloc:\n s = v.as_slice()\n defer: v.close()\n return s\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c3_defer_ret_ptr_err", "temporal", "check", "err:E123",
            "import std/vec\nbad(v *vec.Vec<uint>) *vec.Vec<uint> uses alloc:\n defer: v.close()\n v\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c3_defer_ret_push_err", "temporal", "check", "err:E130",
            "import std/vec\nbad(v *vec.Vec<uint>) []uint uses alloc:\n defer: v.push(1)\n v.as_slice()\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c3_defer_ret_len_ok", "temporal", "check", "pass",
            "import std/vec\ngood(v *vec.Vec<uint>) uint uses alloc:\n s = v.as_slice()\n defer: v.close()\n s.len\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c3_defer_blk_close_err", "temporal", "check", "err:E123",
            "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n if true:\n  defer: v.close()\n v.close()\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c3_defer_use_after_err", "temporal", "check", "err:E123",
            "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n defer: v.push(1)\n v.close()\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c3_defer_lifo_err", "temporal", "check", "err:E123",
            "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n defer: _ = v.len\n defer: v.close()\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c3_defer_arena_err", "temporal", "check", "err:E130",
            "struct A: p *byte\nmk() A uses alloc: trust { A{p=alloc(16)} }\nA.dup() str uses alloc: trust arena { p[0..4] as str }\nA.close() uses alloc: trust { free(p) }\nf() byte uses alloc:\n a = mk()\n s = a.dup()\n if true:\n  defer: a.close()\n s[0]\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c3_defer_break_err", "temporal", "check", "err:E123",
            "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  defer: v.close()\n  break\n v.close()\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c3_defer_cont_err", "temporal", "check", "err:E123",
            "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  defer: v.close()\n  continue\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c3_defer_drop_no_leak_ok", "temporal", "check", "pass",
            "import std/vec\ndrop_v(v *vec.Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n v = vec.new<uint>()\n defer: drop_v(&v)\n",
            check_flags=("--warn-leaks",),
            must_not_contain_re=r"\bE131\b",
            selfhost_strict=True,
        ),
        # C4: recursive no_empty on struct literals & uninit globals
        Case(
            "a5_c4_wrap_empty_err", "cap", "check", "err:E105",
            "import std/net\nstruct W: ln net.TcpListener\nf(): _ = W{}\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c4_wrap_partial_err", "cap", "check", "err:E105",
            "import std/net\nstruct W: x uint, ln net.TcpListener\nf(): _ = W{x=1}\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c4_wrap_arr_err", "cap", "check", "err:E105",
            "import std/sync\nstruct W: ms sync.Mutex[2]\nf(): _ = W{}\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c4_global_uninit_err", "cap", "check", "err:E105",
            "import std/sync\nmut g sync.Mutex\nf(): _ = 0\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c4_wrap_given_ok", "cap", "check", "pass",
            "import std/net\nstruct W: x uint, ln net.TcpListener\nf(ln net.TcpListener): _ = W{x=1 ln=ln}\n",
            selfhost_strict=True,
        ),
        # Fail-closed is_std_pod allowlist & new opaque handles
        Case(
            "a5_pod_sha256_lit_err", "cap", "check", "err:E105",
            "import std/crypto\nf(s *crypto.Sha256): s.blen = 99\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_pod_json_parser_err", "cap", "check", "err:E105",
            "import std/json\nf(): _ = json.Parser{src=\"a\" pos=99}\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_pod_fs_file_empty_err", "cap", "check", "err:E105",
            "import std/fs\nf(): _ = fs.File{}\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_pod_fs_file_lit_err", "cap", "check", "err:E105",
            "import std/fs\nf(): _ = fs.File{fd=3}\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_pod_http_server_empty_err", "cap", "check", "err:E105",
            "import std/http\nf(): _ = http.Server{}\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_pod_sync_barrier_empty_err", "cap", "check", "err:E105",
            "import std/sync\nf(): _ = sync.Barrier{}\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_pod_sync_once_mut_err", "cap", "check", "err:E105",
            "import std/sync\nf(o *sync.Once): o.state = sync.atomic(1)\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_pod_h2conn_empty_err", "cap", "check", "err:E105",
            "import std/h2\nf(): _ = h2.H2Conn{}\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_pod_h2conn_uninit_err", "cap", "check", "err:E105",
            "import std/h2\nf(): c h2.H2Conn\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_pod_allowed_ok", "cap", "check", "pass",
            "import std/time\nimport std/h2\nimport std/tls\nf() uint:\n d = time.Dur{ns=5}\n d.ns = 6\n s = h2.Setting{id=3 as half val=4 as word}\n e = tls.RawExt{id=1 as half off=0 len=0}\n d.ns + (s.id as uint) + (e.id as uint)\n",
            selfhost_strict=True,
        ),
        # C5: param-alias bindings across if/elif/match/while/for
        Case(
            "a5_c5_if_bind_err", "temporal", "check", "err:E122",
            "f(out ?**uint):\n x = 1\n if p = out: *p = &x\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c5_elif_bind_err", "temporal", "check", "err:E122",
            "f(c bool, out ?**uint):\n x = 1\n if c: _ = 0\n elif p = out: *p = &x\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c5_match_bind_err", "temporal", "check", "err:E122",
            "enum E: P(**uint), N\nf(e E):\n x = 1\n match e:\n  P(p): *p = &x\n  N: _ = 0\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c5_for_bind_err", "temporal", "check", "err:E122",
            "f(ps []**uint):\n x = 1\n for p in ps: *p = &x\n",
            selfhost_strict=True,
        ),
        # C6: use snapshot & break/continue
        Case(
            "a5_c6_use_snap_err", "temporal", "check", "err:E123",
            "import std/vec\nf() uses alloc:\n v1 = vec.new<uint>(); v2 = vec.new<uint>()\n q = &v1\n if true:\n  use p = q\n  _ = p\n  q = &v2\n _ = v2.len\n v1.close(); v2.close()\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c6_use_break_err", "temporal", "check", "err:E123",
            "import std/vec\nf() uses alloc:\n v = vec.new<uint>()\n for i..2:\n  _ = i\n  use p = &v\n  _ = p\n  break\n v.close()\n",
            selfhost_strict=True,
        ),
        # C7: direct_mask / iface / fnptr wrap close
        Case(
            "a5_c7_dm_if_err", "temporal", "check", "err:E123",
            "import std/vec\ndrop2(c bool, a *vec.Vec<uint>, b *vec.Vec<uint>) uses alloc: (if c: a else: b).close()\nf(c bool) uses alloc:\n a = vec.new<uint>(); b = vec.new<uint>()\n drop2(c, &a, &b)\n b.close()\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c7_iface_close_err", "temporal", "check", "err:E123",
            "import std/vec\niface D: act(v *vec.Vec<uint>) uses alloc\nstruct S: x uint\nS.act(v *vec.Vec<uint>) uses alloc: v.close()\nf() uses alloc:\n s = S{x=0}; d D = &s; v = vec.new<uint>()\n d.act(&v); v.close()\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c7_fnptr_wrap_err", "temporal", "check", "err:E123",
            "import std/vec\nstruct W: p *vec.Vec<uint>\nkill(w W) uses alloc: w.p.close()\nf() uses alloc:\n v = vec.new<uint>(); fp = kill; w = W{p=&v}\n fp(w); v.close()\n",
            selfhost_strict=True,
        ),
        # C8: mutating/closing method on const *S
        Case(
            "a5_c8_const_mut_err", "temporal", "check", "err:E114",
            "struct S: x uint\nS.set(v uint): x = v\nf(p const *S): p.set(9)\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_c8_const_ro_ok", "temporal", "check", "pass",
            "struct S: x uint\nS.get() uint: x\nf(p const *S) uint: p.get()\n",
            selfhost_strict=True,
        ),
        # C9/M3: const-array propagation through coalesce & slice
        Case(
            "a5_c9_const_qq_err", "cap", "check", "err:E114",
            "const K byte[4] = [1, 2, 3, 4]\nf(o ?byte[4]):\n b bytes = o ?? K\n _ = b\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_m3_const_slice_err", "cap", "check", "err:E114",
            "const K byte[4] = [1, 2, 3, 4]\nf(c bool, a byte[4]):\n s = (if c: K else: a)[0..2]\n _ = s\n",
            selfhost_strict=True,
        ),
        # H1/H3/H4/H6/M5/L2/collision
        Case(
            "a5_h1_defer_ret_err", "cap", "check", "err:E116",
            "f():\n defer: return\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_h1_defer_break_err", "cap", "check", "err:E116",
            "f():\n for i..2:\n  _ = i\n  defer: break\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_h3_packed_addr_err", "cap", "check", "err:E105",
            "packed struct P: a byte, b uint\nf(p *P): _ = &p.b\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_h3_packed_align1_ok", "cap", "check", "pass",
            "packed struct P: a byte, b uint\nf(p *P): _ = &p.a\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_h4_fnptr_escape_err", "temporal", "check", "err:E122",
            "f(fp fn(*uint)):\n x = 1\n fp(&x)\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_h6_ptr_add_ptr_err", "cap", "check", "err:E116",
            "f(p *byte, q *byte) uses mem: _ = p + q\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_m5_slice_alias_err", "temporal", "check", "err:E132",
            "g(a bytes, b bytes): _ = a.len + b.len\nf():\n a byte[4] = [1, 2, 3, 4]\n s bytes = a\n g(s, s)\n",
            selfhost_strict=True,
        ),
        Case(
            "a5_l2_pat_or_stack_err", "arith", "check", "err:E136",
            "struct B: d byte[4096]\nenum E: A(B), C(B), D\nmain(e E):\n match e:\n  A(x) | C(x): _ = x.d[0]\n  D: _ = 0\n",
            check_flags=("--stack-limit", "2048"),
            selfhost_strict=True,
        ),
        Case(
            "a5_field_method_collision_err", "cap", "check", "err:E116",
            "struct A: pos uint\nA.pos(i uint): _ = i\n",
            selfhost_strict=True,
        ),
        # Runtime parity: byte-offset ptr arith, nested defer, open_fd mode 4, interp net, Miri heap
        Case(
            "a5_rt_ptr_byte_offset_ok", "spatial", "run", "pass",
            """main() uses mem panic:
 a uint[3] = [11, 22, 33]
 p = &a[0]
 assert(*(p + 8) == 22)
 assert(*(p + 16) == 33)
 q = p + 16
 assert(*(q - 8) == 22)
 assert((q - p) == (16 as int))
 p += 8
 assert(*p == 22)
 p -= 8
 assert(*p == 11)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_nested_defer_order_ok", "arith", "run", "pass",
            """main() uses mem panic:
 acc = 0 as uint
 p = &acc
 if true:
  defer { *p = *p * 10 + 1 }
  defer:
   *p = *p * 10 + 2
   defer { *p = *p * 10 + 8 }
   *p = *p * 10 + 3
  *p = *p * 10 + 4
 assert(acc == 42381)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_open_fd_excl_ok", "spatial", "run", "pass",
            """main() uses io mem panic:
 p = "/tmp/qq_smat_excl.tmp"
 r byte[4]
 _ = sys_random(&r[0], 4)
 hx = "0123456789abcdef"
 nm byte[32]
 for i..21: nm[i] = p[i]
 for j..4:
  nm[21 + j * 2] = hx[(r[j] >> 4) & 15]
  nm[22 + j * 2] = hx[r[j] & 15]
 ps = nm[0..29] as str
 _ = remove_file(ps)
 fd = open_fd(ps, 4, 0o600)
 assert(fd >= (3 as int))
 msg = "keep"
 assert(write_fd(fd, msg.ptr, msg.len) == (4 as int))
 assert(close_fd(fd) == (0 as int))
 assert(open_fd(ps, 4, 0o600) == (-1 as int))
 assert(open_fd(ps, 5, 0o600) == (-1 as int))
 rfd = open_fd(ps, 0, 0)
 assert(file_size(rfd) == (4 as int))
 assert(close_fd(rfd) == (0 as int))
 assert(remove_file(ps) == (0 as int))
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_interp_net_roundtrip_ok", "arith", "run", "pass",
            """main() uses io net mem panic:
 assert(fd_set_nonblock(0 as int, true) == (-1 as int))
 assert(tcp_listen("127.0.0.1", 70000) == (-1 as int))
 ln = tcp_listen("127.0.0.1", 0)
 assert(ln >= (100 as int))
 port = tcp_local_port(ln)
 assert(port > (0 as int))
 assert(fd_set_nonblock(ln, true) == (0 as int))
 assert(tcp_accept(ln) == (-1 as int))
 cli = tcp_connect("127.0.0.1", port as uint)
 fds int[3] = [ln, 150 as int, -1 as int]
 ev uint[3] = [1, 1, 1]
 rev uint[3]
 rc = poll_fds(&fds[0], &ev[0], &rev[0], 3, 2000 as int)
 assert(rc >= (1 as int) && rev[1] == 4 && rev[2] == 0)
 fds2 int[1] = [ln]
 ev2 uint[1] = [1]
 rev2 uint[1]
 assert(poll_fds(&fds2[0], &ev2[0], &rev2[0], 1, 2000 as int) == (1 as int) && (rev2[0] & 1) == 1)
 srv = tcp_accept(ln)
 assert(srv >= (100 as int))
 assert(fd_set_nonblock(srv, false) == (0 as int))
 assert(write_fd(cli, "hi".ptr, 2) == (2 as int))
 buf byte[4]
 assert(read_fd(srv, &buf[0], 4) == (2 as int) && buf[0] == 'h' && buf[1] == 'i')
 assert(close_fd(cli) == (0 as int) && close_fd(srv) == (0 as int) && close_fd(ln) == (0 as int))
""",
            profiles=INTERP_ONLY_PROFILE,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_interp_poll_cap_trap", "arith", "run", "trap:0x22",
            "main() uses net mem:\n fds int[1]; ev uint[1]; rev uint[1]\n _ = poll_fds(&fds[0], &ev[0], &rev[0], 257, 0 as int)\n",
            profiles=INTERP_ONLY_PROFILE,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_interp_sock_cap_trap", "arith", "run", "trap:0x22",
            "main() uses net:\n for i..65:\n  _ = i\n  _ = tcp_listen(\"127.0.0.1\", 0)\n",
            profiles=INTERP_ONLY_PROFILE,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_interp_heap_uaf_read_trap", "spatial", "run", "trap:0x20",
            "main() uint uses alloc mem:\n p = alloc(8); a = p as uint; free(p); *(a as *byte) as uint\n",
            profiles=INTERP_ONLY_PROFILE,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_interp_heap_uaf_write_trap", "spatial", "run", "trap:0x20",
            "main() uses alloc mem:\n p = alloc(8); a = p as uint; free(p); *(a as *byte) = 1 as byte\n",
            profiles=INTERP_ONLY_PROFILE,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_interp_heap_oob1_trap", "spatial", "run", "trap:0x20",
            "main() uint uses alloc mem:\n p = alloc(4); v = p[4] as uint; free(p); v\n",
            profiles=INTERP_ONLY_PROFILE,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_interp_heap_redzone_trap", "spatial", "run", "trap:0x20",
            "main() uint uses alloc mem:\n p = alloc(16); q = alloc(16); v = p[16] as uint; free(p); free(q); v\n",
            profiles=INTERP_ONLY_PROFILE,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_interp_heap_shrink_trap", "spatial", "run", "trap:0x20",
            "main() uint uses alloc mem:\n p = alloc(16); p = realloc(p, 4); v = p[8] as uint; free(p); v\n",
            profiles=INTERP_ONLY_PROFILE,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_interp_heap_move_uaf_trap", "spatial", "run", "trap:0x20",
            "main() uint uses alloc mem:\n p = alloc(8); old = p as uint; p = realloc(p, 4096); v = *(old as *byte) as uint; free(p); v\n",
            profiles=INTERP_ONLY_PROFILE,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_interp_heap_dfree_trap", "spatial", "run", "trap:0x20",
            "main() uses alloc mem:\n p = alloc(8); a = p as uint; free(p); free(a as *byte)\n",
            profiles=INTERP_ONLY_PROFILE,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_interp_heap_rfree_trap", "spatial", "run", "trap:0x20",
            "main() uses alloc mem:\n p = alloc(8); a = p as uint; free(p); _ = realloc(a as *byte, 16)\n",
            profiles=INTERP_ONLY_PROFILE,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_interp_heap_alloc0_trap", "spatial", "run", "trap:0x20",
            "main() uint uses alloc mem:\n p = alloc(0); v = *p as uint; free(p); v\n",
            profiles=INTERP_ONLY_PROFILE,
            selfhost_strict=True,
        ),
        Case(
            "a5_rt_interp_heap_ok", "spatial", "run", "pass",
            """main() uses alloc mem panic:
 p = alloc(16)
 for i..16: p[i] = (i + 1) as byte
 p = realloc(p, 4)
 assert(p[0] == 1 && p[3] == 4)
 p = realloc(p, 128)
 assert(p[0] == 1 && p[3] == 4)
 p[127] = 99 as byte
 free(p)
 q = alloc(16)
 q[0] = 42 as byte
 assert(q[0] == 42)
 free(q)
""",
            profiles=INTERP_ONLY_PROFILE,
            selfhost_strict=True,
        ),
        # --- v0.5.0 std/par concurrency safety, lambdas & generic ergonomics (+15 -> 265) ---
        Case(
            "p01_par_go_nonsend_err", "temporal", "check", "err:E134",
            """import std/par
f() uses alloc sync:
 x = 1
 _ = par.go(|p *uint| *p, &x) !_: return
""",
            selfhost_strict=True,
        ),
        Case(
            "p02_par_shared_nonsend_err", "temporal", "check", "err:E134",
            """import std/par
f() uses alloc sync:
 x = 1
 use s = par.shared<&uint>(&x)
 _ = s.strong_count()
""".replace("<&uint>", "<*uint>"),
            selfhost_strict=True,
        ),
        Case(
            "p03_par_shared_lock_nonsend_err", "temporal", "check", "err:E134",
            """import std/par
f() uses alloc sync:
 use s = par.shared_lock<str>("hi")
 _ = s.strong_count()
""",
            selfhost_strict=True,
        ),
        Case(
            "p04_par_oneshot_nonsend_err", "temporal", "check", "err:E134",
            """import std/par
f() uses alloc sync:
 use o = par.oneshot<*uint>()
 _ = &o
""",
            selfhost_strict=True,
        ),
        Case(
            "p05_par_map_nonsend_err", "temporal", "check", "err:E134",
            """import std/par
import std/sync
f(p *sync.Pool, s []str, d []uint) uses sync panic:
 par.map(p, s, d, |x| x.len)
""",
            selfhost_strict=True,
        ),
        Case(
            "p06_par_lockguard_uau_err", "temporal", "check", "err:E130",
            """import std/par
f() uint uses alloc sync:
 use lk = par.locked<uint>(10)
 g = lk.lock()
 p = g.as_mut()
 g.close()
 *p
""",
            selfhost_strict=True,
        ),
        Case(
            "p07_par_lockguard_escape_err", "temporal", "check", "err:E122",
            """import std/par
f() *uint uses alloc sync:
 use lk = par.locked<uint>(10)
 use g = lk.lock()
 g.as_mut()
""",
            selfhost_strict=True,
        ),
        Case(
            "p08_par_guard_nonsend_err", "temporal", "check", "err:E134",
            """import std/par
f() uses alloc sync:
 use lk = par.locked<uint>(10)
 g = lk.lock()
 _ = par.go(|x| x.get(), g) !_: return
""",
            selfhost_strict=True,
        ),
        Case(
            "p09_par_sync_async_no_empty_err", "cap", "check", "err:E105",
            """import std/par
import std/sync
import std/async
f1(): _ = par.Locked<uint>{}
f2(): _ = sync.RwLock{}
f3(): _ = sync.Semaphore{}
f4(): _ = async.Waker{}
""",
            must_contain=("mem",),
            min_count=4,
            selfhost_strict=True,
        ),
        Case(
            "p10_lambda_mem_cap_err", "cap", "check", "err:E105",
            """apply(f fn(*uint) uint, p *uint) uint: (f)(p)
f(p *uint) uint: apply(|q| load(q), p)
""",
            must_contain=("mem",),
            selfhost_strict=True,
        ),
        Case(
            "p11_lambda_nocapture_err", "cap", "check", "err:E108",
            """apply(f fn(uint) uint, x uint) uint: (f)(x)
f(a uint) uint: apply(|x| x + a, 5)
""",
            selfhost_strict=True,
        ),
        Case(
            "p12_lambda_fallible_err", "cap", "check", "err:E116",
            """bad() uint!e: fail e
apply(f fn(uint) uint, x uint) uint: (f)(x)
f() uint: apply(|x| { _ = bad()?; x }, 1)
""",
            selfhost_strict=True,
        ),
        Case(
            "p13_lambda_and_generics_rt_ok", "arith", "run", "pass",
            """import std/vec
struct _Box<T>: v T
iface _Eval: run() uint
_Box<T>.run() uint: v as uint
_id<T>(x T) T: x
apply<A, R>(f fn(A) R, a A) R: (f)(a)
struct _Cfg: req uint
_Cfg.with(x uint) uint uses panic req x > 0: req + x
_check_req(req uint) uint uses panic req req > 0: req * 2
main() uses alloc panic:
 assert(_Box<uint>.size == 8 && _Box<uint>.align == 8)
 fp = _id<uint>
 z = || 42
 assert(fp(7) == 7 && z() == 42)
 b = _Box<uint>{v=19}
 ev _Eval = &b
 assert(ev.run() == 19)
 assert(apply(|x| x * x, 9) == 81)
 assert(apply(|a| { b = a + 3; b * 2 }, 5) == 16)
 v = vec.new<vec.Vec<uint>>()
 v.close()
 c = _Cfg{req=10}
 assert(c.with(5) == 15 && _check_req(6) == 12)
 fd = -1 as int
 assert(-1 == fd)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "p14_lambda_safety_e122_err", "temporal", "check", "err:E122",
            """apply(f fn(uint) *uint, x uint) *uint: (f)(x)
f() *uint: apply(|x| { y = x; &y }, 1)
""",
            selfhost_strict=True,
        ),
        Case(
            "p15_par_lambda_rt_ok", "temporal", "run", "pass",
            """import std/par
import std/sync
main() uses io alloc sync panic:
 use f = par.go(|x| x * x + 1, 11)?
 assert(f.join() == 122)
 use p = sync.pool_new(2)?
 s uint[8]; d uint[8]
 for i..8: s[i] = i + 2
 par.map(p, s[0..8], d[0..8], |x| x * 3)
 assert(d[0] == 6 && d[7] == 27)
 r1 = 0; r2 = 0
 par.join2(p, |x| x + 10, 5, |y| y * 4, 6, &r1, &r2)
 assert(r1 == 15 && r2 == 24)
""",
            profiles=ALL_RT_PROFILES,
            selfhost_strict=True,
        ),
        # --- Wave 1A/1B/1C: Tuples, Opt ?, Enum Methods, drop_val, f-strings, Capturing Closures ---
        Case(
            "w01_tuple_ret_local_ref_err", "temporal", "check", "err:E122",
            """f() (uint, *uint):
 x = 10
 (x, &x)
""",
            selfhost_strict=True,
        ),
        Case(
            "w02_tuple_unpack_borrow_e130_err", "temporal", "check", "err:E130",
            """import std/vec
f() uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 p, n = (&v[0], v.len)
 v.push(2)
 *p + n
""",
            selfhost_strict=True,
        ),
        Case(
            "w03_tuple_move_owning_e123_err", "temporal", "check", "err:E123",
            """import std/str
f() uint uses alloc:
 b = str.buf_new(); b.push("a")
 t = (b, 1)
 _ = b.len
 t.0.close()
 t.1
""",
            selfhost_strict=True,
        ),
        Case(
            "w04_tuple_unpack_double_close_e123_err", "temporal", "check", "err:E123",
            """import std/str
mk() (str.Buf, uint) uses alloc: (str.buf_new(), 7)
f() uint uses alloc:
 a, n = mk()
 a.close()
 a.close()
 n
""",
            selfhost_strict=True,
        ),
        Case(
            "w05_tuple_nonsend_chan_e134_err", "temporal", "check", "err:E134",
            """import std/sync
f() uses alloc sync panic:
 use ch = sync.chan<(uint, *uint)>(4)
""",
            selfhost_strict=True,
        ),
        Case(
            "w06_tuple_nonnull_uninit_e133_err", "temporal", "check", "err:E133",
            """f() uint:
 t (uint, *uint)
 t.0
""",
            selfhost_strict=True,
        ),
        Case(
            "w07_tuple_swap_rt_ok", "arith", "run", "pass",
            """_pair(x uint) (uint, uint): (x + 1, x * 2)
main() uses panic:
 a = 10; b = 20
 a, b = (b, a)
 assert(a == 20 && b == 10)
 x, y = _pair(7)
 assert(x == 8 && y == 14)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "w08_opt_try_non_opt_ret_e116_err", "cap", "check", "err:E116",
            """get(x uint) ?uint: if x > 0: x else: none
bad(x uint) uint: get(x)? + 1
""",
            selfhost_strict=True,
        ),
        Case(
            "w09_opt_try_dangling_ret_e122_err", "temporal", "check", "err:E122",
            """get(x uint) ?uint: if x > 0: x else: none
bad() ?*uint:
 v = get(1)?
 &v
""",
            selfhost_strict=True,
        ),
        Case(
            "w10_opt_try_cleanup_defer_rt_ok", "temporal", "run", "pass",
            """_get(x uint) ?uint: if x > 0: x else: none
_step(x uint, log *uint) ?uint:
 defer { *log += 10 }
 v = _get(x)?
 defer { *log += 1 }
 v + 5
main() uses panic:
 log = 0
 r0 = _step(0, &log) ?? 99
 assert(r0 == 99 && log == 10)
 r1 = _step(3, &log) ?? 99
 assert(r1 == 8 && log == 21)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "w11_opt_try_in_loop_rt_ok", "arith", "run", "pass",
            """_half(x uint) ?uint: if (x & 1) == 0: x / 2 else: none
_chain(x uint) ?uint: _half(_half(x)?)
main() uses panic:
 s = 0
 for i..12: s += _chain(i) ?? 0
 assert(s == 3)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "w12_opt_try_owning_leak_warn", "temporal", "check", "warn:E131",
            """import std/str
_get(x uint) ?uint: if x > 0: x else: none
f(x uint) ?uint uses alloc:
 b = str.buf_new()
 v = _get(x)?
 v + b.len
""",
            check_flags=("--warn-leaks",),
            selfhost_strict=True,
        ),
        Case(
            "w13_enum_method_const_recv_e114_err", "cap", "check", "err:E114",
            """enum E:
 A(v uint)
 B
E.reset(): *self = E.B
f(e const *E): e.reset()
""",
            selfhost_strict=True,
        ),
        Case(
            "w14_enum_method_ret_local_e122_err", "temporal", "check", "err:E122",
            """enum E: A(v uint)
E.bad() *uint:
 x = 1
 &x
""",
            selfhost_strict=True,
        ),
        Case(
            "w15_drop_val_const_ptr_e114_err", "cap", "check", "err:E114",
            """import std/str
f(b const *str.Buf) uses alloc: drop_val(b)
""",
            selfhost_strict=True,
        ),
        Case(
            "w16_drop_val_double_close_e123_err", "temporal", "check", "err:E123",
            """import std/str
f() uses alloc:
 b = str.buf_new()
 drop_val(&b)
 b.close()
""",
            selfhost_strict=True,
        ),
        Case(
            "w17_drop_val_uaf_e123_err", "temporal", "check", "err:E123",
            """import std/str
f() uint uses alloc:
 b = str.buf_new()
 drop_val(&b)
 b.len
""",
            selfhost_strict=True,
        ),
        Case(
            "w18_drop_val_via_alias_uaf_e123_err", "temporal", "check", "err:E123",
            """import std/str
f() uses alloc:
 b = str.buf_new()
 p = &b
 drop_val(p)
 b.push("x")
""",
            selfhost_strict=True,
        ),
        Case(
            "w19_vec_nested_drop_rt_ok", "temporal", "run", "pass",
            """import std/str
import std/vec
enum Opt<T>:
 None
 Some(v T)
Opt<T>.unwrap_or(d T) T:
 match self:
  None: d
  Some(v): v
main() uses alloc panic:
 use v = vec.new<str.Buf>()
 for i..5: v.push(f"item={i}")
 assert(v.len == 5 && v[3].as_str() == "item=3")
 o = Opt<uint>.Some(42)
 n = Opt<uint>.None
 assert(o.unwrap_or(0) == 42 && n.unwrap_or(7) == 7)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "w20_fstr_missing_alloc_e105_err", "cap", "check", "err:E105",
            """import std/str
bad(n uint) str.Buf: f"n={n}"
""",
            selfhost_strict=True,
        ),
        Case(
            "w21_fstr_bad_hex_type_e116_err", "cap", "check", "err:E116",
            """import std/str
bad(s str) str.Buf uses alloc: f"{s:x}"
""",
            selfhost_strict=True,
        ),
        Case(
            "w22_fstr_bad_char_type_e116_err", "cap", "check", "err:E116",
            """import std/str
bad(s str) str.Buf uses alloc: f"{s:c}"
""",
            selfhost_strict=True,
        ),
        Case(
            "w23_fstr_uaf_arg_e123_err", "temporal", "check", "err:E123",
            """import std/str
bad() str.Buf uses alloc:
 b = str.buf_new(); b.push("hi"); b.close()
 f"x={b}"
""",
            selfhost_strict=True,
        ),
        Case(
            "w24_fstr_leak_warn", "temporal", "check", "warn:E131",
            """import std/str
f(n uint) uint uses alloc:
 b = f"n={n}"
 b.len
""",
            check_flags=("--warn-leaks",),
            selfhost_strict=True,
        ),
        Case(
            "w25_fstr_borrows_buf_ok", "temporal", "check", "pass",
            """import std/str
f() uint uses alloc:
 use a = str.buf_new(); a.push("ok")
 use b = f"[{a}]"
 a.len + b.len
""",
            check_flags=("--warn-leaks",),
            selfhost_strict=True,
        ),
        Case(
            "w26_clos_escape_ret_e122_err", "temporal", "check", "err:E122",
            """bad() Fn(uint) uint:
 x = 42
 |y| x + y
""",
            selfhost_strict=True,
        ),
        Case(
            "w27_clos_escape_local_var_e122_err", "temporal", "check", "err:E122",
            """bad() Fn(uint) uint:
 x = 42
 f Fn(uint) uint = |y| x + y
 f
""",
            selfhost_strict=True,
        ),
        Case(
            "w28_clos_escape_global_e122_err", "temporal", "check", "err:E122",
            """mut g ?Fn(uint) uint = none
bad() uses mem:
 x = 42
 g = |y| x + y
""",
            selfhost_strict=True,
        ),
        Case(
            "w29_clos_escape_out_param_e122_err", "temporal", "check", "err:E122",
            """bad(out *Fn(uint) uint):
 x = 42
 *out = |y| x + y
""",
            selfhost_strict=True,
        ),
        Case(
            "w30_clos_capture_closed_e123_err", "temporal", "check", "err:E123",
            """import std/str
apply(f Fn() uint) uint: f()
bad() uint uses alloc:
 b = str.buf_new(); b.push("a"); b.close()
 apply(|| b.len)
""",
            selfhost_strict=True,
        ),
        Case(
            "w31_clos_capture_moved_e123_err", "temporal", "check", "err:E123",
            """import std/str
apply(f Fn() uint) uint: f()
bad() uint uses alloc:
 b = str.buf_new(); b.push("a")
 use c = b
 apply(|| b.len)
""",
            selfhost_strict=True,
        ),
        Case(
            "w32_clos_uaf_after_close_e130_err", "temporal", "check", "err:E130",
            """import std/str
bad() uint uses alloc:
 b = str.buf_new(); b.push("a")
 f Fn() uint = || b.len
 b.close()
 f()
""",
            selfhost_strict=True,
        ),
        Case(
            "w33_clos_uaf_nested_e130_err", "temporal", "check", "err:E130",
            """import std/str
bad() uint uses alloc:
 b = str.buf_new(); b.push("a")
 f Fn() uint = || b.len
 g Fn() uint = || f()
 b.close()
 g()
""",
            selfhost_strict=True,
        ),
        Case(
            "w34_clos_uninit_decl_e133_err", "temporal", "check", "err:E133",
            """bad() uint:
 f Fn(uint) uint
 f(1)
""",
            selfhost_strict=True,
        ),
        Case(
            "w35_clos_uninit_struct_e133_err", "temporal", "check", "err:E133",
            """struct Hold: k uint, f Fn(uint) uint
bad() uint:
 h = Hold{k=1}
 h.k
""",
            selfhost_strict=True,
        ),
        Case(
            "w36_clos_chan_nonsend_e134_err", "temporal", "check", "err:E134",
            """import std/sync
bad() uses alloc sync panic:
 use ch = sync.chan<Fn(uint) uint>(4)
""",
            selfhost_strict=True,
        ),
        Case(
            "w37_clos_par_go_nonsend_e134_err", "temporal", "check", "err:E134",
            """import std/par
_w(f Fn(uint) uint) uint: f(1)
bad() uses alloc sync:
 x = 1
 _ = par.go(_w, |y| x + y) !_: return
""",
            selfhost_strict=True,
        ),
        Case(
            "w38_clos_eff_violation_e105_err", "cap", "check", "err:E105",
            """apply(f Fn(uint) uint) uint: f(1)
bad() uint uses io: apply(|x| { puts("x"); x })
""",
            selfhost_strict=True,
        ),
        Case(
            "w39_clos_to_fnptr_e116_err", "cap", "check", "err:E116",
            """apply(f fn(uint) uint) uint: (f)(1)
bad() uint:
 a = 5
 c Fn(uint) uint = |x| x + a
 apply(c)
""",
            selfhost_strict=True,
        ),
        Case(
            "w40_clos_nocap_ret_and_rt_ok", "temporal", "run", "pass",
            """_make_pure() Fn(uint) uint: |x| x * 3 + 1
_apply<T, R>(x T, f Fn(T) R) R: f(x)
_run_io(f Fn() void uses io) uses io: f()
main() uses io panic:
 p = _make_pure()
 assert(p(10) == 31)
 acc = 0
 for i..5: _run_io(|| { acc += i + 1 })
 assert(acc == 15)
 k = 4
 assert(_apply(6, |x| x * k + acc) == 39)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "w41_vec_slice_inval_e130_err", "temporal", "check", "err:E130",
            """import std/vec
f() uses alloc io:
 use v = vec.new<uint>()
 v.push(1); v.push(2)
 sl = v[0..2]
 v.push(3)
 print_u(sl[0])
""",
            selfhost_strict=True,
        ),
        Case(
            "w42_buf_slice_inval_e130_err", "temporal", "check", "err:E130",
            """import std/str
f() uses alloc io:
 use b = str.buf_new()
 b.push("hi")
 s str = b[0..2]
 b.push("!")
 puts(s)
""",
            selfhost_strict=True,
        ),
        Case(
            "w43_vec_for_iter_mut_e130_err", "temporal", "check", "err:E130",
            """import std/vec
f() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 for x in v:
  v.push(x)
""",
            selfhost_strict=True,
        ),
        Case(
            "w44_buf_for_iter_mut_e130_err", "temporal", "check", "err:E130",
            """import std/str
f() uses alloc:
 use b = str.buf_new()
 b.push("ab")
 for c in b:
  b.push_byte(c)
""",
            selfhost_strict=True,
        ),
        Case(
            "w45_vec_slice_return_local_e122_err", "temporal", "check", "err:E122",
            """import std/vec
f() []uint uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 v[0..1]
""",
            selfhost_strict=True,
        ),
        Case(
            "w46_buf_slice_return_local_e122_err", "temporal", "check", "err:E122",
            """import std/str
f() str uses alloc:
 use b = str.buf_new()
 b.push("ab")
 b[0..2]
""",
            selfhost_strict=True,
        ),
        Case(
            "w47_vec_slice_return_param_ok", "temporal", "check", "pass",
            """import std/vec
f(v *vec.Vec<uint>) []uint: v[0..1]
""",
            selfhost_strict=True,
        ),
        Case(
            "w48_vec_for_move_owning_e123_err", "temporal", "check", "err:E123",
            """import std/vec
f(vv *vec.Vec<vec.Vec<uint>>):
 for x in vv:
  _ = x
""",
            selfhost_strict=True,
        ),
        Case(
            "w49_clos_global_store_find_by_e122_err", "temporal", "check", "err:E122",
            """import std/vec
struct Box: n uint
mut G const *Box = trust { 0 as const *Box }
f() uses alloc:
 use v = vec.new<Box>()
 v.push(Box{n=42})
 _ = v.find_by(|p| { trust { G = p }; false })
""",
            selfhost_strict=True,
        ),
        Case(
            "w50_clos_global_store_direct_e122_err", "temporal", "check", "err:E122",
            """mut G const *uint = trust { 0 as const *uint }
call_it(p const *uint, cb Fn(const *uint) bool uses mem) bool uses mem: cb(p)
f() uses mem:
 x = 7
 _ = call_it(&x, |p| { G = p; false })
""",
            selfhost_strict=True,
        ),
        Case(
            "w51_clos_safe_find_by_and_retain_ok", "temporal", "check", "pass",
            """import std/vec
f() uses alloc panic:
 use v = vec.new<uint>()
 v.push(1); v.push(2); v.push(3)
 target = 2
 assert((v.find_by(|p| *p == target) ?? 9) == 1)
 use ov = vec.new<vec.Vec<uint>>()
 iv = vec.new<uint>(); iv.push(5); ov.push(iv)
 ov.retain(|p| p.get(0) > 0)
 assert(ov.len == 1)
""",
            selfhost_strict=True,
        ),
        Case(
            "w52_drop_val_direct_param_e123_err", "temporal", "check", "err:E123",
            """import std/vec
kill(p *vec.Vec<uint>) uses alloc: trust { drop_val(p) }
f() uses alloc:
 use v = vec.new<uint>()
 kill(&v)
""",
            selfhost_strict=True,
        ),
        Case(
            "w53_match_range_str_e116_err", "cap", "check", "err:E116",
            """f(s str) uint:
 match s:
  0..=5 => 1
  _ => 0
""",
            selfhost_strict=True,
        ),
        Case(
            "w54_fstr_bad_spec_e116_err", "cap", "check", "err:E116",
            """import std/str
f(x uint) str.Buf uses alloc: f"{x:z}"
""",
            selfhost_strict=True,
        ),
        Case(
            "w55_fstr_bad_width_e116_err", "cap", "check", "err:E116",
            """import std/str
f(x uint) str.Buf uses alloc: f"{x:099x}"
""",
            selfhost_strict=True,
        ),
        Case(
            "w56_fstr_non_int_spec_e116_err", "cap", "check", "err:E116",
            """import std/str
f(s str) str.Buf uses alloc: f"{s:04X}"
""",
            selfhost_strict=True,
        ),
        Case(
            "w57_vec_slice_oob_trap", "spatial", "run", "trap:0x05",
            """import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 v.push(1); v.push(2)
 sl = v[0..5]
 print_u(sl.len)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "w58_vec_slice_inv_trap", "spatial", "run", "trap:0x05",
            """import std/vec
main() uses alloc io:
 use v = vec.new<uint>()
 v.push(1); v.push(2); v.push(3)
 sl = v[2..1]
 print_u(sl.len)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "w59_buf_slice_oob_trap", "spatial", "run", "trap:0x05",
            """import std/str
main() uses alloc io:
 use b = str.buf_new()
 b.push("ab")
 s str = b[1..4]
 puts(s)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "w60_wave4_rt_all_ok", "temporal", "run", "pass",
            """import std/str
import std/vec
main() uses alloc panic:
 use v = vec.new<uint>()
 for i..=4: v.push(i + 1)
 tot = 0
 for i, x in v: tot += i * x
 assert(tot == 40)
 sl = v[1..4]
 assert(sl.len == 3 && sl[2] == 4)
 umax = 0xffff_ffff_ffff_ffff
 cnt = 0
 for i in (umax - 1)..=umax { if i == umax: cnt += 10 else: cnt += 1 }
 assert(cnt == 11)
 tag = match (-5 as int) { -10..=-1 => 1, 0..10 => 2, _ => 3 }
 assert(tag == 1)
 use s = f"{0x2a:04X}:{5:04b}:{-7 as int:04}"
 assert(s.as_str() == "002A:0101:-007")
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "w61_clos_close_capture_e123_err", "temporal", "check", "err:E123",
            """import std/str
f() uses alloc:
 b = str.buf_new()
 c Fn() void uses alloc = || { b.close() }
 c()
""",
            selfhost_strict=True,
        ),
        Case(
            "w62_clos_move_capture_e123_err", "temporal", "check", "err:E123",
            """import std/str
f() uses alloc:
 use b = str.buf_new()
 c Fn() str.Buf = || { b }
 use b2 = c()
 _ = b2.len
""",
            selfhost_strict=True,
        ),
        Case(
            "w63_clos_mut_slice_inval_e130_err", "temporal", "check", "err:E130",
            """import std/vec
f() uses alloc io:
 use v = vec.new<uint>()
 v.push(1); v.push(2)
 c Fn() void uses alloc = || { v.push(99) }
 s = v[0..v.len]
 c()
 print_u(s[0])
""",
            selfhost_strict=True,
        ),
        Case(
            "w64_clos_mut_wrapper_inval_e130_err", "temporal", "check", "err:E130",
            """import std/vec
run(cb Fn() void uses alloc) uses alloc: cb()
f() uses alloc io:
 use v = vec.new<uint>()
 v.push(1); v.push(2)
 s = v[0..v.len]
 run(|| { v.push(99) })
 print_u(s[0])
""",
            selfhost_strict=True,
        ),
        Case(
            "w65_clos_mut_iter_inval_e130_err", "temporal", "check", "err:E130",
            """import std/vec
f() uses alloc:
 use v = vec.new<uint>()
 v.push(1)
 c Fn() void uses alloc = || { v.push(99) }
 for _x in v:
  c()
""",
            selfhost_strict=True,
        ),
        Case(
            "w66_clos_call_twice_ok", "temporal", "run", "pass",
            """import std/vec
main() uses alloc panic:
 use v = vec.new<uint>()
 c Fn() void uses alloc = || { v.push(7) }
 c(); c()
 assert(v.len == 2 && v[0] == 7 && v[1] == 7)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "w67_clos_ret_dangling_ptr_e122_err", "temporal", "check", "err:E122",
            """bad() *uint:
 x = 42
 f Fn() *uint = || { &x }
 f()
""",
            selfhost_strict=True,
        ),
        Case(
            "w68_clos_ret_borrow_uaf_e130_err", "temporal", "check", "err:E130",
            """import std/str
f() uses alloc io:
 b = str.buf_new()
 b.push("hi")
 c Fn() str = || { b.as_str() }
 s = c()
 b.close()
 puts(s)
""",
            selfhost_strict=True,
        ),
        Case(
            "w69_clos_store_local_cap_e122_err", "temporal", "check", "err:E122",
            """f():
 x0 = 0
 leaked = &x0
 c Fn() void = || { y = 99; leaked = &y }
 c()
""",
            selfhost_strict=True,
        ),
        Case(
            "w70_clos_store_param_cap_e122_err", "temporal", "check", "err:E122",
            """apply(cb Fn(*uint) void):
 x = 42
 cb(&x)
f():
 x0 = 0
 leaked = &x0
 apply(|p *uint| { leaked = p })
""",
            selfhost_strict=True,
        ),
        Case(
            "w71_for_iter_ptr_struct_field_e130_err", "temporal", "check", "err:E130",
            """import std/vec
struct Holder: v vec.Vec<uint>
bad(h *Holder) uses alloc:
 for x in h.v:
  h.v.push(x)
""",
            selfhost_strict=True,
        ),
        Case(
            "w72_for_iter_self_field_e130_err", "temporal", "check", "err:E130",
            """import std/vec
struct Holder: v vec.Vec<uint>
Holder.bad() uses alloc:
 for x in v:
  v.push(x)
""",
            selfhost_strict=True,
        ),
        Case(
            "w73_for_iter_deref_param_e130_err", "temporal", "check", "err:E130",
            """import std/vec
bad(p *vec.Vec<uint>) uses alloc:
 for x in *p:
  p.push(x)
""",
            selfhost_strict=True,
        ),
        Case(
            "w74_drop_val_self_double_e123_err", "temporal", "check", "err:E123",
            """import std/str
struct Box: b str.Buf
Box.close() uses alloc: b.close()
Box.destroy() uses alloc: trust { drop_val(self) }
f() uses alloc:
 x = Box{b=str.buf_new()}
 x.destroy()
 x.destroy()
""",
            selfhost_strict=True,
        ),
        Case(
            "w75_vec_slice_defer_glob_e122_err", "temporal", "check", "err:E122",
            """import std/vec
mut G_SL []uint
bad(v *vec.Vec<uint>) uses alloc mem:
 defer { v.close() }
 G_SL = v[0..v.len]
""",
            selfhost_strict=True,
        ),
        Case(
            "w76_vec_slice_temp_ret_e122_err", "temporal", "check", "err:E122",
            """import std/vec
mk() vec.Vec<uint> uses alloc { v = vec.new<uint>(); v.push(1); v }
bad() []uint uses alloc: mk()[0..1]
""",
            selfhost_strict=True,
        ),
        Case(
            "w77_fstr_inline_catch_match_ok", "cap", "run", "pass",
            """import std/str
boom() uint!err: fail err
main() uses alloc panic:
 use s1 = f"{boom() !_:7}"
 use s2 = f"{match 1: _:2}"
 use s3 = f"{match 1 { 0:1, _:15 }:04X}"
 use s4 = f"{(boom() !_:0x2a):04X}"
 assert(s1.as_str() == "7" && s2.as_str() == "2" && s3.as_str() == "000F" && s4.as_str() == "002A")
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "w78_a64_fast_slice_u8_wrap_trap", "spatial", "run", "trap:0x05",
            """main() uses io:
 buf byte[260]
 lo byte = 250
 sl = buf[lo..lo + (10 as byte)]
 print_u(sl.len)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "w79_a64_audit6_codegen_rt_ok", "temporal", "run", "pass",
            """const K uint = 1000000
foo(a uint) uint:
 t = a + 1; u = t * 2; v = u + 3
 v + t + u
struct S: k uint
S.add(v uint) uint: k + v
S.bug(a uint) uint: add(if a > 0: foo(a) else: 1)
struct Big: a uint[32]
big_fn(x uint, b Big) uint:
 r = x + x
 r + b.a[0]
u4_iv(n uint) uint:
 acc = 0
 for i in 0..n:
  t = i + 1
  acc += K ^ (t * 7)
 acc
u4_bnd(n uint) uint:
 acc = 0
 for i in 0..n:
  acc += K ^ (K ^ (i * 7))
 acc
main() uses panic:
 s = S{k=100}
 assert(s.bug(5) == 100 + foo(5))
 b = Big{}
 b.a[0] = 7
 assert(big_fn(21, b) == 49)
 assert(u4_iv(10) == (K ^ 7) + (K ^ 14) + (K ^ 21) + (K ^ 28) + (K ^ 35) + (K ^ 42) + (K ^ 49) + (K ^ 56) + (K ^ 63) + (K ^ 70))
 assert(u4_bnd(10) == 7 * 45)
""",
            profiles=ALL_RT_INTERP_PROFILES,
            selfhost_strict=True,
        ),
        Case(
            "w80_parser_left_spine_e020_err", "cap", "check", "err:E020",
            "f(a uint) uint:\n x = a" + ".b" * 300 + "\n x\n",
            selfhost_strict=True,
        ),
        Case(
            "w81_struct_duplicate_field_err", "temporal", "check", "err:E108",
            """struct Pt: x,y uint
f(x,y uint):
 _=Pt{y=y x}
 _=Pt{x=1 x=2}
 _=Pt{=x x}
""",
            min_count=3, must_contain=("duplicate struct field",), selfhost_strict=True,
        ),
        Case(
            "w82_struct_shorthand_expr_err", "cap", "check", "err:E018",
            "struct Pt: x uint\nf(x uint) Pt: Pt{=x+1}\n",
            selfhost_strict=True,
        ),
        Case(
            "w83_named_arguments_err", "cap", "check", "err:E121",
            """enum V:
 pair(a uint,b uint)
iface Join:
 combine(a,b uint) uint
extern ext(a,b uint) uint uses mem
pair(a,b uint) uint: a*10+b
f(d Join) uses mem:
 _=pair(a=1 a=2)
 _=pair(b=1 2)
 _=d.combine(c=1 b=2)
 _=V.pair(a=1 a=2)
 _=ext(a=1 c=2)
""",
            min_count=5, must_contain=("unknown named argument", "duplicate named argument", "already provided"),
            selfhost_strict=True,
        ),
        Case(
            "w84_named_extern_abi", "arith", "run", "pass",
            """extern pow(x,y f64) f64 uses mem
extern ldexp(x f64,n i32) f64 uses mem
main() uses mem:
 assert(pow(y=3.0 x=2.0)==8.0)
 assert(ldexp(n=3 as i32 x=5.0)==40.0)
""",
            selfhost_strict=True,
        ),
        Case(
            "w85_aggregate_load_store", "spatial", "run", "pass",
            """struct Pair: a,b uint
main() uses mem:
 p=Pair{1 42}; q=load(&p)
 store(&p,Pair{9 8})
 assert(q.a==1&&q.b==42&&p.a==9&&p.b==8)
 a byte[17]; a[0]=10; a[16]=88
 b=load(&a); a[16]=2
 c byte[17]; store(&c,b)
 assert(c[0]==10&&c[16]==88&&a[16]==2)
 s="two"
 store(&s,"longer")
 assert(load(&s)=="longer")
""",
            profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w86_push_fstr_invalidates_borrow", "temporal", "check", "err:E130",
            """import std/str
f() uint uses alloc:
 use b = str.buf_new()
 b.push("abc")
 s = b.as_str()
 b.push(f"x={s}")
 s.len
""",
            selfhost_strict=True,
        ),
        Case(
            "w87_push_fstr_alias_runtime", "temporal", "run", "pass",
            """import std/str
main() uses alloc:
 use b = str.buf_new()
 b.push("abcde")
 b.push(f"|d:{b.as_str()}")
 s = b.as_str()
 b.push(f"|i:{s}")
 sub = b[1..4]
 b.push(f"|s:{sub}")
 assert(b.as_str() == "abcde|d:abcde|i:abcde|d:abcde|s:bcd")
 use b2 = str.buf_new()
 b2.push("xy")
 b2.push(f"-{b2}")
 assert(b2.as_str() == "xy-xy")
""",
            profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w88_default_param_non_trailing_e108", "cap", "check", "err:E108",
            """f(a = 1, b uint) uint: a + b
main(): _ = f(1, 2)
""",
            selfhost_strict=True,
        ),
        Case(
            "w89_default_param_non_const_e108", "cap", "check", "err:E108",
            """g() uint: 7
f(a, b = g()) uint: a + b
main(): _ = f(1)
""",
            selfhost_strict=True,
        ),
        Case(
            "w90_default_param_missing_req_e111", "cap", "check", "err:E111",
            """f(a, b = 2, c = 3) uint: a + b + c
main():
 _ = f(c=1)
 _ = f()
""",
            min_count=2, selfhost_strict=True,
        ),
        Case(
            "w91_default_param_named_e121", "cap", "check", "err:E121",
            """f(a, b = 2, c = 3) uint: a + b + c
main():
 _ = f(1, b=2, b=3)
 _ = f(1, z=4)
""",
            min_count=2, selfhost_strict=True,
        ),
        Case(
            "w92_borrow_sibling_after_join", "temporal", "run", "pass",
            """import std/str
struct S: a,b str.Buf
S.close() uses alloc { a.close(); b.close() }
f(flag bool) uses alloc:
 use x=S{str.repeat("x",1) str.buf_new()}
 use y=S{str.buf_new() str.repeat("y",1)}
 s=x.a.as_str()
 if flag: s=y.b.as_str()
 x.b.push("1")
 y.a.push("2")
 assert(s==(if flag: "y" else: "x"))
main() uses alloc { f(false); f(true) }
""",
            profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w93_borrow_mixed_fields", "temporal", "check", "err:E130",
            """import std/str
struct S: a,b str.Buf
S.close() uses alloc { a.close(); b.close() }
f(flag bool) uint uses alloc:
 use x=S{str.buf_new() str.buf_new()}
 s=x.a.as_str()
 if flag: s=x.b.as_str()
 x.b.push("1")
 s.len
""",
            selfhost_strict=True,
        ),
        Case(
            "w94_borrow_defer_same_field", "temporal", "check", "err:E130",
            """import std/vec
struct S: a,b vec.Vec<uint>
S.close() uses alloc { a.close(); b.close() }
f() uses alloc:
 use x=S{vec.new<uint>() vec.new<uint>()}
 s=x.a[..]
 defer assert(s.len==0)
 x.a.push(1)
""",
            selfhost_strict=True,
        ),
        Case(
            "w95_owner_move_view", "temporal", "check", "err:E130",
            """import std/str
struct S: a,b str.Buf
S.close() uses alloc { a.close(); b.close() }
drop(x S) uses alloc: x.close()
local() byte uses alloc:
 x=S{str.repeat("a",1) str.buf_new()}
 v=x.a.as_str()
 t=v
 y S=x
 use z=y
 z.a.reserve(4096)
 t[0]
by_value() byte uses alloc:
 x=S{str.repeat("b",1) str.buf_new()}
 v=x.a.as_str()
 drop(x)
 v[0]
""",
            min_count=2, selfhost_strict=True,
        ),
        Case(
            "w96_branch_view_cleanup", "temporal", "check", "err:E130",
            """import std/str
branch(flag bool) byte uses alloc:
 s=if flag {use x=str.repeat("a",1); x.as_str()} else: "b"
 s[0]
arm(n uint) byte uses alloc:
 s=match n {1 {x=str.repeat("a",1); defer x.close(); x.as_str()} _: "b"}
 s[0]
loop_exit() byte uses alloc:
 s="b"
 for i..2 {use x=str.repeat("a",1); s=x.as_str(); break}
 s[0]
branch_alias(flag bool) byte uses alloc:
 use x=str.repeat("a",1)
 s=if flag {t=x.as_str(); t} else: "b"
 x.reserve(4096)
 s[0]
""",
            min_count=4, selfhost_strict=True,
        ),
        Case(
            "w97_borrow_and_move_call", "temporal", "check", "err:E132",
            """import std/str
take(x str.Buf,s str) byte uses alloc { x.close(); s[0] }
first() byte uses alloc:
 x=str.repeat("a",1)
 s=x.as_str()
 take(s=s,x=x)
last() byte uses alloc:
 x=str.repeat("b",1)
 s=x.as_str()
 take(x,s)
""",
            min_count=2, allow_extra=("E130",), selfhost_strict=True,
        ),
        Case(
            "w98_owner_move_live_view", "temporal", "check", "pass",
            """import std/str
struct S: a,b str.Buf
S.close() uses alloc { a.close(); b.close() }
take(n uint,c byte,x S) byte uses alloc { x.close(); assert(n==1); c }
f(flag bool) byte uses alloc:
 x=S{str.repeat("a",1) str.buf_new()}
 v=x.a.as_str()
 t=v
 y S=x
 z=y
 z.b.push("b")
 s=if flag {defer z.b.reserve(4096); t} else: "b"
 take(s.len,s[0],z)
""",
            selfhost_strict=True,
        ),
        Case(
            "w99_vec_extract_view", "temporal", "check", "err:E130",
            """import std/str
import std/vec
owned() byte uses alloc:
 use v=vec.new<str.Buf>()
 v.push(str.repeat("a",1))
 p=&v
 x=p.swap_remove(0)
 s=x.as_str()
 y=x
 y.close()
 s[0]
borrowed() byte uses alloc:
 use x=str.repeat("a",1)
 use v=vec.new<str>()
 v.push(x.as_str())
 p=&v
 s=p.pop() ?? "b"
 x.reserve(4096)
 s[0]
""",
            min_count=2, selfhost_strict=True,
        ),
        Case(
            "w100_nested_cleanup_results", "temporal", "check", "err:E130",
            '''import std/str
both(a,b *str.Buf,flag bool) str uses alloc:
 defer:
  t=if flag {defer {a.reserve(32); b.reserve(32)}; b.as_str()} else: ""
  _=t.len
 a.as_str()
''',
            min_count=2, selfhost_strict=True,
        ),
        Case(
            "w100_deep_cleanup", "temporal", "check", "err:E130",
            "import std/str\nf(a *str.Buf) str uses alloc:\n " + "defer {" * 24 + "a.reserve(32)" + "}" * 24 + "\n a.as_str()\n",
            selfhost_strict=True,
        ),
        Case(
            "w100_deep_cleanup_sibling", "temporal", "check", "pass",
            "import std/str\nf(a,b *str.Buf) str uses alloc:\n " + "defer {" * 24 + "b.reserve(32)" + "}" * 24 + "\n a.as_str()\n",
            selfhost_strict=True,
        ),
        Case(
            "w100_no_defer_exits", "cap", "check", "err:E116",
            '''err() uint!bad: fail bad
f() uint!bad {defer fail bad; 1}
g(ok bool) uint!bad {defer ok else bad; 2}
h() uint!bad {defer _=err()?; 3}
i(x ?uint) ?uint {defer _=x?; 4}
mix() uint!bad|other {if false: fail bad; fail other}
j() uint!other {defer _=mix() catch {bad: 0}?; 5}
''',
            min_count=5, selfhost_strict=True,
        ),
        Case(
            "w100_handle_inside_defer", "cap", "check", "pass",
            '''err() uint!bad: fail bad
f(x ?uint):
 defer {_=err() catch {bad: 0}; _=x ?? 0}
''',
            selfhost_strict=True,
        ),
        Case(
            "w101_guard_lifetime", "temporal", "check", "err:E130",
            """import std/par
import std/sync
read() uint uses alloc sync:
 v=par.locked(1)
 g=v.lock()
 v.close()
 g.get()
manual() uses alloc sync:
 v=par.locked(1)
 g=v.lock()
 v.close()
 g.close()
automatic() uses alloc sync:
 v=par.locked(1)
 use g=v.lock()
 v.close()
deferred() uses alloc sync:
 v=sync.mutex()
 g=v.guard()
 defer g.close()
 v.close()
moved() uses alloc sync:
 v=par.locked(1)
 use g=v.lock()
 w=v
 w.close()
""",
            min_count=5, selfhost_strict=True,
        ),
        Case(
            "w101_shared_guard_lifetime", "temporal", "check", "err:E130",
            """import std/sync
import std/par
read_lock() uses alloc sync:
 v=sync.rwlock()
 use g=v.rguard()
 v.close()
permit() uses alloc sync:
 v=sync.semaphore(2)
 use g=v.guard()
 v.close()
last() uses alloc sync panic:
 v=par.shared_lock(1)
 use g=v.lock()
 _=v.take_last()
""",
            min_count=3, selfhost_strict=True,
        ),
        Case(
            "w101_custom_cleanup", "temporal", "check", "err:E130",
            """import std/str
import std/io
struct Reader: data str
Reader.close() uses io: io.print(data)
f(b *str.Buf) uses alloc io:
 use r=Reader{b.as_str()}
 b.reserve(4096)
""",
            selfhost_strict=True,
        ),
        Case(
            "w101_guard_valid", "temporal", "check", "pass",
            """import std/par
import std/sync
import std/str
import std/vec
f(ok bool) uses alloc sync:
 v=par.locked(1)
 defer v.close()
 if ok {use g=v.lock(); g.set(3)}
 g=v.lock()
 _=g.get()
 g.close()
 v.set(4)
 use rw=sync.rwlock()
 if ok {use a=rw.rguard(); use b=rw.rguard()}
 use sem=sync.semaphore(2)
 if ok {use p=sem.guard(); _=sem.try_acquire()}
 use xs=vec.new<str>()
 b=str.repeat("x",1)
 xs.push(b.as_str())
 b.close()
""",
            selfhost_strict=True,
        ),
        Case(
            "w102_drop_effect_forward", "cap", "check", "pass",
            """struct Hook: n uint
Hook.close() uses io: print_u(n)
relay<T>(x *T): discard(x)
discard<T>(x *T): drop_val(x)
f(x *Hook) uses io: relay(x)
pure(x *uint): relay(x)
""",
            selfhost_strict=True,
        ),
        Case(
            "w102_drop_effect_overlap", "cap", "check", "err:E105",
            """struct Hook: n uint
Hook.close() uses io: print_u(n)
wrong<T>(x *T) { print_u(9); drop_val(x) }
g(x *Hook) uses io: wrong(x)
""",
            must_contain=("wrong", "io"), selfhost_strict=True,
        ),
        Case(
            "w102_drop_effect_follows_call", "cap", "check", "err:E105",
            """struct Hook: n uint
Hook.close() uses io: print_u(n)
bad(x *Hook): relay(x)
relay<T>(x *T): discard(x)
discard<T>(x *T): drop_val(x)
""",
            must_contain=("function 'bad'", "io"), selfhost_strict=True,
        ),
        Case(
            "w102_chan_drop_effect", "cap", "check", "err:E105",
            """import std/sync
struct Hook: n uint
Hook.close() uses mem: _=n
bad(q *sync.Chan<Hook>) uses alloc sync: q.close()
""",
            must_contain=("function 'bad'", "mem"), selfhost_strict=True,
        ),
        Case(
            "w103_optional_guard", "temporal", "run", "pass",
            """import std/str
pick(o ?uint) uint!bad { x=o else bad; x+7 }
pair(p ?(uint,uint)) uint { a,b=p else return 3; a*b }
one(n *uint) ?uint { *n+=1; 0 }
tick(n *uint,o ?uint) { defer *n+=10; x=o else return; *n+=x }
size(o ?str.Buf) uint uses alloc { use b=o else return 9; b.len }
main() uses alloc panic:
 n=0
 v uint=one(&n) else return trap()
 assert(v==0&&n==1)
 tick(&n,none); tick(&n,2)
 assert(n==23&&pair(none)==3&&pair((3,4))==12)
 a=pick(0) catch {bad: 1}
 b=pick(none) catch {bad: 1}
 assert(a==7&&b==1&&size(none)==9&&size(str.buf_new())==0)
 r=0; s="az"
 for i..3:
  x=s?[i] else continue
  r+=x as uint
 for i..3:
  y=s?[i] else break
  r-=y as uint
 assert(r==0)
""",
            profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w103_guard_move", "temporal", "check", "err:E123",
            """import std/str
f(o ?str.Buf) uses alloc { use b=o else return; use c=o else return }
""", selfhost_strict=True,
        ),
        Case(
            "w103_guard_view", "temporal", "check", "err:E130",
            """import std/str
get(s str) ?str: s
f() uses alloc:
 use b=str.buf_new()
 v=get(b.as_str()) else return
 b.push("a")
 _=v.len
""", selfhost_strict=True,
        ),
        Case(
            "w103_guard_type", "cap", "check", "err:E116",
            "f(n uint) uint { x=n else return 1; x }\n",
            must_contain=("requires an optional",), selfhost_strict=True,
        ),
        Case(
            "w103_condition_types", "cap", "check", "err:E116",
            """a(n uint) { if n: return }
b(n uint) { while n: break }
c(n uint) { n else return }
d(s str) { for b in s if 2: _=b }
e(s str) { if v=s: _=v }
f(x bool) { if x: return elif 1: return }
""", min_count=6, selfhost_strict=True,
        ),
        Case(
            "w103_contract_types", "cap", "check", "err:E116",
            """f(x uint) uint uses panic req x ens ret: x
g() uses panic { for i..3 inv i: _=i }
""", min_count=3, selfhost_strict=True,
        ),
        *[
            Case("w117_index_" + name, "temporal", "check", expected,
                 """import std/vec
import std/str
struct Row: text str, n uint
struct Table: rows vec.Vec<Row>, buf str.Buf
Table.close() uses alloc { rows.close(); buf.close() }
grow(t *Table) uint uses alloc { t.buf.reserve(4096); 1 }
read(t const *Table) uint: t.rows.len
expand(data *str.Buf) uses alloc: data.reserve(4096)
forward(t *Table) uses alloc: expand(&t.buf)
borrow(t *Table) str uses panic: t.rows[0].text
take(s str,n uint): _=s.len+n
inspect(t *Table) uses alloc panic:
 """ + body + "\n", selfhost_strict=True)
            for name, expected, body in (
                ("inline", "err:E130", "s=t.rows[0].text; t.close(); _=s.len"),
                ("copy", "err:E130", "r=t.rows[0]; t.close(); _=r.text.len"),
                ("store", "err:E130", "use v=vec.new<Row>(); v.push(Row{t.rows[0].text 1}); t.close(); _=v[0].text.len"),
                ("alias", "err:E130", "p=t; s=t.rows[0].text; p.close(); _=s.len"),
                ("mutate", "err:E130", "s=t.rows[0].text; t.buf.reserve(4096); _=s.len"),
                ("wrapper", "err:E130", "s=borrow(t); forward(t); _=s.len"),
                ("buffer_alias", "err:E130", "s=t.rows[0].text; b=&t.buf; expand(b); _=s.len"),
                ("row_growth", "pass", "s=t.rows[0].text; t.rows.reserve(4096); _=s.len"),
                ("arg", "err:E132", "take(t.rows[0].text,grow(t))"),
                ("nested", "err:E132", "r=t.rows[0]; use v=vec.new<Row>(); v.push(Row{r.text grow(t)})"),
                ("pure", "pass", "take(t.rows[0].text,read(t))"),
                ("scalar", "pass", "n=t.rows[0].n; t.close(); _=n"),
                ("dead", "pass", "use v=vec.new<Row>(); v.push(t.rows[0]); t.close()"),
                ("independent", "pass", 'v=vec.new<str>(); v.push("ok"); s=v[0]; v.close(); _=s.len'),
            )
        ],
        *[
            Case("w117_marks_" + name, "temporal", "check", expected,
                 """import std/vec
struct Diag: fix_arg str
struct Ctx: diags vec.Vec<Diag>
struct Insert: pos, kind uint, text str
Ctx.close() uses alloc: diags.close()
f(ctx """ + ptr + """*Ctx, marks *vec.Vec<Insert>) uses alloc panic:
 for i..ctx.diags.len:
  d=ctx.diags[i]
  marks.push(Insert{i 0 d.fix_arg})
 """ + tail + "\n", selfhost_strict=True)
            for name, ptr, expected, tail in (
                ("independent", "const ", "pass", "_=marks[0].text.len"),
                ("closed", "", "err:E130", "ctx.close(); _=marks[0].text.len"),
            )
        ],
        Case(
            "w117_implicit_backing", "temporal", "check", "err:E130",
            """import std/vec
import std/str
struct Table: rows vec.Vec<str>, data str.Buf
Table.expand() uses alloc: data.reserve(4096)
Table.inspect() uses alloc panic:
 s=rows[0]
 expand()
 _=s.len
""", selfhost_strict=True,
        ),
        Case(
            "w117_index_defer", "temporal", "check", "err:E130",
            """import std/vec
struct Row: text str
struct Table: rows vec.Vec<Row>
Table.close() uses alloc: rows.close()
read(t *Table) str uses alloc panic:
 r=t.rows[0]
 defer t.close()
 r.text
""", selfhost_strict=True,
        ),
        Case(
            "w117_index_bytes", "temporal", "check", "err:E130",
            """import std/vec
struct Table: rows vec.Vec<str>, bytes vec.Vec<byte>
inspect(t *Table) uses alloc panic:
 s=t.rows[0]
 t.bytes.reserve(4096)
 _=s.len
""", selfhost_strict=True,
        ),
        Case(
            "w111_vec_scalar_write", "temporal", "run", "pass",
            """import std/vec
struct Row: flags uint, ready bool
struct Table: rows vec.Vec<Row>
struct Cursor: table *Table, seen uint
read(c *Cursor,i uint) bool uses panic:
 r=&c.table.rows[i]
 c.seen|=r.flags
 _=c.seen
 r.ready
main() uses alloc panic:
 t=Table{vec.new<Row>()}
 defer t.rows.close()
 t.rows.push(Row{7 true})
 c=Cursor{&t 0}
 assert(read(&c,0))
 assert(c.seen==7)
""", selfhost_strict=True,
        ),
        *[
            Case("w111_vec_" + name, "temporal", "check", "err:E130",
                 """import std/vec
struct Row: flags uint, ready bool
struct Table: rows vec.Vec<Row>
struct Cursor: table *Table, seen uint
struct Holder: cur *Cursor
inspect(c *Cursor,other *Cursor,i uint,cond bool) bool uses alloc panic:
 r=&c.table.rows[i]
 """ + body + "\n r.ready\n", selfhost_strict=True)
            for name, body in (
                ("same", "c.table.rows[i].flags|=1"),
                ("reserve", "c.seen|=1; c.table.rows.reserve(32)"),
                ("rebind", "p=c; c.seen|=1; c=other; _=p.seen"),
                ("alias", "p=c; p.table.rows.reserve(32); c.seen|=1"),
                ("join", "c.seen|=1; if cond { r=(&c.table.rows[i]) as *Row }; p=c; p.table.rows.reserve(32)"),
                ("loop", "c.seen|=1; for j..2 { p=c; p.table.rows.reserve(32) }"),
                ("container", "use v=vec.new<Holder>(); v.push(Holder{c}); v[0].cur.table.rows.reserve(32); c.seen|=1"),
                ("temporary", "c.seen|=1; (if cond: c else: c).table.rows.reserve(32)"),
            )
        ],
        *[
            Case("w111_vec_defer_" + name, "temporal", "check", "err:E130",
                 """import std/vec
struct Row: n uint
struct Table: rows vec.Vec<Row>
struct Holder: p *Table
get(t *Table,i uint) *Row uses alloc panic:
 defer """ + cleanup + "\n &t.rows[i]\n", selfhost_strict=True)
            for name, cleanup in (
                ("temporary", "(if i==0: t else: t).rows.reserve(32)"),
                ("container", "{ use v=vec.new<Holder>(); v.push(Holder{t}); v[0].p.rows.reserve(32) }"),
            )
        ],
        Case(
            "w111_vec_high_param", "temporal", "check", "err:E130",
            "import std/vec\nstruct Row: n uint\nstruct Table: rows vec.Vec<Row>, seen uint\ninspect("
            + "".join(f"a{i} uint," for i in range(64))
            + """t *Table) uint uses alloc panic:
 r=&t.rows[0]
 t.seen|=1
 t.rows.reserve(32)
 r.n
""", selfhost_strict=True,
        ),
        *[
            Case("w108_record_" + name, "temporal", "check", expected,
                 """import std/str
import std/vec
struct Record: key str, views vec.Vec<str>, buf str.Buf
Record.close() uses alloc { views.close(); buf.close(); key="" }
f(cond bool) uses alloc:
 use b=str.buf_new()
 use key=b.as_str()
 """ + body + "\n", selfhost_strict=True)
            for name, expected, body in (
                ("local", "pass", "v=vec.new<str>(); use r=Record{key v str.buf_new()}; r.views.push(key); _=key.len; b.reserve(4096)"),
                ("named", "pass", "use r=Record{buf=str.buf_new() views=vec.new<str>() key=key}; r.buf.push(key)"),
                ("branch", "pass", "use r=Record{key vec.new<str>() str.buf_new()}; if cond: r.views.push(key) else: r.views.push(key)"),
                ("same", "err:E132", 'v=vec.new<str>(); v.push(key); use r=Record{"" v str.buf_new()}; r.views.push(key)'),
                ("alias", "err:E132", "use r=Record{key vec.new<str>() str.buf_new()}; p=&r; p.views.push(key)"),
                ("move", "err:E132", "r=Record{key vec.new<str>() str.buf_new()}; use q=r; q.views.push(key)"),
                ("join", "err:E132", "use r=Record{key vec.new<str>() str.buf_new()}; if cond { r.views.push(key) }; r.views.push(key)"),
                ("loop", "err:E132", "use r=Record{key vec.new<str>() str.buf_new()}; for i..2: r.views.push(key)"),
                ("view", "err:E130", "use r=Record{key vec.new<str>() str.buf_new()}; x=r.buf.as_str(); r.buf.push(key); _=x.len"),
                ("owner", "err:E130", "use r=Record{key vec.new<str>() str.buf_new()}; r.views.push(key); b.reserve(4096); _=r.key.len"),
            )
        ],
        Case(
            "w104_borrow_independent_cleanup", "temporal", "check", "pass",
            """import std/str
import std/vec
struct Record: key str, views vec.Vec<str>, buf str.Buf
Record.close() uses alloc { views.close(); buf.close(); key="" }
f() uses alloc:
 use b=str.buf_new()
 use key=b.as_str()
 v=vec.new<str>(); v.push(key)
 use r=Record{"" v str.buf_new()}
 b.reserve(4096)
""", selfhost_strict=True,
        ),
        Case(
            "w104_borrow_contract_read", "temporal", "check", "err:E130",
            """import std/str
struct Record: key str, buf str.Buf
Record.close() uses alloc panic req key[0]=='a': buf.close()
f() uses alloc panic:
 use b=str.buf_new()
 b.push("a")
 use r=Record{b.as_str() str.buf_new()}
 b.reserve(4096)
""", selfhost_strict=True,
        ),
        Case(
            "w104_use_const", "cap", "check", "err:E114",
            "import std/str\nf(x const *str.Buf) uses alloc: use v=x\n",
            selfhost_strict=True,
        ),
        Case(
            "w104_fallible_cleanup", "cap", "check", "err:E116",
            """struct Hook: n uint
Hook.close()!bad: fail bad
f(): use h=Hook{}
g() { h=Hook{}; drop_val(&h) }
""", min_count=2, must_contain=("infallible",), selfhost_strict=True,
        ),
        Case(
            "w104_enum_cleanup_stack", "arith", "check", "err:E136",
            """enum Phase: red blue
Phase.close() { a byte[2048]; a[0]=1; assert(a[0]==1) }
main(): use c=Phase.blue
""", check_flags=("--stack-limit", "800"), must_contain=("Phase.close",), selfhost_strict=True,
        ),
        Case(
            "w105_match_unknown", "cap", "check", "err:E107",
            """enum E: Red, Green
enum F: Red
const ALT=1
a(x E) uint: match x { .Reed: 1, _: 2 }
b(x E) uint: match x { F.Red: 1, _: 2 }
c(x E) uint: match x { Missing.Red: 1, _: 2 }
d(x E) uint: match x { E.Red | E.green: 1, _: 2 }
e(x E) uint: match x { .ALT: 1, _: 2 }
f(x E) bool: false && (match x { .Reed: true, _: false })
g(x E) uint: match x { _: 0, Unknown: 1 }
h(x **E) uint: match x { E.Red: 1, _: 2 }
""", min_count=8, selfhost_strict=True,
        ),
        Case(
            "w105_match_arity", "cap", "check", "err:E111",
            """enum E: Pair(a,b uint), End
a(x E) uint: match x { .Pair(a): a, _: 0 }
b(x E) uint: match x { E.Pair(a,b,c): c, _: 0 }
c(x E) uint: match x { End(_): 1, _: 0 }
""", min_count=3, selfhost_strict=True,
        ),
        Case(
            "w105_match_constants", "cap", "check", "err:E116",
            """enum E: Red, Green
enum F: Red
enum V: Pair(uint), End
const ALT=F.Red
const ZERO=0
a(x E) uint: match x { ALT: 1, _: 0 }
b(x V) uint: match x { ZERO: 1, _: 0 }
c(x V) uint: match x { 0: 1, _: 0 }
""", min_count=3, selfhost_strict=True,
        ),
        Case(
            "w105_match_qualification", "cap", "check", "err:E116",
            """import helper
enum E: Red, Green
f(x E,p *uint) *uint: match x { helper.Red: p, E.Green: p }
""", extra_files=(("helper.qq", "Red=0\n"),),
            must_contain=("non-exhaustive",), selfhost_strict=True,
        ),
        Case(
            "w105_match_exhaustive", "cap", "check", "pass",
            """enum E: Red, Green
enum Option<T>: Some(T), Empty
f(x *E,p *uint) *uint: match x { E.Red | E.Green: p }
g(x *Option<uint>,p *uint) *uint: match x { Option.Some(_): p, Option.Empty: p }
h(x E): match x { E.Red: _=0 }
""", selfhost_strict=True,
        ),
        Case(
            "w105_match_values", "cap", "run", "pass",
            """import helper as h
enum E: Red, Green
enum Option<T>: Some(T), Empty
enum Pair: Two(a,b uint), None
const ALT=E.Green
value(x Option<uint>) uint: match x { Option.Some(v): v, Option.Empty: 0 }
sum(x *Pair) uint: match x { Pair.Two(a,b): a+b, _: 0 }
partial(x E) uint: match x { E.Green: 2 }
named(x E) bool: match x { ALT: true, _: false }
qualified(x E) bool: match x { h.Red: true, _: false }
main():
 p=Pair.Two(12,30)
 assert(sum(&p)==42 && value(Option<uint>.Some(7))==7)
 assert(partial(E.Red)==0 && partial(E.Green)==2)
 assert(named(E.Green) && !named(E.Red))
 assert(qualified(E.Green) && !qualified(E.Red))
""", extra_files=(("helper.qq", "Red=1\n"),),
            profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w105_match_stack", "arith", "check", "err:E136",
            """struct B: d byte[4096]
enum E: A(B), N
main(e *E): match e { E.A(x): _=x.d[0], E.N: _=0 }
""", check_flags=("--stack-limit", "2048"), selfhost_strict=True,
        ),
        Case(
            "w105_match_alias", "temporal", "check", "err:E122",
            """enum E: P(**uint), N
f(e *E):
 x=1
 match e { E.P(p): *p=&x, E.N: _=0 }
""", selfhost_strict=True,
        ),
        Case(
            "w105_match_move", "temporal", "check", "err:E123",
            """import std/str
enum E: B(str.Buf), N
f(e E) uses alloc:
 match e { E.B(b): b.close(), E.N: return }
 _=e
""", selfhost_strict=True,
        ),
        Case(
            "w105_match_view", "temporal", "check", "err:E130",
            """import std/str
enum E: S(str), N
mutate() byte uses alloc:
 use b=str.repeat("a",1)
 e=E.S(b.as_str())
 s=match e { E.S(v): v, E.N: "x" }
 b.reserve(4096)
 s[0]
release() byte uses alloc:
 b=str.repeat("b",1)
 e=E.S(b.as_str())
 s=match &e { E.S(v): v, E.N: "x" }
 b.close()
 s[0]
""", min_count=2, selfhost_strict=True,
        ),
        *[
            Case("w125_copy_" + name, "temporal", "check", "pass",
                 """import std/vec
import std/str
struct Row: n uint
struct Config: rows vec.Vec<Row>
struct Client: n uint, buf str.Buf
Client.close() uses alloc: buf.close()
Client.send(c *Config) uses alloc { c.rows.reserve(16); buf.push("ok") }
open(c *Config) Client uses alloc panic:
 """ + body + """
 Client{n str.buf_new()}
f() uses alloc panic:
 c=Config{vec.new<Row>()}
 use client=open(&c)
 client.send(&c)
 c.rows.close()
""", selfhost_strict=True)
            for name, body in (
                ("record", "n=0; for i..c.rows.len { r=c.rows[i]; n=r.n }"),
                ("field", "r=&c.rows[0]; n=r.n"),
                ("deref", "p=&c.rows[0].n; n=*p"),
            )
        ],
        *[
            Case("w125_keep_" + name, "temporal", "check", "err:E130",
                 """import std/vec
struct Row: n uint, nums uint[2]
struct Config: rows vec.Vec<Row>
Row.view() *uint: &n
get(c *Config) """ + ty + " uses panic: " + value + """
f() uses alloc panic:
 c=Config{vec.new<Row>()}
 v=get(&c)
 c.rows.reserve(4096)
 _=""" + read + "\n c.rows.close()\n", selfhost_strict=True)
            for name, ty, value, read in (
                ("address", "*Row", "&c.rows[0]", "v.n"),
                ("member", "*uint", "&c.rows[0].n", "*v"),
                ("slice", "[]uint", "c.rows[0].nums[..]", "v.len"),
                ("receiver", "*uint", "c.rows[0].view()", "*v"),
            )
        ],
        *[
            Case("w125_flow_" + name, "temporal", "check", expected,
                 """import std/vec
import std/str
struct Config: rows vec.Vec<""" + ty + ">, data " + ty + """
struct Client: value """ + ty + """, buf str.Buf
Client.send(c *Config) uses alloc: c.rows.reserve(4096)
Config.open() Client uses alloc:
 """ + body + """
f(c Config) uses alloc:
 v=c.open()
 v.send(&c)
""", selfhost_strict=True)
            for name, ty, expected, body in (
                ("iter_number", "uint", "pass", "x=0; for n in rows { x=n }; Client{x str.buf_new()}"),
                ("iter_view", "str", "err:E132", 'x=""; for n in rows { x=n }; Client{x str.buf_new()}'),
                ("literal_number", "uint", "pass", "Client{data str.buf_new()}"),
                ("literal_view", "str", "err:E132", "Client{data str.buf_new()}"),
            )
        ],
        Case(
            "w125_nested_pointer", "temporal", "check", "err:E130",
            """import std/vec
struct Child: p *uint
struct Row: child Child
struct Config: rows vec.Vec<Row>
get(c *Config) *uint uses panic: c.rows[0].child.p
f() uses alloc panic:
 c=Config{vec.new<Row>()}
 p=get(&c)
 c.rows.close()
 _=*p
""", selfhost_strict=True,
        ),
        Case(
            "w125_index_effect", "temporal", "check", "err:E123",
            """import std/vec
import std/str
struct Row: n uint
struct Config: rows vec.Vec<Row>
finish(b *str.Buf) uint uses alloc { b.close(); 0 }
get(c *Config,b *str.Buf) uint uses alloc panic: c.rows[finish(b)].n
f(c *Config) uses alloc panic:
 b=str.buf_new()
 _=get(c,&b)
 _=b.len
""", selfhost_strict=True,
        ),
        Case(
            "w122_deep_field_escape", "temporal", "check", "err:E122",
            deep_types + f"""struct S70: value *uint
f(x *S0):
 a=1
 {deep_field}=&a
""", selfhost_strict=True,
        ),
        Case(
            "w122_deep_double_close", "temporal", "check", "err:E123",
            "import std/vec\n" + deep_types + f"""struct S70: value vec.Vec<uint>[16]
f(x S0) uses alloc:
 {deep_field}[13].close()
 {deep_field}[13].close()
""", must_contain=("double-close", ".value[13]"), selfhost_strict=True,
        ),
        Case(
            "w122_deep_borrow_invalidation", "temporal", "check", "err:E130",
            "import std/vec\n" + deep_types + f"""struct S70: value vec.Vec<uint>
f(x *S0) uint uses alloc:
 s={deep_field}.as_slice()
 {deep_field}.push(3)
 s.len
""", selfhost_strict=True,
        ),
        Case(
            "w122_deep_arena_replacement", "temporal", "check", "err:E130",
            """struct Pool: buf *byte
Pool.take() []byte uses alloc: trust arena { buf[0..2] }
""" + deep_types + f"""struct S70: value Pool
f(x *S0,y S0) uint uses alloc:
 s={deep_field}.take()
 *x=y
 s.len
""", selfhost_strict=True,
        ),
        Case(
            "w122_deep_mutable_alias", "temporal", "check", "err:E132",
            deep_types + f"""struct S70: value uint
put(a *uint,b *uint): *a=*b
f(x S0): put(&{deep_field}, &{deep_field})
""", selfhost_strict=True,
        ),
        Case(
            "w122_deep_indices", "temporal", "check", "pass",
            "import std/vec\n" + deep_types + f"""struct S70: value vec.Vec<uint>[16]
f(x S0) uses alloc:
 {deep_field}[13].close()
 {deep_field}[1].close()
""", selfhost_strict=True,
        ),
        *[
            Case("w127_iter_" + name, "temporal", "check", expected,
                 """import std/vec
struct Hdr: bad bool, name str
f(b bool) """ + ty + """ uses alloc panic:
 use th=vec.new<Hdr>()
 th.push(Hdr{b "ok"})
 """ + body + "\n " + tail + "\n", selfhost_strict=True)
            for name, ty, expected, body, tail in (
                ("return", "bool", "pass", "for h in th: if h.bad: return false", "true"),
                ("nested", "bool", "pass",
                 "for h in th { use z=vec.new<Hdr>(); z.push(h); for x in z: if x.bad: return false }", "true"),
                ("fail", "bool!bad", "pass", "for h in th: if h.bad: fail bad", "true"),
                ("defer", "bool", "pass", "for h in th { defer { _=h.name }; if h.bad: return false }", "true"),
                ("mutation", "bool", "err:E130",
                 "for h in th { if h.bad: return false\n  if b: th.reserve(256) }", "true"),
                ("continue", "bool", "err:E130", "for h in th { defer th.reserve(256); continue }", "true"),
                ("view", "str", "err:E130", "for h in th: if h.bad: return h.name", '""'),
                ("address", "*Hdr", "err:E122", "for h in th: if h.bad: return &th[0]", "&th[0]"),
            )
        ],
        Case(
            "w124_pointer_reservation", "temporal", "run", "pass",
            """struct Counter: value uint
struct Box: slot Counter, seq uint
struct Record: state Box
Counter.put(v uint): value=v
next(r *Record) uint { r.state.seq++; r.state.seq }
assign(r *Record): r.state.slot.put(next(r))
bump(p *uint) uint { *p+=1; *p }
take(p *uint,n uint): *p+=n
two(p *uint): take(p,bump(p))
read(b *Box,n,key uint) uint uses mem { if n==0 { b.seq=7 }; b.seq+key }
write(b *Box,n,key,v uint) uses mem: b.slot.value=100*b.seq+n+key+v
call(b *Box,a,c uint,t *Counter) uses mem: write(b,key=t.value,v=read(b,key=t.value,n=c),n=a)
main() uses mem panic:
 r=Record{}
 assign(&r)
 assert(r.state.slot.value==1 && r.state.seq==1)
 x=3
 two(&x)
 assert(x==8)
 b=Box{}
 t=Counter{value=5}
 call(&b,1,0,&t)
 assert(b.slot.value==718 && b.seq==7)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w124_method_reservation", "temporal", "run", "pass",
            """import std/vec
struct Box: ids vec.Vec<uint>, seq uint
next(b *Box) uint { b.seq++; b.seq }
Box.issue() uint { seq+=1; seq }
push(b *Box) uses alloc { b.ids.push(next(b)); b.ids.push(b.issue()) }
main() uses alloc panic:
 b=Box{ids=vec.new<uint>()}
 push(&b)
 assert(b.ids.len==2 && b.ids[0]==1 && b.ids[1]==2)
 b.ids.close()
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w124_call_activation", "temporal", "check", "err:E132",
            """bump(p *uint) uint { *p+=1; *p }
take(p *uint,n uint): *p+=n
pair(p *uint,n uint,q *uint): *p=*q+n
callback(p *uint,f fn(*uint) uint): take(p,f(p))
indirect(p *uint,f fn(*uint,uint)): f(p,bump(p))
reverse(p *uint): take(n=bump(p),p=p)
overlap(p *uint): pair(p,bump(p),p)
temporary() { x=1; p=&x; take(p,bump(p)) }
""", min_count=5, selfhost_strict=True,
        ),
        Case(
            "w124_projection_hazards", "temporal", "check", "err:E132",
            """import std/vec
struct Box: ids vec.Vec<uint>, seq uint
struct Record: box Box, other *Box
Box.put(n uint): seq=n
next(r *Record) uint { r.box.seq++; r.box.seq }
wipe(r *Record) uint uses alloc { r.box.ids.close(); 0 }
replace(r *Record) uint { r.box=Box{}; 1 }
shrink(r *Record) uint { r.box.ids.truncate(0); 0 }
pointer(r *Record): r.other.put(next(r))
close(r *Record) uses alloc: r.box.ids.push(wipe(r))
swap(r *Record) uses alloc: r.box.ids.push(replace(r))
resize(r *Record) uses alloc: r.box.ids.push(shrink(r))
""", min_count=4, selfhost_strict=True,
        ),
        Case(
            "w124_escaped_argument", "temporal", "check", "err:E132",
            """import std/vec
struct Box: ids vec.Vec<uint>, seq uint
Box.close() uses alloc: ids.close()
put(b *Box,v uint): b.seq=v
read(b *Box,p *uint): b.seq=*p
get(b *Box) *uint { b.seq++; &b.seq }
steal(b *Box) uint uses alloc { use owned=b; owned.seq }
retained(b *Box): read(b,get(b))
consume(b *Box) uses alloc: put(b,steal(b))
""", min_count=2, selfhost_strict=True,
        ),
        Case(
            "w128_implicit_index_assignment", "temporal", "check", "err:E132",
            """import std/vec
struct Box: data vec.Vec<uint>
Box.add() uint uses alloc { data.push(1); 2 }
Box.clear() uint uses alloc { data.close(); 0 }
Box.write() uses alloc: data[0]=add()
Box.update() uses alloc: data[0]+=clear()
""", min_count=2, selfhost_strict=True,
        ),
        Case(
            "w128_implicit_mutation", "temporal", "check", "err:E130",
            """import std/vec
struct Box: data vec.Vec<uint>
Box.add() uses alloc: data.push(1)
Box.run() uint uses alloc { p=&data[0]; add(); *p }
Box.loop() uses alloc { for item in data { add() } }
Box.slice() uint uses alloc { s=data.as_slice(); add(); s[0] }
""", min_count=3, selfhost_strict=True,
        ),
        Case(
            "w128_implicit_return", "temporal", "check", "err:E130",
            """import std/vec
struct Box: data vec.Vec<uint>
Box.first() *uint: &data[0]
Box.forward() *uint: first()
Box.add() uses alloc: data.push(1)
Box.run() uint uses alloc { p=forward(); add(); *p }
Box.cleanup() uint uses alloc { p=first(); data.close(); *p }
""", min_count=2, selfhost_strict=True,
        ),
        Case(
            "w128_implicit_read", "temporal", "check", "pass",
            """import std/vec
struct Box: data vec.Vec<uint>
Box.first() *uint: &data[0]
Box.count() uint: data.len
Box.add() uses alloc: data.push(1)
Box.run() uint uses alloc { add(); data[0]=count(); p=first(); _=count(); *p }
""", selfhost_strict=True,
        ),
        Case(
            "w128_type_prefixes", "temporal", "check", "err:E116",
            """f(p const *?[]*uint) uint: p
g(p []const **byte[12]) uint: p
h(p *?[]const *uint) uint: p
""", min_count=3, must_contain=("const *?[]*uint", "[]const **byte[12]", "*?[]const *uint"), selfhost_strict=True,
        ),
        Case(
            "w126_implicit_receiver_exclusive", "temporal", "check", "err:E132",
            """struct Box: n uint
Box.copy(p *uint): n=*p
Box.run(): copy(&n)
""", selfhost_strict=True,
        ),
        Case(
            "w126_implicit_receiver_realloc", "temporal", "check", "err:E132",
            """import std/vec
struct Box: data vec.Vec<uint>
Box.add() uint uses alloc { data.push(1); 2 }
write(p *uint,v uint): *p=v
Box.run() uses alloc: write(&data[0],add())
""", selfhost_strict=True,
        ),
        Case(
            "w126_implicit_receiver_close", "temporal", "check", "err:E132",
            """import std/vec
struct Box: data vec.Vec<uint>
Box.clear() uint uses alloc { data.close(); 0 }
Box.run() uses alloc: data.push(clear())
""", selfhost_strict=True,
        ),
        Case(
            "w126_implicit_receiver_both", "temporal", "check", "err:E132",
            """import std/vec
struct Box: data vec.Vec<uint>
Box.add() uint uses alloc { data.push(1); 2 }
Box.save(v uint) uses alloc: data.push(v)
Box.run() uses alloc: save(add())
""", selfhost_strict=True,
        ),
        Case(
            "w126_implicit_receiver_independent", "temporal", "check", "pass",
            """struct Box: n uint
Box.read() uint: n
Box.inc() uint { n++; n }
Box.copy(p *uint): n=*p
write(p *uint,v uint): *p=v
Box.run():
 x=0
 copy(&x)
 write(&n,read())
 write(&x,inc())
""", selfhost_strict=True,
        ),
        Case(
            "w121_deep_owner_move", "temporal", "check", "err:E123",
            "import std/vec\n"
            + "".join(f"struct S{i}: item S{i+1}\n" for i in range(80))
            + """struct S80: inner vec.Vec<uint>
f(x S0):
 y=x
 _=y
 _=x
""", must_contain=("moved",), selfhost_strict=True,
        ),
        Case(
            "w121_deep_enum_move", "temporal", "check", "err:E123",
            "import std/vec\n"
            + "".join(f"enum E{i}: More(E{i+1}), End\n" for i in range(40))
            + """enum E40: Item(vec.Vec<uint>), End
f(x E0):
 y=x
 _=y
 _=x
""", must_contain=("moved",), selfhost_strict=True,
        ),
        Case(
            "w121_deep_copy", "temporal", "check", "pass",
            "".join(f"struct S{i}: item S{i+1}\n" for i in range(80))
            + """struct S80: value uint, chain []S0
f(x S0):
 y=x
 _=y
 _=x
""", selfhost_strict=True,
        ),
        Case(
            "w118_forward_constants_and_lengths", "spatial", "run", "pass",
            "".join(
                f"struct S{i} {{ data byte[W{i}] }}; const W{i}=S{i+1}.size+1; const K{i}=K{i+1}+1"
                + ("\n" if i % 2 else "; ")
                for i in range(520)
            )
            + """struct S520: value uint
const K520=1
const Table uint[_]=[K0,S0.size,S0.align,W0]
main():
 assert(Table[0]==521 && Table[1]==528 && Table[2]==1 && Table[3]==528)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w118_named_layout_errors", "arith", "check", "err:E117",
            """enum Tree: Branch((Tree,uint)), End
enum Cycle<T>: More((Cycle<T>,uint)), End
struct Bad<T>: item Bad<T>
f(tree Tree, b Bad<uint>, c Cycle<byte>): _=0
""", min_count=3, must_contain=("recursive by-value type 'Tree'", "recursive by-value type 'Cycle'",
                                "recursive by-value type 'Bad'"), selfhost_strict=True,
        ),
        Case(
            "w118_table_cycle", "arith", "check", "err:E124",
            """const Table uint[1]=[Table.len]
""", selfhost_strict=True,
        ),
        Case(
            "w113_forward_layout_chain", "spatial", "run", "pass",
            "".join(f"struct S{i}: next S{i+1}\n" for i in range(260))
            + "struct S260: val uint\nmain(): assert(S0.size==8 && S0.align==8)\n",
            profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w113_recursive_value_layout", "arith", "check", "err:E117",
            """struct Direct: next Direct
struct Optional: next ?Optional
struct Zero: next Zero[0]
struct Left: right Right
enum Right: Back(Left), End
struct Tuple: pair (uint,Tuple)
""", min_count=5, must_contain=("recursive by-value",), selfhost_strict=True,
        ),
        Case(
            "w113_recursive_signature", "arith", "check", "err:E117",
            """enum E<T>: Item(E<T>), End
struct Box<T>: box Box<T>
f(e E<uint>, b Box<byte>): _=0
""", min_count=2, selfhost_strict=True,
        ),
        Case(
            "w113_unstable_layout", "arith", "check", "err:E117",
            """struct Packet: data byte[N]
const N=Packet.size+1
""", must_contain=("did not converge",), selfhost_strict=True,
        ),
        Case(
            "w113_recursive_indirect", "arith", "check", "pass",
            """struct Node: parent *Node, children []Node, value fn(*Node) uint
enum E<T>: Next(*E<T>), End
f(e E<uint>, p *Node): _=0
""", selfhost_strict=True,
        ),
        Case(
            "w112_forward_tuple_layout", "spatial", "run", "pass",
            """struct Holder: pair (Later,uint)
struct Grid: rows Row<Later>[2]
struct Row<T>: pair (T,uint), tail uint
enum Message: Pair((Wide,uint),uint), End
struct Slim: pair (Tiny,byte), tail uint
struct Later: value uint
struct Wide: a,b uint
struct Tiny: val byte
read(e Message) uint: match e { Message.Pair(p,n): p.0.a+p.0.b+p.1+n, _: 0 }
main():
 h=Holder{pair=(Later{value=3},7)}
 a,b=h.pair
 assert(Holder.size==16 && a.value==3 && b==7)
 assert(Grid.size==48 && Message.size==40)
 msg=Message.Pair((Wide{a=5 b=11},13),17)
 assert(read(msg)==46)
 s=Slim{pair=(Tiny{val=23},29) tail=31}
 assert(Slim.size==16 && s.pair.0.val==23 && s.pair.1==29 && s.tail==31)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w115_generic_constructor", "cap", "run", "pass",
            """import helper as lib
enum Box<T>: Data(T), Empty
enum Pair<A,B>: Both(first A, second B), Empty
pick<T>(a,b T) T: a
get<T>(b Box<T>,d T) T: match b { Box.Data(x): x, Box.Empty: d }
make(n byte) Box<byte>: Box.Data(1+n)
text() Box<str>: Box.Empty()
read(b lib.Item<byte>) uint: match b { Item.Of(v): v as uint, _: 0 }
main():
 n byte=7
 a=Box.Data(n)
 b Box<byte> = Box.Data(255)
 c=Pair.Both(second="ok" first=pick(3,n))
 d lib.Item<byte> = lib.Item.Of(4)
 assert(get(a,0)==7&&get(b,0)==255&&get(make(1),0)==2)
 assert(get(text(),"abc")=="abc"&&read(d)==4)
 match c { Pair.Both(x,y): assert(x==3&&y=="ok"), _: assert(false) }
""", extra_files=(("helper.qq", "enum Item<T>: Of(T), End\n"),),
            profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w115_generic_range", "cap", "check", "err:E116",
            "enum Tag<T>: Some(T), End\nf() Tag<byte>: Tag.Some(256)\n", selfhost_strict=True,
        ),
        Case(
            "w115_generic_ambiguous", "cap", "check", "err:E118",
            "import aux1.*; import aux2.*\nf() { _=Tag.Some(1) }\n",
            extra_files=tuple((n+".qq", "enum Tag<T>: Some(T), End\n") for n in ("aux1", "aux2")),
            selfhost_strict=True,
        ),
        *[
            Case("w114_call_" + name, "cap", "check", "err:" + code, src + "\n", selfhost_strict=True)
            for name, code, src in (
                ("generic", "E108", "f() uint: missing<uint>(1)"),
                ("method", "E109", "struct S: n uint\nf(s S) uint: s.missing<byte>(1)"),
                ("scalar", "E110", "f(n uint) uint: n()"),
                ("scalar_field", "E110", "struct S: n uint\nf(s S) uint: s.n()"),
                ("non_generic", "E111", "g() uint: 1\nf() uint: g<byte>()"),
                ("fn_count", "E111", "g<T>(x T) T: x\nf() uint: g<uint,byte>(1)"),
                ("method_count", "E111", "struct S: n uint\nS.g<T>(x T) T: x\nf(s S) uint: s.g<uint,byte>(1)"),
                ("enum_count", "E111", "enum E<T>: Some(T), None\nf() E<uint,byte>: E<uint,byte>.Some(1)"),
                ("field_count", "E111", "struct S<T>: n T\nstruct R: s S<uint,byte>\nf(r R) uint: r.s.n"),
            )
        ],
        Case(
            "w109_forward_payload_layout", "cap", "run", "pass",
            """struct Holder: item Generic<Pad>
enum Generic<T>: One(T,uint), Wide(uint,uint,uint,uint)
struct Wrapper: before uint, value E, after uint
enum E: End, Pair(Pad,uint), Complex(Late,uint), Empty(Zero,uint), Wide(uint,uint,uint,uint)
struct Pad: a uint
struct Late: p Pad2
struct Pad2: a,b uint
struct Zero: data byte[0]
read(e E) uint:
 match e:
  E.Pair(p,n): p.a+n
  .Complex(l,n): l.p.a+l.p.b+n
  Empty(_,n): n
  _: 0
wrapped(w *Wrapper) uint: w.before+read(w.value)+w.after
take(g Generic<Pad>) uint: match g { Generic.One(p,n): p.a+n, _: 0 }
main():
 p=E.Pair(Pad{a=11},17)
 assert(read(p)==28)
 nested=Late{p=Pad2{a=3 b=7}}
 c=E.Complex(nested,19)
 assert(read(c)==29)
 z Zero
 assert(read(E.Empty(z,23))==23)
 w=Wrapper{before=2 value=c after=5}
 assert(wrapped(&w)==36)
 h=Holder{item=Generic<Pad>.One(Pad{a=29},31)}
 assert(take(h.item)==60)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w106_match_borrowed_owner", "temporal", "check", "err:E123",
            """import std/str
enum E: V(str.Buf), N
close(e *E) uses alloc: match e { E.V(x): x.close(), _: return }
drop(e E) uses alloc: match &e { .V(x): drop_val(&x), _: return }
cleanup(e *E) uses alloc: match e { V(x): use y=x, _: return }
move(e *E) str.Buf uses alloc: match e { E.V(x): x, _: str.buf_new() }
alias(e *E,flag bool) uses alloc:
 q=e
 match q:
  E.V(x):
   if flag:
    p=&x
    p.reserve(4096)
  _: return
""", min_count=5, selfhost_strict=True,
        ),
        Case(
            "w106_match_deferred_owner", "temporal", "check", "err:E123",
            """import std/str
enum E: V(str.Buf), N
deferred(e *E) uses alloc:
 match e:
  E.V(x): defer x.close()
  _: return
captured(e *E) uses alloc:
 match e:
  E.V(x):
   c Fn() void uses alloc = || { x.reserve(64) }
   c()
  _: return
guarded(e *E) uses alloc:
 match e:
  E.V(x):
   o ?str.Buf=x
   use y=o else return
  _: return
""", min_count=3, selfhost_strict=True,
        ),
        Case(
            "w106_match_borrowed_pointer", "temporal", "check", "err:E123",
            """import std/str
enum E: V(*str.Buf), N
direct(e E) uses alloc:
 match e { E.V(x): x.close(), _: return }
 match e { E.V(x): x.close(), _: return }
indirect(e *E) uses alloc:
 q=e
 match q { E.V(x): use v=x, _: return }
 match e { E.V(x): x.close(), _: return }
explicit(e *E) uses alloc:
 match *e { V(x): x.close(), _: return }
 match *e { V(x): x.close(), _: return }
wrapped(b *str.Buf) uses alloc:
 e=E.V(b)
 match e { E.V(x): x.close(), _: return }
 b.close()
""", min_count=4, allow_extra=("E130",), selfhost_strict=True,
        ),
        Case(
            "w106_match_destructor_summary", "temporal", "check", "err:E123",
            """import std/str
enum E: V(*str.Buf), N
cleanup(e *E) uses alloc: match e { E.V(x): use y=x, _: return }
drop(e E) uses alloc: match e { E.V(x): drop_val(x), _: return }
a() uses alloc:
 b=str.repeat("a",1)
 e=E.V(&b)
 cleanup(&e)
 b.close()
b() uses alloc:
 buf=str.repeat("b",1)
 e=E.V(&buf)
 drop(e)
 buf.close()
""", min_count=2, selfhost_strict=True,
        ),
        Case(
            "w106_match_reads", "temporal", "run", "pass",
            """import std/str
enum Owned: V(str.Buf), N
enum Borrow: V(*str.Buf,uint), N
read(e *Owned) uint: match e { Owned.V(x): x.as_str().len, _: 0 }
count(e *Owned) uint: match e { Owned.V(x): x.len, _: 0 }
take(e *Borrow) uint uses alloc:
 match e:
  Borrow.V(x,n):
   x.close()
   n
  _: 0
main() uses alloc:
 e=Owned.V(str.repeat("a",3))
 assert(read(&e)==3 && count(&e)==3)
 match e { Owned.V(x): x.close(), _: return }
 b=str.repeat("b",1)
 t=Borrow.V(&b,42)
 assert(take(&t)==42)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w116_const_array_layout", "spatial", "run", "pass",
            """struct Box: item Later
struct Later: n uint
const WIDTH=Box.size+1
const Sizes uint[_]=[Box.size,Box.align,WIDTH,Box.size+Box.align]
const Count=Sizes.len
const More uint[2]=[Count,WIDTH]
main():
 assert(Sizes.len==4 && Sizes[0]==8 && Sizes[1]==8)
 assert(Sizes[2]==9 && Sizes[3]==16 && More[0]==4 && More[1]==9)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w116_const_array_length", "arith", "check", "err:E116",
            """struct Box: item Later
struct Later: n uint
const WIDTH=Box.size+1
const Small uint[WIDTH]=[7]
""", must_contain=("length mismatch",), selfhost_strict=True,
        ),
        Case(
            "w107_alternative_bindings", "cap", "check", "err:E116",
            """enum E: A(uint), B(uint), C(byte), D(uint,uint), End
names(e E) uint: match e { .A(x) | .B(y): 1, _: 0 }
types(e E) uint: match e { E.A(x) | E.C(x): 1, _: 0 }
offsets(e E) uint: match e { A(x) | D(_,x): x, _: 0 }
missing(e E) uint: match e { .A(x) | End: 1, _: 0 }
wild(e E) uint: match e { _ | E.B(x): 1 }
enum Layout: Short(uint), Extra(byte[0],uint), Opt(?byte,uint), Raw(byte[16],uint)
get(e Layout) uint: match e { Layout.Short(x) | Extra(_,x): x, .Opt(_,x) | .Raw(_,x): x }
""", min_count=7, must_contain=("match alternatives",), selfhost_strict=True,
        ),
        Case(
            "w107_alternative_values", "cap", "run", "pass",
            """enum E: A(uint), B(uint), C(uint,uint), End
enum Box<T>: Left(T), Right(T)
qualified(e E) uint: match e { E.A(x) | E.B(x) | E.C(x,_): x, _: 0 }
shorthand(e *E) uint: match e { .A(x) | .B(x): x, C(_,_) | End: 0 }
bare(e E) uint: match e { A(x), B(x): x, _: 0 }
boxed(e Box<uint>) uint: match e { Box.Left(x) | Right(x): x }
main():
 a=E.A(11)
 b=E.B(13)
 assert(qualified(a)==11 && qualified(b)==13 && qualified(E.C(17,99))==17)
 assert(shorthand(&a)==11 && shorthand(&b)==13 && bare(b)==13)
 assert(boxed(Box<uint>.Right(42))==42 && qualified(E.End)==0)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w107_alternative_alias", "temporal", "check", "err:E122",
            """enum E: A(**uint), B(**uint), End
f(e *E):
 x=1
 match e { E.A(p) | B(p): *p=&x, _: return }
""", selfhost_strict=True,
        ),
        Case(
            "w107_alternative_owner", "temporal", "check", "err:E123",
            """import std/str
enum E: A(str.Buf), B(str.Buf), End
f(e *E) uses alloc: match e { .A(x) | E.B(x): x.close(), _: return }
""", selfhost_strict=True,
        ),
        Case(
            "w110_layout_control", "spatial", "run", "pass",
            """struct Item: value ?uint, tag uint
main():
 a Item[2]
 a[1]=Item{value=5 tag=7}
 assert(Item.size==24 && ((&a[1]) as uint)-((&a[0]) as uint)==Item.size)
 assert((a[1].value ?? 0)==5 && a[1].tag==7)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w110_layout_stride", "spatial", "run", "pass",
            """struct Header: kind byte, opt ?byte, tail byte
struct Zero: empty byte[0], tag uint
struct Aligned: first byte, empty uint[0], last byte
enum E: Item(?word,uint), End
enum Z: Item(byte[0],uint), End
stride<T>(p,q *T) uint: (q as uint)-(p as uint)
main():
 h Header[2]
 z Zero[2]
 a Aligned[2]
 e E[2]
 t Z[2]
 assert(Header.size==32 && stride(&h[0],&h[1])==Header.size)
 assert(stride(&h[0].kind,&h[0].tail)==24)
 assert(Zero.size==8 && stride(&z[0],&z[1])==Zero.size)
 assert(((&z[0].tag) as uint)==((&z[0]) as uint))
 assert(Aligned.size==16 && stride(&a[0],&a[1])==Aligned.size)
 assert(stride(&a[0].first,&a[0].last)==8)
 assert(E.size==32 && stride(&e[0],&e[1])==E.size)
 assert(Z.size==16 && stride(&t[0],&t[1])==Z.size)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w110_layout_raw", "spatial", "run", "pass",
            """struct Zero: empty byte[0], tag uint
enum E: End, Item(?byte,uint)
value(e E) uint: match e { E.Item(_,n): n, _: 0 }
main() uses mem:
 // Leave spare words on both sides, even for a mismatched C layout.
 a uint[8]
 b uint[8]
 a[0]=91
 a[5]=92
 b[0]=93
 b[2]=94
 empty byte[0]
 store((&a[1]) as *E,E.Item(7,11))
 store((&b[1]) as *Zero,Zero{empty=empty tag=13})
 assert(a[0]==91 && a[5]==92 && load((&a[1]) as *word)==1 && a[4]==11)
 assert(b[0]==93 && b[2]==94 && b[1]==13)
 a[4]=17
 b[1]=19
 assert(value(load((&a[1]) as *E))==17 && load((&b[1]) as *Zero).tag==19)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
        Case(
            "w110_layout_collections", "spatial", "run", "pass",
            """import std/vec
struct Item: opt ?byte, a,b uint
struct Zero: z byte[0], x uint
main() uses alloc:
 use v=vec.with_cap<Item>(8)
 v.push(Item{opt=1 a=11 b=12})
 v.push(Item{opt=2 a=21 b=22})
 assert(v.get(1).b==22 && v[1].b==22 && v.as_slice()[1].b==22)
 use z=vec.with_cap<Zero>(8)
 empty byte[0]
 z.push(Zero{z=empty x=31})
 z.push(Zero{z=empty x=32})
 z.push(Zero{z=empty x=33})
 assert(z.get(1).x==32 && z[1].x==32 && z.as_slice()[1].x==32)
""", profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
        ),
    ]


def _fmt_rc(rc: int) -> str:
    if rc < 0:
        try:
            return signal.Signals(-rc).name
        except ValueError:
            return f"sig{-rc}"
    return f"rc={rc}"


def _parse_trap(stderr: str) -> Optional[int]:
    m = TRAP_RE.search(stderr)
    return int(m.group(1), 0) if m else None


def _run_cmd(cmd: list[str], env: dict[str, str], timeout: float = 25.0, cwd: str = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def eval_check(qq_bin: str, case: Case, src: str, env: dict[str, str], cwd: str = ROOT) -> RunResult:
    cmd = [qq_bin, "check", *case.check_flags, src]
    try:
        cp = _run_cmd(cmd, env, timeout=5.0, cwd=cwd)
    except subprocess.TimeoutExpired:
        return RunResult(False, "TIMEOUT", " ".join(cmd))
    out = (cp.stdout + "\n" + cp.stderr).strip()
    codes = sorted(set(DIAG_RE.findall(out)))

    if case.expected == "pass":
        if cp.returncode == 0:
            return RunResult(True, "ok", out)
        tag = ",".join(codes) if codes else _fmt_rc(cp.returncode)
        return RunResult(False, f"FAIL({tag})", out)

    if case.expected.startswith("warn:"):
        want = case.expected.split(":", 1)[1]
        has = want in codes
        if cp.returncode == 0 and has:
            return RunResult(True, f"warn {want}", out)
        tag = ",".join(codes) if codes else "none"
        return RunResult(False, f"FAIL({_fmt_rc(cp.returncode)},{tag})", out)

    if case.expected.startswith("err:"):
        want = case.expected.split(":", 1)[1]
        has = want in codes
        extra = [c for c in codes if c != want and c not in case.allow_extra]
        cnt = sum(1 for ln in out.splitlines() if "error" in ln.lower() and want in ln)
        sub_ok = all(s in out for s in case.must_contain)
        neg_ok = True
        if case.must_not_contain_re:
            neg_ok = re.search(case.must_not_contain_re, out) is None
        if cp.returncode > 0 and has and not extra and cnt >= case.min_count and sub_ok and neg_ok:
            return RunResult(True, want if case.min_count == 1 else f"{want}×{cnt}", out)
        if cp.returncode < 0:
            return RunResult(False, f"CRASH({_fmt_rc(cp.returncode)})", out)
        if cp.returncode == 0:
            return RunResult(False, "ACCEPT", out)
        tag = ",".join(codes) if codes else _fmt_rc(cp.returncode)
        if has and not extra and cnt < case.min_count:
            return RunResult(False, f"{want}×{cnt}<{case.min_count}", out)
        if has and not extra and not (sub_ok and neg_ok):
            return RunResult(False, f"{want}(msg-mismatch)", out)
        return RunResult(False, f"got {tag}", out)

    return RunResult(False, f"bad-exp:{case.expected}", out)


def eval_run(qq_bin: str, case: Case, src: str, out_dir: str, env: dict[str, str]) -> RunResult:
    want_trap: Optional[int] = None
    if case.expected.startswith("trap:"):
        want_trap = int(case.expected.split(":", 1)[1], 0)

    failures: list[str] = []
    details: list[str] = []
    for pname, flags in case.profiles:
        if pname == "interp":
            try:
                rp = _run_cmd([qq_bin, "run", *flags, src], env, timeout=15.0)
            except subprocess.TimeoutExpired:
                failures.append("interp:r-timeout")
                details.append("[interp] run timeout")
                continue
        else:
            out_bin = os.path.join(out_dir, f"{case.name}_{pname}")
            bcmd = [qq_bin, "build", *flags, "-o", out_bin, src]
            try:
                bp = _run_cmd(bcmd, env)
            except subprocess.TimeoutExpired:
                failures.append(f"{pname}:b-timeout")
                details.append(f"[{pname}] build timeout")
                continue
            if bp.returncode != 0:
                bout = (bp.stdout + "\n" + bp.stderr).strip()
                codes = sorted(set(DIAG_RE.findall(bout)))
                tag = ",".join(codes) if codes else _fmt_rc(bp.returncode)
                failures.append(f"{pname}:build({tag})")
                details.append(f"[{pname}] build failed:\n{bout}")
                continue

            try:
                rp = _run_cmd([out_bin], env, timeout=10.0)
            except subprocess.TimeoutExpired:
                failures.append(f"{pname}:r-timeout")
                details.append(f"[{pname}] run timeout")
                continue
            finally:
                try:
                    os.unlink(out_bin)
                except OSError:
                    pass

        rout = (rp.stdout + "\n" + rp.stderr).strip()
        if want_trap is None:
            if rp.returncode != 0:
                tc = _parse_trap(rp.stderr)
                tag = f"trap:0x{tc:02x}" if tc is not None else _fmt_rc(rp.returncode)
                failures.append(f"{pname}:{tag}")
                details.append(f"[{pname}] expected exit 0, got {tag}:\n{rout}")
        else:
            tc = _parse_trap(rp.stderr)
            if rp.returncode == 0:
                failures.append(f"{pname}:exit0")
                details.append(f"[{pname}] expected trap 0x{want_trap:02x}, got exit 0:\n{rout}")
            elif tc != want_trap:
                tag = f"0x{tc:02x}" if tc is not None else _fmt_rc(rp.returncode)
                failures.append(f"{pname}:got {tag}")
                details.append(f"[{pname}] expected trap 0x{want_trap:02x}, got {tag}:\n{rout}")

    n = len(case.profiles)
    if not failures:
        lbl = "ok" if want_trap is None else f"0x{want_trap:02x}"
        return RunResult(True, f"{lbl} ({n}/{n})")
    return RunResult(False, ", ".join(failures[:3]) + ("..." if len(failures) > 3 else ""), "\n".join(details))


def run_case(qq_bin: str, tag: str, case: Case, tmp_dir: str, env: dict[str, str], allow_xfail: bool) -> RunResult:
    sub = os.path.join(tmp_dir, tag, case.name) if case.extra_files else os.path.join(tmp_dir, tag)
    os.makedirs(sub, exist_ok=True)
    for rel, content in case.extra_files:
        ep = os.path.join(sub, rel)
        os.makedirs(os.path.dirname(ep), exist_ok=True)
        with open(ep, "w", encoding="utf-8") as efh:
            efh.write(content)
    src = os.path.join(sub, case.src_rel if case.extra_files else f"{case.name}.qq")
    os.makedirs(os.path.dirname(src), exist_ok=True)
    with open(src, "w", encoding="utf-8") as fh:
        fh.write(case.code)
    cenv = {k: v for k, v in env.items() if k != "QQ_STD"} if case.clear_qq_std else env
    ccwd = sub if case.clear_qq_std else ROOT
    if case.kind == "check":
        res = eval_check(qq_bin, case, src, cenv, cwd=ccwd)
    else:
        res = eval_run(qq_bin, case, src, sub, env)
    if not res.ok and allow_xfail and case.selfhost_strict:
        res.xfail = True
    return res


def fmt_expected(case: Case) -> str:
    if case.kind == "run":
        n = len(case.profiles)
        if case.profiles == ALL_RT_PROFILES:
            scope = "a64/nat dev+rel"
        elif case.profiles == ALL_RT_INTERP_PROFILES:
            scope = "interp+a64/nat"
        elif case.profiles == DEV_RT_PROFILES:
            scope = "a64/nat dev"
        elif case.profiles == NAT_O3_PROFILES:
            scope = "nat -O3 dev+rel"
        else:
            scope = f"{n}x"
        return f"{case.expected} ({scope})"
    return case.expected


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="qq adversarial safety regression matrix")
    ap.add_argument("--mode", choices=("stage0", "selfhost", "both"), default="stage0")
    ap.add_argument("--both", action="store_true", help="Alias for --mode both")
    ap.add_argument("--qq", default=None, help="Override compiler binary (stage0, or selfhost if --mode selfhost)")
    ap.add_argument("--selfhost", default=None, help=f"Self-hosted compiler binary (default {DEFAULT_SELFHOST})")
    ap.add_argument("--strict", "--expect-selfhost-strict", dest="strict", action="store_true",
                    help="Require E122-E135 (strict safety) to pass on selfhost")
    ap.add_argument("--category", choices=("spatial", "arith", "cap", "temporal"), default=None)
    ap.add_argument("-k", "--filter", default=None, help="Substring filter on case name")
    ap.add_argument("-j", "--jobs", type=int, default=min(8, os.cpu_count() or 4))
    ap.add_argument("-v", "--verbose", action="store_true", help="Print failure details")
    args = ap.parse_args(argv)
    if args.both:
        args.mode = "both"
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    stage0_bin = DEFAULT_STAGE0
    selfhost_bin = args.selfhost or DEFAULT_SELFHOST
    if args.qq:
        if args.mode == "selfhost" and not args.selfhost:
            selfhost_bin = args.qq
        else:
            stage0_bin = args.qq

    run_s0 = args.mode in ("stage0", "both")
    run_sh = args.mode in ("selfhost", "both")
    if run_s0 and not os.path.isfile(stage0_bin):
        print(f"error: stage0 binary not found: {stage0_bin}", file=sys.stderr)
        return 2
    if run_sh and not os.path.isfile(selfhost_bin):
        print(f"error: selfhost binary not found: {selfhost_bin}", file=sys.stderr)
        return 2

    cases = build_cases()
    if args.category:
        cases = [c for c in cases if c.category == args.category]
    if args.filter:
        cases = [c for c in cases if args.filter in c.name]

    env = os.environ.copy()
    env.setdefault("QQ_STD", STD_DIR)
    tmp_dir = f"/tmp/qq_smat_{os.getpid()}"
    os.makedirs(tmp_dir, exist_ok=True)
    t0 = time.monotonic()

    s0_res: dict[str, RunResult] = {}
    sh_res: dict[str, RunResult] = {}
    try:
        with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            futs = {}
            for c in cases:
                if run_s0:
                    futs[pool.submit(run_case, stage0_bin, "s0", c, tmp_dir, env, False)] = ("s0", c.name)
                if run_sh:
                    futs[pool.submit(run_case, selfhost_bin, "sh", c, tmp_dir, env, not args.strict)] = ("sh", c.name)
            for fut in as_completed(futs):
                tag, name = futs[fut]
                (s0_res if tag == "s0" else sh_res)[name] = fut.result()
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    elapsed = time.monotonic() - t0
    print("| Case | Category | Expected | Stage 0 | Selfhost | Status |")
    print("|---|---|---|---|---|---|")
    passed = failed = xfailed = 0
    cat_stats: dict[str, list[int]] = {}
    fail_notes: list[str] = []
    for c in cases:
        r0 = s0_res.get(c.name)
        r1 = sh_res.get(c.name)
        c0 = r0.summary if r0 else "—"
        if r1 is None:
            c1 = "—"
        elif r1.xfail:
            c1 = f"XFAIL ({r1.summary})"
        elif not args.strict and c.selfhost_strict and r1.ok:
            c1 = f"XPASS ({r1.summary})"
        else:
            c1 = r1.summary

        cs = cat_stats.setdefault(c.category, [0, 0, 0])
        ok0 = True if r0 is None else r0.ok
        ok1 = True if r1 is None else (r1.ok or r1.xfail)
        if ok0 and ok1:
            if r1 is not None and r1.xfail:
                status = "XFAIL"
                xfailed += 1
                cs[1] += 1
            else:
                status = "PASS"
                passed += 1
                cs[0] += 1
        else:
            status = "FAIL"
            failed += 1
            cs[2] += 1
            if r0 and not r0.ok:
                fail_notes.append(f"=== {c.name} [stage0] ===\n{r0.detail or r0.summary}")
            if r1 and not (r1.ok or r1.xfail):
                fail_notes.append(f"=== {c.name} [selfhost] ===\n{r1.detail or r1.summary}")

        print(f"| `{c.name}` | {c.category} | `{fmt_expected(c)}` | {c0} | {c1} | {status} |")

    cats = ", ".join(f"{k}: {v[0]}P/{v[1]}X/{v[2]}F" for k, v in cat_stats.items())
    print(
        f"\nTotal: {len(cases)} cases — {passed} PASS, {xfailed} XFAIL, {failed} FAIL "
        f"({elapsed:.2f}s, mode={args.mode}, strict={args.strict})\n"
        f"By category: {cats}"
    )
    if fail_notes and args.verbose:
        print("\n" + "\n\n".join(fail_notes))
    elif fail_notes:
        print("\nRe-run with `-v` for full diagnostics. First failure summaries:")
        for note in fail_notes[:12]:
            lines = note.splitlines()
            print("\n".join(lines[:6]))
            if len(lines) > 6:
                print("  ...")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
