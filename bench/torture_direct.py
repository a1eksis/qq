#!/usr/bin/env python3
"""Adversarial Direct-Backend Optimizer & Codegen Soundness Fuzzer (`bench/torture_direct.py`).

Generates deterministic, seeded, high-signal `.qq` stress programs targeting subtle
optimizer and codegen passes across AArch64 Phase 5 (`a64_opt*`, `a64_tco`, `a64_for`,
`a64_fp`, `a64_inl`, `a64_crc`), C11 (`-O0/-O2/-O3` + ASan/UBSan), WASM32, and
x86_64-linux (native Linux or Blink), comparing exact `(exit_code, stdout)` against `./bin/qq run -t interp`.

Categories:
  - joins        : Multi-arm if/elif/else & match value exprs (incl. jump tables),
                   csel/csneg/csinc/csinv, NZCV/cset folding, Rule 2e/2e2/2f/2g/2i
                   retargeting across zeroed join points, entry-constant sinking,
                   pre-guards, cold guards, param coalescing, 256-bit char-mask fusion,
                   packed/unpacked STLF, wide void inliner (incl. call-free vs
                   RT_STR_EQ/RT_MEMMOVE clobber checks), and SWAR `str.index_of_byte`.
  - tco          : Direct self-TCO, stack-frame aliasing traps (`&local`, `arr.ptr`,
                   `&arr[i]`, slices of stack arrays in tail position), sret recursion,
                   auto-drop/defer recursion, >8-arg spill recursion, additive &
                   shrink-wrapped `fib`-style TCO (incl. stack-temp pass-1 fallback),
                   and 2/3-way mutual + method + fallible sibling tail calls.
  - licm         : Nested call-free loops (Machine LICM for constants, pure ALU, FP),
                   non-dominating inner diamonds, live-out regs, escaped pointer aliasing
                   vs `_dead_fp_stores` / `min_esc_fp` (incl. >4KiB frames), latch
                   tail-duplication, dominated BCE, and 2-insn struct-array address CSE.
  - loops        : C11 `-O2/-O3` LoopVectorize `while a && b && c:` with side effects &
                   closures, inclusive ranges (`..=`, `UINT64_MAX`, mutating bounds),
                   filtered iterators with `else break` + M3b auto-drop + `?`, 3-stmt
                   iter-reduce inliner, 4x scalar unroll, NEON byte-count & byte-classify
                   (incl. 4128B 127-iter chunking), word-copy, dynamic `memcpy`, strided
                   byte-fill, and FP sum / AXPY contraction parity loops.
  - abi          : 9..14 mixed GPR/FP/struct/slice args, 17..64B `sret` + `?Big` via
                   direct/fnptr/closure/iface, self-aliasing `x = f(x)` / `x = f(&x)` /
                   `o.inn = f(&o)` / direct-to-dest struct literals, closures capturing
                   mutated locals, `iface` dispatch in loops, `ucvtf` fixed-point scaling,
                   and IEEE-754 `-0.0`/NaN/subnormal/`sqrt` cold-stub/`f32`<->`f64` ops.
  - large_branch : Large single functions crossing `tot ~ 1800..2200` optimizer cutoffs
                   AND >8500-word single forward `if` / backward `while` blocks pushing
                   `tbz`/`tbnz` (and out-of-line `crc32` cold-stub `tbz`) past ±8192 words.

Usage:
  QQ_STD=std python3 bench/torture_direct.py --seeds 80
  QQ_STD=std python3 bench/torture_direct.py --category tco --seeds 20 --verbose
  QQ_STD=std python3 bench/torture_direct.py --seeds 80 --keep-fail /tmp/qq_direct_bugs
"""
from __future__ import annotations

import argparse
import concurrent.futures
import difflib
import hashlib
import os
import platform
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_QQ = ROOT / "bin" / "qq"
STD_DIR = ROOT / "std"
A64_TARGET = "aarch64" if platform.system() == "Darwin" else "aarch64-linux"
A64_RUNNER = direct_runner(A64_TARGET, ROOT)
X64_RUNNER = direct_runner("x86_64-linux", ROOT)
CLANG_BIN = shutil.which("clang") or "/usr/bin/clang"
NODE_BIN = shutil.which("node")

CATEGORIES: Tuple[str, ...] = ("joins", "tco", "licm", "abi", "loops", "large_branch")

CLANG_SAN_FLAGS: Tuple[str, ...] = (
    "-std=c11",
    "-O1",
    "-g",
    "-fno-omit-frame-pointer",
    "-fno-strict-aliasing",
    "-ffp-contract=off",
    "-fsanitize=address,undefined",
    "-fno-sanitize-recover=all",
)

ASAN_OPTIONS = (
    "detect_stack_use_after_return=1:"
    "strict_string_checks=1:"
    "check_initialization_order=1:"
    "strict_init_order=1:"
    "abort_on_error=1"
)
UBSAN_OPTIONS = "print_stacktrace=1:halt_on_error=1"


def _seed_rng(category: str, seed: int) -> random.Random:
    digest = hashlib.sha256(f"qq-torture-direct:{category}:{seed}".encode("utf-8")).digest()
    return random.Random(int.from_bytes(digest[:8], "little"))


def _rand_u64(rng: random.Random) -> int:
    return rng.getrandbits(64) | 1


def _rand_hex64(rng: random.Random) -> str:
    return f"0x{_rand_u64(rng):016x}"


def _qq_str(s: str) -> str:
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


# =============================================================================
# Category 1: joins — Join-Point / Peephole / Retargeting / Branch-Fold / CSEL
# =============================================================================

def gen_joins(rng: random.Random, seed: int, cat_idx: int) -> str:
    k1 = rng.randint(3, 29)
    k2 = rng.randint(5, 41)
    k3 = rng.randint(7, 61)
    imm_lo = rng.randint(1, 200)
    imm_hi = imm_lo + rng.randint(10, 400)
    c64_a = _rand_hex64(rng)
    c64_b = _rand_hex64(rng)
    log_c = rng.choice([
        "0x5555555555555555",
        "0x0f0f0f0f0f0f0f0f",
        "0x3333333333333333",
        "0x00ff00ff00ff00ff",
        "0x0001000100010001",
    ])
    bit_pos = rng.randint(0, 62)
    bit_pos2 = rng.randint(0, 31)
    base_b = rng.randint(16, 170)
    span_bytes = sorted(rng.sample(range(base_b, min(255, base_b + 58)), 6))
    in_list = ",".join(str(b) for b in span_bytes)
    wrap_sub = rng.randint(32, 220)
    wrap_lim = rng.randint(12, 95)
    or_mask = rng.choice([0, 32, 64, 96])
    hay_len = rng.randint(16, 44)
    alphabet = "abcdefgh0123456789_-:/@!#"
    hay = "".join(rng.choice(alphabet) for _ in range(hay_len))
    needle_ch = ord(rng.choice(alphabet + "Z"))
    wide_n = rng.choice([6, 7, 8, 9, 10])
    s_init = rng.randint(1, 100000)

    # Wide void helper params (6..10 params, mixed scalar + slice, early returns, param mut)
    w_params = ["out *uint", "s str", "xs []uint"]
    for pi in range(wide_n - 3):
        w_params.append(f"p{pi} uint")
    w_args_call = ["&w_acc", "hay", "w_arr[..]"]
    for pi in range(wide_n - 3):
        w_args_call.append(f"((i * {pi + 3} + {k1}) ^ x)")
    w_sum_terms = " + ".join(f"p{pi} * {pi + 2}" for pi in range(wide_n - 3))

    # Keep caller values live across a wide helper that may need a runtime call.
    vw_call_mode = cat_idx % 4
    if vw_call_mode in (0, 2):
        test = f"s == {_qq_str(hay[:16])}" if vw_call_mode == 2 else f's in "bookkeeper", {_qq_str(hay)}'
        vw_extra_decl = f'''
mut _vw_g = 7
_wide_rt_streq(s str, a uint, b uint, c uint, d uint, e uint) uses state:
 t1 = a * 3 + b
 t2 = c * 5 + d
 eq = if {test}: 100 else: 200
 _vw_g = (_vw_g * 13) + eq + t1 + t2 + a + b + c + d + e

_caller_vw_rt(s str, x uint, y uint, z uint) uint uses state:
 for i..6:
  _wide_rt_streq(s, x + i, y * 2 + i, z * 3 + i, x ^ y, y ^ z)
 _vw_g ^ x ^ y ^ z
'''
        vw_extra_call = " acc ^= _caller_vw_rt(hay, x & 0xff, y & 0xff, (x ^ y) & 0xff)"
    elif vw_call_mode == 3:
        vw_extra_decl = '''
struct Big160: v uint[20]
mut _vw_g = 9
_wide_rt_big(dst *Big160, src const *Big160, a uint, b uint, c uint, d uint) uses state:
 t1 = a * 5 + b
 t2 = c * 7 + d
 *dst = *src
 _vw_g = (_vw_g * 13) + t1 + t2 + a + b + c + d + dst.v[0] + dst.v[19]

_copy_and_keep(dst *Big160, src const *Big160, a,b,c,d uint) uint uses state:
 for i..1: _wide_rt_big(dst,src,a,b,c,d)
 a

_caller_vw_rt(s str, x uint, y uint, z uint) uint uses state:
 src = Big160{}; dst = Big160{}
 for k..20: src.v[k] = x + k * 3 + s.len
 for i..5:
  keep = _copy_and_keep(&dst, &src, x + i, y + i, z + i, x ^ y)
  _vw_g ^= keep
 _vw_g ^ x ^ y ^ z
'''
        vw_extra_call = " acc ^= _caller_vw_rt(hay, x & 0xff, y & 0xff, (x ^ y) & 0xff)"
    else:
        vw_extra_decl = '''
struct Pending: data uint[16]
_clear(dst *?Pending, a,b,c,d uint) uses mem:
 *dst = none

_clear_and_keep(dst *?Pending, a,b,c,d uint) uint uses mem:
 for i..1: _clear(dst,a,b,c,d)
 b
'''
        vw_extra_call = ''' pending ?Pending = Pending{}
 acc ^= _clear_and_keep(&pending,x,y,seed,acc)
 if _ = pending: acc++'''

    # Each back edge can require one more pass in x64 register liveness.
    depth = 12 + cat_idx % 4
    nested = "while n>0 { " * depth + "n--; x=42" + " }" * depth
    return f'''import std/str

struct JBox:
 a, b, c uint
 d int
 tag byte
 h half
 w word
 s16 i16
 s32 i32
 f f64
 f2 f32

packed struct JPacked:
 a byte
 b uint
 c word
 d byte

struct MiniBuf:
 data byte[64]
 len, cap, grows uint

MiniBuf.grow():
 cap += 8
 grows += 1

MiniBuf.push_fast(v byte):
 if len >= cap: grow()
 data[len & 63] = v
 len++

// Inlined multi-arm if/elif/else, dense jump tables, cold-if inliner & direct-return diamonds
_cold_slow(x uint) uint:
 acc = x ^ 0x55aa
 for i..4: acc = acc * 17 + i + 3
 acc

// A tail call builds its argument in x0 before reading the original x again.
_guarded_tail(x, mode uint) uint:
 if mode == 0: return _cold_slow((x * 3 + 1) ^ x)
 _cold_slow(mode) + x

_cold_if_inl(x uint, y uint) uint:
 if (x & 15) == 13: _cold_slow(x + y) else: (x ^ y) + {k1}

_hlp_diamond(x uint, y uint, m uint) uint:
 if (x & 3) == 0: return y
 else: return -y

_hlp_multi(x uint, y uint) uint:
 if x < {imm_lo}: y + 1
 elif x < {imm_hi}: ~y
 elif (x & (1 << {bit_pos % 16})) != 0: 0
 elif (x & 7) == 5: 1
 else: (x ^ y) * {k1} + {k2}

// Dense if/elif & match jump-table dispatch (`try_emit_if_jtab`, `try_emit_match_jtab`)
_if_jtab(tag uint, y uint) uint:
 t = tag & 7
 if t == 0: return y + 1
 elif t == 1: return ~y
 elif t == 2: return y * {k1}
 elif t == 3: return y ^ {k2}
 elif t == 4: return y - 3
 elif t == 5: return (y >> 1) + 7
 else: return y + {k3}

_match_jtab(tag uint, y uint) uint:
 match tag & 15:
  0: y + 11
  1: ~y
  2: y * 3
  3 | 4: y ^ 0x55
  5..=7: y + {k1}
  8: y - 9
  9: 0
  10: 1
  _: y ^ {k3}

_hlp_match(x uint, y uint) (uint, uint):
 r = match x & 15:
  0..3: (y + 1, x ^ {k1})
  3..=6: (~y, y * {k2})
  7 | 9 | 11: (0, x + y)
  12..15: (1, y - x)
  _: (x, y)
 r

_hlp_opt(x uint) ?uint:
 if (x % 5) == 0: none
 else: x * {k3} + 7

// Pre-prologue guards + entry constant sinking (`try_emit_pre_guards` + `peep_sink_entry`)
_pre_guard_sink(p const *JBox, a uint, b uint) uint:
 t = p.s16
 if a == 0: return b
 (t >= -120) else return {k2}
 if (b & 1) == 0 && p.a == 0: return 99
 c1 = {c64_a}
 c2 = {c64_b}
 cm = {log_c}
 acc = a ^ b
 if (a & 2) != 0:
  acc = (acc * {k1} + c1) ^ cm
  for j..4:
   acc = ((acc + j * {k2}) ^ c2) + (p.b & 0xffff)
 else:
  acc = (acc ^ c2) + (p.c & 0xffff)
 acc

_pre_opt_guard(p const *JBox, k uint) ?uint:
 x = p.s32
 if x < 0: return none
 if k == 0: return none
 (x as uint) + k * {k1}

// Pre-tail guard (`_try_pre_tail_guard`) & `split_once` (`_try_emit_split_once`)
_pt_leaf(ch byte, key uint) uint: (ch as uint) * {k1} + key * 3 + 17
_pt_scan(s str, key uint) uint:
 nl = s.len
 if nl == 1: return _pt_leaf(s[0], key)
 acc = key ^ nl
 for i..nl: acc = acc * 31 + (s[i] as uint) + i
 acc

_my_split(s, sep str) ?(str, str):
 i = str.find(s, sep)?
 (s[..i], s[i + sep.len..])

// Pure 1-param byte predicate + 256-bit char-mask branch fusion (`try_br_char_mask`)
_is_tok_b(c byte) bool:
 ((c | {or_mask}) - {wrap_sub}) < {wrap_lim} || c in {in_list}

_scan_all_bytes(s str, bias uint) uint:
 p = s.ptr
 n = s.len
 b0 = bias
 acc = b0
 for v..256:
  c = v as byte
  h = 0
  if _is_tok_b(c): h += 1
  if !(((c | 32) - 'a') <= 25) && (c in {in_list} || 10 <= c <= 20): h += 2
  if (c == 0 || c == 63 || c == 64 || c == 127 || c == 128 || c == 255): h += 4
  if !(0 <= c <= 31 || c == 127): h += 8
  acc = acc * 131 + h + (c as uint)
 for i..n:
  cb = trust {{ p[i] }}
  if _is_tok_b(cb): acc ^= (cb as uint) * {k2} + i
 // Short-string `in` & scalar bitmask `in` (`try_br_in`)
 if s[0..2] in "ab","cd","ef","01": acc += 77
 if (bias & 31) in 1,3,5,7,11,13,17,19,23,29: acc ^= 99
 acc ^ b0

// Wide void helper called inside loop (`a64_opt8.try_inline_void_wide`)
_wide_void({", ".join(w_params)}):
 if p0 == 0: return
 p0 = p0 ^ {k3}
 t = ({w_sum_terms}) + s.len
 if (t & 7) == 3:
  *out = (*out) ^ t
  return
 if xs.len > 0:
  idx = t % xs.len
  *out = (*out) * 17 + xs[idx] + t
 else:
  *out += t
{vw_extra_decl}
// A narrowed branch result can leave a dead jump target before the field store.
struct JTag: n byte
_read_tag(t JTag) uint: t.n as uint
_make_tag(on bool) uint: _read_tag(JTag{{n=(if on: 21 else: 42) as byte}})

_deep_join(n int) int:
 x=7 as int
 {nested}
 x

_run_joins(seed uint) uint uses mem:
 acc = seed ^ {c64_a}
 x = seed * {k1} + 19
 y = seed * {k2} + 37
 arr uint[8] = [1, 2, 3, 4, 5, 6, 7, 8]
 b_arr byte[8]
 h_arr half[8]
 w_arr word[8]
 bx = JBox{{a=x, b=y, c=x ^ y, d=(x as int) - (y as int), tag=0x5a, h=0x1234, w=0x89abcdef, s16=-17, s32=42, f=1.5, f2=-2.25}}
 pk = JPacked{{a=1, b=x, c=0x12345678, d=2}}
 cnt = 0
 for i..24:
  v0 = if (x & 3) == 0: _hlp_multi(x, y) elif (x & 3) == 1: _hlp_diamond(x, y, i) elif (x & 3) == 2: (_hlp_opt(x + i) ?? (y + 3)) else: _cold_if_inl(x + i, y)
  bx.a = if (v0 & 1) == 0: v0 + 1 else: ~v0
  p1, p2 = _hlp_match(v0 + i, y)
  arr[i & 7] = match (v0 & 7):
   0: p1 + p2
   1 | 2: _hlp_diamond(p1, p2, i)
   3..=5: (if p1 < p2: p2 - p1 else: p1 + 1)
   _: ~p2
  // Arithmetic consuming multi-arm if + jtab helpers (join retargeting!)
  e1 = (if (v0 & 4) != 0: p1 else: 0) * {k1} + (if (v0 & 8) != 0: 1 else: -p2)
  e2 = (if (v0 & 16) != 0: p1 + 1 else: p2) ^ (if (v0 & 32) != 0: ~p1 else: p2) ^ _if_jtab(v0, y) ^ _match_jtab(v0 + i, x)
  // Triangle csel patterns (`if cond: v = op(v)`)
  t1 = x; if (i & 1) == 0: t1 = -t1
  t2 = y; if (i & 2) != 0: t2 = ~t2
  t3 = v0; if (i & 3) == 1: t3 = t3 + 1
  t4 = p1; if x < y: t4 = 0
  // NZCV live flags + cset add/sub + duplicate cmp (`_peep_nzcv`)
  b_lt = x < y
  b_eq = x == y
  cnt += b_lt as uint
  cnt = cnt - (b_eq as uint) + 1
  if x < y: acc += 11
  if x == y: acc += 23
  if x > y: acc += 37
  // Rule 2e2 (`madd`/`msub`) + Rule 2f (same-reg imm fold)
  m_prod = (x & 0xffff) * (y & 0xffff)
  indep = bx.b ^ 0x55
  m1 = indep + m_prod
  m2 = indep - m_prod
  km = {imm_lo}
  kf = (km + km) ^ (km - km) ^ (x + km) ^ (y - km)
  // Rule 2g (`tbz`/`tbnz`, `cbz`/`cbnz`) + 2g4 (narrow before store, live & dead)
  if (acc & (1 << {bit_pos})) != 0: acc ^= {k3}
  if (x & (1 << {bit_pos2})) == 0: y += 5
  nb = (v0 & 0xff) as byte
  nh = (v0 & 0xffff) as half
  nw = (v0 & 0xffffffff) as word
  b_arr[i & 7] = nb
  h_arr[i & 7] = nh
  w_arr[i & 7] = nw
  keep_n = (nb as uint) + (nh as uint) + (nw as uint)
  b_arr[(i + 1) & 7] = ((e1 ^ e2) & 0xff) as byte
  // STLF narrow/wide + packed struct mutations & fmov round-trip
  bx.tag = nb; bx.h = nh; bx.w = nw
  pk.b = pk.b ^ v0; pk.a = nb; pk.c = nw
  bx.f = (bx.f + 0.25) * 1.125
  bx.f2 = (bx.f2 - 0.5) as f32
  fb = trust {{ load(&bx.f as const *uint) }}
  f2b = trust {{ load(&bx.f2 as const *word) }} as uint
  slot = i & 7
  old_a = arr[slot]
  arr[slot] = old_a ^ (e1 + e2 + t1 + t2 + t3 + t4)
  x = (x * 13 + arr[slot] + m1 + kf + keep_n) ^ (bx.tag as uint) ^ (bx.h as uint) ^ (bx.w as uint) ^ pk.b
  y = (y * 17 + m2 + cnt + fb + f2b) ^ bx.a ^ (pk.a as uint) ^ (pk.c as uint)
  acc = (acc * 31 + x + y) ^ (b_arr[slot] as uint) ^ (h_arr[slot] as uint) ^ (w_arr[slot] as uint)
 mb = MiniBuf{{len=0, cap=4, grows=0}}
 for i..20: mb.push_fast(((x + i * 7) & 0xff) as byte)
 acc ^= mb.len * 100 + mb.grows * 7 + (mb.data[mb.len - 1] as uint)
 acc ^= _pre_guard_sink(&bx, 0, y) + _pre_guard_sink(&bx, x | 3, y) + _pre_guard_sink(&bx, (x & ~3) | 1, y)
 acc ^= (_pre_opt_guard(&bx, 0) ?? 11) + (_pre_opt_guard(&bx, 5) ?? 22)
 hay = {_qq_str(hay)}
 acc ^= _pt_scan("Q", x) + _pt_scan(hay, y)
 if sp = _my_split(hay, hay[3..5]): acc ^= sp.0.len * 13 + sp.1.len * 29
 if sp2 = _my_split(hay, "ZZZ"): acc ^= sp2.0.len else: acc ^= 777
 // Exercise direct-x64 SROA fast-unpack guard against reversing `str.rsplit_once` to first-match.
 rs_in = "select<T>(cb Fn(T) T uses io"
 rl, rr = str.rsplit_once(rs_in, " ") else {{ acc ^= 9999; ("", "") }}
 acc ^= rl.len * 17 + rr.len * 43 + (rl[rl.len - 1] as uint) * 3 + (rr[0] as uint)
 if rpair = str.rsplit_once(rs_in, " "): acc ^= rpair.0.len * 19 + rpair.1.len * 53
 rp_l, rp_r = str.rsplit_once("a/b/c", "/") else {{ acc ^= 8888; ("", "") }}
 acc ^= rp_l.len * 23 + rp_r.len * 61 + (rp_l[rp_l.len - 1] as uint) + (rp_r[0] as uint)
 acc ^= _scan_all_bytes(hay, seed & 0xff)
 w_acc = acc
 w_arr uint[8] = [arr[0], arr[1], arr[2], arr[3], arr[4], arr[5], arr[6], arr[7]]
 for i..12:
  _wide_void({", ".join(w_args_call)})
 acc ^= w_acc
{vw_extra_call}
 dyn_chs byte[5] = [{needle_ch}, 0, 255, hay[0], hay[hay.len - 1]]
 for ci..5:
  ch = dyn_chs[ci]
  for lo..hay.len:
   if off = str.index_of_byte(hay[lo..], ch): acc = acc * 33 + off + lo + 1
   else: acc = acc * 33 + 999 + lo
 if offc = str.index_of_byte(hay[2..], {needle_ch}): acc ^= offc * 19 + 5
 acc

main() uses io mem{' state' if vw_call_mode != 1 else ''}:
 print_u(_make_tag(true) * 100 + _make_tag(false))
 print_i(_deep_join(1))
 for mode in [0, 2]: print_u(_guarded_tail(7, mode))
 print_u(_run_joins({s_init}))
 print_u(_run_joins({s_init + 1337}))
'''


# =============================================================================
# Category 2: tco — Self-TCO, Stack-Frame Aliasing, Additive/Shrinkwrap, Sibling
# =============================================================================

def gen_tco(rng: random.Random, seed: int, cat_idx: int) -> str:
    k1 = rng.randint(2, 19)
    k2 = rng.randint(3, 23)
    k3 = rng.randint(5, 31)
    sw_d1 = 1
    sw_d2 = rng.choice([2, 3])
    # Ensure base-case cutoff >= sw_d2 so unsigned `n - sw_d2` NEVER underflows!
    sw_k = rng.randint(sw_d2, 4)
    sw_c = rng.randint(1, 13)
    sw_n = rng.randint(9, 13)
    sret_sz = rng.choice([24, 32, 48, 64])
    sret_n = sret_sz // 8
    sib_args = rng.choice([4, 5, 6, 7])
    sib_nc = rng.choice([1, 2, 3])
    s_init = rng.randint(10, 500)

    def _sib_call_args(step: int) -> str:
        out = ["n - 1"]
        for i in range(1, sib_args):
            src = ((i + step) % (sib_args - 1)) + 1
            src2 = ((i + step + 1) % (sib_args - 1)) + 1
            if i <= sib_nc:
                out.append(f"((p{src} * {k1 + step} + p{src2}) ^ (n + {i * 7 + step}))")
            else:
                out.append(f"p{src}")
        return ", ".join(out)

    sib_ret_expr = " ^ ".join(f"(p{i} * {i * 11 + 3})" for i in range(1, sib_args))
    sib_init_args = ", ".join([str(rng.randint(18, 35))] + [str(rng.randint(1, 50) + i * 3) for i in range(1, sib_args)])

    sret_fields_init = ", ".join(f"acc + {i} * {k1}" for i in range(sret_n))
    sret_sum = " + ".join(f"r.v[{i}] * {i + 1}" for i in range(sret_n))

    return f'''mut _drop_trace = 1
mut _sw_calls = 0

struct TOwner: id uint
TOwner.close() uses state: _drop_trace = _drop_trace * 31 + id + 1

struct SRet: v uint[{sret_n}]
struct SPair: a, b uint
struct IBoxClob: v uint
iface IClobAcc: mix(a, b, c, d, e uint) uint
IBoxClob.mix(a, b, c, d, e uint) uint: v + a + b * 10 + c * 100 + d * 1000 + e * 10000

struct MCtx:
 base uint
 sub uint
 salt uint

// 1. Direct self-TCO with 6 mixed scalar args, arg permutation, & conditional non-tail exit
_direct_tco(n uint, a uint, b int, c i32, d byte, e uint) uint:
 if n == 0: return a ^ (b as uint) ^ ((c as int) as uint) ^ (d as uint) ^ e
 if (n & 7) == 5:
  return 1 + _direct_tco(n - 1, e + 1, -b + 3, (c + 5) as i32, (d + 1) as byte, a ^ n)
 if (n & 1) == 0:
  return _direct_tco(n - 1, e ^ (a * 3), b + (n as int), (c - 2) as i32, ((d as uint + 3) & 0xff) as byte, a + {k1})
 _direct_tco(n - 1, a + e, b - 1, (c ^ 7) as i32, d, e ^ (n * {k2}))

// 2. CRITICAL ALIASING TRAP: tail-position call passing `&local`! (MUST NOT reuse frame!)
_alias_local(n uint, prev const *uint, acc uint) uint:
 cur = n * {k1} + acc + 17
 pv = *prev
 next_acc = (acc * 13 + pv + cur) ^ (n << 2)
 if n == 0: return next_acc ^ cur
 _alias_local(n - 1, &cur, next_acc)

// 3. CRITICAL ALIASING TRAP: tail-position call passing stack array slice, `&arr2[i]`, & `arr.ptr`!
_alias_arr(n uint, prev []uint, p_el const *uint, acc uint) uint uses mem:
 arr uint[8]
 arr2 uint[8]
 for i..8:
  arr[i] = (acc + i * {k2} + n * 7) ^ (if i < prev.len: prev[i] else: *p_el)
  arr2[i] = arr[i] * 3 + i
 h = acc ^ arr[n & 7] ^ (*p_el * 3)
 if n == 0: return h
 if (n & 1) == 0:
  return _alias_arr(n - 1, arr[1..7], &arr2[n & 7], h + 1)
 ptr_v = trust {{ arr.ptr[2] }}
 _alias_arr(n - 1, arr[0..6], &arr2[5], h ^ ptr_v)

// 4. Self-recursion returning large sret struct & ?SRet
_rec_sret(n uint, acc uint) SRet:
 if n == 0: return SRet{{v=[{sret_fields_init}]}}
 if (n & 3) == 1:
  r = _rec_sret(n - 1, acc * 5 + n)
  r.v[0] += n * {k3}
  return r
 _rec_sret(n - 1, (acc * 7 + n) ^ 0x55aa)

_rec_opt_sret(n uint, acc uint) ?SRet:
 if n == 0: return if (acc & 1) == 0: SRet{{v=[{sret_fields_init}]}} else: none
 _rec_opt_sret(n - 1, acc + n * 3)

// 5. Auto-drop (`Owner.close()`) & `defer` in tail-position recursion (MUST NOT skip drops!)
_rec_drop(n uint, acc uint) uint uses state:
 o = TOwner{{id=n + 1}}
 defer {{ _drop_trace = _drop_trace * 17 + (n ^ 5) }}
 if n == 0: return acc + o.id
 _rec_drop(n - 1, acc * 3 + o.id)

// 6. >8 args (10 mixed GPR + FP args spilling to stack!) self-recursion
_rec_spill10(n uint, a1 uint, a2 int, f1 f64, a3 uint, f2 f32, a4 int, a5 uint, f3 f64, a6 uint) uint:
 if n == 0: return a1 ^ (a2 as uint) ^ a3 ^ (a4 as uint) ^ a5 ^ a6 ^ ((f1 * 4.0) as uint) ^ (((f2 as f64) * 4.0) as uint) ^ ((f3 * 4.0) as uint)
 _rec_spill10(n - 1, a6 + 1, a4 - 2, f3 + 0.25, a1 ^ n, (f2 + 0.5) as f32, a2 + 3, a3 + a5, f1 + 0.125, a5 ^ {k1})

// 7. Shrink-wrapped `fib`-style TCO (`try_emit_shrinkwrap`): unsigned, signed, side-effecting, & temp-slot pass 1
_sw_fib_u(n uint) uint:
 if n < {sw_k}: return n
 _sw_fib_u(n - {sw_d1}) + _sw_fib_u(n - {sw_d2})

_sw_fib_i(n int) int:
 if n <= {sw_k}: return {sw_c}
 _sw_fib_i(n - 1) + _sw_fib_i(n - 2)

_side_term(n uint) uint uses state:
 _sw_calls += 1
 (n * {k1} + _sw_calls) ^ (n >> 1)

_sw_side(n uint) uint uses state:
 if n <= {sw_k}: return {sw_c}
 _side_term(n) + _sw_side(n - 1)

_mk_pair(n uint) SPair: SPair{{a=n * {k1}, b=n * {k2} + 1}}
_sw_temp_pass1(n uint) uint:
 if n <= 1: return {sw_c}
 (_mk_pair(n).a + _mk_pair(n).b) + _sw_temp_pass1(n - 1)

// 8. General additive-accumulator TCO (`plan_tco == 2`) with mixed additive, direct-tail, and base arms
_add_tco_mix(n uint, k uint) uint:
 if n == 0: return k * 3 + 7
 match n & 3:
  0: (n * {k1} + k) + _add_tco_mix(n - 1, k + 1)
  1: _add_tco_mix(n - 1, k ^ n)
  2: (k + 11) + _add_tco_mix(n - 1, k + 2)
  _: return (n + k) + _add_tco_mix(n - 1, k + 3)

// 9. 3-way mutual sibling tail calls (`try_emit_sib_tail`, 4..7 args, `nc = {sib_nc}`, `has_clob`)
_sib_a(n uint, {", ".join(f"p{i} uint" for i in range(1, sib_args))}) uint:
 if n == 0: return ({sib_ret_expr}) ^ 0x1111
 _sib_b({_sib_call_args(1)})

_sib_b(n uint, {", ".join(f"p{i} uint" for i in range(1, sib_args))}) uint:
 if n == 0: return ({sib_ret_expr}) ^ 0x2222
 _sib_c({_sib_call_args(2)})

_sib_c(n uint, {", ".join(f"p{i} uint" for i in range(1, sib_args))}) uint:
 if n == 0: return ({sib_ret_expr}) ^ 0x3333
 _sib_a({_sib_call_args(3)})

// 10. Method sibling tail calls + Fallible sibling tail calls (`f(args)?`)
MCtx.step_a(n uint, x uint, y uint, z uint) uint:
 if n == 0: return base + sub + salt + x + y * 3 + z * 5
 self.step_b(n - 1, y ^ salt, z + base, (x * 3 + n) ^ sub)

MCtx.step_b(n uint, x uint, y uint, z uint) uint:
 if n == 0: return base ^ sub ^ salt ^ (x + y + z)
 self.step_a(n - 1, z + 1, (x + y) ^ base, y + n)

_fall_a(n uint, a uint, b uint, c uint) uint!bad|worse:
 if n == 0: return a + b * 3 + c * 7
 if n == 3 && (a & 1) == 1: fail bad
 _fall_b(n - 1, b ^ n, c + a, (a * 5 + 1) ^ b)?

_fall_b(n uint, a uint, b uint, c uint) uint!bad|worse:
 if n == 0: return a ^ (b * 11) ^ c
 if n == 2 && (b & 3) == 2: fail worse
 _fall_a(n - 1, c + 1, a ^ c, b + n)?

// 11. x64 Phase 2 regressions: leaf sibling tail + ptr-field RDI clobber, shrinkwrap 64b const, trust-array R8 inliner
_leaf_pair_sum(x, y uint) uint: x * 10 + y
_call_leaf_pair(p *SPair) uint: _leaf_pair_sum(99, p.b)
_call_nonleaf_pair(p *SPair) uint: _direct_tco(4, p.b, -3, 7, 2, p.a)
_sw_hc(n uint) uint:
 if n <= 1: return n
 (n ^ 0x123456789abcdef0) + _sw_hc(n - 1)
_g_r8_arr byte[16] = [3, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61]
_leaf_trust_r8(x, y, z uint) uint: trust {{ (_g_r8_arr[x] as uint) + y * 100 + z * 10000 }}
_call_trust_r8(a, b, c uint) uint:
 s = 0
 for i..4: s += _leaf_trust_r8(a + i, b + i, c + i)
 s

// 12. Direct AArch64 X2..X7 leaf/in_sib/cold_sid/iface/align_up clobber regressions
_clob_slow(x, a, b, c, d, e uint) uint uses io:
 s = a + b * 10 + c * 100 + d * 1000 + e * 10000 + x * 100000
 if s == 999999999: print_u(s)
 s
_clob_sib_fb(x, a, b, c, d, e uint) uint uses io:
 tmp = MCtx{{base=a sub=b salt=c}}
 if x == 0: return tmp.base + tmp.sub + tmp.salt
 _clob_slow(x, e, d, c, b, a)
MCtx.cold_h(a, b, c, d, e uint) uint uses io:
 r = base + a + b * 10 + c * 100 + d * 1000 + e * 10000
 if r == 999999999: print_u(r)
 r
MCtx.cold_self(a, b, c, d, e uint) uint uses io:
 s = a + b + c + d + e + base
 if s == 777777: return self.cold_h(e, d, c, b, a)
 s + sub + salt
_clob_iface(bx IClobAcc, flag, a, b, c, d, e uint) uint:
 if flag == 1: return bx.mix(e, d, c, b, a)
 a + b + c + d + e
_clob_align(a, b, c, d, e, f, g uint) uint:
 x = a + b + c; y = d + e + f; z = g ^ x; w = align_up(z + 3, 16)
 a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + x + y + z + w
_clob_par_cycles(x, a, b, c, d, e uint) uint uses io:
 tmp = MCtx{{base=a sub=b salt=c}}
 if x == 0: return tmp.base + tmp.sub + tmp.salt
 if x == 1: return _clob_slow(x, a, c, b, e, d)
 if x == 2: return _clob_slow(x, a, d + e, b, c, b)
 _clob_slow(x, a, e, b, c, d)
_clob_par_fld(x, a uint, p, q *SPair) uint uses io:
 tmp = MCtx{{base=x sub=a salt=0}}
 if x == 0: return tmp.base + tmp.sub
 _clob_slow(x, a, q.b, p.a, p.b, q.a)

main() uses io mem state:
 print_u(_direct_tco(40, {s_init}, -17, -99, 7, 123))
 root_v = {s_init + 77}
 print_u(_alias_local(14, &root_v, 11))
 seed_arr uint[4] = [3, 5, 7, 11]
 print_u(_alias_arr(10, seed_arr[..], &root_v, 19))
 r = _rec_sret(12, {s_init})
 print_u({sret_sum})
 ro1 = _rec_opt_sret(6, 2) ?? SRet{{}}
 ro2 = _rec_opt_sret(6, 3) ?? SRet{{v=[{sret_fields_init.replace("acc", "99")}]}}
 print_u(ro1.v[0] ^ ro2.v[0])
 print_u(_rec_drop(8, 5))
 print_u(_drop_trace)
 print_u(_rec_spill10(16, 1, -2, 1.5, 3, 2.5, -4, 5, 3.5, 6))
 print_u(_sw_fib_u({sw_n}))
 print_i(_sw_fib_i(-5))
 print_i(_sw_fib_i(0))
 print_i(_sw_fib_i({sw_n - 1}))
 print_u(_sw_side(10))
 print_u(_sw_calls)
 print_u(_sw_temp_pass1(9))
 print_u(_add_tco_mix(22, {k2}))
 print_u(_sib_a({sib_init_args}))
 ctx = MCtx{{base=17, sub=29, salt=43}}
 print_u(ctx.step_a(25, 3, 5, 7))
 fa1 = _fall_a(12, 2, 4, 6) !bad: 901 !worse: 902
 fa2 = _fall_a(12, 3, 5, 7) !bad: 901 !worse: 902
 print_u(fa1 ^ (fa2 * 13))
 sp_t = SPair{{a=11, b=23}}
 print_u(_call_leaf_pair(&sp_t) ^ _call_nonleaf_pair(&sp_t) ^ _sw_hc(5) ^ _call_trust_r8(1, 2, 3))
 ibx = IBoxClob{{v=6}}; sp_q = SPair{{a=43, b=71}}
 print_u(_clob_sib_fb(9, 1, 2, 3, 4, 5) ^ ctx.cold_self(777700, 10, 20, 30, 0) ^ _clob_iface(&ibx, 1, 1, 2, 3, 4, 5) ^ _clob_align(11, 22, 33, 44, 55, 66, 77))
 print_u(_clob_par_cycles(1, 1, 2, 3, 4, 5) ^ _clob_par_cycles(2, 1, 2, 3, 4, 5) ^ _clob_par_cycles(3, 1, 2, 3, 4, 5) ^ _clob_par_fld(4, 9, &sp_t, &sp_q))
'''


# =============================================================================
# Category 3: licm — Machine LICM, Dead FP Stores, Latch Dup, Dominated BCE, CSE
# =============================================================================

def gen_licm(rng: random.Random, seed: int, cat_idx: int) -> str:
    c1 = _rand_hex64(rng)
    c2 = _rand_hex64(rng)
    c3 = _rand_hex64(rng)
    m1 = rng.choice([3, 5, 7, 11, 13, 17, 29, 31])
    m2 = rng.choice([7, 9, 15, 19, 23, 37])
    sh1 = rng.randint(1, 15)
    sh2 = rng.randint(2, 20)
    f_c1 = round(rng.uniform(1.125, 9.875), 3)
    f_c2 = round(rng.uniform(0.125, 4.75), 3)
    outer_n = rng.randint(6, 12)
    inner_n = rng.randint(12, 24)
    s_init = rng.randint(5, 9999)

    return f'''import std/math

struct Row:
 a, b, c, d uint
 fx f64

// 1. Nested call-free inner loops (Machine LICM: 64-bit consts, pure ALU, FP consts, non-dom diamonds, live-out)
_nested_licm(seed uint, n_out uint, n_in uint) uint:
 total = seed ^ 0x123456789abcdef
 live_a = seed + 17
 live_b = seed * {m1} + 31
 live_f f64 = 1.25
 for i..n_out:
  inv_u = (seed * {m1} + i * {m2}) ^ (seed >> {sh1})
  inv_v = (i + 3) * {m2} + 19
  inv_f f64 = ((i + 1) as f64) * {f_c1} + {f_c2}
  inv_f32 f32 = (((i + 2) as f32) * 1.5 + 0.25)
  acc = total ^ inv_u
  facc f64 = live_f
  for j..n_in:
   k1 = {c1}
   k2 = {c2}
   pure_inv = (inv_u * {m1} + inv_v) ^ (inv_u >> {sh2})
   if (j & 3) == 1:
    acc = (acc ^ k1) + pure_inv + j
    facc = facc + inv_f * 0.5 + (inv_f32 as f64)
    if (acc & 0x1ff) == 0x155: continue
   elif (j & 3) == 2:
    acc = (acc + k2) ^ (pure_inv * 3)
    if j > n_in - 2 && (acc & 7) == 7: break
   else:
    acc = acc * 5 + ({c3} & 0xffff) + j
   facc = facc + (inv_f * 0.125)
  w = 0
  while w < n_in:
   if (w & 5) == 5 && (acc & 1) != 0:
    w += 2
    continue
   acc = (acc ^ {c1}) + ((inv_u ^ inv_v) + w)
   facc = facc + {f_c2}
   w++
  live_a = live_a ^ acc ^ inv_u
  live_b = live_b + inv_v + (math.f64_bits(facc) & 0xffffffff)
  live_f = facc * 0.5 + 0.125
  total = total * 13 + live_a + live_b
 total ^ live_a ^ live_b ^ math.f64_bits(live_f)

// 2. Aliasing pointer stores inside loops vs `_dead_fp_stores` / `min_esc_fp` / STLF!
_touch_ptr(p *uint, q *f64, k uint):
 *p = (*p * {m1} + k) ^ 0x5a5a
 *q = *q + 0.5

_xor_raw(p *uint, idx uint, mask uint) uses mem:
 trust {{ p[idx] = p[idx] ^ mask }}

_alias_fp_slots(seed uint, n uint) uint uses mem:
 pre1 = seed + 11
 pre2 = seed * 3 + 29
 esc_u = seed ^ 0x999
 esc_f f64 = 2.5
 arr uint[16]
 for i..16: arr[i] = seed + i * {m2} + 1
 post1 = seed * 7 + 5
 post2 = seed ^ 0x4444
 acc = pre1 ^ pre2
 for i..n:
  esc_u = esc_u + i * {m1} + 1
  esc_f = esc_f + 0.25
  pu = &esc_u
  pf = &esc_f
  v1 = *pu
  f1 = *pf
  *pu = v1 ^ (pre1 + i)
  *pf = f1 * 1.0 + 0.125
  idx = i & 15
  arr[idx] = arr[idx] + esc_u + post1
  _xor_raw(arr.ptr, idx, post2 + i * 3)
  if (i & 3) == 0:
   _touch_ptr(&esc_u, &esc_f, i + 1)
  acc = acc * 17 + esc_u + arr[idx] + math.f64_bits(esc_f)
  pre1 += 3; post1 ^= i + 7; post2 += arr[(idx + 1) & 15]
 acc ^ pre1 ^ pre2 ^ post1 ^ post2 ^ esc_u ^ math.f64_bits(esc_f)

// Large >4KiB stack frame testing shifted `add rd, x29, #1, lsl #12` in `min_esc_fp`
_alias_big_frame(seed uint) uint uses mem:
 pre = seed + 5
 pad byte[4200]
 pad[0] = (seed & 0xff) as byte
 pad[4199] = ((seed >> 3) & 0xff) as byte
 esc = seed * 11 + 3
 for i..12:
  esc = esc + i * 7 + 1
  p = &esc
  *p = *p ^ (pre + i)
  pre += *p & 0xff
 esc ^ pre ^ (pad[0] as uint) ^ (pad[4199] as uint)

// 3. Latch tail-duplication (`peep_latch_dup`), Dominated BCE (`peep_loop_opt`), & 2-insn address CSE
_latch_and_bce(xs []uint, ys []uint, rows []Row, seed uint) uint:
 n = if xs.len < ys.len: xs.len else: ys.len
 acc = seed
 for i..n:
  v = xs[i]
  if (v & 1) == 0:
   acc += v
   continue
  if (v & 2) == 0:
   acc ^= v * {m1}
   continue
  if (v & 4) == 0:
   acc = acc + ys[i] + i
   continue
  acc = (acc * 3 + v) ^ ys[i]
 wi = 0
 while wi < n:
  if (xs[wi] & 3) == 3:
   wi += 1
   continue
  acc ^= xs[wi] + wi * {m2}
  wi += 1
 for i..rows.len:
  a = rows[i].a
  b = rows[i].b
  c = rows[i].c
  d = rows[i].d
  rows[i].d = (a + b) ^ (c * {m1} + d + i)
  rows[i].fx = rows[i].fx + 0.5
  acc = acc * 11 + rows[i].d + math.f64_bits(rows[i].fx)
 acc

main() uses io mem:
 print_u(_nested_licm({s_init}, {outer_n}, {inner_n}))
 print_u(_alias_fp_slots({s_init}, 20))
 print_u(_alias_big_frame({s_init}))
 xs uint[24]; ys uint[24]; rows Row[16]
 for i..24:
  xs[i] = ({s_init} + i * {m1} + 3) ^ (i << 2)
  ys[i] = ({s_init} * 3 + i * {m2} + 7)
 for i..16:
  rows[i] = Row{{a=i * 3 + 1, b=i * 5 + 2, c=i * 7 + 3, d={s_init} ^ i, fx=(i as f64) * 0.25}}
 print_u(_latch_and_bce(xs[..], ys[..], rows[..], {s_init}))
'''


# =============================================================================
# Category 4: loops — C11 LoopVectorize, cloop.qq, Auto-Drop, AArch64 Loop Recognizers
# =============================================================================

def gen_loops(rng: random.Random, seed: int, cat_idx: int) -> str:
    k1 = rng.randint(3, 25)
    k2 = rng.randint(5, 37)
    stop_idx = rng.randint(7, 29)
    mask_v = rng.choice([7, 15, 31, 63])
    fwd_off = rng.choice([1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 23])
    bwd_off = rng.choice([1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 24])
    cp_lens = [0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, 65]
    rng.shuffle(cp_lens)
    cp_lens_sel = cp_lens[:10]
    mc_lens = [0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 128, 511, 512, 513]
    rng.shuffle(mc_lens)
    mc_lens_sel = mc_lens[:10]
    # Use per-category ordinal `cat_idx` so 1/4 of loops seeds ALWAYS hit 4128B (127-iter NEON outer chunk)!
    neon_big = (cat_idx % 4) == 0
    neon_len = 4128 if neon_big else rng.choice([31, 32, 33, 63, 64, 65, 127, 128, 193])
    cnt_byte_k = rng.choice([0, 42, 65, 127])
    stride_step = rng.choice([1, 2, 3, 5, 7, 11])
    stride_k = rng.choice([0, 1, 0x5a, 0xff])
    stride_n = rng.choice([0, 1, 3, 7, 15, 16, 17, 45, 77, 119])
    u4_n = rng.choice([0, 1, 3, 4, 5, 15, 16, 17, 37])
    s_init = rng.randint(10, 5000)

    return f'''import std/math
import std/str

// The second binding stays live in the loop invariant after the copy.
_inv_parts(s str) uint:
 dst = "init"
 a,b = str.split_once(s,",") ?? (s,"")
 dst = b
 i = 0
 while i < 1 inv b.len == dst.len: i++
 a.len * 10 + dst.len

mut _lp_drop_log = 1
struct LRes: tag uint
LRes.close() uses state: _lp_drop_log = _lp_drop_log * 37 + tag + 1

struct IterState:
 pos, lim, seed uint

IterState.next() ?uint:
 if pos >= lim: return none
 v = (pos * {k1} + seed) ^ 0x5a
 pos += 1
 v

// 1. C11 `-O2/-O3` LoopVectorize & `cloop.qq` `while a && b && c:` with side effects & closures
_pred_side(log *uint, x uint, tag uint) bool:
 *log = *log * 13 + tag + (x & 7)
 (x & {mask_v}) != ({mask_v} - 2)

_test_while_and(seed uint) uint:
 arr uint[36]
 for i..36: arr[i] = (seed + i * {k1} + 1) ^ (i << 1)
 arr[{stop_idx}] = 0xdead
 i = 0
 while i < 36 && arr[i] != 0xdead:
  i++
 log = 1
 hits = 0
 pred = |idx uint| {{ hits += 1; ((arr[idx] + hits) & 7) != 6 }}
 j = 0
 sum = 0
 while j < 36 && _pred_side(&log, arr[j], 1) && pred(j):
  if (arr[j] & 3) == 1:
   j++
   continue
  sum = sum * 7 + arr[j] + j
  if j > 20 && (sum & 15) == 9: break
  j++
 k_tot = 0
 for r..6:
  q = r
  while q < 24 && arr[q] != 0xdead && (q - r) < 8:
   k_tot = k_tot * 5 + arr[q]
   q++
 (i * 1000 + j * 10 + hits) ^ log ^ sum ^ k_tot

// 2. Inclusive ranges (`..=`, `UINT64_MAX`, mutating upper bound), filtered iter with `else break`, M3b auto-drop & `?`
_bump_hi(p *uint) uint:
 v = *p
 *p = v + 10
 v + 5

_filt_opt(x uint) ?uint:
 if (x % 7) == 0: none
 else: x + 1

_may_err(x uint) uint!boom:
 if (x & 15) == 13: fail boom
 x * 3 + 1

_test_ranges_drops(seed uint) uint!boom uses state:
 acc = 0
 start = 2
 for i in start..=_bump_hi(&start):
  acc = acc * 11 + i
 acc ^= start
 for i in 5..=5: acc = acc * 13 + i + 1
 for i in 7..=3: acc = acc * 13 + 999
 umax = 0xffffffffffffffff
 ucnt = 0
 for i in (umax - 3)..=umax:
  ucnt += 1
  acc ^= (i - (umax - 3)) + ucnt
 xs uint[12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
 for outer..3:
  for x in xs if (_filt_opt(x + outer * 3) else break) > 2:
   r1 = LRes{{tag=x}}
   defer {{ _lp_drop_log = _lp_drop_log * 7 + 2 }}
   if x == 4: continue
   acc = acc * 17 + r1.tag + outer
 st = IterState{{pos=0, lim=14, seed=seed}}
 while st.next() as v:
  r2 = LRes{{tag=(v & 15) + 1}}
  if (v & 3) == 1: continue
  if (v & 7) == 6: break
  mv = _may_err(v)?
  acc = acc * 19 + mv + r2.tag
 acc ^ _lp_drop_log

// 3. 3-stmt pure leaf `for x in s: acc = expr` reductions (`try_inline_iter_reduce`) + 4x scalar unroll (`try_unroll4`)
_red_u8(s []byte, init uint) uint:
 acc = init
 for x in s: acc = acc * 31 + (x as uint)
 acc

_red_i8(s []i8) int:
 acc int = 7
 for x in s: acc = acc * 13 + (x as int)
 acc

_red_i16(s []i16) int:
 acc int = -5
 for x in s: acc = acc + (if x < 0: -(x as int) else: (x as int))
 acc

_red_i32(s []i32) int:
 acc int = 11
 for x in s: acc = (acc ^ (x as int)) + 3
 acc

_red_u64(s []uint, init uint) uint:
 acc = init
 for x in s: acc = (acc * 7 + x) ^ (x >> 3)
 acc

_red_bool(s []bool) uint:
 acc = 0
 for x in s: acc = acc * 3 + (if x: 2 else: 1)
 acc

_unroll4_mix(n uint, k uint) uint:
 s_add = 0
 for i..n:
  t = i + 17
  t = (t * t) ^ (t >> 2)
  s_add += t
 s_xor = k
 for i..n:
  t = i + 3
  s_xor ^= (t * {k1}) + k
 s_and = 0xffffffffffffffff
 for i..n:
  s_and &= ((i * {k2} + 7) | 0xff00ff00)
 s_add ^ s_xor ^ s_and

// 4. AArch64 specialized loop recognizers: word-copy, dynamic memcpy, NEON byte count/classify, strided fill, FP AXPY/sum
_word_copy(dp *byte, sp const *byte, n uint) uses mem:
 for i..n: dp[i] = sp[i]

_dyn_memcpy(dp *byte, sp const *byte, n uint) uses mem:
 memcpy(dp, sp, n)

_neon_count_eq(p const *byte, lo uint, hi uint) uint uses mem:
 cnt = 0
 for k in lo..hi:
  if p[k] == {cnt_byte_k}: cnt++
 cnt

_neon_classify_if(p const *byte, n uint) uint uses mem:
 a = 0; b = 0; c_cnt = 0
 for i..n:
  c = p[i]
  if 'a' <= c <= 'z': a++
  elif '0' <= c <= '9': b++
  elif c == '_': c_cnt++
 a * 1000003 + b * 1009 + c_cnt

_neon_classify_match(p const *byte, n uint) uint uses mem:
 a = 0; b = 0; c_cnt = 0
 for i..n:
  c = p[i]
  match c:
   'A'..='Z': a++
   '0'..='9': b++
   '-' | '.': c_cnt++
   _: {{}}
 a * 1000003 + b * 1009 + c_cnt

_strided_le(p *byte, j0 uint, n uint, step uint) uint uses mem:
 j = j0
 while j <= n:
  p[j] = {stride_k}
  j += step
 j

_strided_lt(p *byte, j0 uint, n uint, step uint) uint uses mem:
 j = j0
 while j < n:
  p[j] = {stride_k ^ 0x33}
  j += step
 j

_fp_sum64(p const *f64, n uint) f64 uses mem:
 s f64 = 0.0
 for i..n: s += p[i]
 s

_axpy64(c *f64, b const *f64, n uint, a f64) uses mem:
 for j..n: c[j] += a * b[j]

_axpy_alias_scalar() f64 uses mem:
 buf f64[4] = [1.0, 2.0, 3.0, 4.0]
 a = 2.0; p = &a; b = buf.ptr
 trust:
  for j..1: p[j] += a * b[j]
 a

_axpy_overlap() f64 uses mem:
 c f64[6] = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0]
 a = 3.0; p = c.ptr
 trust:
  for j in 1..6: p[j] += a * p[j - 1]
 c[5]

_add_lane64(p *f64, i, n uint) uses mem:
 for j..n: p[j] += p[i]

struct _Body: x, y, vx, vy f64

// Both loops read the high vector lane as a separate scalar.
_update(p *_Body) uses mem:
 for i..3:
  for j in (i + 1)..3:
   dx = p[i].x - p[j].x
   dy = p[i].y - p[j].y
   p[j].vx += dx * dy
   p[j].vy += dy * dy
 for i..3:
  for j in (i + 1)..3:
   dx = p[i].x - p[j].x
   dy = p[i].y - p[j].y
   p[j].vx += dx * dx + dy * dy
   p[j].vy += p[i].y

_test_recognizers(seed uint) uint uses mem:
 acc = _unroll4_mix({u4_n}, seed) ^ _unroll4_mix(0, seed) ^ _unroll4_mix(3, seed) ^ _unroll4_mix(4, seed)
 wbuf byte[160]
 cp_lens uint[10] = [{", ".join(str(x) for x in cp_lens_sel)}]
 for li..10:
  n = cp_lens[li]
  for k..160: wbuf[k] = ((seed + k * 19 + li * 7 + 1) & 0xff) as byte
  trust {{ _word_copy(&wbuf[10 + {fwd_off}], &wbuf[10], n) }}
  for k..160: acc = acc * 31 + (wbuf[k] as uint)
  for k..160: wbuf[k] = ((seed + k * 23 + li * 11 + 3) & 0xff) as byte
  trust {{ _word_copy(&wbuf[10], &wbuf[10 + {bwd_off}], n) }}
  for k..160: acc = acc * 31 + (wbuf[k] as uint)
  trust {{ _word_copy(&wbuf[20], &wbuf[20], n) }}
  acc ^= wbuf[20 + (n & 31)] as uint
 mbuf byte[600]
 mc_lens uint[10] = [{", ".join(str(x) for x in mc_lens_sel)}]
 for li..10:
  n = mc_lens[li]
  for k..600: mbuf[k] = ((seed + k * 13 + li * 5 + 2) & 0xff) as byte
  trust {{ _dyn_memcpy(&mbuf[20 + {fwd_off}], &mbuf[20], n) }}
  for k..600: acc = acc * 17 + (mbuf[k] as uint)
  for k..600: mbuf[k] = ((seed + k * 29 + li * 3 + 7) & 0xff) as byte
  trust {{ _dyn_memcpy(&mbuf[20], &mbuf[20 + {bwd_off}], n) }}
  for k..600: acc = acc * 17 + (mbuf[k] as uint)
 nbuf byte[{neon_len}]
 for k..{neon_len}: nbuf[k] = ((seed + k * 37 + 11) & 0x7f) as byte
 trust:
  acc ^= _neon_classify_if(&nbuf[0], {neon_len})
  acc ^= _neon_classify_match(&nbuf[0], {neon_len})
  acc ^= _neon_classify_if(&nbuf[0], 0) + _neon_classify_if(&nbuf[0], 1) + _neon_classify_match(&nbuf[0], 31)
  acc ^= _neon_count_eq(&nbuf[0], 0, {neon_len}) * 19 + _neon_count_eq(&nbuf[0], 3, {neon_len}) * 7 + _neon_count_eq(&nbuf[0], 5, 5)
 sbuf byte[140]
 for k..140: sbuf[k] = ((k * 7 + 3) & 0xff) as byte
 trust:
  j_end1 = _strided_le(&sbuf[0], 2, {stride_n}, {stride_step})
  j_end2 = _strided_lt(&sbuf[0], 1, {stride_n}, {stride_step})
  acc ^= j_end1 * 13 + j_end2 * 29
 for k..140: acc = acc * 31 + (sbuf[k] as uint)
 b_sl byte[9] = [1, 2, 255, 0, 128, 7, 9, 13, 42]
 i8_sl i8[6] = [-128, -1, 0, 1, 63, 127]
 i16_sl i16[5] = [-32000, -17, 0, 42, 30000]
 i32_sl i32[5] = [-100000, -1, 0, 77, 100000]
 u64_sl uint[5] = [seed, seed + 11, seed * 3, 0x123456789, 99]
 bl_sl bool[6] = [true, false, true, true, false, true]
 acc ^= _red_u8(b_sl[..], 17) ^ _red_u8(b_sl[0..0], 17)
 acc ^= (_red_i8(i8_sl[..]) as uint) ^ (_red_i16(i16_sl[..]) as uint) ^ (_red_i32(i32_sl[..]) as uint)
 acc ^= _red_u64(u64_sl[..], 5) ^ _red_bool(bl_sl[..])
 fa f64[16]; fb f64[16]
 for k..16:
  fa[k] = -1.0
  fb[k] = 1.0 - 7.450580596923828e-9
 trust:
  _axpy64(&fa[0], &fb[0], 16, 1.0 + 7.450580596923828e-9)
  fsum = _fp_sum64(&fa[0], 16)
  acc ^= math.f64_bits(fa[0]) ^ math.f64_bits(fsum)
 acc ^= math.f64_bits(_axpy_alias_scalar()) ^ math.f64_bits(_axpy_overlap())
 // i=1 must reload the doubled source. i=3 is disjoint and leaves one scalar tail.
 for i in [1, 3]:
  v f64[4] = [1.0, 2.0, 3.0, 4.0]
  _add_lane64(v.ptr, i, if i == 1: 4 else: 3)
  for j..4: acc = acc * 31 + math.f64_bits(v[j])
 bodies _Body[3] = [_Body{{x=7.0 y=8.0}}, _Body{{x=4.0 y=6.0}}, _Body{{x=2.0 y=3.0}}]
 _update(bodies.ptr)
 for b in bodies:
  acc = (acc * 31 + math.f64_bits(b.vx)) * 31 + math.f64_bits(b.vy)
  if b.vx == 0.0: continue
  for c in bodies if c.x < b.x: acc ^= math.f64_bits(b.vx - c.vx)
 acc

main() uses io mem state:
 print_u(_inv_parts("head,tail"))
 digits byte[2] = ['4','2']
 print_u(str.parse_u64(digits) !badint: 999)
 print_i(str.parse_i64(digits) !badint: 999)
 parts byte[3] = ['a',',','b']
 left,right = str.split_once(parts,",") ?? ("","")
 print_u(10 * left.len + right.len)
 print_u(_test_while_and({s_init}))
 r1 = _test_ranges_drops({s_init}) !boom: 77777
 r2 = _test_ranges_drops({s_init + 13}) !boom: 88888
 print_u(r1 ^ (r2 * 13) ^ _lp_drop_log)
 print_u(_test_recognizers({s_init}))
'''


# =============================================================================
# Category 5: abi — Wide Args, 17..64B sret, Closures, iface in Loops, IEEE-754
# =============================================================================

def gen_abi(rng: random.Random, seed: int, cat_idx: int) -> str:
    k1 = rng.randint(2, 19)
    k2 = rng.randint(3, 29)
    sret_sz = rng.choice([17, 24, 32, 40, 48, 64])
    n_args = rng.choice([9, 10, 11, 12, 13, 14])
    s_init = rng.randint(5, 5000)

    if sret_sz == 17:
        sret_decl = "struct SBig: b byte[17]"
        sret_mk = (
            "mk_sbig(k uint) SBig:\n"
            " s SBig\n"
            " for i..17: s.b[i] = ((k + i * 11 + 3) & 0xff) as byte\n"
            " s\n"
        )
        sret_hash = (
            "hash_sbig(s SBig) uint:\n"
            " h = 0\n"
            " for i..17: h = h * 131 + (s.b[i] as uint) + i\n"
            " h\n"
        )
        sret_upd_val = (
            "upd_sbig_val(s SBig, k uint) SBig:\n"
            " out SBig\n"
            " for i..17: out.b[i] = ((s.b[16 - i] as uint + k + i) & 0xff) as byte\n"
            " out\n"
        )
        sret_upd_ptr = (
            "upd_sbig_ptr(p const *SBig, k uint) SBig:\n"
            " out SBig\n"
            " for i..17: out.b[i] = ((p.b[16 - i] as uint ^ (k + i * 3)) & 0xff) as byte\n"
            " out\n"
        )
    else:
        nu = sret_sz // 8
        sret_decl = f"struct SBig: v uint[{nu}]"
        sret_mk = (
            f"mk_sbig(k uint) SBig:\n"
            f" s SBig\n"
            f" for i..{nu}: s.v[i] = k * {k1} + i * {k2} + 7\n"
            f" s\n"
        )
        sret_hash = (
            f"hash_sbig(s SBig) uint:\n"
            f" h = 0\n"
            f" for i..{nu}: h = h * 31 + s.v[i] + i\n"
            f" h\n"
        )
        sret_upd_val = (
            f"upd_sbig_val(s SBig, k uint) SBig:\n"
            f" out SBig\n"
            f" for i..{nu}: out.v[i] = s.v[{nu - 1} - i] * 3 + k + i\n"
            f" out\n"
        )
        sret_upd_ptr = (
            f"upd_sbig_ptr(p const *SBig, k uint) SBig:\n"
            f" out SBig\n"
            f" for i..{nu}: out.v[i] = (p.v[{nu - 1} - i] ^ (k + i * 5)) + 1\n"
            f" out\n"
        )

    arg_specs = [
        ("a0", "int", "-17", "(a0 as uint)"),
        ("a1", "f64", "1.5", "math.f64_bits(a1)"),
        ("a2", "uint", str(s_init), "a2"),
        ("a3", "f32", "-2.25", "f32_bits(a3)"),
        ("a4", "S16", "S16{x=11, y=22}", "(a4.x ^ (a4.y * 3))"),
        ("a5", "str", '"abi_slice"', "(a5.len * 13 + (a5[0] as uint))"),
        ("a6", "i16", "-321", "((a6 as int) as uint)"),
        ("a7", "f64", "3.75", "math.f64_bits(a7)"),
        ("a8", "[]uint", "sl[..]", "(if a8.len > 0: a8[0] + a8[a8.len - 1] else: 0)"),
        ("a9", "byte", "0xab", "(a9 as uint)"),
        ("a10", "f32", "4.5", "f32_bits(a10)"),
        ("a11", "i32", "-98765", "((a11 as int) as uint)"),
        ("a12", "uint", "0x123456789", "a12"),
        ("a13", "f64", "-0.5", "math.f64_bits(a13)"),
    ][:n_args]

    sig_params = ", ".join(f"{n} {t}" for n, t, _, _ in arg_specs)
    call_vals = ", ".join(v for _, _, v, _ in arg_specs)
    mix_lines = "\n".join(f" h = h * 31 + ({expr}) + {i + 1}" for i, (_, _, _, expr) in enumerate(arg_specs))

    return f'''import std/math

struct S16: x, y uint
{sret_decl}

struct Sub3: a, b, c uint
struct Outer3: pad uint, inn Sub3

struct SelfHolder:
 x Sub3
 y Sub3

// Direct-to-dest partial struct literal (`try_assign_struct`) + nested sret alias (`o.inn = f(&o)`)
SelfHolder.copy_partial():
 x = Sub3{{a=y.c, c=y.a}}

_flip_nested(o const *Outer3) Sub3:
 Sub3{{a=o.inn.c, b=o.inn.b, c=o.inn.a}}

f32_bits(x f32) uint:
 w word = 0
 trust {{ memcpy(&w, &x, 4) }}
 w as uint

f32_from_bits(u uint) f32:
 w = u as word
 x f32 = 0.0
 trust {{ memcpy(&x, &w, 4) }}
 x

id_f64(x f64) f64: x
id_f32(x f32) f32: x
b2u(b bool) uint: if b: 1 else: 0

{sret_mk}
{sret_hash}
{sret_upd_val}
{sret_upd_ptr}

wide_sret({sig_params}) SBig:
 h = 0x9e37
{mix_lines}
 mk_sbig(h)

opt_sbig(ok bool, k uint) ?SBig:
 if !ok: return none
 mk_sbig(k)

chain_opt_sbig(ok bool, k uint) ?SBig:
 x = opt_sbig(ok, k)?
 upd_sbig_val(x, k + 5)

iface Worker:
 step(x uint, f f64, s SBig) SBig

struct WAdd:
 bias uint
 scale f64

WAdd.step(x uint, f f64, s SBig) SBig:
 upd_sbig_val(s, x + bias + ((f * scale) as uint))

struct WMul:
 mult uint
 cb Fn(uint) uint

WMul.step(x uint, f f64, s SBig) SBig:
 k = (cb)(x * mult + (math.f64_bits(f) & 0xff))
 upd_sbig_ptr(&s, k)

_test_wide_sret_and_iface(seed uint) uint uses mem:
 sl uint[4] = [seed, seed + 3, seed * 5, seed ^ 0xaa]
 r1 = wide_sret({call_vals})
 fp = wide_sret
 r2 = fp({call_vals})
 sb = r1
 sb = upd_sbig_val(sb, seed)
 sb = upd_sbig_ptr(&sb, seed + 1)
 sarr SBig[3] = [r1, r2, sb]
 sarr[1] = upd_sbig_val(sarr[1], 19)
 sarr[2] = upd_sbig_ptr(&sarr[2], 23)
 o1 = chain_opt_sbig(true, seed) ?? mk_sbig(1)
 o2 = chain_opt_sbig(false, seed) ?? mk_sbig(2)
 // Direct-to-dest partial struct literal & nested sret alias
 sh = SelfHolder{{x=Sub3{{a=1, b=2, c=3}}, y=Sub3{{a=seed, b=seed + 1, c=seed + 2}}}}
 sh.copy_partial()
 out3 = Outer3{{pad=9, inn=Sub3{{a=10, b=20, c=30}}}}
 out3.inn = _flip_nested(&out3)
 c_a = seed + 5
 c_b int = -13
 c_f f64 = 1.5
 c_s = S16{{x=7, y=9}}
 mut_cnt = 0
 cl Fn(uint) uint = |d| {{
  mut_cnt += 1
  c_a = (c_a * 3 + d + mut_cnt) ^ c_s.x
  c_b = c_b + (d as int) - 2
  c_f = c_f + 0.25
  inner = |z uint| c_a + (c_b as uint) + z + c_s.y + (math.f64_bits(c_f) & 0xffff)
  inner(d + mut_cnt)
 }}
 w1 = WAdd{{bias=17, scale=2.0}}
 w2 = WMul{{mult=3, cb=cl}}
 ws Worker[2] = [&w1, &w2]
 cur = sb
 acc = hash_sbig(r1) ^ hash_sbig(r2) ^ hash_sbig(sarr[1]) ^ hash_sbig(sarr[2]) ^ hash_sbig(o1) ^ hash_sbig(o2)
 acc ^= sh.x.a * 7 + sh.x.b * 11 + sh.x.c * 13 + out3.inn.a * 3 + out3.inn.b * 5 + out3.inn.c * 17
 for i..12:
  cur = ws[i & 1].step(i + 1, (i as f64) * 0.5 + 1.0, cur)
  acc = acc * 19 + hash_sbig(cur)
 c_a += 77
 cl2 Fn(uint) uint = |d| {{ c_a += d; c_a ^ mut_cnt }}
 acc ^= (cl2)(23)
 acc ^ c_a ^ mut_cnt ^ (c_b as uint) ^ math.f64_bits(c_f)

_fp_tree_and_edges(seed uint) uint:
 pz = id_f64(0.0)
 nz = -pz
 pinf = id_f64(1.0) / pz
 ninf = id_f64(1.0) / nz
 qnan = math.nan()
 dnan = pz / pz
 acc = 0
 acc = acc * 31 + math.f64_bits(pz)
 acc = acc * 31 + math.f64_bits(nz)
 acc = acc * 31 + math.f64_bits(nz + nz)
 acc = acc * 31 + math.f64_bits(nz + pz)
 acc = acc * 31 + math.f64_bits(pz - pz)
 acc = acc * 31 + math.f64_bits(nz * 3.0)
 acc = acc * 31 + math.f64_bits(math.abs_f(nz))
 acc = acc * 31 + math.f64_bits(math.floor(nz))
 acc = acc * 31 + math.f64_bits(math.ceil(nz))
 acc = acc * 31 + math.f64_bits(math.trunc(nz))
 acc = acc * 31 + math.f64_bits(math.round(nz))
 acc = acc * 31 + math.f64_bits(math.round(-0.5))
 acc = acc * 31 + math.f64_bits(math.round(0.5))
 acc = acc * 31 + math.f64_bits(math.floor(-1.25))
 acc = acc * 31 + math.f64_bits(math.ceil(-1.25))
 // `ucvtf_fix_d` fixed-point scaling `(uint as f64) * 2^-k` for k = 1, 8, 53, 64
 ubig = seed * 0x0101010101010101 + 1
 acc ^= math.f64_bits((ubig as f64) * 0.5) ^ math.f64_bits((ubig as f64) * 0.00390625)
 acc ^= math.f64_bits((ubig as f64) * 1.1102230246251565e-16) ^ math.f64_bits((ubig as f64) * 5.421010862427522e-20)
 s_vals f64[7] = [nz, pz, 4.0, 2.25, -1.0, -0.0001, pinf]
 for i..7:
  v = id_f64(s_vals[i])
  r = math.sqrt(v)
  cmp_bit = if i < 4: 1 else: 2
  acc = acc * 31 + math.f64_bits(r) + cmp_bit
 acc = acc * 31 + math.f64_bits(math.sqrt(qnan))
 s32_vals f32[6] = [-id_f32(0.0), id_f32(0.0), id_f32(9.0), id_f32(-1.0), id_f32(-0.25), f32_from_bits(0x7fc00000)]
 for i..6:
  r32 = math.sqrt_f32(id_f32(s32_vals[i]))
  acc = acc * 31 + f32_bits(r32)
 nbits = 0
 if math.is_nan(dnan): nbits |= 1
 if qnan == qnan: nbits |= 2
 if qnan != qnan: nbits |= 4
 if qnan < 0.0: nbits |= 8
 if qnan <= 0.0: nbits |= 16
 if qnan > 0.0: nbits |= 32
 if qnan >= 0.0: nbits |= 64
 if dnan < 1.0: nbits |= 128
 if dnan != dnan: nbits |= 256
 while qnan < 10.0 {{ nbits |= 512; break }}
 fc1 = if qnan < 1.0: 11.5 else: 22.5
 fc2 = if qnan >= 1.0: 33.5 else: 44.5
 fc3 = if nz == pz: 55.5 else: 66.5
 acc ^= nbits * 131 + math.f64_bits(fc1) + math.f64_bits(fc2) + math.f64_bits(fc3)
 x = ((seed & 63) as f64) * 0.25 + 1.125
 y = (((seed >> 6) & 63) as f64) * 0.5 + 2.25
 z = (((seed >> 12) & 31) as f64) * 0.125 + 0.5
 tree = ((x + y) * (y - z) + (x * z - y * 0.5)) / (1.0 + math.abs_f(x - z)) + (if x < y: x * 2.0 else: y * 0.5)
 t32 = ((tree as f32) * id_f32(1.25) - id_f32(0.375)) as f64
 subn = math.f64_from_bits(1)
 subn2 = (subn + subn) * 4.0
 acc ^= math.f64_bits(tree) ^ math.f64_bits(t32) ^ math.f64_bits(subn2) ^ math.f64_bits(math.sqrt(subn))
 acc ^= (id_f64(-9223372036854775808.0) as int) as uint
 acc ^= id_f64(9223372036854775808.0) as uint
 acc ^= (id_f64(9007199254740992.0) as uint) ^ (id_f64(-9007199254740992.0) as int) as uint
 acc ^ b2u(ninf < -1e300) ^ (b2u(pinf > 1e300) << 1)

_rate(n uint) WAdd: WAdd{{bias=n * 2 scale=(n as f64) * 1.5}}
_billed(n uint, fee f64, quote fn(uint) WAdd) f64:
 cost = if n < 12: n else: quote(n).bias
 (cost as f64) + fee

// x64 Phase 2 regressions: depth-2 inlined FP vs live xmm, fp binop index float-cast clobber, aliased struct assign
_inl_fp2(x f64) f64: x * 1.5 + 0.25
_inl_fp1(a uint) f64: _inl_fp2((a as f64) + 1.0)
_x64_fp_regs(n uint) uint:
 acc = 10.5; bias = 3.25
 for i..n: acc += _inl_fp1(i) + bias
 xs f64[4] = [10.0, 20.0, 30.0, 40.0]
 v = acc + xs[(1.5 * 2.0) as uint]
 s = S16{{x=17, y=42}}
 p = &s
 s = S16{{x=p.y, y=p.x}}
 math.f64_bits(v) ^ (s.x * 100 + s.y)

_tuple_rebind(s str, x f64) uint:
 s, x = ("xy", 3.5 as f32)
 s.len * 10 + (x * 2.0) as uint

// Direct-backend StoreCombine stack-aliasing regressions (bug1_store_combine)
_sc_be32_self(v0 word) word uses mem:
 v word = v0; p = (&v) as *byte
 p[0] = (v >> 24) as byte; p[1] = (v >> 16) as byte
 p[2] = (v >> 8) as byte; p[3] = v as byte
 v
_sc_be64_self(v0 uint) uint uses mem:
 v uint = v0; p = (&v) as *byte
 p[0] = (v >> 56) as byte; p[1] = (v >> 48) as byte; p[2] = (v >> 40) as byte; p[3] = (v >> 32) as byte
 p[4] = (v >> 24) as byte; p[5] = (v >> 16) as byte; p[6] = (v >> 8) as byte; p[7] = v as byte
 v
_sc_alias_off() uint uses mem:
 off uint = 0; p = (&off) as *byte; v uint = 0x55000001
 p[off] = v as byte; p[off + 1] = (v >> 8) as byte
 p[off + 2] = (v >> 16) as byte; p[off + 3] = (v >> 24) as byte
 off

main() uses io mem:
 print_u(_tuple_rebind("older", 1.0))
 print_u(_test_wide_sret_and_iface({s_init}))
 print_u(_fp_tree_and_edges({s_init}))
 print_u(_x64_fp_regs(6))
 print_u((_sc_be32_self(0x11223344 as word) as uint) ^ _sc_be64_self(0x0102030405060708) ^ _sc_alias_off())
 for n in [11, 12]: print_u((_billed(n, 0.25, _rate) * 4.0) as uint)
'''


# =============================================================================
# Category 6: large_branch — Large-Function Displacement Stress (>8192 words & ~2000 boundary)
# =============================================================================

def gen_large_branch(rng: random.Random, seed: int, cat_idx: int) -> str:
    # Use per-category ordinal `cat_idx` so every parity & variant is hit uniformly!
    #   cat_idx % 4 == 0: ~2000-word boundary (peep_sink_entry/latch_dup/licm/cfg_dce cutoffs)
    #   cat_idx % 4 == 1: >9000-word SINGLE forward `if` crossing +8192 words (`tbz`/`tbnz` range!)
    #   cat_idx % 4 == 2: >9000-word SINGLE backward `while` loop crossing -8192 words!
    #   cat_idx % 4 == 3: >9000-word function with leading `crc32_u64` (stresses out-of-line `tbz` stub flush!)
    mode = cat_idx % 4
    bit_fwd = rng.randint(0, 30)
    bit_bwd = rng.randint(0, 30)
    s_init = rng.randint(10, 9999)

    def _emit_blocks(count: int, indent: str) -> str:
        lines: List[str] = []
        for idx in range(count):
            op = idx % 6
            c_big = _rand_hex64(rng) if (idx % 5 == 0) else hex(rng.randint(3, 4091))
            m = rng.choice([3, 5, 7, 11, 13, 17, 19, 29])
            sh = rng.randint(1, 15)
            if op == 0:
                lines.append(f"{indent}a = ((a * {m} + b + {idx}) ^ {c_big}) + (c >> {sh})")
                lines.append(f"{indent}b = (b ^ (a << {sh % 7 + 1})) + arr[{idx & 7}]")
            elif op == 1:
                lines.append(f"{indent}if (a & (1 << {idx % 31})) != 0: c = (c ^ a) + {m} else: c = c - (b & 0xff) + 1")
                lines.append(f"{indent}arr[{idx & 7}] = arr[{idx & 7}] ^ c")
            elif op == 2:
                lines.append(f"{indent}d = if (b & 3) == 0: a + 1 elif (b & 3) == 1: ~a else: a ^ b")
                lines.append(f"{indent}a = a + d * {m} + {idx}")
            elif op == 3:
                lines.append(f"{indent}t = (a & 0xfff) * {m} + (b & 0xfff)")
                lines.append(f"{indent}b = (b ^ t) + ((c & 0xff) * {idx + 1})")
            elif op == 4:
                lines.append(f"{indent}if (c & 7) == {idx & 7}: arr[{(idx + 1) & 7}] += a ^ {c_big}")
                lines.append(f"{indent}c = (c * 3 + arr[{(idx + 1) & 7}]) ^ b")
            else:
                lines.append(f"{indent}m_v = match (a & 3) {{ 0: b + {m}, 1: c ^ {idx}, 2: ~b, _: a - c }}")
                lines.append(f"{indent}a = (a ^ m_v) + {idx + 3}")
        return "\n".join(lines)

    if mode == 0:
        # ~2000 instructions: crosses peep_sink_entry (1800) / latch_dup (1900) / licm (2000) / cfg_dce (2048)
        fwd_body = _emit_blocks(rng.randint(85, 115), "  ")
        bwd_body = _emit_blocks(rng.randint(50, 70), "  ")
        crc_prefix = ""
    elif mode == 1:
        # SINGLE forward `if` body >9000 AArch64 words (pushes forward `tst+b.cc`/`tbz` past +8192 words!)
        fwd_body = _emit_blocks(rng.randint(680, 740), "  ")
        bwd_body = _emit_blocks(30, "  ")
        crc_prefix = ""
    elif mode == 2:
        # SINGLE backward `while` loop >9000 AArch64 words (pushes backward `tbz`/`b.cc` past -8192 words!)
        fwd_body = _emit_blocks(30, "  ")
        bwd_body = _emit_blocks(rng.randint(680, 740), "  ")
        crc_prefix = ""
    else:
        # Leading `crc32_u64` followed by >9000 words of non-CRC code (stresses `a64_crc.flush_crc_stubs` `tbz` range!)
        fwd_body = _emit_blocks(rng.randint(660, 720), "  ")
        bwd_body = _emit_blocks(25, "  ")
        crc_prefix = " a ^= (crc32_u64(0xffffffff as word, seed ^ flag) as uint)\n"

    return f'''_big_fn(seed uint, flag uint, take_fwd bool) uint:
 a = seed ^ 0x9e3779b97f4a7c15
 b = seed * 17 + 31
 c = seed * 37 + 73
 arr uint[8] = [1, 3, 5, 7, 11, 13, 17, 19]
{crc_prefix} if take_fwd && (flag & (1 << {bit_fwd})) != 0:
{fwd_body}
 else:
  a = a ^ (b * 13) + 555
 if (flag & 1) == 0:
  b = (b ^ a) + 777
 else:
  a = a + (c ^ 0x1234)
 iters = 0
 while iters < 2 && (flag & (1 << {bit_bwd})) != 0:
  iters += 1
{bwd_body}
  if iters == 1 && (a & 1) == 9: continue
 a ^ (b * 3) ^ (c * 7) ^ arr[0] ^ arr[7]

main() uses io:
 f_on = (1 << {bit_fwd}) | (1 << {bit_bwd}) | 1
 f_off = 0
 print_u(_big_fn({s_init}, f_on, true))
 print_u(_big_fn({s_init}, f_on, false))
 print_u(_big_fn({s_init + 17}, f_off, true))
'''


GENERATORS: Dict[str, Callable[[random.Random, int, int], str]] = {
    "joins": gen_joins,
    "tco": gen_tco,
    "licm": gen_licm,
    "abi": gen_abi,
    "loops": gen_loops,
    "large_branch": gen_large_branch,
}


# =============================================================================
# Subprocess Execution & Multi-Backend Differential Oracle
# =============================================================================

@dataclass
class BackendRes:
    backend: str
    status: str  # PASS | FAIL | DIFF | CRASH | SKIP
    rc: int = 0
    stdout: str = ""
    stderr: str = ""
    detail: str = ""
    elapsed_ms: float = 0.0


@dataclass
class SeedReport:
    seed: int
    category: str
    cat_idx: int
    ref_ok: bool
    ref_rc: int
    ref_stdout: str
    ref_stderr: str
    results: Dict[str, BackendRes] = field(default_factory=dict)
    source: str = ""


def _base_env(tmp_dir: Path, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = os.environ.copy()
    env.setdefault("QQ_STD", str(STD_DIR))
    env["TMPDIR"] = str(tmp_dir)
    if extra:
        env.update(extra)
    return env


def _run_cmd(
    cmd: Sequence[str],
    timeout_s: float,
    cwd: Path,
    env: Dict[str, str],
) -> Tuple[int, str, str, bool]:
    proc = subprocess.Popen(
        list(cmd),
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout_s)
        return proc.returncode, out, err, False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            out, err = proc.communicate(timeout=2.0)
        except Exception:
            out, err = "", ""
        return -9, out, err, True


def _short_diff(ref_name: str, ref_out: str, got_name: str, got_out: str, max_lines: int = 24) -> str:
    lines = list(
        difflib.unified_diff(
            ref_out.splitlines(keepends=True),
            got_out.splitlines(keepends=True),
            fromfile=ref_name,
            tofile=got_name,
            n=2,
        )
    )
    if len(lines) > max_lines:
        lines = lines[:max_lines] + [f"... ({len(lines) - max_lines} more diff lines)\n"]
    return "".join(lines).rstrip()


def _compare(backend: str, ref_rc: int, ref_out: str, rc: int, out: str, err: str, timed_out: bool, elapsed_ms: float) -> BackendRes:
    if timed_out:
        return BackendRes(backend, "CRASH", rc, out, err, "timeout", elapsed_ms)
    if rc < 0:
        return BackendRes(backend, "CRASH", rc, out, err, f"killed by signal {-rc}: {err.strip()[:160]}", elapsed_ms)
    if rc != ref_rc:
        kind = "CRASH" if rc >= 128 else "DIFF"
        return BackendRes(
            backend, kind, rc, out, err,
            f"exit_code {rc} != interp {ref_rc}; stderr={err.strip()[:160]!r}",
            elapsed_ms,
        )
    if out != ref_out:
        return BackendRes(
            backend, "DIFF", rc, out, err,
            _short_diff("interp", ref_out, backend, out, max_lines=18),
            elapsed_ms,
        )
    return BackendRes(backend, "PASS", rc, out, err, "", elapsed_ms)


def _run_build_and_exec(
    backend: str,
    qq: Path,
    build_flags: Sequence[str],
    src: Path,
    out_bin: Path,
    runner_prefix: Sequence[str],
    sdir: Path,
    timeout_s: float,
    ref_rc: int,
    ref_out: str,
) -> BackendRes:
    t0 = time.perf_counter()
    env = _base_env(sdir)
    rc, bout, berr, to = _run_cmd([str(qq), "build", *build_flags, "-o", str(out_bin), str(src)], timeout_s, ROOT, env)
    if to:
        return BackendRes(backend, "CRASH", rc, bout, berr, "build timeout", (time.perf_counter() - t0) * 1e3)
    if rc != 0:
        kind = "CRASH" if rc < 0 else "FAIL"
        msg = (berr or bout).strip()[:220]
        return BackendRes(backend, kind, rc, bout, berr, f"build rc={rc}: {msg}", (time.perf_counter() - t0) * 1e3)
    r_rc, r_out, r_err, r_to = _run_cmd([*runner_prefix, str(out_bin)], timeout_s, ROOT, env)
    ms = (time.perf_counter() - t0) * 1e3
    return _compare(backend, ref_rc, ref_out, r_rc, r_out, r_err, r_to, ms)


def _run_wasm32(
    backend: str,
    qq: Path,
    extra_flags: Sequence[str],
    src: Path,
    sdir: Path,
    timeout_s: float,
    ref_rc: int,
    ref_out: str,
) -> BackendRes:
    if not NODE_BIN:
        return BackendRes(backend, "SKIP", 0, "", "", "node not found", 0.0)
    t0 = time.perf_counter()
    env = _base_env(sdir)
    rc, out, err, to = _run_cmd([str(qq), "run", "-t", "wasm32", *extra_flags, str(src)], timeout_s, ROOT, env)
    ms = (time.perf_counter() - t0) * 1e3
    if not to and rc != 0 and ("error:" in err.lower() or "compile" in err.lower()):
        return BackendRes(backend, "FAIL", rc, out, err, f"wasm32 rc={rc}: {err.strip()[:200]}", ms)
    return _compare(backend, ref_rc, ref_out, rc, out, err, to, ms)


def _run_c11_asan(
    qq: Path,
    src: Path,
    sdir: Path,
    timeout_s: float,
    ref_rc: int,
    ref_out: str,
) -> BackendRes:
    backend = "c11-asan"
    t0 = time.perf_counter()
    env = _base_env(sdir, {"ASAN_OPTIONS": ASAN_OPTIONS, "UBSAN_OPTIONS": UBSAN_OPTIONS})
    c_path = sdir / "prog.c"
    bin_path = sdir / "prog_asan"
    rc, bout, berr, to = _run_cmd([str(qq), "build", "-t", "c11", "-o", str(c_path), str(src)], timeout_s, ROOT, env)
    if to or rc != 0:
        return BackendRes(backend, "CRASH" if to or rc < 0 else "FAIL", rc, bout, berr, f"c11 emit rc={rc}: {(berr or bout).strip()[:200]}", (time.perf_counter() - t0) * 1e3)
    rc2, cout, cerr, to2 = _run_cmd([CLANG_BIN, *CLANG_SAN_FLAGS, str(c_path), "-lm", "-lpthread", "-o", str(bin_path)], timeout_s, ROOT, env)
    if to2 or rc2 != 0:
        return BackendRes(backend, "CRASH" if to2 or rc2 < 0 else "FAIL", rc2, cout, cerr, f"clang san rc={rc2}: {(cerr or cout).strip()[:200]}", (time.perf_counter() - t0) * 1e3)
    r_rc, r_out, r_err, r_to = _run_cmd([str(bin_path)], max(timeout_s, 20.0), ROOT, env)
    ms = (time.perf_counter() - t0) * 1e3
    blob = f"{r_err}\n{r_out}"
    if "AddressSanitizer" in blob or "LeakSanitizer" in blob:
        return BackendRes(backend, "CRASH", r_rc, r_out, r_err, f"ASan error: {r_err.strip()[:220]}", ms)
    if "UndefinedBehaviorSanitizer" in blob or ": runtime error:" in blob:
        return BackendRes(backend, "CRASH", r_rc, r_out, r_err, f"UBSan error: {r_err.strip()[:220]}", ms)
    return _compare(backend, ref_rc, ref_out, r_rc, r_out, r_err, r_to, ms)


def run_one_seed(
    seed: int,
    category: str,
    cat_idx: int,
    qq: Path,
    timeout_s: float,
    run_asan: bool,
    run_x64: bool,
    x64_rel: bool,
) -> SeedReport:
    rng = _seed_rng(category, seed)
    source = GENERATORS[category](rng, seed, cat_idx)

    with tempfile.TemporaryDirectory(prefix=f"qq_td_{category}_{seed}_") as td:
        sdir = Path(td)
        src = sdir / f"{category}_s{seed}.qq"
        src.write_text(source, encoding="utf-8")

        t0 = time.perf_counter()
        ref_rc, ref_out, ref_err, ref_to = _run_cmd([str(qq), "run", "-t", "interp", str(src)], timeout_s, ROOT, _base_env(sdir))
        ref_ms = (time.perf_counter() - t0) * 1e3
        ref_ok = (not ref_to) and (ref_rc == 0)

        rep = SeedReport(
            seed=seed,
            category=category,
            cat_idx=cat_idx,
            ref_ok=ref_ok,
            ref_rc=ref_rc,
            ref_stdout=ref_out,
            ref_stderr=ref_err,
            source=source,
        )
        rep.results["interp"] = BackendRes(
            "interp",
            "PASS" if ref_ok else ("CRASH" if ref_to or ref_rc < 0 else "FAIL"),
            ref_rc,
            ref_out,
            ref_err,
            "" if ref_ok else f"interp rc={ref_rc}: {(ref_err or ref_out).strip()[:220]}",
            ref_ms,
        )
        if not ref_ok:
            return rep

        # Direct AArch64 with a host-compatible container and execution path.
        for mode, flags in (("dev", []), ("rel", ["--release"])):
            name = f"aarch64-{mode}"
            if A64_RUNNER is None:
                rep.results[name] = BackendRes(name, "SKIP", detail=f"no runner for {A64_TARGET}")
            else:
                rep.results[name] = _run_build_and_exec(
                    name, qq, ["-t", A64_TARGET, *flags], src, sdir / f"a64_{mode}",
                    A64_RUNNER, sdir, timeout_s, ref_rc, ref_out
                )

        # C11 Native (-O0, -O2, -O3)
        rep.results["native-O0"] = _run_build_and_exec(
            "native-O0", qq, ["-t", "native", "-O0"], src, sdir / "nat_o0", [], sdir, timeout_s, ref_rc, ref_out
        )
        rep.results["native-O2"] = _run_build_and_exec(
            "native-O2", qq, ["-t", "native", "-O2"], src, sdir / "nat_o2", [], sdir, timeout_s, ref_rc, ref_out
        )
        rep.results["native-O3"] = _run_build_and_exec(
            "native-O3", qq, ["-t", "native", "-O3"], src, sdir / "nat_o3", [], sdir, timeout_s, ref_rc, ref_out
        )

        # WASM32 via Node — alternate dev vs --release per category ordinal so every category tests both!
        w_flags = ["--release"] if (cat_idx % 2 == 1) else []
        rep.results["wasm32"] = _run_wasm32("wasm32", qq, w_flags, src, sdir, timeout_s, ref_rc, ref_out)

        # Balance sampled x86-64 dev and release builds within every category.
        if run_x64 and X64_RUNNER is not None:
            x_flags = ["-t", "x86_64-linux", *(["--release"] if x64_rel else [])]
            rep.results["x86_64-linux"] = _run_build_and_exec(
                "x86_64-linux", qq, x_flags, src, sdir / "x64_elf", X64_RUNNER, sdir, timeout_s, ref_rc, ref_out
            )
        else:
            reason = "sampled" if not run_x64 else "no x86_64-linux runner"
            rep.results["x86_64-linux"] = BackendRes("x86_64-linux", "SKIP", detail=reason)

        # C11 ASan + UBSan on sampled subset OR automatically on ANY failure/diff!
        any_bad = any(r.status in ("FAIL", "DIFF", "CRASH") for r in rep.results.values())
        if run_asan or any_bad:
            rep.results["c11-asan"] = _run_c11_asan(qq, src, sdir, timeout_s, ref_rc, ref_out)
        else:
            rep.results["c11-asan"] = BackendRes("c11-asan", "SKIP", 0, "", "", "sampled", 0.0)

        return rep


def _save_failure(keep_dir: Path, rep: SeedReport) -> Path:
    keep_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{rep.category}_seed{rep.seed}"
    qq_path = keep_dir / f"{stem}.qq"
    qq_path.write_text(rep.source, encoding="utf-8")
    lines = [
        f"Category : {rep.category} (cat_idx={rep.cat_idx})",
        f"Seed     : {rep.seed}",
        f"Interp   : rc={rep.ref_rc}",
        "",
    ]
    for bname, bres in rep.results.items():
        if bres.status in ("FAIL", "DIFF", "CRASH"):
            lines.append(f"[{bname}] {bres.status} (rc={bres.rc}, {bres.elapsed_ms:.1f}ms)")
            if bres.detail:
                lines.append(bres.detail)
            if bres.stderr.strip():
                lines.append("stderr:\n" + bres.stderr.strip()[:1200])
            lines.append("")
    (keep_dir / f"{stem}.report.txt").write_text("\n".join(lines), encoding="utf-8")
    return qq_path


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Adversarial Direct-Backend Optimizer & Codegen Soundness Fuzzer")
    ap.add_argument("--seeds", type=int, default=60, help="Number of seeds to generate & test (default: 60)")
    ap.add_argument("--seed-start", type=int, default=1, help="Starting seed number (default: 1)")
    ap.add_argument(
        "--category",
        choices=("all", *CATEGORIES),
        default="all",
        help="Category to fuzz (default: all)",
    )
    ap.add_argument("--qq", default=str(DEFAULT_QQ), help="Path to qq compiler binary (default: ./bin/qq)")
    ap.add_argument("-j", "--jobs", type=int, default=2, help="Max concurrent seed workers, RAM-polite <=2 (default: 2)")
    ap.add_argument("--asan-every", type=int, default=7, help="Run C11 ASan+UBSan every N seeds (and on every failure; default: 7)")
    ap.add_argument("--x64-every", type=int, default=1 if X64_RUNNER == () else 2, help="Run x86_64-linux every N per-category seeds (default: 1 natively, 2 with Blink, 0 disables)")
    ap.add_argument("--timeout", type=float, default=20.0, help="Per-subprocess timeout in seconds (default: 20)")
    ap.add_argument("--keep-fail", default=None, help="Directory to save failing .qq reproducers and reports")
    ap.add_argument("-v", "--verbose", action="store_true", help="Print per-seed status and detailed diffs")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    qq = Path(args.qq).resolve()
    if not qq.is_file():
        print(f"error: qq binary not found at {qq}", file=sys.stderr)
        return 2

    jobs = max(1, min(args.jobs, 2))
    keep_dir = Path(args.keep_fail).resolve() if args.keep_fail else None
    cats = list(CATEGORIES) if args.category == "all" else [args.category]

    work: List[Tuple[int, str, int, bool, bool, bool]] = []
    cat_counts: Dict[str, int] = {c: 0 for c in cats}
    for idx in range(args.seeds):
        seed = args.seed_start + idx
        # Rotate category offset each full round so every category sees both odd and even seeds!
        round_no = idx // len(cats)
        cat = cats[(idx + round_no) % len(cats)]
        cat_idx = cat_counts[cat]
        cat_counts[cat] += 1
        run_asan = args.asan_every > 0 and (idx % args.asan_every == 0)
        run_x64 = args.x64_every > 0 and (cat_idx % args.x64_every == 0)
        x64_rel = ((cat_idx // max(1, args.x64_every)) % 2) == 0
        work.append((seed, cat, cat_idx, run_asan, run_x64, x64_rel))

    t_start = time.perf_counter()
    reports: List[SeedReport] = []

    if jobs == 1:
        for seed, cat, cat_idx, r_asan, r_x64, x64_rel in work:
            rep = run_one_seed(seed, cat, cat_idx, qq, args.timeout, r_asan, r_x64, x64_rel)
            reports.append(rep)
            if args.verbose:
                bad = [f"{b}:{r.status}" for b, r in rep.results.items() if r.status in ("FAIL", "DIFF", "CRASH")]
                tag = "PASS" if not bad else " ".join(bad)
                print(f"  seed={seed:<4} cat={cat:<12} idx={cat_idx:<3} -> {tag}", flush=True)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
            futs = [
                ex.submit(run_one_seed, seed, cat, cat_idx, qq, args.timeout, r_asan, r_x64, x64_rel)
                for seed, cat, cat_idx, r_asan, r_x64, x64_rel in work
            ]
            for fut in concurrent.futures.as_completed(futs):
                rep = fut.result()
                reports.append(rep)
                if args.verbose:
                    bad = [f"{b}:{r.status}" for b, r in rep.results.items() if r.status in ("FAIL", "DIFF", "CRASH")]
                    tag = "PASS" if not bad else " ".join(bad)
                    print(f"  seed={rep.seed:<4} cat={rep.category:<12} idx={rep.cat_idx:<3} -> {tag}", flush=True)

    reports.sort(key=lambda r: r.seed)
    elapsed = time.perf_counter() - t_start

    backends_order = [
        "interp",
        "aarch64-dev",
        "aarch64-rel",
        "native-O0",
        "native-O2",
        "native-O3",
        "wasm32",
        "x86_64-linux",
        "c11-asan",
    ]

    cat_stats: Dict[str, Dict[str, int]] = {c: {"PASS": 0, "FAIL": 0, "DIFF": 0, "CRASH": 0} for c in cats}
    bk_stats: Dict[str, Dict[str, int]] = {
        b: {"PASS": 0, "FAIL": 0, "DIFF": 0, "CRASH": 0, "SKIP": 0} for b in backends_order
    }
    failures: List[Tuple[SeedReport, Optional[Path]]] = []

    for rep in reports:
        seed_statuses = [r.status for r in rep.results.values() if r.status != "SKIP"]
        if any(s == "CRASH" for s in seed_statuses):
            cat_stats[rep.category]["CRASH"] += 1
        elif any(s == "DIFF" for s in seed_statuses):
            cat_stats[rep.category]["DIFF"] += 1
        elif any(s == "FAIL" for s in seed_statuses):
            cat_stats[rep.category]["FAIL"] += 1
        else:
            cat_stats[rep.category]["PASS"] += 1

        for b in backends_order:
            r = rep.results.get(b)
            if r is not None:
                bk_stats[b][r.status] += 1

        if any(s in ("FAIL", "DIFF", "CRASH") for s in seed_statuses):
            saved = _save_failure(keep_dir, rep) if keep_dir else None
            failures.append((rep, saved))

    print(f"=== qq Direct-Backend Optimizer & Codegen Soundness Fuzzer ({elapsed:.2f}s) ===")
    print(f"Compiler : {qq} | seeds={args.seeds} (start={args.seed_start}) | category={args.category} | jobs={jobs}")
    for target, runner in ((A64_TARGET, A64_RUNNER), ("x86_64-linux", X64_RUNNER)):
        mode = "unavailable" if runner is None else "native" if not runner else " ".join(runner)
        print(f"{target:<13} execution {mode}")
    print(f"Node {'yes' if NODE_BIN else 'no'} | Clang {CLANG_BIN}")

    print("\n[Per-Category Summary]")
    print(f"  {'CATEGORY':<14} {'PASS':>6} {'FAIL':>6} {'DIFF':>6} {'CRASH':>6} {'TOTAL':>6}")
    for c in cats:
        st = cat_stats[c]
        tot = st["PASS"] + st["FAIL"] + st["DIFF"] + st["CRASH"]
        print(f"  {c:<14} {st['PASS']:>6} {st['FAIL']:>6} {st['DIFF']:>6} {st['CRASH']:>6} {tot:>6}")

    print("\n[Per-Backend Summary]")
    print(f"  {'BACKEND':<14} {'PASS':>6} {'FAIL':>6} {'DIFF':>6} {'CRASH':>6} {'SKIP':>6}")
    for b in backends_order:
        st = bk_stats[b]
        print(f"  {b:<14} {st['PASS']:>6} {st['FAIL']:>6} {st['DIFF']:>6} {st['CRASH']:>6} {st['SKIP']:>6}")

    if failures:
        print(f"\n[Failures / Disagreements: {len(failures)}]")
        for rep, saved in failures:
            loc = f" (saved -> {saved})" if saved else ""
            print(f"  * seed={rep.seed} category={rep.category} idx={rep.cat_idx}{loc}")
            for b in backends_order:
                r = rep.results.get(b)
                if r and r.status in ("FAIL", "DIFF", "CRASH"):
                    print(f"      [{b:<12}] {r.status:<5} rc={r.rc} ({r.elapsed_ms:.1f}ms)")
                    for ln in r.detail.splitlines()[:10]:
                        print(f"        {ln}")

    passed_seeds = sum(cat_stats[c]["PASS"] for c in cats)
    print(f"\nSummary: {passed_seeds}/{len(reports)} seeds clean across all exercised backends in {elapsed:.2f}s")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
