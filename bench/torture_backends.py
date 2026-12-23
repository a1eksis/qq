#!/usr/bin/env python3
"""8-Backend Cross-Architecture Differential Torture Suite for `qq`.

Compiles and executes dense adversarial `.qq` programs across executable
target x mode configurations available on the host plus 3 freestanding
bare-metal raw kernels (`riscv32-raw`, `aarch64-raw`, `x86_64-raw`), asserting
BIT-EXACT identical stdout & exit codes across every single target, plus
exact trap-code parity for runtime traps.

Targets covered:
  1. native         (`-t native -O3 --release` AND `-t native -O0`)
  2. aarch64        (`-t aarch64 --release` AND `-t aarch64` dev)
  3. interp         (`./bin/qq run -t interp` AND `./target/release/qqc run -t interp`)
  4. x86_64-linux   (native Linux x64 or `.local/emu/bin/blink`, dev AND `--release`)
  5. aarch64-linux  (Unicorn ARM64 `hwcap=0` scalar AND `--release` `hwcap=crc+sha2`)
  6. x86_64-windows (Unicorn Win64 PE32+, dev AND `--release`)
  7. riscv64-linux  (Unicorn RV64IMAFD, dev AND `--release`)
  8. wasm32         (`node` via `./bin/qq run -t wasm32`, dev AND `--release`)
  + freestanding raw kernels: `riscv32-raw`, `aarch64-raw`, `x86_64-raw`

Usage:
  python3 bench/torture_backends.py
  python3 bench/torture_backends.py --suite abi_sret -v
  python3 bench/torture_backends.py --json-out /tmp/torture_backends.json
"""
from __future__ import annotations

import argparse
import concurrent.futures
import difflib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = Path(__file__).resolve().parent
EMU_DIR = ROOT / ".local" / "emu"
VENV_PY = EMU_DIR / "venv" / "bin" / "python"
DEFAULT_QQ = ROOT / "bin" / "qq"
DEFAULT_QQC = ROOT / "target" / "release" / "qqc"

# Transparently re-exec into the self-contained `.local/emu/venv` for Unicorn when run as a script.
try:
    import unicorn  # type: ignore
    HAS_UNICORN = True
except ImportError:
    if __name__ == "__main__" and VENV_PY.exists() and Path(sys.prefix).resolve() != (EMU_DIR / "venv").resolve():
        os.execv(str(VENV_PY), [str(VENV_PY), str(Path(__file__).resolve()), *sys.argv[1:]])
    HAS_UNICORN = False

sys.path.insert(0, str(BENCH_DIR))
import emu_smoke  # type: ignore
from cases.evaluation import VIEW_ORDER

if HAS_UNICORN:
    from unicorn import (  # type: ignore
        UC_ARCH_ARM64,
        UC_MODE_ARM,
        UC_PROT_ALL,
        Uc,
    )
    from unicorn import arm64_const as a64c  # type: ignore


# =============================================================================
# Torture Suite 1: Large Aggregate ABI, sret, ?Big, Packed, Huge Frames, ZST
# =============================================================================

SUITE_ABI_SRET = r'''
import std/mem
import std/vec

// Exact sizes: 1, 3, 7, 8, 9, 15, 16, 17, 24, 32, 40, 48, 64, 128
struct Empty
struct S1: b byte[1]
struct S3: b byte[3]
struct S7: b byte[7]
struct S8: u uint
struct S9: b byte[9]
struct S15: b byte[15]
struct S16: a, b uint
struct S17: b byte[17]
struct S24: a, b, c uint
struct S32: a, b, c, d uint
struct S40: v uint[5]
struct S48: v uint[6]
struct S64: v uint[8]
struct S128: v uint[16]

packed struct OddPacked:
 a byte
 b half
 c word
 d uint
 e i16
 f i32
 g int
 h f32
 i f64

mk_s1(k byte) S1: S1{b=[k]}
mk_s3(k byte) S3: S3{b=[k, (k + 1) as byte, (k + 2) as byte]}
mk_s7(k byte) S7:
 s S7
 for i..7: s.b[i] = ((k as uint + i * 3) & 0xff) as byte
 s
mk_s8(k uint) S8: S8{u=k * 0x0101010101010101}
mk_s9(k byte) S9:
 s S9
 for i..9: s.b[i] = ((k as uint + i * 5) & 0xff) as byte
 s
mk_s15(k byte) S15:
 s S15
 for i..15: s.b[i] = ((k as uint + i * 7) & 0xff) as byte
 s
mk_s16(k uint) S16: S16{a=k * 11 + 1, b=k * 13 + 2}
mk_s17(k byte) S17:
 s S17
 for i..17: s.b[i] = ((k as uint + i * 11) & 0xff) as byte
 s
mk_s24(k uint) S24: S24{a=k + 1, b=k * 3 + 2, c=k * 5 + 3}
mk_s32(k uint) S32: S32{a=k + 10, b=k + 20, c=k + 30, d=k + 40}
mk_s40(k uint) S40:
 s S40
 for i..5: s.v[i] = k * 100 + i * 7 + 1
 s
mk_s48(k uint) S48:
 s S48
 for i..6: s.v[i] = k * 200 + i * 9 + 2
 s
mk_s64(k uint) S64:
 s S64
 for i..8: s.v[i] = k * 300 + i * 13 + 3
 s
mk_s128(k uint) S128:
 s S128
 for i..16: s.v[i] = k * 500 + i * 17 + 5
 s

sum_bytes(xs []byte) uint:
 acc = 0
 for i..xs.len: acc = acc * 131 + (xs[i] as uint) + i
 acc

// 10 struct args overflowing ABI registers onto stack!
take10_small(a1 S1, a2 S3, a3 S7, a4 S8, a5 S9, a6 S15, a7 S16, a8 S17, a9 S24, a10 S32) uint:
 h = a1.b[0] as uint
 h = h * 31 + sum_bytes(a2.b[..])
 h = h * 31 + sum_bytes(a3.b[..])
 h = h * 31 + (a4.u & 0xffff)
 h = h * 31 + sum_bytes(a5.b[..])
 h = h * 31 + sum_bytes(a6.b[..])
 h = h * 31 + a7.a + a7.b * 3
 h = h * 31 + sum_bytes(a8.b[..])
 h = h * 31 + a9.a + a9.b * 5 + a9.c * 7
 h = h * 31 + a10.a + a10.b * 3 + a10.c * 5 + a10.d * 7
 h

// 8 large sret-sized struct args overflowing stack!
take8_big(a1 S16, a2 S17, a3 S24, a4 S32, a5 S40, a6 S48, a7 S64, a8 S128) uint:
 h = a1.a ^ (a1.b * 3)
 h = h * 17 + sum_bytes(a2.b[..])
 h = h * 17 + a3.a + a3.b + a3.c
 h = h * 17 + a4.a + a4.b + a4.c + a4.d
 for i..5: h = h * 17 + a5.v[i]
 for i..6: h = h * 17 + a6.v[i]
 for i..8: h = h * 17 + a7.v[i]
 for i..16: h = h * 17 + a8.v[i]
 h

// Return ?Big optionals (both some and none) + sret
opt_u(ok bool, k uint) ?uint { if !ok: return none; k }
opt_s17(ok bool, k byte) ?S17 { if !ok: return none; mk_s17(k) }
opt_s32(ok bool, k uint) ?S32 { if !ok: return none; mk_s32(k) }
opt_s64(ok bool, k uint) ?S64 { if !ok: return none; mk_s64(k) }
opt_s128(ok bool, k uint) ?S128 { if !ok: return none; mk_s128(k) }

chain_opt_big(ok bool) ?S64:
 x = opt_s128(ok, 9)?
 s S64
 for i..8: s.v[i] = x.v[i] + x.v[i + 8]
 s

// A by-value array loop copies p.v while both scalar arguments are live.
weighted(p const *S64, scale,total uint) uint:
 for x in p.v: total+=x*scale
 total

// sret aliasing: x = upd_ptr64(&x) and x = upd_val64(x)
upd_ptr64(p const *S64) S64:
 S64{v=[p.v[7]+1, p.v[6]+2, p.v[5]+3, p.v[4]+4, p.v[3]+5, p.v[2]+6, p.v[1]+7, p.v[0]+8]}

upd_val64(x S64) S64:
 out S64
 for i..8: out.v[i] = x.v[7 - i] * 3 + i
 out

mk_packed(k uint) OddPacked:
 OddPacked{
  a = (k & 0xff) as byte,
  b = ((k * 257 + 13) & 0xffff) as half,
  c = ((k * 65537 + 99) & 0xffffffff) as word,
  d = k * 0x1122334455 + 7,
  e = -((k * 17 + 5) as i16),
  f = -((k * 100003 + 7) as i32),
  g = -((k * 1000000007 + 11) as int),
  h = (k as f32) * 1.5 - 3.25,
  i = (k as f64) * 2.25 - 10.5,
 }

pass_packed(p1 OddPacked, p2 OddPacked, p3 OddPacked, p4 OddPacked, p5 OddPacked, p6 OddPacked) OddPacked:
 OddPacked{
  a = ((p1.a as uint + p6.a as uint) & 0xff) as byte,
  b = ((p2.b as uint + p5.b as uint) & 0xffff) as half,
  c = ((p3.c as uint + p4.c as uint) & 0xffffffff) as word,
  d = p1.d + p2.d + p3.d + p4.d + p5.d + p6.d,
  e = (p1.e + p2.e + p6.e) as i16,
  f = p3.f + p4.f + p5.f,
  g = p1.g + p3.g + p5.g + p6.g,
  h = p1.h + p2.h + p6.h,
  i = p3.i + p4.i + p5.i,
 }

// >12 KiB stack frame to stress ARM64 (>4095 imm), RV64 (>2047 imm), Win64 (>4096 stack), WASM
big_frame(seed uint) uint:
 pad1 byte[4096]
 x = seed + 1
 pad2 byte[4096]
 y = seed * 3 + 2
 pad3 byte[4096]
 z = seed * 7 + 5
 pad1[0] = (seed & 0xff) as byte
 pad1[4095] = ((seed + 1) & 0xff) as byte
 pad2[2048] = ((seed + 2) & 0xff) as byte
 pad3[4095] = ((seed + 3) & 0xff) as byte
 cb Fn(uint) uint = |k| x + y + z + k + (pad1[0] as uint) + (pad1[4095] as uint) + (pad2[2048] as uint) + (pad3[4095] as uint)
 cb(99)

main() uses alloc io:
 puts("sizes:")
 print_u(Empty.size); print_u(S1.size); print_u(S3.size); print_u(S7.size); print_u(S8.size)
 print_u(S9.size); print_u(S15.size); print_u(S16.size); print_u(S17.size)
 print_u(S24.size); print_u(S32.size); print_u(S40.size); print_u(S48.size)
 print_u(S64.size); print_u(S128.size); print_u(OddPacked.size)

 h1 = take10_small(mk_s1(3), mk_s3(5), mk_s7(7), mk_s8(9), mk_s9(11), mk_s15(13), mk_s16(15), mk_s17(17), mk_s24(19), mk_s32(21))
 puts("take10:"); print_u(h1)

 h2 = take8_big(mk_s16(2), mk_s17(4), mk_s24(6), mk_s32(8), mk_s40(10), mk_s48(12), mk_s64(14), mk_s128(16))
 puts("take8:"); print_u(h2)

 // ?T == none / != none in ternary if-expr (exposes aarch64 a64_inl.qq:139 csel bug!)
 ou_no = opt_u(false, 7); ou_yes = opt_u(true, 7)
 o64_no = opt_s64(false, 5); o64_yes = opt_s64(true, 5)
 puts("opt_cmp:")
 print_u(if ou_no == none: 1 else: 0)
 print_u(if ou_yes == none: 1 else: 0)
 print_u(if ou_no != none: 1 else: 0)
 print_u(if ou_yes != none: 1 else: 0)
 print_u(if o64_no == none: 1 else: 0)
 print_u(if o64_yes == none: 1 else: 0)

 // ?Big with ??, else, if-bind, and ? chain
 b17_some = opt_s17(true, 23) ?? mk_s17(1)
 b17_none = opt_s17(false, 23) ?? mk_s17(2)
 b32_else = opt_s32(false, 5) else { mk_s32(77) }
 b64_ok = chain_opt_big(true) ?? mk_s64(0)
 b64_no = chain_opt_big(false) ?? mk_s64(3)
 b128_v = 0
 if x = opt_s128(true, 11): b128_v = x.v[0] + x.v[15]
 puts("optbig:")
 print_u(sum_bytes(b17_some.b[..]))
 print_u(sum_bytes(b17_none.b[..]))
 print_u(b32_else.a + b32_else.d)
 print_u(b64_ok.v[0] + b64_ok.v[7])
 print_u(b64_no.v[0] + b64_no.v[7])
 print_u(b128_v)

 // sret aliasing
 sb = S64{v=[10, 20, 30, 40, 50, 60, 70, 80]}
 assert(weighted(&sb,2,3)==723)
 sb = upd_ptr64(&sb)
 sb = upd_val64(sb)
 puts("sret_alias:")
 print_u(sb.v[0]); print_u(sb.v[3]); print_u(sb.v[7])

 // A backward move must read the entire 32-byte block before overwriting its upper half.
 words = [1, 2, 3, 4, 5]
 mem.copy_within(words[..], 1, 0, 4)
 for i..4: assert(words[i + 1] == i + 1)

 // Packed struct at odd offsets
 pk = pass_packed(mk_packed(1), mk_packed(2), mk_packed(3), mk_packed(4), mk_packed(5), mk_packed(6))
 parr = [mk_packed(7), pk, mk_packed(9)]
 parr[1].d += 100
 parr[1].g -= 50
 puts("packed:")
 print_u(parr[1].a as uint); print_u(parr[1].b as uint); print_u(parr[1].c as uint); print_u(parr[1].d)
 print_i(parr[1].e as int); print_i(parr[1].f as int); print_i(parr[1].g)
 print_i((parr[1].h * 4.0) as int); print_i((parr[1].i * 4.0) as int)

 // Huge 12 KiB stack frame + checked indexing ?[i] + ZST vec
 puts("frame_chk_zst:")
 print_u(big_frame(42))
 barr = [mk_s64(1), mk_s64(2)]
 c0 = barr?[1] ?? mk_s64(9)
 c1 = barr?[5] ?? mk_s64(8)
 print_u(c0.v[0] + c0.v[7]); print_u(c1.v[0] + c1.v[7])
 use ve = vec.new<Empty>()
 ve.push(Empty{}); ve.push(Empty{}); ve.push(Empty{})
 print_u(ve.len)
'''


# =============================================================================
# Torture Suite 2: Integer, Signedness, INT_MIN/-1, Shifts, Casts, ISA Builtins
# =============================================================================

SUITE_INT_EDGES = r'''
pick_pinned_array(p const *uint[8], i uint) uint uses io:
 v = (*p)[(i * 5 + 3) & 7]
 print_u(i)
 v

id_u(x uint) uint: x
id_i(x int) int: x
id_i32(x i32) i32: x
id_i16(x i16) i16: x
id_i8(x i8) i8: x
divmod_i32(x i32) (i32,i32,i32,i32,i32,i32,i32,i32): (x / 7, x % 7, x / -7, x % -7, x / -1, x % -1, x / 1, x % 1)
divmod_i16(x i16) (i16,i16,i16,i16,i16,i16,i16,i16): (x / 7, x % 7, x / -7, x % -7, x / -1, x % -1, x / 1, x % 1)
divmod_i8(x i8) (i8,i8,i8,i8,i8,i8,i8,i8): (x / 7, x % 7, x / -7, x % -7, x / -1, x % -1, x / 1, x % 1)
udivmod_u32(x u32) (u32,u32): (x / 10, x % 10)
udivmod_u16(x u16) (u16,u16): (x / 10, x % 10)
udivmod_u8(x u8) (u8,u8): (x / 10, x % 10)
divmod_pow2_i32(x i32) (i32,i32): (x / 8, x % 8)
divmod_pow2_i16(x i16) (i16,i16): (x / 8, x % 8)
divmod_pow2_i8(x i8) (i8,i8): (x / 8, x % 8)
divrem_i8_ref(x,d i8) (i8,i8):
 nx=x<0; nd=d<0
 ax=if nx: (0-(x as int)) as uint else: x as uint
 ad=if nd: (0-(d as int)) as uint else: d as uint
 q int=0
 while ax>=ad { ax-=ad; q++ }
 qv=if nx!=nd: 0-q else: q
 rv=if nx: 0-(ax as int) else: ax as int
 (qv as i8,rv as i8)
divrem_u8_ref(x,d u8) (u8,u8):
 r=x as uint; den=d as uint; q uint=0
 while r>=den { r-=den; q++ }
 (q as u8,r as u8)
id_w(x word) word: x
id_h(x half) half: x
id_b(x byte) byte: x

main() uses io:
 // Exercise a pinned array base across a nontrivial, call-free index expression.
 vals uint[8] = [10,20,30,40,50,60,70,80]
 total = 0
 for i..8: total += pick_pinned_array(&vals, i)
 assert(total == 360)
 puts("pinned_array_index:")
 print_u(total)

 i8_min = id_i8(-128); i8_max = id_i8(127)
 i16_min = id_i16(-32768); i16_max = id_i16(32767)
 i32_min = id_i32(-2147483647 - 1); i32_max = id_i32(2147483647)
 i64_min = id_i(-9223372036854775807 - 1); i64_max = id_i(9223372036854775807)
 neg1_64 = id_i(-1); neg1_32 = id_i32(-1); neg1_16 = id_i16(-1); neg1_8 = id_i8(-1)

 puts("minmax:")
 print_i(i8_min as int); print_i(i8_max as int)
 print_i(i16_min as int); print_i(i16_max as int)
 print_i(i32_min as int); print_i(i32_max as int)
 print_i(i64_min); print_i(i64_max)

 // Narrow fixed divisors must preserve signedness, width, and remainder sign.
 q32,r32,nq32,nr32,mq32,mr32,oq32,or32 = divmod_i32(i32_min)
 assert(q32 == -306783378 && r32 == -2 && nq32 == 306783378 && nr32 == -2 && mq32 == i32_min && mr32 == 0 && oq32 == i32_min && or32 == 0)
 q32,r32,nq32,nr32,mq32,mr32,oq32,or32 = divmod_i32(i32_max)
 assert(q32 == 306783378 && r32 == 1 && nq32 == -306783378 && nr32 == 1 && mq32 == -i32_max && mr32 == 0 && oq32 == i32_max && or32 == 0)
 q16,r16,nq16,nr16,mq16,mr16,oq16,or16 = divmod_i16(i16_min)
 assert(q16 == -4681 && r16 == -1 && nq16 == 4681 && nr16 == -1 && mq16 == i16_min && mr16 == 0 && oq16 == i16_min && or16 == 0)
 q16,r16,nq16,nr16,mq16,mr16,oq16,or16 = divmod_i16(i16_max)
 assert(q16 == 4681 && r16 == 0 && nq16 == -4681 && nr16 == 0 && mq16 == -i16_max && mr16 == 0 && oq16 == i16_max && or16 == 0)
 q8,r8,nq8,nr8,mq8,mr8,oq8,or8 = divmod_i8(i8_min)
 assert(q8 == -18 && r8 == -2 && nq8 == 18 && nr8 == -2 && mq8 == i8_min && mr8 == 0 && oq8 == i8_min && or8 == 0)
 q8,r8,nq8,nr8,mq8,mr8,oq8,or8 = divmod_i8(i8_max)
 assert(q8 == 18 && r8 == 1 && nq8 == -18 && nr8 == 1 && mq8 == -i8_max && mr8 == 0 && oq8 == i8_max && or8 == 0)
 uq32,ur32 = udivmod_u32(0xffff_ffff)
 assert(uq32 == 429496729 && ur32 == 5)
 uq16,ur16 = udivmod_u16(0xffff)
 assert(uq16 == 6553 && ur16 == 5)
 uq8,ur8 = udivmod_u8(0xff)
 assert(uq8 == 25 && ur8 == 5)
 pq32,pr32 = divmod_pow2_i32(i32_min)
 assert(pq32 == -268435456 && pr32 == 0)
 pq16,pr16 = divmod_pow2_i16(i16_min); assert(pq16 == -4096 && pr16 == 0)
 pq16,pr16 = divmod_pow2_i16(-32767); assert(pq16 == -4095 && pr16 == -7)
 pq8,pr8 = divmod_pow2_i8(i8_min); assert(pq8 == -16 && pr8 == 0)
 pq8,pr8 = divmod_pow2_i8(-127); assert(pq8 == -15 && pr8 == -7)
 for k..256:
  sx=(k-128) as i8; ux=k as u8
  a,b,c,d,e,f,g,h=divmod_i8(sx)
  q,r=divrem_i8_ref(sx,7); assert(a==q&&b==r)
  q,r=divrem_i8_ref(sx,-7); assert(c==q&&d==r)
  q,r=divrem_i8_ref(sx,-1); assert(e==q&&f==r)
  q,r=divrem_i8_ref(sx,1); assert(g==q&&h==r)
  uq,ur=udivmod_u8(ux); eq,er=divrem_u8_ref(ux,10); assert(uq==eq&&ur==er)

 // INT_MIN / -1 and INT_MIN % -1 (MUST NOT SIGFPE!)
 puts("min_div_neg1:")
 print_i(i64_min / neg1_64); print_i(i64_min % neg1_64)
 print_i((i32_min / neg1_32) as int); print_i((i32_min % neg1_32) as int)
 print_i((i16_min / neg1_16) as int); print_i((i16_min % neg1_16) as int)
 print_i((i8_min / neg1_8) as int); print_i((i8_min % neg1_8) as int)

 // Signed div & rem all 4 sign combos + constant magic-multiplier divisors
 puts("sdiv_signs:")
 for a in [id_i(7), id_i(-7)]:
  for b in [id_i(3), id_i(-3)]:
   print_i(a / b); print_i(a % b)
 for x in [i64_min, i64_max, id_i(-7)]:
  print_i(x / 3); print_i(x % 3); print_i(x / -7); print_i(x % -7); print_i(x / 10); print_i(x % 10)
 for x in [id_u(0), id_u(0x8000000000000001), id_u(0xfffffffffffffffd), id_u(0xffffffffffffffff)]:
  print_u(x / 3); print_u(x % 3); print_u(x / 7); print_u(x % 7)
  print_u(x / 14); print_u(x % 14); print_u(x / 0x8000000000000001)

 // Wrapping signed overflow & negation
 puts("wrap_neg:")
 print_i(-i64_min); print_i((-i32_min) as int); print_i((-i16_min) as int); print_i((-i8_min) as int)
 print_i((i8_max + id_i8(1)) as int); print_i((i16_max + id_i16(1)) as int)
 print_i((i32_max + id_i32(1)) as int); print_i(i64_max + id_i(1))

 // Dynamic & constant shift amounts: 0, 1, 7, 8, 15, 16, 31, 32, 63, 64, 65 (plus neg shift!)
 shs = [id_u(0), id_u(1), id_u(7), id_u(8), id_u(15), id_u(16), id_u(31), id_u(32), id_u(63), id_u(64), id_u(65)]
 u64_v = id_u(0xfedcba9876543211); i64_v = id_i(-0x123456789abcdef)
 w_v = id_w(0x87654321); i32_v = id_i32(-0x1234567)
 h_v = id_h(0x8765); i16_v = id_i16(-12345)
 b_v = id_b(0x95); i8_v = id_i8(-85)
 puts("shifts:")
 for s in shs:
  print_u(u64_v << s); print_u(u64_v >> s)
  print_i(i64_v << (s as int)); print_i(i64_v >> (s as int))
  print_u((w_v << (s as word)) as uint); print_u((w_v >> (s as word)) as uint)
  print_i((i32_v << (s as i32)) as int); print_i((i32_v >> (s as i32)) as int)
  print_u((h_v << (s as half)) as uint); print_i((i16_v >> (s as i16)) as int)
  print_u((b_v << (s as byte)) as uint); print_i((i8_v >> (s as i8)) as int)
 // Constant RHS >= 64 & negative shift count
 print_u(u64_v << 64); print_u(u64_v << 100); print_u(u64_v >> 64); print_u(u64_v >> 100)
 print_i(i64_v >> id_i(-1)); print_i((i32_v >> id_i32(-1)) as int)
 // Truncate the shift result to 32 bits before widening for XOR.
 print_u(u64_v ^ (w_v << 32)); print_i(i64_v ^ (i32_v << 63))

 // All 64 pairs of narrowing & widening casts across (byte, half, word, uint, i8, i16, i32, int)
 puts("casts_64pairs:")
 sb = id_b(0xab); sh = id_h(0xabcd); sw = id_w(0x89abcdef); su = id_u(0xfedcba9876543210)
 si8 = id_i8(-85); si16 = id_i16(-21451); si32 = id_i32(-1985229329); si64 = id_i(-0x0123456789abcdef)
 print_u((sb as byte) as uint); print_u((sb as half) as uint); print_u((sb as word) as uint); print_u(sb as uint)
 print_i((sb as i8) as int); print_i((sb as i16) as int); print_i((sb as i32) as int); print_i(sb as int)
 print_u((sh as byte) as uint); print_u((sh as half) as uint); print_u((sh as word) as uint); print_u(sh as uint)
 print_i((sh as i8) as int); print_i((sh as i16) as int); print_i((sh as i32) as int); print_i(sh as int)
 print_u((sw as byte) as uint); print_u((sw as half) as uint); print_u((sw as word) as uint); print_u(sw as uint)
 print_i((sw as i8) as int); print_i((sw as i16) as int); print_i((sw as i32) as int); print_i(sw as int)
 print_u((su as byte) as uint); print_u((su as half) as uint); print_u((su as word) as uint); print_u(su as uint)
 print_i((su as i8) as int); print_i((su as i16) as int); print_i((su as i32) as int); print_i(su as int)
 print_u((si8 as byte) as uint); print_u((si8 as half) as uint); print_u((si8 as word) as uint); print_u(si8 as uint)
 print_i((si8 as i8) as int); print_i((si8 as i16) as int); print_i((si8 as i32) as int); print_i(si8 as int)
 print_u((si16 as byte) as uint); print_u((si16 as half) as uint); print_u((si16 as word) as uint); print_u(si16 as uint)
 print_i((si16 as i8) as int); print_i((si16 as i16) as int); print_i((si16 as i32) as int); print_i(si16 as int)
 print_u((si32 as byte) as uint); print_u((si32 as half) as uint); print_u((si32 as word) as uint); print_u(si32 as uint)
 print_i((si32 as i8) as int); print_i((si32 as i16) as int); print_i((si32 as i32) as int); print_i(si32 as int)
 print_u((si64 as byte) as uint); print_u((si64 as half) as uint); print_u((si64 as word) as uint); print_u(si64 as uint)
 print_i((si64 as i8) as int); print_i((si64 as i16) as int); print_i((si64 as i32) as int); print_i(si64 as int)

 // ISA builtins: clz(0), ctz(0), popcnt, bswap32/64, umulh, crc32_u8/32/64
 puts("isa:")
 for v in [id_u(0), id_u(1), id_u(0x8000000000000000), id_u(0x0123456789abcdef), id_u(0xffffffffffffffff)]:
  print_u(clz(v)); print_u(ctz(v)); print_u(popcnt(v)); print_u(bswap64(v)); print_u(bswap32(v as word) as uint)
 print_u(umulh(id_u(0xffffffffffffffff), id_u(0xffffffffffffffff)))
 c word = 0xffffffff
 c = crc32_u8(c, 0x31); c = crc32_u32(c, id_w(0x35343332)); c = crc32_u64(c, id_u(0x0102030405060708))
 print_u((c ^ 0xffffffff) as uint)
'''


# =============================================================================
# Torture Suite 3: IEEE-754 f32/f64, NaN, -0.0, Boundary Casts, FP ABI, FMA/math
# =============================================================================

SUITE_FLOAT_EDGES = r'''
import std/math

struct Big64: v uint[8]

id_f64(x f64) f64: x
id_f32(x f32) f32: x
id_i(x int) int: x
id_u(x uint) uint: x
b2u(b bool) uint: if b: 1 else: 0

// 10 f64 & 10 f32 args overflowing FP registers onto stack
sum10_f64(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10 f64) f64:
 a1 * 1.0 + a2 * 2.0 + a3 * 3.0 + a4 * 4.0 + a5 * 5.0 + a6 * 6.0 + a7 * 7.0 + a8 * 8.0 + a9 * 9.0 + a10 * 10.0

sum10_f32(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10 f32) f32:
 a1 * 1.0 + a2 * 2.0 + a3 * 3.0 + a4 * 4.0 + a5 * 5.0 + a6 * 6.0 + a7 * 7.0 + a8 * 8.0 + a9 * 9.0 + a10 * 10.0

// 12 mixed int + f64 + f32 + uint args (Win64 positional reg ABI stress)
mix12(i1 int, f1 f64, i2 uint, f2 f32, i3 int, f3 f64, i4 uint, f4 f32, i5 int, f5 f64, i6 uint, f6 f32) int:
 a = i1 * 1 + (i2 as int) * 3 + i3 * 5 + (i4 as int) * 7 + i5 * 11 + (i6 as int) * 13
 b = (f1 * 2.0 + (f2 as f64) * 4.0 + f3 * 6.0 + (f4 as f64) * 8.0 + f5 * 10.0 + (f6 as f64) * 12.0) as int
 a + b * 100

// Hidden sret + 10 mixed FP/int args called directly, via fnptr, closure, and iface
mk_mixed(f1 f64, i1 int, f2 f32, i2 uint, f3 f64, i3 int, f4 f32, i4 uint, f5 f64, f6 f32) Big64:
 Big64{v=[
  (f1 * 10.0) as uint, (i1 + 1000) as uint, ((f2 as f64) * 10.0) as uint, i2,
  (f3 * 10.0) as uint, (i3 + 1000) as uint, ((f4 as f64) * 10.0) as uint,
  i4 + ((f5 * 10.0) as uint) * 100 + (((f6 as f64) * 10.0) as uint) * 10000
 ]}

iface Maker:
 make(f1 f64, i1 int, f2 f32, i2 uint, f3 f64, i3 int, f4 f32, i4 uint, f5 f64, f6 f32) Big64
struct MakerImpl: bias uint
MakerImpl.make(f1 f64, i1 int, f2 f32, i2 uint, f3 f64, i3 int, f4 f32, i4 uint, f5 f64, f6 f32) Big64:
 r = mk_mixed(f1, i1, f2, i2, f3, i3, f4, i4, f5, f6); r.v[0] += bias; r

// AXPY FMA contraction probes (exposes aarch64 fmla.2d/fmadd & native clang FMA contraction!)
axpy_f64(c *f64, b const *f64, n uint, a f64) uses mem:
 for j..n: c[j] += a * b[j]

axpy_f32(c *f32, b const *f32, n uint, a f32) uses mem:
 for j..n: c[j] += a * b[j]

main() uses io mem:
 pz = id_f64(0.0); nz = -pz
 pinf = id_f64(1.0) / pz; ninf = id_f64(1.0) / nz; nan = pz / pz

 puts("neg_zero_nan_f64:")
 print_u(b2u(nz == pz)); print_u(b2u(nz != pz))
 print_u(b2u(nz as bool)); print_u(b2u(pz as bool))
 print_u(b2u(ninf < 0.0)); print_u(b2u(ninf < -1e300)); print_u(b2u(pinf > 1e300))
 print_u(b2u(nan == nan)); print_u(b2u(nan != nan))
 print_u(b2u(nan < 0.0)); print_u(b2u(nan <= 0.0)); print_u(b2u(nan > 0.0)); print_u(b2u(nan >= 0.0))
 print_u(b2u(nan as bool))
 // Branch-form NaN tests (catches jcc vs setcc bugs)
 br = 0
 if nan == nan: br += 1
 if nan != nan: br += 2
 if nan < 0.0: br += 4
 if nan <= 0.0: br += 8
 if nan > 0.0: br += 16
 if nan >= 0.0: br += 32
 while nan < 1.0 { br += 64; break }
 print_u(br)

 pz32 = id_f32(0.0); nz32 = -pz32; ninf32 = id_f32(1.0) / nz32; nan32 = pz32 / pz32
 puts("f32_and_conv:")
 print_u(b2u(nz32 == pz32)); print_u(b2u(nz32 as bool)); print_u(b2u(ninf32 < -1e30))
 print_u(b2u(nan32 == nan32)); print_u(b2u(nan32 != nan32)); print_u(b2u(nan32 as bool))
 print_u(b2u((id_f32(1.0) / (nz as f32)) < -1e30))
 print_u(b2u((nan as f32) != (nan as f32)))

 // Boundary + OOB/NaN/Inf float -> int/uint casts
 puts("fp_int_casts:")
 print_i(id_f64(-9223372036854775808.0) as int)
 print_u(id_f64(9223372036854775808.0) as uint)
 print_u(id_f64(18446744073709549568.0) as uint)
 print_u((id_u(0xc000000000000000) as f64) as uint)
 print_i(nan as int); print_i(pinf as int); print_i(ninf as int)
 print_u(nan as uint); print_u(pinf as uint); print_u(id_f64(-1.0) as uint)
 // Each signed intermediate is -1 before conversion to uint.
 s = id_i(-3) as i32; b = id_u(255) as byte
 print_u(b2u((((s >> 32) as uint) as f64) > 1e19))
 print_u(b2u((((s / 2) as uint) as f64) > 1e19))
 print_u(b2u((((s % 2) as uint) as f64) > 1e19))
 print_u(b2u((((b as i8) as uint) as f64) > 1e19))

 // 10-arg FP + 12-arg mixed + sret indirect ABI
 puts("fp_abi:")
 print_i((sum10_f64(1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5, 8.5, 9.5, 10.5) * 2.0) as int)
 print_i(((sum10_f32(1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5, 8.5, 9.5, 10.5) as f64) * 2.0) as int)
 print_i(mix12(1, 1.5, 2, 2.5, -3, 3.5, 4, 4.5, -5, 5.5, 6, 6.5))
 fp = mk_mixed
 r_fp = fp(1.5, -2, 3.5, 4, 5.5, -6, 7.5, 8, 9.5, 10.5)
 im = MakerImpl{bias=99}; mk Maker = &im
 r_if = mk.make(1.5, -2, 3.5, 4, 5.5, -6, 7.5, 8, 9.5, 10.5)
 print_u(r_fp.v[0] + r_fp.v[7]); print_u(r_if.v[0] + r_if.v[7])

 // FMA contraction parity (exact a*x = 1 - 2^-54, rounded f64(a*x) = 1.0 -> -1.0 + 1.0 == 0.0)
 puts("fma_parity:")
 c64 f64[16]; b64 f64[16]
 for i..16 { c64[i] = -1.0; b64[i] = 1.0 - 7.450580596923828e-9 }
 trust { axpy_f64(&c64[0], &b64[0], 16, 1.0 + 7.450580596923828e-9) }
 v64 = c64[0]
 print_u(trust { load(&v64 as const *uint) })

 c32 f32[8]; b32 f32[8]
 for i..8 { c32[i] = -1.0; b32[i] = 1.0 - 0.0001220703125 }
 trust { axpy_f32(&c32[0], &b32[0], 8, 1.0 + 0.0001220703125) }
 v32 = c32[0]
 print_u(trust { load(&v32 as const *word) } as uint)

 // std/math bit-exact parity (exposes native clang FMA contraction in std/math!)
 puts("math_bits:")
 m1 = math.sin(id_f64(1.0)); m2 = math.exp(id_f64(1.0)); m3 = math.cos(id_f64(2.5))
 print_u(trust { load(&m1 as const *uint) })
 print_u(trust { load(&m2 as const *uint) })
 print_u(trust { load(&m3 as const *uint) })
'''


# =============================================================================
# Torture Suite 4: Control Flow, defer LIFO, ?, Closures+iface, Match, Recursion
# =============================================================================

SUITE_CTRL_ABI = r'''
struct Big64: v uint[8]
struct ByteFlags: b byte, c i8

// Deep mutual recursion & tail recursion
rec_a(n uint, acc uint) uint:
 if n == 0: return acc
 rec_b(n - 1, acc + n * 3)

rec_b(n uint, acc uint) uint:
 if n == 0: return acc
 rec_a(n - 1, acc ^ (n * 7 + 1))

tail_sum(n uint, acc uint) uint:
 if n == 0: return acc
 tail_sum(n - 1, acc + n)

// Closures capturing 10 outer vars + mutating outer locals + invoked via iface
iface Runner:
 run(delta int) int

struct BoxedRunner:
 cb Fn(int) int

BoxedRunner.run(delta int) int: (cb)(delta)
invoke_iface(r Runner, d int) int: r.run(d)

test_closure_iface() int:
 v1 int = 10; v2 int = -20; v3 int = 30; v4 int = 40; v5 int = -50
 v6 int = 60; v7 int = 70; v8 int = 80; v9 int = 90; v10 int = 100
 mut_sum int = 0; mut_xor uint = 7
 cb Fn(int) int = |d| {
  mut_sum += v1 + v2 + v3 + v4 + v5 + v6 + v7 + v8 + v9 + v10 + d
  mut_xor = (mut_xor * 31) ^ ((d + 100) as uint)
  mut_sum + (mut_xor as int)
 }
 br = BoxedRunner{cb=cb}
 r1 = invoke_iface(&br, 5)
 r2 = invoke_iface(&br, -3)
 r3 = (br.cb)(11)
 r1 + r2 + r3 + mut_sum + (mut_xor as int)

// defer LIFO across break, continue, return, ?, catch
fail_if(flag bool, code uint) uint!bad|worse:
 if flag && code == 4: fail bad
 if flag: fail worse
 code * 10

defer_loop_trace(log *uint):
 for i..5:
  defer { *log = *log * 10 + 9 }
  if i == 1:
   defer { *log = *log * 10 + 1 }
   continue
  if i == 3:
   defer { *log = *log * 10 + 3 }
   break
  defer { *log = *log * 10 + 2 }
  *log = *log * 10 + 5

defer_try_trace(log *uint, do_fail bool) uint!bad|worse:
 defer { *log = *log * 10 + 1 }
 v = fail_if(do_fail, 4)?
 defer { *log = *log * 10 + 2 }
 v + 1

// Multi-arm match: ranges, OR patterns, string patterns, enum payloads
enum Tok: Num(int), Pair(int, int), Tag(str), Empty

classify_int(n int) uint:
 match n:
  0..5: 10
  5..=10: 20
  11 | 13 | 17 | 19: 30
  -10..-1: 40
  _: 99

classify_str(s str) uint:
 match s:
  "alpha": 1
  "beta" | "gamma": 2
  "delta": 3
  "": 4
  _: 9

classify_tok(t Tok) int:
 match t:
  Num(x): x * 2
  Pair(a, b): a * 10 + b
  Tag(s): classify_str(s) as int
  Empty: -1

// Short-circuit && / || side-effect trace
bump_bool(log *uint, tag uint, ret bool) bool:
 *log = *log * 10 + tag
 ret

// Nested loops with else break / else continue
nested_else_loops() uint:
 acc = 0
 for i..4:
  for j..4:
   opt ?uint = if (i + j) == 3: none else: (i * 10 + j)
   v = opt else break
   if v == 10:
    opt2 ?uint = none
    _ = opt2 else continue
   acc = acc * 13 + v + 1
 acc

// A nested invariant may use both argument registers holding an outer bound.
valid_pair(a,b,c,d,e,f uint) bool: a+b+c+d+e+f>0

invariant_calls(n uint) uint:
 count=0
 for i..(n+1):
  for j..2 inv valid_pair(i,j,1,1,1,1):
   if j==1: count++
 for i..(n+1):
  j=0
  while j<2 inv valid_pair(i,j,1,1,1,1):
   j++
   if j==1: count++
 count

keep_odd(i uint, bound, digits *uint) bool:
 *bound=2
 *digits=*digits*10+i
 i%2!=0

// Regression: shrink-wrapped additive TCO with early return in lhs (BUG-CG1)
sw_tco_lhs_ret(n uint) uint:
 if n < 2: return n
 (if n == 3 { return 99 } else: 1) + sw_tco_lhs_ret(n - 1)

// Regression: additive TCO with early return inside self-call arg (BUG-CG4)
add_tco_arg_ret(n uint) uint:
 if n == 0: return 100
 5 + add_tco_arg_ret(if n == 1 { return 99 } else: n - 1)

// Regression: sibling tail call passing &local must not UAF caller stack (BUG-CG2)
sib_clobber(p *uint, depth uint) uint:
 arr uint[32]
 for i..32: arr[i] = 0xdeadbeef + i
 if depth > 0: return sib_clobber(p, depth - 1)
 *p

sib_caller(v uint) uint:
 x uint = v
 p = &x
 sib_clobber(p, 4)

// Regression: AArch64 cold-guard hoisted-constant init order (BUG-CG3)
cg_clobber(a, b, c, d, e, f, g, h uint) uint:
 ((a * 3 + b * 5 + c * 7 + d * 11) ^ (e * 13 + f * 17 + g * 19 + h * 23)) + 0x5555555555555555

cg_cold(x uint) uses io:
 puts("CG_COLD")
 _ = x

cg_hot(a, n uint) uint uses io:
 pre = a ^ 0x123456789abcdef0
 if pre == 0: cg_cold(a)
 s uint = pre
 for i..n: s = (s ^ 0x123456789abcdef0) + (s ^ 0x123456789abcdef0) + i
 s

main() uses io:
 assert(invariant_calls(2)==6)
 // Rejected candidates still run the predicate. The upper bound is a snapshot.
 bound=6; digits=0; kept=0
 for i in 1..bound if keep_odd(i,&bound,&digits) inv i%2!=0:
  if i==3: continue
  kept=kept*10+i
 assert(bound==2 && digits==12345 && kept==15)
 puts("rec:")
 print_u(rec_a(200, 1))
 print_u(tail_sum(600, 0))

 puts("closure_iface:")
 print_i(test_closure_iface())

 puts("defer_lifo:")
 l1 = 0
 defer_loop_trace(&l1)
 print_u(l1)
 l2 = 0
 r_ok = defer_try_trace(&l2, false) !_: 777
 print_u(l2); print_u(r_ok)
 l3 = 0
 r_err = defer_try_trace(&l3, true) !bad: 804
 print_u(l3); print_u(r_err)

 puts("match:")
 for x in [-10, -2, -1, 0, 4, 5, 10, 11, 13, 14, 19, 25]:
  print_u(classify_int(x))
 for s in ["alpha", "beta", "gamma", "delta", "", "zzz"]:
  print_u(classify_str(s))
 print_i(classify_tok(Tok.Num(-7)))
 print_i(classify_tok(Tok.Pair(3, 4)))
 print_i(classify_tok(Tok.Tag("gamma")))
 print_i(classify_tok(Tok.Empty))

 puts("short_circuit:")
 sc = 0
 r1 = bump_bool(&sc, 1, false) && bump_bool(&sc, 2, true)
 r2 = bump_bool(&sc, 3, true) && bump_bool(&sc, 4, false)
 r3 = bump_bool(&sc, 5, true) || bump_bool(&sc, 6, false)
 r4 = bump_bool(&sc, 7, false) || bump_bool(&sc, 8, true)
 print_u(sc)
 print_u((if r1: 1 else: 0) + (if r2: 2 else: 0) + (if r3: 4 else: 0) + (if r4: 8 else: 0))

 // byte/i8 != 0 && cond (exposes wasm32 wasm_reg.qq:252-279 I32_AND bug!)
 puts("u8_land:")
 ba byte[4] = [2, 4, 0, 1]
 bf = ByteFlags{b=2, c=-2}
 y = 1
 print_u(if ba[0] != 0 && y != 0: 1 else: 0)
 print_u(if bf.b != 0 && y != 0: 1 else: 0)
 print_u(if bf.c != 0 && y != 0: 1 else: 0)
 print_u(if !(ba[0] == 0) && y != 0: 1 else: 0)

 puts("nested_else:")
 print_u(nested_else_loops())

 puts("audit_cg_regressions:")
 print_u(sw_tco_lhs_ret(5))
 print_u(add_tco_arg_ret(2))
 print_u(sib_caller(77))
 _ = cg_clobber(1, 2, 3, 4, 5, 6, 7, 8)
 print_u(cg_hot(0x123456789abcdef0, 4))
 print_u(cg_hot(0x123456789abcdef1, 4))
'''


# =============================================================================
# Torture Suite 5: Exact Trap-Code Parity Probes (including Trap-Elision!)
# =============================================================================

TRAP_PROGRAMS: dict[str, tuple[str, int]] = {
    "trap_global_try": (
        r'''read() uint!bad: fail bad
mut G=read()?
main() int uses state: G as int
''',
        0x11,
    ),
    "trap_oob": (
        r'''id_u(x uint) uint: x
main() uses io:
 a uint[4] = [1, 2, 3, 4]
 sl = a[..]
 print_u(sl[id_u(7)])
''',
        0x05,
    ),
    "trap_div0": (
        r'''id_i(x int) int: x
main() uses io:
 print_i(id_i(42) / id_i(0))
''',
        0x10,
    ),
    "trap_assert": (
        r'''id_b(x bool) bool: x
main() uses io:
 assert(id_b(false))
''',
        0x01,
    ),
    "trap_explicit": (
        r'''main() uses io panic:
 trap()
''',
        0x04,  # TRAP_TRAP: 0x04 on x64/rv64/rv32/interp vs 0x00 on a64/native/wasm!
    ),
    "trap_oob_mul0": (
        r'''main() uses io:
 a uint[4] = [1, 2, 3, 4]
 sl = a[..]
 idx = 99
 print_u(sl[idx] * 0)
''',
        0x05,  # Exposes x64_opt.qq:25 silent OOB trap elision!
    ),
    "trap_div0_rem1": (
        r'''main() uses io:
 x int = 42
 z int = 0
 print_i((x / z) % 1)
''',
        0x10,  # Exposes x64_opt.qq:60 silent div0 trap elision!
    ),
}


# =============================================================================
# Torture Suite 6: Feature-Parity & Arch-Compat Probes
# =============================================================================

COMPAT_SUITES: dict[str, str] = {
    "compat_view_order": VIEW_ORDER,
    "compat_atomics": r'''
struct Counter: value, limit uint
advance(p *uint) uint uses sync: return trust { atomic_add(p,7) }
step(p *Counter) uint uses sync:
 before=*p
 old=advance(&p.value)
 assert(before.value==old)
 old

main() uses io mem sync:
 c=Counter{10 100}
 print_u(atomic_load(&c.value))
 atomic_store(&c.value, 25)
 print_u(step(&c))
 print_u(atomic_sub(&c.value, 5))
 print_u(atomic_xchg(&c.value, c.limit))
 print_u(atomic_cas(&c.value, c.limit, 200))
 print_u(atomic_cas(&c.value, c.limit, 300))
 print_u(atomic_load(&c.value))
''',
    "compat_print_f": r'''
id_f64(x f64) f64: x
main() uses io:
 print_f(id_f64(0.0))
 print_f(-id_f64(0.0))
 print_f(id_f64(1.5))
 print_f(id_f64(-0.125))
''',
    "compat_deep_rec": r'''
tail_sum(n uint, acc uint) uint:
 if n == 0: return acc
 tail_sum(n - 1, acc + n)
main() uses io:
 print_u(tail_sum(2000, 0))
''',
    "compat_cold_ptr_field": r'''
enum S: start, empty, more
struct W0: out *Buf, d byte, s S
W0.start() uses alloc:
 if s != S.start: out.push_byte(d)
 s = S.more
W0.put(v str) uses alloc:
 start()
 out.push(v)
struct W1: pad uint, out *Buf, d byte, s S
W1.start() uses alloc:
 if s != S.start: out.push_byte(d)
 s = S.more
W1.put(v str) uses alloc:
 start()
 out.push(v)
main() uses io alloc panic:
 b0 = Buf{}; w0 = W0{&b0, ','}
 w0.put("a"); w0.put("b")
 assert(b0 == "a,b")
 b1 = Buf{}; w1 = W1{7, &b1, ':'}
 w1.put("x"); w1.put("y")
 assert(b1 == "x:y")
 puts(b0); puts(b1)
''',
}


# =============================================================================
# Torture Suite 7: Freestanding Bare-Metal Raw Kernels (rv32, aarch64, x86_64)
# =============================================================================

RAW_KERNEL_RV32 = r'''
struct Big40: v uint[5]
id_i(x int) int: x
id_u(x uint) uint: x
id_i32(x i32) i32: x
compound(x uint, y word) word { n=x; n>>=32; (n as word)+y }
narrow(x word) byte: x >> 32
observe(n *uint) bool { *n+=1; true }

mk_big(k uint) Big40:
 Big40{v=[k, k * 3 + 1, k * 7 + 2, k * 11 + 3, k * 13 + 5]}

take_big(a Big40, b Big40, x uint, y int) uint:
 acc = a.v[0] ^ b.v[4] ^ x ^ (y as uint)
 for i..5: acc = acc * 31 + a.v[i] + b.v[4 - i]
 acc

main() word uses mem:
 empty byte[0]
 checks=0
 for i..empty.len inv observe(&checks): return 0
 for i..=1 inv i<=1: checks+=i
 if checks!=2: return 0
 if compound(0x1_0000_0000, 7) != 8: return 0
 h uint = 0x123456789abcdef0
 imin = id_i(-9223372036854775807 - 1)
 umax = id_u(0xffffffffffffffff)
 h ^= (imin / id_i(-1)) as uint
 h = h * 31 + ((imin % id_i(-1)) as uint)
 h = h * 31 + ((imin / id_i(7)) as uint)
 h = h * 31 + ((imin % id_i(7)) as uint)
 h = h * 31 + ((id_i(-7) / id_i(3)) as uint)
 h = h * 31 + ((id_i(-7) % id_i(3)) as uint)
 h = h * 31 + (umax / id_u(3))
 h = h * 31 + (umax % id_u(3))
 h = h * 31 + (umax / id_u(0x8000000000000001))
 h = h * 31 + (umax % id_u(0x8000000000000001))
 i32min = id_i32(-2147483647 - 1)
 h = h * 31 + ((i32min / id_i32(-1)) as uint)
 h = h * 31 + ((i32min % id_i32(-1)) as uint)
 shs = [id_u(0), id_u(1), id_u(31), id_u(32), id_u(33), id_u(63), id_u(64), id_u(65)]
 sub = shs[1..7]
 if shs?[id_u(0x1_0000_0002)] != none || sub?[id_u(0x1_0000_0002)] != none: return 0
 if (sub?[id_u(2)] ?? 0) != 32 || sub?[id_i(-1)] != none: return 0
 u = id_u(0xfedcba9876543211); si = id_i(-0x123456789abcdef)
 w = u as word
 if narrow(w) != 0 || (w << 63) != 0 || (i32min >> 32) != -1: return 0
 for s in shs:
  wide = u << s
  left word[1] = [w]; left[0] <<= s
  if left[0] != (wide as word) || (w >> s) != ((w as uint) >> s): return 0
  if (i32min >> s) != ((i32min as int) >> s): return 0
  h = h * 17 + wide; h = h * 17 + (u >> s)
  h = h * 17 + ((si << (s as int)) as uint); h = h * 17 + ((si >> (s as int)) as uint)
 if imin < id_i(0): h += 1
 if imin < id_i(-1): h += 2
 if id_i(-1) < id_i(1): h += 4
 if umax > id_u(0x7fffffffffffffff): h += 8
 if id_u(0x8000000000000000) > id_u(0x7fffffffffffffff): h += 16
 b1 = mk_big(7); b2 = mk_big(19)
 h ^= take_big(b1, b2, u, si)
 ((h ^ (h >> 32)) & 0xffffffff) as word
'''

RAW_KERNEL_A64_X64 = r'''
struct Pair: a, b int
mix_pair(p Pair) int:
 q = p.a / p.b
 r = p.a % p.b
 (q * 100 + r) + (p.a >> 2)

main() uint uses mem:
 arr Pair[4] = [Pair{a=-7 b=3}, Pair{a=7 b=-3}, Pair{a=-7 b=-3}, Pair{a=-128 b=5}]
 acc uint = 0x123456789abcdef0
 for i..4:
  v = mix_pair(arr[i])
  acc = ((acc << 5) ^ (acc >> 3)) + (v as uint) + i
 acc
'''

EXPECTED_RAW_RV32 = 0x2F20700B


def _expected_raw_64() -> int:
    def sdiv(a: int, b: int) -> int:
        q = abs(a) // abs(b)
        return -q if (a < 0) ^ (b < 0) else q

    def srem(a: int, b: int) -> int:
        return a - sdiv(a, b) * b

    m64 = 0xFFFFFFFFFFFFFFFF
    pairs = [(-7, 3), (7, -3), (-7, -3), (-128, 5)]
    acc = 0x123456789ABCDEF0
    for i, (a, b) in enumerate(pairs):
        v = (sdiv(a, b) * 100 + srem(a, b)) + (a >> 2)
        acc = ((((acc << 5) & m64) ^ (acc >> 3)) + (v & m64) + i) & m64
    return acc


def run_raw_arm64_ret(binary: Path) -> int:
    img = binary.read_bytes()
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    code_sz = emu_smoke.align_up(max(len(img), 0x10000), 0x1000)
    mu.mem_map(0x0, code_sz, UC_PROT_ALL)
    mu.mem_write(0x0, img)
    stack_base = 0x0100_0000
    mu.mem_map(stack_base, 0x10000, UC_PROT_ALL)
    mu.reg_write(a64c.UC_ARM64_REG_SP, stack_base + 0xF000)
    sentinel = 0x0200_0000
    mu.mem_map(sentinel, 0x1000, UC_PROT_ALL)
    mu.reg_write(a64c.UC_ARM64_REG_LR, sentinel)
    mu.emu_start(0x0, sentinel, timeout=5_000_000)
    return int(mu.reg_read(a64c.UC_ARM64_REG_X0)) & 0xFFFFFFFFFFFFFFFF


SUITES: dict[str, str] = {
    "abi_sret": SUITE_ABI_SRET,
    "int_edges": SUITE_INT_EDGES,
    "float_edges": SUITE_FLOAT_EDGES,
    "ctrl_abi": SUITE_CTRL_ABI,
}


# =============================================================================
# Target Matrix & Execution Engine
# =============================================================================

@dataclass(frozen=True)
class TargetCfg:
    name: str
    backend: str
    build_flags: tuple[str, ...]
    needs_unicorn: bool = False
    hwcap: int = 0


TARGETS: list[TargetCfg] = [
    TargetCfg("native-O3",           "native",         ("-t", "native", "-O3", "--release")),
    TargetCfg("native-O0",           "native",         ("-t", "native", "-O0")),
    TargetCfg("aarch64-rel",         "aarch64",        ("-t", "aarch64", "--release")),
    TargetCfg("aarch64-dev",         "aarch64",        ("-t", "aarch64")),
    TargetCfg("interp-sh",           "interp-sh",      ("-t", "interp")),
    TargetCfg("interp-s0",           "interp-s0",      ("-t", "interp")),
    TargetCfg("x86_64-linux-dev",    "x86_64-linux",   ("-t", "x86_64-linux")),
    TargetCfg("x86_64-linux-rel",    "x86_64-linux",   ("-t", "x86_64-linux", "--release")),
    TargetCfg("aarch64-linux-scal",  "aarch64-linux",  ("-t", "aarch64-linux"), needs_unicorn=True, hwcap=0),
    TargetCfg("aarch64-linux-hwcap", "aarch64-linux",  ("-t", "aarch64-linux", "--release"), needs_unicorn=True, hwcap=(1 << 7) | (1 << 6)),
    TargetCfg("x86_64-win-dev",      "x86_64-windows", ("-t", "x86_64-windows"), needs_unicorn=True),
    TargetCfg("x86_64-win-rel",      "x86_64-windows", ("-t", "x86_64-windows", "--release"), needs_unicorn=True),
    TargetCfg("riscv64-linux-dev",   "riscv64-linux",  ("-t", "riscv64-linux"), needs_unicorn=True),
    TargetCfg("riscv64-linux-rel",   "riscv64-linux",  ("-t", "riscv64-linux", "--release"), needs_unicorn=True),
    TargetCfg("wasm32-dev",          "wasm32",         ("-t", "wasm32")),
    TargetCfg("wasm32-rel",          "wasm32",         ("-t", "wasm32", "--release")),
]

TRAP_TARGETS: list[TargetCfg] = [
    TargetCfg("native-O3",      "native",         ("-t", "native", "-O3", "--release")),
    TargetCfg("native-O0",      "native",         ("-t", "native", "-O0")),
    TargetCfg("aarch64-dev",    "aarch64",        ("-t", "aarch64")),
    TargetCfg("interp-sh",      "interp-sh",      ("-t", "interp")),
    TargetCfg("interp-s0",      "interp-s0",      ("-t", "interp")),
    TargetCfg("x86_64-linux",   "x86_64-linux",   ("-t", "x86_64-linux")),
    TargetCfg("aarch64-linux",  "aarch64-linux",  ("-t", "aarch64-linux"), needs_unicorn=True, hwcap=0),
    TargetCfg("x86_64-windows", "x86_64-windows", ("-t", "x86_64-windows"), needs_unicorn=True),
    TargetCfg("riscv64-linux",  "riscv64-linux",  ("-t", "riscv64-linux"), needs_unicorn=True),
    TargetCfg("wasm32",         "wasm32",         ("-t", "wasm32")),
]

HOST_UNAVAILABLE_TARGETS = [
    cfg.name for cfg in TARGETS
    if cfg.backend == "aarch64" and direct_runner(cfg.backend, ROOT) is None
]
TARGETS = [cfg for cfg in TARGETS if cfg.name not in HOST_UNAVAILABLE_TARGETS]
TRAP_TARGETS = [cfg for cfg in TRAP_TARGETS if cfg.name not in HOST_UNAVAILABLE_TARGETS]


@dataclass
class RunResult:
    target: str
    ok: bool
    rc: int
    stdout: str
    stderr: str
    error: str = ""
    elapsed_ms: float = 0.0


def _subproc(cmd: list[str], timeout: float, cwd: Path = ROOT) -> tuple[int, str, str]:
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode("utf-8", errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode("utf-8", errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        return -999, out, f"TIMEOUT({timeout}s): {err}"
    except OSError as e:
        return -1, "", f"cannot execute {cmd[0]}: {e}"


def _build_artifact(qq: Path, cfg: TargetCfg, src: Path, out_path: Path, timeout: float) -> tuple[bool, str]:
    cmd = [str(qq), "build", *cfg.build_flags, "-o", str(out_path), str(src)]
    rc, out, err = _subproc(cmd, timeout=timeout)
    if rc != 0:
        return False, f"build rc={rc}: {(out + err).strip()[:400]}"
    return True, ""


def _run_non_unicorn(qq: Path, qqc: Path, cfg: TargetCfg, src: Path, artifact: Optional[Path], timeout: float) -> RunResult:
    t0 = time.perf_counter()
    if cfg.backend == "interp-sh":
        rc, out, err = _subproc([str(qq), "run", "-t", "interp", str(src)], timeout=timeout)
    elif cfg.backend == "interp-s0":
        rc, out, err = _subproc([str(qqc), "run", "-t", "interp", str(src)], timeout=timeout)
    elif cfg.backend == "wasm32":
        rc, out, err = _subproc([str(qq), "run", *cfg.build_flags, str(src)], timeout=timeout)
    elif cfg.backend == "native":
        assert artifact is not None
        rc, out, err = _subproc([str(artifact)], timeout=timeout)
    elif cfg.backend in ("aarch64", "x86_64-linux", "aarch64-linux", "riscv64-linux"):
        assert artifact is not None
        runner = direct_runner(cfg.backend, ROOT)
        if runner is None:
            return RunResult(cfg.name, False, -1, "", "", f"no executable runner for {cfg.backend}", 0.0)
        rc, out, err = _subproc([*runner, str(artifact)], timeout=timeout)
    else:
        return RunResult(cfg.name, False, -1, "", "", f"unexpected non-unicorn backend {cfg.backend}", 0.0)
    ms = (time.perf_counter() - t0) * 1e3
    return RunResult(cfg.name, rc == 0, rc, out, err, "" if rc != -999 else err, ms)


def _run_unicorn(cfg: TargetCfg, artifact: Path) -> RunResult:
    t0 = time.perf_counter()
    if not HAS_UNICORN:
        return RunResult(cfg.name, False, -1, "", "", "unicorn venv missing", 0.0)
    try:
        if cfg.backend == "aarch64-linux":
            rc, out_b, err_b = emu_smoke.run_elf_arm64(artifact, hwcap=cfg.hwcap)
        elif cfg.backend == "x86_64-windows":
            rc, out_b, err_b = emu_smoke.run_pe64(artifact)
        elif cfg.backend == "riscv64-linux":
            rc, out_b, err_b = emu_smoke.run_elf_rv64(artifact)
        else:
            return RunResult(cfg.name, False, -1, "", "", f"unexpected unicorn backend {cfg.backend}", 0.0)
        ms = (time.perf_counter() - t0) * 1e3
        return RunResult(
            cfg.name,
            rc == 0,
            rc,
            out_b.decode("utf-8", errors="replace"),
            err_b.decode("utf-8", errors="replace"),
            "",
            ms,
        )
    except Exception as e:
        ms = (time.perf_counter() - t0) * 1e3
        return RunResult(cfg.name, False, -1, "", "", f"emu error: {e}", ms)


TRAP_CODE_RE = re.compile(
    r"(?:qq trap\s+(0x[0-9a-fA-F]+|\d+)|trapped with code\s+(0x[0-9a-fA-F]+|\d+)|trap\s+(0x[0-9a-fA-F]+|\d+))",
    re.IGNORECASE,
)


def parse_trap_code(stderr: str) -> Optional[int]:
    m = TRAP_CODE_RE.search(stderr)
    if not m:
        return None
    tok = next(g for g in m.groups() if g is not None)
    try:
        return int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10)
    except ValueError:
        return None


def _short_diff(ref_name: str, ref_out: str, got_name: str, got_out: str, max_lines: int = 24) -> str:
    diff = list(difflib.unified_diff(
        ref_out.splitlines(),
        got_out.splitlines(),
        fromfile=ref_name,
        tofile=got_name,
        n=2,
        lineterm="",
    ))
    if len(diff) > max_lines:
        return "\n".join(diff[:max_lines] + [f"... ({len(diff) - max_lines} more diff lines)"])
    return "\n".join(diff)


def run_suite_differential(
    suite_name: str,
    code: str | Path,
    targets: list[TargetCfg],
    qq: Path,
    qqc: Path,
    tmp: Path,
    jobs: int,
    timeout: float,
    verbose: bool,
    prefer_qemu: bool = False,
) -> dict[str, Any]:
    sdir = tmp / suite_name
    sdir.mkdir(parents=True, exist_ok=True)
    if isinstance(code, Path):
        src = code.resolve()
    else:
        src = sdir / f"{suite_name}.qq"
        src.write_text(code, encoding="utf-8")

    artifacts: dict[str, Path] = {}
    results: dict[str, RunResult] = {}

    def build_and_maybe_run(cfg: TargetCfg) -> tuple[TargetCfg, Optional[Path], Optional[RunResult]]:
        if cfg.backend in ("interp-sh", "interp-s0", "wasm32"):
            return cfg, None, _run_non_unicorn(qq, qqc, cfg, src, None, timeout)
        ext = ".exe" if cfg.backend == "x86_64-windows" else ""
        out_path = sdir / f"{cfg.name}{ext}"
        t0 = time.perf_counter()
        ok, err = _build_artifact(qq, cfg, src, out_path, timeout)
        if not ok:
            return cfg, None, RunResult(cfg.name, False, -1, "", "", err, (time.perf_counter() - t0) * 1e3)
        if cfg.needs_unicorn:
            if prefer_qemu and direct_runner(cfg.backend, ROOT) is not None:
                return cfg, out_path, _run_non_unicorn(qq, qqc, cfg, src, out_path, timeout)
            return cfg, out_path, None
        return cfg, out_path, _run_non_unicorn(qq, qqc, cfg, src, out_path, timeout)

    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
        futs = [ex.submit(build_and_maybe_run, cfg) for cfg in targets]
        for fut in concurrent.futures.as_completed(futs):
            cfg, art, res = fut.result()
            if art is not None:
                artifacts[cfg.name] = art
            if res is not None:
                results[cfg.name] = res

    for cfg in targets:
        if cfg.needs_unicorn and cfg.name not in results:
            results[cfg.name] = _run_unicorn(cfg, artifacts[cfg.name])

    # Choose majority consensus reference (tie-break: interp-s0, x86_64-linux-dev, native-O0)
    ok_outputs: dict[str, list[str]] = {}
    for cfg in targets:
        r = results[cfg.name]
        if r.ok and r.rc == 0:
            ok_outputs.setdefault(r.stdout, []).append(cfg.name)
    pref = ["interp-s0", "interp-sh", "x86_64-linux-dev", "riscv64-linux-dev", "native-O0", "aarch64-dev"]
    if ok_outputs:
        best_out = max(ok_outputs.keys(), key=lambda o: (len(ok_outputs[o]), any(p in ok_outputs[o] for p in pref[:2])))
        members = ok_outputs[best_out]
        ref_name = next((p for p in pref if p in members), members[0])
    else:
        ref_name = targets[0].name
    ref = results[ref_name]

    mismatches: list[dict[str, Any]] = []
    for cfg in targets:
        r = results[cfg.name]
        if not r.ok or r.rc != 0:
            mismatches.append({
                "target": cfg.name,
                "kind": "FAIL",
                "rc": r.rc,
                "error": r.error or r.stderr.strip()[:300],
            })
        elif r.stdout != ref.stdout:
            mismatches.append({
                "target": cfg.name,
                "kind": "STDOUT_DIFF",
                "rc": r.rc,
                "ref": ref_name,
                "diff": _short_diff(ref_name, ref.stdout, cfg.name, r.stdout, max_lines=36 if verbose else 16),
            })

    return {
        "suite": suite_name,
        "ref": ref_name,
        "ref_lines": len(ref.stdout.splitlines()),
        "total_targets": len(targets),
        "passed_targets": len(targets) - len(mismatches),
        "mismatches": mismatches,
        "timings_ms": {c.name: round(results[c.name].elapsed_ms, 1) for c in targets},
    }


def run_trap_parity(
    qq: Path,
    qqc: Path,
    tmp: Path,
    jobs: int,
    timeout: float,
) -> list[dict[str, Any]]:
    reports: list[dict[str, Any]] = []
    for trap_name, (code, expected_code) in TRAP_PROGRAMS.items():
        tdir = tmp / trap_name
        tdir.mkdir(parents=True, exist_ok=True)
        src = tdir / f"{trap_name}.qq"
        src.write_text(code, encoding="utf-8")

        artifacts: dict[str, Path] = {}
        results: dict[str, RunResult] = {}

        def work(cfg: TargetCfg) -> tuple[TargetCfg, Optional[Path], Optional[RunResult]]:
            if cfg.backend in ("interp-sh", "interp-s0", "wasm32"):
                return cfg, None, _run_non_unicorn(qq, qqc, cfg, src, None, timeout)
            ext = ".exe" if cfg.backend == "x86_64-windows" else ""
            out_path = tdir / f"{cfg.name}{ext}"
            ok, err = _build_artifact(qq, cfg, src, out_path, timeout)
            if not ok:
                return cfg, None, RunResult(cfg.name, False, -1, "", "", err, 0.0)
            if cfg.needs_unicorn:
                return cfg, out_path, None
            return cfg, out_path, _run_non_unicorn(qq, qqc, cfg, src, out_path, timeout)

        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
            for fut in concurrent.futures.as_completed([ex.submit(work, c) for c in TRAP_TARGETS]):
                cfg, art, res = fut.result()
                if art is not None:
                    artifacts[cfg.name] = art
                if res is not None:
                    results[cfg.name] = res

        for cfg in TRAP_TARGETS:
            if cfg.needs_unicorn and cfg.name not in results:
                results[cfg.name] = _run_unicorn(cfg, artifacts[cfg.name])

        observed: dict[str, dict[str, Any]] = {}
        codes_seen: set[Optional[int]] = set()
        issues: list[str] = []
        for cfg in TRAP_TARGETS:
            r = results[cfg.name]
            tc = parse_trap_code(r.stderr + "\n" + r.stdout)
            trapped = (r.rc != 0) or (r.error != "")
            observed[cfg.name] = {
                "rc": r.rc,
                "trap_code": tc,
                "stderr": (r.stderr or r.error).strip()[:160],
            }
            codes_seen.add(tc)
            if not trapped:
                issues.append(f"{cfg.name}: DID NOT TRAP (rc=0)")
            elif tc is None:
                issues.append(f"{cfg.name}: trapped rc={r.rc} without parseable trap code ({(r.stderr or r.error).strip()[:80]!r})")
            elif tc != expected_code:
                issues.append(f"{cfg.name}: trap code 0x{tc:02x} != expected 0x{expected_code:02x} (rc={r.rc})")

        reports.append({
            "trap": trap_name,
            "expected_code": f"0x{expected_code:02x}",
            "codes_seen": [f"0x{c:02x}" if c is not None else "NONE" for c in sorted(codes_seen, key=lambda x: -1 if x is None else x)],
            "observed": observed,
            "issues": issues,
        })
    return reports


def run_raw_kernels(qq: Path, tmp: Path, timeout: float) -> list[dict[str, Any]]:
    kdir = tmp / "raw_kernels"
    kdir.mkdir(parents=True, exist_ok=True)
    rv32_src = kdir / "k_rv32.qq"
    rv32_src.write_text(RAW_KERNEL_RV32, encoding="utf-8")
    k64_src = kdir / "k_64.qq"
    k64_src.write_text(RAW_KERNEL_A64_X64, encoding="utf-8")

    want64 = _expected_raw_64()
    out: list[dict[str, Any]] = []

    specs = [
        ("riscv32-raw", rv32_src, ["--freestanding", "--stack-limit", "4096"], EXPECTED_RAW_RV32),
        ("aarch64-raw", k64_src, ["--freestanding", "--stack-limit", "4096"], want64),
        ("x86_64-raw",  k64_src, ["--freestanding"], want64),
    ]
    for target, src, extra, want in specs:
        t0 = time.perf_counter()
        bin_path = kdir / f"{target}.bin"
        rc, bout, berr = _subproc([str(qq), "build", *extra, "-t", target, "-o", str(bin_path), str(src)], timeout=timeout)
        if rc != 0:
            out.append({"target": target, "ok": False, "error": f"build rc={rc}: {(bout + berr).strip()[:300]}"})
            continue
        if not HAS_UNICORN:
            out.append({"target": target, "ok": False, "error": "unicorn venv missing"})
            continue
        try:
            if target == "riscv32-raw":
                _, got = emu_smoke.run_raw_rv32_kernel(bin_path)
            elif target == "aarch64-raw":
                got = run_raw_arm64_ret(bin_path)
            else:
                got = emu_smoke.run_raw_x64(bin_path) & 0xFFFFFFFFFFFFFFFF
            ms = (time.perf_counter() - t0) * 1e3
            ok = got == want
            out.append({
                "target": target,
                "ok": ok,
                "got": hex(got),
                "want": hex(want),
                "elapsed_ms": round(ms, 1),
                "error": "" if ok else f"got {hex(got)} != want {hex(want)}",
            })
        except Exception as e:
            out.append({"target": target, "ok": False, "error": f"emu error: {e}"})
    return out


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="8-backend cross-architecture differential torture suite for qq")
    ap.add_argument("--qq", default=str(DEFAULT_QQ), help="Path to selfhost qq binary (default ./bin/qq)")
    ap.add_argument("--qqc", default=str(DEFAULT_QQC), help="Path to stage0 qqc binary (default ./target/release/qqc)")
    ap.add_argument("--suite", choices=("all", *SUITES.keys(), "compat", "traps", "raw"), default="all")
    ap.add_argument("-j", "--jobs", type=int, default=6, help="Parallel build/non-unicorn worker count (default 6)")
    ap.add_argument("--timeout", type=float, default=20.0, help="Per-subprocess timeout in seconds (default 20s)")
    ap.add_argument("-v", "--verbose", action="store_true", help="Show full diffs for every mismatch")
    ap.add_argument("--json-out", default=None, help="Optional JSON output path")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    qq = Path(args.qq).resolve()
    qqc = Path(args.qqc).resolve()
    t_start = time.perf_counter()
    if HOST_UNAVAILABLE_TARGETS:
        print("Mach-O execution requires a macOS ARM64 host, excluded configurations "
              + ", ".join(HOST_UNAVAILABLE_TARGETS))

    suite_reports: list[dict[str, Any]] = []
    compat_reports: list[dict[str, Any]] = []
    trap_reports: list[dict[str, Any]] = []
    raw_reports: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="qq_torture_backends_") as td:
        tmp = Path(td)
        if args.suite == "all":
            run_suites = list(SUITES.keys())
            do_compat, do_traps, do_raw = True, True, True
        elif args.suite == "compat":
            run_suites, do_compat, do_traps, do_raw = [], True, False, False
        elif args.suite == "traps":
            run_suites, do_compat, do_traps, do_raw = [], False, True, False
        elif args.suite == "raw":
            run_suites, do_compat, do_traps, do_raw = [], False, False, True
        else:
            run_suites, do_compat, do_traps, do_raw = [args.suite], False, False, False

        for sname in run_suites:
            suite_reports.append(
                run_suite_differential(sname, SUITES[sname], TARGETS, qq, qqc, tmp, args.jobs, args.timeout, args.verbose)
            )
        if do_compat:
            for cname, ccode in COMPAT_SUITES.items():
                compat_reports.append(
                    run_suite_differential(cname, ccode, TARGETS, qq, qqc, tmp, args.jobs, args.timeout, args.verbose)
                )
        if do_traps:
            trap_reports = run_trap_parity(qq, qqc, tmp, args.jobs, args.timeout)
        if do_raw:
            raw_reports = run_raw_kernels(qq, tmp, args.timeout)

    elapsed = time.perf_counter() - t_start
    total_failures = 0

    print(f"=== qq 8-Backend Cross-Arch Torture Suite ({elapsed:.2f}s) ===")
    print(f"Compilers : qq={qq} | qqc={qqc}")

    def _print_diff_section(title: str, reps: list[dict[str, Any]]) -> None:
        nonlocal total_failures
        if not reps:
            return
        print(f"\n[{title}]")
        for rep in reps:
            n_mm = len(rep["mismatches"])
            total_failures += n_mm
            status = "PASS" if n_mm == 0 else f"FAIL ({n_mm} mismatches)"
            print(f"  {rep['suite']:<16} {rep['passed_targets']:>2}/{rep['total_targets']} {status} (consensus={rep['ref']}, {rep['ref_lines']} lines)")
            for mm in rep["mismatches"]:
                if mm["kind"] == "FAIL":
                    print(f"    [!] {mm['target']:<20} FAIL rc={mm['rc']}: {mm['error']}")
                else:
                    print(f"    [!] {mm['target']:<20} STDOUT_DIFF vs {mm['ref']}:")
                    for ln in mm["diff"].splitlines():
                        print(f"        {ln}")

    _print_diff_section(f"Differential Suites — {len(TARGETS)} Executable Target x Mode Configs", suite_reports)
    _print_diff_section(f"Cross-Arch Feature & Compatibility Probes — {len(TARGETS)} Configs", compat_reports)

    if trap_reports:
        print(f"\n[Exact Trap-Code Parity — {len(TRAP_TARGETS)} Executable Configs]")
        for trep in trap_reports:
            n_iss = len(trep["issues"])
            total_failures += n_iss
            status = "PASS" if n_iss == 0 else f"DIFF ({n_iss} issues)"
            print(f"  {trep['trap']:<16} expected={trep['expected_code']} seen={trep['codes_seen']} -> {status}")
            for tname, obs in trep["observed"].items():
                tc_s = f"0x{obs['trap_code']:02x}" if obs["trap_code"] is not None else "NONE"
                mark = "ok " if obs["trap_code"] == int(trep["expected_code"], 16) else "!!!"
                print(f"    [{mark}] {tname:<16} code={tc_s:<4} rc={obs['rc']:<4} stderr={obs['stderr']!r}")

    if raw_reports:
        print("\n[Freestanding Bare-Metal Raw Kernels — Unicorn]")
        for krep in raw_reports:
            if not krep["ok"]:
                total_failures += 1
            if krep["ok"]:
                print(f"  {krep['target']:<16} PASS (ret={krep['got']}, {krep['elapsed_ms']} ms)")
            else:
                print(f"  {krep['target']:<16} FAIL: {krep['error']}")

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(
                {
                    "elapsed_s": round(elapsed, 2),
                    "total_failures": total_failures,
                    "host_unavailable_targets": HOST_UNAVAILABLE_TARGETS,
                    "suites": suite_reports,
                    "compat": compat_reports,
                    "traps": trap_reports,
                    "raw_kernels": raw_reports,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    print(f"\nSummary: {total_failures} total cross-arch discrepancies/failures in {elapsed:.2f}s")
    return 0 if total_failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
