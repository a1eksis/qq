#!/usr/bin/env python3
"""Differential & verifier torture tests for direct x86-64 SSE2 auto-vectorization + hoisting."""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]

SIMD_PROG = r'''
import std/vec

f32_bits(x f32) word uses mem: trust { load(&x as const *word) }
f64_bits(x f64) uint uses mem: trust { load(&x as const *uint) }
from_f32_bits(b word) f32 uses mem: trust { load(&b as const *f32) }
from_f64_bits(b uint) f64 uses mem: trust { load(&b as const *f64) }

// 1. Integer reductions across 1/2/4/8B + widening u8->u64/i64
red_u8_add(a const []byte) byte { s byte = 7; for i..a.len: s += a[i]; s }
red_u8_widen(a const []byte) uint { s uint = 11; for i..a.len: s += a[i] as uint; s }
red_u8_widen_i(a const []byte) int { s int = -19; for i..a.len: s += a[i] as int; s }
red_i16_xor(a const []i16) i16 { s i16 = 0x1234; for i..a.len: s ^= a[i]; s }
red_u32_and(a const []word) word { s word = 0xffffffff; for i..a.len: s &= a[i]; s }
red_i32_add(a const []i32) i32 { s i32 = -5; for i..a.len: s += a[i]; s }
red_u64_or(a const []uint) uint { s uint = 0x55; for i..a.len: s |= a[i]; s }

// 2. Fill, copy (including overlapping!), binary maps, AXPY
fill_f32(dst []f32, v f32) { for i..dst.len: dst[i] = v }
fill_i32(dst []i32, v i32) { for i..dst.len: dst[i] = v }
copy_i32_ptr(dst *i32, src const *i32, n uint) uses mem { for i..n: trust { dst[i] = src[i] } }
map_f32_3(dst []f32, a, b const []f32, n uint) { for i..n: dst[i] = a[i] * b[i] }
map_f64_sub_l(dst []f64, a const []f64, s f64, n uint) { for i..n: dst[i] = s - a[i] }
map_i32_add_ip(dst []i32, src const []i32, n uint) { for i..n: dst[i] += src[i] }
map_i32_self_add(a []i32) { for i..a.len: a[i] += a[i] }
axpy_f32(y []f32, x const []f32, a f32, n uint) { for i..n: y[i] += a * x[i] }
axpy_f32_self(y []f32, a f32) { for i..y.len: y[i] += a * y[i] }
axpy_f64_sub(y []f64, x const []f64, a f64, n uint) { for i..n: y[i] -= a * x[i] }
blur5_inplace(a []i32, n uint):
 for x in 2..(n - 2):
  acc = a[x - 2] + a[x - 1] * 4 + a[x] * 6 + a[x + 1] * 4 + a[x + 2]
  a[x] = (acc + 8) >> 4

// 3. Multi-statement affine stencil DAG (f32 + f64) with IEEE-754 clamps
stencil_f32(cur const []f32, nxt []f32, w, h uint, lo, hi f32):
 half f32 = 0.5; eighth f32 = 0.125; decay f32 = 0.9995
 for y in 1..(h - 1):
  row = y * w; up = row - w; dn = row + w
  for x in 1..(w - 1):
   c = cur[row + x]
   lap = (cur[up + x] + cur[dn + x]) + (cur[row + x - 1] + cur[row + x + 1])
   v = c * half + lap * eighth
   n = v * decay
   if n < lo: n = lo
   if n > hi: n = hi
   nxt[row + x] = n

stencil_f64_clamp(src const []f64, dst []f64, lo, hi f64):
 for i..src.len:
  v f64 = src[i]
  if v < lo: v = lo
  if v > hi: v = hi
  dst[i] = v

clamp_f32_vec(src const []f32, dst []f32, lo, hi f32):
 for i..src.len:
  v = src[i]
  if v < lo: v = lo
  if v > hi: v = hi
  dst[i] = v

clamp_f32_scalar(x, lo, hi f32) f32:
 v = x
 if v < lo: v = lo
 if v > hi: v = hi
 v

// 4. 5-tap i32 DSP blur + signed power-of-2 division + i32 clamp + histogram tail
blur5_i32(src const []i32, dst []i32, n uint):
 for x in 2..(n - 2):
  acc = src[x - 2] + src[x - 1] * 4 + src[x] * 6 + src[x + 1] * 4 + src[x + 2]
  dst[x] = (acc + 8) >> 4

mulc_sdiv_clamp_hist(src const []i32, dst []i32, hist []word):
 for i..src.len:
  v = src[i]
  s = ((v - 16384) * 5) / 4 + 16384
  if s < 0: s = 0
  if s > 65535: s = 65535
  dst[i] = s
  hist[(s >> 8) as uint]++

sdiv_neg_i32(src const []i32, dst []i32):
 for i..src.len:
  v = src[i]
  a = v / 4
  b = (v * 3) / 8
  c = (v * -1) + (v * 7) + (v * 9) + (v * 10) + (v * 12)
  dst[i] = a + b + (c >> 3)

mul_u32_all_ones(x word) word: x * 0xffffffff
mul_u32_all_ones_assign(x word) word { x *= 0xffffffff; x }
mul_u16_all_ones(x half) half: 0xffff * x
mul_i32_high_bit(x i32) i32: x * (0x80000000 as i32)
mul_u64_keeps_wide(x uint) uint: x * 0x00000000ffffffff
mul_u32_no_hoist(x word, n uint) word:
 for i..n: x = (x ^ (i as word)) * 0x80000005
 x
mul_u32_hoisted_assign(x word, n uint) word:
 for i..n { x *= 0x80000005; x ^= i as word }
 x

zero_mul_effect() word uses io:
 io.print("Z")
 3

// 5. Stack array vectorization (verifies stack-alias handling in --verify-output)
stack_arr_test() i32:
 a i32[20]; b i32[20]
 for i..20: a[i] = (i as i32) * 17 - 100
 for i..20:
  v = a[i] * 3 + 5
  if v < -50: v = -50
  if v > 200: v = 200
  b[i] = v
 s i32 = 0
 for i..20: s += b[i]
 s

narrow_u8_get(a const []byte, i, j byte) byte: a[i + j]
narrow_i8_get(a const []byte, i, j i8) byte: a[i + j]
narrow_u8_store(p *byte, i, j byte, x byte) byte uses mem:
 p[i + j] = x
 p[i + j] += 3
 p[i + j]

// Cross the 127 x 32-byte reduction limit with all lanes matching.
// The final byte is distinct so the scalar tail must start in the right place.
count_bytes(a const []byte) uint:
 n uint = 0xfffffffffffffff0
 for b in a if b == 0: n++
 x = a[..]
 m int = -7
 for b in x: m += (255 != b) as int
 k = 0
 for b in a:
  if b == 255: k += 1
 return n ^ ((m as uint) << 16) ^ (k << 32)

main() int uses io alloc mem:
 // A. Sweep lengths 0..17 + 31, 32, 33, 65 for reductions, fill, copy, maps, AXPY
 lens uint[22] = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,31,32,33,65]
 h = 0xcbf29ce484222325
 z = zero_mul_effect() * 0
 assert(z == 0)
 h = (h ^ (mul_u32_all_ones(1) as uint)) * 0x100000001b3
 h = (h ^ (mul_u32_all_ones_assign(0x80000001 as word) as uint)) * 0x100000001b3
 h = (h ^ (mul_u16_all_ones(0x8001 as half) as uint)) * 0x100000001b3
 h = (h ^ ((mul_i32_high_bit(-3) as int) as uint)) * 0x100000001b3
 h = (h ^ mul_u64_keeps_wide(2)) * 0x100000001b3
 h = (h ^ (mul_u32_no_hoist(16399, 7) as uint)) * 0x100000001b3
 h = (h ^ (mul_u32_hoisted_assign(16399, 7) as uint)) * 0x100000001b3
 index_data byte[512]
 index_data[0] = 17
 index_data[56] = 111
 index_data[255] = 72
 index_data[256] = 93
 assert(narrow_u8_get(index_data[..], 255, 1) == 17)
 assert(narrow_u8_get(index_data[..], 254, 1) == 72)
 assert(narrow_i8_get(index_data[..], -100, -100) == 111)
 nv = narrow_u8_store(&index_data[0], 255, 1, 40)
 assert(nv == 43 && index_data[0] == 43 && index_data[256] == 93)
 h = (h ^ (nv as uint)) * 0x100000001b3
 data byte[8193]
 data[8192] = 255
 tails uint[11] = [0, 1, 31, 32, 33, 4063, 4064, 4065, 4096, 8191, 8192]
 for n in tails: h = (h ^ count_bytes(data[8193-n..])) * 0x100000001b3
 // The counter changes the next index. A fixed base would miss byte 64.
 data[64] = 255
 pos = 0
 for i..64: pos += (data[pos+i] == 0) as uint
 h = (h ^ pos) * 0x100000001b3
 for li..22:
  n = lens[li]
  use bu = vec.zeros<byte>(n)
  use i16v = vec.zeros<i16>(n)
  use u32v = vec.zeros<word>(n)
  use i32a = vec.zeros<i32>(n)
  use i32b = vec.zeros<i32>(n)
  use u64v = vec.zeros<uint>(n)
  use f32a = vec.zeros<f32>(n)
  use f32b = vec.zeros<f32>(n)
  use f32c = vec.zeros<f32>(n)
  use f64a = vec.zeros<f64>(n)
  use f64b = vec.zeros<f64>(n)
  for i..n:
   bu[i] = ((i * 37 + li * 13 + 5) & 255) as byte
   i16v[i] = ((i * 251 + li * 7) as i16) - 1000
   u32v[i] = 0xffff0000 | (((i * 19 + 3) & 0xff) as word) | (0x0f0f as word)
   i32a[i] = (i as i32) * 131 - 4000
   i32b[i] = (i as i32) * 29 + 17
   u64v[i] = (i * 0x100010001) ^ (li * 0x55aa)
   f32a[i] = ((i as i32) - 10) as f32 * 0.375
   f32b[i] = ((i as i32) + 3) as f32 * 0.25
   f64a[i] = ((i as i32) - 7) as f64 * 0.125
   f64b[i] = ((i as i32) + 2) as f64 * 0.5
  h = (h ^ (red_u8_add(bu[..]) as uint)) * 0x100000001b3
  h = (h ^ red_u8_widen(bu[..])) * 0x100000001b3
  h = (h ^ (red_u8_widen_i(bu[..]) as uint)) * 0x100000001b3
  h = (h ^ ((red_i16_xor(i16v[..]) as int) as uint)) * 0x100000001b3
  h = (h ^ (red_u32_and(u32v[..]) as uint)) * 0x100000001b3
  h = (h ^ ((red_i32_add(i32a[..]) as int) as uint)) * 0x100000001b3
  h = (h ^ red_u64_or(u64v[..])) * 0x100000001b3
  fill_f32(f32c[..], -3.25 as f32)
  for i..n: h = (h ^ (f32_bits(f32c[i]) as uint)) * 0x100000001b3
  map_f32_3(f32c[..], f32a[..], f32b[..], n)
  axpy_f32(f32c[..], f32a[..], 1.5 as f32, n)
  axpy_f32_self(f32c[..], -0.25 as f32)
  for i..n: h = (h ^ (f32_bits(f32c[i]) as uint)) * 0x100000001b3
  map_f64_sub_l(f64b[..], f64a[..], 10.5, n)
  axpy_f64_sub(f64b[..], f64a[..], 2.25, n)
  for i..n: h = (h ^ f64_bits(f64b[i])) * 0x100000001b3
  map_i32_add_ip(i32a[..], i32b[..], n)
  map_i32_self_add(i32a[..])
  for i..n: h = (h ^ ((i32a[i] as int) as uint)) * 0x100000001b3
  if n >= 5:
   use tmp = vec.zeros<i32>(n)
   blur5_i32(i32a[..], tmp[..], n)
   for i..n: h = (h ^ ((tmp[i] as int) as uint)) * 0x100000001b3
  use sd = vec.zeros<i32>(n)
  sdiv_neg_i32(i32a[..], sd[..])
  for i..n: h = (h ^ ((sd[i] as int) as uint)) * 0x100000001b3
 io.println(f"sweep={h:016x}")

 // B. Overlapping pointer & in-place stencil tests (must NOT corrupt forward-dependency smear!)
 use ov1 = vec.zeros<i32>(32)
 for i..32: ov1[i] = (i as i32) + 100
 trust { copy_i32_ptr((ov1.ptr as uint + 4) as *i32, ov1.ptr as const *i32, 31) }
 oh1 = 0xcbf29ce484222325
 for i..32: oh1 = (oh1 ^ ((ov1[i] as int) as uint)) * 0x100000001b3
 use ov2 = vec.zeros<i32>(32)
 for i..32: ov2[i] = (i as i32) + 100
 trust { copy_i32_ptr(ov2.ptr, (ov2.ptr as uint + 4) as const *i32, 31) }
 oh2 = 0xcbf29ce484222325
 for i..32: oh2 = (oh2 ^ ((ov2[i] as int) as uint)) * 0x100000001b3
 // Overlapping in-place blur5 (dst overlaps src -> must fall back to scalar!)
 use ov3 = vec.zeros<i32>(24)
 for i..24: ov3[i] = (i as i32) * 7 - 30
 blur5_inplace(ov3[..], 24)
 oh3 = 0xcbf29ce484222325
 for i..24: oh3 = (oh3 ^ ((ov3[i] as int) as uint)) * 0x100000001b3
 io.println(f"overlap={oh1:016x}:{oh2:016x}:{oh3:016x}")

 // C. IEEE-754 NaN, -0.0, +0.0, +/-Inf bit-exact clamp tests (vector + scalar!)
 f32_edges word[16] = [
  0x00000000, 0x80000000, 0x7fc00000, 0xffc01234,
  0x7fc0abcd, 0x7f800000, 0xff800000, 0xbf800000,
  0x3f800000, 0x42c80000, 0x42ca0000, 0x00000001,
  0x80000001, 0xc2c80000, 0x42c7ffff, 0x00000000
 ]
 use fin = vec.zeros<f32>(16); use fout = vec.zeros<f32>(16)
 for i..16: fin[i] = from_f32_bits(f32_edges[i])
 // Test with lo = +0.0, hi = 100.0, then lo = -0.0, hi = 100.0, then lo = NaN, hi = 100.0, then lo = +0.0, hi = NaN.
 pz = from_f32_bits(0x00000000); nz = from_f32_bits(0x80000000)
 nan_b = from_f32_bits(0x7fc05555); h100 f32 = 100.0
 clamp_f32_vec(fin[..], fout[..], pz, h100)
 eh = 0xcbf29ce484222325
 for i..16:
  vb = f32_bits(fout[i]); sb = f32_bits(clamp_f32_scalar(fin[i], pz, h100))
  if vb != sb { io.eprintln(f"MISMATCH pz i={i} v={vb:08x} s={sb:08x}"); return 1 }
  eh = (eh ^ (vb as uint)) * 0x100000001b3
 clamp_f32_vec(fin[..], fout[..], nz, h100)
 for i..16:
  vb = f32_bits(fout[i]); sb = f32_bits(clamp_f32_scalar(fin[i], nz, h100))
  if vb != sb { io.eprintln(f"MISMATCH nz i={i} v={vb:08x} s={sb:08x}"); return 2 }
  eh = (eh ^ (vb as uint)) * 0x100000001b3
 clamp_f32_vec(fin[..], fout[..], nan_b, h100)
 for i..16:
  vb = f32_bits(fout[i]); sb = f32_bits(clamp_f32_scalar(fin[i], nan_b, h100))
  if vb != sb { io.eprintln(f"MISMATCH nanlo i={i} v={vb:08x} s={sb:08x}"); return 3 }
  eh = (eh ^ (vb as uint)) * 0x100000001b3
 clamp_f32_vec(fin[..], fout[..], pz, nan_b)
 for i..16:
  vb = f32_bits(fout[i]); sb = f32_bits(clamp_f32_scalar(fin[i], pz, nan_b))
  if vb != sb { io.eprintln(f"MISMATCH nanhi i={i} v={vb:08x} s={sb:08x}"); return 4 }
  eh = (eh ^ (vb as uint)) * 0x100000001b3
 // f64 clamp edges too
 f64_edges uint[8] = [
  0x0000000000000000, 0x8000000000000000, 0x7ff8000000000000, 0xfff8000000001234,
  0x7ff0000000000000, 0xfff0000000000000, 0xbff0000000000000, 0x4059400000000000
 ]
 use d_in = vec.zeros<f64>(8); use d_out = vec.zeros<f64>(8)
 for i..8: d_in[i] = from_f64_bits(f64_edges[i])
 stencil_f64_clamp(d_in[..], d_out[..], 0.0, 100.0)
 for i..8: eh = (eh ^ f64_bits(d_out[i])) * 0x100000001b3
 io.println(f"fp_edges={eh:016x}")

 // D. 2D stencil + tone_and_hist (including negative, INT32_MIN/MAX, odd sizes)
 use g1 = vec.zeros<f32>(11 * 13); use g2 = vec.zeros<f32>(11 * 13)
 for i..(11 * 13): g1[i] = ((i * 19) % 130) as f32 - 15.0
 stencil_f32(g1[..], g2[..], 11, 13, 0.0 as f32, 100.0 as f32)
 sh = 0xcbf29ce484222325
 for i..(11 * 13): sh = (sh ^ (f32_bits(g2[i]) as uint)) * 0x100000001b3
 use ti = vec.zeros<i32>(37); use to = vec.zeros<i32>(37)
 hist word[256]
 for i..37: ti[i] = ((i as i32) - 10) * 3000
 ti[0] = -2147483648; ti[1] = 2147483647; ti[2] = -1; ti[3] = 0; ti[4] = 65535; ti[5] = 65536
 mulc_sdiv_clamp_hist(ti[..], to[..], hist[..])
 th = 0xcbf29ce484222325
 for i..37: th = (th ^ ((to[i] as int) as uint)) * 0x100000001b3
 for i..256: th = (th ^ (hist[i] as uint)) * 0x100000001b3
 io.println(f"stencil_hist={sh:016x}:{th:016x}:stk={stack_arr_test()}")
 0
'''

OOB_PROGS = {
    "oob_index_i8_wrap": r'''
index(a const []byte, i, j i8) byte:
 a[i + j]
main() int:
 a byte[256]
 index(a[..], 127, 1) as int
''',
    "oob_count_offset": r'''
count(a const []byte, start, size uint) uint:
 n = 0
 for i..size: n += (a[start+i] != 1) as uint
 n
main() int:
 a byte[70]
 count(a[..], 7, 64) as int
''',
    "oob_copy_dst": r'''
import std/vec
_copy(dst []i32, src const []i32, n uint) { for i..n: dst[i] = src[i] }
main() int uses alloc:
 use a = vec.zeros<i32>(16); use b = vec.zeros<i32>(12)
 _copy(b[..], a[..], 16)
 0
''',
    "oob_stencil_pos": r'''
import std/vec
_blur(src const []i32, dst []i32, n uint):
 for x in 2..n:
  acc = src[x - 2] + src[x - 1] * 4 + src[x] * 6 + src[x + 1] * 4 + src[x + 2]
  dst[x] = (acc + 8) >> 4
main() int uses alloc:
 use a = vec.zeros<i32>(16); use b = vec.zeros<i32>(16)
 _blur(a[..], b[..], 15)
 0
''',
    "oob_stencil_underflow": r'''
import std/vec
_blur(src const []i32, dst []i32, n uint):
 for x in 0..n:
  acc = src[x - 2] + src[x]
  dst[x] = acc
main() int uses alloc:
 use a = vec.zeros<i32>(16); use b = vec.zeros<i32>(16)
 _blur(a[..], b[..], 12)
 0
''',
    "oob_hist_short": r'''
import std/vec
_th(src const []i32, dst []i32, hist []word):
 for i..src.len:
  v = src[i]
  s = ((v - 16384) * 5) / 4 + 16384
  if s < 0: s = 0
  if s > 65535: s = 65535
  dst[i] = s
  hist[(s >> 8) as uint]++
main() int uses alloc:
 use a = vec.zeros<i32>(16); use b = vec.zeros<i32>(16)
 for i..16: a[i] = 40000
 h word[10]
 _th(a[..], b[..], h[..])
 0
''',
}

NARROW_INDEX_WRAP_PROG = r'''
import std/io
import std/vec
get_wrap(a const []byte, i, j u16) byte: a[i + j]
set_wrap(a []byte, i, j u16): a[i + j] = 41
main() uses io alloc:
 use a = vec.zeros<byte>(65536)
 a[0] = 17
 a[65535] = 93
 set_wrap(a[..], 65535, 1)
 print_u(get_wrap(a[..], 65535, 1) as uint)
 print_u(a[0] as uint)
 print_u(a[65535] as uint)
'''


def run_cmd(cmd, env, check=True):
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd failed ({r.returncode}): {' '.join(cmd)}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qq", default=str(ROOT / "bin" / "qq"))
    args = ap.parse_args()
    qq = args.qq
    env = os.environ.copy()
    env["QQ_STD"] = str(ROOT / "std")

    with tempfile.TemporaryDirectory() as td_s:
        td = Path(td_s)
        prog = td / "simd_torture.qq"
        prog.write_text(SIMD_PROG)

        # 1. Reference output from interp and native -O3
        ref_interp = run_cmd([qq, "run", "-t", "interp", str(prog)], env).stdout
        nat_exe = td / "simd_nat"
        run_cmd([qq, "build", "--release", "-t", "native", "-o", str(nat_exe), str(prog)], env)
        ref_nat = run_cmd([str(nat_exe)], env).stdout
        assert ref_interp == ref_nat, f"interp vs native mismatch:\n{ref_interp}\nvs\n{ref_nat}"

        # 2. Direct x86_64-linux (dev + release) with --verify-output + bit-exact stdout parity
        for label, flags in (
            ("x86_64-linux-dev", []), ("x86_64-linux-rel", ["--release"]), ("x86_64-linux-dbg", ["--release", "-g"])
        ):
            exe = td / label
            run_cmd([qq, "build", *flags, "-t", "x86_64-linux", "--verify-output", "-o", str(exe), str(prog)], env)
            out = run_cmd([str(exe)], env).stdout
            assert out == ref_interp, f"{label} mismatch:\n{out}\nvs\n{ref_interp}"
            if "-g" in flags:
                tool = _objdump_cmd()
                option = "--disassemble-symbols" if Path(tool).name.startswith("llvm-objdump") else "--disassemble"
                asm = run_cmd([tool, "-d", f"{option}=count_bytes", str(exe)], env).stdout
                assert asm.count("psadbw") >= 3, "missing SSE2 byte reductions in count_bytes"
                imm8 = r"6b [0-9a-f]{2} ff"
                imm32 = r"69 [0-9a-f]{2} 05 00 00 80"
                reg = r"0f af [0-9a-f]{2}"
                mul_encodings = {
                    "mul_u32_all_ones": imm8, "mul_u32_all_ones_assign": imm8, "mul_u16_all_ones": imm8,
                    "mul_u32_no_hoist": imm32, "mul_u32_hoisted_assign": reg, "mul_u64_keeps_wide": reg,
                }
                for name, encoding in mul_encodings.items():
                    asm = run_cmd([tool, "-d", f"{option}={name}", str(exe)], env).stdout.lower()
                    imul = [line for line in asm.splitlines() if "\timul" in line]
                    assert len(imul) == 1 and re.search(rf":\s+4[89a-f] {encoding}\s", imul[0]), (
                        f"unexpected multiply encoding in {name}:\n{asm}"
                    )
                    if name == "mul_u32_no_hoist":
                        assert not any("mov" in line and "0x80000005" in line for line in asm.splitlines()), (
                            f"unused constant in {name}:\n{asm}"
                        )
            print(f"  PASS {label:18s}: verified + bit-exact match")

        # 3. Direct x86_64-windows (dev + release) with --verify-output
        for label, flags in (("x86_64-win-dev", []), ("x86_64-win-rel", ["--release"])):
            exe = td / f"{label}.exe"
            run_cmd([qq, "build", *flags, "-t", "x86_64-windows", "--verify-output", "-o", str(exe), str(prog)], env)
            print(f"  PASS {label:18s}: --verify-output passed")

        # 4. Exact OOB trap 0x05 parity on all OOB edge cases (dev + release + --verify-output)
        for name, code in OOB_PROGS.items():
            op = td / f"{name}.qq"
            op.write_text(code)
            for mode, flags in (("dev", []), ("rel", ["--release"])):
                exe = td / f"{name}_{mode}"
                run_cmd([qq, "build", *flags, "-t", "x86_64-linux", "--verify-output", "-o", str(exe), str(op)], env)
                r = run_cmd([str(exe)], env, check=False)
                assert r.returncode != 0 and "0x05" in r.stderr, (
                    f"{name} ({mode}) failed to trap 0x05: rc={r.returncode} stderr={r.stderr!r}"
                )
            print(f"  PASS {name:18s}: exact trap 0x05 (dev + release + --verify-output)")

        wrap_prog = td / "narrow_index_wrap.qq"
        wrap_prog.write_text(NARROW_INDEX_WRAP_PROG)
        wrap_ref = run_cmd([qq, "run", "-t", "interp", str(wrap_prog)], env).stdout
        for label, flags in (("dev", []), ("release", ["--release"])):
            exe = td / f"narrow_index_wrap_{label}"
            run_cmd([qq, "build", *flags, "-t", "x86_64-linux", "--verify-output", "-o", str(exe), str(wrap_prog)], env)
            r = run_cmd([str(exe)], env, check=False)
            assert r.returncode == 0 and r.stdout == wrap_ref, (
                f"narrow u16 index wrap ({label}) mismatch: rc={r.returncode} "
                f"stdout={r.stdout!r} stderr={r.stderr!r} expected={wrap_ref!r}"
            )
        print("  PASS narrow u16 index wrap: verified x64 dev + release match interp")

    print("ALL x64 SSE2 SIMD & hoisting differential/trap/verifier tests PASSED!")


if __name__ == "__main__":
    main()
