#!/usr/bin/env python3
"""Multi-backend differential fuzzer for qq.

Generates randomized valid qq programs exercising arithmetic, magic div/mod,
shifted ALU, MADD/MSUB, CSEL, short-circuit &&/||, chained comparisons, tuples,
destructuring, optional ?, enum methods, drop_val, f-strings (incl. escaped
quotes), capturing closures, defer/use, catch (incl. tag binding), slices, Vec
BCE/at_mut/as_const_slice, Box<T>, generic structs/functions, const *Enum match,
disjoint nested-field calls, deterministic map/_fast/keyed + sys_hash_seed,
large struct copy/zero (LDP/STP), ISA ops, and interfaces — then compares exact
stdout + exit code across:
  1. stage0 (`target/release/qqc build -t native --release`)
  2. selfhost `native --release`
  3. selfhost `interp`
  4. selfhost `wasm32` (executed via Node.js, all batches incl. iface)
  5-10. host direct and optional cross-target profiles:
        `x64_dev`/`x64_rel` (native on x86_64 Linux or via `--x64-runner`)
        `a64_dev`/`a64_rel` (native on arm64 or via `--a64-runner`)
        `rv64_dev`/`rv64_rel` (via `--rv64-runner`)
        or `--all-qemu` to auto-wire available `qemu-*` runners
"""
from __future__ import annotations

import argparse
import os
import platform
import random
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from itertools import zip_longest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAGE0 = os.path.join(REPO, "target/release/qqc")
SELFHOST = os.path.join(REPO, "bin/qq")
STD_DIR = os.path.join(REPO, "std")

WASM_RUNNER = r"""
const fs = require('fs'), crypto = require('crypto');
const bytes = fs.readFileSync(process.argv[2]);
if (!WebAssembly.validate(bytes)) { console.error('WASM_INVALID'); process.exit(2); }
let mem, out = '';
const env = {
  print_str: (p, n) => { out += Buffer.from(mem.buffer, Number(p), Number(n)).toString() + '\n'; },
  eprint_str: (p, n) => {},
  print_u64: (v) => { out += BigInt.asUintN(64, v).toString() + '\n'; },
  print_i64: (v) => { out += BigInt.asIntN(64, v).toString() + '\n'; },
  print_f64: (v) => { out += Number(v).toString() + '\n'; },
  exit: (c) => { process.stdout.write(out); process.exit(Number(BigInt.asUintN(8, c))); },
  trap: (c) => { console.error('WASM_TRAP:' + c); process.exit(100 + Number(c)); },
  sys_hash_seed: () => {
    const b = new Uint8Array(8);
    crypto.randomFillSync(b);
    const v = new DataView(b.buffer).getBigUint64(0, true);
    return v === 0n ? 1n : v;
  },
};
WebAssembly.instantiate(bytes, { env }).then(({ instance }) => {
  mem = instance.exports.memory;
  instance.exports._start();
  process.stdout.write(out);
}).catch(e => { console.error(e); process.exit(3); });
"""


def gen_arith_fn(rng: random.Random, idx: int) -> str:
    divs = [3, 5, 7, 9, 10, 11, 13, 17, 19, 31, 63, 100, 255, 1000, 65537]
    muls = [3, 5, 7, 9, 10, 12, 15, 17, 33, 65]
    a0 = rng.randint(1, 10**9)
    b0 = rng.randint(1, 10**9)
    c0 = rng.randint(1, 10**6)
    lines = [
        f"_fn_{idx}(seed uint) uint:",
        f" a = seed ^ {a0}; b = (seed * {rng.choice(muls)}) + {b0}; c = {c0}",
        f" s = (a as int) - ({rng.randint(1000, 999999)} as int)",
        f" h = 0x9e3779b97f4a7c15",
    ]
    for _ in range(rng.randint(8, 14)):
        kind = rng.randint(0, 11)
        if kind == 0:  # magic udiv/urem
            d = rng.choice(divs)
            lines.append(f" h ^= (a / {d}) + (b % {d}) * {rng.choice(muls)}")
        elif kind == 1:  # MADD / MSUB
            lines.append(f" a = a * {rng.choice(muls)} + b; b = c - (a & 0xffff) * {rng.choice(muls)}; h ^= a + b")
        elif kind == 2:  # shifted ALU (commutative + non-commutative)
            sh = rng.choice([1, 2, 3, 5, 7, 13, 31, 32, 63])
            op = rng.choice(["+", "|", "^", "&"])
            if rng.random() < 0.5:
                lines.append(f" h ^= b {op} (a << {sh}); a = (b >> {sh}) {op} a")
            else:
                lines.append(f" h ^= (a << {sh}) {op} b; b = a {op} (b >> {sh})")
        elif kind == 3:  # signed div/rem + abs + CNEG/CSEL
            d = rng.choice([3, 5, 7, 9, 10, 13, -3, -7, -10])
            lines.append(f" s = (s / ({d} as int)) + (s % ({d} as int)) + (if s < (0 as int): -s else: s)")
            lines.append(f" h ^= s as uint")
        elif kind == 4:  # sub-word casts u8/i8/u16/i16/u32/i32
            t1, t2 = rng.choice([("byte", "i8"), ("half", "i16"), ("word", "i32")])
            lines.append(f" x1 = (a as {t1}) as uint; x2 = ((b as {t2}) as int) as uint; h ^= x1 * 31 + x2")
        elif kind == 5:  # ISA builtins
            lines.append(f" h ^= popcnt(a) + clz(a | 1) + ctz(b | 1) + (bswap32(a as word) as uint) + bswap64(b)")
        elif kind == 6:  # CRC32
            lines.append(f" cr = crc32_u64(crc32_u32(crc32_u8(a as word, b as byte), c as word), h); h ^= cr as uint")
        elif kind == 7:  # max= / min=
            lines.append(f" t = a & 0xfff; t max= (b & 0xfff); t min= (c & 0xfff); h ^= t")
        elif kind == 8:  # chained cmp + short-circuit
            lo = rng.randint(0, 50)
            hi = lo + rng.randint(10, 200)
            lines.append(f" m = a & 255; ok = {lo} <= m <= {hi}")
            lines.append(f" if ok && (b & 3) != 0 || (c & 7) == 3: h += 17 else: h ^= 29")
        elif kind == 9:  # float math
            f1 = round(rng.uniform(0.5, 50.0), 2)
            f2 = round(rng.uniform(0.5, 50.0), 2)
            lines.append(f" fv = ((a & 1023) as f64) * {f1} + {f2}; fv2 = (fv as f32) as f64; h ^= (fv2 as uint) + (if fv > {f2}: 3 else: 5)")
        elif kind == 10:  # small loop with CSEL + accum
            n = rng.randint(4, 16)
            lines.append(f" for i..{n}: h = (h * 3 + i) ^ (if (i & 1) == 0: a + i else: b - i)")
        else:  # dynamic divisor (non-zero)
            lines.append(f" dv = (b & 63) + 1; h ^= (a / dv) * 9 + (a % dv) * 5")
    lines.append(" h")
    return "\n".join(lines)


def gen_short_circuit_fn(rng: random.Random, idx: int) -> str:
    v1, v2, v3 = rng.randint(0, 1), rng.randint(0, 1), rng.randint(0, 1)
    return "\n".join([
        f"_fn_{idx}(seed uint) uint:",
        f" hits = 0",
        f" bump = |ret bool| {{ hits = hits * 10 + (if ret: 2 else: 1); ret }}",
        f" r1 = if bump({str(bool(v1)).lower()}) && bump({str(bool(v2)).lower()}) || bump({str(bool(v3)).lower()}): 11 else: 22",
        f" r2 = if bump((seed & 1) != 0) || (bump((seed & 2) != 0) && bump((seed & 4) != 0)): 33 else: 44",
        f" ch = (seed & 15) + 5",
        f" r3 = if 5 <= ch < 12 && bump(true): 55 elif 12 <= ch <= 20 || bump(false): 66 else: 77",
        f" hits * 1000 + r1 * 10 + r2 + r3",
    ])


def gen_tuple_opt_fn(rng: random.Random, idx: int) -> str:
    k = rng.randint(2, 19)
    lim = rng.randint(3, 12)
    return "\n".join([
        f"_opt_step_{idx}(x uint) ?(uint, uint):",
        f" if (x % {lim}) == 0: return none",
        f" (x * {k} + 1, x ^ 0x55aa)",
        f"_opt_chain_{idx}(x uint) ?uint:",
        f" a, b = _opt_step_{idx}(x)?",
        f" c, d = _opt_step_{idx}((a + b) & 63)?",
        f" a + b * 3 + c * 5 + d",
        f"_fn_{idx}(seed uint) uint:",
        f" acc = 0; x = seed & 31; y = (seed >> 5) & 31",
        f" for i..12:",
        f"  x, y = (y + i, x ^ (i * 3))",
        f"  v = _opt_chain_{idx}(x + i) ?? (x * 7 + y)",
        f"  acc = acc * 31 + v",
        f" acc ^ x ^ (y << 3)",
    ])


def gen_enum_drop_fn(rng: random.Random, idx: int) -> str:
    n = rng.randint(3, 8)
    return "\n".join([
        f"_fn_{idx}(seed uint) uint uses alloc mem:",
        f" _drop_log = 1; acc = 1",
        f" if true:",
        f"  use v = vec.new<Track>()",
        f"  use bs = vec.new<str.Buf>()",
        f"  for i..{n}:",
        f"   v.push(Track{{id=i + 1}})",
        f"   bs.push(f\"t={{i + (seed & 7)}}\")",
        f"   if i == {n // 2}:",
        f"    e = Shape.Rect(i + 2, (seed & 7) + 1)",
        f"    acc = acc * 13 + e.area()",
        f"  e2 = Shape.Circle((seed & 15) + 1)",
        f"  acc = acc * 17 + e2.area() + Shape.Dot.area()",
        f"  for i..v.len: acc ^= v[i].id * 9 + bs[i].len",
        f" acc ^ _drop_log",
    ])


def gen_closure_fstr_fn(rng: random.Random, idx: int) -> str:
    mult = rng.choice([3, 5, 7, 9, 10])
    return "\n".join([
        f"_fn_{idx}(seed uint) uint uses alloc:",
        f" base = (seed & 0xff) + 1; acc = 0",
        f" for i..6:",
        f"  _call_u(|x| {{ acc += x * {mult} + base + i; acc }}, i + 1)",
        f" outer = |a uint| {{ inner = |b uint| a * base + b + acc; inner(7) }}",
        f" v = outer(4)",
        f" use s = f\"v={{v}} h={{base:x}} c={{(65 + (seed & 15)):c}} ok={{(v & 1) == 0}}\"",
        f" h = v ^ (s.len * 131)",
        f" for b in s.as_str(): h = h * 33 ^ (b as uint)",
        f" h",
    ])


def gen_struct_copy_bce_fn(rng: random.Random, idx: int) -> str:
    # The optional tag can push a small payload past the inline copy threshold.
    n = rng.randint(8, 24)
    size = (31, 32, 33, 40, 64, 65, 127)[n % 7]
    return "\n".join([
        f"struct Tail{idx}: data byte[{size}]",
        f"_tail_{idx}(x uint) ?Tail{idx}:",
        f" y=x+1",
        f" if y==8: Tail{idx}{{}} else: none",
        f"_fn_{idx}(seed uint) uint uses alloc panic:",
        f" if _tail_{idx}(7)==none||_tail_{idx}(8)!=none: trap()",
        f" b1 = Big96{{a=[seed, seed+1, seed+2, seed+3, seed+4, seed+5, seed+6, seed+7, seed+8, seed+9, seed+10, seed+11]}}",
        f" b2 = b1; b3 Big96; b3 = b2",
        f" use v = vec.with_cap<uint>({n})",
        f" for i..{n}: v.push((seed + i * 17) ^ b3.a[i % 12])",
        f" sum = 0",
        f" for i..v.len: sum = sum * 5 + v[i]",
        f" sl = b3.a[2..10]",
        f" for x in sl: sum ^= x * 3",
        f" o = b3.a?[seed & 15] ?? 999",
        f" sum ^ o",
    ])


def gen_catch_defer_fn(rng: random.Random, idx: int) -> str:
    mod = rng.randint(2, 5)
    return "\n".join([
        f"_may_fail_{idx}(x uint, log *uint) uint!e1|e2:",
        f" defer {{ *log = *log * 7 + 1 }}",
        f" if (x % {mod}) == 0: fail e1",
        f" defer {{ *log = *log * 7 + 2 }}",
        f" if (x % ({mod} + 1)) == 0: fail e2",
        f" x * 11 + 3",
        f"_fn_{idx}(seed uint) uint:",
        f" log = 1; acc = 0",
        f" for i..10:",
        f"  r = _may_fail_{idx}(seed + i, &log) !e1 {{ acc += 101; 1 }} !e2 {{ acc += 202; 2 }}",
        f"  acc = acc * 13 + r",
        f" acc ^ log",
    ])


def gen_iface_fn(rng: random.Random, idx: int) -> str:
    return "\n".join([
        f"_fn_{idx}(seed uint) uint:",
        f" a = AddBox{{k=(seed & 31) + 1}}; m = MulBox{{k=(seed & 7) + 2}}",
        f" xs Eval[2] = [&a, &m]",
        f" acc = seed & 255",
        f" for i..6: acc = xs[i & 1].eval(acc + i)",
        f" acc",
    ])


def gen_mem_streq_edge_fn(rng: random.Random, idx: int) -> str:
    # Brutally test inline BI_MEMCPY (overlapping forward & backward) + BI_MEMZERO guard bytes + _emit_str_eq 0..70B + odd struct sizes
    cp_len = rng.choice([1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 23, 24, 31, 32, 33, 48])
    zr_len = rng.choice([0, 1, 3, 7, 8, 15, 16, 24, 31, 32, 47, 63, 64, 96, 127, 128, 129])
    sl_len = rng.choice([0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 48, 63, 64, 65])
    diff_pos = rng.choice([0, max(0, sl_len // 2), max(0, sl_len - 1)])
    return "\n".join([
        f"_fn_{idx}(seed uint) uint uses mem:",
        f" buf byte[160]",
        f" for i..160: buf[i] = ((seed + i * 13 + 1) & 0xff) as byte",
        f" // Overlapping forward memcpy (dst > src) and backward memcpy (dst < src)",
        f" memcpy((&buf[5]) as *byte, (&buf[2]) as const *byte, {cp_len})",
        f" memcpy((&buf[1]) as *byte, (&buf[4]) as const *byte, {cp_len})",
        f" // Guarded memzero (verify surrounding guard bytes untouched)",
        f" zbuf byte[160]",
        f" for i..160: zbuf[i] = 0xa5 as byte",
        f" memzero((&zbuf[11]) as *byte, {zr_len})",
        f" // String equality at exact boundary length {sl_len}",
        f" s1 byte[72]; s2 byte[72]",
        f" for i..72 {{ b = ((seed + i * 7 + 3) & 0xff) as byte; s1[i] = b; s2[i] = b }}",
        f" eq1 = (s1[0..{sl_len}] as str) == (s2[0..{sl_len}] as str)",
        f" s2[{diff_pos}] ^= 1 as byte",
        f" eq2 = (s1[0..{sl_len}] as str) == (s2[0..{sl_len}] as str)",
        f" // Odd-sized struct copy (31B, 65B, 129B)",
        f" o1 = Odd31{{d=[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,seed as byte]}}",
        f" o2 = o1; o3 Odd31; o3 = o2",
        f" h = (if eq1: 11 else: 3) + (if eq2: 29 else: 7) + (o3.d[30] as uint)",
        f" for i..160: h = h * 31 + (buf[i] as uint) + (zbuf[i] as uint) * 3",
        f" h",
    ])


def gen_regspill_range_fn(rng: random.Random, idx: int) -> str:
    # 16 live locals (force reg spill on a64) + signed/unsigned chained range checks + sub-word mul/madd + edge signed values
    lo_s = rng.choice([-100, -10, -1, 0, 5])
    hi_s = rng.choice([-5, 0, 10, 100, 127])
    lo_u = rng.choice([0, 1, 48, 250])
    hi_u = rng.choice([0, 10, 57, 255])
    k1 = rng.choice([3, 5, 6, 9, 10, 12, 18, 20])
    k2 = rng.choice([3, 5, 9, 10])
    return "\n".join([
        f"_fn_{idx}(seed uint) uint:",
        f" v0 = seed + 1; v1 = seed * 3 + 2; v2 = seed ^ 0x1234; v3 = seed + 7",
        f" v4 = v0 + v1; v5 = v2 ^ v3; v6 = v4 * {k1}; v7 = v5 * {k2}",
        f" v8 = v0 * v1 + v2; v9 = v3 - v4 * {k2}; v10 = (v6 & 0xffff) * {k1} + v7",
        f" v11 = ((v0 as i8) as int) * ({k1} as int) + ((v1 as i16) as int)",
        f" v12 = ((v2 as i32) as int) - ((v3 as i8) as int) * ({k2} as int)",
        f" v13 = (v4 as byte) as uint; v14 = (v5 as half) as uint; v15 = (v6 as word) as uint",
        f" r = 0",
        f" for i..12:",
        f"  s = ((seed + i * 19) as i8) as int",
        f"  u = ((seed + i * 23) & 255)",
        f"  if ({lo_s} as int) <= s <= ({hi_s} as int): r += 101",
        f"  if ({lo_s} as int) < s < ({hi_s} as int): r += 203",
        f"  if {lo_u} <= u <= {hi_u}: r += 307",
        f"  if {lo_u} <= u < {hi_u}: r += 409",
        f"  v0 += v8 ^ i; v1 ^= v9 + i; v2 += v10 - i; v3 ^= (v11 as uint) + (v12 as uint)",
        f" imin = (-9223372036854775807 as int) - (1 as int)",
        f" q1 = imin / (-1 as int); r1 = imin % (-1 as int)",
        f" h = r ^ v0 ^ v1 ^ v2 ^ v3 ^ v4 ^ v5 ^ v6 ^ v7 ^ v8 ^ v9 ^ v10 ^ (v11 as uint) ^ (v12 as uint) ^ v13 ^ v14 ^ v15 ^ (q1 as uint) ^ (r1 as uint)",
        f" h",
    ])


def gen_incl_match_fn(rng: random.Random, idx: int) -> str:
    lo = rng.randint(1, 12)
    hi = lo + rng.randint(4, 14)
    br_at = rng.randint(lo + 2, hi)
    sk_mod = rng.choice([2, 3, 4])
    u_lo = rng.randint(10, 80)
    u_hi = u_lo + rng.randint(20, 90)
    return "\n".join([
        f"_fn_{idx}(seed uint) uint:",
        f" h = 0x517cc1b727220a95",
        f" // Inclusive 0..=0, empty 5..=2, u64::MAX-2..=u64::MAX, shorthand ..=",
        f" s0 = 0; for i in 0..=0: s0 += i + 7",
        f" s1 = 0; for i in 5..=2: s1 += i + 13",
        f" s2 = 0; for i..=6: s2 = s2 * 3 + i + 1",
        f" umax = 0xffff_ffff_ffff_ffff",
        f" uc = 0; us = 0",
        f" for i in (umax - 2)..=umax {{ uc++; us += (i - (umax - 2)) * 5 + 1 }}",
        f" // Inclusive loop with defer + continue + break",
        f" dcnt = 0; lsum = 0",
        f" for i in {lo}..={hi}:",
        f"  defer {{ dcnt = dcnt * 3 + i + 1 }}",
        f"  if (i % {sk_mod}) == 0: continue",
        f"  if i == {br_at}: break",
        f"  lsum = lsum * 7 + i",
        f" h ^= (s0 * 17) ^ (s1 * 29) ^ (s2 * 31) ^ (uc * 41) ^ (us * 43) ^ dcnt ^ lsum",
        f" // Match range patterns: byte, uint, signed int (incl. i64::MIN, multi-range, empty)",
        f" bs byte[8] = ['0', '9', 'a', 'Z', '_', '\\n', ' ', ((seed & 0xff) as byte)]",
        f" for b in bs:",
        f"  mc = match b:",
        f"   '0'..='9' => 11",
        f"   'a'..='z' | 'A'..='Z' | '_' => 22",
        f"   0..32 => 33",
        f"   10..=5 => 999",
        f"   _ => 44",
        f"  h = h * 31 + mc",
        f" imin = (-9223372036854775807 as int) - (1 as int)",
        f" svs int[9] = [imin, -1000 as int, -999 as int, -100 as int, -1 as int, 0 as int, 10 as int, 100 as int, ((seed as i16) as int)]",
        f" for sv in svs:",
        f"  ms = match sv:",
        f"   -9223372036854775808..=-1000 => 101",
        f"   -100..=-1 => 202",
        f"   0..10 | 100..=150 => 303",
        f"   10..100 => 404",
        f"   10..=5 => 999",
        f"   _ => 505",
        f"  h = h * 37 ^ ms",
        f" uvs uint[6] = [0, 99, 100, 199, 200, seed & 511]",
        f" for uv in uvs:",
        f"  mu = match uv:",
        f"   100..200 => 19",
        f"   {u_lo}..={u_hi} | 300..350 => 29",
        f"   10..=5 => 999",
        f"   _ => 39",
        f"  h = h * 41 + mu",
        f" h",
    ])


def gen_vec_fstr_closures_fn(rng: random.Random, idx: int) -> str:
    n = rng.randint(8, 16)
    sl_lo = rng.randint(1, 3)
    sl_hi = sl_lo + rng.randint(3, 5)
    keep_lo = rng.randint(5, 25)
    keep_hi = keep_lo + rng.randint(40, 120)
    return "\n".join([
        f"_fn_{idx}(seed uint) uint uses alloc:",
        f" use v = vec.new<uint>()",
        f" for i..{n}: v.push(((seed ^ (i * 2654435761)) & 255) * 16 + i)",
        f" sum = 0; wsum = 0",
        f" for x in v: sum += x",
        f" for i, x in v: wsum += (i + 1) * x",
        f" sl = v[{sl_lo}..{sl_hi}]",
        f" for x in sl: sum ^= x * 5",
        f" sl2 = v[..]",
        f" sum ^= sl2[0] + sl2[sl2.len - 1] * 3",
        f" // Vec.sort_by, find_by, any, all, retain with closures",
        f" v.sort_by(|a, b| if *a < *b: -1 as int elif *a > *b: 1 as int else: 0 as int)",
        f" target = v[{n // 2}]",
        f" fi = v.find_by(|p| *p == target) ?? 999",
        f" has_t = v.any(|p| *p == target)",
        f" lo_v = {keep_lo} * 16; hi_v = {keep_hi} * 16",
        f" v.retain(|p| *p >= lo_v && *p <= hi_v)",
        f" ok_all = v.all(|p| *p >= lo_v && *p <= hi_v)",
        f" // str.Buf iteration + slicing + extended f-string specs",
        f" v0 = seed & 0xffff; v1 = (seed >> 8) & 0xff; v2 = seed & 31",
        f" neg = -(((seed & 127) + 1) as int); pos = ((seed & 63) as int)",
        f" use fb = f\"{{v0:X}}|{{v2:b}}|{{v1:02}}|{{v0:04x}}|{{seed:08X}}|{{v2:08b}}|{{pos:04}}|{{neg:04}}\"",
        f" bsum = 0; bwsum = 0",
        f" for c in fb: bsum = bsum * 33 ^ (c as uint)",
        f" for i, c in fb: bwsum += (i + 1) * (c as uint)",
        f" bsl str = fb[0..6]",
        f" for c in bsl: bsum ^= (c as uint) * 17",
        f" h = sum ^ wsum ^ (fi * 131) ^ (if has_t: 7 else: 13) ^ (if ok_all: 19 else: 23) ^ bsum ^ bwsum ^ (v.len * 97)",
        f" for x in v: h = h * 31 + x",
        f" h",
    ])


def gen_regpressure_fn(rng: random.Random, idx: int) -> str:
    # 22 live locals across non-inlined function calls + inside loop with calls + disjoint non-call locals
    k = rng.randint(3, 19)
    iters = rng.randint(4, 7)
    return "\n".join([
        f"_fn_{idx}(seed uint) uint:",
        f" // Disjoint leaf-only prefix locals (non-call-crossing interval)",
        f" p0 = seed ^ 0x1111; p1 = seed + 0x2222; p2 = p0 * 3 + p1; p3 = p2 ^ (p1 << 2)",
        f" p4 = p3 + p0 * 5; p5 = p4 ^ p2; p6 = p5 + p1 * 7; p7 = p6 ^ p3",
        f" pre = p0 + p1 + p2 + p3 + p4 + p5 + p6 + p7",
        f" // 22 simultaneously live locals crossing non-inlined calls inside and outside loop",
        f" v0 = pre + 1; v1 = pre ^ 3; v2 = pre + 5; v3 = pre ^ 7",
        f" v4 = pre + 11; v5 = pre ^ 13; v6 = pre + 17; v7 = pre ^ 19",
        f" v8 = pre + 23; v9 = pre ^ 29; v10 = pre + 31; v11 = pre ^ 37",
        f" v12 = pre + 41; v13 = pre ^ 43; v14 = pre + 47; v15 = pre ^ 53",
        f" v16 = pre + 59; v17 = pre ^ 61; v18 = pre + 67; v19 = pre ^ 71",
        f" v20 = pre + 73; v21 = pre ^ 79",
        f" c0 = _mix2(v0, v1)",
        f" for i..{iters}:",
        f"  t = _mix2(v2 ^ i, v3 + {k})",
        f"  v0 += t ^ v10; v1 ^= t + v11; v2 += v12 ^ i; v3 ^= v13 + i",
        f"  v4 += v14 ^ t; v5 ^= v15 + t; v6 += v16 ^ i; v7 ^= v17 + i",
        f"  v8 += v18 ^ t; v9 ^= v19 + t; v20 += v0 ^ v21; v21 ^= v1 + t",
        f"  u = _mix2(v20, v21)",
        f"  v10 ^= u + v4; v11 += u ^ v5; v12 ^= u + v6; v13 += u ^ v7",
        f"  v14 ^= u + v8; v15 += u ^ v9; v16 ^= u + v2; v17 += u ^ v3",
        f"  v18 ^= u + v0; v19 += u ^ v1",
        f" // Disjoint leaf-only suffix locals after last call",
        f" q0 = v0 + v1 + v2 + v3 + v4 + v5; q1 = v6 + v7 + v8 + v9 + v10 + v11",
        f" q2 = v12 + v13 + v14 + v15 + v16 + v17; q3 = v18 + v19 + v20 + v21 + c0",
        f" (q0 * 3 ^ q1 * 5) + (q2 * 7 ^ q3 * 11)",
    ])


def gen_sibtail_fn(rng: random.Random, idx: int) -> str:
    n = rng.randint(6, 18)
    fn_n = rng.randint(4, 14)
    return "\n".join([
        f"_fn_{idx}(seed uint) uint uses alloc mem:",
        f" _drop_log = 1",
        f" r1 = _sib_even({n}, seed & 0xff, (seed >> 8) & 15)",
        f" r2 = _sib_fall_a({n}, seed & 63) !_ {{ 7777 }}",
        f" r3 = _sib_fall_a({n} + 1, 0) !_ {{ 8888 }}",
        f" dlog = 1",
        f" r4 = _sib_defer_a(5, seed & 31, &dlog)",
        f" r5 = _sib_use_a(5, seed & 31)",
        f" r6 = _sib6_a(4, seed & 15, (seed >> 4) & 15, (seed >> 8) & 15, (seed >> 12) & 15, (seed >> 16) & 15)",
        f" r7 = _fib_sw({fn_n})",
        f" fb = FieldBox{{b=1 as byte, ib=-1 as i8, h=2 as half, ih=-2 as i16, w=3 as word, iw=-3 as i32, u=seed + 5, iu=seed as int}}",
        f" r8 = fb.sib_tail_to_fn(seed & 31, (seed >> 5) & 31)",
        f" use sb = f\"sp_{{seed:x}}\"",
        f" r9 = _sib_sp_str(sb.as_str(), seed & 15)",
        f" r10 = _sib_leaf_x2(seed & 15, (seed >> 4) & 15, (seed >> 8) & 15)",
        f" r1 ^ (r2 * 3) ^ (r3 * 5) ^ (r4 * 7) ^ (dlog * 11) ^ (r5 * 13) ^ (_drop_log * 17) ^ (r6 * 19) ^ (r7 * 23) ^ (r8 * 29) ^ (r9 * 31) ^ (r10 * 37)",
    ])


def gen_str_slice_params_fn(rng: random.Random, idx: int) -> str:
    k = rng.randint(1, 9)
    return "\n".join([
        f"_fn_{idx}(seed uint) uint uses alloc:",
        f" use sb = f\"ab:{{seed:x}}:cd:{{(seed ^ 0x55):04x}}:ef\"",
        f" s = sb.as_str()",
        f" a uint[8] = [seed, seed + 3, seed ^ 9, seed * 5 + 1, seed + 17, seed ^ 0xff, seed + 41, seed * 3]",
        f" sl = a[0..8]",
        f" r1 = _sp_ro_str(s, {k})",
        f" r2 = _sp_mut_str(s, {k})",
        f" r3 = _sp_addr_str(s, {k})",
        f" r4 = _sp_ro_slice(sl, {k})",
        f" r5 = _sp_mut_slice(sl, {k})",
        f" r6 = _sp_addr_slice(sl, {k})",
        f" r1 ^ (r2 * 3) ^ (r3 * 5) ^ (r4 * 7) ^ (r5 * 11) ^ (r6 * 13)",
    ])


def gen_self_methods_fn(rng: random.Random, idx: int) -> str:
    k = rng.randint(1, 25)
    return "\n".join([
        f"_fn_{idx}(seed uint) uint:",
        f" fb = FieldBox{{",
        f"  b=(seed & 0xff) as byte, ib=((seed >> 3) as i8),",
        f"  h=(seed & 0xffff) as half, ih=((seed >> 5) as i16),",
        f"  w=(seed as word), iw=((seed ^ 0x80000001) as i32),",
        f"  u=seed + 17, iu=((seed as int) - (500 as int))",
        f" }}",
        f" r1 = fb.mutate_leaf({k})",
        f" r2 = fb.mutate_around_call({k} + 3)",
        f" r3 = fb.addr_self({k} + 7)",
        f" r1 ^ (r2 * 5) ^ (r3 * 11) ^ fb.u ^ (fb.iu as uint) ^ (fb.w as uint) ^ ((fb.iw as int) as uint) ^ (fb.b as uint) ^ ((fb.ib as int) as uint) ^ (fb.h as uint) ^ ((fb.ih as int) as uint)",
    ])


def gen_pair_mem_fn(rng: random.Random, idx: int) -> str:
    k = rng.randint(1, 6)
    return "\n".join([
        f"_fn_{idx}(seed uint) uint uses mem:",
        f" a uint[24]; b uint[24]",
        f" for i..24 {{ a[i] = seed * (i + 1) ^ (i * 0x9e37); b[i] = (seed + i * 19) ^ 0x55aa }}",
        f" r1 = _pair_ldp_stp(a.ptr, b.ptr, {k})",
        f" // Aliased / overlapping forward and backward sequential copy (same ptr + trust aliased dst==src)",
        f" r2 = _pair_copy_self_fwd(a.ptr, {k})",
        f" r3 = _pair_copy_self_bwd(b.ptr, {k})",
        f" r4 = trust {{ _pair_copy_fwd(a.ptr, (a.ptr as uint) as const *uint, {k} + 1) }}",
        f" r5 = trust {{ _pair_copy_bwd(b.ptr, (b.ptr as uint) as const *uint, {k} + 1) }}",
        f" r6 = _pair_copy_disjoint(b.ptr, a.ptr, {k}, {k} + 2)",
        f" r7 = _pair_pos_off_sumidx(a.ptr, b.ptr, {k}, 2)",
        f" // Raw pointer fast slicing p[lo..lo+K], p[0..hi], p[3..hi] (try_fast_slice)",
        f" r8 = _fast_ptr_slices(a.ptr, {k}, {k} + 5)",
        f" h = r1 ^ (r2 * 3) ^ (r3 * 5) ^ (r4 * 7) ^ (r5 * 11) ^ (r6 * 13) ^ (r7 * 17) ^ (r8 * 19)",
        f" for i..24: h = h * 31 + a[i] ^ (b[i] * 3)",
        f" h",
    ])


def gen_neon_count_byte_fn(rng: random.Random, idx: int) -> str:
    # Exercise try_neon_count_byte across all critical lengths incl. >255 and >4032 (8-bit lane & 63-chunk cap)
    lens = [0, 1, 7, 15, 16, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256, 300, 1000]
    pick_len = rng.choice([256, 300, 1000, 4100])
    target = rng.choice([0, 0x5a, 0xff])
    return "\n".join([
        f"_fn_{idx}(seed uint) uint uses alloc mem:",
        f" use buf = str.buf_with_cap({pick_len} + 16)",
        f" // First: ALL bytes equal to 0x5a (stress >255 and >4032 8-bit lane accumulation!)",
        f" for i..{pick_len}: buf.push_byte(0x5a as byte)",
        f" p1 = buf.ptr as const *byte",
        f" h = _neon_cnt_k5a(p1, 0, {pick_len}, 7)",
        f" h = h * 31 + _neon_cnt_str(buf.as_str(), 0x5a as byte)",
        f" // Second: mix of 0x00, 0x5a, 0xff, and pseudo-random bytes at every boundary length",
        f" for i..{pick_len}:",
        f"  v = (seed + i * 17) & 3",
        f"  buf.ptr[i] = if v == 0: (0 as byte) elif v == 1: (0x5a as byte) elif v == 2: (0xff as byte) else: ((seed + i) & 0xff) as byte",
        f" p2 = buf.ptr as const *byte",
        f" ls uint[17] = [{', '.join(str(x) for x in lens)}]",
        f" for ln in ls:",
        f"  if ln <= {pick_len}:",
        f"   h = h * 37 + _neon_cnt_k0(p2, 0, ln, 3)",
        f"   h = h * 41 + _neon_cnt_k5a(p2, 0, ln, 0)",
        f"   h = h * 43 + _neon_cnt_kff_lhs(p2, 0, ln, 11)",
        f"   h = h * 47 + _neon_cnt_str(buf[0..ln], {target} as byte)",
        f" // Non-zero lo and empty lo > hi",
        f" h ^= _neon_cnt_k0(p2, 13, 256, 5) * 19",
        f" h ^= _neon_cnt_k5a(p2, 200, 50, 99) * 23",
        f" h",
    ])


def gen_ifjmp_madd_tst_catch_fn(rng: random.Random, idx: int) -> str:
    m_log = rng.choice(["0xff", "0x5555555555555555", "0x0f0f0f0f0f0f0f0f", "0x80000000", "0x8000000000000000"])
    m_non = rng.choice(["0x1234", "0xdead", "0x10101", "0x5a"])
    return "\n".join([
        f"_fn_{idx}(seed uint) uint uses alloc mem:",
        f" _drop_log = 1; h = 0x123456789abcdef0",
        f" // 1. if cond: break/continue/return WITH and WITHOUT active defer/use (try_if_direct_jmp)",
        f" dcnt = 0",
        f" for i..12:",
        f"  use tr = Track{{id=i + 1}}",
        f"  defer {{ dcnt = dcnt * 3 + i + 1 }}",
        f"  if (i & 3) == 1: continue",
        f"  if i == 9: break",
        f"  h += tr.id * 17",
        f" for i..12:",
        f"  if (i & 1) == 0: continue",
        f"  if i > 8: break",
        f"  h ^= i * 29",
        f" h ^= _ret_with_defer(seed) ^ dcnt ^ _drop_log",
        f" // 2. mul + add / sub (64-bit & 32-bit, signed & unsigned, a - b*c vs b*c - a, non-pinned LHS for try_fuse_madd)",
        f" a = seed + 13; b = (seed ^ 0x55aa) + 7; c = (seed & 0xfff) + 3",
        f" m1 = (a ^ 3) + (b * c); m2 = (a ^ 5) - (b * c); m3 = (b * c) - (a ^ 5)",
        f" m4 = a + b * c; m5 = a - b * c; m6 = b * c - a",
        f" m7 = ((a + 1) + (b * c)) - ((c ^ 7) - (a * b))",
        f" sa = (a as int) - (100000 as int); sb = ((b & 0xffff) as int) - (500 as int); sc = ((c & 0xff) as int) - (40 as int)",
        f" sm1 = (sa ^ (7 as int)) + (sb * sc); sm2 = (sa ^ (7 as int)) - (sb * sc); sm3 = (sb * sc) - (sa ^ (7 as int))",
        f" wa = a as word; wb = b as word; wc = c as word",
        f" wm1 = ((wa ^ (3 as word)) + (wb * wc)) as uint; wm2 = ((wa ^ (3 as word)) - (wb * wc)) as uint; wm3 = ((wb * wc) - (wa ^ (3 as word))) as uint",
        f" ia = a as i32; ib = b as i32; ic = c as i32",
        f" im1 = (((ia ^ (3 as i32)) + (ib * ic)) as int) as uint; im2 = (((ia ^ (3 as i32)) - (ib * ic)) as int) as uint; im3 = (((ib * ic) - (ia ^ (3 as i32))) as int) as uint",
        f" h ^= m1 ^ (m2 * 3) ^ (m3 * 5) ^ (m4 * 7) ^ (m5 * 11) ^ (m6 * 13) ^ (m7 * 19)",
        f" h ^= (sm1 as uint) ^ ((sm2 as uint) * 3) ^ ((sm3 as uint) * 5) ^ wm1 ^ (wm2 * 7) ^ (wm3 * 11) ^ im1 ^ (im2 * 13) ^ (im3 * 17)",
        f" // 3. (x & mask) == 0 / != 0 for 8/32/64-bit, signed/unsigned, logical & non-logical & pinned-reg & call LHS (try_br_tst)",
        f" mreg = (seed & 0xff0f) | 1; wsum = (wa + (0xffff0000 as word)); wmreg = (mreg as word)",
        f" b8 = (seed & 0xff) as byte; ib8 = (seed as i8)",
        f" if (a & {m_log}) == 0: h += 101 else: h += 103",
        f" if (a & {m_log}) != 0: h += 107 else: h += 109",
        f" if (a & {m_non}) == 0: h += 113 else: h += 127",
        f" if (a & mreg) == 0: h += 131 else: h += 137",
        f" if (((a + b) ^ (c * 3)) & mreg) != 0: h += 139 else: h += 149",
        f" if (_mix2(a, b) & mreg) == 0: h += 151 else: h += 157",
        f" if (wsum & (0x80000000 as word)) == (0 as word): h += 163 else: h += 167",
        f" if (wsum & (0x1234 as word)) != (0 as word): h += 173 else: h += 179",
        f" if ((~wsum) & wmreg) == (0 as word): h += 181 else: h += 183",
        f" if (ia & (0x80000000 as i32)) == (0 as i32): h += 185 else: h += 191",
        f" if (sa & (0x55 as int)) != (0 as int): h += 193 else: h += 197",
        f" if (b8 & (0x5a as byte)) == (0 as byte): h += 199 else: h += 211",
        f" if (ib8 & (0x40 as i8)) != (0 as i8): h += 223 else: h += 227",
        f" // 4. Fallible calls with !_ wildcard catch (try_fast_catch)",
        f" for i..6:",
        f"  c1 = _fall_u(seed + i) !_ {{ 9001 + i }}",
        f"  c2 = (_fall_i32(seed + i) !_ {{ -7 as i32 }}) as int",
        f"  c3 = if (_fall_bool(seed + i) !_ {{ true }}): 31 else: 37",
        f"  c4 = _fall_pair(seed + i) !_ {{ Pair2{{x=13 y=29}} }}",
        f"  h = h * 31 ^ c1 ^ (c2 as uint) ^ c3 ^ (c4.x * 7 + c4.y)",
        f" h",
    ])


def gen_box_const_enum_fn(rng: random.Random, idx: int) -> str:
    n = rng.randint(3, 6)
    k1 = rng.randint(1, 40)
    k2 = rng.randint(1, 30)
    return "\n".join([
        f"_fn_{idx}(seed uint) uint uses alloc mem state:",
        f" _drop_log = 1",
        f" h = 0x243f6a8885a308d3",
        f" if true:",
        f"  b = box.new(((seed & 0xff) as int) - ({k1} as int))",
        f"  *b.as_mut() = *b.as_ref() * 3 + ({k2} as int)",
        f"  old = b.replace(((seed >> 4) & 0xff) as int)",
        f"  b.set(((seed >> 8) & 0xfff) as int)",
        f"  taken = b.take()",
        f"  b.close()",
        f"  h ^= ((old as uint) * 17) ^ ((taken as uint) * 29)",
        f"  bh = BoxTrackHolder{{b=box.new(Track{{id=(seed & 7) + 1}}) tag={k1}}}",
        f"  prev = bh.b.replace(Track{{id=(seed & 7) + 2}})",
        f"  prev.close()",
        f"  bh.b.set(Track{{id=(seed & 7) + 3}})",
        f"  bv = vec.new<box.Box<uint>>()",
        f"  for i..{n}: bv.push(box.new(seed ^ (i * 37 + {k2})))",
        f"  for i..bv.len: *bv[i].as_mut() = (*bv[i].as_ref()) * 5 + i",
        f"  for i..bv.len: h = h * 31 ^ (*bv[i].as_ref())",
        f"  t1 = BoxExpr.Add(box.new(BoxBin{{l=BoxExpr.Lit(((seed & 31) as int) - (10 as int)) r=BoxExpr.Neg(box.new(BoxExpr.Lit({k2} as int)))}}))",
        f"  t2 = _box_inc(&t1)",
        f"  h ^= ((_box_eval(&t1) as uint) * 13) ^ ((_box_eval(&t2) as uint) * 19)",
        f"  e0 = ConstPay.Empty",
        f"  e1 = ConstPay.Num(((seed as i16) as int) - ({k1} as int))",
        f"  e2 = ConstPay.Pair(seed & 0xffff, ((seed >> 3) as i16))",
        f"  e3 = ConstPay.Nested(PayItem{{a=seed & 0xfff b=(seed & 0xff) as byte}})",
        f"  e4 = ConstPay.Boxed(box.new(PayItem{{a=(seed >> 2) & 0xfff b=((seed >> 5) & 0xff) as byte}}))",
        f"  h ^= _read_cp(&e0) ^ (_read_cp(&e1) * 3) ^ (_read_cp(&e2) * 5) ^ (_read_cp(&e3) * 7) ^ (_read_cp(&e4) * 11) ^ bh.tag",
        f" h ^ _drop_log",
    ])


def gen_generics_fn(rng: random.Random, idx: int) -> str:
    k1 = rng.randint(1, 31)
    k2 = rng.randint(2, 19)
    return "\n".join([
        f"_fn_{idx}(seed uint) uint:",
        f" p1 = _mk_gp<uint, byte>(seed + {k1}, ((seed >> 3) & 0xff) as byte)",
        f" p2 = p1.swap()",
        f" p3 = _mk_gp<i16, word>((seed as i16), ((seed ^ 0x5a5a) as word))",
        f" p4 = _id_g(p3.swap())",
        f" nest = _mk_gp(p1, p2)",
        f" n2 = nest.swap()",
        f" h = p1.mix({k2}) ^ (p2.mix({k1}) * 3) ^ (p3.mix(7) * 5) ^ (p4.mix(11) * 7)",
        f" h ^= nest.first.first ^ ((nest.second.first as uint) * 13) ^ ((n2.first.first as uint) * 17) ^ (n2.second.second as uint)",
        f" h",
    ])


def gen_catch_tag_vec_mut_fn(rng: random.Random, idx: int) -> str:
    n = rng.randint(6, 14)
    k = rng.randint(3, 17)
    return "\n".join([
        f"_fn_{idx}(seed uint) uint uses alloc panic:",
        f" h = 0x9e3779b97f4a7c15",
        f" for i..6:",
        f"  mode = (seed + i) % 5",
        f"  r1 = _tag_fail(mode) !err_alpha|err_beta as e: {{ cl Fn() uint = || e.len * 11 + (e[0] as uint); cl() }} !_ as e: e.len * 17 + (e[e.len - 1] as uint)",
        f"  r2 = _tag_fail(mode) catch {{ err_beta|err_gamma as e: e.len * 3, err_delta as e: e.len * 5, _ as e: e.len * 7 }}",
        f"  r3 = _tag_fail(mode) catch _ as e: e.len * 13 + (e[0] as uint)",
        f"  use fs = f\"m={{_tag_fail(mode) !err_alpha|err_gamma as e: e.len !_ as e: e.len * 2}}\"",
        f"  h = h * 31 ^ r1 ^ (r2 * 3) ^ (r3 * 5) ^ (fs.len * 7)",
        f"  for b in fs.as_str(): h = h * 33 ^ (b as uint)",
        f" use v = vec.with_cap<uint>({n})",
        f" for i..{n}: v.push((seed ^ (i * 29 + {k})) & 0xffff)",
        f" for i..v.len:",
        f"  if p = v.at_mut(i): *p = (*p * {k} + i * 7) ^ (seed & 0xff)",
        f" if _ = v.at_mut(v.len): trap()",
        f" csl = v.as_const_slice()",
        f" sl = v[1..{n - 1}]",
        f" for i, x in csl: h = h * 37 + x + i",
        f" for x in sl: h ^= x * 13",
        f" h",
    ])


def gen_disjoint_fstr_map_fn(rng: random.Random, idx: int) -> str:
    n = rng.randint(10, 22)
    k0 = rng.randint(1, 0xffffffff) | 1
    k1 = rng.randint(1, 0xffffffff) | 1
    return "\n".join([
        f"_fn_{idx}(seed uint) uint uses alloc:",
        f" dt = DisjTbl{{pool=str.buf_new() cells=vec.new<uint>() rows=vec.new<DisjCell>()}}",
        f" dt.cells.push(dt.add_s(\"alpha\"))",
        f" dt.rows.push(dt.push_c(\"beta\"))",
        f" dt.rec(\"gamma\")",
        f" use fq = f\"a={{_id_str(\\\"x:y\\\")}} b=\\\"{{_id_str(\\\"}}\\\")}}\\\" c={{if (seed & 1) == 0: \\\"yes\\\" else: \\\"no\\\"}} n={{_id_str(\\\"1234\\\").len:04}}\"",
        f" h = dt.pool.len * 19 + dt.cells[0] * 3 + dt.cells[1] * 7 + dt.rows[1].off * 11 + dt.rows[1].len * 13",
        f" for b in fq.as_str(): h = h * 33 ^ (b as uint)",
        f" hs1 = sys_hash_seed()",
        f" hs2 = sys_hash_seed()",
        f" h ^= if hs1 != 0 && hs2 != 0: 0x1357 else: 0x2468",
        f" sm_f = map.str_new_fast()",
        f" sm_f.set(\"k0\", seed & 0xff)",
        f" sm_f.set(\"long_key_01234\", (seed >> 4) & 0xff)",
        f" _ = sm_f.inc(\"k0\", 17)",
        f" _ = sm_f.remove(\"k0\")",
        f" _ = sm_f.inc(\"k0\", 9)",
        f" sm_k = map.str_new_keyed({k0}, {k1})",
        f" sm_k.set(\"short\", 41)",
        f" sm_k.set(\"long_key_01234\", 97)",
        f" _ = sm_k.inc(\"short\", seed & 31)",
        f" gm = map.new_fast<uint, uint>()",
        f" um = map.u64_new_keyed({k0} ^ 0x55aa, {k1} ^ 0xaa55)",
        f" for i..{n}:",
        f"  key = (i * 5 + (seed & 7))",
        f"  gm.set(key, i * 19 + 3)",
        f"  *gm.entry(key) += (seed & 15)",
        f"  um.set(key, i * 23 ^ (seed & 0xff))",
        f" rm_k = (2 * 5 + (seed & 7))",
        f" _ = gm.remove(rm_k)",
        f" _ = um.remove(rm_k)",
        f" h ^= (sm_f.get(\"k0\") ?? 0) * 3 + (sm_f.get(\"long_key_01234\") ?? 0) * 5",
        f" h ^= (sm_k.get(\"short\") ?? 0) * 7 + (sm_k.get(\"long_key_01234\") ?? 0) * 11",
        f" for i..{n}:",
        f"  key = (i * 5 + (seed & 7))",
        f"  h = h * 31 ^ (gm.get(key) ?? 77) ^ ((um.get(key) ?? 99) * 3)",
        f" h ^ (gm.len * 13) ^ (um.len * 17)",
    ])


PREAMBLE_COMMON = """import str; import vec; import box; import map
mut _drop_log uint = 1
struct Big96: a uint[12]
struct Odd31: d byte[31]
struct Pair2: x, y uint
struct Track: id uint
Track.close() uses state: _drop_log = _drop_log * 31 + id
enum Shape:
 Dot
 Circle(r uint)
 Rect(w uint, h uint)
Shape.area() uint:
 match self:
  Dot: 1
  Circle(r): r * r * 3
  Rect(w, h): w * h
_call_u(f Fn(uint) uint, x uint) uint: f(x)

// Non-inlined helper (3+ stmts) for call-crossing register pressure & TST tests
_mix2(a, b uint) uint:
 x = (a ^ 0x9e3779b97f4a7c15) * 3 + b
 y = (x >> 13) ^ (b * 17 + 5)
 z = (y * 0x100000001b3) ^ x
 z + (a & 0xff)

// Wave 5A: Sibling tail calls, fallible sibling tail calls, defer/use, 6-arg, shrinkwrap fib
_sib_even(n, acc, k uint) uint:
 if n == 0: return acc ^ k
 t0 = acc + k; t1 = acc ^ n; t2 = t0 + t1; t3 = t2 ^ k; t4 = t3 + n; t5 = t4 ^ t0; t6 = t5 + t1
 return _sib_odd(n - 1, t6, k + 1)
_sib_odd(n, acc, k uint) uint:
 if n == 0: return acc + k * 3
 return _sib_even(n - 1, acc ^ (n * 7 + k), k + 2)

_sib_fall_a(n, acc uint) uint!e1:
 if n == 0:
  if (acc & 3) == 0: fail e1
  return acc + 11
 return _sib_fall_b(n - 1, acc * 3 + n)?
_sib_fall_b(n, acc uint) uint!e1:
 if n == 0:
  if (acc & 5) == 0: fail e1
  return acc ^ 29
 return _sib_fall_a(n - 1, acc + n * 5)?

_sib_defer_a(n, acc uint, log *uint) uint:
 defer { *log = *log * 5 + n + 1 }
 if n == 0: return acc + 7
 return _sib_even(n, acc, 3)

_sib_use_a(n, acc uint) uint uses alloc mem:
 use t = Track{id=n + 10}
 if n == 0: return acc + t.id
 return _sib_even(n, acc + t.id, 5)

_sib6_a(a, b, c, d, e, f uint) uint:
 if a == 0: return b + c * 3 + d * 5 + e * 7 + f * 11
 return _sib6_b(a - 1, c + 1, d + 2, e + 3, f + 4, b + 5)
_sib6_b(a, b, c, d, e, f uint) uint:
 if a == 0: return b * 13 ^ c * 17 ^ d * 19 ^ e * 23 ^ f * 29
 return _sib6_a(a - 1, f + 1, b + 2, c + 3, d + 4, e + 5)

_fib_sw(n uint) uint:
 if n <= 1: return n
 _fib_sw(n - 1) + _fib_sw(n - 2)

_sib_leaf_dst(x, y, z uint) uint: x * 3 + y * 5 + z * 7 + (x ^ y ^ z)
_sib_leaf_x2(a, b, c uint) uint:
 // 8 locals in a leaf function forces X2 register allocation before sibling tail call
 t0 = a + 1; t1 = b + 2; t2 = c + 3; t3 = t0 ^ t1
 t4 = t1 + t2; t5 = t2 ^ t3; t6 = t3 + t4; t7 = t4 ^ t5 ^ t6
 return _sib_leaf_dst(t7, t6, t5)
_sib_sp_dst(p const *byte, n, k uint) uint uses mem:
 if n == 0: return k
 (p[0] as uint) * 13 + n * 7 + k
_sib_sp_str(s str, k uint) uint uses mem:
 return _sib_sp_dst(s.ptr, s.len, k)

// Wave 5A: str / []uint read-only vs reassigned vs addr-taken parameters
_sp_ro_str(s str, k uint) uint:
 h = s.len * 17 + k
 for i..s.len: h = h * 31 + (s[i] as uint)
 h ^ (if s.len > 2: (s[1] as uint) * 13 else: 0)
_sp_mut_str(s str, k uint) uint:
 h = s.len
 if s.len > 3: s = s[2..s.len]
 h = h * 33 + _mix2(s.len, k)
 for i..s.len: h = h * 31 + (s[i] as uint)
 h
_sp_addr_str(s str, k uint) uint:
 p = &s
 h = (*p).len * 19 + k
 for i..(*p).len: h = h * 29 + ((*p)[i] as uint)
 h
_sp_ro_slice(sl []uint, k uint) uint:
 h = sl.len * 23 + k
 for i..sl.len: h = h * 37 ^ sl[i]
 h
_sp_mut_slice(sl []uint, k uint) uint:
 h = sl.len
 if sl.len > 2: sl = sl[1..sl.len - 1]
 h = h * 41 ^ _mix2(sl.len, k)
 for i..sl.len: h = h * 43 + sl[i]
 h
_sp_addr_slice(sl []uint, k uint) uint:
 p = &sl
 h = (*p).len * 53 + k
 for i..(*p).len: h = h * 59 ^ (*p)[i]
 h

// Wave 5A: Struct methods mutating self.field (self_reg + try_self_assign + try_self_incdec)
struct FieldBox: b byte, ib i8, h half, ih i16, w word, iw i32, u uint, iu int
FieldBox.bump_inner(d uint) uint:
 u = u + d * 3 + 1
 iu = iu - (d as int)
 w = w + (d as word)
 iw = iw - (d as i32)
 u ^ (w as uint) ^ (iu as uint)
FieldBox.mutate_leaf(k uint) uint:
 b = (k & 0xff) as byte; b++; b++; b--
 ib = (-2 as i8); ib++; ib++; ib--
 h = (k as half); h++; h--
 ih = (32767 as i16); ih++; ih--
 w = (k as word); w++; w--
 iw = (-1 as i32); iw++; iw--
 u = u + k; u++; u--
 iu = iu + (k as int); iu--; iu++
 b = 0 as byte; b++
 u ^ (b as uint) ^ ((ib as int) as uint) ^ (h as uint) ^ ((ih as int) as uint) ^ (w as uint) ^ ((iw as int) as uint) ^ (iu as uint)
FieldBox.mutate_around_call(k uint) uint:
 u = u ^ k; u++; b++; ib--; w++; iw--; h++; ih--; iu++
 mid = self.bump_inner(k + 1)
 self.u = self.u + mid; u++; b = (mid & 0xff) as byte; w = 0 as word; w++; iw--; iu--
 mid ^ u ^ (w as uint) ^ (b as uint) ^ ((ib as int) as uint) ^ (iu as uint)
FieldBox.addr_self(k uint) uint:
 u = u + k
 w = w ^ (k as word)
 p = &self
 (*p).u ^ ((*p).w as uint)
FieldBox.sib_tail_to_fn(a, b uint) uint:
 return _sib_leaf_dst(u, a, b)

// Wave 5A: LDP/STP pair loads, stores, and alias-safe sequential copies (try_emit_pair_mem)
_pair_pos_off_sumidx(a *uint, b *uint, s, i uint) uint uses mem:
 v0 = a[(s + i) + 2]; v1 = a[(s + i) + 3]; v2 = a[(s + i) + 4]; v3 = a[(s + i) + 5]
 b[(s + i) + 2] = v3; b[(s + i) + 3] = v2; b[(s + i) + 4] = v1; b[(s + i) + 5] = v0
 v0 + v1 * 3 + v2 * 5 + v3 * 7
_fast_ptr_slices(p const *uint, lo, hi uint) uint uses mem:
 s1 = p[lo..lo + 4]
 s2 = p[lo..hi]
 s3 = p[0..hi]
 s4 = p[3..hi]
 h = s1.len + s2.len * 3 + s3.len * 5 + s4.len * 7
 for x in s1: h = h * 31 + x
 for x in s2: h = h * 37 ^ x
 for x in s3: h += x
 for x in s4: h ^= x * 3
 h
_pair_ldp_stp(a *uint, b *uint, k uint) uint uses mem:
 // Pattern 1: ascending & descending loads
 v0 = a[k + 0]; v1 = a[k + 1]; v2 = a[k + 2]; v3 = a[k + 3]
 w0 = b[k + 3]; w1 = b[k + 2]; w2 = b[k + 1]; w3 = b[k + 0]
 t0 = v0 ^ w0; t1 = v1 + w1; t2 = v2 ^ w2; t3 = v3 + w3
 // Pattern 2: ascending, descending, and duplicate-offset stores
 a[k + 0] = t0; a[k + 1] = t1; a[k + 2] = t2; a[k + 3] = t3
 b[k + 3] = t0; b[k + 2] = t1; b[k + 1] = t2; b[k + 0] = t3
 b[k + 1] = t3; b[k + 2] = t0; b[k + 1] = t2
 t0 ^ (t1 * 3) ^ (t2 * 5) ^ (t3 * 7)
_pair_copy_self_fwd(p *uint, k uint) uint uses mem:
 p[k + 1] = p[k + 0]
 p[k + 2] = p[k + 1]
 p[k + 3] = p[k + 2]
 p[k + 4] = p[k + 3]
 p[k + 1] ^ p[k + 2] ^ p[k + 3] ^ p[k + 4]
_pair_copy_self_bwd(p *uint, k uint) uint uses mem:
 p[k + 0] = p[k + 1]
 p[k + 1] = p[k + 2]
 p[k + 2] = p[k + 3]
 p[k + 3] = p[k + 4]
 p[k + 0] ^ p[k + 1] ^ p[k + 2] ^ p[k + 3]
_pair_copy_fwd(dst *uint, src const *uint, k uint) uint uses mem:
 dst[k + 1] = src[k + 0]
 dst[k + 2] = src[k + 1]
 dst[k + 3] = src[k + 2]
 dst[k + 4] = src[k + 3]
 dst[k + 1] ^ dst[k + 2] ^ dst[k + 3] ^ dst[k + 4]
_pair_copy_bwd(dst *uint, src const *uint, k uint) uint uses mem:
 dst[k + 0] = src[k + 1]
 dst[k + 1] = src[k + 2]
 dst[k + 2] = src[k + 3]
 dst[k + 3] = src[k + 4]
 dst[k + 0] ^ dst[k + 1] ^ dst[k + 2] ^ dst[k + 3]
_pair_copy_disjoint(dst *uint, src const *uint, d, s uint) uint uses mem:
 dst[d + 0] = src[s + 0]
 dst[d + 1] = src[s + 1]
 dst[d + 2] = src[s + 2]
 dst[d + 3] = src[s + 3]
 dst[d + 0] + dst[d + 1] + dst[d + 2] + dst[d + 3]

// Wave 5A: NEON byte counting (try_neon_count_byte) + str iteration
_neon_cnt_k0(p const *byte, lo, hi, init uint) uint uses mem:
 c = init
 for i in lo..hi:
  if p[i] == 0: c++
 c
_neon_cnt_k5a(p const *byte, lo, hi, init uint) uint uses mem:
 c = init
 for i in lo..hi:
  if p[i] == 0x5a: c++
 c
_neon_cnt_kff_lhs(p const *byte, lo, hi, init uint) uint uses mem:
 c = init
 for i in lo..hi:
  if 0xff == p[i]: c++
 c
_neon_cnt_str(s str, k byte) uint:
 c = 0
 for b in s:
  if b == k: c++
 c

// Wave 5A: if-return with defer + fallible helpers for try_fast_catch
_ret_with_defer(seed uint) uint uses alloc mem:
 use tr = Track{id=(seed & 7) + 1}
 defer { _drop_log = _drop_log * 11 + tr.id + (seed & 15) }
 if (seed & 1) == 0: return (seed ^ 0x55) + tr.id
 (seed + 99) ^ tr.id
_fall_u(x uint) uint!e1|e2:
 if (x % 3) == 0: fail e1
 if (x % 5) == 0: fail e2
 x * 7 + 13
_fall_i32(x uint) i32!e1:
 if (x % 2) == 0: fail e1
 ((x as i32) - (50 as i32))
_fall_bool(x uint) bool!e1:
 if (x % 3) == 1: fail e1
 (x & 1) == 0
_fall_pair(x uint) Pair2!e1:
 if (x % 2) == 1: fail e1
 Pair2{x=x + 3 y=x * 5}

// Box<T>, const *Enum match, generics, catch tag binding, disjoint fields, fstr quotes
struct BoxTrackHolder: b box.Box<Track>, tag uint
struct PayItem: a uint, b byte
enum ConstPay:
 Empty
 Num(int)
 Pair(uint, i16)
 Nested(PayItem)
 Boxed(box.Box<PayItem>)
_read_cp(e const *ConstPay) uint:
 match e:
  .Empty: 7
  .Num(n): ((n * 3 + 11) as uint)
  .Pair(u, h): u * 5 + ((h as int) as uint) * 13
  .Nested(m): m.a * 19 + (m.b as uint) * 23
  .Boxed(bx): { r = bx.as_ref(); r.a * 29 + (r.b as uint) * 31 }

struct BoxBin: l BoxExpr, r BoxExpr
enum BoxExpr:
 Lit(int)
 Add(box.Box<BoxBin>)
 Neg(box.Box<BoxExpr>)
_box_eval(e const *BoxExpr) int:
 match e:
  .Lit(n): n
  .Add(op): { b = op.as_ref(); _box_eval(&b.l) + _box_eval(&b.r) }
  .Neg(inner): -_box_eval(inner.as_ref())
_box_inc(e const *BoxExpr) BoxExpr uses alloc:
 match e:
  .Lit(n): BoxExpr.Lit(n + 1)
  .Add(op): { b = op.as_ref(); BoxExpr.Add(box.new(BoxBin{l=_box_inc(&b.l) r=_box_inc(&b.r)})) }
  .Neg(inner): BoxExpr.Neg(box.new(_box_inc(inner.as_ref())))

struct GenPair<A, B>: first A, second B
GenPair<A, B>.swap() GenPair<B, A>: GenPair<B, A>{first=second second=first}
GenPair<A, B>.mix(k uint) uint: (first as uint) * 31 + (second as uint) * 17 + k + A.size * 3 + B.size * 5
_mk_gp<A, B>(a A, b B) GenPair<A, B>: GenPair<A, B>{first=a second=b}
_id_g<T>(x T) T: x

_tag_fail(k uint) uint!err_alpha|err_beta|err_gamma|err_delta:
 if k == 0: fail err_alpha
 if k == 1: fail err_beta
 if k == 2: fail err_gamma
 if k == 3: fail err_delta
 k * 13 + 7

struct DisjCell: off, len uint
struct DisjTbl: pool str.Buf, cells vec.Vec<uint>, rows vec.Vec<DisjCell>
DisjTbl.add_s(s str) uint uses alloc:
 off = self.pool.len
 self.pool.push(s)
 off
DisjTbl.push_c(s str) DisjCell uses alloc:
 off = self.pool.len
 self.pool.push(s)
 DisjCell{off=off len=s.len}
DisjTbl.rec(s str) uses alloc:
 self.cells.push(self.add_s(s))
 rows.push(push_c(s))

_id_str(s str) str: s
"""

PREAMBLE_IFACE = """iface Eval: eval(x uint) uint
struct AddBox: k uint
AddBox.eval(x uint) uint: x + k
struct MulBox: k uint
MulBox.eval(x uint) uint: x * k + 1
"""


def batch_programs(seed: int, n_fns: int, with_iface: bool):
    rng = random.Random(seed)
    order = [
        gen_arith_fn,
        gen_short_circuit_fn,
        gen_tuple_opt_fn,
        gen_enum_drop_fn,
        gen_closure_fstr_fn,
        gen_struct_copy_bce_fn,
        gen_catch_defer_fn,
        gen_mem_streq_edge_fn,
        gen_regspill_range_fn,
        gen_incl_match_fn,
        gen_vec_fstr_closures_fn,
        gen_regpressure_fn,
        gen_sibtail_fn,
        gen_str_slice_params_fn,
        gen_self_methods_fn,
        gen_pair_mem_fn,
        gen_neon_count_byte_fn,
        gen_ifjmp_madd_tst_catch_fn,
        gen_box_const_enum_fn,
        gen_generics_fn,
        gen_catch_tag_vec_mut_fn,
        gen_disjoint_fstr_map_fn,
    ]
    rng.shuffle(order)
    if with_iface:
        order.insert(0, gen_iface_fn)
    prelude = PREAMBLE_COMMON + (PREAMBLE_IFACE if with_iface else "")
    # Keep RNG draws and function IDs stable when splitting a large batch.
    functions = []
    for i in range(n_fns):
        gen = order[i] if i < len(order) else rng.choice(order)
        functions.append(gen(rng, i))
    calls = [f" print_u(_fn_{i}({rng.randint(1, 0xffffffff)}))" for i in range(n_fns)]
    first = 0
    while first < n_fns:
        end = first
        lines = prelude.count("\n") + 1
        while end < n_fns:
            lines += functions[end].count("\n") + 2
            if lines > 500:
                break
            end += 1
        assert end > first, "a single generated function plus helpers exceeds 500 lines"
        main = ["main() uses alloc io mem state panic:", *calls[first:end]]
        source = prelude + "\n".join([*functions[first:end], *main]) + "\n"
        assert len(source.splitlines()) <= 500
        yield first, end - first, source
        first = end


def host_direct_profiles(
    qq: str,
    x64_runner: str | None = None,
    a64_runner: str | None = None,
    rv64_runner: str | None = None,
) -> list[tuple[str, str, str, tuple[str, ...]]]:
    host = (platform.system(), platform.machine())
    profs: list[tuple[str, str, str, tuple[str, ...]]] = []
    has_x64 = False
    has_a64 = False
    has_rv64 = False
    if host == ("Darwin", "arm64"):
        profs += [("a64_dev", qq, "aarch64", ()), ("a64_rel", qq, "aarch64", ("--release",))]
        has_a64 = True
    elif host == ("Linux", "x86_64"):
        profs += [("x64_dev", qq, "x86_64-linux", ()), ("x64_rel", qq, "x86_64-linux", ("--release",))]
        has_x64 = True
    elif host in (("Linux", "aarch64"), ("Linux", "arm64")):
        profs += [("a64_dev", qq, "aarch64-linux", ()), ("a64_rel", qq, "aarch64-linux", ("--release",))]
        has_a64 = True
    elif host == ("Linux", "riscv64"):
        profs += [("rv64_dev", qq, "riscv64-linux", ()), ("rv64_rel", qq, "riscv64-linux", ("--release",))]
        has_rv64 = True
    if x64_runner and not has_x64:
        profs += [("x64_dev", qq, "x86_64-linux", ()), ("x64_rel", qq, "x86_64-linux", ("--release",))]
    if a64_runner and not has_a64:
        profs += [("a64_dev", qq, "aarch64-linux", ()), ("a64_rel", qq, "aarch64-linux", ("--release",))]
    if rv64_runner and not has_rv64:
        profs += [("rv64_dev", qq, "riscv64-linux", ()), ("rv64_rel", qq, "riscv64-linux", ("--release",))]
    return profs


def compare(bdir: Path, src: Path, wasm_js: Path, env: dict[str, str], args, first, count) -> str:
    def run(*cmd):
        return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)

    reference = None
    mismatches = []
    profiles = [
        ("stage0", args.stage0, "native", ("--release",)),
        ("native_rel", args.qq, "native", ("--release",)),
        *host_direct_profiles(args.qq, args.x64_runner, args.a64_runner, args.rv64_runner),
        ("interp", args.qq, "interp", ()),
        ("wasm32", args.qq, "wasm32", ()),
    ]
    for name, compiler, target, flags in profiles:
        if target == "interp":
            result = run(compiler, "run", "-t", target, src)
        else:
            exe = bdir / name
            build = run(compiler, "build", "-t", target, *flags, src, "-o", exe)
            if build.returncode:
                return f"{name} build failed ({build.returncode})\n{build.stdout}{build.stderr}"
            if target == "x86_64-linux" and args.x64_runner:
                result = run(args.x64_runner, exe)
            elif target == "aarch64-linux" and args.a64_runner:
                result = run(args.a64_runner, exe)
            elif target == "riscv64-linux" and args.rv64_runner:
                result = run(args.rv64_runner, exe)
            elif target == "wasm32":
                result = run("node", wasm_js, exe)
            else:
                result = run(exe)

        if result.returncode:
            return f"{name} failed ({result.returncode})\n{result.stderr}"
        if reference is None:
            reference = result.stdout
            if len(reference.splitlines()) != count:
                return f"stage0 printed {len(reference.splitlines())} results, expected {count}"
        elif reference != result.stdout:
            for i, (expected, actual) in enumerate(zip_longest(reference.splitlines(True), result.stdout.splitlines(True))):
                if expected != actual:
                    mismatches.append(f"{name} _fn_{first+i} expected {expected!r}, got {actual!r}")
                    break
    return "\n".join(mismatches)


def run_batch(index, tmp, wasm_js, env, args):
    seed = args.seed + index * 7919
    with tempfile.TemporaryDirectory(dir=tmp) as folder:
        src = Path(folder) / "prog.qq"
        for first, count, source in batch_programs(seed, args.fns, index % 4 == 3):
            src.write_text(source, encoding="utf-8")
            try:
                error = compare(src.parent, src, wasm_js, env, args, first, count)
            except (subprocess.TimeoutExpired, OSError) as e:
                error = str(e)
            if error:
                break
        else:
            return ""
    failures = Path(REPO) / ".local" / "bench" / "failures"
    failures.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=failures, prefix=f"seed-{seed}-", suffix=".qq", delete=False, encoding="utf-8") as f:
        f.write(source)
    return f"batch {index} (seed={seed}) failed, saved {f.name}\n{error}"


def main() -> int:
    ap = argparse.ArgumentParser(description="Multi-backend differential fuzzer for qq")
    ap.add_argument("--stage0", default=STAGE0, help="Bootstrap compiler binary")
    ap.add_argument("--qq", default=SELFHOST, help="Path to selfhost qq binary (default bin/qq)")
    ap.add_argument("--x64-runner", help="Also execute debug and release x86_64-linux binaries with this runner")
    ap.add_argument("--a64-runner", help="Also execute debug and release aarch64-linux binaries with this runner")
    ap.add_argument("--rv64-runner", help="Also execute debug and release riscv64-linux binaries with this runner")
    ap.add_argument("--all-qemu", action="store_true", help="Auto-wire available qemu-x86_64, qemu-aarch64, and qemu-riscv64 runners")
    ap.add_argument("--batches", type=int, default=64, help="Number of randomized batch programs (default 64)")
    ap.add_argument("--fns", type=int, default=16, help="Functions per batch program (default 16 -> 1024 fns total)")
    ap.add_argument("--seed", type=int, default=20261219, help="Base PRNG seed")
    ap.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 4))
    args = ap.parse_args()
    if min(args.fns, args.batches, args.jobs) < 1:
        ap.error("--fns, --batches and --jobs must be positive")
    if args.all_qemu:
        host = (platform.system(), platform.machine())
        if not args.x64_runner and host != ("Linux", "x86_64"):
            args.x64_runner = shutil.which("qemu-x86_64")
        if not args.a64_runner and host not in (("Darwin", "arm64"), ("Linux", "aarch64"), ("Linux", "arm64")):
            args.a64_runner = shutil.which("qemu-aarch64")
        if not args.rv64_runner and host != ("Linux", "riscv64"):
            args.rv64_runner = shutil.which("qemu-riscv64")
    args.qq = os.path.abspath(args.qq)
    args.stage0 = os.path.abspath(args.stage0)
    env = dict(os.environ, QQ_STD=STD_DIR)
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="qq_dfuzz_") as tmp:
        wasm_js = Path(tmp) / "run_wasm.js"
        wasm_js.write_text(WASM_RUNNER, encoding="utf-8")
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futures = [pool.submit(run_batch, i, tmp, wasm_js, env, args) for i in range(args.batches)]
            fail_msgs = [error for job in futures if (error := job.result())]
    ok_n = args.batches - len(fail_msgs)

    dt = time.monotonic() - t0
    total_fns = args.batches * args.fns
    direct = host_direct_profiles(args.qq, args.x64_runner, args.a64_runner, args.rv64_runner)
    profiles = 4 + len(direct)
    iface_batches = sum(1 for i in range(args.batches) if i % 4 == 3)
    print(
        f"diff_fuzz: {ok_n}/{args.batches} batches ({total_fns} fns: {profiles} profiles incl. wasm32 + "
        f"{iface_batches} iface batches) — {len(fail_msgs)} failures in {dt:.2f}s"
    )
    for m in fail_msgs[:10]:
        print(m)
    return 0 if not fail_msgs else 1


if __name__ == "__main__":
    raise SystemExit(main())
