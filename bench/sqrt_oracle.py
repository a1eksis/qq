#!/usr/bin/env python3
"""Exact IEEE-754 `sqrt` / `sqrt_f32` Integer Significand Oracle & 16-Config Verifier.

Verifies `std/math.sqrt` (f64) and `std/math.sqrt_f32` (f32) bit-for-bit against an
independent arbitrary-precision integer significand oracle (`math.isqrt`) across:
  1. Pure-Python proof of the IEEE-754 Sqrt Midpoint Impossibility Theorem and
     zero-double-rounding for `f32 -> f64 -> sqrt -> f32` across 40,000+ adversarial cases.
  2. All 16 executable target x mode configurations (native -O3/-O0, aarch64 rel/dev,
     x86_64-linux native/Blink dev/rel, aarch64-linux Unicorn scalar/hwcap, x86_64-windows PE64
     Unicorn dev/rel, riscv64-linux Unicorn dev/rel, wasm32 Node dev/rel, interp selfhost
     & Stage 0) on 1,024 f64 AND 1,024 f32 adversarial bit patterns.

Usage:
  QQ_STD=std python3 bench/sqrt_oracle.py
  QQ_STD=std python3 bench/sqrt_oracle.py --targets native-O3,aarch64-rel,interp-sh
  QQ_STD=std python3 bench/sqrt_oracle.py --json-out /tmp/sqrt_oracle.json
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import random
import struct
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = Path(__file__).resolve().parent
EMU_DIR = ROOT / ".local" / "emu"
VENV_PY = EMU_DIR / "venv" / "bin" / "python"

# Transparently re-exec into the self-contained `.local/emu/venv` for Unicorn when run as a script.
try:
    import unicorn  # type: ignore  # noqa: F401
    HAS_UNICORN = True
except ImportError:
    if __name__ == "__main__" and VENV_PY.exists() and Path(sys.prefix).resolve() != (EMU_DIR / "venv").resolve():
        os.execv(str(VENV_PY), [str(VENV_PY), str(Path(__file__).resolve()), *sys.argv[1:]])
    HAS_UNICORN = False

DEFAULT_QQ = ROOT / "bin" / "qq"
DEFAULT_QQC = ROOT / "target" / "release" / "qqc"

# IEEE-754 binary64 constants
F64_SIGN = 0x8000_0000_0000_0000
F64_EXP = 0x7FF0_0000_0000_0000
F64_MANT = 0x000F_FFFF_FFFF_FFFF
F64_QNAN = 0x7FF8_0000_0000_0000

# IEEE-754 binary32 constants
F32_SIGN = 0x8000_0000
F32_EXP = 0x7F80_0000
F32_MANT = 0x007F_FFFF
F32_QNAN = 0x7FC0_0000


def bits_to_f64(u: int) -> float:
    return struct.unpack("<d", struct.pack("<Q", u))[0]


def f64_to_bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def bits_to_f32(u: int) -> float:
    return struct.unpack("<f", struct.pack("<I", u))[0]


def f32_to_bits(x: float) -> int:
    return struct.unpack("<I", struct.pack("<f", x))[0]


def oracle_sqrt_f64_bits(b: int) -> int:
    """Independent arbitrary-precision integer significand oracle for IEEE-754 f64 sqrt.

    Wave 8K contract:
      - +0.0 -> +0.0, -0.0 -> -0.0
      - +Inf -> +Inf
      - Any NaN (sNaN/qNaN/negative NaN) or negative non-zero (including -Inf) -> 0x7ff8000000000000
      - All finite positive inputs (subnormal and normal) -> 0.5-ULP round-to-nearest-even
    """
    b &= 0xFFFF_FFFF_FFFF_FFFF
    if (b & ~F64_SIGN) == 0 or b == F64_EXP:
        return b
    if b > F64_EXP:
        return F64_QNAN

    if b < (1 << 52):
        s = (64 - b.bit_length()) - 11
        m = b << s
        eb = 53 - s  # true unbiased exponent e = eb - 1075 (1075 is odd)
    else:
        m = (b & F64_MANT) | (1 << 52)
        eb = 52 + (b >> 52)

    if (eb & 1) == 0:
        m <<= 1
        eb -= 1

    # Exact integer square root of N = m * 2^54 (q has 54 bits: 53 significand + 1 round bit).
    n = m << 54
    q = math.isqrt(n)
    # Classic IEEE-754 Sqrt Midpoint Impossibility Theorem:
    # (2k+1)^2 = 4k^2 + 4k + 1 is always odd, while n = m * 2^54 is divisible by 4,
    # so whenever q is odd, q^2 < n strictly -> exact halfway ties NEVER occur!
    if (q & 1) != 0:
        assert q * q < n, f"impossible exact midpoint tie for f64 bits {hex(b)}"
    rm = (q + 1) >> 1
    assert (1 << 52) <= rm < (1 << 53), f"significand carry out of range: {hex(rm)} for {hex(b)}"
    out_eb = (eb + 971) >> 1
    return (out_eb << 52) | (rm & F64_MANT)


def oracle_sqrt_f32_bits(b: int) -> int:
    """Independent arbitrary-precision integer significand oracle for IEEE-754 f32 sqrt.

    Wave 8K contract:
      - +0.0 -> +0.0, -0.0 -> -0.0
      - +Inf -> +Inf
      - Any NaN or negative non-zero (including -Inf) -> 0x7fc00000
      - All finite positive inputs (subnormal and normal) -> 0.5-ULP round-to-nearest-even
    """
    b &= 0xFFFF_FFFF
    if (b & ~F32_SIGN) == 0 or b == F32_EXP:
        return b
    if b > F32_EXP:
        return F32_QNAN

    if b < (1 << 23):
        s = (32 - b.bit_length()) - 8
        m = b << s
        eb = 24 - s  # true unbiased exponent e = eb - 150 (150 is even)
    else:
        m = (b & F32_MANT) | (1 << 23)
        eb = 23 + (b >> 23)

    if (eb & 1) != 0:
        m <<= 1
        eb -= 1

    n = m << 25
    q = math.isqrt(n)
    if (q & 1) != 0:
        assert q * q < n, f"impossible exact midpoint tie for f32 bits {hex(b)}"
    rm = (q + 1) >> 1
    assert (1 << 23) <= rm < (1 << 24), f"f32 significand carry out of range: {hex(rm)} for {hex(b)}"
    out_eb = (eb + 104) >> 1
    return (out_eb << 23) | (rm & F32_MANT)


def verify_python_theorems() -> dict[str, int]:
    """Verify oracle theorems & hardware parity across 40,000+ adversarial f64 & f32 cases."""
    rng = random.Random(0x8E754_5987)

    # 1) 20,000+ f64 cases: rounding boundaries around (2k+1)^2, perfect squares, subnormals, random
    f64_cases: list[int] = [
        0, F64_SIGN, F64_EXP, F64_EXP | 1, F64_QNAN, F64_QNAN | 0x12345,
        F64_SIGN | F64_EXP, F64_SIGN | F64_EXP | 1, F64_SIGN | F64_QNAN,
        F64_SIGN | 1, F64_SIGN | (1023 << 52), F64_SIGN | (F64_EXP - 1),
        1, 2, 3, 4, (1 << 52) - 2, (1 << 52) - 1, 1 << 52, (1 << 52) + 1,
        0x3FF0_0000_0000_0000, 0x3FF0_0000_0000_0001, 0x3FF0_0000_0000_0002, 0x3FF0_0000_0000_0003,
        0x3FEF_FFFF_FFFF_FFFF, 0x7FEF_FFFF_FFFF_FFFC, 0x7FEF_FFFF_FFFF_FFFE, 0x7FEF_FFFF_FFFF_FFFF,
    ]
    # Adversarial near-halfway boundaries: (2k+1)^2 / 2^54 for even & odd exponents
    for i in range(4000):
        k = (1 << 52) + (i * 0x1_0000_0003) % (1 << 52)
        m_half = ((2 * k + 1) ** 2) >> 54
        if (1 << 52) <= m_half < (1 << 53):
            f64_cases.append((1023 << 52) | (m_half & F64_MANT))
            if m_half + 1 < (1 << 53):
                f64_cases.append((1023 << 52) | ((m_half + 1) & F64_MANT))
        elif (1 << 53) <= m_half < (1 << 54):
            m2 = m_half >> 1
            f64_cases.append((1024 << 52) | (m2 & F64_MANT))
            if m2 + 1 < (1 << 53):
                f64_cases.append((1024 << 52) | ((m2 + 1) & F64_MANT))
    for _ in range(12000):
        f64_cases.append(rng.getrandbits(64))

    for b in f64_cases:
        want = oracle_sqrt_f64_bits(b)
        if b <= F64_EXP or b == F64_SIGN:
            hw = f64_to_bits(math.sqrt(bits_to_f64(b)))
            assert want == hw, f"f64 oracle != hw math.sqrt for {hex(b)}: {hex(want)} != {hex(hw)}"

    # 2) 20,000+ f32 cases: verify both oracle == hw AND zero double-rounding via f64!
    f32_cases: list[int] = [
        0, F32_SIGN, F32_EXP, F32_EXP | 1, F32_QNAN, F32_QNAN | 0x42,
        F32_SIGN | F32_EXP, F32_SIGN | F32_EXP | 1, F32_SIGN | F32_QNAN,
        F32_SIGN | 1, F32_SIGN | (127 << 23), F32_SIGN | (F32_EXP - 1),
        1, 2, 3, 4, (1 << 23) - 2, (1 << 23) - 1, 1 << 23, (1 << 23) + 1,
        0x3F80_0000, 0x3F80_0001, 0x3F80_0002, 0x3F80_0003,
        0x3F7F_FFFF, 0x7F7F_FFFC, 0x7F7F_FFFE, 0x7F7F_FFFF,
    ]
    for i in range(4000):
        k = (1 << 23) + (i * 2053) % (1 << 23)
        m_half = ((2 * k + 1) ** 2) >> 25
        if (1 << 23) <= m_half < (1 << 24):
            f32_cases.append((127 << 23) | (m_half & F32_MANT))
            if m_half + 1 < (1 << 24):
                f32_cases.append((127 << 23) | ((m_half + 1) & F32_MANT))
        elif (1 << 24) <= m_half < (1 << 25):
            m2 = m_half >> 1
            f32_cases.append((128 << 23) | (m2 & F32_MANT))
            if m2 + 1 < (1 << 24):
                f32_cases.append((128 << 23) | ((m2 + 1) & F32_MANT))
    for _ in range(12000):
        f32_cases.append(rng.getrandbits(32))

    for b in f32_cases:
        want = oracle_sqrt_f32_bits(b)
        if b <= F32_EXP or b == F32_SIGN:
            # Verify zero double-rounding via f64 oracle!
            f64_in = f64_to_bits(float(bits_to_f32(b)))
            f64_out = oracle_sqrt_f64_bits(f64_in)
            via_f64 = f32_to_bits(bits_to_f64(f64_out))
            assert via_f64 == want, f"f32 double-rounding for {hex(b)}: {hex(via_f64)} != {hex(want)}"
        else:
            via_f64 = f32_to_bits(bits_to_f64(F64_QNAN))
            assert via_f64 == want == F32_QNAN

    return {"f64_theorem_cases": len(f64_cases), "f32_theorem_cases": len(f32_cases)}


def build_f64_vectors(target_count: int = 1024) -> list[tuple[int, int]]:
    """Build deterministic adversarial f64 test vectors (input_bits, expected_bits)."""
    seen: set[int] = set()
    vecs: list[int] = []

    def add(b: int) -> None:
        b &= 0xFFFF_FFFF_FFFF_FFFF
        if b not in seen:
            seen.add(b)
            vecs.append(b)

    # 1) All IEEE-754 special values & negatives
    for b in [
        0x0000_0000_0000_0000,  # +0.0
        0x8000_0000_0000_0000,  # -0.0
        0x7FF0_0000_0000_0000,  # +Inf
        0xFFF0_0000_0000_0000,  # -Inf
        0x7FF8_0000_0000_0000,  # canonical qNaN
        0x7FF8_0000_0000_0001,  # payload qNaN
        0x7FFF_FFFF_FFFF_FFFF,  # max qNaN
        0x7FF0_0000_0000_0001,  # sNaN
        0xFFF8_0000_0000_0000,  # -qNaN
        0xFFF0_0000_0000_0001,  # -sNaN
        0xFFFF_FFFF_FFFF_FFFF,  # -max qNaN
        0x8000_0000_0000_0001,  # -min subnormal
        0x800F_FFFF_FFFF_FFFF,  # -max subnormal
        0xBFF0_0000_0000_0000,  # -1.0
        0xC000_0000_0000_0000,  # -2.0
        0xFFEF_FFFF_FFFF_FFFF,  # -DBL_MAX
    ]:
        add(b)

    # 2) All 52 subnormal powers of 2 + subnormal boundary clusters
    for k in range(52):
        add(1 << k)
        if k >= 1:
            add((1 << k) - 1)
            add((1 << k) + 1)
    for b in [1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, (1 << 52) - 4, (1 << 52) - 3, (1 << 52) - 2, (1 << 52) - 1]:
        add(b)

    # 3) Normal powers of 2 across full exponent range (even & odd)
    for e in [1, 2, 3, 4, 511, 512, 1021, 1022, 1023, 1024, 1025, 1026, 1534, 1535, 2044, 2045, 2046]:
        add(e << 52)
        add((e << 52) | 1)
        add((e << 52) | 2)
        add((e << 52) | 3)
        add((e << 52) | F64_MANT)
        add((e << 52) | (F64_MANT - 1))

    # 4) Neighborhood of 1.0 (including 0x3ff0000000000003!) and DBL_MAX
    for d in range(-8, 12):
        add(0x3FF0_0000_0000_0000 + d)
    for d in range(1, 16):
        add(F64_EXP - d)

    # 5) Adversarial exact rounding boundaries (straddling (2k+1)^2 / 2^54 and exact squares)
    rng = random.Random(0x64_8E754)
    for _ in range(120):
        k = (1 << 52) + rng.randrange(1 << 52)
        m_half = ((2 * k + 1) ** 2) >> 54
        e = rng.choice([1, 2, 500, 501, 1023, 1024, 2045, 2046])
        if (1 << 52) <= m_half < (1 << 53):
            add(((e | 1) << 52) | (m_half & F64_MANT))
            if m_half + 1 < (1 << 53):
                add(((e | 1) << 52) | ((m_half + 1) & F64_MANT))
        elif (1 << 53) <= m_half < (1 << 54):
            m2 = m_half >> 1
            e_even = e & ~1
            if e_even == 0:
                e_even = 2
            add((e_even << 52) | (m2 & F64_MANT))
            if m2 + 1 < (1 << 53):
                add((e_even << 52) | ((m2 + 1) & F64_MANT))

    # Exact perfect squares and +/-1 ULP neighbors
    for s in [1, 2, 3, 5, 7, 17, 255, 65535, (1 << 26) + 1, (1 << 26) + 12345, (1 << 27) - 1]:
        m = s * s
        if m > 0:
            bl = m.bit_length()
            if bl <= 53:
                sh = 53 - bl
                ms = m << sh
                e = 1023 + (bl - 1)
                for d in (-1, 0, 1):
                    cand = ms + d
                    if (1 << 52) <= cand < (1 << 53):
                        add((e << 52) | (cand & F64_MANT))

    # 6) Fill remainder up to target_count with diverse random positive, subnormal, and negative patterns
    while len(vecs) < target_count:
        mode = len(vecs) % 10
        if mode == 0:
            # Random subnormal
            add(rng.randrange(1, 1 << 52))
        elif mode == 1:
            # Near DBL_MAX
            add((2046 << 52) | rng.getrandbits(52))
        elif mode == 2:
            # Random negative / NaN
            add(F64_SIGN | rng.getrandbits(63))
        else:
            # Random finite positive across full exponent range
            e = rng.randrange(1, 2047)
            add((e << 52) | rng.getrandbits(52))

    vecs = vecs[:target_count]
    return [(b, oracle_sqrt_f64_bits(b)) for b in vecs]


def build_f32_vectors(target_count: int = 1024) -> list[tuple[int, int]]:
    """Build deterministic adversarial f32 test vectors (input_bits, expected_bits)."""
    seen: set[int] = set()
    vecs: list[int] = []

    def add(b: int) -> None:
        b &= 0xFFFF_FFFF
        if b not in seen:
            seen.add(b)
            vecs.append(b)

    # 1) All IEEE-754 f32 special values & negatives
    for b in [
        0x0000_0000,  # +0.0
        0x8000_0000,  # -0.0
        0x7F80_0000,  # +Inf
        0xFF80_0000,  # -Inf
        0x7FC0_0000,  # canonical qNaN
        0x7FC0_0001,  # payload qNaN
        0x7FFF_FFFF,  # max qNaN
        0x7F80_0001,  # sNaN
        0xFFC0_0000,  # -qNaN
        0xFF80_0001,  # -sNaN
        0xFFFF_FFFF,  # -max qNaN
        0x8000_0001,  # -min subnormal
        0x807F_FFFF,  # -max subnormal
        0xBF80_0000,  # -1.0
        0xC000_0000,  # -2.0
        0xFF7F_FFFF,  # -FLT_MAX
    ]:
        add(b)

    # 2) All 23 subnormal powers of 2 + subnormal boundary clusters
    for k in range(23):
        add(1 << k)
        if k >= 1:
            add((1 << k) - 1)
            add((1 << k) + 1)
    for b in [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, (1 << 23) - 4, (1 << 23) - 3, (1 << 23) - 2, (1 << 23) - 1]:
        add(b)

    # 3) Normal powers of 2 across full f32 exponent range
    for e in [1, 2, 3, 4, 63, 64, 125, 126, 127, 128, 129, 130, 190, 191, 252, 253, 254]:
        add(e << 23)
        add((e << 23) | 1)
        add((e << 23) | 2)
        add((e << 23) | 3)
        add((e << 23) | F32_MANT)
        add((e << 23) | (F32_MANT - 1))

    # 4) Neighborhood of 1.0f32 and FLT_MAX
    for d in range(-8, 12):
        add(0x3F80_0000 + d)
    for d in range(1, 16):
        add(F32_EXP - d)

    # 5) Adversarial f32 rounding boundaries around (2k+1)^2 / 2^25
    rng = random.Random(0x32_8E754)
    for _ in range(140):
        k = (1 << 23) + rng.randrange(1 << 23)
        m_half = ((2 * k + 1) ** 2) >> 25
        e = rng.choice([1, 2, 63, 64, 127, 128, 253, 254])
        if (1 << 23) <= m_half < (1 << 24):
            add(((e | 1) << 23) | (m_half & F32_MANT))
            if m_half + 1 < (1 << 24):
                add(((e | 1) << 23) | ((m_half + 1) & F32_MANT))
        elif (1 << 24) <= m_half < (1 << 25):
            m2 = m_half >> 1
            e_even = e & ~1
            if e_even == 0:
                e_even = 2
            add((e_even << 23) | (m2 & F32_MANT))
            if m2 + 1 < (1 << 24):
                add((e_even << 23) | ((m2 + 1) & F32_MANT))

    # 6) Fill remainder up to target_count
    while len(vecs) < target_count:
        mode = len(vecs) % 10
        if mode == 0:
            add(rng.randrange(1, 1 << 23))
        elif mode == 1:
            add((254 << 23) | rng.getrandbits(23))
        elif mode == 2:
            add(F32_SIGN | rng.getrandbits(31))
        else:
            e = rng.randrange(1, 255)
            add((e << 23) | rng.getrandbits(23))

    vecs = vecs[:target_count]
    return [(b, oracle_sqrt_f32_bits(b)) for b in vecs]


def _fmt_const_array(name: str, ty: str, vals: list[int], width: int) -> str:
    lines = [f"const {name} {ty}[{len(vals)}] = ["]
    per_row = 8
    for i in range(0, len(vals), per_row):
        chunk = vals[i : i + per_row]
        row = ",".join(f"0x{v:0{width}x}" for v in chunk)
        comma = "," if i + per_row < len(vals) else ""
        lines.append(f" {row}{comma}")
    lines.append("]")
    return "\n".join(lines)


def generate_qq_harness(f64_vecs: list[tuple[int, int]], f32_vecs: list[tuple[int, int]]) -> tuple[str, int]:
    """Emit a self-contained `.qq` harness verifying all f64 & f32 vectors against the oracle."""
    expected_hash = 0xCBF2_9CE4_8422_2325
    for _, want in f64_vecs:
        expected_hash = ((expected_hash ^ want) * 0x100_0000_01B3) & 0xFFFF_FFFF_FFFF_FFFF
    for _, want in f32_vecs:
        expected_hash = ((expected_hash ^ want) * 0x100_0000_01B3) & 0xFFFF_FFFF_FFFF_FFFF

    # sqrt widens f32 arguments before computing the full f64 result.
    wide = [oracle_sqrt_f64_bits(f64_to_bits(bits_to_f32(x))) for x, _ in f32_vecs]
    parts = [
        "import std/math",
        "",
        _fmt_const_array("F64_IN", "uint", [a for a, _ in f64_vecs], 16),
        _fmt_const_array("F64_OUT", "uint", [b for _, b in f64_vecs], 16),
        _fmt_const_array("F32_IN", "word", [a for a, _ in f32_vecs], 8),
        _fmt_const_array("F32_OUT", "word", [b for _, b in f32_vecs], 8),
        _fmt_const_array("F32_WIDE", "uint", wide, 16),
        "",
        "f32_from_bits(u word) f32 { x f32 = 0.0; trust { memcpy(&x, &u, 4) }; x }",
        "f32_bits(x f32) word { u word = 0; trust { memcpy(&u, &x, 4) }; u }",
        # Keep the local to exercise direct XMM lowering.
        "wide_root(x f32) f64 { y = math.sqrt(x); y }",
        "",
        "main() uses io:",
        " fail64 = 0; fail32 = 0",
        " h uint = 0xcbf29ce484222325",
        f" for i..{len(f64_vecs)}:",
        "  got = math.f64_bits(math.sqrt(math.f64_from_bits(F64_IN[i])))",
        "  want = F64_OUT[i]",
        "  if got != want:",
        "   if fail64 < 8:",
        '    puts("FAIL64"); print_u(i); print_u(F64_IN[i]); print_u(got); print_u(want)',
        "   fail64 += 1",
        "  h = (h ^ got) * 0x100000001b3",
        f" for i..{len(f32_vecs)}:",
        "  x = f32_from_bits(F32_IN[i])",
        "  got32 = f32_bits(math.sqrt_f32(x))",
        "  got64 = math.f64_bits(wide_root(x))",
        "  want32 = F32_OUT[i]",
        "  if got32 != want32 || got64 != F32_WIDE[i]:",
        "   if fail32 < 8:",
        '    puts("FAIL32"); print_u(i); print_u(F32_IN[i] as uint); print_u(got32 as uint); print_u(want32 as uint)',
        "    print_u(got64); print_u(F32_WIDE[i])",
        "   fail32 += 1",
        "  h = (h ^ (got32 as uint)) * 0x100000001b3",
        ' puts("sqrt_oracle_summary:")',
        " print_u(fail64); print_u(fail32); print_u(h)",
        " assert(fail64 == 0 && fail32 == 0)",
        "",
    ]
    return "\n".join(parts), expected_hash


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Exact IEEE-754 sqrt/sqrt_f32 oracle across all 16 qq backends")
    ap.add_argument("--qq", default=str(DEFAULT_QQ), help="Path to selfhost qq binary (default ./bin/qq)")
    ap.add_argument("--qqc", default=str(DEFAULT_QQC), help="Path to stage0 qqc binary (default ./target/release/qqc)")
    ap.add_argument("--f64-count", type=int, default=1024, help="Number of f64 vectors (default 1024)")
    ap.add_argument("--f32-count", type=int, default=1024, help="Number of f32 vectors (default 1024)")
    ap.add_argument("--targets", default="", help="Comma-separated subset of target names (default all 16)")
    ap.add_argument("-j", "--jobs", type=int, default=6, help="Parallel build/non-unicorn workers (default 6)")
    ap.add_argument("--timeout", type=float, default=60.0, help="Per-subprocess timeout in seconds (default 60s)")
    ap.add_argument("--json-out", default=None, help="Optional JSON report path")
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose per-target output")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    sys.path.insert(0, str(BENCH_DIR))
    import torture_backends as tb  # type: ignore

    args = parse_args(sys.argv[1:] if argv is None else argv)
    qq = Path(args.qq).resolve()
    qqc = Path(args.qqc).resolve()
    t0 = time.perf_counter()

    # Stage 1: Verify Python integer significand oracle theorems
    th = verify_python_theorems()

    # Stage 2: Build deterministic 1024 f64 + 1024 f32 adversarial vectors & harness
    f64_vecs = build_f64_vectors(args.f64_count)
    f32_vecs = build_f32_vectors(args.f32_count)
    code, want_hash = generate_qq_harness(f64_vecs, f32_vecs)
    want_stdout = f"sqrt_oracle_summary:\n0\n0\n{want_hash}\n"

    targets = list(tb.TARGETS)
    if tb.HOST_UNAVAILABLE_TARGETS:
        print("Mach-O execution requires a macOS ARM64 host, excluded configurations "
              + ", ".join(tb.HOST_UNAVAILABLE_TARGETS))
    if args.targets:
        wanted = {t.strip() for t in args.targets.split(",") if t.strip()}
        unavailable = wanted.intersection(tb.HOST_UNAVAILABLE_TARGETS)
        if unavailable:
            print("error: requested configurations cannot execute on this host "
                  + ", ".join(sorted(unavailable)), file=sys.stderr)
            return 2
        targets = [c for c in targets if c.name in wanted]
        if not targets:
            print(f"error: no matching targets in {args.targets!r}", file=sys.stderr)
            return 2

    results: dict[str, tb.RunResult] = {}
    artifacts: dict[str, Path] = {}

    with tempfile.TemporaryDirectory(prefix="qq_sqrt_oracle_") as td:
        tmp = Path(td)
        src = tmp / "sqrt_oracle_harness.qq"
        src.write_text(code, encoding="utf-8")

        def build_and_maybe_run(cfg: tb.TargetCfg) -> tuple[tb.TargetCfg, Optional[Path], Optional[tb.RunResult]]:
            if cfg.backend in ("interp-sh", "interp-s0", "wasm32"):
                return cfg, None, tb._run_non_unicorn(qq, qqc, cfg, src, None, args.timeout)
            ext = ".exe" if cfg.backend == "x86_64-windows" else ""
            out_path = tmp / f"{cfg.name}{ext}"
            t_b = time.perf_counter()
            ok, err = tb._build_artifact(qq, cfg, src, out_path, args.timeout)
            if not ok:
                return cfg, None, tb.RunResult(cfg.name, False, -1, "", "", err, (time.perf_counter() - t_b) * 1e3)
            if cfg.needs_unicorn:
                return cfg, out_path, None
            return cfg, out_path, tb._run_non_unicorn(qq, qqc, cfg, src, out_path, args.timeout)

        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as ex:
            futs = [ex.submit(build_and_maybe_run, cfg) for cfg in targets]
            for fut in concurrent.futures.as_completed(futs):
                cfg, art, res = fut.result()
                if art is not None:
                    artifacts[cfg.name] = art
                if res is not None:
                    results[cfg.name] = res

        for cfg in targets:
            if cfg.needs_unicorn and cfg.name not in results:
                results[cfg.name] = tb._run_unicorn(cfg, artifacts[cfg.name])

    elapsed = time.perf_counter() - t0
    failures: list[dict[str, Any]] = []
    passed = 0

    print(f"=== IEEE-754 Exact sqrt / sqrt_f32 Oracle ({elapsed:.2f}s) ===")
    print(
        f"Python math.isqrt theorem proof : "
        f"{th['f64_theorem_cases']} f64 + {th['f32_theorem_cases']} f32 cases PASS (0 ties, 0 double-rounding)"
    )
    print(
        f"Cross-backend bit-exact harness : "
        f"{len(f64_vecs)} f64 + {len(f32_vecs)} f32 vectors | want_hash=0x{want_hash:016x}"
    )

    per_target: list[dict[str, Any]] = []
    for cfg in targets:
        r = results[cfg.name]
        bit_exact = r.ok and r.rc == 0 and r.stdout == want_stdout
        if bit_exact:
            passed += 1
            if args.verbose:
                print(f"  [PASS] {cfg.name:<20} {r.elapsed_ms:>7.1f} ms")
        else:
            err = r.error or r.stderr.strip()[:240] or f"stdout mismatch: got={r.stdout[:240]!r}"
            failures.append({"target": cfg.name, "rc": r.rc, "error": err})
            print(f"  [FAIL] {cfg.name:<20} rc={r.rc} {err}")
        per_target.append({
            "target": cfg.name,
            "ok": bit_exact,
            "rc": r.rc,
            "elapsed_ms": round(r.elapsed_ms, 1),
        })

    print(f"\nResult: {passed}/{len(targets)} target configs 100% BIT-EXACT ({len(failures)} failures)")

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(
                {
                    "elapsed_s": round(elapsed, 2),
                    "theorem": th,
                    "f64_vectors": len(f64_vecs),
                    "f32_vectors": len(f32_vecs),
                    "want_hash": f"0x{want_hash:016x}",
                    "passed_targets": passed,
                    "total_targets": len(targets),
                    "host_unavailable_targets": tb.HOST_UNAVAILABLE_TARGETS,
                    "failures": failures,
                    "targets": per_target,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
