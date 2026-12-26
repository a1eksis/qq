#!/usr/bin/env python3
"""Check casts in direct x64 bitwise loops and verifier-visible array indices."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
from random import Random
import subprocess
import tempfile

from direct_host import direct_runner
from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-linux"

PROGRAM = '''\
alias_and(a0 uint, b0 byte, c0 u16, n uint) uint:
 a = a0; b = b0; c = c0
 for i..n:
  a += i + 0x123456789
  b = (a as byte) & b
  c = c & (a as u16)
  b ^= i as byte
  c |= i as u16
 (b as uint) | ((c as uint) << 8) | (a & 0xffffffffff000000)

both_dirty(a0, b0, n uint) uint:
 a = a0; b = b0; acc = 0
 for i..n:
  a += i + 0x123456789
  b ^= a + 0x6b31076543
  x = (a as byte) | (b as byte)
  y = (a as u16) ^ (b as u16)
  z = (a as u32) & (b as u32)
  acc += (x as uint) + ((y as uint) << 8) + ((z as uint) << 24)
 acc

signed_logic(a0, b0, n uint) uint:
 a = a0; x = b0 as i8; y = b0 as i16; z = b0 as i32
 for i..n:
  a += i + 0x123456789
  x = (a as i8) ^ x
  y = y | (a as i16)
  z &= a as i32
 (x as int as uint) + ((y as int as uint) << 8) + ((z as int as uint) << 24)

intermediate_cast(a0, b0, n uint) uint:
 a = a0; b = b0 as u16
 for i..n:
  a += i + 0x123456789
  b = ((a as i8) as u16) ^ b
 b as uint

direct_value(a uint, b byte) uint:
 ((a as byte) & b) as uint

indexed_same(a uint, b byte, other uint) uint:
 t byte[256]
 i = (a as byte) & b
 t[i] = 0x31
 j = other as byte
 t[j] ^= 0xc1
 t[i] as uint
'''

MASK = (1 << 64) - 1
INC = 0x123456789


def signed(x, width):
    x %= 1 << width
    return x - (1 << width) if x >> (width - 1) else x


def alias_and(a, b, c, n):
    for i in range(n):
        a = (a + i + INC) & MASK
        b = (b & a) ^ (i & 0xff)
        c = (c & a) | (i & 0xffff)
    return b | (c << 8) | (a & 0xffffffffff000000)


def both_dirty(a, b, n):
    total = 0
    for i in range(n):
        a = (a + i + INC) & MASK
        b ^= (a + 0x6b31076543) & MASK
        total += ((a | b) & 0xff) + (((a ^ b) & 0xffff) << 8) + (((a & b) & 0xffffffff) << 24)
    return total & MASK


def signed_logic(a, b, n):
    x = signed(b, 8)
    y = signed(b, 16)
    z = signed(b, 32)
    for i in range(n):
        a = (a + i + INC) & MASK
        x ^= signed(a, 8)
        y |= signed(a, 16)
        z &= signed(a, 32)
    return (x + (y << 8) + (z << 24)) & MASK


def intermediate_cast(a, b, n):
    b &= 0xffff
    for i in range(n):
        a = (a + i + INC) & MASK
        b ^= signed(a, 8) & 0xffff
    return b


def fixture() -> tuple[str, str]:
    seeds = [
        (0, 0, 0), (MASK, MASK, 0), (MASK, MASK, 1), (0x8080, 0x7fff, 1),
        (0x1234567890abcdef, 0xfedcba9876543210, 31), (0x7fff80ff, 0xff00807f, 17),
    ]
    rng = Random(0x781eb4)
    seeds += [(rng.getrandbits(64), rng.getrandbits(64), rng.randrange(32)) for _ in range(44)]
    lines = ['\nmain() uses io:']
    expected = []
    for a, b, n in seeds:
        a_str, b_str = hex(a), hex(b)
        b8, b16 = b & 0xff, b & 0xffff
        i, j = a & b8, n & 0xff
        for call, value in (
            (f'alias_and({a_str}, {b8}, {b16}, {n})', alias_and(a, b8, b16, n)),
            (f'both_dirty({a_str}, {b_str}, {n})', both_dirty(a, b, n)),
            (f'signed_logic({a_str}, {b_str}, {n})', signed_logic(a, b, n)),
            (f'intermediate_cast({a_str}, {b_str}, {n})', intermediate_cast(a, b, n)),
            (f'direct_value({a_str}, {b8})', i),
            (f'indexed_same({a_str}, {b8}, {n})', 0x31 ^ (0xc1 if i == j else 0)),
        ):
            lines.append(f' print_u({call})')
            expected.append(str(value))
    return PROGRAM + "\n".join(lines) + "\n", "\n".join(expected) + "\n"


def run(command: list[str], **kwargs) -> str:
    proc = subprocess.run(command, capture_output=True, text=True, **kwargs)
    if proc.returncode:
        raise AssertionError(f"{command!r} failed with {proc.returncode}\n{proc.stdout}{proc.stderr}")
    return proc.stdout


def check_shape(disassembly: str) -> None:
    loop = re.search(r"^\s*[0-9a-f]+ <alias_and>:\n((?:^ +[0-9a-f]+:.*\n)+)", disassembly, re.MULTILINE)
    assert loop, "missing alias_and assembly"
    # Two extensions for parameters and one per loop update are sufficient.
    extensions = re.findall(r"\bmovzx\b", loop[1])
    assert len(extensions) <= 6, f"too many zero extensions in alias_and: {len(extensions)}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--objdump", default=_objdump_cmd())
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        raise SystemExit("a native x86-64 Linux or Blink runner is required")
    compiler = str(args.qq.resolve())
    build_vars = dict(os.environ)
    build_vars.setdefault("QQ_STD", str(ROOT / "std"))
    program, expected = fixture()
    with tempfile.TemporaryDirectory(prefix="qq-x64-narrow-logic-") as scratch:
        td = Path(scratch)
        source = td / "narrow_logic.qq"
        source.write_text(program, encoding="utf-8")
        for release in (False, True):
            mode = "release" if release else "dev"
            exe = td / mode
            receipt = td / f"{mode}.json"
            flags = ["--release"] if release else []
            run([compiler, "build", str(source), "-t", TARGET, "--verify-output", "-g",
                 "--receipt", str(receipt), "-o", str(exe), *flags], env=build_vars)
            actual = run([*runner, str(exe)])
            if actual != expected:
                raise AssertionError(f"{mode} output mismatch\nexpected:\n{expected}\nactual:\n{actual}")
            assert json.loads(receipt.read_text(encoding="utf-8"))["backend_verified"], mode
            if release:
                check_shape(run([args.objdump, "-d", "-M", "intel", str(exe)]))
    print(f"PASS direct x64 narrow bitwise operations and array indices ({len(expected.splitlines())} outputs each in dev and release)")


if __name__ == "__main__":
    main()
