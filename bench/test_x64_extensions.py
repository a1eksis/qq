#!/usr/bin/env python3
"""Check x64 intermediate integer extensions against a wrapping arithmetic oracle."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from random import Random
import re
import subprocess
import tempfile

from direct_host import direct_runner
from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-linux"
MASK = (1 << 64) - 1

SOURCE = """\
acc8(n uint, x byte) byte:
 for i..n:
  v = x ^ (i as byte)
  x = (v * 0xf3) + (v >> 3)
 x

acc16(n uint, x half) half:
 for i..n:
  v = x ^ (i as half)
  x = (v * 0xfffb) + (v >> 5)
 x

acc32(n uint, x word) word:
 for i..n:
  v = x ^ (i as word)
  x = (v * 0xfffffffb) + (v >> 9)
 x

feedback16(n uint, x, y half) half:
 for i..n:
  y = y * 25173 + 13849
  x = x * 31837 + (y >> 5)
 x

widen_and_shift(a, b half, salt uint) uint:
 p = a * b
 ((p as uint) + salt) ^ ((p >> 5) as uint)

signed_guard(a, b i16) int:
 p = a * b
 if p < 0: return (p >> 5) as int
 (p as int) + 0x1819

indexed(a, b half) uint:
 i = ((a * b) as uint) & 127
 t byte[128]
 t[0x5a] = 0x27
 t[i] as uint
"""


def fixture() -> tuple[str, str]:
    rng = Random(0x37d1b0a)
    cases = [(0, 0, 0), (1, 0x8001, 0xffff), (3, 0xffffffff, 0xffff),
             (13, 0x7fffffff, 0x10001), (127, 0x1234abcd, 0x2222), (103, 0x5a, 0x101)]
    cases += [(rng.randrange(129), rng.getrandbits(32), rng.getrandbits(32)) for _ in range(64)]
    program = [SOURCE, "main() uses io:"]
    expected = []
    for n, a, b in cases:
        for width, factor, shift in ((8, -13, 3), (16, -5, 5), (32, -5, 9)):
            mask = (1 << width) - 1
            x = a & mask
            program.append(f" print_u(acc{width}({n}, {x}) as uint)")
            for i in range(n):
                v = x ^ (i & mask)
                x = (v * factor + (v >> shift)) & mask
            expected.append(x)
        x, y = a & 0xffff, b & 0xffff
        program.append(f" print_u(feedback16({n}, {x}, {y}) as uint)")
        for _ in range(n):
            y = (y * 25173 + 13849) & 0xffff
            x = (x * 31837 + (y >> 5)) & 0xffff
        expected.append(x)
        x, y = a & 0xffff, b & 0xffff
        product = (x * y) & 0xffff
        signed = product - 0x10000 if product >= 0x8000 else product
        program.extend((f" print_u(widen_and_shift({x}, {y}, 0x123456789abcdef0))",
                        f" print_i(signed_guard({x} as i16, {y} as i16))",
                        f" print_u(indexed({x}, {y}))"))
        expected.extend((((product + 0x123456789abcdef0) & MASK) ^ (product >> 5),
                         signed >> 5 if signed < 0 else signed + 0x1819,
                         0x27 if product & 127 == 0x5a else 0))
    return "\n".join(program) + "\n", "\n".join(map(str, expected)) + "\n"


def output(argv, **kwargs) -> str:
    result = subprocess.run(argv, capture_output=True, text=True, timeout=60, **kwargs)
    assert result.returncode == 0, (argv, result.returncode, result.stdout, result.stderr)
    return result.stdout


def check_shape(assembly: str) -> None:
    loop = re.search(r"^\s*[0-9a-f]+ <acc16>:\n((?:^ +[0-9a-f]+:.*\n)+)", assembly, re.M)
    assert loop, "missing acc16 assembly"
    assert len(re.findall(r"\bmovzx\b", loop[1])) <= 3, loop[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--objdump", default=_objdump_cmd())
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        raise SystemExit("a native x86-64 Linux or Blink runner is required")
    build_vars = dict(os.environ)
    build_vars.setdefault("QQ_STD", str(ROOT / "std"))
    program, expected = fixture()
    with tempfile.TemporaryDirectory(prefix="qq-x64-extensions-") as temp:
        scratch = Path(temp)
        source = scratch / "extensions.qq"
        source.write_text(program, encoding="utf-8")
        for compiler in (args.stage0, args.qq):
            got = output([compiler.resolve(), "run", "-t", "interp", source], env=build_vars)
            assert got == expected, (compiler, "interpreter output disagrees with oracle")
        for mode, flags in (("dev", []), ("release", ["--release"])):
            exe, receipt = scratch / mode, scratch / f"{mode}.json"
            output([args.qq.resolve(), "build", source, "-t", TARGET, "--verify-output", "-g",
                    "--receipt", receipt, "-o", exe, *flags], env=build_vars)
            got = output([*runner, exe])
            assert got == expected, (mode, "x64 output disagrees with oracle")
            assert json.loads(receipt.read_text(encoding="utf-8"))["backend_verified"], mode
            if flags:
                check_shape(output([args.objdump, "-d", "-M", "intel", exe]))
    print(f"PASS x64 integer extensions ({len(expected.splitlines())} outputs per execution mode)")


if __name__ == "__main__":
    main()
