#!/usr/bin/env python3
"""Check direct integer pairs against Python and preserve evaluation order."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from direct_host import direct_runner
from validate_bins import _objdump_cmd


ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1
SEEDS = (0, 1, 2, 101, (1 << 32) - 1, 1 << 32, 1 << 63, MASK)
SOURCE = r'''import std/io
import std/os

struct Pair: first, second uint

quot_rem(a, b uint) (uint, uint): (a / b, a % b)
rem_quot(a, b uint) (uint, uint): (a % b, a / b)
wide_hi_lo(a, b uint) (uint, uint): (umulh(a,b), b*a)
wide_lo_hi(a, b uint) (uint, uint): (a*b, umulh(b,a))
named_pair(a, b uint) Pair:
 Pair{
  second=a % b
  first=a / b
 }

step(p *uint) uint:
 *p += 1
 *p

stack_pair(a, b uint) (uint, uint):
 x = a; y = b - 1
 _ = step(&x); _ = step(&y)
 (x / y, x % y)

effect_pair(a, b uint) (uint, uint):
 x = a
 (step(&x) / b, step(&x) % b)

other_divisor(a, b uint) (uint, uint): (a / b, a % (b ^ 2))

unpacked(a, b uint) uint:
 r, q = (a % b, a / b)
 (q ^ b) + r

main() uses alloc io:
 if os.argv(1) == "zero":
  q, r = quot_rem(17, 0)
  io.println(f"{q}:{r}")
  return
 if os.argv(1) == "named-zero":
  p = named_pair(17, 0)
  io.println(f"{p.first}:{p.second}")
  return
 seeds uint[8] = [0, 1, 2, 101, 0xffffffff, 0x100000000, 0x8000000000000000, 0xffffffffffffffff]
 for i..seeds.len:
  for j..seeds.len:
   a = seeds[i]; b = if seeds[j] == 0: 1 else: seeds[j]
   q, r = quot_rem(a, b); rr, qq = rem_quot(a, b)
   hi, lo = wide_hi_lo(a, b); l, h = wide_lo_hi(a, b)
   p = named_pair(a, b); sq, sr = stack_pair(a, b); eq, er = effect_pair(a, b)
   c = if b == 2: 1 else: b
   oq, or_ = other_divisor(a, c)
   u = unpacked(a, b)
   io.println(f"{q}:{r}:{rr}:{qq}:{hi}:{lo}:{l}:{h}:{p.first}:{p.second}:{sq}:{sr}:{eq}:{er}:{oq}:{or_}:{u}")
'''


def expected_output() -> str:
    rows = []
    for a in SEEDS:
        for b0 in SEEDS:
            b = b0 or 1
            q, r = divmod(a, b)
            h, l = divmod(a * b, 1 << 64)
            sq, sr = divmod((a + 1) & MASK, b)
            eq = ((a + 1) & MASK) // b
            er = ((a + 2) & MASK) % b
            c = 1 if b == 2 else b
            fields = (q, r, r, q, h, l, l, h, q, r, sq, sr, eq, er, a // c, a % (c ^ 2), ((q ^ b) + r) & MASK)
            rows.append(":".join(map(str, fields)))
    return "\n".join(rows) + "\n"


def run(command):
    return subprocess.run(command, cwd=ROOT, env=dict(os.environ, QQ_STD=str(ROOT / "std")),
                          capture_output=True, text=True, timeout=60)


def output(command):
    result = run(command)
    assert result.returncode == 0, (command, result.stdout, result.stderr)
    return result.stdout


def check_shape(target, binary):
    div_counts = {"quot_rem": 1, "rem_quot": 1, "named_pair": 1, "stack_pair": 1, "unpacked": 1,
                  "effect_pair": 2, "other_divisor": 2}
    if target == "x86_64-linux":
        tool = _objdump_cmd()
        operations = {"divq?": div_counts, "i?mulq?": {"wide_hi_lo": 1, "wide_lo_hi": 1}}
    else:
        tool = shutil.which("aarch64-linux-gnu-objdump") or _objdump_cmd()
        operations = {"udiv": div_counts, "msub": dict.fromkeys(div_counts, 1)}
    select = "--disassemble-symbols" if Path(tool).name.startswith("llvm-objdump") else "--disassemble"
    for operation, counts in operations.items():
        for symbol, count in counts.items():
            asm = output([tool, "-d", f"{select}={symbol}", str(binary)])
            assert f"<{symbol}>:" in asm, (symbol, asm)
            assert len(re.findall(rf"\b{operation}\s", asm)) == count, (target, symbol, asm)


def check_target(qq, target, source, expected):
    runner = direct_runner(target, ROOT)
    assert runner is not None, f"no runner for {target}"
    for mode, flags in (("dev", []), ("release", ["--release"])):
        binary = source.parent / f"{target}-{mode}"
        output([qq, "build", "--verify-output", "-g", *flags, "-t", target, "-o", str(binary), str(source)])
        command = [*runner, str(binary)]
        assert output(command) == expected, (target, mode)
        for arg, symbol, fragment in (("zero", "quot_rem", "quot_rem(a, b uint)"),
                                      ("named-zero", "named_pair", "second=a % b")):
            line = next(i for i, text in enumerate(SOURCE.splitlines(), 1) if fragment in text)
            trap = run([*command, arg])
            assert trap.returncode > 0 and not trap.stdout and "0x10 (div0)" in trap.stderr, trap
            assert f"in {symbol} (pairs.qq:{line})" in trap.stderr, trap
    check_shape(target, binary)
    print(f"PASS verified {target} paired arithmetic, operand order, and divide-by-zero traps")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    targets = ("x86_64-linux", "aarch64-linux")
    parser.add_argument("--target", choices=targets, action="append")
    args = parser.parse_args()
    qq = str(args.qq.resolve())
    expected = expected_output()
    with tempfile.TemporaryDirectory(prefix="qq_arith_pairs_") as temp:
        source = Path(temp) / "pairs.qq"
        source.write_text(SOURCE, encoding="utf-8")
        for compiler in (qq, str(args.stage0.resolve())):
            found = output([compiler, "run", "-t", "interp", str(source)])
            assert found == expected, compiler
        for target in args.target or targets:
            check_target(qq, target, source, expected)


if __name__ == "__main__":
    main()
