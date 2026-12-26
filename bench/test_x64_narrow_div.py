#!/usr/bin/env python3
"""Check unsigned narrow constant division and remainder on direct x86-64."""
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
VARIANTS = (
    ("byte", 8, (1, 3, 7, 10, 16, 31, 127, 129, 255)),
    ("u16", 16, (3, 7, 100, 257, 32767, 32768, 32769, 65521, 65535)),
    ("u32", 32, (3, 7, 100, 65537, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffb, 0xffffffff)),
)
CONTROLS = """\
import std/os

step(p *u32) u32:
 *p += 1
 *p

effect(seed u32) uint:
 n = seed
 q = step(&n) / 7
 r = step(&n) % 7
 ((q as uint) << 32) | ((r as uint) << 16) | ((n & 0xffff) as uint)

indexed(a u16) uint:
 table byte[7] = [13, 21, 34, 55, 89, 144, 233]
 table[a % 7] as uint

variable(a, b u32) uint: (a / b) as uint
signed(a i32) int: (a / 7) as int
wide(a uint) uint: a / 7
"""


def inputs(bits, divisor, rng):
    if bits == 8:
        return list(range(1 << bits))
    limit = (1 << bits) - 1
    points = {0, 1, limit - 1, limit, limit >> 1, (limit >> 1) + 1}
    last = limit // divisor
    for q in (0, 1, 2, last // 2, last - 1, last):
        points.update(q * divisor + offset for offset in (-1, 0, 1))
    points.update(rng.getrandbits(bits) for _ in range(17))
    return sorted(n for n in points if 0 <= n <= limit)


def fixture():
    funcs = [CONTROLS]
    lines = ['main() uses io:', ' if os.argv(1) == "zero" { print_u(variable(1, 0)); return }']
    want = []
    rng = Random(1375193)
    for ty, bits, divisors in VARIANTS:
        for d in divisors:
            pair = f"case_{bits}_{d}"
            funcs.append(f"{pair}(x {ty}) ({ty}, {ty}): (x / {d}, x % {d})")
            values = inputs(bits, d, rng)
            if bits == 8:
                lines.append(" for i..256:")
                arg = "i as byte"
            else:
                vals = ", ".join(map(str, values))
                seq = f"v_{bits}_{d}"
                lines += [f" {seq} {ty}[{len(values)}] = [{vals}]", f" for x in {seq}:"]
                arg = "x"
            lines += [f"  q, r = {pair}({arg})", "  print_u(q as uint); print_u(r as uint)"]
            for n in values:
                want.extend(divmod(n, d))
    for seed in [0, 5, 6, 7, 0xfffffffe, 0xffffffff]:
        lines.append(f" print_u(effect({seed}))")
        q = ((seed + 1) & 0xffffffff) // 7
        n = (seed + 2) & 0xffffffff
        want.append((q << 32) | ((n % 7) << 16) | (n & 0xffff))
    lines += [" print_u(indexed(65535))", " print_u(variable(397, 7))",
              " print_i(signed(-397))", " print_u(wide(0xffffffffffffffff))"]
    want += [21, 56, -56, 0xffffffffffffffff // 7]
    return "\n".join(funcs + lines) + "\n", "".join(f"{v}\n" for v in want)


def run(command, **kwargs):
    return subprocess.run(command, capture_output=True, text=True, timeout=45, **kwargs)


def success(command, **kwargs):
    proc = run(command, **kwargs)
    assert proc.returncode == 0, (command, proc.stdout, proc.stderr)
    return proc.stdout


def check_shape(asm):
    for fn in [f"case_{bits}_{d}" for _, bits, _ in VARIANTS for d in (3, 7)]:
        body = asm.split(f"<{fn}>:\n", 1)[1].split("\n\n", 1)[0]
        assert not re.search(r"\bdivq?\b", body), f"{fn} retains hardware division"
        for op in ("imul", "shr"):
            assert re.search(rf"\b{op}q?\b", body), f"{fn} missing {op}"
    for fn, op in (("variable", "div"), ("signed", "idiv")):
        body = asm.split(f"<{fn}>:\n", 1)[1].split("\n\n", 1)[0]
        assert re.search(rf"\b{op}q?\b", body), f"{fn} missing {op}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--objdump", default=_objdump_cmd())
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        raise SystemExit("a native x86-64 Linux or Blink runner is required")
    compiler = str(args.qq.resolve())
    program, expected = fixture()
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq-x64-narrow-div-") as temp:
        td = Path(temp)
        src = td / "narrow_div.qq"
        src.write_text(program, encoding="utf-8")
        for mode, flags in (("dev", []), ("release", ["--release"])):
            exe = td / mode
            receipt = td / f"{mode}.json"
            success([compiler, "build", str(src), "-t", TARGET, "--verify-output", "-g",
                     "--receipt", str(receipt), "-o", str(exe), *flags], env=settings)
            assert json.loads(receipt.read_text(encoding="utf-8"))["backend_verified"], mode
            found = success([*runner, str(exe)])
            actual, want = found.splitlines(), expected.splitlines()
            assert len(actual) == len(want), (mode, len(actual), len(want))
            for i, (value, oracle) in enumerate(zip(actual, want)):
                assert value == oracle, (mode, i, value, oracle)
            trap = run([*runner, str(exe), "zero"])
            assert trap.returncode == 1 and "qq trap 0x10 (div0)" in trap.stderr and "in variable" in trap.stderr, (mode, trap)
            check_shape(success([args.objdump, "-d", "-M", "intel", str(exe)]))
    print(f"PASS direct x86-64 narrow division in both profiles ({len(expected.splitlines())} oracle values each)")


if __name__ == "__main__":
    main()
