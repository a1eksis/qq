#!/usr/bin/env python3
"""Check fixed literal iteration, eager evaluation and checked body accesses."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from direct_host import direct_runner
from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-linux"
MASK = (1 << 64) - 1
SOURCE = """mut trace uint = 0

mark(x uint) uint uses state:
 trace = 31*trace + x
 x

walk(seed uint) uint uses state:
 step = seed
 out = 0 as uint
 for item in [mark(step),mark(step+1),mark(step+2),mark(step+3)]:
  step += 10
  if (item & 1) == 0: continue
  out = 17*out + item
  if (item & 4) != 0: break
 out + step

checked(values const []uint, j uint) uint:
 total = 0 as uint
 for k in [0 as uint,1,j]:
  total += values[k]
 total

indexed(n uint) uint:
 total = 0 as uint
 for i, value in [n,n+1,n+2,n+3] if (i & 1) == 0:
  total += (i+1)*value
 total

nested(n uint) uint:
 total = 0 as uint
 for item in [n,n+1,n+2,n+3]:
  delta = if (item & 1) == 0:
   out = 0 as uint
   for scale in [1 as uint,2,3,4]:
    out += item*scale
   out
  else: item
  total += delta
 total

main() uses io state:
 values uint[3] = [11,13,17]
 if args_len() > 1 { print_u(checked(values[..],4)); return }
 print_u(checked(values[..],2))
 print_u(indexed(19))
 print_u(nested(19))
"""


def fixture():
    lines, expected = [SOURCE], [41, 82, 460]
    for seed in (0, 1, 3, 4, 15, 918273, MASK - 2, MASK):
        lines += [" trace = 0\n", f" print_u(walk({seed}))\n", " print_u(trace)\n"]
        items = [(seed + j) & MASK for j in range(4)]
        trace = 0
        for item in items:
            trace = (31 * trace + item) & MASK
        out, step = 0, seed
        for item in items:
            step += 10
            if item & 1:
                out = 17 * out + item
                if item & 4:
                    break
        expected += [(out + step) & MASK, trace]
    return "".join(lines), "".join(f"{value}\n" for value in expected)


def run(argv, **kwargs):
    return subprocess.run(argv, capture_output=True, text=True, timeout=60, **kwargs)


def output(argv, **kwargs):
    result = run(argv, **kwargs)
    assert (result.returncode, result.stderr) == (0, ""), (argv, result)
    return result.stdout


def has_backedge(assembly, name):
    body = assembly.split(f"<{name}>:\n", 1)[1].split("\n\n", 1)[0]
    targets = re.findall(r"(?m)^\s*([0-9a-f]+):[^\n]*\s+j[a-z]+\s+(?:0x)?([0-9a-f]+)\b", body)
    return any(int(dst, 16) < int(src, 16) for src, dst in targets)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--objdump", default=_objdump_cmd())
    args = parser.parse_args()
    qq = args.qq.resolve()
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        parser.error("requires a native x86-64 Linux or Blink runner")
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"))
    program, expected = fixture()
    with tempfile.TemporaryDirectory(prefix="qq-x64-lit-iter-") as temp:
        source, exe, receipt = (Path(temp) / name for name in ("literal.qq", "program", "build.json"))
        source.write_text(program, encoding="utf-8")
        for compiler in (args.stage0.resolve(), qq):
            assert output([compiler, "run", "-t", "interp", source], env=settings) == expected
        for flags in ([], ["--release"]):
            output([qq, "build", "-t", TARGET, "--verify-output", "-g", "--receipt", receipt,
                    "-o", exe, *flags, source], env=settings)
            assert json.loads(receipt.read_text(encoding="utf-8"))["backend_verified"]
            assert output([*runner, exe]) == expected
            trap = run([*runner, exe, "trap"])
            assert (trap.returncode, trap.stdout) == (1, ""), trap
            assert "index 4 >= len 3" in trap.stderr and "in checked (literal.qq:20)" in trap.stderr, trap
        asm = output([args.objdump, "-d", "-M", "intel", exe])
        assert not has_backedge(asm, "walk"), "walk retains the literal iterator backedge"
        assert not has_backedge(asm, "checked"), "checked retains the literal iterator backedge"
        assert has_backedge(asm, "indexed"), "indexed filter lost its fallback"
        assert has_backedge(asm, "nested"), "nested expression loop lost its fallback"
    print("PASS x86-64 literal snapshot, break, continue and checked body accesses")


if __name__ == "__main__":
    main()
