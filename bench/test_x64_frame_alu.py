#!/usr/bin/env python3
"""Check direct x86-64 arithmetic with one frame operand."""
import argparse
import json
import operator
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
CASES = (
    ("add_frame_left", "frame + acc", operator.add, True),
    ("add_frame_right", "acc + frame", operator.add, False),
    ("sub_frame_right", "acc - frame", operator.sub, False),
    ("sub_frame_left", "frame - acc", operator.sub, True),
    ("and_frame_left", "frame & acc", operator.and_, True),
    ("or_frame_right", "acc | frame", operator.or_, False),
    ("xor_frame_left", "frame ^ acc", operator.xor, True),
)
POINTS = (
    (0, 0, 0),
    (0, MASK, 7),
    (MASK, 0x8000000000000000, 10),
    (0x7fffffffffffffff, MASK, 11),
    (0xfedcba9876543210, 0xdeadbeeff00dcafe, 29),
)


def fixture():
    functions = ["""\
bump(p *uint):
 *p += 1

step(p *uint) uint:
 *p += 3
 *p

call_operand(seed, start, n uint) uint:
 frame = seed
 acc = start
 for i..n:
  acc = step(&frame) + acc
  acc ^= i
 acc ^ frame

sub_distinct_destination(seed, start, n uint) uint:
 frame = seed
 bump(&frame)
 acc = start
 checksum = 0
 for i..n:
  delta = frame - acc
  checksum ^= delta
  acc += i
  checksum += delta
 checksum ^ acc ^ frame
"""]
    statements = ["main() uses io:"]
    expected = []
    for name, expr, op, left in CASES:
        functions.append(f"""\
{name}(seed, start, n uint) uint:
 frame = seed
 bump(&frame)
 acc = start
 for i..n:
  acc = {expr}
  acc ^= i
 acc ^ frame
""")
        for seed, start, rounds in POINTS:
            statements.append(f" print_u({name}({seed}, {start}, {rounds}))")
            frame, acc = (seed + 1) & MASK, start
            for i in range(rounds):
                acc = (op(frame, acc) if left else op(acc, frame)) & MASK
                acc ^= i
            expected.append(acc ^ frame)
    for seed, start, rounds in POINTS:
        statements.append(f" print_u(call_operand({seed}, {start}, {rounds}))")
        frame, acc = seed, start
        for i in range(rounds):
            frame = (frame + 3) & MASK
            acc = ((frame + acc) & MASK) ^ i
        expected.append(acc ^ frame)
    for seed, start, rounds in POINTS:
        statements.append(f" print_u(sub_distinct_destination({seed}, {start}, {rounds}))")
        frame, acc, checksum = (seed + 1) & MASK, start, 0
        for i in range(rounds):
            delta = (frame - acc) & MASK
            checksum = ((checksum ^ delta) + delta) & MASK
            acc = (acc + i) & MASK
        expected.append(checksum ^ acc ^ frame)
    return "\n".join(functions + statements) + "\n", "".join(f"{value}\n" for value in expected)


def output(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=45)
    assert result.returncode == 0, (argv, result.stdout, result.stderr)
    return result.stdout


def check_shape(asm):
    for name, op in (("add_frame_left", "add"), ("sub_frame_right", "sub")):
        body = asm.split(f"<{name}>:\n", 1)[1].split("\n\n", 1)[0]
        direct = rf"\b{op}\s+(?!rax\b)r[a-z0-9]+\s*,\s*(?:rax\b|(?:qword ptr )?\[(?:rbp|rsp)\b)"
        assert re.search(direct, body, re.IGNORECASE), f"{name} still uses an accumulator temporary"
    body = asm.split("<sub_distinct_destination>:\n", 1)[1].split("\n\n", 1)[0]
    reg = r"(?!rax\b|rsp\b)r[a-z0-9]+"
    assert re.search(rf"\bsub\s+{reg}\s*,\s*{reg}\b", body, re.IGNORECASE), body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--objdump", default=_objdump_cmd())
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        raise SystemExit("a native x86-64 Linux or Blink runner is required")
    compiler = str(args.qq.resolve())
    source, expected = fixture()
    os.environ["QQ_STD"] = str(ROOT / "std")
    with tempfile.TemporaryDirectory(prefix="qq-x64-frame-alu-") as directory:
        td = Path(directory)
        src = td / "frame_alu.qq"
        src.write_text(source, encoding="utf-8")
        for mode, flags in (("dev", []), ("release", ["--release"])):
            for symbols in (False, True):
                exe, receipt = td / mode, td / f"{mode}.json"
                debug = ["-g"] if symbols else []
                output([compiler, "build", str(src), "-t", TARGET, "--verify-output",
                        "--receipt", str(receipt), "-o", str(exe), *flags, *debug])
                assert json.loads(receipt.read_text(encoding="utf-8"))["backend_verified"], (mode, symbols)
                assert output([*runner, str(exe)]) == expected, (mode, symbols)
                if symbols:
                    check_shape(output([args.objdump, "-d", "-M", "intel", str(exe)]))
    print("PASS direct x86-64 arithmetic with a frame operand in dev and release")


if __name__ == "__main__":
    main()
