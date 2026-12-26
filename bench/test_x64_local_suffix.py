#!/usr/bin/env python3
"""Check x86-64 byte suffix lowering with the original unsigned bounds check."""

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-linux"
SOURCE = """import std/io
import std/str

probe(s str, i uint) uint:
 tail=s[i..]
 if tail.len==0: return 0
 (tail[0] as uint)+256*tail.len

source(order *uint) str:
 *order=1
 "abc"

next(order *uint) uint:
 *order=*order*10+2
 1

snapshot() uint:
 order=0
 tail=source(&order)[next(&order)..]
 (tail[0] as uint)+256*tail.len+order*1024

main() int uses io alloc:
 if args_len()!=3: return 2
 i=str.parse_u64_strict(arg(1)) !_: return 2
 n=probe(arg(2),i)
 fallback=snapshot()
 io.println(f"{n}:{fallback}")
 0
"""


def run(command, **kwargs):
    return subprocess.run(command, capture_output=True, text=True, timeout=30, **kwargs)


def build(compiler, source, output, *flags):
    verify = "--verify-output" in flags
    receipt = output.with_suffix(".json")
    receipt_args = ["--receipt", receipt] if verify else []
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    result = run([compiler, "build", *flags, *receipt_args, "-o", output, source], env=env)
    assert result.returncode == 0, result.stderr
    if verify:
        assert json.loads(receipt.read_text())["backend_verified"]


def shape(dump, exe):
    args = ["-d", "--no-show-raw-insn"]
    args += ["--x86-asm-syntax=intel"] if "llvm" in Path(dump).name else ["-Mintel"]
    result = run([dump, *args, exe])
    assert result.returncode == 0, result.stderr
    # The release image has no symbols and emits probe before the other functions.
    code = re.findall(r"(?m)^\s*[0-9a-f]+:\s*([a-z][a-z0-9.]*)\s*([^\n]*)", result.stdout.lower())
    assert code, result.stdout
    first = code[:next(i for i, (op, _) in enumerate(code) if op in ("ret", "retq"))]
    guard = next(i for i, (op, _) in enumerate(first) if op == "ja")
    assert first[guard - 1][0] == "cmp", first
    ptr = next(i for i in range(guard + 1, len(first)) if first[i][0] == "lea")
    assert all("[rbp" not in operands and "[rsp" not in operands
               for _, operands in first[:ptr]), first[:ptr]
    assert "+" in first[ptr][1] and "[rbp" not in first[ptr][1], first[ptr]


def check_values(runner, exe):
    for text in ("", "a", "abc", "zéλ", "0123456789abcdefX"):
        data = text.encode()
        for lo in range(len(data) + 1):
            value = 256 * (len(data) - lo) + data[lo] if lo < len(data) else 0
            result = run([*runner, exe, str(lo), text])
            assert (result.returncode, result.stdout, result.stderr) == (0, f"{value}:12898\n", ""), result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--stage0", type=Path)
    parser.add_argument("--objdump", default="objdump")
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        print("SKIP x86-64 Linux executable runner unavailable")
        return
    dump = shutil.which(args.objdump)
    if dump is None:
        raise SystemExit(f"{args.objdump} is required for the x86-64 suffix check")
    with tempfile.TemporaryDirectory(prefix="qq-x64-local-suffix-") as temp:
        td = Path(temp)
        source = td / "suffix.qq"
        source.write_text(SOURCE)
        exe, debug = td / "suffix", td / "suffix-debug"
        flags = ["-t", TARGET, "--release", "--verify-output"]
        build(args.qq.resolve(), source, exe, *flags)
        build(args.qq.resolve(), source, debug, *flags, "-g")
        for binary in (exe, debug):
            check_values(runner, binary)
        for lo in (4, 18446744073709551615):
            plain = run([*runner, exe, str(lo), "abc"])
            assert (plain.returncode, plain.stdout, plain.stderr) == (1, "", "qq trap 0x05\n"), plain
            with_frames = run([*runner, debug, str(lo), "abc"])
            assert (with_frames.returncode, with_frames.stdout) == (1, ""), with_frames
            assert f"lo {lo} > hi 3\n" in with_frames.stderr and "in probe (suffix.qq:5)" in with_frames.stderr
        if args.stage0 is not None:
            native = td / "suffix-stage0"
            build(args.stage0.resolve(), source, native, "-t", "native", "--release")
            check_values([], native)
        shape(dump, exe)
        print("PASS x86-64 register suffix, unsigned bounds, and effectful fallback")


if __name__ == "__main__":
    main()
