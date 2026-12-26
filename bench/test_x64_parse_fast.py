#!/usr/bin/env python3
"""Check direct x86-64 inlining for strict decimal parser calls."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_COMPILER = ROOT / "bin" / "qq"
SOURCE = r'''
import std/io
import std/os
import std/str

sum_u(s str, n uint) uint:
 total uint = 0
 for i..n: total += str.parse_u64_strict(s) !_: 0
 total

sum_i(s str, n uint) int:
 total int = 0
 for i..n: total += str.parse_i64_strict(s) !_: 0
 total

main() int uses io alloc:
 u = sum_u(os.argv(1), 1000)
 i = sum_i(os.argv(2), 1000)
 bad = str.parse_u64_strict(os.argv(3)) !_: 7
 io.println(f"u={u} i={i} bad={bad}")
 0
'''
EXPECTED = "u=12345678000 i=-123000 bad=7\n"


def run(command: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, env=env, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=DEFAULT_COMPILER)
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    if not compiler.is_file():
        raise SystemExit(f"compiler not found: {compiler}")
    if shutil.which("objdump") is None:
        raise SystemExit("objdump is required for the x86-64 code-shape check")
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq-x64-parse-") as temp:
        td = Path(temp)
        source = td / "parse_fast.qq"
        executable = td / "parse_fast"
        receipt = td / "parse_fast_receipt.json"
        source.write_text(SOURCE, encoding="utf-8")
        run(
            [
                str(compiler),
                "build",
                "--release",
                "-g",
                "-O3",
                "-t",
                "x86_64-linux",
                "--verify-output",
                "--receipt",
                str(receipt),
                "-o",
                str(executable),
                str(source),
            ],
            env,
        )
        actual = run([str(executable), "12345678", "-123", "1_23"], env).stdout
        if actual != EXPECTED:
            raise AssertionError(f"output mismatch: got {actual!r}, expected {EXPECTED!r}")
        proof = json.loads(receipt.read_text(encoding="utf-8"))
        if not proof.get("backend_verified"):
            raise AssertionError("direct output was not verified")
        for symbol, helper in (("sum_u", "parse_u64_strict"), ("sum_i", "parse_i64_strict")):
            assembly = run(
                ["objdump", "-d", "-C", f"--disassemble={symbol}", str(executable)], env
            ).stdout
            if not re.search(r"\bimul\s+\$0xa01", assembly):
                raise AssertionError(f"{symbol} lacks the 4..8 digit SWAR path")
            if not re.search(rf"\b{helper}\b", assembly):
                raise AssertionError(f"{symbol} lacks the checked fallback")
        print("PASS strict decimal output, fallback behavior, and direct x86-64 SWAR shape")


if __name__ == "__main__":
    main()
