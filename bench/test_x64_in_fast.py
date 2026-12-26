#!/usr/bin/env python3
"""Check direct x86-64 register compares for constant integer membership."""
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

check_u(x uint) bool: x in 1,3,5,7
check_i(x int) bool: x in -3,0,7
check_mixed(x uint) bool: x in 1 as byte,3 as byte
mut seen uint = 0
mark(x uint) uint uses state:
 seen = seen * 10 + x
 x
check_dynamic(x uint) bool uses state: x in mark(1),3

main() int uses io alloc state:
 io.println(f"{check_u(3)} {check_u(2)} {check_i(-3)} {check_i(5)}")
 io.println(f"mixed={check_mixed(3)} dynamic={check_dynamic(3)} seen={seen}")
 0
'''
EXPECTED = "true false true false\nmixed=true dynamic=true seen=1\n"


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
    with tempfile.TemporaryDirectory(prefix="qq-x64-in-") as temp:
        td = Path(temp)
        source = td / "in_fast.qq"
        executable = td / "in_fast"
        receipt = td / "in_fast_receipt.json"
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
        actual = run([str(executable)], env).stdout
        if actual != EXPECTED:
            raise AssertionError(f"output mismatch: got {actual!r}, expected {EXPECTED!r}")
        proof = json.loads(receipt.read_text(encoding="utf-8"))
        if not proof.get("backend_verified"):
            raise AssertionError("direct output was not verified")
        assembly = run(
            ["objdump", "-d", "-C", "--disassemble=check_u", str(executable)], env
        ).stdout
        if not re.search(r"\bmov\s+%rdi,%rax", assembly):
            raise AssertionError("constant membership did not retain the scrutinee in RAX")
        if not re.search(r"\bcmp\s+\$0x1,%rax", assembly):
            raise AssertionError("constant membership did not use an immediate compare")
        if re.search(r"\bcmp\s+%rcx,-0x", assembly):
            raise AssertionError("constant membership still reloads the scrutinee from the stack")
        print("PASS constant membership output, effectful fallback, verification, and RAX compare shape")


if __name__ == "__main__":
    main()
