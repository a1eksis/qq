#!/usr/bin/env python3
"""Check x86-64 forwarding-call inlining with verified output and side effects."""
from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = r'''
import std/io
mut calls uint = 0

leaf(x uint) uint: x * 3 + 7
forward(x uint) uint: leaf(x)
touch(v bool) bool uses state:
 calls++
 v
forward_bool(v bool) bool uses state:
 touch(v)

main() int uses io alloc state:
 total = 0
 for i..200000: total += forward(i)
 a = false && forward_bool(true)
 b = true && forward_bool(false)
 c = true || forward_bool(true)
 d = false || forward_bool(true)
 io.println(f"sum={total} calls={calls} bools={a}{b}{c}{d}")
 0
'''
EXPECTED = b"sum=60001100000 calls=2 bools=falsefalsetruetrue\n"
ADDRESS_SOURCE = r'''
import std/io
get(p *uint) uint uses mem: *p
forward(x uint) uint uses mem: get(&x)
main() int uses io alloc mem:
 x = 7
 got = forward(x)
 io.println(f"got={got} x={x}")
 0
'''
ADDRESS_EXPECTED = b"got=7 x=7\n"


def run(args: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        raise AssertionError(f"command failed ({result.returncode}): {args}\n{result.stdout}{result.stderr}")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
        print("SKIP x86-64 Linux only")
        return 0
    qq = args.qq.resolve()
    env = os.environ.copy()
    env["QQ_STD"] = str(ROOT / "std")
    with tempfile.TemporaryDirectory(prefix="qq_x64_forward_") as temp:
        out = Path(temp)
        src, exe, receipt = out / "forward.qq", out / "forward", out / "receipt.json"
        src.write_text(SOURCE)
        run([str(qq), "build", "--release", "-g", "-O3", "--verify-output", "-t", "x86_64-linux",
             "--receipt", str(receipt), "-o", str(exe), str(src)], env=env)
        output = subprocess.check_output([exe], env=env)
        if output != EXPECTED:
            raise AssertionError((output, EXPECTED))
        proof = json.loads(receipt.read_text())
        if not proof["backend_verified"]:
            raise AssertionError("direct output was not verified")
        assembly = run(["objdump", "-d", "-C", "--disassemble=main", str(exe)]).stdout
        if "call" in assembly and "<forward>" in assembly:
            raise AssertionError("forwarding wrapper call remains in main")
        print(f"PASS verified={proof['verified_functions']} functions/{proof['verified_instructions']} instructions")
        addr_src, addr_exe, addr_receipt = out / "address.qq", out / "address", out / "address_receipt.json"
        addr_src.write_text(ADDRESS_SOURCE)
        run([str(qq), "build", "--release", "-g", "-O3", "--verify-output", "-t", "x86_64-linux",
             "--receipt", str(addr_receipt), "-o", str(addr_exe), str(addr_src)], env=env)
        addr_output = subprocess.check_output([addr_exe], env=env)
        if addr_output != ADDRESS_EXPECTED:
            raise AssertionError((addr_output, ADDRESS_EXPECTED))
        if not json.loads(addr_receipt.read_text())["backend_verified"]:
            raise AssertionError("address-taking wrapper output was not verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
