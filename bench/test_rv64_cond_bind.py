#!/usr/bin/env python3
"""Check release RV64 conditional bindings and their fallback paths."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from direct_host import direct_runner
from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]
TARGET = "riscv64-linux"
SOURCE = """\
mut trace uint = 0
mut drops uint = 0
struct Marker: digit uint
Marker.close() uses state: drops = 10*drops + digit

enum Token: first, second
Token.close() uses state: drops = 10*drops + 7

mark(digit uint, present bool, value i16) ?i16 uses state:
 trace = 10*trace + digit
 if !present: return none
 value

choose(mode uint) i16 uses state:
 if v = mark(1, mode == 0, 0): return v
 elif v = mark(2, mode == 1, -257): return v
 37

owner(digit uint) ?Marker:
 if digit == 0: return none
 Marker{digit}

check_own(take bool) uses state panic:
 pending = owner(3)
 if take:
  if value = pending: drops = 10*drops + value.digit + 5
  else: trap()
 drops = 10*drops + 9

token(present bool) ?Token:
 if present: return Token.first
 none

check_far(index uint, present, take bool) uint uses state:
 data byte[4096]
 data[index] = 53
 pending = token(present)
 if take:
  if value = pending:
   assert(value == Token.first)
   drops = 10*drops + 5
  else: drops = 10*drops + 6
 drops = 10*drops + 9
 data[index] as uint

main() int uses io state panic:
 assert(choose(0) == 0 && trace == 1)
 trace = 0
 assert(choose(1) == -257 && trace == 12)
 trace = 0
 assert(choose(2) == 37 && trace == 12)
 trace = 0
 while v = mark(3, trace == 0, -7): assert(v == -7)
 assert(trace == 33)
 wide uint = 0xfedcba9876543210
 p ?*uint = &wide
 if ptr = p: assert(*ptr == 0xfedcba9876543210)
 else: trap()
 number ?f32 = -3.25
 if value = number: assert(value == -3.25)
 else: trap()
 if zero = 0 as i16: trap()
 elif signed = -27 as i16: assert(signed == -27)
 else: trap()
 check_own(true)
 assert(drops == 839)
 drops = 0
 check_own(false)
 assert(drops == 93)
 drops = 0
 assert(check_far(4000, true, true) == 53 && drops == 579)
 drops = 0
 assert(check_far(3900, true, false) == 53 && drops == 97)
 drops = 0
 assert(check_far(3800, false, true) == 53 && drops == 69)
 print_u(991)
 0
"""


def run(args, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=40, **kwargs)
    assert result.returncode == 0, (args, result.returncode, result.stdout, result.stderr)
    return result


def check_shape(exe):
    tool = shutil.which("riscv64-linux-gnu-objdump") or _objdump_cmd()
    asm = run([tool, "-d", "--no-show-raw-insn", exe]).stdout
    ops = re.findall(r"(?m)^\s*[0-9a-f]+:\s*([^\n]+)$", asm)
    loads = []
    for i, op in enumerate(ops[:-2]):
        if not re.fullmatch(r"lbu\s+t0,\s*(?:0x)?2\(a0\)", op.strip()):
            continue
        if not re.match(r"b(?:eqz|nez|eq|ne)\s+t0,", ops[i + 1].strip()):
            continue
        for payload in ops[i + 2:i + 7]:
            if re.fullmatch(r"lh\s+a0,\s*(?:0x)?0\(a0\)", payload.strip()):
                loads.append(i)
                break
    assert len(loads) >= 2, "if and elif must load the tag and signed payload without spilling the address"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        print("SKIP RV64 conditional bindings need Linux RV64 or qemu-riscv64")
        return
    child = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq_rv64_bind_") as path:
        folder = Path(path)
        source = folder / "bind.qq"
        source.write_text(SOURCE, encoding="utf-8")
        exe, receipt = folder / "bind", folder / "receipt.json"
        run([args.qq, "build", "--release", "-O3", "-t", TARGET, "--verify-output",
             "--receipt", receipt, "-o", exe, source], env=child)
        proof = json.loads(receipt.read_bytes())
        assert proof["backend_verified"] and proof["target"] == TARGET and proof["release"]
        assert proof["artifact_sha256"] == hashlib.sha256(exe.read_bytes()).hexdigest()
        behavior = run([*runner, exe])
        assert behavior.stdout == "991\n" and not behavior.stderr, behavior
        print("PASS verified RV64 conditional binding values and cleanup")
        check_shape(exe)
        print("PASS RV64 optional result address kept through if and elif")


if __name__ == "__main__":
    main()
