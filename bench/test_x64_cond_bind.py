#!/usr/bin/env python3
"""Check x86-64 conditional bindings across calls, branches and cleanup."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-linux"
SOURCE = """\
import std/io

mut trace uint = 0
mut drops uint = 0
struct Empty:
struct Parcel: data byte[96], number uint
struct Marker: digit uint
Marker.close() uses state: drops = 10*drops + digit

mark(digit uint, present bool, value i16) ?i16 uses state:
 trace = 10*trace + digit
 if !present: return none
 value

choose(first, second bool) i16 uses state:
 if v = mark(1, first, 0): return v
 elif v = mark(2, second, -257): return v
 37

unwrap(present bool) i16 uses state:
 v = mark(3, present, -19) else return -67
 v

step(n *uint) ?i16 uses mem state:
 *n += 1
 mark(*n, *n <= 3, ((*n as int)-2) as i16)

loop() uses mem state:
 n = 0
 hits = 0
 sum int = 0
 while v = step(&n):
  hits++
  if v == 0: continue
  sum += v as int
 assert(n == 4 && hits == 3 && sum == 0)

empty(present bool) ?Empty:
 if !present: return none
 Empty{}

parcel(present bool) ?Parcel:
 if !present: return none
 data byte[96]
 data[95] = 149
 Parcel{data number=41}

marker(digit uint) ?Marker:
 if digit == 0: return none
 Marker{digit}

branch_owner(take bool) uses state panic:
 pending = marker(3)
 if take:
  if owned = pending:
   assert(owned.digit == 3)
   drops = 10*drops + 8
  else: trap()
 drops = 10*drops + 9

elif_owner() uses state panic:
 pending = marker(4)
 if absent = marker(0): trap()
 elif owned = pending:
  assert(owned.digit == 4)
  drops = 10*drops + 8
 else: trap()
 drops = 10*drops + 9

loop_owner() uses state:
 pending = marker(5)
 while owned = pending:
  assert(owned.digit == 5)
  drops = 10*drops + 8
  pending = marker(0)
 drops = 10*drops + 9

main() int uses io alloc mem state panic:
 assert(choose(true, true) == 0 && trace == 1)
 trace = 0
 assert(choose(false, true) == -257 && trace == 12)
 trace = 0
 assert(choose(false, false) == 37 && trace == 12)
 trace = 0
 assert(unwrap(true) == -19 && unwrap(false) == -67 && trace == 33)
 trace = 0
 loop()
 assert(trace == 1234)
 if zero = 0 as i16: trap()
 elif signed = -27 as i16: assert(signed == -27)
 else: trap()
 if no = empty(false): trap()
 elif yes = empty(true): assert(yes == Empty{})
 else: trap()
 if packet = parcel(true): assert(packet.data[95] == 149 && packet.number == 41)
 else: trap()
 branch_owner(true)
 assert(drops == 839)
 drops = 0
 branch_owner(false)
 assert(drops == 93)
 drops = 0
 elif_owner()
 assert(drops == 849)
 drops = 0
 loop_owner()
 assert(drops == 859)
 io.println("bindings ok")
 0
"""


def run(args, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=30, **kwargs)
    if result.returncode:
        raise AssertionError(f"{args!r} exited with {result.returncode}\n{result.stdout}{result.stderr}")
    return result.stdout


def check_call_instructions(exe):
    spills = []
    for caller, callee, expected in (("choose", "mark", 2), ("unwrap", "mark", 1), ("loop", "step", 1)):
        asm = run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", f"--disassemble={caller}", exe])
        ops = re.findall(r"^ +[0-9a-f]+:\s+(.+)$", asm, re.MULTILINE)
        calls = [i for i, op in enumerate(ops) if re.match(r"call\s+.*<" + callee + r">$", op)]
        assert len(calls) == expected, (caller, callee, expected, asm)
        for call in calls:
            window = []
            for op in ops[call + 1:]:
                window.append(op)
                if re.match(r"j(?!mp)\w+\s", op):
                    break
            assert any("BYTE PTR [rax+0x2]" in op for op in window), (caller, window)
            if any(re.match(r"mov\s+QWORD PTR \[(?:rbp|rsp)[^]]*\],rax$", op) for op in window):
                spills.append((caller, window))
    assert not spills, ("optional-result address spills", spills)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        print("SKIP conditional bindings require an x86-64 Linux runner")
        return
    child = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq_cond_bind_") as temp:
        folder = Path(temp)
        source = folder / "bind.qq"
        source.write_text(SOURCE, encoding="utf-8")
        exe, receipt = folder / "bind", folder / "receipt.json"
        for name, flags in (("dev", []), ("release", ["--release", "-O3"]),
                            ("symbols", ["--release", "-O3", "-g"])):
            run([args.qq.resolve(), "build", "-t", TARGET, *flags, "--verify-output", "--receipt",
                 receipt, "-o", exe, source], cwd=ROOT, env=child)
            proof = json.loads(receipt.read_text())
            assert proof["backend_verified"], proof
            assert run([*runner, exe], cwd=ROOT) == "bindings ok\n", name
            print(f"PASS {name} conditional binding behavior and verified output", flush=True)
            if name == "symbols":
                check_call_instructions(exe)
        print("PASS x86-64 optional binding leaves the result address in a register")


if __name__ == "__main__":
    main()
