#!/usr/bin/env python3
"""Check the rotated x86-64 latch for single-step checked slice scans."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from direct_host import direct_runner
from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-linux"
SOURCE = """\
low(a const []uint, start, key uint) uint:
 i = start
 while a[i] < key: i++
 i

high(a const []uint, start, key uint) uint:
 i = start
 while key < a[i]: i--
 i

mutate(a []uint, start, key uint) uint:
 i = start
 while a[i] < key:
  a[i] += 11
  i++
 i

main() uses io:
 a uint[4] = [2, 3, 5, 8]
 if args_len() > 1:
  mode = arg(1)
  if mode == "first": print_u(low(a[..], 4, 5))
  elif mode == "end": print_u(low(a[..], 1, 9))
  elif mode == "wrap": print_u(high(a[..], 1, 1))
  else: print_u(low(a[..], 3, 8))
  return
 print_u(low(a[..], 0, 5))
 print_u(high(a[..], 3, 3))
 print_u(mutate(a[..], 1, 5))
 print_u(a[1])
"""
NORMAL = b"2\n1\n2\n14\n"
INSN = re.compile(r"^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2}\s+)*([a-z][a-z0-9]*)\s*(.*)$", re.I)


def target(operands):
    match = re.match(r"^((?:0x)?[0-9a-f]+)(?:\s|$)", operands)
    return int(match.group(1), 16) if match else -1


def check_shape(exe, objdump):
    asm = subprocess.check_output([objdump, "-d", "-M", "intel", exe], text=True)
    funcs, current = [], []
    for line in asm.split("Disassembly of section .text:", 1)[1].splitlines():
        match = INSN.match(line)
        if not match:
            continue
        addr, op, operands = match.groups()
        current.append((int(addr, 16), op, operands))
        if op in ("ret", "retq"):
            funcs.append(current)
            current = []
            if len(funcs) == 3:
                break
    assert len(funcs) == 3
    for fn, code in zip(("low", "high", "mutate"), funcs):
        edges = [
            op for addr, op, operands in code
            if op.startswith("j") and code[0][0] <= target(operands) < addr
        ]
        if fn == "mutate":
            assert edges == ["jmp"], (fn, edges, code)
        else:
            assert len(edges) == 1 and edges[0] in ("jb", "jc", "jnae"), (fn, edges, code)
            checks = [addr for addr, op, operands in code
                      if op in ("jae", "jnb", "jnc") and target(operands) > code[-1][0]]
            reads = [addr for addr, op, operands in code
                     if op in ("mov", "cmp") and re.search(r"\[[^]]*\*", operands)]
            assert len(checks) == len(reads) == 2 and checks[0] < reads[0] < checks[1] < reads[1], (fn, code)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--objdump", default=_objdump_cmd())
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    assert runner is not None, "requires a direct Linux runner"
    with TemporaryDirectory(prefix="qq-x64-index-loop-") as td:
        work = Path(td)
        source = work / "scan.qq"
        source.write_text(SOURCE)
        for compiler in (args.stage0, args.qq):
            out = subprocess.check_output([compiler, "run", "-t", "interp", source], timeout=20)
            assert out == NORMAL, (compiler, out)
        for release in (False, True):
            exe = work / "scan"
            receipt = work / "receipt.json"
            subprocess.run([args.qq, "build", *(["--release"] if release else []), "-t", TARGET,
                            "--verify-output", "--receipt", receipt, "-o", exe, source],
                           check=True, timeout=30)
            attestation = json.loads(receipt.read_text())
            assert (attestation["target"], attestation["release"], attestation["backend_verified"],
                    attestation["artifact_sha256"]) == (TARGET, release, True, sha256(exe.read_bytes()).hexdigest())
            for mode, status, stdout, stderr in (
                ("", 0, NORMAL, b""),
                ("equal", 0, b"3\n", b""),
                *((mode, 1, b"", b"qq trap 0x05\n") for mode in ("first", "end", "wrap")),
            ):
                result = subprocess.run([*runner, exe, *([mode] if mode else [])], capture_output=True, timeout=10)
                assert (result.returncode, result.stdout, result.stderr) == (status, stdout, stderr), (mode, result)
            if release:
                check_shape(exe, args.objdump)
    print("PASS x86-64 checked slice scan latches and wraparound trap")


if __name__ == "__main__":
    main()
