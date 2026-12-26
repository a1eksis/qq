#!/usr/bin/env python3
"""Check x86-64 reuse of a checked read on the fallthrough into a loop body."""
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
shift(a []uint, in_j, lo, key uint) uint:
 j = in_j
 while j > lo && a[j-1] > key:
  a[j] = a[j-1]
  j--
 j

reindex(a const []uint, j, delta uint) uint:
 if a[j-1] > 0: return a[j+delta-1]
 0

rewrite(a []uint, j, value uint) uint:
 old = a[j-1]
 if old > 0: a[j-1] = value
 old * 2 + a[j-1]

join(a const []uint, j uint, take bool) uint:
 old = 0
 if take: old = a[j-1]
 old + a[j-1]

main() uses io:
 a uint[4] = [1, 3, 7, 99]
 j = 3
 lo = 0
 key = 2
 if args_len() > 1:
  mode = arg(1)
  if mode == "src": j = 5
  if mode == "dst": j = 4
  if mode == "skip" { j = 4; key = 99 }
  if mode == "guard" { j = 5; lo = 5 }
  if mode == "zero": j = 0
  if mode == "index" { print_u(reindex(a[..], 4, 1)); return }
  if mode == "join" { print_u(join(a[..], 0, false)); return }
 print_u(shift(a[..], j, lo, key))
 for i..4: print_u(a[i])
 print_u(reindex(a[..], 1, 2))
 print_u(join(a[..], 3, false))
 print_u(rewrite(a[..], 2, 19))
"""
VALUES = {
    "": b"1\n1\n3\n3\n7\n3\n3\n25\n",
    "skip": b"4\n1\n3\n7\n99\n7\n7\n25\n",
    "guard": b"5\n1\n3\n7\n99\n7\n7\n25\n",
    "zero": b"0\n1\n3\n7\n99\n7\n7\n25\n",
}


def check_shape(exe, objdump):
    asm = subprocess.check_output([objdump, "-d", "-M", "intel", exe], text=True)
    first = asm.split("Disassembly of section .text:", 1)[1]
    ret = re.search(r"\bret[q]?\b", first)
    assert ret, first[:900]
    body = first[:ret.start()]
    reads = re.findall(r"\bmov\s+r\w+,\s*(?:qword ptr\s*)?\[[^\]\n]*-\s*(?:0x)?8\]", body, re.I)
    checks = re.findall(r"\b(?:jae|jnb)\s+[^\n]+", body)
    assert len(reads) == 1, f"expected one offset indexed read, found {len(reads)}\n{body}"
    assert len(checks) == 2, f"expected the source and destination checks\n{body}"


def verify(qq, stage0, source, target_dir, runner, objdump):
    for compiler in (stage0, qq):
        result = subprocess.check_output([compiler, "run", "-t", "interp", source], timeout=20)
        assert result == VALUES[""], (compiler, result)
    for release in (False, True):
        mode = "release" if release else "dev"
        exe = target_dir / mode
        receipt = exe.with_suffix(".json")
        subprocess.run([qq, "build", *(["--release"] if release else []), "-t", TARGET,
                        "--verify-output", "--receipt", receipt, "-o", exe, source], check=True, timeout=30)
        attestation = json.loads(receipt.read_text())
        assert (attestation["target"], attestation["release"], attestation["backend_verified"],
                attestation["artifact_sha256"]) == (TARGET, release, True, sha256(exe.read_bytes()).hexdigest())
        for arg, expected in VALUES.items():
            result = subprocess.run([*runner, exe, *([arg] if arg else [])], capture_output=True, timeout=10)
            assert (result.returncode, result.stdout, result.stderr) == (0, expected, b""), (mode, arg, result)
        for arg in ("src", "dst", "index", "join"):
            result = subprocess.run([*runner, exe, arg], capture_output=True, timeout=10)
            assert (result.returncode, result.stdout, result.stderr) == (1, b"", b"qq trap 0x05\n"), (mode, arg, result)
        if release:
            check_shape(exe, objdump)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--objdump", default=_objdump_cmd())
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    assert runner is not None, "requires a direct Linux runner"
    with TemporaryDirectory(prefix="qq-x64-checked-index-") as work:
        out = Path(work)
        source = out / "shift.qq"
        source.write_text(SOURCE)
        verify(args.qq.resolve(), args.stage0.resolve(), source, out, runner, args.objdump)
    print("PASS x86-64 indexed read reuse, invalidation and retained traps")


if __name__ == "__main__":
    main()
