#!/usr/bin/env python3
"""Check AArch64 bounds facts across recomputed slice indices."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from direct_host import direct_runner
from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-linux"
SOURCE = """same(a []uint, end uint) uint:
 old = a[end - 1]
 a[end - 1] = old ^ 0x35
 a[end - 1] * 3 + old

different(a const []uint, end uint) uint:
 old = a[end - 1]
 old * 3 + a[end + 1]

mutated(a const []uint, end, delta uint) uint:
 i = end
 old = a[i - 1]
 i += delta
 old * 3 + a[i - 1]

other_offset(a const []uint, end uint) uint:
 old = a[end - 1]
 old * 3 + a[end - 2]

other_length(a, b const []uint, end uint) uint:
 old = a[end - 1]
 old * 3 + b[end - 1]

main() uses io:
 a uint[6] = [11, 5, 7, 17, 23, 29]
 n = args_len()
 if n < 3:
  print_u(same(a[0..6], n + 2))
  print_u(different(a[0..6], n + 2))
  print_u(mutated(a[0..6], n + 2, 1))
  print_u(other_offset(a[0..6], n + 2))
  print_u(other_length(a[0..6], a[0..4], n + 2))
 elif n == 3:
  print_u(different(a[0..6], n + 2))
 elif n == 4:
  print_u(mutated(a[0..6], n, 3))
 elif n == 5:
  print_u(other_offset(a[0..6], 1))
 elif n == 6:
  print_u(other_length(a[0..6], a[0..4], 5))
 elif n == 7:
  print_u(same(a[0..6], 0))
 elif n == 8:
  print_u(different(a[0..6], 0))
 elif n == 9:
  print_u(mutated(a[0..6], 0, 1))
 elif n == 10:
  print_u(other_offset(a[0..6], 0))
 else:
  print_u(other_length(a[0..6], a[0..4], 0))
"""
VALID = (b"157\n173\n167\n155\n200\n", b"125\n137\n131\n115\n144\n")
WRAP = (1 << 64) - 1
TRAPS = (
    ("different", 6, 6, "old * 3 + a[end + 1]"),
    ("mutated", 6, 6, "old * 3 + a[i - 1]"),
    ("other_offset", WRAP, 6, "old * 3 + a[end - 2]"),
    ("other_length", 4, 4, "old * 3 + b[end - 1]"),
    ("same", WRAP, 6, "old = a[end - 1]"),
    ("different", WRAP, 6, "old = a[end - 1]"),
    ("mutated", WRAP, 6, "old = a[i - 1]"),
    ("other_offset", WRAP, 6, "old = a[end - 1]"),
    ("other_length", WRAP, 6, "old = a[end - 1]"),
)


def build(qq, src, exe, debug):
    receipt = exe.with_suffix(".json")
    subprocess.run([qq, "build", "--release", "--verify-output", "-t", TARGET,
                    "--receipt", receipt, *(["-g"] if debug else []), "-o", exe, src],
                   check=True, timeout=30)
    r = json.loads(receipt.read_text())
    assert (r["target"], r["release"], r["backend_verified"], r["artifact_sha256"]) == (
        TARGET, True, True, sha256(exe.read_bytes()).hexdigest()
    ), r


def run_cases(runner, exe, debug):
    for argc, expected in enumerate(VALID, 1):
        result = subprocess.run([*runner, exe, *(["x"] * (argc - 1))],
                                capture_output=True, timeout=10)
        assert (result.returncode, result.stdout, result.stderr) == (0, expected, b""), result

    lines = SOURCE.splitlines()
    for argc, (symbol, index, length, statement) in enumerate(TRAPS, len(VALID) + 1):
        result = subprocess.run([*runner, exe, *(["x"] * (argc - 1))],
                                capture_output=True, timeout=10)
        assert (result.returncode, result.stdout) == (1, b""), result
        if debug:
            first = next(i for i, line in enumerate(lines) if line.startswith(symbol + "("))
            site = lines.index(" " + statement, first) + 1
            prefix = (f"qq trap 0x05 (bounds)\n  index {index} >= len {length}\n"
                      f"  in {symbol} (offset-cases.qq:{site})\n").encode()
            assert result.stderr.startswith(prefix), result
        else:
            assert result.stderr == b"qq trap 0x05\n", result


def first_function_bounds_count(exe):
    # Release code shape is measured separately because debug trap metadata pins branch sites.
    tool = shutil.which("aarch64-linux-gnu-objdump") or _objdump_cmd()
    assert tool, "requires an AArch64 objdump"
    assembly = subprocess.check_output([tool, "-d", exe], text=True)
    text = assembly.split("Disassembly of section .text:", 1)[1]
    end = re.search(r"\bret\b", text)
    assert end, assembly
    return len(re.findall(r"\bb\.(?:cs|hs)\s+(?:0x)?[0-9a-f]+\b", text[:end.start()]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    assert runner is not None, "requires AArch64 Linux or qemu-aarch64"
    with tempfile.TemporaryDirectory(prefix="qq_a64_bounds_offset_") as temp:
        root = Path(temp)
        src = root / "offset-cases.qq"
        src.write_text(SOURCE)
        release, debug = root / "release", root / "debug"
        for exe in (release, debug):
            build(args.qq.resolve(), src, exe, exe == debug)
            run_cases(runner, exe, exe == debug)
        count = first_function_bounds_count(release)
        assert count == 1, count
    print("PASS AArch64 derived bounds checks across fixed and changed indices")


if __name__ == "__main__":
    main()
