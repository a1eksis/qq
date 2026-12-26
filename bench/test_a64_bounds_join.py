#!/usr/bin/env python3
"""Check which AArch64 bounds facts survive a conditional join."""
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
SOURCE = """same(a []uint, i uint, write bool) uint:
 old = a[i]
 if write: a[i] = old ^ 0x35
 old * 3 + a[i]

reindex(a const []uint, idx, delta uint, change bool) uint:
 i = idx
 old = a[i]
 if change: i += delta
 old * 3 + a[i]

shorter(a, b const []uint, i uint, change bool) uint:
 view = a
 old = view[i]
 if change: view = b
 old * 3 + view[i]

bypass(a []uint, i, path uint) uint:
 old = 29
 if path != 0:
  old = a[i]
  if path == 1: a[i] = old + 11
 old + a[i]

main() uses io:
 a uint[6] = [11, 5, 7, 17, 23, 29]
 n = args_len()
 if n < 3:
  print_u(same(a[0..6], 1, n == 2))
  print_u(reindex(a[0..6], 2, 2, n == 2))
  print_u(shorter(a[0..6], a[0..3], 2, n == 2))
  print_u(bypass(a[0..6], 0, n - 1))
 elif n == 3:
  print_u(same(a[0..6], 6, false))
 elif n == 4:
  print_u(reindex(a[0..6], 2, 4, true))
 elif n == 5:
  print_u(shorter(a[0..6], a[0..3], 3, true))
 elif n == 6:
  print_u(bypass(a[0..6], 6, 0))
 else:
  print_u(bypass(a[0..6], 6, 1))
"""
VALID = (b"20\n28\n28\n40\n", b"63\n44\n28\n33\n")
TRAPS = (
    ("same", 6, 6, " old = a[i]"),
    ("reindex", 6, 6, " old * 3 + a[i]"),
    ("shorter", 3, 3, " old * 3 + view[i]"),
    ("bypass", 6, 6, " old + a[i]"),
    ("bypass", 6, 6, "  old = a[i]"),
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
            site = lines.index(statement, first) + 1
            prefix = (f"qq trap 0x05 (bounds)\n  index {index} >= len {length}\n"
                      f"  in {symbol} (join-cases.qq:{site})\n").encode()
            assert result.stderr.startswith(prefix), result
        else:
            assert result.stderr == b"qq trap 0x05\n", result


def first_function_bounds_count(exe):
    # Debug trap metadata pins its branch sites independently of release code shape.
    tool = shutil.which("aarch64-linux-gnu-objdump") or _objdump_cmd()
    assert tool, "requires an AArch64 objdump"
    assembly = subprocess.check_output([tool, "-d", exe], text=True)
    text = assembly.split("Disassembly of section .text:", 1)[1]
    end = re.search(r"\bret\b", text)
    assert end and re.search(r"\b(?:tbz|tbnz|cbz|cbnz|b\.eq|b\.ne)\b", text[:end.start()]), text[:800]
    return len(re.findall(r"\bb\.(?:cs|hs)\s+(?:0x)?[0-9a-f]+\b", text[:end.start()]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    assert runner is not None, "requires AArch64 Linux or qemu-aarch64"
    with tempfile.TemporaryDirectory(prefix="qq_a64_bounds_join_") as temp:
        root = Path(temp)
        src = root / "join-cases.qq"
        src.write_text(SOURCE)
        release, debug = root / "release", root / "debug"
        for exe in (release, debug):
            build(args.qq.resolve(), src, exe, exe == debug)
            run_cases(runner, exe, exe == debug)
        count = first_function_bounds_count(release)
        assert count == 1, count
    print("PASS AArch64 conditional bounds joins and bypassed checks")


if __name__ == "__main__":
    main()
