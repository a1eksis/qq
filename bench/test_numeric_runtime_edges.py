#!/usr/bin/env python3
"""Check integer and float edge behavior across interpreters and runtime targets."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from direct_linux import TARGETS, programs

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests/qq/numeric_runtime_edges.qq"
FUZZ_SOURCE = ROOT / "tests/qq/print_f_g15_edges.qq"
EXPECTED = b"nan\nnan\nnan\nnan\nnan\ninf\n-inf\n0\n-0\n1.23456789012346\n4.94065645841247e-324\n1e+308\n"
def check(command, tag):
    result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=30)
    if result.returncode == 0 and result.stdout == EXPECTED and not result.stderr:
        return None
    return tag, result.returncode, result.stdout, result.stderr


def compare_output(command, tag, expected):
    result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=60)
    if result.returncode == 0 and result.stdout == expected and not result.stderr:
        return None
    want, got = expected.splitlines(), result.stdout.splitlines()
    mismatches = [(i, want[i], got[i] if i < len(got) else b"<missing>")
                  for i in range(max(len(want), len(got)))
                  if i >= len(want) or i >= len(got) or want[i] != got[i]]
    detail = repr(mismatches[:8]).encode()
    return tag, result.returncode, f"{len(mismatches)} mismatched lines".encode() + b": " + detail, result.stderr


def run(compiler, target, tag):
    return check([str(compiler), "run", "-t", target, str(SOURCE)], tag)


def build_and_check(compiler, target, tag, output):
    c_file = output.with_suffix(".c")
    subprocess.run(
        [str(compiler), "build", "--release", "-t", target, "-o", str(c_file), str(SOURCE)],
        cwd=ROOT, check=True, timeout=30,
    )
    subprocess.run(
        [shutil.which("cc") or "cc", "-O3", str(c_file), "-lm", "-lpthread", "-o", str(output)],
        cwd=ROOT, check=True, timeout=30,
    )
    return check([str(output)], tag)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    os.environ["QQ_STD"] = str(ROOT / "std")
    os.environ["QQ_NO_CACHE"] = "1"
    stage0 = args.stage0.resolve()
    selfhost = args.selfhost.resolve()
    failures = [failure for failure in (
        run(stage0, "interp", "Stage 0 interp"),
        check([str(stage0), "run", "-O3", "-t", "c11", str(SOURCE)], "Stage 0 C11"),
        run(selfhost, "interp", "Selfhost interp"),
        run(selfhost, "wasm32", "Selfhost WASM"),
    ) if failure]
    fuzz_reference = subprocess.run(
        [str(stage0), "run", "-t", "interp", str(FUZZ_SOURCE)],
        cwd=ROOT, capture_output=True, timeout=60,
    )
    expected_fuzz = None
    if fuzz_reference.returncode or fuzz_reference.stderr:
        failures.append(("Stage 0 print_f fuzz oracle", fuzz_reference.returncode,
                         fuzz_reference.stdout, fuzz_reference.stderr))
    else:
        expected_fuzz = fuzz_reference.stdout
        fuzz_lanes = (
            ([str(stage0), "run", "-O3", "-t", "c11", str(FUZZ_SOURCE)], "Stage 0 C11 print_f fuzz"),
            ([str(selfhost), "run", "-t", "interp", str(FUZZ_SOURCE)], "Selfhost interp print_f fuzz"),
            ([str(selfhost), "run", "-t", "wasm32", str(FUZZ_SOURCE)], "Selfhost WASM print_f fuzz"),
        )
        failures.extend(failure for command, tag in fuzz_lanes
                        if (failure := compare_output(command, tag, expected_fuzz)))
    with tempfile.TemporaryDirectory(prefix="qq-numeric-edges-") as temp:
        c11 = Path(temp) / "selfhost-c11"
        failure = build_and_check(selfhost, "c11", "Selfhost C11", c11)
        if failure:
            failures.append(failure)
        fuzz_c11 = Path(temp) / "selfhost-c11-fuzz"
        c_file = fuzz_c11.with_suffix(".c")
        subprocess.run(
            [str(selfhost), "build", "--release", "-t", "c11", "-o", str(c_file), str(FUZZ_SOURCE)],
            cwd=ROOT, check=True, timeout=60,
        )
        subprocess.run(
            [shutil.which("cc") or "cc", "-O3", str(c_file), "-lm", "-lpthread", "-o", str(fuzz_c11)],
            cwd=ROOT, check=True, timeout=60,
        )
        if expected_fuzz is not None:
            failures.extend(failure for failure in (
                compare_output([str(fuzz_c11)], "Selfhost C11 print_f fuzz", expected_fuzz),
            ) if failure)
        for target, command in zip(TARGETS, programs(str(selfhost), Path(temp), ("numeric_runtime_edges",))):
            failure = check(command, f"Selfhost {target}")
            if failure:
                failures.append(failure)
        if expected_fuzz is not None and os.environ.get("QQ_AUDIT_DIRECT"):
            fuzz_dir = Path(temp) / "fuzz"
            fuzz_dir.mkdir()
            for target, command in zip(TARGETS, programs(str(selfhost), fuzz_dir, ("print_f_g15_edges",))):
                failure = compare_output(command, f"Selfhost {target} print_f fuzz", expected_fuzz)
                if failure:
                    failures.append(failure)
    if failures:
        raise AssertionError(failures)
    print("PASS numeric edge parity across Stage 0 and Selfhost targets")


if __name__ == "__main__":
    main()
