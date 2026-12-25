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
EXPECTED = b"nan\nnan\nnan\nnan\nnan\ninf\n-inf\n0\n-0\n1.23456789012346\n4.94065645841247e-324\n1e+308\n"
def check(command, tag):
    result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=30)
    if result.returncode == 0 and result.stdout == EXPECTED and not result.stderr:
        return None
    return tag, result.returncode, result.stdout, result.stderr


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
    with tempfile.TemporaryDirectory(prefix="qq-numeric-edges-") as temp:
        c11 = Path(temp) / "selfhost-c11"
        failure = build_and_check(selfhost, "c11", "Selfhost C11", c11)
        if failure:
            failures.append(failure)
        for target, command in zip(TARGETS, programs(str(selfhost), Path(temp), ("numeric_runtime_edges",))):
            failure = check(command, f"Selfhost {target}")
            if failure:
                failures.append(failure)
    if failures:
        raise AssertionError(failures)
    print("PASS numeric edge parity across Stage 0 and Selfhost targets")


if __name__ == "__main__":
    main()
