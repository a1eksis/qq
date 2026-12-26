#!/usr/bin/env python3
"""Check the HTTP URL host-resolution regression on Stage 0 and Selfhost."""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "tests/qq/http_url_host_resolution.qq"
EXPECTED = Counter(((SOURCE, "get_url resolves an unreserved percent escape in the URI host"),))


def check(compiler: Path, target: str, strict: bool) -> None:
    command = [str(compiler.resolve()), "test", "--json", "--release", "--warn-leaks",
               "-t", target]
    if strict:
        command.append("--strict-borrows")
    command.append(SOURCE)
    env = dict(os.environ, QQ_STD=str(ROOT / "std"), PYTHONOPTIMIZE="0")
    try:
        result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True,
                                timeout=90)
    except subprocess.TimeoutExpired as error:
        raise ValueError(f"{compiler.name} {target} timed out") from error
    if result.returncode or result.stderr:
        raise ValueError(f"{compiler.name} {target} failed\n{result.stdout}{result.stderr}")
    try:
        report = json.loads(result.stdout)
        cases = report["cases"]
        actual = Counter((case.get("file"), case.get("name")) for case in cases)
    except (KeyError, TypeError, json.JSONDecodeError) as error:
        raise ValueError(f"{compiler.name} {target} emitted malformed test JSON") from error
    total = EXPECTED.total()
    if (actual != EXPECTED or report.get("total") != total or report.get("passed") != total
            or report.get("failed") != 0 or report.get("skipped", 0) != 0
            or any(case.get("ok") is not True or case.get("skipped") for case in cases)):
        raise ValueError(f"{compiler.name} {target} incomplete HTTP URL report: {report}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target" / "release" / "qqc")
    args = parser.parse_args()
    runs = ((args.qqc, "native", False, "Stage 0 native"),
            (args.qq, "interp", True, "Selfhost strict interpreter"),
            (args.qq, "native", False, "Selfhost native"),
            (args.qq, "x86_64-linux", False, "Selfhost x86-64"),
            (args.qq, "aarch64-linux", False, "Selfhost AArch64 QEMU"))
    for compiler, target, strict, label in runs:
        check(compiler, target, strict)
        print(f"PASS {label} {EXPECTED.total()} HTTP URL tests", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        raise SystemExit(1)
