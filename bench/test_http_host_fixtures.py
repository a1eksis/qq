#!/usr/bin/env python3
"""Check HTTP Host and Connection parsing fixtures across compiler generations."""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "tests/qq/http_host.qq"
EXPECTED = Counter((SOURCE, name) for name in (
    "HTTP rejects malformed Host inbound and on both outbound paths",
    "HTTP accepts valid Host authority values",
    "HTTP persistence respects repeated Connection fields and complete options",
    "malformed Connection options prevent connection reuse",
))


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
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"{compiler.name} {target} emitted malformed test JSON") from error
    total = EXPECTED.total()
    if (actual != EXPECTED or report.get("total") != total or report.get("passed") != total
            or report.get("failed") != 0 or report.get("skipped", 0) != 0
            or any(case.get("ok") is not True or case.get("skipped") for case in cases)):
        raise ValueError(f"{compiler.name} {target} incomplete HTTP fixture report: {report}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target" / "release" / "qqc")
    args = parser.parse_args()
    runs = ((args.qqc, "native", False, "Stage 0 native"),
            (args.qq, "native", False, "Selfhost native"),
            (args.qq, "x86_64-linux", False, "Selfhost x86-64"))
    for compiler, target, strict, label in runs:
        check(compiler, target, strict)
        print(f"PASS {label} {EXPECTED.total()} HTTP Host tests", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        raise SystemExit(1)
