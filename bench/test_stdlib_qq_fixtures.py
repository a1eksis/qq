#!/usr/bin/env python3
"""Run new standard-library QQ fixtures directly with Stage 0 and Selfhost."""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    "tests/qq/map_fast_hash.qq",
    "tests/qq/dns_single_rr_compression.qq",
)
EXPECTED = Counter({
    (FILES[0], "fast integer maps stay consistent across insertion and rehash"): 1,
    (FILES[0], "fast maps reuse tombstones after a full same-tag collision group"): 1,
    (FILES[0], "keyed integer maps disperse keys colliding under public fast hashing"): 1,
    (FILES[1], "SOA RNAME can point to MNAME in a questionless one-record response"): 1,
})


def check(compiler: Path, target: str, strict: bool) -> None:
    command = [str(compiler.resolve()), "test", "--json", "--release", "--warn-leaks",
               "-t", target]
    if strict:
        command.append("--strict-borrows")
    command.extend(FILES)
    env = dict(os.environ, QQ_STD=str(ROOT / "std"), PYTHONOPTIMIZE="0")
    try:
        result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True,
                                timeout=120)
    except subprocess.TimeoutExpired as error:
        raise ValueError(f"{compiler.name} {target} timed out") from error
    if result.returncode or result.stderr:
        raise ValueError(f"{compiler.name} {target} failed\n{result.stdout}{result.stderr}")
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise ValueError(f"{compiler.name} {target} emitted invalid JSON\n{result.stdout}") from error
    cases = report.get("cases", [])
    actual = Counter((case.get("file"), case.get("name")) for case in cases)
    if (actual != EXPECTED or report.get("total") != EXPECTED.total()
            or report.get("passed") != EXPECTED.total() or report.get("failed") != 0
            or any(case.get("ok") is not True or case.get("skipped") for case in cases)):
        raise ValueError(f"{compiler.name} {target} incomplete fixture report: {report}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target" / "release" / "qqc")
    args = parser.parse_args()
    runs = ((args.qqc, "interp", False), (args.qqc, "native", False),
            (args.qq, "interp", True), (args.qq, "x86_64-linux", False))
    for compiler, target, strict in runs:
        check(compiler, target, strict)
        print(f"PASS {compiler.name} {target} {EXPECTED.total()} fixtures", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        raise SystemExit(1)
