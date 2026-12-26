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
POOL_FILES = (
    "tests/qq/pool_close_race.qq",
    "tests/qq/pool_wait_sealed.qq",
    "tests/qq/sync_chan_close.qq",
)
POOL_INTERNAL_FILES = ("std/_sync_pool_lifecycle_test.qq", "std/_sync_pool_wait_test.qq")
POOL_EXPECTED = Counter({
    (POOL_FILES[0], "Pool.close waits for a concurrent close caller"): 1,
    (POOL_FILES[0], "Pool zero value operations are inert"): 1,
    (POOL_FILES[1], "Pool.wait after close seal still waits for pending work"): 1,
    (POOL_FILES[2], "Chan closes rejected and unread values once"): 1,
    (POOL_INTERNAL_FILES[0], "Pool.close wakes a submit blocked on a full queue"): 1,
    (POOL_INTERNAL_FILES[0], "Pool.close releases wait_flag callers"): 1,
    (POOL_INTERNAL_FILES[0], "Pool rejects new references while close waits for an admitted caller"): 1,
    (POOL_INTERNAL_FILES[1], "Pool.wait covers admitted par_for fast paths"): 1,
})
HTTP_FILES = ("tests/qq/http_head_transfer_encoding.qq", "std/_http_head.qq")
HTTP_EXPECTED = Counter({
    (HTTP_FILES[0], "HEAD and 304 validate transfer coding without content"): 1,
    (HTTP_FILES[0], "HEAD accepts extension and legacy transfer coding names"): 1,
    (HTTP_FILES[1], "Continue is a bare list member outside quoted expectation values"): 1,
})


def check(compiler: Path, target: str, strict: bool, files: tuple[str, ...],
          expected: Counter) -> None:
    command = [str(compiler.resolve()), "test", "--json", "--release", "--warn-leaks",
               "-t", target]
    if strict:
        command.append("--strict-borrows")
    command.extend(files)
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
    if (actual != expected or report.get("total") != expected.total()
            or report.get("passed") != expected.total() or report.get("failed") != 0
            or any(case.get("ok") is not True or case.get("skipped") for case in cases)):
        raise ValueError(f"{compiler.name} {target} incomplete fixture report: {report}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target" / "release" / "qqc")
    parser.add_argument("--aarch64-pool", action="store_true",
                        help="run Pool and Chan fixtures on Linux AArch64")
    args = parser.parse_args()
    base = (FILES, EXPECTED)
    pool = (FILES + POOL_FILES + POOL_INTERNAL_FILES, EXPECTED + POOL_EXPECTED)
    with_http = (pool[0] + HTTP_FILES, pool[1] + HTTP_EXPECTED)
    runs = ((args.qqc, "interp", False, *base),
            (args.qqc, "native", False, *with_http),
            (args.qq, "interp", True, *pool),
            (args.qq, "x86_64-linux", False, *with_http))
    if args.aarch64_pool:
        runs += ((args.qq, "aarch64-linux", False, POOL_FILES + POOL_INTERNAL_FILES, POOL_EXPECTED),)
    for compiler, target, strict, files, expected in runs:
        check(compiler, target, strict, files, expected)
        print(f"PASS {compiler.name} {target} {expected.total()} fixtures", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        raise SystemExit(1)
