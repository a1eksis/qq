#!/usr/bin/env python3
"""Run focused standard-library inline tests across distinct execution targets."""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
import platform
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ("std/http_tls.qq", "std/gzip_enc.qq", "std/crypto.qq")
EXPECTED = Counter({
    ("std/http_tls.qq", "invalid HTTPS fields are rejected before loading a CA or connecting"): 1,
    ("std/http_tls.qq", "a connection address must be numeric before CA loading"): 1,
    ("std/gzip_enc.qq", "deflate and gzip encoder basics"): 1,
    ("std/gzip_enc.qq", "dynamic Huffman is selected when skewed literals repay its header"): 1,
    ("std/gzip_enc.qq", "incremental gzip drains a block before finish and resets"): 1,
    ("std/crypto.qq", "sha256 NIST FIPS 180-4 vectors"): 1,
    ("std/crypto.qq", "hmac-sha256 RFC 4231 and hkdf RFC 5869"): 1,
    ("std/crypto.qq", "ct_eq, ct_zero, hex, and RFC 4648 base64/base64url"): 1,
    ("std/crypto.qq", "safe ct_zero_slice and ct_zero_val wipe secrets without mem effect"): 1,
})
INTERPRETER_EXPECTED = Counter({case: count for case, count in EXPECTED.items()
                                if case[0] in ("std/gzip_enc.qq", "std/crypto.qq")})


def aarch64_linux_runnable(system: str, machine: str, binfmt_dir: Path,
                           qemu_available: bool = False) -> bool:
    if system.lower() != "linux":
        return False
    if machine.lower() in ("aarch64", "arm64"):
        return True
    if qemu_available:
        return True
    try:
        enabled = (binfmt_dir / "status").read_text(encoding="utf-8").strip() == "enabled"
        handler = (binfmt_dir / "qemu-aarch64").read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    return enabled and bool(handler) and handler[0].strip() == "enabled"


def check(compiler: Path, target: str, strict: bool, sources=SOURCES, expected=EXPECTED) -> None:
    command = [str(compiler.resolve()), "test", "--json", "--release", "--warn-leaks",
               "-t", target]
    if strict:
        command.append("--strict-borrows")
    command.extend(sources)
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
        cases = report["cases"]
        if not isinstance(cases, list) or any(not isinstance(case, dict) for case in cases):
            raise ValueError("cases must be a list of objects")
        actual = Counter((case.get("file"), case.get("name")) for case in cases)
        total = report["total"]
        passed = report["passed"]
        failed = report["failed"]
        skipped = report.get("skipped", 0)
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"{compiler.name} {target} emitted malformed test JSON: {error}") from error
    if any(type(value) is not int for value in (total, passed, failed, skipped)):
        raise ValueError(f"{compiler.name} {target} emitted non-integer test counts: {report}")
    expected_total = sum(expected.values())
    if (actual != expected or total != expected_total or passed != expected_total
            or failed != 0 or skipped != 0
            or any(case.get("ok") is not True or case.get("skipped") for case in cases)):
        raise ValueError(f"{compiler.name} {target} incomplete fixture report: {report}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target" / "release" / "qqc")
    args = parser.parse_args()
    runs = ((args.qqc, "native", False, "Stage 0 native C11"),
            (args.qq, "interp", True, "Selfhost strict interpreter"),
            (args.qq, "x86_64-linux", False, "Selfhost x86_64-linux"),
            (args.qq, "wasm32", False, "Selfhost wasm32"))
    if aarch64_linux_runnable(platform.system(), platform.machine(),
                              Path("/proc/sys/fs/binfmt_misc"),
                              shutil.which("qemu-aarch64") is not None):
        runs = (*runs[:1],
                (args.qq, "aarch64-linux", False, "Selfhost AArch64 Linux"),
                *runs[1:])
    else:
        print("SKIP Selfhost AArch64 Linux inline tests without a native host or qemu binfmt handler",
              flush=True)
    for compiler, target, strict, label in runs:
        check(compiler, target, strict)
        print(f"PASS {label} {sum(EXPECTED.values())} cases", flush=True)
    check(args.qqc, "interp", False, ("std/gzip_enc.qq", "std/crypto.qq"), INTERPRETER_EXPECTED)
    print(f"PASS Stage 0 interpreter {sum(INTERPRETER_EXPECTED.values())} gzip and crypto cases", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        raise SystemExit(1)
