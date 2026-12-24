#!/usr/bin/env python3
"""Run focused high-level .qq programs across executable backend targets."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from direct_host import direct_runner
from torture_backends import COMPAT_SUITES, ROOT, TARGETS, run_suite_differential, run_trap_parity

HIGHLEVEL_BACKENDS = {
    "native", "interp-sh", "interp-s0", "x86_64-linux",
    "aarch64-linux", "riscv64-linux", "wasm32",
}
BORROWED_TEST = "recursive calls keep borrowed objects alive"


def run_features_case(qq: Path, target: str, release: bool, timeout: float, tmp: Path) -> str | None:
    mode = "release" if release else "dev"
    flags = ["--release"] if release else []
    runner = direct_runner(target, ROOT)
    # Cross-target binaries need an explicit user-mode runner when binfmt_misc is absent.
    if runner:
        src = tmp / f"features_borrowed_{target}_{mode}.qq"
        out = tmp / f"features_borrowed_{target}_{mode}.bin"
        # Build the selected test as the entry point so QEMU runs the checked-in assertions.
        lines = (ROOT / "tests/qq/features.qq").read_text(encoding="utf-8").splitlines(keepends=True)
        header = f'test "{BORROWED_TEST}":\n'
        if lines.count(header) != 1:
            return f"features.qq expected exactly one {BORROWED_TEST!r} test"
        lines[lines.index(header)] = "main():\n"
        src.write_text("".join(lines), encoding="utf-8")
        try:
            built = subprocess.run(
                [str(qq), "build", "-t", target, *flags, "-o", str(out), str(src)],
                cwd=ROOT, env=os.environ.copy(), capture_output=True, text=True, timeout=timeout,
            )
            if built.returncode != 0:
                detail = (built.stdout + built.stderr).strip().splitlines()
                return f"features.qq {target} {mode} build failed: {detail[-1] if detail else 'no output'}"
            result = subprocess.run(
                [*runner, str(out)], cwd=ROOT, env=os.environ.copy(),
                capture_output=True, text=True, timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return f"features.qq {target} {mode} timed out"
        if result.returncode != 0:
            detail = (result.stdout + result.stderr).strip().splitlines()
            return f"features.qq {target} {mode} failed: {detail[-1] if detail else 'no output'}"
        print(f"features.qq borrowed-temporary case: {target} {mode} PASS")
        return None
    command = [
        str(qq), "test", "--json", "-t", target, *flags,
        "-k", BORROWED_TEST, "tests/qq/features.qq",
    ]
    try:
        result = subprocess.run(
            command, cwd=ROOT, env=os.environ.copy(), capture_output=True,
            text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return f"features.qq {target} {mode} timed out"
    if result.returncode != 0:
        detail = (result.stdout + result.stderr).strip().splitlines()
        return f"features.qq {target} {mode} failed: {detail[-1] if detail else 'no output'}"
    try:
        report = json.loads(result.stdout)
    except ValueError:
        return f"features.qq returned invalid JSON: {result.stdout[:160]}"
    if report.get("total") != 1 or report.get("passed") != 1 or report.get("failed") != 0:
        return f"features.qq unexpected test result: {result.stdout.strip()}"
    print(f"features.qq borrowed-temporary case: {target} {mode} PASS")
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="High-level .qq cross-backend equivalence checks")
    ap.add_argument("--qq", default=str(ROOT / "bin" / "qq"))
    ap.add_argument("--qqc", default=str(ROOT / "target" / "release" / "qqc"))
    ap.add_argument("--source", default="tests/qq/backend_interactions.qq")
    ap.add_argument("-j", "--jobs", type=int, default=6)
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(sys.argv[1:] if argv is None else argv)
    if args.jobs < 1:
        ap.error("--jobs must be positive")

    source = (ROOT / args.source).resolve()
    if not source.is_file():
        print(f"error: source not found: {source}", file=sys.stderr)
        return 2
    qq, qqc = Path(args.qq).resolve(), Path(args.qqc).resolve()
    targets = [cfg for cfg in TARGETS if cfg.backend in HIGHLEVEL_BACKENDS]

    with tempfile.TemporaryDirectory(prefix="qq_highlevel_") as td:
        tmp = Path(td)
        reports = [
            run_suite_differential(
                name, code, targets, qq, qqc, tmp, args.jobs, args.timeout, args.verbose, prefer_qemu=True,
            )
            for name, code in [("highlevel", source), *COMPAT_SUITES.items()]
        ]
        traps = run_trap_parity(qq, qqc, tmp, args.jobs, args.timeout, targets, prefer_qemu=True)
        feature_failures = [
            error for error in (
                run_features_case(qq, target, release, args.timeout, tmp)
                for target in ("x86_64-linux", "aarch64-linux", "wasm32")
                for release in (False, True)
            ) if error
        ]

    report, *compat_reports = reports
    passed = report["passed_targets"]
    total = report["total_targets"]
    compat_total = sum(item["total_targets"] for item in compat_reports)
    compat_passed = sum(item["passed_targets"] for item in compat_reports)
    trap_total = sum(len(item["observed"]) for item in traps)
    trap_issues = [f"{item['trap']} {issue}" for item in traps for issue in item["issues"]]
    if feature_failures:
        print("\n".join(feature_failures))
    print(f"High-level .qq equivalence: {passed}/{total} targets PASS")
    print(f"High-level compatibility probes: {compat_passed}/{compat_total} target runs PASS")
    print(f"High-level trap parity: {trap_total - len(trap_issues)}/{trap_total} target runs PASS")
    for issue in trap_issues:
        print(issue)
    for suite in reports:
        for item in suite["mismatches"]:
            label = f"{suite['suite']} {item['target']}"
            if item["kind"] == "STDOUT_DIFF":
                print(f"{label} differs from {item['ref']}\n{item['diff']}")
            else:
                print(f"{label} failed rc={item['rc']}: {item['error']}")
    return 1 if feature_failures or trap_issues or any(r["mismatches"] for r in reports) else 0


if __name__ == "__main__":
    raise SystemExit(main())
