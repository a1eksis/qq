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
from torture_backends import COMPAT_SUITES, ROOT, TARGETS, run_suite_differential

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
        src.write_text(
            "struct Point: x,y uint\n"
            "_previous_frame(p *uint, n uint) uint:\n"
            " s []uint = [n]\n"
            " if n > 0: return _previous_frame(&s[0], n-1)\n"
            " *p\n"
            "_previous_argument(p *uint, n, prev uint) uint:\n"
            " if n > 0: return _previous_argument(&[n][0], n-1, *p)\n"
            " prev\n"
            "_previous_argument_add(p *uint, n, prev uint) uint:\n"
            " if n > 0: return 1 + _previous_argument_add(&[n][0], n-1, *p)\n"
            " prev\n"
            "Point._slot() *uint: &x\n"
            "_reused_frame(p *uint, n uint) bool:\n"
            " q = Point{}._slot()\n"
            " if n > 0: return _reused_frame(q, n-1)\n"
            " p == q\n"
            "_made_point() Point: Point{}\n"
            "_returned_frame(p *uint, n uint) bool:\n"
            " q = _made_point()._slot()\n"
            " if n > 0: return _returned_frame(q, n-1)\n"
            " p == q\n"
            "_scalar_frame(p *uint, n uint) bool:\n"
            " q = &(n+1)\n"
            " if n > 0: return _scalar_frame(q, n-1)\n"
            " p == q\n"
            "main():\n"
            " x = 4\n"
            " assert(_previous_frame(&x, 2) == 1)\n"
            " assert(_previous_argument(&x, 2, 0) == 2)\n"
            " assert(!_reused_frame(&x, 2))\n"
            " assert(_previous_argument_add(&x, 2, 0) == 4)\n"
            " assert(!_returned_frame(&x, 2))\n"
            " assert(!_scalar_frame(&x, 2))\n",
            encoding="utf-8",
        )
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
    targets = [cfg for cfg in TARGETS if cfg.backend in HIGHLEVEL_BACKENDS]

    with tempfile.TemporaryDirectory(prefix="qq_highlevel_") as td:
        tmp = Path(td)
        report = run_suite_differential(
            "highlevel", source, targets,
            Path(args.qq).resolve(), Path(args.qqc).resolve(), tmp,
            args.jobs, args.timeout, args.verbose, prefer_qemu=True,
        )
        compat_reports = [
            run_suite_differential(
                name, code, targets,
                Path(args.qq).resolve(), Path(args.qqc).resolve(), tmp,
                args.jobs, args.timeout, args.verbose, prefer_qemu=True,
            )
            for name, code in COMPAT_SUITES.items()
        ]
        feature_failures = [
            error for error in (
                run_features_case(Path(args.qq).resolve(), target, release, args.timeout, tmp)
                for target in ("x86_64-linux", "aarch64-linux", "wasm32")
                for release in (False, True)
            ) if error
        ]

    passed = report["passed_targets"]
    total = report["total_targets"]
    mismatches = report["mismatches"]
    compat_total = sum(item["total_targets"] for item in compat_reports)
    compat_passed = sum(item["passed_targets"] for item in compat_reports)
    compat_mismatches = [
        (item["suite"], mismatch)
        for item in compat_reports
        for mismatch in item["mismatches"]
    ]
    if feature_failures:
        print("\n".join(feature_failures))
    print(f"High-level .qq equivalence: {passed}/{total} targets PASS")
    print(f"High-level compatibility probes: {compat_passed}/{compat_total} target runs PASS")
    for item in compat_reports:
        if item["mismatches"]:
            print(f"{item['suite']}: {item['passed_targets']}/{item['total_targets']} targets PASS")
    if mismatches:
        for item in mismatches:
            if item["kind"] == "STDOUT_DIFF":
                print(f"{item['target']} differs from {item['ref']}\n{item['diff']}")
            else:
                print(f"{item['target']} failed rc={item['rc']}: {item['error']}")
    for suite, item in compat_mismatches:
        if item["kind"] == "STDOUT_DIFF":
            print(f"{suite} {item['target']} differs from {item['ref']}\n{item['diff']}")
        else:
            print(f"{suite} {item['target']} failed rc={item['rc']}: {item['error']}")
    return 0 if passed == total and not feature_failures and not compat_mismatches else 1


if __name__ == "__main__":
    raise SystemExit(main())
