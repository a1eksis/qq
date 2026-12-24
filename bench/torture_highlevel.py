#!/usr/bin/env python3
"""Run focused high-level .qq programs across executable backend targets."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from direct_host import direct_runner
from torture_output import run_cmd
from torture_backends import (
    COMPAT_SUITES,
    ROOT,
    TARGETS,
    run_suite_differential,
    run_trap_parity,
    validate_runner_args,
)

DEFAULT_SOURCE = ROOT / "tests/qq/backend_interactions.qq"
FEATURE_TARGETS = ("x86_64-linux", "aarch64-linux", "riscv64-linux", "wasm32")
HIGHLEVEL_BACKENDS = {"native", "interp-sh", "interp-s0", *FEATURE_TARGETS}
FEATURE_TESTS = ("recursive calls keep borrowed objects alive", "shrinkwrap preserves recursive temporary addresses")
FEATURE_OK = "recursive tests passed"


def features_driver(tmp: Path) -> Path:
    # QEMU needs an executable entry point. Keep both checked-in test bodies intact.
    lines = (ROOT / "tests/qq/features.qq").read_text(encoding="utf-8").splitlines()
    calls = []
    for index, name in enumerate(FEATURE_TESTS):
        header = f'test "{name}":'
        if lines.count(header) != 1:
            raise ValueError(f"features.qq expected exactly one {name!r} test")
        fn = f"_recursive_case_{index}()"
        lines[lines.index(header)] = f"{fn} uses state:"
        calls.append(f" {fn}")
    lines.extend(["main() uses state io:", *calls, f' puts("{FEATURE_OK}")'])
    src = tmp / "features_recursive.qq"
    src.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return src


def run_features(qq: Path, tmp: Path, jobs: int, timeout: float) -> list[str]:
    try:
        src = features_driver(tmp)
    except ValueError as exc:
        return [str(exc)]

    def invoke(step: str, command: list[str]) -> str:
        rc, out, err, timed_out = run_cmd(command, timeout, ROOT)
        if timed_out:
            raise ValueError(f"{step} timed out")
        if rc:
            raise ValueError(f"{step} failed rc={rc}: {(err + out).strip()[:300]}")
        return out

    def check(target: str, mode: str) -> None:
        flags = ["-t", target]
        if mode == "release":
            flags.append("--release")
        runner = direct_runner(target, ROOT)
        # qq test does not accept riscv64-linux, even on a native RV64 host.
        if runner or target == "riscv64-linux":
            if runner is None:
                raise ValueError(f"no runner for {target}")
            binary = tmp / f"features_{target}_{mode}"
            invoke("build", [str(qq), "build", *flags, "--verify-output", "-o", str(binary), str(src)])
            out = invoke("execution", [*runner, str(binary)])
            if out != FEATURE_OK + "\n":
                raise ValueError(f"unexpected output: {out[:160]!r}")
            return

        out = invoke("test", [str(qq), "test", "--json", *flags, "-k", "recursive", "tests/qq/features.qq"])
        try:
            report = json.loads(out)
            cases = report["cases"]
            passed = {case["name"] for case in cases if case["ok"] is True}
            counts = report["total"], report["passed"], report["failed"]
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError(f"invalid test report: {out[:160]!r}") from exc
        n = len(FEATURE_TESTS)
        if len(cases) != n or passed != set(FEATURE_TESTS) or counts != (n, n, 0):
            raise ValueError(f"unexpected result: {out[:300]}")

    failures = []
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        runs = [(f"features.qq {t} {m}", pool.submit(check, t, m))
                for t in FEATURE_TARGETS for m in ("dev", "release")]
        for label, result in runs:
            try:
                result.result()
                print(f"{label} PASS ({len(FEATURE_TESTS)} recursive tests)")
            except ValueError as exc:
                failures.append(f"{label}: {exc}")
    return failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="High-level .qq cross-backend equivalence checks")
    ap.add_argument("--qq", default=str(ROOT / "bin" / "qq"))
    ap.add_argument("--qqc", default=str(ROOT / "target" / "release" / "qqc"))
    ap.add_argument("--source", default=DEFAULT_SOURCE)
    ap.add_argument("-j", "--jobs", type=int, default=6)
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(sys.argv[1:] if argv is None else argv)
    validate_runner_args(ap, args)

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
                expected_stdout="backend-interactions:ok\n" if code == DEFAULT_SOURCE else None,
            )
            for name, code in [("highlevel", source), *COMPAT_SUITES.items()]
        ]
        traps = run_trap_parity(qq, qqc, tmp, args.jobs, args.timeout, targets, prefer_qemu=True)
        feature_failures = run_features(qq, tmp, args.jobs, args.timeout)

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
