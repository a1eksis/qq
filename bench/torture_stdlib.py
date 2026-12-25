#!/usr/bin/env python3
"""Adversarial Stdlib Torture Auditor for qq (`bench/torture_stdlib.py`).

Systematically torture-tests high-risk stdlib modules (sync, par, kv, tls13,
tls, x25519, ed25519, pq, aead, h2, hpack, ws, png, gzip, gzip_enc, tar, zip, json,
json_ext, html, regex, toml, url, path, serde, map, vec, str) under strict
per-test timeouts on direct native targets, C11 and the interpreter.

All temporary build artifacts live inside `tempfile.TemporaryDirectory()` and
are removed automatically on exit.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Tuple

from direct_host import direct_runner
from torture_output import run_cmd
from stdlib_cases import TortureCase
from stdlib_cases.sync_par import cases_sync_par
from stdlib_cases.kv import cases_kv
from stdlib_cases.crypto_tls import cases_crypto_tls
from stdlib_cases.h2_hpack_ws import cases_h2_hpack_ws
from stdlib_cases.png_gzip_tar import cases_png_gzip_tar
from stdlib_cases.parsers import cases_parsers
from stdlib_cases.serde_containers import cases_serde_containers
from stdlib_cases.http_net import cases_http_net
from stdlib_cases.text_formats_w2 import cases_text_formats_w2
from stdlib_cases.fs_path_time import cases_fs_path_time
from stdlib_cases.crypto_encodings_w2 import cases_crypto_encodings_w2
from stdlib_cases.core_data_gfx_ui import cases_core_data_gfx_ui
from stdlib_cases.wave3 import cases_wave3

ROOT = Path(__file__).resolve().parent.parent
DIRECT = ("aarch64", "x86_64-linux", "aarch64-linux", "riscv64-linux")


@dataclass
class BackendResult:
    backend: str
    status: str  # PASS | BUG | HANG | CRASH | BUILD_FAIL
    severity: str = ""
    detail: str = ""
    elapsed_s: float = 0.0


@dataclass
class CaseReport:
    group: str
    name: str
    results: List[BackendResult] = field(default_factory=list)


ALL_GROUPS = {
    "sync_par": cases_sync_par,
    "kv": cases_kv,
    "crypto_tls": cases_crypto_tls,
    "h2_hpack_ws": cases_h2_hpack_ws,
    "png_gzip_tar": cases_png_gzip_tar,
    "parsers": cases_parsers,
    "serde_containers": cases_serde_containers,
    # Wave 2 groups
    "http_net": cases_http_net,
    "text_formats_w2": cases_text_formats_w2,
    "fs_path_time": cases_fs_path_time,
    "crypto_encodings_w2": cases_crypto_encodings_w2,
    "core_data_gfx_ui": cases_core_data_gfx_ui,
    # Wave 3 group
    "wave3": cases_wave3,
}


def classify_run(
    backend: str,
    rc: int,
    out: str,
    err: str,
    timed_out: bool,
    elapsed_s: float,
    expected_sev: str,
) -> BackendResult:
    if timed_out:
        return BackendResult(
            backend=backend,
            status="HANG",
            severity="P0_HANG_DEADLOCK",
            detail=f"timed out after {elapsed_s:.2f}s (deadlock/infinite loop)",
            elapsed_s=elapsed_s,
        )
    text = (out or "").strip()
    etext = (err or "").strip()
    if rc == -1:
        return BackendResult(
            backend=backend,
            status="RUNNER_FAIL",
            severity="P1_PARITY",
            detail=etext[:140] or "could not start the executable",
            elapsed_s=elapsed_s,
        )
    if rc != 0:
        sig = f"SIG{-rc}" if rc < 0 else (f"rc={rc} (SIG{rc - 128})" if rc > 128 else f"rc={rc}")
        msg = etext.splitlines()[0] if etext else (text.splitlines()[0] if text else sig)
        sev = "P0_SOUNDNESS" if expected_sev == "P0_SOUNDNESS" else "P0_CRASH_OOM"
        return BackendResult(
            backend=backend,
            status="CRASH",
            severity=sev,
            detail=f"{sig}: {msg[:140]}",
            elapsed_s=elapsed_s,
        )
    if out in ("OK\n", "OK\r\n"):
        return BackendResult(backend=backend, status="PASS", elapsed_s=elapsed_s)
    if "BUG:" in text:
        return BackendResult(
            backend=backend,
            status="BUG",
            severity=expected_sev,
            detail=text[:180],
            elapsed_s=elapsed_s,
        )
    return BackendResult(
        backend=backend,
        status="BUG",
        severity=expected_sev,
        detail=f"unexpected output: {out[:140]!r}",
        elapsed_s=elapsed_s,
    )


@dataclass(frozen=True)
class Backend:
    name: str
    compiler: str
    target: str
    runner: Tuple[str, ...] = ()

    def accepts(self, case: TortureCase) -> bool:
        return self.target != "interp" or (case.single_threaded and not case.skip_interp)


def run_case(
    case: TortureCase,
    workdir: Path,
    backends: List[Backend],
    default_timeout: float,
    verify_output: bool,
) -> CaseReport:
    report = CaseReport(group=case.group, name=case.name)
    timeout_s = min(case.timeout_s, default_timeout)
    for be in backends:
        if not be.accepts(case):
            continue
        directory = workdir / be.name
        directory.mkdir(parents=True)
        src = directory / f"{case.name}.qq"
        src.write_text(case.source(directory / "sandbox"), encoding="utf-8")
        if be.target == "interp":
            cmd = [be.compiler, "run", "-t", "interp", str(src), "--", *case.args]
        else:
            binary = directory / "program"
            flags = ["--verify-output"] if verify_output else []
            build = [be.compiler, "build", "-t", be.target, *flags, "-o", str(binary), str(src)]
            start = time.monotonic()
            rc, out, err, to = run_cmd(build, max(20.0, timeout_s), ROOT)
            if to or rc or not binary.is_file() or not binary.stat().st_size:
                detail = (err or out).strip().splitlines()
                msg = "build timed out" if to else (detail[0] if detail else f"missing output or rc={rc}")
                report.results.append(BackendResult(be.name, "BUILD_FAIL", "P1_PARITY", msg[:140], time.monotonic() - start))
                continue
            cmd = [*be.runner, str(binary), *case.args]
        start = time.monotonic()
        rc, out, err, to = run_cmd(cmd, timeout_s, ROOT)
        report.results.append(classify_run(be.name, rc, out, err, to, time.monotonic() - start, case.expected_severity))
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description="Adversarial Stdlib Torture Auditor for qq")
    ap.add_argument("--selfhost", default="./bin/qq", help="Path to selfhost qq binary")
    ap.add_argument("--qq", default="./target/release/qqc", help="Path to Stage 0 qqc binary")
    ap.add_argument("-j", "--jobs", type=int, default=2, help="Concurrent case workers (default 2)")
    ap.add_argument(
        "--wave",
        default="all",
        choices=["all", "1", "2", "3"],
        help="Torture wave selection: 1, 2, 3, or all (default all)",
    )
    ap.add_argument(
        "--group",
        default="all",
        choices=["all"] + list(ALL_GROUPS.keys()),
        help="Stdlib group to torture-test",
    )
    host = [t for t in DIRECT if direct_runner(t, ROOT) == ()]
    ap.add_argument(
        "--backends",
        default=",".join([*host, "c11", "interp"]),
        help="Comma-separated direct targets, c11, interp, c11-sh or interp-sh (default %(default)s)",
    )
    ap.add_argument("--timeout", type=float, default=10.0, help="Per-test timeout in seconds")
    ap.add_argument("--verify-output", action="store_true", help="Require post-codegen verification for compiled backends")
    ap.add_argument("--json-out", default="", help="Optional path to write JSON results")
    ap.add_argument("-v", "--verbose", action="store_true", help="Print PASS cases too")
    args = ap.parse_args()

    if args.jobs < 1 or not math.isfinite(args.timeout) or args.timeout <= 0:
        ap.error("--jobs and --timeout must be positive, with a finite timeout")

    selfhost = str((ROOT / args.selfhost).resolve())
    stage0 = str((ROOT / args.qq).resolve())
    names = [s.strip() for s in args.backends.split(",") if s.strip()]
    if sys.platform == "linux":
        names = ["aarch64-linux" if n == "aarch64" else n for n in names]
    backends = []
    for name in dict.fromkeys(names):
        if name in DIRECT:
            runner = direct_runner(name, ROOT)
            if runner is None:
                ap.error(f"no executable runner for {name}")
            backends.append(Backend(name, selfhost, name, runner))
        elif name in ("c11", "interp", "c11-sh", "interp-sh"):
            compiler = selfhost if name.endswith("-sh") else stage0
            backends.append(Backend(name, compiler, "native" if name.startswith("c11") else "interp"))
        else:
            ap.error(f"unknown backend {name!r}")
    if not backends:
        ap.error("no backends selected")
    for be in backends:
        if not os.access(be.compiler, os.X_OK):
            ap.error(f"compiler not executable: {be.compiler}")

    cases: List[TortureCase] = []
    if args.group == "all":
        for fn in ALL_GROUPS.values():
            cases.extend(fn())
    else:
        cases.extend(ALL_GROUPS[args.group]())
    if args.wave != "all":
        want_wave = int(args.wave)
        cases = [c for c in cases if c.wave == want_wave]

    cases = [case for case in cases if any(be.accepts(case) for be in backends)]
    if not cases:
        ap.error("no runnable cases for the selected wave, group and backends")

    t_start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="qq_torture_") as td, ThreadPoolExecutor(args.jobs) as pool:
        workdir = Path(td)
        # Submit large cases first, then collect results in the original order.
        order = sorted(range(len(cases)), key=lambda i: -len(cases[i].code))
        jobs = {
            i: pool.submit(
                run_case, cases[i], workdir / f"case_{i:03d}_{cases[i].name}",
                backends, args.timeout, args.verify_output,
            )
            for i in order
        }
        reports = [jobs[i].result() for i in range(len(cases))]

    elapsed = time.monotonic() - t_start
    total_runs = sum(len(r.results) for r in reports)
    pass_runs = sum(1 for r in reports for b in r.results if b.status == "PASS")
    findings = [(r, b) for r in reports for b in r.results if b.status != "PASS"]
    unique_bug_cases = sorted({(r.group, r.name) for r, _ in findings})

    print(f"=== qq Adversarial Stdlib Torture ({len(cases)} cases, {total_runs} runs, {elapsed:.2f}s) ===")
    for be in backends:
        via = f" via {' '.join(be.runner)}" if be.runner else ""
        print(f"  {be.name} = {be.compiler}{via}")
    print(f"Results   : {pass_runs}/{total_runs} backend runs PASS | {len(unique_bug_cases)}/{len(cases)} cases surfaced bugs ({len(findings)} backend hits)")
    print()

    if args.verbose:
        print("| Group | Case | Backend | Status | Time | Detail |")
        print("|---|---|---|---|---|---|")
        for r in reports:
            for b in r.results:
                print(f"| `{r.group}` | `{r.name}` | `{b.backend}` | `{b.status}` | {b.elapsed_s:.2f}s | {b.detail} |")
        print()

    if findings:
        sev_order = {"P0_SOUNDNESS": 0, "P0_SECURITY": 1, "P0_HANG_DEADLOCK": 2, "P0_CRASH_OOM": 3, "P1_CRYPTO_WIRE": 4, "P1_CORRUPTION": 5, "P1_PARITY": 6}
        findings.sort(key=lambda x: (sev_order.get(x[1].severity, 9), x[0].group, x[0].name, x[1].backend))
        print("| Severity | Group | Case | Backend | Status | Summary |")
        print("|---|---|---|---|---|---|")
        for r, b in findings:
            print(f"| `{b.severity}` | `{r.group}` | `{r.name}` | `{b.backend}` | `{b.status}` | {b.detail} |")
    else:
        print("All torture cases passed across all backends!")

    if args.json_out:
        payload = {
            "elapsed_s": elapsed,
            "cases": len(cases),
            "runs": total_runs,
            "pass_runs": pass_runs,
            "findings": [
                {
                    "severity": b.severity,
                    "group": r.group,
                    "name": r.name,
                    "backend": b.backend,
                    "status": b.status,
                    "detail": b.detail,
                    "elapsed_s": b.elapsed_s,
                }
                for r, b in findings
            ],
        }
        Path(args.json_out).write_text(json.dumps(payload, indent=2))

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
