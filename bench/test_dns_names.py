#!/usr/bin/env python3
"""Run DNS wire bounds fixtures across Stage 0 and Selfhost targets."""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCES = (
    Path("tests/qq/dns_names.qq"),
    Path("tests/qq/dns_legacy_rdata_compression.qq"),
    Path("tests/qq/dns_minfo_compression.qq"),
)
EXPECTED = Counter((str(SOURCES[0]), name) for name in (
    "DNS presentation escapes require exact decimal escapes",
    "Compressed DNS questions share one rendered name budget",
    "Explicit DNS budget includes every repeated name and every escape",
    "DNS message length excludes the destination prefix and includes record metadata",
    "An encoder cannot emit a misplaced, repeated or non-root EDNS OPT record",
    "EDNS option lengths are bounded by RDLEN and unknown options remain opaque",
    "DNS label boundaries survive the local bitmap cutoff and the last 14-bit offset",
    "Truncated domain-name RDATA does not bleed label-start bits into later compression pointers",
    "DNS decoding rejects SRV target compression forbidden by RFC 2782",
    "Valid uncompressed SRV targets remain compression pointer sources",
    "DNS rejects malformed A and AAAA RDATA lengths",
    "DNS preserves non-IN A and AAAA data",
    "DNS message decoder validates CNAME RDATA",
    "DNS message decoder validates MX RDATA",
    "DNS message decoder validates SRV RDATA",
    "DNS message decoder validates TXT RDATA",
    "DNS message decoder validates SOA RDATA",
    "DNS message decoder rejects compressed and malformed DNAME RDATA",
    "DNS DNAME RDATA stays an uncompressed source for later name pointers",
    "The DNS wire limit includes the root and counts escaped octets once",
    "An SOA mailbox can reuse the primary server name in the same record",
    "RFC 5952 recommends mixed notation for IPv4-mapped AAAA values",
))
EXPECTED.update((str(SOURCES[1]), name) for name in (
    "RFC 1035 MD RDATA remains a compression target",
    "RFC 1035 MF RDATA remains a compression target",
    "RFC 1035 MB RDATA remains a compression target",
    "RFC 1035 MG RDATA remains a compression target",
    "RFC 1035 MR RDATA remains a compression target",
    "RFC 1035 MD RDATA rejects a truncated name",
    "RFC 1035 MF RDATA rejects a truncated name",
    "RFC 1035 MB RDATA rejects a truncated name",
    "RFC 1035 MG RDATA rejects a truncated name",
    "RFC 1035 MR RDATA rejects a truncated name",
))
EXPECTED.update((str(SOURCES[2]), name) for name in (
    "MINFO EMAILBX may target RMAILBX and later names may target EMAILBX",
    "MINFO requires exactly two bounded domain names",
    "MINFO does not expose its first name when the second has trailing bytes",
))


def check(compiler: Path, target: str, strict: bool, expected: Counter) -> None:
    command = [str(compiler.resolve()), "test", "--json", "--release", "--warn-leaks",
               "-t", target]
    if strict:
        command.append("--strict-borrows")
    command.extend(str(source) for source in SOURCES)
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
        actual = Counter((case.get("file"), case.get("name")) for case in cases)
        total, passed, failed = report["total"], report["passed"], report["failed"]
        skipped = report.get("skipped", 0)
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"{compiler.name} {target} emitted malformed test JSON: {error}") from error
    expected_total = expected.total()
    if (actual != expected or total != expected_total or passed != expected_total
            or failed != 0 or skipped != 0
            or any(case.get("ok") is not True or case.get("skipped") for case in cases)):
        raise ValueError(f"{compiler.name} {target} incomplete DNS report: {report}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", required=True, type=Path)
    parser.add_argument("--selfhost", required=True, type=Path)
    args = parser.parse_args()
    expected = EXPECTED
    runs = ((args.stage0, "interp", False, "Stage 0 interpreter"),
            (args.stage0, "native", False, "Stage 0 native"),
            (args.selfhost, "interp", True, "Selfhost strict interpreter"),
            (args.selfhost, "native", False, "Selfhost native"),
            (args.selfhost, "x86_64-linux", False, "Selfhost x86-64"),
            (args.selfhost, "aarch64-linux", False, "Selfhost AArch64"),
            (args.selfhost, "wasm32", False, "Selfhost WASM"))
    for compiler, target, strict, label in runs:
        check(compiler, target, strict, expected)
        print(f"PASS {label} {expected.total()} DNS tests", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        raise SystemExit(1)
