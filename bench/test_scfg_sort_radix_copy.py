#!/usr/bin/env python3
"""Keep typed radix scratch copies clean in both safety checkers."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """import std/sort
sort_keys(a *uint, n uint) uses mem: sort.sort_u64(a,n)
"""


def check(binary, path, cutover):
    command = [str(binary), "check", "--no-cache", "--json"]
    if cutover:
        command.append("--safety-cfg-cutover")
    command.append(str(path))
    process = subprocess.run(command, cwd=ROOT,
                             env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1"),
                             text=True, capture_output=True, timeout=60)
    try:
        report = json.loads(process.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(f"invalid JSON from {binary}: {process.stderr[:500]}") from error
    errors = report.get("errors", [])
    if process.returncode or errors:
        rows = [(row.get("code"), row.get("file"), row.get("line"), row.get("col"))
                for row in errors]
        raise RuntimeError(f"{binary} {'cutover' if cutover else 'legacy'} reported {rows}")
    if cutover:
        status = report.get("safety_cfg_cutover", {})
        coverage = status.get("function_coverage", [])
        radix = [row for row in coverage if row.get("file", "").endswith("/std/sort_radix.qq")]
        if (status.get("checker") != "scfg" or status.get("complete") is not True
                or status.get("summaries_converged") is not True or status.get("fns_checked", 0) == 0
                or not radix or not any(row.get("checked", 0) for row in radix)):
            raise RuntimeError(f"{binary} did not check the radix implementation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", required=True, type=Path)
    parser.add_argument("--selfhost", required=True, type=Path)
    args = parser.parse_args()
    binaries = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*binaries):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_sort_radix_", dir=ROOT / "target") as folder:
        path = Path(folder) / "sort_radix.qq"
        path.write_text(SOURCE, encoding="utf-8")
        for binary in binaries:
            check(binary, path, False)
            check(binary, path, True)
    print("Radix scalar-copy parity passed on Stage 0 and Selfhost")


if __name__ == "__main__":
    main()
