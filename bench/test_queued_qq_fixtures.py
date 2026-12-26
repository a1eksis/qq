#!/usr/bin/env python3
"""Check exact active stdlib and HTTP QQ fixture cases on both compilers."""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]

FIXTURES = {
    "json": (
        "tests/qq/json.qq",
        (
            "json adversarial RFC 8259 rejections",
            "json cursor leaves failed advances and mismatched delimiters unconsumed",
            "json shortest finite floats and nonfinite rollback",
            "json ArrIter and ObjIter pull iteration with alloc, live views, and error checks",
            "json ObjIter keeps raw keys and validates the next separator at word boundaries",
            "json ObjIter scans compact key delimiters across word boundaries",
            "JSON unsigned member spans preserve numeric grammar and overflow",
        ),
        (
            ("Stage 0 interp", "qqc", "interp", False),
            ("Stage 0 native", "qqc", "native", False),
            ("Selfhost strict interp", "qq", "interp", True),
            ("Selfhost native", "qq", "native", False),
            ("Selfhost x86_64-linux", "qq", "x86_64-linux", False),
        ),
    ),
    "http_connection": (
        "tests/qq/http_connection_token_grammar.qq",
        (
            "outbound Connection options reject malformed token lists before dialing",
        ),
        (
            ("Stage 0 native", "qqc", "native", False),
            ("Selfhost native", "qq", "native", False),
            ("Selfhost x86_64-linux", "qq", "x86_64-linux", False),
        ),
    ),
}


def check(compiler: Path, label: str, target: str, strict: bool,
          sources: tuple[str, ...], expected: Counter) -> None:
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
        raise ValueError(f"{label} timed out") from error
    if result.returncode or result.stderr:
        raise ValueError(f"{label} failed\n{result.stdout}{result.stderr}")
    try:
        report = json.loads(result.stdout)
        cases = report["cases"]
        actual = Counter((case.get("file"), case.get("name")) for case in cases)
    except (KeyError, TypeError, json.JSONDecodeError) as error:
        raise ValueError(f"{label} emitted malformed test JSON\n{result.stdout}") from error
    total = expected.total()
    if (actual != expected or report.get("total") != total or report.get("passed") != total
            or report.get("failed") != 0 or report.get("skipped", 0) != 0
            or any(case.get("ok") is not True or case.get("skipped") for case in cases)):
        raise ValueError(f"{label} incomplete fixture report: {report}")


def run_fixture(fixture: str, cases: dict[str, tuple[str, ...]],
                runs: tuple[tuple[str, str, str, bool], ...]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target" / "release" / "qqc")
    args = parser.parse_args()
    try:
        expected = Counter((source, name) for source, names in cases.items() for name in names)
        for label, compiler_kind, target, strict in runs:
            compiler = args.qqc if compiler_kind == "qqc" else args.qq
            check(compiler, label, target, strict, tuple(cases), expected)
            print(f"PASS {fixture} {label} {expected.total()} cases", flush=True)
    except (KeyError, OSError, ValueError) as error:
        print(f"FAIL {fixture} {error}", file=sys.stderr)
        return 1
    return 0


def main(fixture: str) -> int:
    source, names, runs = FIXTURES[fixture]
    return run_fixture(fixture, {source: names}, runs)
