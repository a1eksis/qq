#!/usr/bin/env python3
"""Check paired JSON lookup with both compiler generations."""
import argparse
from collections import Counter
from pathlib import Path
import sys

from test_stdlib_inline import ROOT, check

SOURCE = "tests/qq/json_obj_get_pair.qq"
EXPECTED = Counter((SOURCE, name) for name in (
    "json obj_get_pair returns first decoded duplicate and raw nested value",
    "json obj_get_pair scans short SWAR tails safely",
    "json obj_get_pair matches literals and rejects scalar continuations",
    "json obj_get_pair compares short keys with their delimiter bytes",
    "json obj_get_pair does not match escaped raw key spellings",
    "json obj_get_pair validates UTF-8 in short keys",
    "json obj_get_pair matches empty and six-byte keys before duplicates",
    "json single-key lookup commits only after the last valid member",
))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    runs = (
        (args.qqc, "Stage 0 interp", "interp", False),
        (args.qqc, "Stage 0 native", "native", False),
        (args.qq, "Selfhost strict interp", "interp", True),
        (args.qq, "Selfhost native", "native", False),
        (args.qq, "Selfhost x86_64-linux", "x86_64-linux", False),
    )
    try:
        for compiler, label, target, strict in runs:
            check(compiler, target, strict, (SOURCE,), EXPECTED)
            print(f"PASS json_obj_get_pair {label} {EXPECTED.total()} cases", flush=True)
    except (OSError, ValueError) as error:
        print(f"FAIL json_obj_get_pair {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
