#!/usr/bin/env python3
"""Check context cancellation and deadlines on both compiler generations."""
import argparse
from collections import Counter
from pathlib import Path
import sys

from test_stdlib_inline import ROOT, check

SOURCE = "std/context.qq"
EXPECTED = Counter((SOURCE, name) for name in (
    "contexts support shared reads across workers",
    "shared cancellation wakes a worker",
    "shared cancellation wakes all waiters",
    "ancestor cancellation wakes a child waiter",
    "deep context chains retain cancellation ancestors",
    "background, earliest deadline, and timeout saturation",
))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    runs = (
        (args.qqc, "Stage 0 native", "native", False),
        (args.qq, "Selfhost strict interp", "interp", True),
        (args.qq, "Selfhost x86_64-linux", "x86_64-linux", False),
    )
    try:
        for compiler, label, target, strict in runs:
            check(compiler, target, strict, (SOURCE,), EXPECTED)
            print(f"PASS context {label} {EXPECTED.total()} cases", flush=True)
    except (OSError, ValueError) as error:
        print(f"FAIL context {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
