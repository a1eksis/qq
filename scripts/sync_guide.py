#!/usr/bin/env python3
"""Check the everyday signatures in the qq skill. Pass --write to refresh them."""

import argparse
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills/qq/SKILL.md"
START = "<!-- qq guide std -->\n```text\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    text = SKILL.read_text(encoding="utf-8")
    before, marker, rest = text.partition(START)
    old, end, after = rest.partition("\n```\n")
    if not marker or not end or START in rest:
        parser.error(f"expected one fenced qq guide std block in {SKILL}")
    os.environ["QQ_STD"] = str(ROOT / "std")
    result = subprocess.run([args.qq, "guide", "std"], stdout=subprocess.PIPE, encoding="utf-8")
    if result.returncode:
        raise SystemExit(result.returncode)
    guide = result.stdout.removesuffix("\n")
    if not guide.startswith("std/") or "\n```" in guide:
        parser.error("unexpected output from qq guide std")
    if guide == old:
        return
    if not args.write:
        raise SystemExit("Stale qq skill. Run python3 scripts/sync_guide.py --write")
    SKILL.write_bytes((before + marker + guide + end + after).encode())


if __name__ == "__main__":
    main()
