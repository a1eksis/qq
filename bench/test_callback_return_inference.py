#!/usr/bin/env python3
"""Infer recursive function results through a returned callback."""
import argparse
from itertools import permutations
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ARMS = ("  0: factory()()\n", "  1: return probe(2)\n", "  _: 11\n")
PROGRAM = """probe(k uint):
 match k:
{arms}
factory(): leaf

leaf(): probe(2)

main() uint:
{checks}
 0
"""
LITERAL_CHECK = " if probe(2) != 11: return 1"
RUNTIME_ARMS = ARMS[0] + "  1: return probe(3)\n  _: none ?? (10 + k)\n"
RUNTIME_CHECKS = """ if probe(0) != 12: return 1
 if probe(1) != 13: return 2
 if probe(2) != 12: return 3
 if probe(9) != 19: return 4"""
VOID = """leaf() {}
factory(): leaf

main() uint:
 if factory()() != 11: return 1
 0
"""
NOT_CALLABLE = """leaf() {}
factory(): leaf()
main(): factory()()
"""

GENERIC_TAIL = """struct Item: n uint

read<T>(v T) uint: v.n

read_later(): read(factory()())

main() uint:
 if read_later() != 41: return 1
 0

factory(): leaf

leaf(): Item{41}
"""


def invoke(exe, source, *args):
    return subprocess.run(
        [exe, *args, source.name],
        cwd=source.parent,
        env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1"),
        capture_output=True,
        text=True,
        timeout=30,
    )


def check(exe, source, errors=()):
    result = invoke(exe, source, "check", "--json")
    assert result.stdout, (exe, source, result)
    report = json.loads(result.stdout)
    assert result.returncode == bool(errors) and report["ok"] == (not errors), result
    assert tuple((row["line"], row["code"]) for row in report.get("errors", ())) == errors, report
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-callback-return-") as tmp:
        source = Path(tmp) / "main.qq"
        for exe in (args.qqc.resolve(), args.qq.resolve()):
            for order in permutations(ARMS):
                source.write_text(PROGRAM.format(arms="".join(order), checks=LITERAL_CHECK), encoding="utf-8")
                check(exe, source)
            runtime = PROGRAM.format(arms=RUNTIME_ARMS, checks=RUNTIME_CHECKS)
            source.write_text(runtime, encoding="utf-8")
            for target in ("interp", "native"):
                result = invoke(exe, source, "run", "-t", target)
                assert result.returncode == 0, (exe, target, result)
            source.write_text(VOID, encoding="utf-8")
            check(exe, source, ((5, "E116"),))
            source.write_text(NOT_CALLABLE, encoding="utf-8")
            report = check(exe, source, ((3, "E110"),))
            assert "cannot call value of type 'void'" in report["errors"][0]["msg"], report
        # Stage 0 separately instantiates read<uint> before the callback settles.
        source.write_text(GENERIC_TAIL, encoding="utf-8")
        check(args.qq.resolve(), source)
        result = invoke(args.qq.resolve(), source, "run", "-t", "interp")
        assert result.returncode == 0, result
    print("PASS recursive callback return inference in Stage 0 and Selfhost")


if __name__ == "__main__":
    main()
