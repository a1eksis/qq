#!/usr/bin/env python3
"""Check control flow when the result of a terminating expression is discarded."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ENTRY = """stop() uint uses io: _=exit(17)
choose(ok bool) uint uses io:
 if ok { 8 } else { _=exit(18) }
main() uint uses io: if choose(true)==8: stop() else: 99
"""
VALID = (
    ("branch", "f(ok bool) uint uses panic: if ok { 8 } else { _=trap() }\n"),
    ("nested", "f(ok bool) uint uses panic: _=if ok: trap() else: assert(false)\n"),
)
INVALID = (
    ("discarded_value", "f() uint: _=8\n", "E116"),
    ("conditional_exit", "f(ok bool) uint uses panic: _=assert(ok)\n", "E116"),
    ("shadowed", "trap() {}\nf() uint: _=trap()\n", "E116"),
    ("missing_effect", "f() uint: _=exit(17)\n", "E105"),
)


def run(exe, source, *args):
    return subprocess.run(
        [exe, *args, source.name], cwd=source.parent,
        env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1"),
        capture_output=True, text=True, timeout=20, check=False,
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    p.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-diverging-discard-") as tmp:
        root = Path(tmp)
        entry = root / "entry.qq"
        entry.write_text(ENTRY, encoding="utf-8")
        for exe in (args.qqc.resolve(), args.qq.resolve()):
            for target in ("interp", "native"):
                result = run(exe, entry, "run", "-t", target)
                assert result.returncode == 17, (exe, target, result)
            for name, text, *error in VALID + INVALID:
                source = root / f"{name}.qq"
                source.write_text(text, encoding="utf-8")
                result = run(exe, source, "check", "--json")
                row = json.loads(result.stdout)
                assert result.returncode == bool(error), (exe, name, result)
                assert row["ok"] == (not error), (exe, name, row)
                assert [e["code"] for e in row.get("errors", [])] == error, (exe, name, row)
    print("PASS explicit discard preserves divergence in Stage 0 and Selfhost")


if __name__ == "__main__":
    main()
