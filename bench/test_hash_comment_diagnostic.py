#!/usr/bin/env python3
"""Report the spelling of line comments without parsing the invalid comment text."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """# accidental top-level comment
///# text inside a doc comment
main() uint:
 \t # consume 'var'
 v = (1
  # text with an unmatched )
  + 2)
      # excessive indentation before a comment
 if v != 3 { # a quote 'var'
  return 1
 }
 if "#".len != 1 || '#' != 35: return 2
 0 # comment at EOF"""
POSITIONS = [(1, 1), (4, 4), (6, 3), (8, 7), (9, 14), (13, 4)]
MESSAGE = "replace '#' with '//' to start a line comment"


def run(exe: Path, source: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(exe), *args, source.name], cwd=source.parent,
        env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1"),
        capture_output=True, text=True, timeout=20, check=False,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    repair = SOURCE.splitlines()
    for line, col in POSITIONS:
        row = repair[line - 1]
        assert row[col - 1] == "#", (line, col, row)
        repair[line - 1] = row[:col - 1] + "//" + row[col:]
    expected = [("E006", line, col, MESSAGE) for line, col in POSITIONS]
    with tempfile.TemporaryDirectory(prefix="qq-hash-comment-") as raw:
        source = Path(raw) / "main.qq"
        for exe in (args.qqc.resolve(), args.qq.resolve()):
            for ending in ("\n", "\r\n"):
                source.write_bytes(SOURCE.replace("\n", ending).encode())
                proc = run(exe, source, "check", "--json")
                assert proc.returncode == 1 and proc.stdout, (exe, proc)
                row = json.loads(proc.stdout)
                actual = [(e["code"], e["line"], e["col"], e["msg"]) for e in row["errors"]]
                assert not row["ok"] and actual == expected, (exe, repr(ending), actual)

                source.write_bytes(ending.join(repair).encode())
                proc = run(exe, source, "run", "-t", "interp")
                assert proc.returncode == 0, (exe, repr(ending), proc)
    print("PASS hash comment diagnostics in Stage 0 and Selfhost")


if __name__ == "__main__":
    main()
