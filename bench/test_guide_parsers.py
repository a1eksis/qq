#!/usr/bin/env python3
"""Check compact SDK guide rows for parsing and replacing text."""

import argparse
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SIGNATURES = {
    "yaml": (
        "parse(src str, max_depth uint = 64, max_map_entries uint = _MAX_NODES) Doc!bad_yaml uses alloc",
        "Doc.get_path(path str) ?uint",
        "Entries.next() ?(str, uint)",
    ),
    "regex": (
        "compile(pat str) Regex!badregex uses alloc",
        "Regex.find_from(s str, pos uint) ?Match uses alloc",
        "Match.start uint",
        "Match.end uint",
        "Captures.get(i uint, s str) ?str",
    ),
    "csv": (
        "reader(src str, delim byte = ',') Reader",
        "Reader.next_row(out *Row) bool!badquote uses alloc",
        "Reader.next_field(scratch *str.Buf) ?Field!badquote uses alloc",
        "Field.val str",
        "Field.end_row bool",
        "Writer.end() uses alloc",
    ),
}


def check(qq: Path, std: Path) -> None:
    def guide(*modules: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(qq), "guide", "std", *modules],
            env=dict(os.environ, QQ_STD=str(std)),
            capture_output=True, text=True, timeout=20,
        )

    singles = {}
    for name, signatures in SIGNATURES.items():
        p = guide(name)
        assert p.returncode == 0 and not p.stderr, p
        row, = p.stdout.splitlines()
        header, *items = row.split("  ")
        assert header == f"std/{name}" and set(signatures) <= set(items), p
        assert len(row.encode()) <= 1200, p
        singles[name] = p.stdout

    batch = guide("std/csv.qq", "yaml", "csv", "std/regex", "std/yaml.qq")
    assert batch.returncode == 0 and not batch.stderr, batch
    assert batch.stdout == "".join(singles[name] for name in ("csv", "yaml", "regex")), batch

    for typo, module in (("yml", "yaml"), ("regx", "regex"), ("cv", "csv")):
        p = guide("yaml", typo)
        assert p.returncode == 2 and not p.stdout, p
        assert f"Did you mean std/{module}" in p.stderr, p


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--std", type=Path, default=ROOT / "std")
    args = parser.parse_args()
    check(args.qq.resolve(), args.std.resolve())
    print("parser guide rows, selection order, aliases, and suggestions passed")


if __name__ == "__main__":
    main()
