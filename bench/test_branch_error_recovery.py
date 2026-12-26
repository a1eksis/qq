#!/usr/bin/env python3
"""Keep a branch's type error when the other branch exits."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
STATE = """import std/owned_map

pub struct State:
 table owned_map.OwnedStrMap<uint>
"""
MAIN = """import state
import std/owned_map

_optional(s *state.State) uint:
 n = s.table.get("key") else:
  return 9
 n

_match(s *state.State, b bool) uint:
 n = match b:
  true: s.table.get("key")
  false: return 8
 n ?? 11

main() uint uses alloc:
 use s = state.State{table=owned_map.new<uint>()}
 if _optional(&s) != 9 || _match(&s, true) != 11 || _match(&s, false) != 8: return 1
 s.table.set("key", 23)
 if _optional(&s) != 23 || _match(&s, true) != 23: return 2
 0
"""
VOID = """nop() {}
probe(b bool) uint:
 n = if b { nop() } else { return 1 }
 0
"""
# This cycle settles in Stage 0 after the last arm supplies its type.
STAGE0_CYCLE = """probe(k uint):
 match k:
  0: factory()()
  1: return probe(2)
  _: none ?? 11

factory(): leaf

leaf(): probe(2)

main() uint:
 if probe(2) != 11: return 1
 0
"""


def run(exe: Path, source: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(exe), *args, source.name],
        cwd=source.parent,
        env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1"),
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )


def check(exe: Path, source: Path, expected: list[tuple[str, str, int]]) -> None:
    proc = run(exe, source, "check", "--json")
    case = (exe, source.name, proc.returncode, proc.stdout, proc.stderr)
    assert proc.returncode == 1 and proc.stdout, case
    row = json.loads(proc.stdout)
    assert row.get("ok") is False, case
    errors = row["errors"]
    assert [(e["code"], Path(e["file"]).name, e["line"]) for e in errors] == expected, case
    if expected[0][0] == "E102":
        assert "unknown generic type 'OwnedStrMap'" in errors[0]["msg"], case
    else:
        assert "expression must produce a value" in errors[0]["msg"], case


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    for exe in (args.qqc.resolve(), args.qq.resolve()):
        with tempfile.TemporaryDirectory(prefix="qq-branch-error-") as raw:
            root = Path(raw)
            state = root / "state.qq"
            source = root / "main.qq"
            source.write_text(MAIN, encoding="utf-8")
            state.write_text(STATE, encoding="utf-8")
            proc = run(exe, source, "run", "-t", "interp")
            assert proc.returncode == 0, (exe, source.name, proc.returncode, proc.stdout, proc.stderr)

            state.write_text(STATE.replace("owned_map.OwnedStrMap", "OwnedStrMap"), encoding="utf-8")
            check(exe, source, [("E102", "state.qq", 4)])

            source.write_text(VOID, encoding="utf-8")
            check(exe, source, [("E116", "main.qq", 3)])

            if exe == args.qqc.resolve():
                source.write_text(STAGE0_CYCLE, encoding="utf-8")
                proc = run(exe, source, "run", "-t", "interp")
                assert proc.returncode == 0, (exe, source.name, proc.returncode, proc.stdout, proc.stderr)
    print("PASS branch error recovery in Stage 0 and Selfhost")


if __name__ == "__main__":
    main()
