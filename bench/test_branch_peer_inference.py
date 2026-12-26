#!/usr/bin/env python3
"""Infer recursive branch results without losing established context."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
RECURSIVE_IF = """enum Result: More(*Result), Done

probe(k uint):
 if k == 0:
  match probe(1):
   .More(next): *next
   _: none ?? Result.Done
 else: none ?? Result.Done

main() uint:
 match probe(0):
  .Done: 0
  _: 1
"""
RECURSIVE_MATCH = """enum Result: More(*Result), Done

probe(k uint):
 match k:
  0:
   match probe(1):
    .More(next): *next
    _: none ?? Result.Done
  _: none ?? Result.Done

main() uint:
 match probe(0):
  .Done: 0
  _: 1
"""
KNOWN_HINTS = """import tags

pick_byte(k uint) byte:
 match k:
  0: return 8
  1: none ?? 255
  _: 7

pick_tag(k uint) tags.Tag:
 match k:
  0: return tags.Tag.One
  1: .Two
  _: .One

pick_float(k uint, b f32):
 match k:
  0: 2
  1: b
  _: 3

main() uint:
 if pick_byte(1) != 255 || pick_tag(1) != tags.Tag.Two: return 1
 if sizeof(pick_float(0, 0.5)) != sizeof(f32) || pick_float(1, 0.5) != 0.5: return 2
 0
"""
UNKNOWN = """probe(k uint):
 match k:
  0: missing
  1: .{n=1}
  _: 7
"""
FALLTHROUGH = """nop() {}
probe(k uint) uint:
 n = match k:
  0: nop()
  1: return 1
  _: 7
 n
"""


def run(exe: Path, source: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(exe), *args, source.name], cwd=source.parent,
        env=dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_NO_CACHE="1"),
        capture_output=True, text=True, timeout=25, check=False,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq-branch-peer-") as raw:
        project = Path(raw)
        (project / "tags.qq").write_text("pub enum Tag: One, Two\n", encoding="utf-8")
        for exe in (args.qqc.resolve(), args.qq.resolve()):
            for name, text in (("recursive_if", RECURSIVE_IF), ("recursive_match", RECURSIVE_MATCH),
                               ("known_hints", KNOWN_HINTS)):
                source = project / f"{name}.qq"
                source.write_text(text, encoding="utf-8")
                for target in ("interp", "native"):
                    proc = run(exe, source, "run", "-t", target)
                    assert proc.returncode == 0, (exe, name, target, proc)

            for name, text, expected in (("unknown", UNKNOWN, [("E108", 3)]),
                                          ("fallthrough", FALLTHROUGH, [("E116", 6)])):
                source = project / f"{name}.qq"
                source.write_text(text, encoding="utf-8")
                proc = run(exe, source, "check", "--json")
                assert proc.returncode == 1 and proc.stdout, (exe, name, proc)
                row = json.loads(proc.stdout)
                actual = [(e["code"], e["line"]) for e in row["errors"]]
                assert not row["ok"] and actual == expected, (exe, name, row)
    print("PASS recursive branch hints in Stage 0 and Selfhost")


if __name__ == "__main__":
    main()
