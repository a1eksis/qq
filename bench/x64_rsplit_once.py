#!/usr/bin/env python3
"""Check direct x86-64 lowering preserves the last-match split operation."""
from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PROGRAM = r'''import std/str
main() int uses io alloc:
 s = "select<T>(cb Fn(T) T uses io"
 i = str.rfind(s, " ") ?? 999
 io.println(s[..i])
 io.println(s[i + 1..])
 left, right = str.rsplit_once(s, " ") else return 2
 io.println(left)
 io.println(right)
 if pair = str.rsplit_once(s, " "):
  io.println(pair.0)
  io.println(pair.1)
 path = "a/b/c"
 left, right = str.rsplit_once(path, "/") else return 3
 io.println(left)
 io.println(right)
 0
'''
EXPECTED = """select<T>(cb Fn(T) T uses
io
select<T>(cb Fn(T) T uses
io
select<T>(cb Fn(T) T uses
io
a/b
c
"""


def run(exe: Path, *args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(exe), *args], cwd=cwd, env={**os.environ, "QQ_STD": str(ROOT / "std")},
        capture_output=True, text=True, check=False,
    )


def check(qq: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="qq_x64_rsplit_") as tmp:
        td = Path(tmp)
        src = td / "probe.qq"
        out = td / "probe"
        src.write_text(PROGRAM)
        build = run(qq, "build", "--release", "-t", "x86_64-linux",
                    "--verify-output", "-o", str(out), str(src), cwd=td)
        assert build.returncode == 0, build.stderr
        got = subprocess.run([str(out)], cwd=td, capture_output=True, text=True, check=False)
        assert got.returncode == 0, got.stderr
        assert got.stdout == EXPECTED, repr(got.stdout)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq-x64")
    args = parser.parse_args()
    check(args.qq.resolve())
    print(f"{args.qq}: x86-64 rsplit_once passed")
