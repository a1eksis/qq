#!/usr/bin/env python3
"""Check C11 catch arms that exit before their final expression."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """
source(ok bool) uint!bad:
 if ok: return 7
 fail bad

mut trace uint = 0
mark(n uint) uses state: trace = trace * 10 + n
dead() str uses state:
 mark(9)
 "unreachable result"

leaving(ok, first bool) uint uses state:
 defer: mark(1)
 result = source(ok) catch {
  bad: {
   defer: mark(2)
   if first: return 42
   else: return 43
   mark(8)
   dead()
  }
 }
 result

failing(ok bool) uint!other uses state:
 defer: mark(3)
 result = source(ok) catch {
  bad: {
   defer: mark(4)
   fail other
   dead()
  }
 }
 result

joining(ok, early bool) uint:
 result = source(ok) catch {
  bad: {
   if early: return 61
   31 as u32
  }
 }
 result

main() uses io state:
 assert(leaving(false, true) == 42 && trace == 21)
 trace = 0
 assert(leaving(false, false) == 43 && trace == 21)
 trace = 0
 assert(leaving(true, false) == 7 && trace == 1)
 trace = 0
 forwarded = failing(false) catch { other: 73 }
 assert(forwarded == 73 && trace == 43)
 trace = 0
 preserved = failing(true) catch { other: 73 }
 assert(preserved == 7 && trace == 3)
 assert(joining(false, true) == 61 && joining(false, false) == 31 && joining(true, false) == 7)
 puts("catch values and cleanup agree")
"""


def check(compiler, cc, tmp):
    src, code, out = tmp / "catch.qq", tmp / "catch.c", tmp / "catch.exe"
    src.write_text(SOURCE)
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    for flags in (["--debug"], ["--release"]):
        for target in ("native", "c11"):
            artifact = code if target == "c11" else out
            subprocess.run([compiler, "build", "-t", target, *flags, "-o", artifact, src],
                           env=env, check=True, timeout=60)
            if target == "c11":
                subprocess.run([cc, "-std=c11", "-O0", code, "-lm", "-o", out],
                               check=True, timeout=30)
            assert subprocess.check_output([out], timeout=10) == b"catch values and cleanup agree\n"
            print("PASS", compiler, target, *flags)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_c11_dead_value_tail_") as work:
        for compiler in (args.qqc, args.qq):
            check(compiler.resolve(), args.cc, Path(work))
