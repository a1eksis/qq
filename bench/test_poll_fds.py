#!/usr/bin/env python3
"""Check Linux C11 descriptor handling, poll storage reuse and event clearing."""

import argparse
import os
from pathlib import Path
import platform
import subprocess
import tempfile

from test_reactor import DESCRIPTORS, ROOT

PROGRAM = """
extern hold(on uint) uses mem
main() int uses net mem:
 fds int[4098]; ev uint[4098]; rev uint[4098]
 for i..fds.len { fds[i]=-1; ev[i]=1 }
 for n in [32,33,65,513,4097,4098,65]:
  last=n-1
  fds[last]=0
  if poll_fds(fds.ptr,ev.ptr,rev.ptr,n,0)!=1||rev[last]!=1: return 1
  hold(1)
  fds[last]=-1
  if poll_fds(fds.ptr,ev.ptr,rev.ptr,n,0)!=0||rev[last]!=0: return 2
  fds[0]=0
  if poll_fds(fds.ptr,ev.ptr,rev.ptr,n,0)!=1||rev[0]!=1||rev[last]!=0: return 3
  fds[0]=-1
  hold(0)
 0
"""

OBSERVER = """
#include <stdint.h>
#include <stdlib.h>
static int held;
void hold(uint64_t on) { held = (int)on; }
void *__real_malloc(size_t);
void *__wrap_malloc(size_t n) {
    if (held) _Exit(91);
    return __real_malloc(n);
}
"""


def check(compiler, path):
    compiler = compiler.resolve()
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"))
    for case in DESCRIPTORS:
        subprocess.run([compiler, "run", "--release", "-t", "native", ROOT / "tests/qq" / f"{case}.qq"],
                       env=settings, check=True, timeout=60)
    src, out, watch, exe = (path / name for name in ("poll.qq", "poll.c", "watch.c", "poll"))
    src.write_text(PROGRAM)
    watch.write_text(OBSERVER)
    subprocess.run([compiler, "build", "-t", "c11", "--release", "-o", out, src],
                   env=settings, check=True, timeout=60)
    subprocess.run(["cc", "-std=c11", "-O2", "-pthread", out, watch, "-Wl,--wrap=malloc",
                    "-lm", "-o", exe], check=True, timeout=30)
    rd, wr = os.pipe()
    with os.fdopen(rd, "rb") as source, os.fdopen(wr, "wb") as dest:
        dest.write(b"x")
        dest.flush()
        subprocess.run([exe], stdin=source, check=True, timeout=10)
    print("PASS", compiler, "descriptor handling, poll growth, reuse and stale events")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    ap.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = ap.parse_args()
    if platform.system() != "Linux":
        print("SKIP poll allocation probe needs Linux linker wrapping")
        return
    for compiler in (args.qqc, args.qq):
        with tempfile.TemporaryDirectory() as tmp:
            check(compiler, Path(tmp))


if __name__ == "__main__":
    main()
