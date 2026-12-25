#!/usr/bin/env python3
"""Check implicit C11 dependencies while an unused function imports a large runtime."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = """
import std/bytes
mut seed uint = bswap64(0x0100000000000000)
struct Counter: n uint
struct Unused: discarded word[257]
Counter.close() uses io: print_u(popcnt(n))
apply(f fn(uint) uint,n uint) uint: f(n)
scale(n uint) uint: umulh(n,~0)
unused(s str,n uint) uint uses alloc:
 use b=str.buf_with_cap(64)
 b.push(s)
 u=Unused{}
 (bytes.crc32(b.as_str()) as uint)/n+u.discarded[n] as uint
main() uses io state:
 use c=Counter{n=apply(scale,seed+7)}
 print_u(c.n)
"""


def check(compiler, cc, tmp):
    src, out, exe = tmp / "reach.qq", tmp / "reach.c", tmp / "reach"
    src.write_text(PROGRAM)
    for flags in ([], ["--release"]):
        subprocess.run([compiler, "build", "-t", "c11", *flags, "-o", out, src],
                       env=dict(os.environ, QQ_STD=str(ROOT / "std")), check=True, timeout=60)
        code = out.read_text()
        dead = ("_qq_ct[", "qq_crc32_", "qq_alloc(", "qq_udiv(", "qq_idx(", "qq_sl_len(",
                "qqm_discarded", "qq_f2i(", "qq_f2u(", "qq_str_eq(", "qq_shrs(")
        extra = [s for s in dead if s in code]
        if extra:
            raise SystemExit(f"{compiler} {flags} emitted unused helpers {extra}")
        subprocess.run([cc, "-std=c11", "-O2", out, "-lm", "-o", exe], check=True, timeout=30)
        got = subprocess.check_output([exe], timeout=10, text=True)
        if got != "7\n3\n":
            raise SystemExit(f"{compiler} {flags} unexpected result {got!r}")
        print("PASS", compiler, flags, "global initializer, callback, close and dead helpers")

    if sys.platform.startswith("linux"):
        # The portable accept path closes the descriptor if setting CLOEXEC fails.
        src.write_text("unused() int uses io: close_fd(0)\nmain() uses net: _=tcp_accept(0)\n")
        subprocess.run([compiler, "build", "--release", "-t", "c11", "-o", out, src],
                       env=dict(os.environ, QQ_STD=str(ROOT / "std")), check=True, timeout=60)
        subprocess.run([cc, "-std=c11", "-U__linux__",
                        "-Werror=implicit-function-declaration", "-fsyntax-only", out], check=True, timeout=30)
        print("PASS", compiler, "portable TCP accept without an explicit close")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        for binary in (args.qq, args.qqc):
            check(binary.resolve(), args.cc, Path(work))
