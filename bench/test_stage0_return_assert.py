#!/usr/bin/env python3
"""Check that a known failing assertion has no aggregate return path."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """struct Pair: a,b uint
fallback() ?Pair: Pair{6,7}
record(early bool) uses io:
 defer: puts("record cleanup")
 if early: return assert(false)
 Pair{4,5}
optional(early bool) uses io:
 defer: puts("optional cleanup")
 if early:
  return assert(false)
 fallback()
predicate(flag bool) bool uses io:
 puts("predicate")
 flag
main() uses io:
 mode=arg(1)
 if mode=="record": print_u(record(true).a)
 if mode=="optional": print_u((optional(true) ?? Pair{0,0}).a)
 assert(predicate(mode!="dynamic"))
 print_u(record(false).a)
 print_u((optional(false) ?? Pair{0,0}).a)
"""


def expect(command, where, settings, symbolized=False):
    cases = (
        ("ok", 0, "predicate\nrecord cleanup\n4\noptional cleanup\n6\n", None),
        ("record", 1, "", 5),
        ("optional", 1, "", 10),
        ("dynamic", 1, "predicate\n", 19),
    )
    for mode, code, output, trap_line in cases:
        r = subprocess.run([*command, mode], cwd=where, env=settings,
                           capture_output=True, text=True, timeout=20)
        assert (r.returncode, r.stdout) == (code, output), (mode, r)
        if trap_line is None:
            assert not r.stderr, (mode, r)
        else:
            assert "0x01" in r.stderr, (mode, r)
            if symbolized:
                assert f"return_assert.qq:{trap_line}" in r.stderr, (mode, r)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--std", type=Path, default=ROOT / "std")
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    compiler = args.qqc.resolve()
    settings = dict(os.environ, QQ_STD=str(args.std.resolve()), QQ_NO_CACHE="1")
    with tempfile.TemporaryDirectory(prefix="qq_stage0_return_assert_") as td:
        root = Path(td)
        src, code, exe = (root / name for name in ("return_assert.qq", "return_assert.c", "return_assert"))
        src.write_text(SOURCE, encoding="utf-8")
        expect([compiler, "run", "-t", "interp", src, "--"], root, settings)
        for target in ("native", "c11"):
            for flags in (["--debug"], ["--release", "-g"]):
                output = code if target == "c11" else exe
                subprocess.run([compiler, "build", "-t", target, *flags, "-o", output, src],
                               cwd=root, env=settings, check=True, timeout=60)
                if target == "c11":
                    subprocess.run([args.cc, "-std=c11", "-O0", code, "-lm", "-o", exe],
                                   cwd=root, env=settings, check=True, timeout=30)
                expect([exe], root, settings, symbolized=True)
                print("PASS Stage 0 aggregate assertion return", target, *flags)
        print("PASS Stage 0 aggregate assertion return interp")


if __name__ == "__main__":
    main()
