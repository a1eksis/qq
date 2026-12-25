#!/usr/bin/env python3
"""Check raw function identity across independently compiled native units."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MARKER = 123456789
ERRORS = {41: "f != inc", 42: "f == other", 43: "wrong indirect result"}


def program():
    # Keep inc tiny. Spread its consumers over several 16 KiB chunks.
    workers = range(48)
    bodies = "".join(f"""
worker{i}(f fn(uint) uint,n uint) int:
 if f!=inc: return 41
 if f==other: return 42
 if f(n+{MARKER})!=n+{MARKER + 1}: return 43
 0
""" for i in workers)
    calls = "".join(f" r{i}=worker{i}(inc,{i})\n if r{i}!=0: return r{i}\n" for i in workers)
    # Cross both splitters' 512 KiB threshold without generating thousands of functions.
    return f"""inc(x uint) uint: x+1
other(x uint) uint: x+2
{bodies}
main() int uses io:
 if args_len()==128: puts("{'x' * (512 * 1024)}")
{calls} 0
"""


# Count units containing the workers' literal, independent of generated function names.
WRAPPER = """#!/bin/sh
for arg do
    case "$arg" in
        *.c) grep -l "$QQ_MARKER" "$arg" >> "$QQ_UNITS" ;;
    esac
done
exec "$QQ_CLANG" "$@"
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    clang = shutil.which("clang")
    if not clang:
        parser.error("clang required")
    failed = False
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src, exe, units = root / "identity.qq", root / "identity", root / "units"
        src.write_text(program())
        wrapper = root / "clang"
        wrapper.write_text(WRAPPER)
        wrapper.chmod(0o755)
        settings = dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"], QQ_STD=str(ROOT / "std"),
                        QQ_CLANG=clang, QQ_MARKER=str(MARKER), QQ_UNITS=str(units))
        for compiler in (args.qq, args.qqc):
            for flags in ([], ["--release"]):
                exe.unlink(missing_ok=True)
                units.write_text("")
                subprocess.run([compiler.resolve(), "build", "-t", "native", *flags, "-O2", "-o", exe, src],
                               env=settings, check=True, timeout=60)
                count = len(set(units.read_text().splitlines()))
                rc = subprocess.run([exe], timeout=10).returncode
                label = f"{compiler.name} {'release' if flags else 'dev'} -O2 ({count} worker units)"
                if count < 2 or rc:
                    reason = "expected workers in multiple C units" if count < 2 else ERRORS.get(rc, f"exit {rc}")
                    print("FAIL", label, reason)
                    failed = True
                else:
                    print("PASS", label, "shared function identity")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
