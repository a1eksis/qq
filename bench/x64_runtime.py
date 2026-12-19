#!/usr/bin/env python3
"""Cross-build x64 probes. Execute on the matching host or with --runner."""
import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

from validate_bins import validate_elf64, validate_pe64

ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1
PRODUCT = """\
mix(x,y uint) uint: umulh(x,y)
bump(p *uint) uint { n=*p; *p+=1; n }
main() uses io:
 x=0xdeadbeef0d15ea5e
 for i..2048:
  x=x*6364136223846793005+1
  y=(x<<32)^(i-0x12345678)
  print_u(mix(x,y)); print_u(umulh(x,0xaaaaaaaaaaaaaaab)); print_u(umulh(x+1,y*3))
 p=0xffffffffffffffff
 print_u(umulh(bump(&p),bump(&p)+0xc000000000000000))
 print_u(p)
"""


def products():
    x = 0xDEADBEEF0D15EA5E
    for i in range(2048):
        x = (x * 6364136223846793005 + 1) & MASK
        y = ((x << 32) ^ (i - 0x12345678)) & MASK
        yield x * y >> 64
        yield x * 0xAAAAAAAAAAAAAAAB >> 64
        yield ((x + 1) & MASK) * ((y * 3) & MASK) >> 64
    yield 0xBFFFFFFFFFFFFFFF
    yield 1


def check(args, target, directory):
    windows = target == "x64-windows"
    src = directory / "product.qq"
    src.write_text(PRODUCT)
    exe = directory / ("product.exe" if windows else "product")
    subprocess.run([args.qq, "build", "-t", target, "-o", exe, src], check=True)
    if shutil.which("file") and shutil.which("objdump"):
        print(validate_pe64(exe, target) if windows else validate_elf64(exe, 62, target))
    native = platform.machine().lower() in ("amd64", "x86_64") and platform.system() == (
        "Windows" if windows else "Linux")
    if not native and not args.runner:
        print(f"{target} cross-built only")
        return
    cmd = [args.runner, exe] if args.runner else [exe]
    out = subprocess.check_output(cmd, timeout=30).splitlines()
    expected = [str(v).encode() for v in products()]
    assert len(out) == len(expected), (len(out), len(expected))
    for i, (got, want) in enumerate(zip(out, expected)):
        assert got == want, (target, i, got, want)
    print(f"{target} {len(out)} arithmetic results passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", default=ROOT / "bin/qq")
    parser.add_argument("--target", choices=("x64-linux", "x64-windows"))
    parser.add_argument("--runner", help="executable that runs a cross-built binary")
    opts = parser.parse_args()
    if opts.runner and not opts.target:
        parser.error("--runner requires --target")
    os.environ.setdefault("QQ_STD", str(ROOT / "std"))
    with tempfile.TemporaryDirectory() as td:
        for t in ([opts.target] if opts.target else ("x64-linux", "x64-windows")):
            check(opts, t, Path(td))
