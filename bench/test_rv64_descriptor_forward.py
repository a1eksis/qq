#!/usr/bin/env python3
"""Check RV64 by-value descriptor forwarding and caller frame use."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

from direct_host import direct_runner
from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """
forward(s str, data const []u16, n uint) uint:
 x = measure(s, data, n)
 x + s.len

measure(s str, data const []u16, n uint) uint:
 if data.len == 0: return s.len + n
 (s[0] as uint) * 100 + s.len * 101 + (data[0] as uint) * 13 + data[2] as uint + n

mut trace uint = 0

choose(s str, n uint) str uses state:
 trace = trace * 10 + n
 s

mark(n uint) uint uses state:
 trace = trace * 10 + n
 n

ordered(s str, data const []u16) uint uses state:
 v = measure(s=s, n=mark(2), data=data)
 v * 10 + trace

reordered(data const []u16) uint uses state:
 trace = 0
 v = measure(n=mark(3), data=data, s=choose("Z", 4))
 v * 100 + trace

take(buf bytes, n uint) uint:
 buf[0] += n as byte
 buf.len * 100 + buf[0] as uint

forward_bytes(buf bytes) uint:
 s = take(buf, 3)
 s + buf[0] as uint

split_view(a, b const []u16) uint:
 a = a[1..]
 a.len * 100 + b.len * 10 + a[0] as uint

same_view(data const []u16) uint:
 split_view(data, data) + data.len * 1000

struct Result: x, y uint
struct Scale: factor uint

Scale.pick(a, b, c, d, e, f, g uint, data const []u16) Result:
 Result{self.factor * (a+b+c+d+e+f+g) + data[0] as uint, data[2] as uint}

stack_args(s *Scale, data const []u16) Result:
 s.pick(1, 2, 3, 4, 5, 6, 7, data)

main() uses io state:
 a u16[3] = [11,29,7]
 data const []u16 = a[..]
 print_u(forward("echo", data, 5))
 print_u(ordered("echo", data))
 print_u(reordered(data))
 b byte[3] = [7,11,29]
 v bytes = b[..]
 print_u(forward_bytes(v))
 print_u(same_view(data))
 scale = Scale{3}
 got = stack_args(&scale, data)
 print_u(got.x * 100 + got.y)
 if args_len() > 1:
  print_u(forward("echo", data[..2], 5))
 print_u(forward("echo", data[..0], 5))
"""

EXPECTED = b"10663\n106562\n925434\n320\n3259\n9507\n13\n"


def check_forwarding(disassembly: str) -> None:
    # The first emitted function passes its two incoming descriptors to measure.
    wrapper, end, _ = disassembly.partition("\tret")
    assert end and re.search(r"\bjalr?\s", wrapper), "forward did not call measure"
    loads = re.findall(r"\bld[ \t]+[^,\n]+,[ \t]*(?:0x)?[08]\(a[01]\)", wrapper)
    assert len(loads) <= 4, f"forward copied its two by-value arguments again ({len(loads)} loads)"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--require-emu", action="store_true")
    args = parser.parse_args()
    runner = direct_runner("riscv64-linux", ROOT)
    objdump = _objdump_cmd()
    if runner is None or not Path(objdump).name.startswith("llvm-objdump"):
        tools = "an RV64 runner and llvm-objdump"
        if args.require_emu:
            parser.error(f"{tools} are required")
        print(f"SKIP RV64 descriptor forwarding without {tools}")
        return 0
    os.environ["QQ_STD"] = str(ROOT / "std")
    os.environ["QQ_NO_CACHE"] = "1"
    with tempfile.TemporaryDirectory(prefix="qq-rv64-forward-") as temp:
        root = Path(temp)
        source = root / "main.qq"
        source.write_text(SOURCE)
        for flags, profile in (((), "checked"), (("--release", "-O3"), "release")):
            binary = root / profile
            subprocess.run(
                [str(args.qq.resolve()), "build", "-t", "riscv64-linux", *flags,
                 "--verify-output", "-o", binary, source], cwd=ROOT, check=True, timeout=60,
            )
            result = subprocess.run([*runner, binary], capture_output=True, timeout=15)
            assert (result.returncode, result.stdout, result.stderr) == (0, EXPECTED, b""), result
            result = subprocess.run([*runner, binary, "bounds"], capture_output=True, timeout=15)
            assert (result.returncode, result.stdout, result.stderr) == (
                1, EXPECTED.removesuffix(b"13\n"), b"qq trap 0x05\n"
            ), result
        asm = subprocess.check_output([objdump, "-d", "--no-show-raw-insn", binary], text=True, timeout=15)
        check_forwarding(asm)
    print("PASS RV64 descriptor forwarding, evaluation order and retained checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
