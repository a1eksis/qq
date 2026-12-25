#!/usr/bin/env python3
"""Check AArch64 optional forwards, argument evaluation and register-pair results."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from direct_host import direct_runner
from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-linux"
SOURCE = """mut trace uint = 0
mut closes uint = 0
struct Label: text str
Label.close() uses state: closes++
Label.view() str: text
first(s str) ?byte:
 if s.len == 0: return none
 s[0]
peek(s str) ?byte: first(s)
check_cleanup(sum int) uses state:
 assert((peek(Label{"abc"}.view()) ?? 0) == 'a' && closes == 1)
 assert(peek(Label{""}.view()) == none && closes == 2)
 assert(sum == -1062)
mark(n uint) uint uses state:
 trace = trace * 10 + n
 n
maybe(a uint, b byte, c i32) ?i32:
 if (a & 1) == 0: return none
 c - (a as i32) * 10 - (b as i32)
forward(a uint, b byte, c i32) ?i32: maybe(c=c, a=a, b=b)
relay(a uint, b byte, c i32) ?i32: forward(b=b, c=c, a=a)
fallback() i32 uses state:
 _ = mark(4)
 -8
choose(a, b uint) ?uint:
 if a == 0: return none
 a * 10 + b
swap(x, y uint) ?uint: choose(b=x, a=y)
stateful(n uint) ?uint uses state:
 _ = mark(n)
 if n == 0: return none
 n
observe(n uint) ?uint uses state: stateful(n)
main() int uses state:
 sum int = 0
 for i..12:
  if v = relay(c=-100, b=17, a=i): sum += v as int
 check_cleanup(sum)
 x = forward(b=mark(2) as byte, a=mark(1), c=-(mark(3) as i32))
 assert((x ?? fallback()) == -15 && trace == 213)
 y = forward(c=-(mark(3) as i32), a=mark(2), b=mark(1) as byte)
 assert((y ?? fallback()) == -8 && trace == 2133214)
 assert((swap(y=5, x=3) ?? 0) == 53 && swap(9, 0) == none)
 assert((observe(7) ?? 0) == 7 && observe(0) == none && trace == 213321470)
 0
"""


def check(qq: Path, root: Path) -> None:
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        raise RuntimeError("requires AArch64 Linux or qemu-aarch64")
    src, exe = root / "forward.qq", root / "forward"
    src.write_text(SOURCE)
    subprocess.run([qq, "build", "--release", "--verify-output", "-g", "-t", TARGET, "-o", exe, src],
                   check=True)
    subprocess.run([*runner, exe], check=True, timeout=10)
    tool = shutil.which("aarch64-linux-gnu-objdump") or _objdump_cmd()
    flag = "--disassemble-symbols=main" if Path(tool).name.startswith("llvm-objdump") else "--disassemble=main"
    assembly = subprocess.check_output([tool, "-d", flag, exe], text=True)
    if "<main>:" not in assembly:
        raise AssertionError("missing main disassembly")
    calls = re.findall(r"\bbl?\s+[^\n]*?<(maybe|forward|relay|choose|swap)(?:\+[^>]*)?>", assembly)
    if calls:
        raise AssertionError(f"optional calls remain in main: {calls}")
    print("PASS AArch64 verified optional forwards, named arguments and side effects")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_a64_forward_") as temp:
        check(args.qq.resolve(), Path(temp))
