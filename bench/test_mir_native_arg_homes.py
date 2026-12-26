#!/usr/bin/env python3
"""Check that native MIR loads entry arguments straight into their registers."""
import argparse
from pathlib import Path
import tempfile

from direct_host import direct_runner
from test_shared_mir import ROOT, run


# The first two instructions load the uint arguments from the ABI argument
# array into the first two assigned registers. There is no intervening copy.
LOADS = (
    ("x64", ".byte", (0x4C, 0x8B, 0x06, 0x4C, 0x8B, 0x4E, 0x08)),  # r8, r9 from rsi
    ("a64", ".long", (0xF9400024, 0xF9400425)),  # x4, x5 from x1
    ("rv64", ".long", (0x0005B703, 0x0085B783)),  # a4, a5 from a1
)


def encoded(assembly, directive):
    return tuple(int(word) for line in assembly.splitlines() if line.startswith(directive + " ")
                 for word in line.split(" ", 1)[1].split(","))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    if direct_runner("x86_64-linux", ROOT) != ():
        print("Native MIR drivers require an x86-64 Linux host")
        return
    with tempfile.TemporaryDirectory(prefix="qq_mir_native_arg_homes_") as td:
        tmp = Path(td)
        source = tmp / "sum.qq"
        source.write_text("f(a,b uint) uint: a+b\n", encoding="utf-8")
        for arch, directive, prefix in LOADS:
            driver = tmp / arch
            run(args.qq.resolve(), "build", "--release", "--verify-output", "-t", "x86_64-linux",
                "-o", driver, ROOT / f"selfhost/mir/mir_{arch}.qq")
            actual = encoded(run(driver, source, 2), directive)[:len(prefix)]
            if actual != prefix:
                raise ValueError(f"{arch} expected consecutive argument loads {prefix!r}, got {actual!r}")
            print(f"{arch} emitted two direct argument loads")


if __name__ == "__main__":
    main()
