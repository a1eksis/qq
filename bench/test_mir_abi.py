#!/usr/bin/env python3
"""Link verified scalar MIR plans as System V functions with the C11 comparison harness."""
import argparse
from pathlib import Path
import tempfile

from direct_host import direct_runner
from test_shared_mir import ROOT, SOURCE, harness, run, vectors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    if direct_runner("x86_64-linux", ROOT) != ():
        print("System V ABI test requires a native x86_64 Linux host")
        return
    with tempfile.TemporaryDirectory(prefix="qq_mir_abi_") as td:
        tmp = Path(td)
        driver, src, asm, c, exe = (tmp / file for file in ("driver", "scalar.qq", "out.s", "test.c", "out"))
        run(args.qq.resolve(), "build", "--release", "--verify-output", "-t", "x86_64-linux",
            "-o", driver, "selfhost/mir/mir_x64.qq")
        body, count = harness()
        src.write_text(SOURCE)
        decls = ["#include <stdint.h>", "typedef struct {const unsigned char *data; uint64_t len;} View;"]
        for fid in sorted({fid for fid, _, _ in vectors()}):
            decls.append(f"extern int f{fid}(uint64_t*,const uint64_t*,const View*,uint64_t);")
        c.write_text("\n".join(decls) + body)
        for regs in range(10):
            asm.write_text(run(driver, src, regs))
            run("clang", "-O2", "-std=c11", c, asm, "-o", exe)
            run(exe)
            print(f"{regs} registers passed {count} x86-64 comparisons")
        if run(driver, src, 10, status=2):
            raise ValueError("invalid register file emitted output")


if __name__ == "__main__":
    main()
