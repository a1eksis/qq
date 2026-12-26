#!/usr/bin/env python3
"""Link direct scalar MIR plans with the C11 comparison harness."""
import argparse
from pathlib import Path
import shutil
import tempfile

from direct_host import direct_runner
from test_shared_mir import ROOT, SOURCE, harness, run, vectors

# The cross-target harness needs only a Linux exit call. No target libc or
# sysroot is needed. The ABI passes the return status to exit in x0 or a0.
TARGETS = (
    ("x64", "x86_64", 9, 480, "", ()),
    ("a64", "aarch64", 12, 480, "bl main\nmov x8,#93\nsvc #0", ()),
    ("rv64", "riscv64", 8, 254, "call main\nli a7,93\necall", ("-march=rv64im", "-mabi=lp64")),
)


def check_frame(driver, src, slots):
    # Force every parameter to spill. When the second frame exceeds the
    # target limit, the driver must also withhold the first function.
    for n in (slots, slots + 1):
        args = ",".join(f"p{i}" for i in range(n))
        src.write_text(f"head(v uint) uint: v\npressure({args} uint) uint: p{n-1}\n")
        code = run(driver, src, 0, status=int(n > slots))
        if (n == slots and code.count(".globl f") != 2) or (n > slots and code):
            raise ValueError(f"{driver.name} emitted an incomplete module at {n} slots")


def check(compiler, tmp, src, c, count, functions, name, arch, limit, slots, entry, flags, runner):
    driver, asm, exe, oracle = (tmp / (name + suffix)
                                for suffix in ("-driver", ".s", "-test", "-oracle.o"))
    run(compiler, "build", "--release", "--verify-output", "-t", "x86_64-linux",
        "-o", driver, f"selfhost/mir/mir_{name}.qq")
    check_frame(driver, tmp / "pressure.qq", slots)
    if run(driver, src, limit + 1, status=2):
        raise ValueError("invalid register file emitted output")
    c_flags = link_flags = ()
    if entry:
        flags = (*flags, f"--target={arch}-linux-gnu", "-static")
        c_flags = ("-ffreestanding",)
        link_flags = ("-nostdlib", "-fuse-ld=lld")
        entry = f".text\n.globl _start\n_start:\n{entry}\n"
    for regs in range(limit + 1):
        code = run(driver, src, regs)
        if code.count(".globl f") != functions:
            raise ValueError(f"{arch} incomplete module")
        if runner is not None:
            asm.write_text(entry + code)
            if regs == 0:
                run("clang", "-O2", "-std=c11", *flags, *c_flags, "-c", c, "-o", oracle)
            run("clang", *flags, *link_flags, oracle, asm, "-o", exe)
            run(*runner, exe)
    if runner is not None:
        print(f"{arch} passed {count * (limit + 1)} comparisons at 0 through {limit} registers")
    else:
        print(f"{arch} emission only, execution needs a target runner and ld.lld")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--require-execution", action="store_true",
                        help="require x86-64, AArch64 and RV64 execution")
    args = parser.parse_args()
    if direct_runner("x86_64-linux", ROOT) != ():
        why = "Direct MIR drivers require a native x86_64 Linux host"
        if args.require_execution:
            parser.error(why)
        print(why)
        return
    linker = shutil.which("ld.lld")
    if args.require_execution and linker is None:
        parser.error("ld.lld is required for AArch64 and RV64 execution")
    runners = {arch: direct_runner(arch + "-linux", ROOT) if (linker or not entry) else None
               for _, arch, _, _, entry, _ in TARGETS}
    missing = [arch for arch, runner in runners.items() if runner is None]
    if args.require_execution and missing:
        parser.error("target runners required for " + ", ".join(missing))
    with tempfile.TemporaryDirectory(prefix="qq_mir_abi_") as td:
        tmp = Path(td)
        src, c = tmp / "scalar.qq", tmp / "test.c"
        body, count = harness()
        src.write_text(SOURCE)
        decls = ["#include <stdint.h>", "typedef struct {const unsigned char *data; uint64_t len;} View;"]
        functions = sorted({fid for fid, _, _ in vectors()})
        for fid in functions:
            decls.append(f"extern int f{fid}(uint64_t*,const uint64_t*,const View*,uint64_t);")
        c.write_text("\n".join(decls) + body)
        for target in TARGETS:
            check(args.qq.resolve(), tmp, src, c, count, len(functions), *target, runners[target[1]])


if __name__ == "__main__":
    main()
