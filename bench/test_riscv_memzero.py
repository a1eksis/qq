#!/usr/bin/env python3
"""Check alignment, exact width and argument evaluation in RISC-V clears."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

from direct_host import direct_runner
from emu_smoke import HAS_UNICORN, run_raw_rv32_kernel

ROOT = Path(__file__).resolve().parents[1]
WIDTHS = range(33)
PROGRAM = """
mut order uint = 0
struct Layout: data byte[23]
NamedWidth uint = 15

dest(p *byte) *byte uses state:
 order = order * 10 + 1
 p
length(n uint) uint uses state:
 order = order * 10 + 2
 n
array_value() byte[7] uses state:
 order = order * 10 + 2
 a byte[7]
 a

wipe_named(p *byte): trust { memzero(p, NamedWidth) }
wipe_layout(p *byte): trust { memzero(p, Layout.size) }
wipe_dynamic(p *byte, n uint): trust { memzero(p, n) }
wipe_wide(p *byte): trust { memzero(p, 33) }

reset(a []byte):
 for i..a.len: a[i] = 0xa5
check(a const []byte, off, n uint):
 for i..a.len:
  assert(a[i] == (if i >= off && i < off + n: 0 else: 0xa5))
"""
CONTROLS = """
  reset(a[..]); wipe_named(trust { a.ptr + off }); check(a[..], off, 15)
  reset(a[..]); wipe_layout(trust { a.ptr + off }); check(a[..], off, 23)
 reset(a[..]); wipe_wide(trust { a.ptr + base }); check(a[..], base, 33)
 reset(a[..]); wipe_dynamic(trust { a.ptr + base }, 29); check(a[..], base, 29)
 reset(a[..]); trust { memzero(dest(a.ptr + base), 0) }
 check(a[..], base, 0); assert(order == 1)
 order = 0; trust { memzero(dest(a.ptr + base), length(17)) }
 check(a[..], base, 17); assert(order == 12)
 order = 0; reset(a[..]); trust { memzero(dest(a.ptr + base), array_value().len) }
 check(a[..], base, 7); assert(order == 12)
 0
"""


def source(alignments: int) -> str:
    helpers = (f"wipe_{n}(p *byte): trust {{ memzero(p, {n}) }}\n" for n in WIDTHS)
    calls = (f"  reset(a[..]); wipe_{n}(trust {{ a.ptr + off }}); check(a[..], off, {n})\n"
             for n in WIDTHS)
    return (PROGRAM + "".join(helpers) + "\nmain() int uses state:\n a byte[56]\n"
            f" base = 8\n for residue..{alignments}:\n"
            "  off = base + residue\n" + "".join(calls) + CONTROLS)


def check_rv64_shape(objdump: str, exe: Path) -> None:
    asm = subprocess.check_output([objdump, "-d", "--no-show-raw-insn", exe],
                                  text=True, timeout=10)
    parts = re.split(r"^[0-9a-f]+ <([^>]+)>:\s*$", asm, flags=re.M)
    functions = dict(zip(parts[1::2], parts[2::2]))
    small = [f"wipe_{n}" for n in WIDTHS] + ["wipe_named", "wipe_layout"]
    for name in small + ["wipe_dynamic", "wipe_wide"]:
        expected = 0 if name in small else 1
        assert len(re.findall(r"\bjalr?\b", functions[name])) == expected, name
    body = functions["wipe_32"]
    assert re.search(r"andi\s+t5, a0, (?:0x)?7\s*\n.*\bbeqz\s+t5,.*\n.*\bj\s+", body), body
    assert re.search(r"\bsd\s+zero,.*\(a0\)", body) and re.search(r"\bsb\s+zero,.*\(a0\)", body), body


def check_rv32_instruction_refresh(directory: Path) -> None:
    # Execute the CSR read once, then replace its second byte and execute it as WFI.
    image = directory / "instruction-refresh.raw"
    image.write_bytes(struct.pack("<9I",
                                  0x01C002EF,  # jal t0, probe
                                  0x00000317,  # auipc t1, 0
                                  0x01830313,  # addi t1, t1, 24
                                  0x000300A3,  # sb zero, 1(t1)
                                  0x0000100F,  # fence.i
                                  0x008002EF,  # jal t0, probe
                                  0x00008067,  # ret
                                  0x10502073,  # probe: csrrs zero, stvec, zero
                                  0x00028067))  # jr t0
    try:
        run_raw_rv32_kernel(image)
    except AssertionError as error:
        expected = f"{image.name}: kernel stopped before returning at 0x8000001c: wfi"
        if str(error) != expected:
            raise AssertionError(f"expected {expected}, got {error}") from error
    else:
        raise AssertionError("RV32 unexpectedly returned after WFI")
    print("PASS RV32 refreshes instruction bytes after a guest write")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--require-emu", action="store_true")
    args = parser.parse_args()
    runner = direct_runner("riscv64-linux", ROOT)
    objdump = next((path for tool in ("llvm-objdump", "llvm-objdump-20", "llvm-objdump-19",
                                     "llvm-objdump-18", "llvm-objdump-17")
                    if (path := shutil.which(tool))), None)
    if args.require_emu and (runner is None or objdump is None or not HAS_UNICORN):
        parser.error("RV64 execution, llvm-objdump and RV32 Unicorn are required")
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    with tempfile.TemporaryDirectory(prefix="qq_riscv_memzero_") as temp:
        p = Path(temp)
        src = p / "clear.qq"
        for target, enabled, alignments, flags in (
            ("riscv64-linux", runner is not None and objdump is not None, 8, ["-g"]),
            ("riscv32-raw", HAS_UNICORN, 4, ["--freestanding", "--stack-limit", "4096"]),
        ):
            if not enabled:
                print(f"SKIP {target} tools are unavailable")
                continue
            src.write_text(source(alignments))
            exe, receipt = p / target, p / f"{target}.json"
            subprocess.run([args.qq.resolve(), "build", "--release", "-O3", "-t", target,
                            "--verify-output", "--receipt", receipt, *flags, "-o", exe, src],
                           cwd=ROOT, env=env, check=True, timeout=60)
            assert json.loads(receipt.read_text())["backend_verified"], target
            if target == "riscv64-linux":
                subprocess.run([*runner, exe], check=True, timeout=10)
                check_rv64_shape(objdump, exe)
            else:
                assert run_raw_rv32_kernel(exe) == (b"", 0)
                check_rv32_instruction_refresh(p)
            print(f"PASS {target} canaries at {alignments} alignments and argument effects")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
