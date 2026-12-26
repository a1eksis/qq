#!/usr/bin/env python3
"""Check RV64 direct call relaxation across branches, aliases and relocations."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from struct import unpack_from
import subprocess
import tempfile

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parents[1]
TARGET = "riscv64-linux"
PROGRAM = """
mut initial uint = sum_a(3)
mut callback fn(uint) uint = addressable

sum_a(n uint) uint:
 total = 0
 for i..n: total += i + 4
 total

route(n uint) uint uses state:
 total = 0
 i = 0
 while i < n:
  i++
  if (i & 1) == 0:
   total += forward(i)
   continue
  total += sum_a(i)
 if n == 2:
""" + "  total += sum_b(1)\n" * 300 + """
 total + invoke(callback, n)

sum_b(n uint) uint:
 total = 0
 for i..n: total += i + 4
 total

forward(n uint) uint: sum_a(n) + 1
addressable(n uint) uint: sum_a(n) * 2
invoke(f fn(uint) uint, n uint) uint: f(n)

main() uses io state:
 print_u(route(args_len()) + initial)
 puts("layout")
"""
ASM_PROGRAM = PROGRAM.replace("main() uses io state:", "main() uses io state mmio:\n asm_u32(0x00000013)")


def signed(n: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (n ^ sign) - sign


def user_calls(image: bytes) -> tuple[list[int], list[int]]:
    assert image[:6] == b"\x7fELF\x02\x01" and unpack_from("<H", image, 18)[0] == 243
    entry, headers = unpack_from("<QQ", image, 24)
    stride, count = unpack_from("<HH", image, 54)
    for i in range(count):
        kind, flags, offset, va, _, size = unpack_from("<IIQQQQ", image, headers + stride * i)
        if kind == 1 and flags & 1 and va <= entry < va + size:
            break
    else:
        raise AssertionError("missing executable load segment")
    # In a symbol-free qq ELF, code starts after the ELF and program headers.
    text_off = (headers + stride * count + 15) & ~15
    text_va = va + text_off - offset
    pairs, short = [], []
    for pos in range(text_off, offset + entry - va, 4):
        w, next_w = unpack_from("<II", image, pos)
        pc = va + pos - offset
        if w & 0xFFF == 0x097 and next_w & 0xFFFFF == 0x080E7:
            delta = signed(w & 0xFFFFF000, 32) + signed(next_w >> 20, 12)
            if text_va <= pc + delta < entry:
                pairs.append(delta)
        elif w & 0xFFF == 0x0EF:
            imm = ((w >> 31) << 20) | (((w >> 12) & 255) << 12)
            imm |= (((w >> 20) & 1) << 11) | (((w >> 21) & 1023) << 1)
            delta = signed(imm, 21)
            if text_va <= pc + delta < entry:
                short.append(delta)
    return pairs, short


def run(args: argparse.Namespace, runner: tuple[str, ...], work: Path) -> None:
    source, binary, receipt = work / "layout.qq", work / "layout", work / "layout.json"
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"))
    for mode, flags in (("checked", []), ("release", ["--release", "-O3"])):
        for has_asm, code in ((False, PROGRAM), (True, ASM_PROGRAM)):
            source.write_text(code)
            subprocess.run([args.qq.resolve(), "build", *flags, "-t", TARGET,
                            "--verify-output", "--receipt", receipt, "-o", binary, source],
                           env=settings, check=True, timeout=60)
            assert json.loads(receipt.read_text())["backend_verified"]
            for argv, expected in (([], b"27\nlayout\n"), (["extra"], b"1247\nlayout\n")):
                result = subprocess.run([*runner, binary, *argv], capture_output=True, check=True, timeout=15)
                assert (result.stdout, result.stderr) == (expected, b""), result
            pairs, short = user_calls(binary.read_bytes())
            if has_asm:
                assert pairs, "reachable inline instruction words should keep wide calls"
            else:
                assert not pairs, f"found {len(pairs)} wide calls between nearby user functions"
                assert short and min(short) < 0 < max(short), "expected forward and backward direct JAL calls"
            print(f"PASS {TARGET} {mode} verified output and {'inline assembly fallback' if has_asm else 'nearby calls'}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--require-emu", action="store_true")
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        if args.require_emu:
            parser.error("RV64 execution is required")
        print(f"SKIP {TARGET} runner is unavailable")
        return 0
    with tempfile.TemporaryDirectory(prefix="qq_rv64_relax_") as temp:
        run(args, runner, Path(temp))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
