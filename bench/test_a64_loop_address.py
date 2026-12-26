#!/usr/bin/env python3
"""Check the AArch64 preheader address and the preserved pop loop results."""
import argparse
import json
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
observe(n uint) uses state:
 trace = ((trace << 3) ^ n) & 0xffffffff
sweep(rounds uint) uint uses alloc state:
 buckets Vec<uint>[10]
 total = 0 as uint
 for i..rounds:
  slot = i % 10
  buckets[slot].push(i + 1)
  buckets[slot].push(i + 2)
  while n = buckets[slot].pop():
   observe(n)
   total += n
 total
main() int uses io alloc state:
 print_u(sweep(37))
 print_u(trace)
 0
"""


def _check_preheader(tool, executable):
    assembly = subprocess.check_output([tool, "-d", executable], text=True)
    instructions = [(int(pc, 16), op, args) for pc, op, args in re.findall(
        r"^[ \t]*([0-9a-f]+):[ \t]+(?:[0-9a-f]{8}|(?:[0-9a-f]{2} ){3}[0-9a-f]{2})[ \t]+"
        r"([a-z.]+)[ \t]+([^\n/;]+)", assembly, re.M)]
    backedges = set()
    for pc, op, args in instructions:
        if op == "b" or op.startswith("b.") or op in {"cbz", "cbnz", "tbz", "tbnz"}:
            target = re.match(r"(?:0x)?([0-9a-f]+)\b", args.split(",")[-1].strip())
            if target and (dest := int(target[1], 16)) < pc:
                backedges.add(dest)
    for i in range(len(instructions) - 4):
        pc, op, a = instructions[i]
        if op != "add" or pc in backedges:
            continue
        base = re.fullmatch(r"(x\d+), x29, #[0-9a-fx]+", a.strip())
        if not base:
            continue
        pc1, op1, b = instructions[i + 1]
        pc2, op2, c = instructions[i + 2]
        if (pc1, pc2, op1, op2) != (pc + 4, pc + 8, "add", "add"):
            continue
        scale = re.fullmatch(r"(x\d+), (x(?:19|2[0-8])), \2, lsl #(?:0x)?1", b.strip())
        if not scale or not re.fullmatch(
            rf"{scale[2]}, {base[1]}, {scale[1]}, lsl #(?:0x)?3", c.strip()
        ):
            continue
        hot_pc, hot_op, hot_args = instructions[i + 3]
        if hot_pc not in backedges:
            continue
        if hot_op == "add" and hot_args.strip() == a.strip():
            _, hot_op, hot_args = instructions[i + 4]
        if (hot_op == "mov" and hot_args.strip() == f"x0, {scale[2]}"
                or hot_op == "ldr" and re.fullmatch(rf"x\d+, \[{scale[2]}, #(?:0x)?8\]", hot_args.strip())):
            return
    raise AssertionError("the pop backedge still executes the bucket address calculation")


def check(qq, temp, objdump):
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        raise RuntimeError("requires AArch64 Linux or qemu-aarch64")
    source, executable, receipt = temp / "loop.qq", temp / "loop", temp / "receipt.json"
    source.write_text(SOURCE)
    subprocess.run([qq, "build", "--release", "--verify-output", "--receipt", receipt,
                    "-t", TARGET, "-o", executable, source], check=True)
    assert json.loads(receipt.read_text())["backend_verified"]
    output = subprocess.check_output([*runner, executable], timeout=10)
    assert output == b"1443\n905474581\n", output
    _check_preheader(objdump, executable)
    subprocess.run([qq, "test", "-t", "native", ROOT / "selfhost/tests/a64_loop_address.qq"], check=True)
    print("PASS verified AArch64 loop address, output, branch and liveness controls")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--objdump", default=None)
    args = parser.parse_args()
    objdump = args.objdump or shutil.which("aarch64-linux-gnu-objdump") or _objdump_cmd()
    with tempfile.TemporaryDirectory(prefix="qq_a64_loop_address_") as directory:
        check(args.qq.resolve(), Path(directory), objdump)
