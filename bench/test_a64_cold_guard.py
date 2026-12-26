#!/usr/bin/env python3
"""Check vector growth and the frameless AArch64 push path."""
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
SOURCE = """import std/io
import std/vec

word_digest(cap uint) uint uses alloc:
 values = vec.with_cap<uint>(cap)
 for i..73: values.push((i + 3) * 0x9e3779b97f4a7c15)
 sum uint = 0
 for i..values.len: sum = (sum ^ values[i]) * 257 + i
 sum

byte_digest(cap uint) uint uses alloc:
 values = vec.with_cap<byte>(cap)
 for i..73: values.push(((i + 3) * 149) as byte)
 sum uint = 0
 for i..values.len: sum = (sum ^ (values[i] as uint)) * 257 + i
 sum

main() uses io alloc:
 io.println(f"{word_digest(0)} {word_digest(8)} {word_digest(96)}")
 io.println(f"{byte_digest(0)} {byte_digest(8)} {byte_digest(96)}")
"""


def expected() -> str:
    lines = []
    for bits, multiplier in ((64, 0x9E3779B97F4A7C15), (8, 149)):
        digest = 0
        for i in range(73):
            value = ((i + 3) * multiplier) % (1 << bits)
            digest = ((digest ^ value) * 257 + i) % (1 << 64)
        lines.append(" ".join([str(digest)] * 3))
    return "\n".join(lines) + "\n"


def check_hot_stores(tool: str, binary: Path) -> None:
    # Debug info uses a different function emitter, so inspect the ordinary ELF.
    asm = subprocess.check_output([tool, "-d", "--no-show-raw-insn", binary], text=True)
    rows = [(op, args.partition("//")[0].strip()) for op, args in
            re.findall(r"(?m)^ *[0-9a-f]+:[ \t]+([a-z0-9.]+)[ \t]*([^\n]*)$", asm)]
    widths = set()
    for i, (op, args) in enumerate(rows[:-2]):
        pair = re.fullmatch(r"(x\d+), (x\d+), \[x\d+, #(?:0x)?8\]", args)
        if op != "ldp" or not pair:
            continue
        length, capacity = pair.groups()
        if rows[i + 1] != ("cmp", f"{length}, {capacity}") or rows[i + 2][0] != "b.eq":
            continue
        # The taken edge grows storage and rejoins before the indexed store.
        for op, args in rows[i + 3:i + 12]:
            if op == "ret" or op.startswith("b"):
                break
            if op == "strb" and re.fullmatch(rf"w\d+, \[x\d+, {length}\]", args):
                widths.add(8)
            if op == "str" and re.fullmatch(rf"x\d+, \[x\d+, {length}, lsl #(?:0x)?3\]", args):
                widths.add(64)
    if widths != {8, 64}:
        raise AssertionError(f"missing paired length and capacity loads before indexed push for {sorted({8, 64} - widths)}-bit elements")


def check(qq: Path, temp: Path, objdump: str) -> None:
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        raise RuntimeError("requires AArch64 Linux or qemu-aarch64")
    source = temp / "vectors.qq"
    source.write_text(SOURCE)
    for mode in ("dev", "release"):
        binary = temp / mode
        flags = ["--release"] if mode == "release" else []
        subprocess.run([qq, "build", *flags, "--verify-output", "-t", TARGET, "-o", binary, source], check=True)
        stdout = subprocess.check_output([*runner, binary], text=True, timeout=10)
        if stdout != expected():
            raise AssertionError(f"{mode} vector digest differs: {stdout!r}")
        if mode == "release":
            check_hot_stores(objdump, binary)
    print("PASS AArch64 verified vector growth and paired push loads")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--objdump")
    args = parser.parse_args()
    objdump = args.objdump or shutil.which("aarch64-linux-gnu-objdump") or _objdump_cmd()
    with tempfile.TemporaryDirectory(prefix="qq_a64_cold_guard_") as temp:
        check(args.qq.resolve(), Path(temp), objdump)
