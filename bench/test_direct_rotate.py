#!/usr/bin/env python3
"""Check unsigned rotate lowering and the cases that must retain their original operations."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from direct_host import direct_runner
from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
SEEDS = (0, 1, 0x80000000, 0x80000001, 0xFFFFFFFF,
         0x8000000000000001, 0xFFFFFFFFFFFFFFFF, 0x0123456789ABCDEF)

SOURCE = r'''import std/io

shift_add(x word) word: (x << 31) + (x >> 1)
mul_add(x uint) uint: (x >> 47) + (0x20000 * x)
different(x, y word) word: (x << 31) + (y >> 1)
overlap(x word) word: (x << 30) + (x >> 1)
signed_shift(x i32) i32: (x << 31) + (x >> 1)
mixed_width(x word) uint: ((x << 31) as uint) + ((x as uint) >> 33)
count_wrap(x uint) uint: (x << 64) + (x >> 0)

pin_rotate(n uint, x word) word:
 for i..n:
  x ^= i as word
  x = (x * 0x80000000) + (x >> 1)
 x

step(p *word) word:
 *p += 1
 *p

effect_operand(x word) word: (step(&x) << 31) + (step(&x) >> 1)

escape_len(p *word) byte[31]:
 *p += 1
 a byte[31]
 a

effect_count(x word) uint:
 n word = 0
 y = (x << escape_len(&n).len) + (x >> 1)
 ((n as uint) << 32) | (y as uint)

main() uses io alloc:
 xs uint[8] = [0,1,0x80000000,0x80000001,0xffffffff,0x8000000000000001,0xffffffffffffffff,0x0123456789abcdef]
 for i..xs.len:
  x = xs[i]; w = x as word; v = xs[(i + 3) & 7] as word
  io.println(f"{shift_add(w)}:{mul_add(x)}:{pin_rotate(i, w)}:{different(w, v)}:{overlap(w)}")
  io.println(f"{signed_shift(w as i32) as word}:{mixed_width(w)}:{count_wrap(x)}:{effect_operand(w)}:{effect_count(w)}")
'''


A64_LOGIC_SOURCE = r'''rotate_logic64(x, y, mask uint) uint:
 x = (x >> 13) | (x << 51)
 x ^= y
 x = (x >> 41) | (x << 23)
 x |= mask
 x = (x >> 17) | (x << 47)
 x &= y
 x + mask

rotate_logic32(x, y, mask word) word:
 x = (x >> 7) | (x << 25)
 x ^= y
 x = (x >> 19) | (x << 13)
 x |= mask
 x = (x >> 29) | (x << 3)
 x &= y
 x

rotate_live(x, y uint) uint:
 x = (x >> 43) | (x << 21)
 r = x ^ y
 r + x

main() int uses io alloc:
 xs uint[8] = [0,1,0x80000000,0x80000001,0xffffffff,0x8000000000000001,0xffffffffffffffff,0x0123456789abcdef]
 for i..xs.len:
  x=xs[i]; y=xs[(i+3)&7]; m=xs[(i+5)&7]
  puts(f"{rotate_logic64(x,y,m)}:{rotate_logic32(x as word,y as word,m as word)}:{rotate_live(x,y)}")
 0
'''

def rotate(x, shift, bits):
    return ((x >> shift) | (x << (bits - shift))) & ((1 << bits) - 1)


def expected_output():
    rows = []
    for i, x in enumerate(SEEDS):
        w = x & MASK32
        v = SEEDS[(i + 3) & 7] & MASK32
        pinned = w
        for j in range(i):
            pinned = rotate(pinned ^ j, 1, 32)
        signed = w if w < 1 << 31 else w - (1 << 32)
        effect = ((((w + 1) & MASK32) << 31) + (((w + 2) & MASK32) >> 1)) & MASK32
        rows.append(f"{rotate(w, 1, 32)}:{rotate(x, 47, 64)}:{pinned}:"
                    f"{((w << 31) + (v >> 1)) & MASK32}:{((w << 30) + (w >> 1)) & MASK32}")
        rows.append(f"{((signed << 31) + (signed >> 1)) & MASK32}:{(w << 31) & MASK32}:"
                    f"{(x + x) & MASK64}:{effect}:{(1 << 32) | rotate(w, 1, 32)}")
    return "\n".join(rows) + "\n"


def output(command, env):
    result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, (command, result.stdout, result.stderr)
    return result.stdout


def check_aarch64_logic(qq, root, env):
    target = "aarch64-linux"
    runner = direct_runner(target, ROOT)
    assert runner is not None, "requires AArch64 Linux or qemu-aarch64"
    rows = []
    for i, x in enumerate(SEEDS):
        y, mask = SEEDS[(i + 3) & 7], SEEDS[(i + 5) & 7]
        a = rotate(x, 13, 64) ^ y
        b = rotate(a, 41, 64) | mask
        a = ((rotate(b, 17, 64) & y) + mask) & MASK64
        w = rotate(x & MASK32, 7, 32) ^ (y & MASK32)
        w = rotate(w, 19, 32) | (mask & MASK32)
        w = rotate(w, 29, 32) & (y & MASK32)
        live = rotate(x, 43, 64)
        rows.append(f"{a}:{w}:{((live ^ y) + live) & MASK64}")
    expected = "\n".join(rows) + "\n"
    source, binary = root / "rotate_logic.qq", root / "rotate_logic_a64"
    source.write_text(A64_LOGIC_SOURCE, encoding="utf-8")
    output([qq, "build", "--release", "--verify-output", "-t", target, "-o", str(binary), str(source)], env)
    found = output([*runner, str(binary)], env)
    assert found == expected, (found, expected)
    tool = shutil.which("aarch64-linux-gnu-objdump") or _objdump_cmd()
    asm = output([tool, "-d", str(binary)], env)
    for op, shift in (("eor", 13), ("orr", 41), ("and", 17)):
        assert re.search(rf"\b{op}\s+x\d+,\s*x\d+,\s*x\d+,\s*ror\s+#(?:{shift}|{shift:#x})\b", asm), (
            f"AArch64 missing {op} with rotate #{shift}"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    qq = str(parser.parse_args().qq.resolve())
    env = dict(os.environ, QQ_STD=str(ROOT / "std"))
    runner = direct_runner("x86_64-linux", ROOT)
    assert runner is not None, "requires an x86-64 Linux runner"
    expected = expected_output()
    with tempfile.TemporaryDirectory(prefix="qq_direct_rotate_") as temp:
        source = Path(temp) / "rotate.qq"
        source.write_text(SOURCE, encoding="utf-8")
        assert output([qq, "run", "-t", "interp", str(source)], env) == expected
        binary = Path(temp) / "rotate_x64"
        build = [qq, "build", "--release", "--verify-output"]
        output([*build, "-g", "-t", "x86_64-linux", "-o", str(binary), str(source)], env)
        found = output([*runner, str(binary)], env)
        assert found == expected, (found, expected)
        tool = _objdump_cmd()
        select = "--disassemble-symbols" if Path(tool).name.startswith("llvm-objdump") else "--disassemble"
        lowered = ("shift_add", "mul_add", "pin_rotate")
        for symbol in (*lowered, "different", "overlap", "signed_shift", "mixed_width", "count_wrap",
                       "effect_operand", "effect_count"):
            asm = output([tool, "-d", f"{select}={symbol}", str(binary)], env)
            assert f"<{symbol}>:" in asm, (symbol, asm)
            assert bool(re.search(r"\bror[ql]?\s", asm)) == (symbol in lowered), (symbol, asm)
        wasm = Path(temp) / "rotate.wasm"
        output([*build, "-t", "wasm32", "-o", str(wasm), str(source)], env)
        if Path(tool).name.startswith("llvm-objdump"):
            asm = output([tool, "-d", str(wasm)], env)
            assert asm.count("i32.rotr") >= 2 and "i64.rotr" in asm, "missing WASM rotates"
        found = output([qq, "run", "--release", "-t", "wasm32", str(source)], env)
        assert found == expected, (found, expected)
        check_aarch64_logic(qq, Path(temp), env)
    print("PASS verified direct rotate, AArch64 rotated logical operands, and preserved signed, width, and effect cases")


if __name__ == "__main__":
    main()
