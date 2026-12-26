#!/usr/bin/env python3
"""Verify which AArch64 scan values can be reused by a checked swap."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from direct_host import direct_runner
from verify_output import parse_elf64_text

ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-linux"
FIXTURE = ROOT / "bench/fixtures/direct_partition.qq"
OK = (b"4\n2\n3\n5\n9\n7\n", b"2\n2\n5\n7\n9\n11\n", b"2\n1\n4\n5\n7\n9\n")


def conditional(word, code):
    return word & 0xFF00001F == 0x54000000 | code


def target(at, word):
    imm = (word >> 5) & 0x7FFFF
    return at + (imm ^ 0x40000) - 0x40000


def compare(word, reg):
    return word & 0xFFE0FC1F == 0xEB00001F and (word >> 5) & 31 == reg


def swap_shapes(words):
    for branch in range(4, len(words)):
        if not conditional(words[branch], 9):
            continue
        join = target(branch, words[branch])
        if not branch < join < len(words) - 1 or not conditional(words[join - 1], 8):
            continue
        if not branch < target(join - 1, words[join - 1]) < join - 3:
            continue
        first, latch = branch - 2, join - 3
        load = words[first]
        if load & 0xFFE0FC00 != 0xF8607800 or load != words[latch]:
            continue
        if not compare(words[first + 1], load & 31) or words[first + 1] != words[latch + 1]:
            continue
        if not conditional(words[join + 1], 2):
            continue
        done = target(join + 1, words[join + 1])
        if not join + 1 < done <= len(words) or done - join > 24:
            continue
        index = (load >> 16) & 31
        guards = sum(conditional(words[i], 2) and compare(words[i - 1], index)
                     for i in (first - 1, latch - 1, *range(join + 2, done)))
        yield words[join:done].count(load), guards


def build(qq, src, exe, debug=False):
    receipt = exe.with_suffix(".json")
    subprocess.run([qq, "build", "--release", "--verify-output", "-t", TARGET,
                    "--receipt", receipt, *(["-g"] if debug else []), "-o", exe, src],
                   check=True, timeout=60)
    image = exe.read_bytes()
    info = json.loads(receipt.read_text())
    assert (info["target"], info["release"], info["backend_verified"],
            info["artifact_sha256"]) == (TARGET, True, True, sha256(image).hexdigest()), info
    offset, size = parse_elf64_text(image)
    return tuple(w for w, in struct.iter_unpack("<I", image[offset:offset + size]))


def run(runner, exe, debug=False):
    for n in range(7):
        p = subprocess.run([*runner, exe, *(["x"] * n)], capture_output=True, timeout=10)
        if n < len(OK):
            assert (p.returncode, p.stdout, p.stderr) == (0, OK[n], b""), (n, p)
        else:
            assert (p.returncode, p.stdout) == (1, b""), (n, p)
            if debug:
                index = [5, 18446744073709551615, 5, 5][n - len(OK)]
                text = f"qq trap 0x05 (bounds)\n  index {index} >= len 5\n  in partition "
                assert p.stderr.startswith(text.encode()), (n, p)
            else:
                assert p.stderr == b"qq trap 0x05\n", (n, p)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    assert runner is not None, "requires AArch64 Linux or qemu-aarch64"
    source = FIXTURE.read_text()
    volatile = source.replace("a[i] = a[j]", "a[i] = trust { load(&a[j]) }")
    raw = source.replace("pivot uint) uint:\n", "pivot uint) uint uses mmio:\n asm_u32(0xd503203f)\n")
    raw = raw.replace("main() uses io:", "main() uses io mmio:")
    with tempfile.TemporaryDirectory(prefix="qq_a64_joined_read_") as directory:
        temp = Path(directory)
        for name, text, expected in (("checked", source, 0), ("volatile", volatile, 1), ("asm", raw, 1)):
            src = temp / f"{name}.qq"
            src.write_text(text)
            exe = temp / name
            words = build(args.qq.resolve(), src, exe)
            shapes = list(swap_shapes(words))
            assert shapes == [(expected, 3)], (name, shapes)
            if name == "asm":
                assert 0xD503203F in words, "missing the inline instruction"
            run(runner, exe)
        debug = temp / "debug"
        build(args.qq.resolve(), FIXTURE, debug, debug=True)
        run(runner, debug, debug=True)
    print("PASS verified AArch64 joined loads, raw reads and bounds traps")


if __name__ == "__main__":
    main()
