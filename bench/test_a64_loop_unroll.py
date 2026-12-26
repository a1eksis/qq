#!/usr/bin/env python3
"""Check AArch64 loop parity and the encodings of counter and scalar updates."""
import argparse
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bench"))
from direct_host import direct_runner
from validate_bins import _objdump_cmd

SOURCE = r'''import std/io

probe_dead(n uint) uint:
 total = 0
 for i..n: total += 1
 total

probe_live(n uint) uint:
 total = 0
 for i..n: total += i
 total

probe_nested(n uint) uint:
 total = 0
 for i..n: total += (i + 1) * 3
 total

probe_iv_derived(n uint) uint:
 total = 0
 for i..n:
  j = i + 3
  total += j * 7
 total

probe_iv_later_index(n uint) uint:
 total = 0
 for i..n:
  j = i + 3
  total += j * 7 + i
 total

probe_shadow() uint:
 i = 77
 total = 0
 for i..8: total += 1
 i * 100 + total

probe_pages(n, x uint) uint:
 for i..n:
  x += 4096
  x ^= i
  x -= 0xfff000
 x
probe_page_left(x uint) uint: 0xfff000 + x
probe_page_sub32(x word) word: x - 0x100000
probe_page_gap(x uint) uint: x + 0x1000000

main() uses io alloc:
 for n..12:
  io.println(f"{n}:{probe_dead(n)}:{probe_live(n)}:{probe_nested(n)}:{probe_iv_derived(n)}:{probe_iv_later_index(n)}")
 io.println(f"shadow:{probe_shadow()}")
 seeds uint[4] = [0, 4095, 0xffffffff, 0xfffffffffffff000]
 for n..12:
  x = seeds[n & 3]
  io.println(f"{probe_pages(n, x)}:{probe_page_left(x)}:{probe_page_sub32(x as word)}:{probe_page_gap(x)}")
'''


def expected_output() -> str:
    rows = []
    for n in range(12):
        rows.append(
            f"{n}:{n}:{n * (n - 1) // 2}:"
            f"{3 * n * (n + 1) // 2}:{7 * n * (n + 5) // 2}:"
            f"{n * (4 * n + 17)}"
        )
    rows.append("shadow:7708")
    mask = (1 << 64) - 1
    for n in range(12):
        x = (0, 4095, 0xFFFFFFFF, 0xFFFFFFFFFFFFF000)[n & 3]
        total = x
        for i in range(n):
            total = ((((total + 4096) & mask) ^ i) - 0xFFF000) & mask
        rows.append(
            f"{total}:{(0xFFF000 + x) & mask}:{(x - 0x100000) & 0xFFFFFFFF}:"
            f"{(x + 0x1000000) & mask}"
        )
    return "\n".join(rows) + "\n"


def run(argv: list[str], root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=root, capture_output=True, text=True, timeout=90)


def counter_steps(assembly: str) -> list[int]:
    rows = []
    for line in assembly.splitlines():
        match = re.match(r"\s*([0-9a-f]+):\s+(?:[0-9a-f]{8}\s+)?([.a-z0-9]+)\s*(.*)$", line)
        if match:
            rows.append((int(match.group(1), 16), match.group(2), match.group(3)))
    loops = []
    for idx, (addr, op, args) in enumerate(rows):
        if not op.startswith("b."):
            continue
        target = re.match(r"0x([0-9a-f]+)", args)
        if not target or int(target.group(1), 16) >= addr:
            continue
        start = int(target.group(1), 16)
        body = [(a, m, o) for a, m, o in rows if start <= a <= addr]
        cmp_rows = [o for a, m, o in body if m == "cmp"]
        if not cmp_rows:
            continue
        counter = cmp_rows[-1].split(",", 1)[0].strip()
        steps = []
        for _, mnemonic, operands in body:
            if mnemonic != "add":
                continue
            fields = [field.strip() for field in operands.split(",")]
            if len(fields) != 3 or fields[0] != counter or fields[1] != counter:
                continue
            amount = re.match(r"#(0x[0-9a-f]+|[0-9]+)$", fields[2])
            if amount:
                steps.append(int(amount.group(1), 0))
        loops.append((len(body), steps))
    return max(loops, default=(0, []))[1]


def alu_immediates(assembly: str) -> set[int]:
    words = re.findall(r"^\s*[0-9a-f]+:\s+([0-9a-f]{8})\s", assembly, re.MULTILINE)
    return {int(word, 16) & 0xFFFFFC00 for word in words}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    qq = str(args.qq.resolve())
    runner = direct_runner("aarch64-linux", ROOT)
    if runner is None:
        parser.error("requires AArch64 Linux or qemu-aarch64")
    env = {"QQ_STD": str(ROOT / "std")}
    import os
    env.update(os.environ)
    with tempfile.TemporaryDirectory(prefix="qq_a64_unroll_") as temp:
        directory = Path(temp)
        source = directory / "matrix.qq"
        source.write_text(SOURCE, encoding="utf-8")
        interp = run([qq, "run", "-t", "interp", str(source)], ROOT)
        expected = expected_output()
        assert interp.returncode == 0 and interp.stdout == expected, (interp.stdout, interp.stderr, expected)
        stage0 = run([str(args.stage0.resolve()), "run", "-t", "interp", str(source)], ROOT)
        assert stage0.returncode == 0 and stage0.stdout == expected, (
            stage0.stdout, stage0.stderr, expected)
        shapes = {}
        for mode, debug in (("release", False), ("release_debug", True)):
            binary = directory / mode
            command = [qq, "build", "--release"]
            if debug:
                command.append("-g")
            command += ["-t", "aarch64-linux", "--verify-output", "-o", str(binary), str(source)]
            build = run(command, ROOT)
            assert build.returncode == 0, (mode, build.stdout, build.stderr)
            direct = subprocess.run([*runner, str(binary)], cwd=ROOT, env=env,
                                    capture_output=True, text=True, timeout=30)
            assert direct.returncode == 0 and direct.stdout == expected, (
                mode, direct.stdout, direct.stderr, expected)
            if not debug:
                continue
            for name in ("probe_dead", "probe_live", "probe_nested", "probe_iv_later_index"):
                assembly = subprocess.check_output(
                    [_objdump_cmd(), "-d", f"--disassemble-symbols={name}", str(binary)],
                    cwd=ROOT, text=True)
                shapes[name] = counter_steps(assembly)
            for name, encodings in (
                ("probe_pages", {0x91400400, 0xD17FFC00}),
                ("probe_page_left", {0x917FFC00}),
                ("probe_page_sub32", {0x51440000}),
            ):
                assembly = subprocess.check_output(
                    [_objdump_cmd(), "-d", f"--disassemble-symbols={name}", str(binary)],
                    cwd=ROOT, text=True)
                assert encodings <= alu_immediates(assembly), (name, assembly)
        assert shapes["probe_dead"] == [4], shapes
        for name in ("probe_live", "probe_nested", "probe_iv_later_index"):
            assert shapes[name] == [1, 1, 1, 1], (name, shapes[name])
    print(f"PASS verified AArch64 loop parity, shifted-immediate updates, and counter steps {shapes}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
