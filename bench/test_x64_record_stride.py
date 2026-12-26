#!/usr/bin/env python3
"""Check x86-64 aggregate indexing with factored address scales."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

from direct_host import direct_runner
from validate_bins import _objdump_cmd


ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-linux"
SOURCE = """struct Three: a,b,c byte
struct Ten: a,b,c,d,e i16
struct SeventyTwo: body uint[8], tail int
struct TwentyEight: body u32[6], tail u32

load_three(values const []Three, i uint) uint: values[i].c as uint
load_ten(values const []Ten, i uint) int: values[i].c as int
load_large(values const []SeventyTwo, i uint) int: values[i].tail
load_fallback(values const []TwentyEight, i uint) uint: values[i].tail as uint

base(values const []SeventyTwo) const []SeventyTwo uses io:
 print_u(111)
 values

index(i uint) uint uses io:
 print_u(222)
 i

main() uses io:
 a Three[4]
 b Ten[4]
 c SeventyTwo[4]
 d TwentyEight[4]
 for j..4:
  a[j].c=(17+j) as byte
  b[j].c=(0-3*(j as int)) as i16
  c[j].tail=(130+j) as int
  d[j].tail=(310+j) as u32
 i=args_len()-1
 if i==5 { print_u(load_three(a[..],0xffff_ffff_ffff_ffff)); return }
 j=i&3
 print_u(load_three(a[..],j))
 print_u((128+load_ten(b[..],j)) as uint)
 print_u(load_large(c[..],j) as uint)
 print_u(load_fallback(d[..],j))
 selected=if i==6: 1<<61 else: i
 v=base(c[..])?[index(selected)] else { print_u(201); return }
 print_u(v.tail as uint)
"""


def run(command):
    settings = dict(os.environ, QQ_STD=str(ROOT / "std"))
    return subprocess.run(command, cwd=ROOT, env=settings, capture_output=True, text=True, timeout=60)


def output(command):
    result = run(command)
    assert result.returncode == 0 and not result.stderr, (command, result.stdout, result.stderr)
    return result.stdout


def check_values(command):
    for i in (0, 1, 2, 3, 4, 6):
        j = i & 3
        values = (17 + j, 128 - 3 * j, 130 + j, 310 + j, 111, 222, 130 + i if i < 4 else 201)
        assert output([*command, *(["x"] * i)]) == "".join(f"{value}\n" for value in values), (command, i)


def check_shape(binary):
    tool = _objdump_cmd()
    select = "--disassemble-symbols" if Path(tool).name.startswith("llvm-objdump") else "--disassemble"

    def body(name):
        asm = output([tool, "-d", "-M", "intel", f"{select}={name}", str(binary)])
        assert f"<{name}>:" in asm, asm
        return asm

    for name, factor in (("load_three", 2), ("load_ten", 4), ("load_large", 8)):
        asm = body(name)
        assert not re.search(r"\bimul\b", asm), asm
        assert re.search(rf"\blea\b[^\n]*(?:\b{factor}\s*\*|\*\s*{factor}\b)", asm), asm
    asm = body("load_fallback")
    assert re.search(r"\bimul\b", asm), asm


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    args = parser.parse_args()
    qq = args.qq.resolve()
    runner = direct_runner(TARGET, ROOT)
    assert runner is not None, "requires an x86-64 Linux runner"
    with tempfile.TemporaryDirectory(prefix="qq_x64_record_stride_") as temp:
        source = Path(temp) / "index.qq"
        source.write_text(SOURCE, encoding="utf-8")
        for compiler in (args.stage0.resolve(), qq):
            check_values([compiler, "run", "-t", "interp", source, "--"])
        for profile in ([], ["--release"]):
            binary = source.with_name("index")
            output([qq, "build", "--verify-output", "-g", *profile, "-t", TARGET, "-o", binary, source])
            check_values([*runner, binary])
            trap = run([*runner, binary, *(["x"] * 5)])
            assert (trap.returncode, trap.stdout) == (1, ""), trap
            assert "index 18446744073709551615 >= len 4" in trap.stderr, trap.stderr
            assert "in load_three (index.qq:6)" in trap.stderr, trap.stderr
        check_shape(binary)
    print("PASS x86-64 aggregate address scales, checked indexing and evaluation order")


if __name__ == "__main__":
    main()
