#!/usr/bin/env python3
"""Check x86-64 scaled addressing for narrow multiply and add."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from direct_host import direct_runner
from validate_bins import _objdump_cmd

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-linux"
CASES = (
    ("half", 16, -5, 5, "(v * 0xfffb) + (v >> 5)"),
    ("word", 32, -3, 9, "(v >> 9) + (0xfffffffd * v)"),
    ("i16", 16, -9, 5, "(v * (-9)) + (v >> 5)"),
)


def kernel(name, ty, expr, effects=""):
    return f"""{name}(n uint, x {ty}) {ty}{effects}:
 for i..n:
  v = x ^ (i as {ty})
  x = {expr}
 x
"""


def reference(n, x, width, factor, shift, signed=False):
    modulus = 1 << width
    bias = modulus // 2 if signed else 0
    trace = 0
    for i in range(n):
        v = ((x ^ i) + bias) % modulus - bias
        addend = v >> shift
        trace = (31 * trace + addend) % (1 << 64)
        x = (factor * v + addend) % modulus
    return (x + bias) % modulus - bias, trace


def fixture():
    source = ["""mut trace uint = 0
mark(x half) half uses state:
 trace = trace * 31 + (x as uint)
 x
""", kernel("ordered", "half", "(v * 0xfffb) + mark(v >> 5)", " uses state")]
    main = ["main() uses io state:"]
    expected = []
    for ty, width, factor, shift, expr in CASES:
        source.append(kernel(f"mix_{ty}", ty, expr))
        mask = (1 << width) - 1
        printer, wide = ("print_i", "int") if ty == "i16" else ("print_u", "uint")
        for n, seed in ((0, 0), (1, mask), (2, mask >> 1), (3, 0x9231),
                        (17, 0xfec3), (31, 0x48a3), (257, 0x642e)):
            main.append(f" {printer}(mix_{ty}({n}, {seed} as {ty}) as {wide})")
            expected.append(reference(n, seed, width, factor, shift, ty == "i16")[0])
    main += [" print_u(ordered(11, 62731) as uint)", " print_u(trace)"]
    expected.extend(reference(11, 62731, 16, -5, 5))
    return "\n".join(source + main) + "\n", "\n".join(map(str, expected)) + "\n"


def check_shape(assembly):
    bodies = dict(re.findall(r"(?m)^[0-9a-f]+ <(\w+)>:\n((?:^[ \t]+[0-9a-f]+:.*\n)+)", assembly))
    for ty, *_ in CASES:
        name = f"mix_{ty}"
        body = bodies[name]
        assert not re.search(r"\bimul\b", body), f"{name} still uses IMUL\n{body}"
        assert re.search(r"\blea\s+[^\n]*\*", body) and re.search(r"\bsub\b", body), (name, body)
    assert re.search(r"\bimul\b", bodies["ordered"]), "effectful addend lost its fallback"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--objdump", default=_objdump_cmd())
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    if runner is None:
        parser.error("requires a native x86-64 Linux or Blink runner")
    settings = dict(os.environ)
    settings.setdefault("QQ_STD", str(ROOT / "std"))
    program, expected = fixture()
    with tempfile.TemporaryDirectory(prefix="qq-x64-mul-add-") as tmp:
        scratch = Path(tmp)
        source, exe, receipt = (scratch / name for name in ("mul_add.qq", "program", "build.json"))
        source.write_text(program, encoding="utf-8")
        for flags in ([], ["--release"]):
            subprocess.run([args.qq.resolve(), "build", "-t", TARGET, "--verify-output", "-g",
                            "--receipt", receipt, "-o", exe, *flags, source],
                           check=True, env=settings, timeout=60)
            run = subprocess.run([*runner, exe], check=True, capture_output=True, text=True, timeout=60)
            assert (run.stdout, run.stderr) == (expected, ""), (flags, run.stdout, run.stderr, expected)
            assert json.loads(receipt.read_text(encoding="utf-8"))["backend_verified"], flags
        check_shape(subprocess.check_output([args.objdump, "-d", "-M", "intel", exe], text=True, timeout=60))
    print("PASS x86-64 scaled multiply-add, wrapping arithmetic and effectful fallback")


if __name__ == "__main__":
    main()
