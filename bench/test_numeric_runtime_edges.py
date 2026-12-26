#!/usr/bin/env python3
"""Check integer and float edge behavior across interpreters and runtime targets."""

import argparse
from fractions import Fraction
from itertools import zip_longest
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from direct_host import direct_runner
from direct_linux import TARGETS, programs

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests/qq/numeric_runtime_edges.qq"
FUZZ_SOURCE = ROOT / "tests/qq/print_f_g15_edges.qq"
EXPECTED = (
    b"nan\nnan\nnan\nnan\nnan\ninf\n-inf\n0\n-0\n1.23456789012346\n4.94065645841247e-324\n1e+308\n"
    b"-134230117523190\n134230117523192\n8.51030949818698e-262\n0.0001\n1e+15\n"
    b"999999999999999\n1e+15\n-1e+15\n1.79769313486232e+308\n"
)


# In round_peak the first update leaves a finite operand in the scratch register used for y.
ROUNDING_SOURCE = '''
import std/math

round_tree(x, seed f64) f64:
 acc = seed
 acc += math.trunc(x) + math.ceil(x)
 acc *= math.floor(x) + math.round(x)
 acc

round_peak(x, y, seed f64) f64:
 acc = seed
 acc min= math.round(x)
 acc max= math.round(y)
 acc

main() uses io:
 for bits in [@BITS@]:
  x = math.f64_from_bits(bits)
  print_u(math.f64_bits(math.trunc(x)))
  print_u(math.f64_bits(math.floor(x)))
  print_u(math.f64_bits(math.ceil(x)))
  print_u(math.f64_bits(math.round(x)))
 x = if args_len() == 1: 1.5 else: 2.75
 print_f(round_tree(x, 5.25))
 print_f(round_tree(-x, 5.25))
 snan = math.f64_from_bits(0xfff0_0000_0000_0012)
 print_u(math.f64_bits(math.abs_f(snan)))
 print_u(math.f64_bits(math.sqrt(snan)))
 print_f(round_peak(x, snan, 1.25))
 inf = math.f64_from_bits(0x7ff0_0000_0000_0000)
 print_f(round_peak(x, inf, 1.25))
'''


def check_rounding_payloads(selfhost, directory):
    sign, inf, one, half = 1 << 63, 0x7ff0000000000000, 0x3ff0000000000000, 0x3fe0000000000000
    quiet, signal = inf | (1 << 51), inf | 0x12
    special = (signal, sign | signal, quiet | 0x15, sign | quiet | 0x15, inf, sign | inf, sign)
    cases = [(bits, (bits,) * 4) for bits in special]
    cases.extend((
        (sign | 1, (sign, sign | one, sign, sign)),
        (half - 1, (0, 0, one, 0)),
        (half, (0, 0, one, one)),
        (sign | half, (sign, sign | one, sign, sign | one)),
    ))
    directory.mkdir()
    source = directory / "rounding_payloads.qq"
    source.write_text(ROUNDING_SOURCE.replace("@BITS@", ", ".join(hex(bits) for bits, _ in cases)))
    prefix = "".join(f"{value}\n" for _, values in cases for value in values)
    suffix = f"{signal}\n{quiet}\n1.25\ninf\n"
    target = "aarch64-linux"
    runner = direct_runner(target, ROOT)
    if runner is None:
        raise RuntimeError(f"no runner available for {target}")
    for profile, flags in (("checked", ()), ("release", ("--release", "-O3"))):
        artifact = directory / profile
        subprocess.run([selfhost, "build", *flags, "-t", target, "--verify-output",
                        "-o", artifact, source], cwd=ROOT, check=True, timeout=60)
        compare([*runner, artifact], f"{target} {profile} rounding payloads",
                (prefix + "24.75\n-13\n" + suffix).encode())
        compare([*runner, artifact, "alt"], f"{target} {profile} rounding tree",
                (prefix + "51.25\n-7.5\n" + suffix).encode())


def check_scales(binary):
    """Check the direct_float table and rounding margin for all binary64 exponents."""
    data = binary.read_bytes()
    fine = [10**r << (64 - (10**r).bit_length()) for r in range(16)]
    start = data.index(struct.pack("<16Q", *fine)) + 128
    two, ten = Fraction(2), Fraction(10)
    for b in range(-1074, 1024):
        q = b * 78913 >> 18
        assert ten**q <= two**b < ten**(q + 1)
        k = 14 - q
        j, r = divmod(k, 16)
        off = start + 16 * (j + 19)
        coarse = int.from_bytes(data[off:off + 16], "little")
        c = coarse * fine[r] >> 64
        shift = 50 - b - (k * 217706 >> 16) + (c >> 127)
        assert 1 <= shift <= 5
        scale = ten**k * two**(b - 52 + shift)
        # A 53-bit significand amplifies the positive error by less than 2^53.
        assert 0 <= Fraction(c, 1 << 128) - scale < two**-121
        # Continued fraction convergents minimize |m*scale - n| up to the next
        # denominator. For exact multiples, gcd gives the smallest nonzero residue.
        d = scale.denominator
        a, z = d, scale.numerator % d
        prev, m = 0, 1
        while z and prev + (a // z) * m < 1 << 53:
            prev, m = m, prev + (a // z) * m
            a, z = z, a % z
        assert (z or a) << 62 > d


def output(command):
    result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=60)
    if result.returncode or result.stderr:
        raise AssertionError((command, result.returncode, result.stderr))
    return result.stdout


def assert_bytes(tag, got, expected):
    if got == expected:
        return
    pairs = zip_longest(expected.splitlines(True), got.splitlines(True))
    diff = [(i, a, b) for i, (a, b) in enumerate(pairs, 1) if a != b]
    raise AssertionError(f"{tag}: {len(diff)} mismatched lines: {diff[:8]}")


def compare(command, tag, expected):
    assert_bytes(tag, output(command), expected)


def python_g15_reference():
    mask = (1 << 64) - 1
    seed = 0x7a5b2231d9
    lines = []
    for _ in range(1000):
        seed = (seed ^ (seed << 13)) & mask
        seed = (seed ^ (seed >> 7)) & mask
        seed = (seed ^ (seed << 17)) & mask
        value = struct.unpack("<d", struct.pack("<Q", seed))[0]
        lines.append(format(value, ".15g"))
    return ("\n".join(lines) + "\n").encode("ascii")


def check_source(stage0, selfhost, source, expected, directory):
    directory.mkdir()
    tag = source.stem
    compare([stage0, "run", "-O3", "-t", "c11", source], f"Stage 0 C11 {tag}", expected)
    for target in ("interp", "wasm32"):
        compare([selfhost, "run", "-t", target, source], f"Selfhost {target} {tag}", expected)
    c_file, exe = directory / "prog.c", directory / "prog"
    subprocess.run([selfhost, "build", "--release", "-t", "c11", "-o", c_file, source],
                   cwd=ROOT, check=True, timeout=60)
    subprocess.run([shutil.which("cc") or "cc", "-O3", c_file, "-lm", "-lpthread", "-o", exe],
                   cwd=ROOT, check=True, timeout=60)
    compare([exe], f"Selfhost C11 {tag}", expected)
    for target, command in zip(TARGETS, programs(str(selfhost), directory, (tag,))):
        compare(command, f"Selfhost {target} {tag}", expected)
        if source == FUZZ_SOURCE:
            check_scales(Path(command[-1]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--selfhost", type=Path, default=ROOT / "bin/qq")
    args = parser.parse_args()
    os.environ["QQ_STD"] = str(ROOT / "std")
    os.environ["QQ_NO_CACHE"] = "1"
    stage0, selfhost = args.stage0.resolve(), args.selfhost.resolve()
    compare([stage0, "run", "-t", "interp", SOURCE], "Stage 0 interp", EXPECTED)
    reference = output([stage0, "run", "-t", "interp", FUZZ_SOURCE])
    assert reference.count(b"\n") == 1000
    assert_bytes("Stage 0 interp Python .15g oracle", reference, python_g15_reference())
    with tempfile.TemporaryDirectory(prefix="qq-numeric-edges-") as temp:
        check_source(stage0, selfhost, SOURCE, EXPECTED, Path(temp) / "edges")
        check_source(stage0, selfhost, FUZZ_SOURCE, reference, Path(temp) / "patterns")
        check_rounding_payloads(selfhost, Path(temp) / "rounding")
    print("PASS numeric edge parity across Stage 0 and Selfhost targets")


if __name__ == "__main__":
    main()
