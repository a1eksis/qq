#!/usr/bin/env python3
"""Check fused x86-64 byte lanes and the preserved traps."""
import argparse
import platform
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
U64_MAX = (1 << 64) - 1
PAYLOAD = "Abc0XY!$_Z12"


def pack(name, index, width, *, big=False, start=0):
    pieces = []
    for pos in range(width):
        shift = 8 * (width - 1 - pos if big else pos)
        offset = index.format(start + pos)
        lane = f"({name}[{offset}] as uint)"
        pieces.append(f"({lane} << {shift})" if shift else lane)
    return " | ".join(pieces)


SOURCE = f"""
import std/str
dynamic(s str,i uint) uint:
 {pack("s", "i+{}", 8)}
wrapped(s str,i uint) uint:
 {pack("s", "i+{}", 8, start=2)}
big(s const []byte,i uint) uint:
 {pack("s", "i+{}", 4, big=True)}
constant(s str) uint:
 {pack("s", "{}", 8)}
constant_far(s str) uint:
 {pack("s", "{}", 8, start=0x7fff_fff8)}
mixed(s,t str,i uint) uint:
 ({pack("s", "i+{}", 4)} | ((t[i+4] as uint) << 32) |
  ((t[i+5] as uint) << 40) | ((t[i+6] as uint) << 48) | ((t[i+7] as uint) << 56))
main() int uses io:
 mode = arg(1); s = arg(2)
 i = str.parse_u64(arg(3)) !_: return 2
 if mode == "dynamic": print_u(dynamic(s,i))
 elif mode == "wrapped": print_u(wrapped(s,i))
 elif mode == "big": print_u(big(s as const []byte,i))
 elif mode == "constant": print_u(constant(s))
 elif mode == "constant_far": print_u(constant_far(s))
 else: print_u(mixed(s,arg(4),i))
 0
"""


def run(command, check=True):
    return subprocess.run(command, capture_output=True, timeout=60, check=check)


def value(exe, mode, text, i, expected, extra=()):
    result = run([exe, mode, text, str(i), *extra])
    assert (result.stdout, result.stderr) == (f"{expected}\n".encode(), b""), result


def trap(exe, mode, text, i, bad_index, *, debug=False):
    result = run([exe, mode, text, str(i)], check=False)
    assert result.returncode == 1 and result.stdout == b"", result
    assert re.search(rb"qq trap 0x0?5\b", result.stderr), result
    if debug:
        assert f"index {bad_index} >= len {len(text)}".encode() in result.stderr, result
        assert f"in {mode} (pack.qq:".encode() in result.stderr, result


def check(qq, folder, objdump):
    source = folder / "pack.qq"
    source.write_text(SOURCE, encoding="utf-8")
    for profile, flags in (("dev", []), ("release", ["--release"]), ("debug", ["--release", "-g"])):
        exe = folder / profile
        build = [qq, "build", "-t", "x86_64-linux", "--verify-output", *flags, "-o", exe, source]
        result = run(build, check=False)
        assert result.returncode == 0, result.stderr.decode(errors="replace")
        for width, mode, order in ((8, "dynamic", "little"), (4, "big", "big")):
            for i in range(0, len(PAYLOAD) - width + 1):
                data = PAYLOAD[i:i + width].encode()
                value(exe, mode, PAYLOAD, i, int.from_bytes(data, order))
        value(exe, "wrapped", PAYLOAD, U64_MAX - 1, int.from_bytes(PAYLOAD[:8].encode(), "little"))
        value(exe, "constant", PAYLOAD, 0, int.from_bytes(PAYLOAD[:8].encode(), "little"))
        other = "mnopqrstuvwx"
        value(exe, "mixed", PAYLOAD, 1, int.from_bytes((PAYLOAD[1:5] + other[5:9]).encode(), "little"),
              (other,))
        for mode, text, index, bad in (
            ("dynamic", PAYLOAD, len(PAYLOAD) - 7, len(PAYLOAD)),
            ("dynamic", PAYLOAD, U64_MAX, U64_MAX),
            ("wrapped", PAYLOAD, U64_MAX - 2, U64_MAX),
            ("big", PAYLOAD, len(PAYLOAD) - 3, len(PAYLOAD)),
            ("constant", "Abc0XY!", 0, 7),
            ("constant_far", PAYLOAD, 0, 0x7fff_fff8),
        ):
            trap(exe, mode, text, index, bad, debug=profile == "debug")
        if profile == "release" and objdump is not None:
            assembly = run([objdump, "-d", exe]).stdout
            for tail in (3, 7):
                pattern = rb"\bmov[lq]?\s+-0x%d\(%%r\w+,%%r\w+(?:,1)?\)" % tail
                assert re.search(pattern, assembly), f"Missing checked wide load for {tail + 1} bytes"
            assert re.search(rb"\bleaq?\s+0x2\(%r\w+\),\s*%r10\b", assembly), "Missing wrapped start"
    print("PASS checked byte loads, wraparound, byte order, fallback and debug traps")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--objdump", default="objdump")
    parser.add_argument("--values-only", action="store_true")
    args = parser.parse_args()
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "amd64"):
        print("SKIP x86-64 Linux only")
        return
    with tempfile.TemporaryDirectory(prefix="qq_x64_checked_byte_load_") as directory:
        check(args.qq.resolve(), Path(directory), None if args.values_only else args.objdump)


if __name__ == "__main__":
    main()
