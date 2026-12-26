#!/usr/bin/env python3
"""Compare Darwin ARM64 extern calls to a Clang caller of the same C callee."""
import argparse
import importlib.util
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Case:
    name: str
    qq: str
    signature: str
    body: str
    caller: str
    expect: int


CASES = (
    Case(
        "eight_floats",
        """extern probe(a,b,c,d,e,f,g,h f64) f64

main() int uses mem:
 (probe(1.0,2.0,3.0,4.0,5.0,6.0,7.0,8.0) as int)
""",
        "double probe(double a, double b, double c, double d, double e, double f, double g, double h)",
        "return h;",
        "return (int)probe(1., 2., 3., 4., 5., 6., 7., 8.);",
        8,
    ),
    Case(
        "ninth_float",
        """extern probe(a,b,c,d,e,f,g,h,i f64) f64

main() int uses mem:
 (probe(1.0,2.0,3.0,4.0,5.0,6.0,7.0,8.0,9.0) as int)
""",
        "double probe(double a, double b, double c, double d, double e, double f, double g, double h, double i)",
        "return i;",
        "return (int)probe(1., 2., 3., 4., 5., 6., 7., 8., 9.);",
        9,
    ),
    Case(
        "narrow_registers",
        """extern probe(a i8, b byte, c i16, d half, e bool) i32

main() int uses mem:
 probe(-17, 240, -2017, 62000, true) as int
""",
        "int probe(signed char a, unsigned char b, short c, unsigned short d, _Bool e)",
        "return a + b == 223 && c + d == 59983 && e ? 67 : 90;",
        "return probe(-17, 240, -2017, 62000, 1);",
        67,
    ),
    Case(
        "split_registers",
        """extern probe(a,b,c,d,e,f,g,h f32, i,j,k,l,m,n,o,p uint) i32

main() int uses mem:
 probe(1.0,2.0,3.0,4.0,5.0,6.0,7.0,8.0,19,20,21,22,23,24,25,26) as int
""",
        "int probe(float a, float b, float c, float d, float e, float f, float g, float h, "
        "unsigned long long i, unsigned long long j, unsigned long long k, unsigned long long l, "
        "unsigned long long m, unsigned long long n, unsigned long long o, unsigned long long p)",
        "return a == 1.f && h == 8.f && i == 19 && p == 26 ? 71 : 94;",
        "return probe(1.f, 2.f, 3.f, 4.f, 5.f, 6.f, 7.f, 8.f, 19, 20, 21, 22, 23, 24, 25, 26);",
        71,
    ),
    Case(
        "mixed_spills",
        """extern probe(a,b,c,d,e,f,g,h f64, i f32, tag i8, j f32, a0 half, a1,a2,a3,a4,a5,a6 uint, low byte, k f64, hi half, tail f32) f64

main() int uses mem:
 probe(1.0,2.0,3.0,4.0,5.0,6.0,7.0,8.0,9.0,-19,10.0,65000,22,23,24,25,26,27,31,11.0,41,12.0) as int
""",
        "double probe(double a, double b, double c, double d, double e, double f, double g, double h, "
        "float i, signed char tag, float j, unsigned short a0, unsigned long long a1, "
        "unsigned long long a2, unsigned long long a3, unsigned long long a4, unsigned long long a5, "
        "unsigned long long a6, unsigned char low, double k, unsigned short hi, float tail)",
        """if (a != 1. || h != 8. || tag != -19 || a0 != 65000 || a6 != 27 || low != 31 || hi != 41)
    return -1.;
return i == 9.f && j == 10.f && k == 11. && tail == 12.f ? 42. : -1.;""",
        "return (int)probe(1., 2., 3., 4., 5., 6., 7., 8., 9.f, -19, 10.f, 65000, 22, 23, 24, 25, 26, 27, 31, 11., 41, 12.f);",
        42,
    ),
    Case(
        "named_void_and_integer_spills",
        """extern probe(out *uint, a,b,c,d,e,f,g uint, lo i8, hi half, tail f32)

mark(seq *uint, next uint) uint uses mem:
 *seq = *seq * 10 + next
 next

main() int uses mem:
 out uint = 0
 seq uint = 0
 probe(out=&out, g=mark(&seq,1), hi=mark(&seq,2) as half, lo=-(mark(&seq,3) as i8), a=mark(&seq,4), b=5, c=6, d=7, e=8, f=9, tail=7.0)
 if seq != 1234: return 91
 out as int
""",
        "void probe(unsigned long long *out, unsigned long long a, unsigned long long b, "
        "unsigned long long c, unsigned long long d, unsigned long long e, unsigned long long f, "
        "unsigned long long g, signed char lo, unsigned short hi, float tail)",
        "*out = a == 4 && b == 5 && c == 6 && d == 7 && e == 8 && f == 9 && g == 1 "
        "&& lo == -3 && hi == 2 && tail == 7. ? 73 : 93;",
        "unsigned long long out = 0; probe(&out, 4, 5, 6, 7, 8, 9, 1, -3, 2, 7.); return (int)out;",
        73,
    ),
)


def read_macho(data):
    """Read the segments and sections used by these freestanding ARM64 fixtures."""
    magic, cpu, _, _, count = struct.unpack_from("<IIIII", data)
    assert (magic, cpu) == (0xFEEDFACF, 0x0100000C), "expected a Mach-O ARM64 image"
    sections, segments = {}, {}
    entry = None
    pos = 32
    for _ in range(count):
        cmd, size = struct.unpack_from("<II", data, pos)
        if cmd == 0x19:  # LC_SEGMENT_64
            name, addr, length, fileoff, filesz, _, _, nsects = struct.unpack_from("<16sQQQQiiI", data, pos + 8)
            segments[name.rstrip(b"\0")] = (addr, length, data[fileoff:fileoff + filesz])
            for i in range(nsects):
                section_pos = pos + 72 + i * 80
                name, _, addr, length, fileoff, _, reloff, nrel = struct.unpack_from("<16s16sQQIIII", data, section_pos)
                relocs = [struct.unpack_from("<II", data, reloff + j * 8) for j in range(nrel)]
                sections[name.rstrip(b"\0")] = addr, data[fileoff:fileoff + length], relocs
        elif cmd == 0x80000028:  # LC_MAIN
            entry = struct.unpack_from("<Q", data, pos + 8)[0]
        pos += size
    return segments, sections, entry


def emulate(image, callee, *, clang_caller=False):
    from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM
    from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_W0

    segments, sections, entry = read_macho(image)
    _, code, relocs = read_macho(callee)[1][b"__text"]
    assert not relocs, "C fixture callee must be self-contained"
    emu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    callee_addr, stack_addr, stop = 0x100100000, 0x20000000, 0x30000000
    stack_top = stack_addr + 0x10000
    emu.mem_map(callee_addr, 0x10000)
    emu.mem_write(callee_addr, code)
    emu.mem_map(stack_addr, 0x10000)
    emu.mem_write(stack_addr, b"\xa5" * 0x10000)
    if clang_caller:
        # The caller object has one ARM64_RELOC_BRANCH26 targeting probe.
        _, code, relocs = sections[b"__text"]
        (offset, info), = relocs
        branch = struct.unpack_from("<I", code, offset)[0]
        assert info >> 28 == 2 and branch in (0x14000000, 0x94000000)
        start = callee_addr + 0x1000
        branch |= ((callee_addr - start - offset) // 4) & 0x03FFFFFF
        emu.mem_write(start, code[:offset] + struct.pack("<I", branch) + code[offset + 4:])
    else:
        # Provide the sole dyld import. The executable uses its original entry and stub.
        for name, (addr, size, code) in segments.items():
            if name != b"__PAGEZERO":
                emu.mem_map(addr, size)
                if code:
                    emu.mem_write(addr, code)
        addr, got, _ = sections[b"__got"]
        assert len(got) == 8, "expected exactly one imported symbol"
        emu.mem_write(addr, struct.pack("<Q", callee_addr))
        start = segments[b"__TEXT"][0] + entry
    call_stack = []

    def record_sp(uc, _addr, _size, _data):
        call_stack.append(uc.reg_read(UC_ARM64_REG_SP))

    emu.hook_add(UC_HOOK_CODE, record_sp, begin=callee_addr, end=callee_addr)
    emu.reg_write(UC_ARM64_REG_LR, stop)
    emu.reg_write(UC_ARM64_REG_SP, stack_top)
    emu.emu_start(start, stop, timeout=2_000_000, count=100_000)
    assert len(call_stack) == 1 and call_stack[0] % 16 == 0, "callee requires 16-byte stack alignment"
    assert emu.reg_read(UC_ARM64_REG_PC) == stop, "caller did not return"
    assert emu.reg_read(UC_ARM64_REG_SP) == stack_top, "caller did not restore SP"
    return emu.reg_read(UC_ARM64_REG_W0) & 0xFF


def run_case(case, qq, clang, folder, release):
    folder.mkdir()
    qq_src = folder / "main.qq"
    qq_src.write_text(case.qq)
    callee_src = folder / "callee.c"
    callee_src.write_text(f"{case.signature} {{\n{case.body}\n}}\n")
    oracle_src = folder / "caller.c"
    oracle_src.write_text(f"{case.signature};\nint main(void) {{\n{case.caller}\n}}\n")
    callee, oracle = folder / "callee.o", folder / "caller.o"
    for source, obj in ((callee_src, callee), (oracle_src, oracle)):
        subprocess.run(
            [clang, "--target=arm64-apple-macos11", "-O2", "-ffreestanding", "-fno-stack-protector",
             "-c", str(source), "-o", str(obj)], check=True, timeout=30,
        )
    callee_bytes = callee.read_bytes()
    expected = emulate(oracle.read_bytes(), callee_bytes, clang_caller=True)
    assert expected == case.expect, f"Clang oracle {case.name}: {expected} != {case.expect}"
    out, receipt = folder / "out", folder / "receipt.json"
    subprocess.run(
        [qq, "build", "-t", "aarch64", *(["--release"] if release else []),
         "--verify-output", "--receipt", str(receipt), "-o", str(out), str(qq_src)],
        cwd=folder, check=True, timeout=60,
    )
    image = out.read_bytes()
    report = json.loads(receipt.read_text())
    assert report["backend_verified"]
    assert report["artifact_bytes"] == len(image)
    assert report["artifact_sha256"] == hashlib.sha256(image).hexdigest()
    return emulate(image, callee_bytes), expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", default=os.environ.get("QQ_BIN", str(ROOT / "bin" / "qq")))
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--out-dir", type=Path, help="keep artifacts in this directory")
    args = parser.parse_args()
    clang = shutil.which(args.clang)
    if clang is None:
        parser.error("Clang with the ARM64 Darwin target is required")
    if importlib.util.find_spec("unicorn") is None:
        parser.error("the Unicorn Python package is required to run the ARM64 machine code")
    qq_path = shutil.which(args.qq)
    if qq_path is None:
        parser.error(f"compiler is not executable: {args.qq}")
    qq = str(Path(qq_path).resolve())

    def check(folder):
        failures = 0
        for case in CASES:
            for profile in ("checked", "release"):
                name = f"{case.name}-{profile}"
                got, expected = run_case(case, qq, clang, folder / name, profile == "release")
                print(f"{name}: qq {got}, Clang {expected}")
                failures += got != expected
        return bool(failures)

    if args.out_dir is not None:
        folder = args.out_dir.resolve()
        folder.mkdir(parents=True, exist_ok=True)
        return check(folder)
    with tempfile.TemporaryDirectory(prefix="qq-a64-darwin-abi-") as folder:
        return check(Path(folder))


if __name__ == "__main__":
    raise SystemExit(main())
