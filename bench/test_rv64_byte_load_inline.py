#!/usr/bin/env python3
"""Check RV64 byte-load inlining, argument order and checked slice bounds."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from direct_host import direct_runner

ROOT = Path(__file__).resolve().parents[1]
TARGET = "riscv64-linux"
DATA = bytes.fromhex("0080ff012a7f1581309a4100fe76e10f57be338da105d4ce")
LOAD_OFFSET = 41
PROGRAM = r'''
const BIAS = 1

pack(p const *byte, i uint = BIAS + 1) uint uses mem:
 (p[i+41] as uint)|((p[i+42] as uint)<<8)|((p[i+43] as uint)<<16)|((p[i+44] as uint)<<24)|((p[i+45] as uint)<<32)|((p[i+46] as uint)<<40)|((p[i+47] as uint)<<48)|((p[i+48] as uint)<<56)

checked(s str, i uint) uint:
 (s[i] as uint)|((s[i+1] as uint)<<8)|((s[i+2] as uint)<<16)|((s[i+3] as uint)<<24)|((s[i+4] as uint)<<32)|((s[i+5] as uint)<<40)|((s[i+6] as uint)<<48)|((s[i+7] as uint)<<56)

note_pointer(trace *uint, p const *byte) const *byte uses mem:
 *trace = *trace * 10 + 1
 p

note_offset(trace *uint, i uint) uint uses mem:
 *trace = *trace * 10 + 2
 i

main() uses io:
 src = "@DATA@"
 prefixed = "@PREFIX@@DATA@"
 if args_len() > 1:
  if arg(1) == "short":
   print_u(checked(src[..7],0))
   return
  if arg(1) == "past":
   print_u(checked(src,src.len))
   return
 trust:
  p = prefixed.ptr
  for off..8: print_u(pack(p,off))
  print_u(pack(p,src.len-8))
  trace = 0 as uint
  print_u(@CALL@)
  print_u(trace)
  print_u(pack(p))
 print_u(checked(src,src.len-8))
'''


def expected(trace: int) -> bytes:
    offsets = (*range(8), len(DATA) - 8, 5, None, 2, len(DATA) - 8)
    values = (trace if off is None else int.from_bytes(DATA[off:off + 8], "little") for off in offsets)
    return "".join(f"{value}\n" for value in values).encode()


def check(qq: Path, work: Path, runner: tuple[str, ...], objdump: str,
          name: str, call: str, trace: int) -> tuple[int, int]:
    src, exe, proof = work / f"{name}.qq", work / name, work / f"{name}.json"
    data = "".join(f"\\x{byte:02x}" for byte in DATA)
    src.write_text(PROGRAM.replace("@DATA@", data).replace("@PREFIX@", "a" * LOAD_OFFSET).replace("@CALL@", call))
    subprocess.run([qq, "build", "--release", "-O3", "-t", TARGET, "--verify-output",
                    "--receipt", proof, "-o", exe, src], cwd=ROOT,
                   env=dict(os.environ, QQ_STD=str(ROOT / "std")), check=True, timeout=60)
    receipt = json.loads(proof.read_text())
    assert receipt["backend_verified"] and receipt["target"] == TARGET and receipt["release"], receipt
    assert receipt["artifact_sha256"] == hashlib.sha256(exe.read_bytes()).hexdigest(), receipt
    assert receipt["bounds_retained"] == 8, receipt
    for arg in ((), ("short",), ("past",)):
        run = subprocess.run([*runner, exe, *arg], capture_output=True, timeout=10)
        want = (1, b"", b"qq trap 0x05\n") if arg else (0, expected(trace), b"")
        assert (run.returncode, run.stdout, run.stderr) == want, (name, arg, run, want)
    asm = subprocess.check_output([objdump, "-d", "--no-show-raw-insn", exe], text=True, timeout=10)
    # The unusual offset distinguishes the fused load from stack and runtime loads.
    imm = rf"(?:{LOAD_OFFSET}|0x{LOAD_OFFSET:x})"
    loads = len(re.findall(rf"\bld[ \t]+[^,\n]+,\s*{imm}\(", asm))
    return receipt["verified_functions"], loads


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--require-emu", action="store_true")
    args = parser.parse_args()
    runner = direct_runner(TARGET, ROOT)
    tools = ("llvm-objdump", *(f"llvm-objdump-{n}" for n in range(22, 16, -1)))
    objdump = next((path for name in tools if (path := shutil.which(name))), None)
    if runner is None or objdump is None:
        why = "RV64 execution and llvm-objdump are required"
        if args.require_emu:
            parser.error(why)
        print(f"SKIP {why}")
        return 0
    with tempfile.TemporaryDirectory(prefix="qq_rv64_byte_load_") as tmp:
        work = Path(tmp)
        qq = args.qq.resolve()
        pos_functions, pos_loads = check(qq, work, runner, objdump, "positional",
                                         "pack(note_pointer(&trace,p),note_offset(&trace,5))", 12)
        named_functions, named_loads = check(qq, work, runner, objdump, "named",
                                             "pack(i=note_offset(&trace,5),p=note_pointer(&trace,p))", 21)
        # Only the positional build can inline every call to pack.
        assert (named_functions, pos_loads) == (pos_functions + 1, named_loads + 1), (
            f"expected the positional pack call to inline, functions {pos_functions}/{named_functions}, "
            f"fused loads {pos_loads}/{named_loads}")
        assert named_loads >= 2, "the named fixture lost its load helper or common positional inlines"
        print(f"PASS RV64 positional and named output, 8 bounds checks, "
              f"{pos_functions}/{named_functions} verified functions and {pos_loads}/{named_loads} fused loads")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
